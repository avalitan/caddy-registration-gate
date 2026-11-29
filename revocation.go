package registrationgate

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"time"
)

const revocationPath = "/api/v1/admin/revocations"
const revocationResource = "revocations"

type revocationRequest struct {
	scope, domain, target, backend, action string
}

func (r revocationRequest) changesRoutes() bool {
	return r.action != "deny_management"
}

func (r revocationRequest) tracksSessions() bool {
	return r.action == "drain" || r.action == "emergency"
}

func readRevocation(w http.ResponseWriter, r *http.Request) (revocationRequest, *apiProblem) {
	var request revocationRequest
	body, problem := readJSONObject(w, r)
	if problem != nil {
		return request, problem
	}
	request.scope, _ = body["scope"].(string)
	var fields []string
	switch request.scope {
	case "certificate", "credential":
		fields = []string{"scope", "trust_domain", "fingerprint", "action"}
		request.domain, _ = body["trust_domain"].(string)
		raw, _ := body["fingerprint"].(string)
		fingerprint, valid := decodeFingerprint(raw)
		if !valid || !configName.MatchString(request.domain) {
			return request, invalidInput("a trust domain and SHA-256 fingerprint are required")
		}
		request.target = hex.EncodeToString(fingerprint[:])
	case "principal":
		fields = []string{"scope", "principal_id", "action"}
		request.target, _ = body["principal_id"].(string)
	case "service", "backend":
		fields = []string{"scope", "service", "action"}
		request.target, _ = body["service"].(string)
		if request.scope == "backend" {
			fields = append(fields, "backend")
			request.backend, _ = body["backend"].(string)
			if !configName.MatchString(request.backend) {
				return request, invalidInput("a valid backend name is required")
			}
		}
	default:
		return request, invalidInput("unsupported revocation scope")
	}
	for key, value := range body {
		known := false
		for _, field := range fields {
			known = known || key == field
		}
		if _, valid := value.(string); !known || !valid {
			return request, invalidInput("invalid revocation field")
		}
	}
	if !configName.MatchString(request.target) {
		return request, invalidInput("a valid revocation target is required")
	}
	request.action, _ = body["action"].(string)
	if request.action == "" {
		request.action = "deny_management"
		if request.scope == "principal" {
			request.action = "suspend"
		}
	}
	switch request.action {
	case "deny_management":
	case "suspend":
		if request.scope != "principal" {
			return request, invalidInput("only a principal can be suspended")
		}
	case "disable", "delete", "drain", "emergency":
		if request.scope != "service" && request.scope != "backend" {
			return request, invalidInput("traffic withdrawal requires a service or backend")
		}
	default:
		return request, invalidInput("unsupported revocation action")
	}
	return request, nil
}

func (h *Handler) serveRevocation(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity) *apiProblem {
	g := h.gate
	if !identity.exactCertificate || !g.authorization.permits(identity, adminRevoke, revocationResource) {
		return apiDenied()
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return &apiProblem{http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed"}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return invalidInput("this endpoint does not accept query parameters")
	}
	store := g.store.Load()
	if store == nil {
		return apiUnavailable()
	}
	if !store.adminWrites.Allow() {
		w.Header().Set("Retry-After", "1")
		return rateLimitProblem()
	}
	request, problem := readRevocation(w, r)
	if problem != nil {
		return problem
	}
	condition, problem := requestedRevision(r.Header)
	if problem != nil {
		return problem
	}
	if request.changesRoutes() && request.scope != "principal" && condition.match == 0 {
		return revisionFailed()
	}
	if event := requestAudit(r.Context()); event != nil {
		event.Resource = request.scope + "/" + request.target
		if request.domain != "" {
			event.Resource = request.scope + "/" + request.domain + "/" + request.target
		}
		if request.backend != "" {
			event.Resource += "/" + request.backend
		}
	}
	if problem := h.beginRequestAudit(r); problem != nil {
		return problem
	}

	var view *managedHTTPView
	var client *http.Client
	if request.changesRoutes() {
		if !store.httpMu.TryLock() {
			return apiUnavailable()
		}
		defer store.httpMu.Unlock()
		if g.HTTPRegistration != nil {
			client = adminHTTPClient(g.AdminSocket)
			var err error
			view, err = g.readManagedHTTP(r.Context(), client)
			if errors.Is(err, errManagedConflict) {
				return managedConflict()
			}
			if err != nil {
				return apiUnavailable()
			}
		}
	}
	result, change, problem := g.prepareRevocation(r.Context(), store, identity, request, condition, view)
	if problem != nil {
		return problem
	}
	status := http.StatusOK
	if result.Revision != 0 {
		applied, problem := g.applyHTTPChange(r.Context(), store, client, view, change)
		if problem != nil {
			return problem
		}
		if applied {
			result.Status = "applied"
		} else {
			status, result.Status = http.StatusAccepted, "pending"
		}
	}
	if request.tracksSessions() {
		transition, err := readTrafficTransition(store.db.QueryRowContext(r.Context(), trafficTransitionSelect+" WHERE r.id = ?", result.ID))
		if err != nil {
			return apiUnavailable()
		}
		result.Traffic = &transition
	}
	writeAPIJSON(w, status, result)
	return nil
}

type revocationResult struct {
	ID       int64              `json:"id"`
	Status   string             `json:"status"`
	Revision int64              `json:"revision,omitempty"`
	Traffic  *trafficTransition `json:"traffic,omitempty"`
}

func (g *Gate) prepareRevocation(ctx context.Context, store *desiredStore, identity authenticatedIdentity, request revocationRequest,
	condition revisionCondition, view *managedHTTPView) (revocationResult, preparedHTTPChange, *apiProblem) {
	var result revocationResult
	var change preparedHTTPChange
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return result, change, apiUnavailable()
	}
	defer tx.Rollback()
	if problem := g.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return result, change, problem
	}
	targets, problem := g.applyRevocationPolicy(ctx, tx, request, condition)
	if problem != nil {
		return result, change, problem
	}
	var op httpOperation
	if request.changesRoutes() && len(targets) != 0 {
		if view == nil {
			return result, change, apiUnavailable()
		}
		if problem := checkSharedAnchor(ctx, tx, view); problem != nil {
			return result, change, problem
		}
		op, err = beginHTTPChange(ctx, tx, "", "delete", 0, view.activeHash)
		if err != nil {
			return result, change, apiUnavailable()
		}
		if err := applyRevocationRoutes(ctx, tx, op.id, request.action, targets); err != nil {
			return result, change, apiUnavailable()
		}
	}
	result, err = saveRevocation(ctx, tx, request, op.id)
	if err != nil {
		return result, change, apiUnavailable()
	}
	if request.tracksSessions() {
		var wait int64
		if request.action == "drain" {
			service, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", request.target))
			if err != nil {
				return result, change, apiUnavailable()
			}
			wait = int64(g.drainTimeout(service) / time.Second)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO traffic_transitions (revocation_id, mode, wait_seconds) VALUES (?, ?, ?)",
			result.ID, request.action, wait); err != nil {
			return result, change, apiUnavailable()
		}
	}
	if op.id != 0 {
		change, problem = g.finishHTTPChange(ctx, tx, view, preparedHTTPChange{service: httpService{revision: op.id}}, op)
		return result, change, problem
	}
	if err := tx.Commit(); err != nil {
		return result, change, apiUnavailable()
	}
	result.Status = "applied"
	return result, change, nil
}

func saveRevocation(ctx context.Context, tx *sql.Tx, request revocationRequest, revision int64) (revocationResult, error) {
	var requestID string
	if event := requestAudit(ctx); event != nil {
		requestID = event.ID
	}
	action := request.action
	if request.tracksSessions() {
		action = "disable"
	}
	inserted, err := tx.ExecContext(ctx, `INSERT INTO revocations
		(scope, trust_domain, target, backend, action, request_id, revision, created_at)
		VALUES (?, ?, ?, ?, ?, ?, NULLIF(?, 0), ?)`, request.scope, request.domain, request.target,
		request.backend, action, requestID, revision, time.Now().Unix())
	if err != nil {
		return revocationResult{}, err
	}
	id, err := inserted.LastInsertId()
	return revocationResult{ID: id, Revision: revision}, err
}

func (g *Gate) applyRevocationPolicy(ctx context.Context, tx *sql.Tx, request revocationRequest, condition revisionCondition) ([]leaseResource, *apiProblem) {
	var update sql.Result
	var err error
	switch request.scope {
	case "certificate":
		if _, known := g.TrustDomains[request.domain]; !known {
			return nil, apiNotFound()
		}
		return nil, nil
	case "credential":
		fingerprint, _ := decodeFingerprint(request.target)
		update, err = tx.ExecContext(ctx, "UPDATE credentials SET status = 'revoked' WHERE trust_domain = ? AND spki_sha256 = ?",
			request.domain, fingerprint[:])
	case "principal":
		status := "revoked"
		if request.action == "suspend" {
			status = "suspended"
		}
		update, err = tx.ExecContext(ctx, `UPDATE principals SET status = CASE WHEN status = 'revoked' THEN status ELSE ? END,
			disabled_at = COALESCE(disabled_at, ?) WHERE id = ?`, status, time.Now().Unix(), request.target)
	case "service", "backend":
		return applyRegistrationRevocation(ctx, tx, request, condition)
	}
	if err != nil {
		return nil, apiUnavailable()
	}
	count, err := update.RowsAffected()
	if err != nil {
		return nil, apiUnavailable()
	}
	if count == 0 {
		return nil, apiNotFound()
	}
	if request.scope == "principal" && request.action == "suspend" {
		return principalRouteTargets(ctx, tx, request.target)
	}
	return nil, nil
}

func applyRegistrationRevocation(ctx context.Context, tx *sql.Tx, request revocationRequest, condition revisionCondition) ([]leaseResource, *apiProblem) {
	s, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", request.target))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, apiNotFound()
	}
	if err != nil {
		return nil, apiUnavailable()
	}
	if s.deleting || (s.source == "" && s.template == "") {
		return nil, apiNotFound()
	}
	revision := s.revision
	if request.backend != "" {
		b, err := readSharedBackend(tx.QueryRowContext(ctx, sharedBackendSelect+" AND b.instance_name = ?", s.name, request.backend))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, apiNotFound()
		}
		if err != nil {
			return nil, apiUnavailable()
		}
		revision = b.Revision
	}
	if !condition.matches(revision) {
		return nil, revisionFailed()
	}
	if request.action == "deny_management" {
		if request.backend == "" {
			_, err = tx.ExecContext(ctx, "UPDATE services SET management_denied = 1 WHERE name = ?", s.name)
		} else {
			_, err = tx.ExecContext(ctx, "UPDATE backends SET management_denied = 1 WHERE service_name = ? AND instance_name = ?",
				s.name, request.backend)
		}
		if err != nil {
			return nil, apiUnavailable()
		}
		return nil, nil
	}
	return []leaseResource{{Service: s.name, Backend: request.backend}}, nil
}

func principalRouteTargets(ctx context.Context, tx *sql.Tx, principal string) ([]leaseResource, *apiProblem) {
	rows, err := tx.QueryContext(ctx, `
		SELECT s.name, '' FROM services s LEFT JOIN http_registrations r ON r.name = s.name
		LEFT JOIN shared_http_services h ON h.name = s.name
		WHERE s.owner_principal_id = ? AND s.routing_disabled = 0 AND s.principal_suspended = 0 AND COALESCE(r.deleting, h.deleting) = 0
		UNION SELECT b.service_name, b.instance_name FROM backends b JOIN services s ON s.name = b.service_name
		JOIN shared_http_backends h ON h.service_name = b.service_name AND h.instance_name = b.instance_name
		WHERE b.owner_principal_id = ? AND b.status = 'active' AND s.owner_principal_id != ?`, principal, principal, principal)
	if err != nil {
		return nil, apiUnavailable()
	}
	defer rows.Close()
	var targets []leaseResource
	for rows.Next() {
		var resource leaseResource
		if err := rows.Scan(&resource.Service, &resource.Backend); err != nil {
			return nil, apiUnavailable()
		}
		targets = append(targets, resource)
	}
	if rows.Err() != nil {
		return nil, apiUnavailable()
	}
	return targets, nil
}

func applyRevocationRoutes(ctx context.Context, tx *sql.Tx, revision int64, action string, targets []leaseResource) error {
	grouped := make(map[string][]string)
	for _, target := range targets {
		grouped[target.Service] = append(grouped[target.Service], target.Backend)
	}
	names := make([]string, 0, len(grouped))
	for name := range grouped {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", name))
		if err != nil {
			return err
		}
		if err := recordHTTPResourceRevision(ctx, tx, revision, s); err != nil {
			return err
		}
		for _, backend := range grouped[name] {
			if err := revokeHTTPRoute(ctx, tx, revision, action, s, backend); err != nil {
				return err
			}
		}
	}
	return nil
}

func revokeHTTPRoute(ctx context.Context, tx *sql.Tx, revision int64, action string, service httpService, backend string) error {
	if backend == "" {
		if action == "delete" {
			_, err := tx.ExecContext(ctx, `UPDATE http_registrations SET deleting = 1 WHERE name = ?`, service.name)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `UPDATE shared_http_services SET deleting = 1 WHERE name = ?`, service.name)
			return err
		}
		if action == "suspend" {
			_, err := tx.ExecContext(ctx, "UPDATE services SET principal_suspended = 1 WHERE name = ?", service.name)
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE services SET management_denied = 1, routing_disabled = 1 WHERE name = ?", service.name)
		return err
	}
	if action == "delete" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM backends WHERE service_name = ? AND instance_name = ?", service.name, backend); err != nil {
			return err
		}
		if err := markEmptySharedHTTPService(ctx, tx, &service); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE shared_http_services SET deleting = ?, delete_when_empty = ? WHERE name = ?",
			service.deleting, service.deleteWhenEmpty, service.name)
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE backends SET status = 'disabled', management_denied = 1 WHERE service_name = ? AND instance_name = ?",
		service.name, backend); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE shared_http_backends SET revision = ? WHERE service_name = ? AND instance_name = ?",
		revision, service.name, backend)
	return err
}
