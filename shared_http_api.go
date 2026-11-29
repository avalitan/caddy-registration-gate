package registrationgate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"
)

type sharedServiceSettings struct {
	template, emptyPolicy string
	route                 l4RouteInput
}

func sharedServiceInput(body map[string]any) (sharedServiceSettings, *apiProblem) {
	return parseSharedServiceInput(body, false)
}

func parseSharedServiceInput(body map[string]any, ssh bool) (sharedServiceSettings, *apiProblem) {
	settings := sharedServiceSettings{template: "round_robin", emptyPolicy: "unavailable"}
	if ssh {
		settings.template = "ip_hash"
	}
	for key, value := range body {
		text, ok := value.(string)
		switch key {
		case "mode":
			if !ok || text != "shared" {
				return settings, invalidInput("mode must be shared")
			}
		case "template":
			if _, known := sharedHTTPTemplates[text]; !ok || (!ssh && !known) || (ssh && text != "ip_hash") {
				return settings, invalidInput("unknown shared service template")
			}
			settings.template = text
		case "empty_policy":
			if !ok || !validEmptyPolicy(text) {
				return settings, invalidInput("unknown empty-service policy")
			}
			settings.emptyPolicy = text
		default:
			return settings, invalidInput("unknown shared service field")
		}
	}
	return settings, nil
}

func backendInput(body map[string]any, tcp bool) (upstreamTarget, int, *apiProblem) {
	var maxRequests int
	limitField := "max_requests"
	if tcp {
		limitField = "max_connections"
	}
	if v, present := body[limitField]; present {
		number, ok := v.(json.Number)
		value, err := strconv.Atoi(string(number))
		if !ok || err != nil || value < 0 || value > 10000 {
			return upstreamTarget{}, 0, invalidInput(limitField + " must be an integer between 0 and 10000")
		}
		maxRequests = value
		delete(body, limitField)
	}
	target, problem := parseServiceUpstream(body, tcp)
	if problem == nil && tcp {
		problem = tcpUpstreamInput(&target)
	} else if problem == nil && target.protocol != "" && target.protocol != "http" {
		problem = &apiProblem{http.StatusUnprocessableEntity, "unsupported", "shared HTTP templates require HTTP upstreams"}
	}
	return target, maxRequests, problem
}

func checkSharedAnchor(ctx context.Context, tx *sql.Tx, view *managedHTTPView) *apiProblem {
	op, err := lastHTTPOperation(ctx, tx)
	if err != nil {
		return apiUnavailable()
	}
	if op.id != 0 && op.status != "applied" {
		return &apiProblem{http.StatusConflict, "pending_change", "wait for the unresolved registration change before applying another"}
	}
	expected := op.desired
	if op.id == 0 {
		expected, _ = managedRoutesHash([]any{})
	}
	if view.activeHash != expected {
		return managedConflict()
	}
	return nil
}

func (g *Gate) prepareSharedHTTPService(ctx context.Context, identity authenticatedIdentity, store *desiredStore, view *managedHTTPView,
	name, action string, condition revisionCondition, settings sharedServiceSettings) (preparedHTTPChange, *apiProblem) {
	var change preparedHTTPChange
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return change, apiUnavailable()
	}
	defer tx.Rollback()
	if problem := g.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return change, problem
	}
	s, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", name))
	create := errors.Is(err, sql.ErrNoRows)
	if create {
		if action == "delete" {
			return change, apiNotFound()
		}
	} else {
		if err != nil {
			return change, apiUnavailable()
		}
		target := s.access()
		if err := g.loadDelegation(ctx, tx, identity, &target); err != nil {
			return change, apiUnavailable()
		}
		if !g.authorization.allows(identity, serviceRead, target) {
			return change, apiNotFound()
		}
		if !g.authorization.allows(identity, serviceManage, s.access()) {
			return change, apiDenied()
		}
		if s.mode != "shared" || s.template == "" {
			return change, immutableAssignment()
		}
	}
	if problem := checkSharedAnchor(ctx, tx, view); problem != nil {
		return change, problem
	}
	if !condition.matches(s.revision) {
		return change, revisionFailed()
	}
	if action == "put" {
		proposed, problem := g.serviceCandidate(view, identity, name, "shared", settings.route)
		if problem != nil {
			return change, problem
		}
		if create {
			target := proposed.access()
			target.serviceOwner = ""
			if !g.authorization.allows(identity, serviceCreate, target) {
				return change, apiDenied()
			}
			s = proposed
		} else if !s.sameAssignment(proposed) {
			return change, immutableAssignment()
		}
		if (s.kind == "tcp" && !g.allowsL4ServiceTemplate(s.l4Protocol, settings.template)) || (s.kind == "http" && !g.allowsSharedTemplate(settings.template)) {
			return change, apiDenied()
		}
		if !create && s.template == settings.template && s.emptyPolicy == settings.emptyPolicy {
			return preparedHTTPChange{service: s, noop: true}, nil
		}
	}
	if !create && condition.match == 0 {
		return change, revisionFailed()
	}
	op, err := beginHTTPChange(ctx, tx, name, action, s.revision, view.activeHash)
	if err != nil {
		return change, apiUnavailable()
	}
	s.revision, s.deleting = op.id, action == "delete"
	if action == "put" {
		s.template, s.emptyPolicy = settings.template, settings.emptyPolicy
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO services (name, owner_principal_id, service_type, mode, listener_name, hostname, empty_policy, revision, l4_protocol, l4_domain, ssh_gateway)
		VALUES (?, ?, ?, 'shared', ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET
		empty_policy = excluded.empty_policy, revision = excluded.revision`,
		s.name, s.owner, s.kind, s.listener, s.hostname, s.emptyPolicy, s.revision, s.storageProtocol(), s.l4Domain, s.l4Protocol == "ssh"); err != nil {
		return change, apiUnavailable()
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO shared_http_services (name, template, deleting) VALUES (?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET template = excluded.template, deleting = excluded.deleting, delete_when_empty = 0`,
		s.name, s.template, s.deleting); err != nil {
		return change, apiUnavailable()
	}
	return g.finishHTTPChange(ctx, tx, view, preparedHTTPChange{service: s, created: create}, op)
}

type backendMutation struct {
	service, instance string
	condition         revisionCondition
	body              map[string]any
	deleting          bool
}

type backendResponse struct {
	Name             string           `json:"name"`
	Service          string           `json:"service"`
	Revision         int64            `json:"revision"`
	Status           string           `json:"status"`
	Upstream         upstreamResponse `json:"upstream"`
	MaxRequests      int              `json:"max_requests,omitempty"`
	MaxConnections   int              `json:"max_connections,omitempty"`
	ManagementDenied bool             `json:"management_denied,omitempty"`
	RoutingDisabled  bool             `json:"routing_disabled,omitempty"`
}

func (b normalizedHTTPBackend) response(service, status string) backendResponse {
	result := backendResponse{
		Name: b.Name, Service: service, Revision: b.Revision, Status: status,
		Upstream: respondUpstream(b.Source, b.Host, b.Port, "http"), MaxRequests: b.MaxRequests,
		ManagementDenied: b.managementDenied, RoutingDisabled: b.routingDisabled,
	}
	if b.tcp {
		result.Upstream.Protocol = "tcp"
		result.MaxRequests, result.MaxConnections = 0, b.MaxRequests
	}
	return result
}

func (h *Handler) getHTTPBackend(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, name, instance string) *apiProblem {
	store := h.gate.store.Load()
	if store == nil {
		return apiUnavailable()
	}
	ctx := r.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return apiUnavailable()
	}
	defer tx.Rollback()
	s, err := findSharedHTTPService(ctx, tx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return apiNotFound()
	}
	if err != nil {
		return apiUnavailable()
	}
	b, err := readSharedBackend(tx.QueryRowContext(ctx, sharedBackendSelect+" AND b.instance_name = ?", name, instance))
	if errors.Is(err, sql.ErrNoRows) {
		return apiNotFound()
	}
	if err != nil {
		return apiUnavailable()
	}
	target := s.access()
	target.backendOwner = b.Owner
	if err := h.gate.loadDelegation(ctx, tx, identity, &target); err != nil {
		return apiUnavailable()
	}
	target.managementDenied = false
	if !h.gate.authorization.allows(identity, backendManageOwn, target) &&
		!h.gate.authorization.allows(identity, backendContribute, target) {
		return apiNotFound()
	}
	var status string
	if err := tx.QueryRowContext(ctx, "SELECT status FROM http_operations WHERE id = ?", b.Revision).Scan(&status); err != nil {
		return apiUnavailable()
	}
	w.Header().Set("ETag", revisionETag(b.Revision))
	b.tcp = s.kind == "tcp"
	writeAPIJSON(w, http.StatusOK, b.response(name, status))
	return nil
}

func (h *Handler) writeHTTPBackend(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, name, instance string) *apiProblem {
	condition, problem := requestedRevision(r.Header)
	if problem != nil {
		return problem
	}
	input := backendMutation{service: name, instance: instance, condition: condition, deleting: r.Method == http.MethodDelete}
	if input.deleting {
		if r.ContentLength != 0 {
			return invalidInput("DELETE does not accept a request body")
		}
	} else {
		body, problem := readJSONObject(w, r)
		if problem != nil {
			return problem
		}
		input.body = body
	}
	store := h.gate.store.Load()
	if store == nil || h.gate.HTTPRegistration == nil || !store.httpMu.TryLock() {
		return apiUnavailable()
	}
	defer store.httpMu.Unlock()
	client := adminHTTPClient(h.gate.AdminSocket)
	view, err := h.gate.readManagedHTTP(r.Context(), client)
	if errors.Is(err, errManagedConflict) {
		return managedConflict()
	}
	if err != nil {
		return apiUnavailable()
	}
	change, b, problem := h.gate.prepareHTTPBackend(r, identity, store, view, input)
	if problem != nil {
		return problem
	}
	if change.noop {
		w.Header().Set("ETag", revisionETag(b.Revision))
		writeAPIJSON(w, http.StatusOK, b.response(name, "applied"))
		return nil
	}
	applied, problem := h.gate.applyHTTPChange(r.Context(), store, client, view, change)
	if problem != nil {
		return problem
	}
	if !applied {
		w.Header().Set("ETag", revisionETag(b.Revision))
		writeAPIJSON(w, http.StatusAccepted, b.response(name, "pending"))
		return nil
	}
	if input.deleting {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	status := http.StatusOK
	if change.created {
		status = http.StatusCreated
	}
	w.Header().Set("ETag", revisionETag(b.Revision))
	writeAPIJSON(w, status, b.response(name, "applied"))
	return nil
}

func findSharedHTTPService(ctx context.Context, tx *sql.Tx, name string) (httpService, error) {
	return readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE sh.name = ? AND sh.deleting = 0", name))
}

func (g *Gate) prepareHTTPBackend(r *http.Request, identity authenticatedIdentity, store *desiredStore, view *managedHTTPView,
	input backendMutation) (preparedHTTPChange, normalizedHTTPBackend, *apiProblem) {
	ctx := r.Context()
	var change preparedHTTPChange
	var b normalizedHTTPBackend
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return change, b, apiUnavailable()
	}
	defer tx.Rollback()
	if problem := g.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return change, b, problem
	}
	s, err := findSharedHTTPService(ctx, tx, input.service)
	if errors.Is(err, sql.ErrNoRows) {
		return change, b, apiNotFound()
	}
	if err != nil {
		return change, b, apiUnavailable()
	}
	if s.kind == "tcp" && (view.l4 == nil || !s.canUseListener(view.l4.listeners)) {
		return change, b, apiDenied()
	}
	b, err = readSharedBackend(tx.QueryRowContext(ctx, sharedBackendSelect+" AND b.instance_name = ?", input.service, input.instance))
	create := errors.Is(err, sql.ErrNoRows)
	if !create && err != nil {
		return change, b, apiUnavailable()
	}
	target := s.access()
	target.backendOwner = b.Owner
	target.managementDenied = target.managementDenied || b.managementDenied
	if err := g.loadDelegation(ctx, tx, identity, &target); err != nil {
		return change, b, apiUnavailable()
	}
	action := backendManageOwn
	if create {
		action = backendContribute
		if input.deleting {
			return change, b, apiNotFound()
		}
	}
	if !g.authorization.allows(identity, action, target) {
		if (b.Owner != "" && b.Owner != identity.principalID) || !g.authorization.allows(identity, serviceRead, target) {
			return change, b, apiNotFound()
		}
		return change, b, apiDenied()
	}
	if problem := checkSharedAnchor(ctx, tx, view); problem != nil {
		return change, b, problem
	}
	if !input.condition.matches(b.Revision) {
		return change, b, revisionFailed()
	}
	if !input.deleting {
		inputTarget, limit, problem := backendInput(input.body, s.kind == "tcp")
		if problem != nil {
			return change, b, problem
		}
		if s.l4Protocol == "ssh" && !g.sshTargetAllowed(s.name, inputTarget) {
			return change, b, apiDenied()
		}
		b.tcp = s.kind == "tcp"
		upstream, err := g.resolveRegistrationUpstream(r, identity, s.name, input.instance, inputTarget)
		if errors.Is(err, errUpstreamResolution) {
			return change, b, apiUnavailable()
		}
		if err != nil {
			return change, b, apiDenied()
		}
		var candidate httpService
		if err := candidate.setUpstream(inputTarget, upstream); err != nil {
			return change, b, apiUnavailable()
		}
		if !create && b.Host == candidate.host && b.Source == candidate.source && b.Port == candidate.port &&
			string(b.Dials) == candidate.dials && b.Binding == candidate.binding && b.MaxRequests == limit {
			if err := g.renewHTTPLease(ctx, tx, leaseResource{Service: s.name, Backend: b.Name}, identity, time.Now()); err != nil || tx.Commit() != nil {
				return change, b, apiUnavailable()
			}
			return preparedHTTPChange{service: s, noop: true}, b, nil
		}
		b = normalizedHTTPBackend{Name: input.instance, Owner: identity.principalID, Host: candidate.host, Source: candidate.source,
			Port: candidate.port, Binding: candidate.binding, Dials: json.RawMessage(candidate.dials), MaxRequests: limit, tcp: s.kind == "tcp"}
	}
	if !create && input.condition.match == 0 {
		return change, b, revisionFailed()
	}
	if input.deleting {
		if _, err := tx.ExecContext(ctx, "DELETE FROM backends WHERE service_name = ? AND instance_name = ?", s.name, b.Name); err != nil {
			return change, b, apiUnavailable()
		}
		if err := markEmptySharedHTTPService(ctx, tx, &s); err != nil {
			return change, b, apiUnavailable()
		}
	}
	op, err := reviseSharedHTTPService(ctx, tx, view, &s)
	if err != nil {
		return change, b, apiUnavailable()
	}
	b.Revision = op.id
	if !input.deleting {
		if err := saveSharedBackend(ctx, tx, s.name, b); err != nil {
			return change, b, apiUnavailable()
		}
		if err := g.renewHTTPLease(ctx, tx, leaseResource{Service: s.name, Backend: b.Name}, identity, time.Now()); err != nil {
			return change, b, apiUnavailable()
		}
	}
	change, problem := g.finishHTTPChange(ctx, tx, view, preparedHTTPChange{service: s, created: create}, op)
	return change, b, problem
}

func reviseSharedHTTPService(ctx context.Context, tx *sql.Tx, view *managedHTTPView, s *httpService) (httpOperation, error) {
	action := "put"
	if s.deleting {
		action = "delete"
	}
	op, err := beginHTTPChange(ctx, tx, s.name, action, s.revision, view.activeHash)
	if err != nil {
		return op, err
	}
	s.revision = op.id
	if _, err := tx.ExecContext(ctx, "UPDATE services SET revision = ? WHERE name = ?", s.revision, s.name); err != nil {
		return op, err
	}
	_, err = tx.ExecContext(ctx, "UPDATE shared_http_services SET deleting = ?, delete_when_empty = ? WHERE name = ?", s.deleting, s.deleteWhenEmpty, s.name)
	return op, err
}

func markEmptySharedHTTPService(ctx context.Context, tx *sql.Tx, s *httpService) error {
	if s.emptyPolicy != "delete" {
		return nil
	}
	var empty, pinned bool
	if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM backends WHERE service_name = ?),
		EXISTS (SELECT 1 FROM config_snapshot_pins)
		OR EXISTS (SELECT 1 FROM service_successors WHERE service_name = ?)
		OR EXISTS (SELECT 1 FROM takeover_requests WHERE service_name = ? AND expected_owner = ?
			AND status = 'pending' AND expires_at > unixepoch())`, s.name, s.name, s.name, s.owner).Scan(&empty, &pinned); err != nil {
		return err
	}
	// All recovery snapshots cover the complete managed anchor. Defer
	// automatic definition deletion while any recovery work pins a revision.
	s.deleting, s.deleteWhenEmpty = empty && !pinned, empty && pinned
	return nil
}

func saveSharedBackend(ctx context.Context, tx *sql.Tx, service string, b normalizedHTTPBackend) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO backends (service_name, instance_name, owner_principal_id, address_source, address, port, status)
		VALUES (?, ?, ?, ?, ?, NULLIF(?, 0), 'active') ON CONFLICT(service_name, instance_name) DO UPDATE SET
		address_source = excluded.address_source, address = excluded.address, port = excluded.port
		WHERE backends.owner_principal_id = excluded.owner_principal_id AND backends.status = 'active'`,
		service, b.Name, b.Owner, b.Source, b.Host, b.Port)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return errForbidden
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO shared_http_backends (service_name, instance_name, revision, dials, max_requests, binding)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(service_name, instance_name) DO UPDATE SET
		revision = excluded.revision, dials = excluded.dials, max_requests = excluded.max_requests, binding = excluded.binding`,
		service, b.Name, b.Revision, string(b.Dials), b.MaxRequests, b.Binding); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE shared_http_services SET delete_when_empty = 0 WHERE name = ? AND delete_when_empty = 1", service); err != nil {
		return err
	}
	return nil
}
