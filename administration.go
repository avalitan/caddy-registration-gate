package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const diagnosticsPath = "/api/v1/admin/diagnostics"
const auditPath = "/api/v1/admin/audit"
const diagnosticsResource = "diagnostics"
const diagnosticPageSize = 100

type revisionDiagnostic struct {
	Revision  int64  `json:"revision"`
	Digest    string `json:"digest"`
	Status    string `json:"status"`
	RequestID string `json:"request_id,omitempty"`
}

type gateDiagnostics struct {
	Desired  *revisionDiagnostic `json:"desired,omitempty"`
	Applied  *revisionDiagnostic `json:"applied,omitempty"`
	Observed struct {
		CheckedAt int64  `json:"checked_at"`
		State     string `json:"state"`
		Digest    string `json:"digest,omitempty"`
	} `json:"observed"`
	Leases        []httpLease `json:"leases"`
	LeasesLimited bool        `json:"leases_limited"`
	Cleanup       struct {
		Enabled  bool   `json:"enabled"`
		Interval string `json:"interval"`
	} `json:"cleanup"`
	EffectivePolicy struct {
		ExactCertificate bool               `json:"exact_certificate"`
		Grants           []certificateGrant `json:"certificate_grants"`
		TrustDomain      string             `json:"trust_domain"`
	} `json:"effective_policy"`
	RecentDecisions   []auditEvent `json:"recent_decisions"`
	ConnectionClosure struct {
		Status     string              `json:"status"`
		LastFailed *auditEvent         `json:"last_failure,omitempty"`
		Recent     []trafficTransition `json:"recent_actions,omitempty"`
	} `json:"connection_closure"`
}

func (h *Handler) serveAdministration(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, path string) *apiProblem {
	if !identity.exactCertificate || !h.gate.authorization.permits(identity, adminDiagnostics, diagnosticsResource) {
		return apiDenied()
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		return &apiProblem{http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed"}
	}
	store := h.gate.store.Load()
	if store == nil {
		return apiUnavailable()
	}
	if !store.adminReads.Allow() {
		w.Header().Set("Retry-After", "1")
		return rateLimitProblem()
	}
	if path == diagnosticsPath && (r.URL.RawQuery != "" || r.URL.ForceQuery) {
		return invalidInput("this endpoint does not accept query parameters")
	}
	if problem := h.beginRequestAudit(r); problem != nil {
		return problem
	}
	if path == auditPath {
		return h.readAuditPage(w, r, identity, store)
	}
	return h.readGateDiagnostics(w, r, identity, store)
}

func (h *Handler) readGateDiagnostics(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, store *desiredStore) *apiProblem {
	var data gateDiagnostics
	ctx := r.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return apiUnavailable()
	}
	defer tx.Rollback()
	if problem := h.gate.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return problem
	}
	const revisions = "SELECT id, desired_hash, status, request_id FROM http_operations"
	data.Desired, err = readRevisionDiagnostic(tx.QueryRowContext(ctx, revisions+" ORDER BY id DESC LIMIT 1"))
	if err != nil {
		return apiUnavailable()
	}
	data.Applied, err = readRevisionDiagnostic(tx.QueryRowContext(ctx, revisions+" WHERE status = 'applied' ORDER BY id DESC LIMIT 1"))
	if err != nil {
		return apiUnavailable()
	}
	data.Leases, err = readDiagnosticLeases(ctx, tx)
	if err != nil {
		return apiUnavailable()
	}
	if len(data.Leases) > diagnosticPageSize {
		data.Leases, data.LeasesLimited = data.Leases[:diagnosticPageSize], true
	}
	data.RecentDecisions, err = readAuditEvents(ctx, tx, `WHERE action IN ('reconciliation', 'recovery', 'lease_cleanup')
		OR outcome IN ('config_conflict', 'config_validation_failed') ORDER BY id DESC LIMIT 20`)
	if err != nil {
		return apiUnavailable()
	}
	data.ConnectionClosure.Status = "unavailable"
	failures, err := readAuditEvents(ctx, tx, "WHERE action = 'connection_closure' AND outcome = 'failed' ORDER BY id DESC LIMIT 1")
	if err != nil {
		return apiUnavailable()
	}
	if len(failures) != 0 {
		data.ConnectionClosure.LastFailed = &failures[0]
	}
	data.ConnectionClosure.Recent, err = readRecentTrafficTransitions(ctx, tx)
	if err != nil {
		return apiUnavailable()
	}
	if err := tx.Commit(); err != nil {
		return apiUnavailable()
	}
	interval := h.gate.httpLeaseCleanupInterval()
	data.Cleanup.Enabled, data.Cleanup.Interval = interval != 0, interval.String()
	data.EffectivePolicy.ExactCertificate = identity.exactCertificate
	data.EffectivePolicy.TrustDomain = identity.trustDomain
	data.EffectivePolicy.Grants = h.gate.authorization.certificateGrants(identity)
	data.Observed.CheckedAt = time.Now().Unix()
	data.Observed.State = "disabled"
	if h.gate.HTTPRegistration != nil {
		h.observeDiagnosticState(ctx, &data)
	}
	writeAPIJSON(w, http.StatusOK, data)
	return nil
}

func (h *Handler) observeDiagnosticState(ctx context.Context, data *gateDiagnostics) {
	view, err := h.gate.readManagedHTTP(ctx, adminHTTPClient(h.gate.AdminSocket))
	if errors.Is(err, errManagedConflict) {
		data.Observed.State = "config_conflict"
		return
	}
	if err != nil {
		data.Observed.State = "unavailable"
		return
	}
	data.Observed.Digest = view.activeHash
	empty, _ := managedRoutesHash([]any{})
	switch {
	case (data.Desired == nil && view.activeHash == empty) ||
		(data.Desired != nil && view.activeHash == data.Desired.Digest):
		data.Observed.State = "matches_desired"
	case data.Applied != nil && view.activeHash == data.Applied.Digest:
		data.Observed.State = "matches_last_applied"
	default:
		data.Observed.State = "drifted"
	}
}

func readRevisionDiagnostic(row rowScanner) (*revisionDiagnostic, error) {
	var revision revisionDiagnostic
	err := row.Scan(&revision.Revision, &revision.Digest, &revision.Status, &revision.RequestID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &revision, err
}

func readDiagnosticLeases(ctx context.Context, tx *sql.Tx) ([]httpLease, error) {
	rows, err := tx.QueryContext(ctx, `SELECT service_name, COALESCE(backend_name, ''), expires_at, last_heartbeat_at, policy
		FROM lease_diagnostics ORDER BY expires_at, service_name, backend_name LIMIT ?`, diagnosticPageSize+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	leases := make([]httpLease, 0)
	now := time.Now().Unix()
	for rows.Next() {
		var lease httpLease
		if err := rows.Scan(&lease.Service, &lease.Backend, &lease.ExpiresAt, &lease.LastHeartbeatAt, &lease.Policy); err != nil {
			return nil, err
		}
		lease.Expired = lease.ExpiresAt <= now
		leases = append(leases, lease)
	}
	return leases, rows.Err()
}

func (h *Handler) readAuditPage(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, store *desiredStore) *apiProblem {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) > 1 || (len(query) == 1 && len(query["before"]) != 1) {
		return invalidInput("use a single before audit cursor")
	}
	var before int64
	if len(query) != 0 {
		before, err = strconv.ParseInt(query.Get("before"), 10, 64)
		if err != nil || before < 1 {
			return invalidInput("invalid before audit cursor")
		}
	}
	ctx := r.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return apiUnavailable()
	}
	defer tx.Rollback()
	if problem := h.gate.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return problem
	}
	events, err := readAuditEvents(ctx, tx, "WHERE (? = 0 OR id < ?) ORDER BY id DESC LIMIT ?", before, before, diagnosticPageSize+1)
	if err != nil || tx.Commit() != nil {
		return apiUnavailable()
	}
	var next int64
	if len(events) > diagnosticPageSize {
		events = events[:diagnosticPageSize]
		next = events[len(events)-1].Sequence
	}
	writeAPIJSON(w, http.StatusOK, struct {
		Events     []auditEvent `json:"events"`
		NextBefore int64        `json:"next_before,omitempty"`
	}{events, next})
	return nil
}

func readAuditEvents(ctx context.Context, tx *sql.Tx, filter string, args ...any) ([]auditEvent, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, created_at, request_id, principal_id, credential_id,
		action, resource, outcome, http_status, revision FROM audit_events `+filter, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]auditEvent, 0)
	for rows.Next() {
		var event auditEvent
		if err := rows.Scan(&event.Sequence, &event.CreatedAt, &event.auditRequest.ID, &event.Principal, &event.Credential,
			&event.Action, &event.Resource, &event.Outcome, &event.HTTPStatus, &event.Revision); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}
