package registrationgate

import (
	"context"
	"database/sql"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

const defaultAuditRetention = 30 * 24 * time.Hour

type auditContextKey struct{}

type auditRequest struct {
	store      *desiredStore
	attempted  bool
	recorded   bool
	recovery   string
	ID         string `json:"request_id"`
	Principal  string `json:"principal_id,omitempty"`
	Credential string `json:"credential_id,omitempty"`
	Action     string `json:"action"`
	Resource   string `json:"resource,omitempty"`
	Outcome    string `json:"outcome"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Revision   int64  `json:"revision,omitempty"`
}

type auditEvent struct {
	Sequence  int64 `json:"id"`
	CreatedAt int64 `json:"created_at"`
	auditRequest
}

func auditForRequest(r *http.Request, id string) *auditRequest {
	event := &auditRequest{ID: id}
	path := r.URL.EscapedPath()
	switch path {
	case revocationPath:
		event.Action = "admin_revocation"
	case diagnosticsPath:
		event.Action = "admin_diagnostics"
	case auditPath:
		event.Action = "admin_audit"
	case enrollmentPath:
		event.Action = "credential_enrollment"
	case activationPath:
		event.Action = "credential_activation"
	case "/api/v1/heartbeat":
		event.Action = "heartbeat"
	case "/api/v1/registration":
		event.Action = "unregister"
	case "/api/v1/validate":
		event.Action = "validate"
	default:
		if name, ok := strings.CutPrefix(path, listenerPath); ok && configName.MatchString(name) {
			switch r.Method {
			case http.MethodPut:
				event.Action, event.Resource = "listener_reserve", name
			case http.MethodDelete:
				event.Action, event.Resource = "listener_release", name
			}
		}
		if tail, ok := strings.CutPrefix(path, "/api/v1/credentials/"); ok && r.Method == http.MethodDelete {
			if _, valid := decodeFingerprint(tail); valid {
				event.Action, event.Resource = "credential_retirement", tail
			}
		}
		if tail, ok := strings.CutPrefix(path, "/api/v1/services/"); ok && (r.Method == http.MethodPut || r.Method == http.MethodDelete) {
			service, instance, backend := strings.Cut(tail, "/backends/")
			if configName.MatchString(service) && (!backend || configName.MatchString(instance)) {
				event.Action, event.Resource = "service_"+strings.ToLower(r.Method), service
				if backend {
					event.Action, event.Resource = "backend_"+strings.ToLower(r.Method), service+"/"+instance
				}
			}
		}
		if tail, ok := strings.CutPrefix(path, "/api/v1/services/"); ok && r.Method == http.MethodPost {
			if service, takeover := strings.CutSuffix(tail, "/takeover"); takeover && configName.MatchString(service) {
				event.Action, event.Resource = "service_takeover", service
			}
			if service, delegation := strings.CutSuffix(tail, "/delegations"); delegation && configName.MatchString(service) {
				event.Action, event.Resource = "service_delegation", service
			}
		}
	}
	return event
}

func (a *auditRequest) setActor(identity authenticatedIdentity) {
	a.Principal = identity.principalID
	a.Credential = hex.EncodeToString(identity.credentialID[:])
}

func requestAudit(ctx context.Context) *auditRequest {
	result, _ := ctx.Value(auditContextKey{}).(*auditRequest)
	return result
}

func (g *Gate) auditRetention() time.Duration {
	if g.AuditRetention == 0 {
		return defaultAuditRetention
	}
	return time.Duration(g.AuditRetention)
}

func (g *Gate) appendAudit(ctx context.Context, store *desiredStore, event auditRequest) error {
	now := time.Now()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertAudit(ctx, tx, now, event); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM audit_events WHERE created_at < ?", now.Add(-g.auditRetention()).Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

func insertAudit(ctx context.Context, tx *sql.Tx, now time.Time, event auditRequest) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_events
		(created_at, request_id, principal_id, credential_id, action, resource, outcome, http_status, revision)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, now.Unix(), event.ID, event.Principal, event.Credential,
		event.Action, event.Resource, event.Outcome, event.HTTPStatus, event.Revision)
	return err
}

func (g *Gate) publishAudit(event auditRequest) error {
	if event.store == nil {
		return errUnauthenticated
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return g.appendAudit(ctx, event.store, event)
}

func (h *Handler) beginRequestAudit(r *http.Request) *apiProblem {
	event := requestAudit(r.Context())
	if event == nil || event.Action == "" || event.Action == "validate" {
		return nil
	}
	attempt := *event
	attempt.Outcome = "attempted"
	if err := h.gate.publishAudit(attempt); err != nil {
		return apiUnavailable()
	}
	event.attempted = true
	return nil
}

func (h *Handler) completeRequestAudit(event *auditRequest, status int) {
	if event.Action == "" || (!event.attempted && status < 400) {
		return
	}
	event.HTTPStatus = status
	if event.Outcome == "" {
		event.Outcome = "completed"
		if status == http.StatusAccepted {
			event.Outcome = "pending"
		}
	}
	if !event.attempted && (event.store == nil || !event.store.auditDenials.Allow()) {
		return
	}
	var err error
	if !event.recorded {
		err = h.gate.publishAudit(*event)
	}
	if h.logger != nil {
		h.logger.Info("registration audit", "request_id", event.ID, "principal_id", event.Principal,
			"credential_id", event.Credential, "action", event.Action, "resource", event.Resource,
			"outcome", event.Outcome, "http_status", status, "revision", event.Revision, "stored", err == nil)
	}
}

type auditResponse struct {
	http.ResponseWriter
	status int
}

func (w *auditResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *auditResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *auditResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}
