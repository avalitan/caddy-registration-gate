package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"
)

func (h *Handler) listHTTPServices(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity) *apiProblem {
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
	rows, err := tx.QueryContext(ctx, httpServiceSelect+` WHERE (r.name IS NOT NULL OR sh.name IS NOT NULL) ORDER BY s.name`)
	if err != nil {
		return apiUnavailable()
	}
	var candidates []httpService
	for rows.Next() {
		s, err := readHTTPService(rows)
		if err != nil {
			rows.Close()
			return apiUnavailable()
		}
		candidates = append(candidates, s)
	}
	rows.Close()
	if rows.Err() != nil {
		return apiUnavailable()
	}
	services := make([]serviceResponse, 0)
	for _, s := range candidates {
		target := s.access()
		if err := h.gate.loadDelegation(ctx, tx, identity, &target); err != nil {
			return apiUnavailable()
		}
		if h.gate.authorization.allows(identity, serviceRead, target) {
			services = append(services, s.response())
		}
	}
	if err := tx.Commit(); err != nil {
		return apiUnavailable()
	}
	writeAPIJSON(w, http.StatusOK, struct {
		Services []serviceResponse `json:"services"`
	}{services})
	return nil
}

func (h *Handler) getHTTPService(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, name string) *apiProblem {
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
	s, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return apiNotFound()
	}
	if err != nil {
		return apiUnavailable()
	}
	target := s.access()
	if err := h.gate.loadDelegation(ctx, tx, identity, &target); err != nil {
		return apiUnavailable()
	}
	if (s.source == "" && s.template == "") || !h.gate.authorization.allows(identity, serviceRead, target) {
		return apiNotFound()
	}
	if err := tx.Commit(); err != nil {
		return apiUnavailable()
	}
	w.Header().Set("ETag", revisionETag(s.revision))
	writeAPIJSON(w, http.StatusOK, s.response())
	return nil
}

func (h *Handler) writeHTTPService(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, name string) *apiProblem {
	condition, problem := requestedRevision(r.Header)
	if problem != nil {
		return problem
	}
	var input upstreamTarget
	var settings sharedServiceSettings
	var shared bool
	action := "delete"
	if r.Method == http.MethodPut {
		action = "put"
		body, problem := readJSONObject(w, r)
		if problem != nil {
			return problem
		}
		shared = body["mode"] == "shared"
		if shared {
			settings, problem = sharedServiceInput(body)
		} else {
			input, problem = serviceInput(body)
		}
		if problem != nil {
			return problem
		}
	} else if r.ContentLength != 0 {
		return invalidInput("DELETE does not accept a request body")
	}

	store := h.gate.store.Load()
	config := h.gate.HTTPRegistration
	if store == nil || config == nil || !store.httpMu.TryLock() {
		return apiUnavailable()
	}
	defer store.httpMu.Unlock()
	client := adminHTTPClient(h.gate.AdminSocket)
	view, err := readManagedHTTP(r.Context(), client, config.Listener, h.gate.ManagedAnchor)
	if errors.Is(err, errManagedConflict) {
		return managedConflict()
	}
	if err != nil {
		return apiUnavailable()
	}
	if action == "delete" {
		if err := store.db.QueryRowContext(r.Context(), "SELECT EXISTS (SELECT 1 FROM shared_http_services WHERE name = ?)", name).Scan(&shared); err != nil {
			return apiUnavailable()
		}
	}
	var change preparedHTTPChange
	if shared {
		change, problem = h.gate.prepareSharedHTTPService(r.Context(), identity, store, view, name, action, condition, settings)
	} else {
		change, problem = h.prepareHTTPChange(r, identity, store, view, name, action, condition, input)
	}
	if problem != nil {
		return problem
	}
	svc := change.service
	if change.noop {
		w.Header().Set("ETag", revisionETag(svc.revision))
		writeAPIJSON(w, http.StatusOK, svc.response())
		return nil
	}

	applied, problem := h.gate.applyHTTPChange(r.Context(), store, client, view, change)
	if problem != nil {
		return problem
	}
	if !applied {
		return writePending(w, svc)
	}
	if svc.deleting {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	svc.status = "applied"
	w.Header().Set("ETag", revisionETag(svc.revision))
	status := http.StatusOK
	if change.created {
		status = http.StatusCreated
		w.Header().Set("Location", "/api/v1/services/"+name)
	}
	writeAPIJSON(w, status, svc.response())
	return nil
}

func (g *Gate) applyHTTPChange(ctx context.Context, store *desiredStore, client *http.Client, view *managedHTTPView, change preparedHTTPChange) (bool, *apiProblem) {
	// The SQL transaction commits before this PATCH, which can reload Caddy
	// and stop the current Gate while the operation is still in flight.
	if g.store.Load() != store {
		return false, nil
	}
	if view.activeHash != change.desired {
		status, err := view.apply(ctx, client, change.routes)
		if err != nil || status == http.StatusPreconditionFailed {
			return false, nil
		}
		if status < 200 || status >= 300 {
			ack, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := g.confirmHTTPChange(ack, store, change.service, "failed"); err != nil {
				return false, nil
			}
			return false, apiUnavailable()
		}
	}
	ack, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return g.confirmHTTPChange(ack, store, change.service, "applied") == nil, nil
}

func writePending(w http.ResponseWriter, svc httpService) *apiProblem {
	w.Header().Set("ETag", revisionETag(svc.revision))
	writeAPIJSON(w, http.StatusAccepted, svc.response())
	return nil
}
