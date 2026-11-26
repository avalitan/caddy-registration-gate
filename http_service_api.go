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
	rows, err := store.db.QueryContext(r.Context(), httpServiceSelect+` WHERE r.name IS NOT NULL ORDER BY s.name`)
	if err != nil {
		return apiUnavailable()
	}
	defer rows.Close()
	services := make([]serviceResponse, 0)
	for rows.Next() {
		s, err := readHTTPService(rows)
		if err != nil {
			return apiUnavailable()
		}
		if h.gate.authorization.allows(identity, serviceRead, s.access()) {
			services = append(services, s.response())
		}
	}
	if rows.Err() != nil {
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
	s, err := readHTTPService(store.db.QueryRowContext(r.Context(), httpServiceSelect+" WHERE s.name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return apiNotFound()
	}
	if err != nil {
		return apiUnavailable()
	}
	if s.source == "" || !h.gate.authorization.allows(identity, serviceRead, s.access()) {
		return apiNotFound()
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
	action := "delete"
	if r.Method == http.MethodPut {
		action = "put"
		body, problem := readJSONObject(w, r)
		if problem != nil {
			return problem
		}
		input, problem = serviceInput(body)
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
	change, problem := h.prepareHTTPChange(r, identity, store, view, name, action, condition, input)
	if problem != nil {
		return problem
	}
	svc := change.service
	if change.noop {
		w.Header().Set("ETag", revisionETag(svc.revision))
		writeAPIJSON(w, http.StatusOK, svc.response())
		return nil
	}

	// A Caddy reload starts a new Gate and stops this instance. The SQL
	// transaction must be committed before contacting the Admin API.
	if h.gate.store.Load() != store {
		return writePending(w, svc)
	}
	if view.activeHash != change.desired {
		status, err := view.apply(r.Context(), client, change.routes)
		if err != nil {
			return writePending(w, svc)
		}
		if status < 200 || status >= 300 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := h.gate.confirmHTTPChange(ctx, store, svc, "failed"); err != nil {
				return writePending(w, svc)
			}
			return apiUnavailable()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.gate.confirmHTTPChange(ctx, store, svc, "applied"); err != nil {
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
		w.Header().Set("Location", "/api/v1/services/"+svc.name)
	}
	writeAPIJSON(w, status, svc.response())
	return nil
}

func writePending(w http.ResponseWriter, svc httpService) *apiProblem {
	w.Header().Set("ETag", revisionETag(svc.revision))
	writeAPIJSON(w, http.StatusAccepted, svc.response())
	return nil
}
