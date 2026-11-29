package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"time"
)

const listenerPath = "/api/v1/listeners/"

func (h *Handler) serveListener(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, name string) *apiProblem {
	if !configName.MatchString(name) || h.gate.listenerPolicy == nil {
		return apiNotFound()
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPut && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, PUT, DELETE")
		return &apiProblem{http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed"}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return invalidInput("this endpoint does not accept query parameters")
	}
	if r.Method == http.MethodGet {
		return h.getListener(w, r, identity, name)
	}
	if !h.allowAPIMutation(w) {
		return rateLimitProblem()
	}
	if problem := h.beginRequestAudit(r); problem != nil {
		return problem
	}
	if !h.gate.authorization.permits(identity, listenerCreate, name) {
		return apiDenied()
	}
	condition, problem := requestedRevision(r.Header)
	if problem != nil {
		return problem
	}
	if r.Method == http.MethodDelete {
		if r.ContentLength != 0 {
			return invalidInput("DELETE does not accept a request body")
		}
		if problem := h.releaseListener(r.Context(), identity, name, condition); problem != nil {
			return problem
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	object, problem := readJSONObject(w, r)
	if problem != nil {
		return problem
	}
	value, _ := object["bind"].(string)
	bind, valid := listenerBind(value)
	protocol, _ := object["protocol"].(string)
	if len(object) != 2 || !valid || (protocol != "tcp" && protocol != "tls" && protocol != "ssh") {
		return invalidInput("listener reservation requires a numeric bind and a supported protocol")
	}
	if !h.gate.authorization.permits(identity, listenerAssign, name) ||
		!h.gate.listenerPolicy.allowsDynamic(bind, protocol, identity.trustDomain) {
		return apiDenied()
	}
	root, _, err := readAdminConfig(r.Context(), adminHTTPClient(h.gate.AdminSocket))
	if err != nil {
		return apiUnavailable()
	}
	liveConflict, err := liveListenerOverlap(root, bind)
	if err != nil {
		return apiUnavailable()
	}
	entry, status, problem := h.reserveListener(r.Context(), identity, name, bind, protocol, condition, liveConflict)
	if problem != nil {
		return problem
	}
	writeListener(w, status, entry)
	return nil
}

func (h *Handler) getListener(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, name string) *apiProblem {
	if !h.gate.authorization.permits(identity, listenerAssign, name) {
		return apiNotFound()
	}
	store := h.gate.store.Load()
	if store == nil {
		return apiUnavailable()
	}
	store.listenerMu.Lock()
	defer store.listenerMu.Unlock()
	if store.activeListeners != h.gate.listenerPolicy {
		return apiUnavailable()
	}
	entry, err := scanListener(store.db.QueryRowContext(r.Context(), "SELECT "+listenerColumns+" FROM listeners WHERE name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return apiNotFound()
	}
	if err != nil {
		return apiUnavailable()
	}
	if !slices.Contains(entry.domains, identity.trustDomain) || (entry.Dynamic && entry.owner != identity.principalID) {
		return apiNotFound()
	}
	writeListener(w, http.StatusOK, entry)
	return nil
}

func writeListener(w http.ResponseWriter, status int, entry listenerResource) {
	if entry.Dynamic {
		w.Header().Set("ETag", revisionETag(entry.Revision))
	}
	writeAPIJSON(w, status, entry)
}

func listenerConflict() *apiProblem {
	return &apiProblem{http.StatusConflict, "listener_conflict", "listener name or bind conflicts with a reservation or active listener"}
}

func (h *Handler) reserveListener(ctx context.Context, identity authenticatedIdentity, name string, bind netip.AddrPort,
	protocol string, condition revisionCondition, liveConflict bool) (listenerResource, int, *apiProblem) {
	var entry listenerResource
	store := h.gate.store.Load()
	if store == nil {
		return entry, 0, apiUnavailable()
	}
	store.httpMu.Lock()
	defer store.httpMu.Unlock()
	store.listenerMu.Lock()
	defer store.listenerMu.Unlock()
	tx, problem := h.beginListenerWrite(ctx, store, identity)
	if problem != nil {
		return entry, 0, problem
	}
	defer tx.Rollback()
	entry, err := scanListener(tx.QueryRowContext(ctx, "SELECT "+listenerColumns+" FROM listeners WHERE name = ?", name))
	switch {
	case err == nil:
		if !entry.Dynamic || entry.owner != identity.principalID || !slices.Contains(entry.domains, identity.trustDomain) {
			return entry, 0, listenerConflict()
		}
		if !condition.matches(entry.Revision) {
			return entry, 0, revisionFailed()
		}
		if entry.Bind == bind.String() && entry.Protocols[0] == protocol {
			return entry, http.StatusOK, nil
		}
		return entry, 0, listenerConflict()
	case !errors.Is(err, sql.ErrNoRows):
		return entry, 0, apiUnavailable()
	case !condition.matches(0):
		return entry, 0, revisionFailed()
	}
	overlap, err := reservedListenerOverlap(ctx, tx, bind)
	if err != nil {
		return entry, 0, apiUnavailable()
	}
	if liveConflict || overlap {
		return entry, 0, listenerConflict()
	}
	entry = listenerResource{Name: name, Bind: bind.String(), Protocols: []string{protocol}, Dynamic: true,
		owner: identity.principalID, domains: []string{identity.trustDomain}}
	if err := saveListener(ctx, tx, &entry); err != nil {
		return entry, 0, apiUnavailable()
	}
	if err := commitListenerChange(ctx, tx, entry.Revision, http.StatusCreated); err != nil {
		return entry, 0, apiUnavailable()
	}
	return entry, http.StatusCreated, nil
}

func (h *Handler) releaseListener(ctx context.Context, identity authenticatedIdentity, name string, condition revisionCondition) *apiProblem {
	store := h.gate.store.Load()
	if store == nil {
		return apiUnavailable()
	}
	store.httpMu.Lock()
	defer store.httpMu.Unlock()
	store.listenerMu.Lock()
	defer store.listenerMu.Unlock()
	tx, problem := h.beginListenerWrite(ctx, store, identity)
	if problem != nil {
		return problem
	}
	defer tx.Rollback()
	entry, err := scanListener(tx.QueryRowContext(ctx, "SELECT "+listenerColumns+" FROM listeners WHERE name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return apiNotFound()
	}
	if err != nil {
		return apiUnavailable()
	}
	if !entry.Dynamic || entry.owner != identity.principalID || !slices.Contains(entry.domains, identity.trustDomain) {
		return apiNotFound()
	}
	if condition.match == 0 || !condition.matches(entry.Revision) {
		return revisionFailed()
	}
	used, err := listenerInUse(ctx, tx, name)
	if err != nil {
		return apiUnavailable()
	}
	if used {
		return listenerConflict()
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM listeners WHERE id = ?", entry.Revision); err != nil {
		return apiUnavailable()
	}
	if err := commitListenerChange(ctx, tx, entry.Revision, http.StatusNoContent); err != nil {
		return apiUnavailable()
	}
	return nil
}

func (h *Handler) beginListenerWrite(ctx context.Context, store *desiredStore, identity authenticatedIdentity) (*sql.Tx, *apiProblem) {
	if store.activeListeners != h.gate.listenerPolicy {
		return nil, apiUnavailable()
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, apiUnavailable()
	}
	if problem := h.gate.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		tx.Rollback()
		return nil, problem
	}
	return tx, nil
}

func commitListenerChange(ctx context.Context, tx *sql.Tx, revision int64, status int) error {
	event := requestAudit(ctx)
	if event != nil {
		completed := *event
		completed.Revision, completed.HTTPStatus, completed.Outcome = revision, status, "completed"
		if err := insertAudit(ctx, tx, time.Now(), completed); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if event != nil {
		event.Revision, event.recorded = revision, true
	}
	return nil
}
