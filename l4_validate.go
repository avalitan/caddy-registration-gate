package registrationgate

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
)

func (h *Handler) validateL4(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, name string, body map[string]any) *apiProblem {
	g := h.gate
	if g.L4Registration == nil {
		return &apiProblem{http.StatusUnprocessableEntity, "unsupported", "TCP routing is disabled"}
	}
	input, settings, shared, problem := registrationInput(body)
	if problem != nil {
		return problem
	}
	condition, problem := requestedRevision(r.Header)
	if problem != nil {
		return problem
	}
	store := g.store.Load()
	if store == nil || !store.httpMu.TryLock() {
		return apiUnavailable()
	}
	defer store.httpMu.Unlock()
	ctx := r.Context()
	view, err := g.readManagedHTTP(ctx, adminHTTPClient(g.AdminSocket))
	if errors.Is(err, errManagedConflict) {
		return managedConflict()
	}
	if err != nil {
		return apiUnavailable()
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return apiUnavailable()
	}
	defer tx.Rollback()
	if problem := g.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return problem
	}
	operation, mode, route := "create", "independent", input.route
	if shared {
		mode, route = "shared", settings.route
	}
	current, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", name))
	switch {
	case err == nil:
		operation = "replace"
		target := current.access()
		if err := g.loadDelegation(ctx, tx, identity, &target); err != nil {
			return apiUnavailable()
		}
		if !g.authorization.allows(identity, serviceRead, target) {
			return apiNotFound()
		}
		if !g.authorization.allows(identity, serviceManage, target) {
			return apiDenied()
		}
	case !errors.Is(err, sql.ErrNoRows):
		return apiUnavailable()
	}
	proposed, problem := g.serviceCandidate(view, identity, name, mode, route)
	if problem != nil {
		return problem
	}
	if operation == "replace" {
		if !current.sameAssignment(proposed) {
			return immutableAssignment()
		}
	} else {
		target := proposed.access()
		target.serviceOwner = ""
		if !g.authorization.allows(identity, serviceCreate, target) {
			return apiDenied()
		}
	}
	if !condition.matches(current.revision) {
		return revisionFailed()
	}
	candidate := normalizedHTTPRegistration{
		Name: name, Owner: identity.principalID, Listener: proposed.listener, Hostname: proposed.hostname,
		L4Protocol: proposed.l4Protocol, L4Domain: proposed.l4Domain,
	}
	if shared {
		candidate.Mode, candidate.Template, candidate.EmptyPolicy = mode, settings.template, settings.emptyPolicy
		if operation == "replace" {
			candidate.Backends, err = readSharedBackends(ctx, tx, name)
			if err != nil {
				return apiUnavailable()
			}
		}
	} else {
		if proposed.l4Protocol == "ssh" && !g.sshTargetAllowed(name, input) {
			return apiDenied()
		}
		upstream, err := g.resolveRegistrationUpstream(r, identity, name, "", input)
		if errors.Is(err, errUpstreamResolution) {
			return apiUnavailable()
		}
		if err != nil || proposed.setUpstream(input, upstream) != nil {
			return apiDenied()
		}
		candidate.Source, candidate.Host, candidate.Port, candidate.Protocol = proposed.source, proposed.host, proposed.port, proposed.protocol
		candidate.Dials, candidate.Binding = json.RawMessage(proposed.dials), proposed.binding
	}
	currentRoutes, err := readNormalizedRegistrations(ctx, tx)
	if err != nil {
		return apiUnavailable()
	}
	routes := []normalizedHTTPRegistration{candidate}
	for _, item := range currentRoutes {
		if item.L4Protocol != "" && item.Name != name {
			routes = append(routes, item)
		}
	}
	if _, err := g.renderL4Registrations(routes, view.l4); err != nil {
		if errors.Is(err, errManagedConflict) {
			return managedConflict()
		}
		if errors.Is(err, errForbidden) {
			return apiDenied()
		}
		return apiUnavailable()
	}
	if current.revision != 0 {
		w.Header().Set("ETag", revisionETag(current.revision))
	}
	writeAPIJSON(w, http.StatusOK, map[string]string{"name": name, "operation": operation, "status": "validated"})
	return nil
}
