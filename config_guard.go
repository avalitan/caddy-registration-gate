package registrationgate

import (
	"database/sql"
	"errors"
	"net/http"
	"net/netip"
	"slices"

	"github.com/avalitan/caddy-config-guard/routeguard"
	"github.com/caddyserver/caddy/v2"
)

func hasCaddyHTTPHandler(name string) bool {
	_, err := caddy.GetModule("http.handlers." + name)
	return err == nil
}

func managedHTTPRoute(id, host string, handlers []any) map[string]any {
	return map[string]any{
		"@id": id, "match": []any{map[string]any{"host": []any{host}}},
		"handle": handlers, "terminal": true,
	}
}

func (g *Gate) validateManagedHTTPRoutes(routes []any, routeHosts map[string]string, view *managedHTTPView, advanced bool) error {
	policy := g.upstreamPolicy
	return routeguard.Validate(routes, routeguard.Scope{
		RouteHosts: routeHosts, ReservedIDs: view.otherIDs, Advanced: advanced,
		HasHandler: hasCaddyHTTPHandler,
		AllowDial: func(address netip.AddrPort) bool {
			return policy.allowsIP(address.Addr()) && policy.allowsPort(address.Port())
		},
		AllowUnix:     func(path string) bool { return policy.discovery.unix[path] && protectedUnixSocket(path) },
		AllowProtocol: func(protocol string) bool { return slices.Contains(policy.protocols, protocol) },
		AllowTLSName: func(name string) bool {
			if ip, err := netip.ParseAddr(name); err == nil {
				return policy.allowsIP(ip)
			}
			return canonicalHostname(name) == name && policy.allowsHostname(name)
		},
	}, g.ConfigGuard)
}

func (h *Handler) validateAdvancedHTTP(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, name string, raw any) *apiProblem {
	settings, ok := raw.(map[string]any)
	handlers, valid := settings["handlers"].([]any)
	if !ok || !valid || len(settings) != 1 || len(handlers) == 0 {
		return invalidInput("advanced settings require a nonempty handlers array")
	}
	condition, problem := requestedRevision(r.Header)
	if problem != nil {
		return problem
	}
	g := h.gate
	store := g.store.Load()
	if store == nil || g.HTTPRegistration == nil {
		return apiUnavailable()
	}
	ctx := r.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return apiUnavailable()
	}
	defer tx.Rollback()
	if problem := g.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return problem
	}
	s, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", name))
	target := resourceAccess{name: name, route: httpRoute, listener: g.HTTPRegistration.Listener}
	action, operation := serviceCreate, "create"
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return apiUnavailable()
	default:
		target, action, operation = s.access(), serviceManage, "replace"
		if !g.authorization.allows(identity, serviceRead, target) {
			return apiNotFound()
		}
		if s.kind != "http" || s.mode != "independent" || s.deleting {
			return &apiProblem{http.StatusUnprocessableEntity, "unsupported", "advanced validation requires independent HTTP"}
		}
	}
	target.advanced = true
	if !g.authorization.allows(identity, action, target) {
		return apiDenied()
	}
	if !condition.matches(s.revision) {
		return revisionFailed()
	}
	if err := tx.Commit(); err != nil {
		return apiUnavailable()
	}

	view, err := g.readManagedHTTP(ctx, adminHTTPClient(g.AdminSocket))
	if errors.Is(err, errManagedConflict) {
		return managedConflict()
	}
	if err != nil || g.store.Load() != store {
		return apiUnavailable()
	}
	id, host := serviceRouteNames(g.Namespace, name, g.HTTPRegistration.Domain)
	if canonicalHostname(host) != host || view.conflicts(id, host) {
		return managedConflict()
	}
	if err := g.validateManagedHTTPRoutes([]any{managedHTTPRoute(id, host, handlers)}, map[string]string{id: host}, view, true); err != nil {
		return &apiProblem{http.StatusUnprocessableEntity, "config_validation_failed", "advanced handlers failed configuration validation"}
	}
	if s.revision != 0 {
		w.Header().Set("ETag", revisionETag(s.revision))
	}
	writeAPIJSON(w, http.StatusOK, struct {
		Name      string `json:"name"`
		Operation string `json:"operation"`
		Status    string `json:"status"`
		Revision  int64  `json:"revision,omitempty"`
	}{name, operation, "validated", s.revision})
	return nil
}
