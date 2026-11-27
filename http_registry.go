package registrationgate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig"
)

type httpService struct {
	name, owner, kind, mode, listener, hostname string
	revision                                    int64
	source, host, protocol, dials, status       string
	port                                        int
	deleting                                    bool
}

const httpServiceSelect = `SELECT s.name, s.owner_principal_id, s.service_type, s.mode, s.listener_name,
	COALESCE(s.hostname, ''), s.revision, COALESCE(r.source, ''), COALESCE(r.host, ''),
	COALESCE(r.protocol, ''), COALESCE(r.dials, ''), COALESCE(o.status, ''), COALESCE(r.port, 0), COALESCE(r.deleting, 0)
	FROM services s LEFT JOIN http_registrations r ON r.name = s.name
	LEFT JOIN http_operations o ON o.id = s.revision AND o.name = s.name`

type rowScanner interface{ Scan(...any) error }

func readHTTPService(row rowScanner) (httpService, error) {
	var s httpService
	err := row.Scan(&s.name, &s.owner, &s.kind, &s.mode, &s.listener, &s.hostname, &s.revision,
		&s.source, &s.host, &s.protocol, &s.dials, &s.status, &s.port, &s.deleting)
	return s, err
}

func (s httpService) access() resourceAccess {
	route := httpRoute
	if s.kind == "tcp" {
		route = string(l4TCP)
	}
	return resourceAccess{name: s.name, serviceOwner: s.owner, shared: s.mode == "shared", route: route, listener: s.listener}
}

type serviceResponse struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Revision int64  `json:"revision"`
	Status   string `json:"status"`
	Deleting bool   `json:"deleting,omitempty"`
	Upstream struct {
		Source   string `json:"source"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
	} `json:"upstream"`
}

func (s httpService) response() serviceResponse {
	result := serviceResponse{Name: s.name, Hostname: s.hostname, Revision: s.revision, Status: s.status, Deleting: s.deleting}
	result.Upstream.Source, result.Upstream.Host, result.Upstream.Port, result.Upstream.Protocol = s.source, s.host, s.port, s.protocol
	return result
}

type httpOperation struct {
	id, previous                          int64
	name, action, before, desired, status string
}

func lastHTTPOperation(ctx context.Context, query registryQuery) (httpOperation, error) {
	var op httpOperation
	err := query.QueryRowContext(ctx, `SELECT id, previous_revision, name, action, prior_hash, desired_hash, status
		FROM http_operations ORDER BY id DESC LIMIT 1`).Scan(&op.id, &op.previous, &op.name, &op.action, &op.before, &op.desired, &op.status)
	if errors.Is(err, sql.ErrNoRows) {
		return op, nil
	}
	return op, err
}

func (g *Gate) renderHTTPRoutes(ctx context.Context, tx *sql.Tx, view *managedHTTPView) ([]any, []normalizedHTTPRegistration, error) {
	rows, err := tx.QueryContext(ctx, httpServiceSelect+` WHERE r.name IS NOT NULL AND r.deleting = 0 ORDER BY s.name`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	routes := make([]any, 0)
	input := make([]normalizedHTTPRegistration, 0)
	hostnames := make(map[string]bool)
	for rows.Next() {
		s, err := readHTTPService(rows)
		if err != nil {
			return nil, nil, err
		}
		route, err := g.renderHTTPRoute(s, view)
		if err != nil {
			return nil, nil, err
		}
		if hostnames[s.hostname] {
			return nil, nil, errManagedConflict
		}
		hostnames[s.hostname] = true
		routes = append(routes, route)
		input = append(input, normalizedHTTPRegistration{
			Name: s.name, Owner: s.owner, Listener: s.listener, Hostname: s.hostname, Revision: s.revision,
			Source: s.source, Host: s.host, Port: s.port, Protocol: s.protocol, Dials: json.RawMessage(s.dials),
		})
	}
	return routes, input, rows.Err()
}

func (g *Gate) renderHTTPRoute(s httpService, view *managedHTTPView) (any, error) {
	id, host := serviceRouteNames(g.Namespace, s.name, g.HTTPRegistration.Domain)
	if s.hostname != host || s.listener != g.HTTPRegistration.Listener || s.kind != "http" || s.mode != "independent" ||
		!configName.MatchString(s.name) || canonicalHostname(host) != host || view.conflicts(id, host) {
		return nil, errManagedConflict
	}
	upstream, err := g.upstreamPolicy.pinnedHTTPUpstream(s)
	if err != nil {
		return nil, err
	}
	var handler map[string]any
	raw := caddyconfig.JSONModuleObject(upstream.proxyHandler(), "handler", "reverse_proxy", nil)
	if err := json.Unmarshal(raw, &handler); err != nil {
		return nil, err
	}
	return map[string]any{
		"@id": id, "match": []any{map[string]any{"host": []any{host}}},
		"handle": []any{handler}, "terminal": true,
	}, nil
}

func (p upstreamPolicy) pinnedHTTPUpstream(s httpService) (resolvedUpstream, error) {
	upstream := resolvedUpstream{host: s.host, protocol: s.protocol}
	if s.port < 1 || s.port > 65535 || !p.allowsPort(uint16(s.port)) ||
		!slices.Contains(p.protocols, s.protocol) || (s.source == "peer" && !p.allowDirectPeer) {
		return upstream, errForbidden
	}
	host, hostErr := netip.ParseAddr(s.host)
	if hostErr == nil {
		if host.Zone() != "" || !p.allowsIP(host) {
			return upstream, errForbidden
		}
	} else if s.source != "explicit" || canonicalHostname(s.host) != s.host || !p.allowsHostname(s.host) {
		return upstream, errForbidden
	}
	if err := json.Unmarshal([]byte(s.dials), &upstream.dials); err != nil || len(upstream.dials) == 0 {
		return upstream, fmt.Errorf("invalid stored dial addresses")
	}
	for _, dial := range upstream.dials {
		if int(dial.Port()) != s.port || !p.allowsIP(dial.Addr()) {
			return upstream, errForbidden
		}
		if hostErr == nil && dial.Addr() != host {
			return upstream, errForbidden
		}
	}
	return upstream, nil
}

func (s *httpService) setUpstream(target upstreamTarget, upstream resolvedUpstream) error {
	s.source = "explicit"
	if target.host == "" {
		s.source = "peer"
	}
	s.host, s.port, s.protocol = upstream.host, target.port, upstream.protocol
	encoded, err := json.Marshal(upstream.dials)
	s.dials = string(encoded)
	return err
}

func (s httpService) sameTarget(other httpService) bool {
	return s.hostname == other.hostname && s.listener == other.listener && s.source == other.source &&
		s.host == other.host && s.port == other.port && s.protocol == other.protocol && s.dials == other.dials
}

func (s httpService) save(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO services (name, owner_principal_id, service_type, mode, listener_name, hostname, revision)
		VALUES (?, ?, 'http', 'independent', ?, ?, ?) ON CONFLICT(name) DO UPDATE SET
		listener_name = excluded.listener_name, hostname = excluded.hostname, revision = excluded.revision`,
		s.name, s.owner, s.listener, s.hostname, s.revision); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO http_registrations (name, source, host, port, protocol, dials, deleting)
		VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET source = excluded.source, host = excluded.host,
		port = excluded.port, protocol = excluded.protocol, dials = excluded.dials, deleting = excluded.deleting`,
		s.name, s.source, s.host, s.port, s.protocol, s.dials, s.deleting)
	return err
}

func (g *Gate) confirmHTTPChange(ctx context.Context, store *desiredStore, svc httpService, status string) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE http_operations SET status = ? WHERE id = ?", status, svc.revision); err != nil {
		return err
	}
	if svc.deleting && status == "applied" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM services WHERE name = ? AND revision = ?", svc.name, svc.revision); err != nil {
			return err
		}
	}
	if err := pruneSnapshots(ctx, tx, g.snapshotRetention()); err != nil {
		return err
	}
	return tx.Commit()
}

type preparedHTTPChange struct {
	service httpService
	routes  []any
	desired string
	created bool
	noop    bool
}

func (h *Handler) prepareHTTPChange(r *http.Request, identity authenticatedIdentity, store *desiredStore, view *managedHTTPView,
	name, action string, condition revisionCondition, input upstreamTarget) (preparedHTTPChange, *apiProblem) {
	var prepared preparedHTTPChange
	ctx := r.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return prepared, apiUnavailable()
	}
	defer tx.Rollback()
	key := credentialKey{domain: identity.trustDomain, spki: sha256.Sum256(identity.certificate.RawSubjectPublicKeyInfo)}
	principal, err := activePrincipal(ctx, tx, key)
	if errors.Is(err, errUnauthenticated) || err == nil && principal != identity.principalID {
		return prepared, apiDenied()
	}
	if err != nil || h.gate.store.Load() != store {
		return prepared, apiUnavailable()
	}

	previous, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", name))
	policy := h.gate.authorization
	create := errors.Is(err, sql.ErrNoRows)
	if create {
		if action == "delete" {
			return prepared, apiNotFound()
		}
		if !policy.allows(identity, serviceCreate, resourceAccess{name: name, route: httpRoute}) {
			return prepared, apiDenied()
		}
	} else {
		if err != nil {
			return prepared, apiUnavailable()
		}
		if !policy.allows(identity, serviceRead, previous.access()) {
			return prepared, apiNotFound()
		}
		if !policy.allows(identity, serviceManage, previous.access()) {
			return prepared, apiDenied()
		}
		if previous.source == "" || previous.kind != "http" || previous.mode != "independent" {
			return prepared, &apiProblem{http.StatusUnprocessableEntity, "unsupported", "only independent HTTP registrations are supported here"}
		}
	}

	candidate := previous
	if action == "put" {
		if create {
			candidate = httpService{name: name, owner: principal}
		}
		candidate.listener = h.gate.HTTPRegistration.Listener
		id, hostname := serviceRouteNames(h.gate.Namespace, name, h.gate.HTTPRegistration.Domain)
		if canonicalHostname(hostname) != hostname || view.conflicts(id, hostname) {
			return prepared, managedConflict()
		}
		candidate.hostname = hostname
		upstream, err := h.gate.upstreamPolicy.resolve(ctx, input, systemUpstreamResolver)
		if err != nil {
			if errors.Is(err, errUpstreamResolution) {
				return prepared, apiUnavailable()
			}
			return prepared, apiDenied()
		}
		if err := candidate.setUpstream(input, upstream); err != nil {
			return prepared, apiUnavailable()
		}
	}
	candidate.deleting = action == "delete"
	prepared = preparedHTTPChange{service: candidate, created: create}
	op, err := lastHTTPOperation(ctx, tx)
	if err != nil {
		return prepared, apiUnavailable()
	}
	if op.id != 0 && op.status != "applied" {
		if op.name != name || op.action != action || previous.revision != op.id || !candidate.sameTarget(previous) {
			return prepared, &apiProblem{http.StatusConflict, "pending_change", "retry the unresolved registration change before applying another"}
		}
		if !condition.matches(op.previous) && !condition.matches(op.id) {
			return prepared, revisionFailed()
		}
		if view.activeHash != op.before && view.activeHash != op.desired {
			return prepared, managedConflict()
		}
		prepared.created = op.previous == 0
	} else {
		expected := op.desired
		if op.id == 0 {
			expected, _ = managedRoutesHash([]any{})
		}
		if view.activeHash != expected {
			return prepared, managedConflict()
		}
		if !condition.matches(previous.revision) {
			return prepared, revisionFailed()
		}
		if !create && action == "put" && candidate.sameTarget(previous) {
			if previous.status != "applied" {
				return prepared, apiUnavailable()
			}
			prepared.noop = true
			return prepared, nil
		}
		if !create && condition.match == 0 {
			return prepared, revisionFailed()
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO http_operations (name, action, previous_revision, prior_hash, desired_hash, status, created_at)
			VALUES (?, ?, ?, ?, '', 'pending', ?)`, name, action, previous.revision, view.activeHash, time.Now().Unix())
		if err != nil {
			return prepared, apiUnavailable()
		}
		id, err := result.LastInsertId()
		if err != nil {
			return prepared, apiUnavailable()
		}
		op = httpOperation{id: id}
		prepared.service.revision, prepared.service.status = op.id, "pending"
		if err := prepared.service.save(ctx, tx); err != nil {
			return prepared, apiUnavailable()
		}
	}
	var normalized []normalizedHTTPRegistration
	prepared.routes, normalized, err = h.gate.renderHTTPRoutes(ctx, tx, view)
	if errors.Is(err, errManagedConflict) {
		return prepared, managedConflict()
	}
	if errors.Is(err, errForbidden) {
		return prepared, apiDenied()
	}
	if err != nil {
		return prepared, apiUnavailable()
	}
	prepared.desired, err = managedRoutesHash(prepared.routes)
	if err != nil {
		return prepared, apiUnavailable()
	}
	if op.desired != "" && op.desired != prepared.desired {
		return prepared, managedConflict()
	}
	if _, err := tx.ExecContext(ctx, "UPDATE http_operations SET desired_hash = ?, status = 'pending' WHERE id = ?", prepared.desired, op.id); err != nil {
		return prepared, apiUnavailable()
	}
	if err := saveHTTPSnapshot(ctx, tx, op.id, normalized, prepared.routes, prepared.desired); err != nil {
		return prepared, apiUnavailable()
	}
	if err := pruneSnapshots(ctx, tx, h.gate.snapshotRetention()); err != nil {
		return prepared, apiUnavailable()
	}
	if err := tx.Commit(); err != nil {
		return prepared, apiUnavailable()
	}
	prepared.service.status = "pending"
	return prepared, nil
}

func revisionFailed() *apiProblem {
	return &apiProblem{http.StatusPreconditionFailed, "precondition_failed", "the current service revision is required or the precondition failed"}
}

func managedConflict() *apiProblem {
	return &apiProblem{http.StatusConflict, "config_conflict", "proposed routes conflict with the managed Caddy configuration"}
}
