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
	name, owner, kind, mode, listener, hostname            string
	revision                                               int64
	source, host, protocol, dials, status                  string
	port                                                   int
	deleting, deleteWhenEmpty                              bool
	template, emptyPolicy                                  string
	managementDenied, routingDisabled, contributionsPaused bool
	binding, backend                                       string
	l4Protocol, l4Domain                                   string
}

const httpServiceSelect = `SELECT s.name, s.owner_principal_id, s.service_type, s.mode, s.listener_name,
	COALESCE(s.hostname, ''), s.revision, COALESCE(r.source, ''), COALESCE(r.host, ''),
	COALESCE(r.protocol, ''), COALESCE(r.dials, ''), COALESCE(r.binding, ''), COALESCE(o.status, ''), COALESCE(r.port, 0),
	COALESCE(r.deleting, sh.deleting, 0), COALESCE(sh.template, ''), s.empty_policy, COALESCE(sh.delete_when_empty, 0), (s.management_denied OR s.principal_suspended), (s.routing_disabled OR s.principal_suspended), s.contributions_paused, CASE WHEN s.ssh_gateway THEN 'ssh' ELSE s.l4_protocol END, s.l4_domain
	FROM services s LEFT JOIN http_registrations r ON r.name = s.name
	LEFT JOIN shared_http_services sh ON sh.name = s.name
	LEFT JOIN http_operations o ON o.id = s.revision AND (o.name = s.name OR o.name = '')`

type rowScanner interface{ Scan(...any) error }

func readHTTPService(row rowScanner) (httpService, error) {
	var s httpService
	err := row.Scan(&s.name, &s.owner, &s.kind, &s.mode, &s.listener, &s.hostname, &s.revision,
		&s.source, &s.host, &s.protocol, &s.dials, &s.binding, &s.status, &s.port, &s.deleting, &s.template, &s.emptyPolicy, &s.deleteWhenEmpty, &s.managementDenied, &s.routingDisabled, &s.contributionsPaused, &s.l4Protocol, &s.l4Domain)
	return s, err
}

func (s httpService) access() resourceAccess {
	route := httpRoute
	if s.kind == "tcp" {
		route = string(l4Permission(s.l4Protocol))
	}
	return resourceAccess{name: s.name, serviceOwner: s.owner, shared: s.mode == "shared", route: route, listener: s.listener, managementDenied: s.managementDenied, contributionsPaused: s.contributionsPaused}
}

type serviceResponse struct {
	Name                string            `json:"name"`
	Hostname            string            `json:"hostname"`
	Revision            int64             `json:"revision"`
	Status              string            `json:"status"`
	Deleting            bool              `json:"deleting,omitempty"`
	ManagementDenied    bool              `json:"management_denied,omitempty"`
	ContributionsPaused bool              `json:"contributions_paused,omitempty"`
	RoutingDisabled     bool              `json:"routing_disabled,omitempty"`
	Mode                string            `json:"mode,omitempty"`
	Template            string            `json:"template,omitempty"`
	EmptyPolicy         string            `json:"empty_policy,omitempty"`
	Upstream            *upstreamResponse `json:"upstream,omitempty"`
	Type                string            `json:"type,omitempty"`
	Listener            string            `json:"listener,omitempty"`
	Transport           string            `json:"transport,omitempty"`
}

type upstreamResponse struct {
	Source     string `json:"source"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	Protocol   string `json:"protocol"`
	UnixSocket string `json:"unix_socket,omitempty"`
}

func (s httpService) response() serviceResponse {
	result := serviceResponse{Name: s.name, Hostname: s.hostname, Revision: s.revision, Status: s.status, Deleting: s.deleting,
		ManagementDenied: s.managementDenied, RoutingDisabled: s.routingDisabled, ContributionsPaused: s.contributionsPaused}
	if s.kind == "tcp" {
		result.Type, result.Listener, result.Transport = s.kind, s.listener, s.l4Protocol
	}
	if s.mode == "shared" {
		result.Mode, result.Template, result.EmptyPolicy = s.mode, s.template, s.emptyPolicy
	} else {
		upstream := respondUpstream(s.source, s.host, s.port, s.protocol)
		result.Upstream = &upstream
	}
	return result
}

func respondUpstream(source, host string, port int, protocol string) upstreamResponse {
	response := upstreamResponse{Source: source, Protocol: protocol}
	if source == "unix" {
		response.UnixSocket = host
	} else {
		response.Host, response.Port = host, port
	}
	return response
}

type httpOperation struct {
	id, previous                          int64
	name, action, before, desired, status string
	expiresBackends                       bool
}

func lastHTTPOperation(ctx context.Context, query registryQuery) (httpOperation, error) {
	var op httpOperation
	err := query.QueryRowContext(ctx, `SELECT id, previous_revision, name, action, prior_hash, desired_hash, status, expires_backends
		FROM http_operations ORDER BY id DESC LIMIT 1`).Scan(&op.id, &op.previous, &op.name, &op.action, &op.before, &op.desired, &op.status, &op.expiresBackends)
	if errors.Is(err, sql.ErrNoRows) {
		return op, nil
	}
	return op, err
}

func (g *Gate) renderHTTPRoutes(ctx context.Context, tx *sql.Tx, view *managedHTTPView) ([]any, []normalizedHTTPRegistration, error) {
	input, err := readNormalizedRegistrations(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	routes, err := g.renderHTTPRegistrations(input, view)
	return routes, input, err
}

func readNormalizedRegistrations(ctx context.Context, tx *sql.Tx) ([]normalizedHTTPRegistration, error) {
	rows, err := tx.QueryContext(ctx, httpServiceSelect+` WHERE (r.name IS NOT NULL OR sh.name IS NOT NULL)
		AND COALESCE(r.deleting, sh.deleting) = 0 AND s.routing_disabled = 0 AND s.principal_suspended = 0 ORDER BY s.name`)
	if err != nil {
		return nil, err
	}
	var services []httpService
	for rows.Next() {
		s, err := readHTTPService(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		services = append(services, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	input := make([]normalizedHTTPRegistration, 0, len(services))
	for _, s := range services {
		if (s.kind != "http" && (s.kind != "tcp" || s.l4Protocol == "")) || (s.mode != "independent" && s.mode != "shared") {
			return nil, errManagedConflict
		}
		item := normalizedHTTPRegistration{
			Name: s.name, Owner: s.owner, Listener: s.listener, Hostname: s.hostname, Revision: s.revision,
			Source: s.source, Host: s.host, Port: s.port, Protocol: s.protocol, Binding: s.binding, Dials: json.RawMessage(s.dials), L4Protocol: s.l4Protocol, L4Domain: s.l4Domain,
		}
		if s.mode == "shared" {
			item.Mode, item.Template, item.EmptyPolicy = s.mode, s.template, s.emptyPolicy
			item.Backends, err = readSharedBackends(ctx, tx, s.name)
			if err != nil {
				return nil, err
			}
		}
		input = append(input, item)
	}
	return input, nil
}

func (g *Gate) renderHTTPRegistrations(input []normalizedHTTPRegistration, view *managedHTTPView) ([]any, error) {
	routes := make([]any, 0, len(input))
	hostnames := make(map[string]bool)
	routeHosts := make(map[string]string)
	var l4 []normalizedHTTPRegistration
	for _, s := range input {
		if s.L4Protocol != "" {
			l4 = append(l4, s)
			continue
		}
		id, host := serviceRouteNames(g.Namespace, s.Name, g.HTTPRegistration.Domain)
		if s.Hostname != host || s.Listener != g.HTTPRegistration.Listener || !configName.MatchString(s.Name) ||
			canonicalHostname(host) != host || hostnames[host] || view.conflicts(id, host) {
			return nil, errManagedConflict
		}
		hostnames[host] = true

		var handler any
		var err error
		switch s.Mode {
		case "":
			upstream, upstreamErr := g.upstreamPolicy.pinnedHTTPUpstream(httpService{
				source: s.Source, host: s.Host, port: s.Port, protocol: s.Protocol, dials: string(s.Dials),
				name: s.Name, owner: s.Owner, binding: s.Binding,
			})
			if upstreamErr != nil {
				return nil, upstreamErr
			}
			var proxy map[string]any
			raw := caddyconfig.JSONModuleObject(upstream.proxyHandler(), "handler", "reverse_proxy", nil)
			err = json.Unmarshal(raw, &proxy)
			handler = proxy
		case "shared":
			handler, err = g.sharedHTTPHandler(s)
		default:
			return nil, errManagedConflict
		}
		if err != nil {
			return nil, err
		}
		if handler != nil {
			routeHosts[id] = host
			routes = append(routes, managedHTTPRoute(id, host, []any{handler}))
		}
	}
	if err := g.validateManagedHTTPRoutes(routes, routeHosts, view, false); err != nil {
		return nil, fmt.Errorf("config guard: %v: %w", err, errForbidden)
	}
	servers, err := g.renderL4Registrations(l4, view.l4)
	return includeL4State(routes, servers), err
}

func (p upstreamPolicy) pinnedHTTPUpstream(s httpService) (resolvedUpstream, error) {
	upstream := resolvedUpstream{host: s.host, protocol: s.protocol}
	if s.source == "unix" {
		if s.port != 0 || s.protocol != "http" || s.binding != "" || s.dials != "[]" ||
			!slices.Contains(p.protocols, "http") || !p.discovery.unix[s.host] || !protectedUnixSocket(s.host) {
			return upstream, errForbidden
		}
		upstream.unixSocket = s.host
		return upstream, nil
	}
	if !p.discovery.allowsPinned(s.source, s.binding, s.host, s.owner, s.name, s.backend) {
		return upstream, errForbidden
	}
	if s.port < 1 || s.port > 65535 || !p.allowsPort(uint16(s.port)) ||
		!slices.Contains(p.protocols, s.protocol) || (s.source == "peer" && !p.allowDirectPeer) {
		return upstream, errForbidden
	}
	host, hostErr := netip.ParseAddr(s.host)
	if hostErr == nil {
		if host.Zone() != "" || !p.allowsIP(host) {
			return upstream, errForbidden
		}
	} else if (s.source != "explicit" && s.source != "mapping" && s.source != "overlay") ||
		canonicalHostname(s.host) != s.host || !p.allowsHostname(s.host) {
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
	s.source, s.binding = upstream.source, upstream.binding
	s.host, s.port, s.protocol = upstream.host, target.port, upstream.protocol
	if upstream.unixSocket != "" {
		s.dials = "[]"
		return nil
	}
	encoded, err := json.Marshal(upstream.dials)
	s.dials = string(encoded)
	return err
}

func (s httpService) sameTarget(other httpService) bool {
	return s.hostname == other.hostname && s.listener == other.listener && s.source == other.source &&
		s.host == other.host && s.port == other.port && s.protocol == other.protocol && s.dials == other.dials && s.binding == other.binding &&
		s.l4Protocol == other.l4Protocol && s.l4Domain == other.l4Domain
}

func (s httpService) save(ctx context.Context, tx *sql.Tx) error {
	if s.kind == "" {
		s.kind = "http"
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO services (name, owner_principal_id, service_type, mode, listener_name, hostname, revision, l4_protocol, l4_domain, ssh_gateway)
		VALUES (?, ?, ?, 'independent', ?, ?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET
		listener_name = excluded.listener_name, hostname = excluded.hostname, revision = excluded.revision`,
		s.name, s.owner, s.kind, s.listener, s.hostname, s.revision, s.storageProtocol(), s.l4Domain, s.l4Protocol == "ssh"); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO http_registrations (name, source, host, port, protocol, dials, deleting, binding)
		VALUES (?, ?, ?, NULLIF(?, 0), ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET source = excluded.source, host = excluded.host,
		port = excluded.port, protocol = excluded.protocol, dials = excluded.dials, deleting = excluded.deleting, binding = excluded.binding`,
		s.name, s.source, s.host, s.port, s.protocol, s.dials, s.deleting, s.binding)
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
	var activated bool
	if status == "applied" {
		now := time.Now()
		activated, err = activateTrafficTransitions(ctx, tx, svc.revision, now)
		if err != nil {
			return err
		}
		if activated {
			if err := reportDueTrafficTransitions(ctx, tx, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM services WHERE revision = ? AND (
			name IN (SELECT name FROM http_registrations WHERE deleting = 1)
			OR name IN (SELECT name FROM shared_http_services WHERE deleting = 1))`, svc.revision); err != nil {
			return err
		}
	}
	if err := pruneSnapshots(ctx, tx, g.snapshotRetention()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if activated {
		select {
		case store.trafficWake <- struct{}{}:
		default:
		}
	}
	return nil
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
	if problem := h.gate.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return prepared, problem
	}
	previous, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", name))
	policy := h.gate.authorization
	create := errors.Is(err, sql.ErrNoRows)
	if create {
		if action == "delete" {
			return prepared, apiNotFound()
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
		if previous.source == "" || previous.mode != "independent" {
			return prepared, immutableAssignment()
		}
	}

	candidate := previous
	if action == "put" {
		proposed, problem := h.gate.serviceCandidate(view, identity, name, "independent", input.route)
		if problem != nil {
			return prepared, problem
		}
		if create {
			target := proposed.access()
			target.serviceOwner = ""
			if !policy.allows(identity, serviceCreate, target) {
				return prepared, apiDenied()
			}
			candidate = proposed
		} else if candidate.kind != proposed.kind || candidate.kind == "tcp" && !proposed.sameAssignment(candidate) {
			return prepared, immutableAssignment()
		}
		if proposed.kind == "http" {
			candidate.listener, candidate.hostname = proposed.listener, proposed.hostname
			id, hostname := serviceRouteNames(h.gate.Namespace, name, h.gate.HTTPRegistration.Domain)
			if canonicalHostname(hostname) != hostname || view.conflicts(id, hostname) {
				return prepared, managedConflict()
			}
		}
		if candidate.l4Protocol == "ssh" && !h.gate.sshTargetAllowed(name, input) {
			return prepared, apiDenied()
		}
		upstream, err := h.gate.resolveRegistrationUpstream(r, identity, name, "", input)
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
			if err := h.gate.renewHTTPLease(ctx, tx, leaseResource{Service: name}, identity, time.Now()); err != nil || tx.Commit() != nil {
				return prepared, apiUnavailable()
			}
			prepared.noop = true
			return prepared, nil
		}
		if !create && condition.match == 0 {
			return prepared, revisionFailed()
		}
		op, err = beginHTTPChange(ctx, tx, name, action, previous.revision, view.activeHash)
		if err != nil {
			return prepared, apiUnavailable()
		}

		prepared.service.revision, prepared.service.status = op.id, "pending"
		if err := prepared.service.save(ctx, tx); err != nil {
			return prepared, apiUnavailable()
		}
	}
	if action == "put" {
		if err := h.gate.renewHTTPLease(ctx, tx, leaseResource{Service: name}, identity, time.Now()); err != nil {
			return prepared, apiUnavailable()
		}
	}
	return h.gate.finishHTTPChange(ctx, tx, view, prepared, op)
}

func (g *Gate) checkHTTPWriter(ctx context.Context, tx *sql.Tx, store *desiredStore, identity authenticatedIdentity) *apiProblem {
	key := certificateKey{credential: credentialKey{domain: identity.trustDomain, spki: sha256.Sum256(identity.certificate.RawSubjectPublicKeyInfo)},
		fingerprint: identity.certificateFingerprint}
	current, err := g.resolveCredential(ctx, tx, key)
	if errors.Is(err, errUnauthenticated) || err == nil &&
		(current.principalID != identity.principalID || (identity.exactCertificate && !current.exactCertificate)) {
		return apiDenied()
	}
	if err != nil || g.store.Load() != store {
		return apiUnavailable()
	}
	return nil
}

func beginHTTPChange(ctx context.Context, tx *sql.Tx, name, action string, previous int64, activeHash string) (httpOperation, error) {
	var requestID string
	if event := requestAudit(ctx); event != nil {
		requestID = event.ID
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO http_operations (name, action, previous_revision, prior_hash, desired_hash, status, created_at, request_id)
		VALUES (?, ?, ?, ?, '', 'pending', ?, ?)`, name, action, previous, activeHash, time.Now().Unix(), requestID)
	if err != nil {
		return httpOperation{}, err
	}
	id, err := result.LastInsertId()
	return httpOperation{id: id}, err
}

func (g *Gate) finishHTTPChange(ctx context.Context, tx *sql.Tx, view *managedHTTPView, prepared preparedHTTPChange, op httpOperation) (preparedHTTPChange, *apiProblem) {
	routes, normalized, err := g.renderHTTPRoutes(ctx, tx, view)
	if errors.Is(err, errManagedConflict) {
		return prepared, managedConflict()
	}
	if errors.Is(err, errForbidden) {
		return prepared, apiDenied()
	}
	if err != nil {
		return prepared, apiUnavailable()
	}
	prepared.routes = routes
	prepared.desired, err = managedRoutesHash(routes)
	if err != nil {
		return prepared, apiUnavailable()
	}
	if op.desired != "" && op.desired != prepared.desired {
		return prepared, managedConflict()
	}
	if _, err := tx.ExecContext(ctx, "UPDATE http_operations SET desired_hash = ?, status = 'pending' WHERE id = ?", prepared.desired, op.id); err != nil {
		return prepared, apiUnavailable()
	}
	if err := saveHTTPSnapshot(ctx, tx, op.id, normalized, routes, prepared.desired); err != nil {
		return prepared, apiUnavailable()
	}
	if err := pruneSnapshots(ctx, tx, g.snapshotRetention()); err != nil {
		return prepared, apiUnavailable()
	}
	if err := tx.Commit(); err != nil {
		return prepared, apiUnavailable()
	}
	if event := requestAudit(ctx); event != nil {
		event.Revision = op.id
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
