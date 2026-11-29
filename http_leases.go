package registrationgate

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"time"
)

const defaultHTTPLeaseTTL = 24 * time.Hour
const defaultHTTPLeaseCleanupInterval = 10 * time.Minute

type leaseResource struct {
	Service string `json:"service"`
	Backend string `json:"backend,omitempty"`
}

type httpLease struct {
	leaseResource
	ExpiresAt       int64  `json:"expires_at"`
	LastHeartbeatAt int64  `json:"last_heartbeat_at"`
	Policy          string `json:"policy"`
	Expired         bool   `json:"expired"`

	renewer string
	access  resourceAccess
}

func (g *Gate) httpLeaseCleanupInterval() time.Duration {
	if g.BackendCleanupInterval != nil {
		return time.Duration(*g.BackendCleanupInterval)
	}
	return defaultHTTPLeaseCleanupInterval
}

func (g *Gate) leaseTerms(identity authenticatedIdentity, now time.Time) (int64, string, error) {
	expires := now.Add(defaultHTTPLeaseTTL)
	policy := "default"
	if g.LeaseCapToCertificate {
		if deadline := identity.certificate.NotAfter; deadline.Before(expires) {
			expires = deadline
		}
		policy = "certificate"
	}
	if !expires.After(now) {
		return 0, "", errForbidden
	}
	return expires.Unix(), policy, nil
}

func (g *Gate) renewHTTPLease(ctx context.Context, tx *sql.Tx, resource leaseResource, identity authenticatedIdentity, now time.Time) error {
	expires, policy, err := g.leaseTerms(identity, now)
	if err != nil {
		return err
	}
	const insert = `INSERT INTO leases (service_name, backend_name, renewer_principal_id, expires_at, last_heartbeat_at, policy)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT `
	const update = ` DO UPDATE SET renewer_principal_id = excluded.renewer_principal_id, expires_at = excluded.expires_at,
		last_heartbeat_at = excluded.last_heartbeat_at, policy = excluded.policy`
	target := "(service_name) WHERE backend_name IS NULL"
	var backend any
	if resource.Backend != "" {
		target = "(service_name, backend_name) WHERE backend_name IS NOT NULL"
		backend = resource.Backend
	}
	_, err = tx.ExecContext(ctx, insert+target+update, resource.Service, backend, identity.principalID, expires, now.Unix(), policy)
	return err
}

// An applied backend retains its independent revision during an update to
// another backend. A pending deletion of its parent hides all of its leases.
func (g *Gate) visibleHTTPLeases(ctx context.Context, tx *sql.Tx, identity authenticatedIdentity, now int64) ([]httpLease, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT l.service_name, COALESCE(l.backend_name, ''), l.renewer_principal_id, l.expires_at,
			l.last_heartbeat_at, l.policy, s.owner_principal_id, s.mode, s.listener_name,
			COALESCE(b.owner_principal_id, ''), CASE WHEN s.ssh_gateway THEN 'ssh' ELSE s.l4_protocol END
		FROM leases l JOIN services s ON s.name = l.service_name
		LEFT JOIN http_registrations r ON r.name = s.name
		LEFT JOIN shared_http_services sh ON sh.name = s.name
		LEFT JOIN backends b ON b.service_name = l.service_name AND b.instance_name = l.backend_name
		LEFT JOIN shared_http_backends h ON h.service_name = b.service_name AND h.instance_name = b.instance_name
		JOIN http_operations o ON o.id = COALESCE(h.revision, s.revision)
		WHERE l.renewer_principal_id = ? AND o.status = 'applied' AND s.management_denied = 0 AND s.routing_disabled = 0 AND s.principal_suspended = 0
			AND ((l.backend_name IS NULL AND s.mode = 'independent' AND r.deleting = 0)
			OR (l.backend_name IS NOT NULL AND s.mode = 'shared' AND sh.deleting = 0 AND b.status = 'active' AND (s.contributions_paused = 0 OR b.owner_principal_id = s.owner_principal_id) AND b.management_denied = 0 AND h.revision IS NOT NULL))
		ORDER BY l.service_name, l.backend_name`, identity.principalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	leases := make([]httpLease, 0)
	for rows.Next() {
		var l httpLease
		var mode, protocol string
		if err := rows.Scan(&l.Service, &l.Backend, &l.renewer, &l.ExpiresAt, &l.LastHeartbeatAt, &l.Policy,
			&l.access.serviceOwner, &mode, &l.access.listener, &l.access.backendOwner, &protocol); err != nil {
			return nil, err
		}
		l.access.name, l.access.route, l.access.shared = l.Service, httpRoute, mode == "shared"
		if protocol != "" {
			l.access.route = string(l4Permission(protocol))
		}
		l.Expired = l.ExpiresAt <= now
		leases = append(leases, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	eligible := leases[:0]
	for _, lease := range leases {
		if err := g.loadDelegation(ctx, tx, identity, &lease.access); err != nil {
			return nil, err
		}
		if g.canRenewHTTPLease(identity, lease) {
			eligible = append(eligible, lease)
		}
	}
	return eligible, nil
}

func (g *Gate) canRenewHTTPLease(identity authenticatedIdentity, l httpLease) bool {
	if l.renewer != identity.principalID {
		return false
	}
	if l.Backend != "" {
		return g.authorization.allows(identity, backendManageOwn, l.access)
	}
	return g.authorization.allows(identity, serviceManage, l.access)
}

func heartbeatSelection(body map[string]any) (map[leaseResource]struct{}, *apiProblem) {
	items, present := body["leases"]
	if len(body) != 0 && (len(body) != 1 || !present) {
		return nil, invalidInput("unknown heartbeat field")
	}
	if !present {
		return nil, nil
	}
	list, ok := items.([]any)
	if !ok {
		return nil, invalidInput("leases must be an array")
	}
	selected := make(map[leaseResource]struct{}, len(list))
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			return nil, invalidInput("each lease selection must name a service and optional backend")
		}
		var resource leaseResource
		for field, value := range entry {
			name, ok := value.(string)
			if !ok || !configName.MatchString(name) {
				return nil, invalidInput("invalid lease resource name")
			}
			switch field {
			case "service":
				resource.Service = name
			case "backend":
				resource.Backend = name
			default:
				return nil, invalidInput("unknown lease selection field")
			}
		}
		if resource.Service == "" {
			return nil, invalidInput("each lease selection requires a service")
		}
		if _, duplicate := selected[resource]; duplicate {
			return nil, invalidInput("duplicate lease selection")
		}
		selected[resource] = struct{}{}
	}
	return selected, nil
}

type leaseListing struct {
	Leases  []httpLease `json:"leases"`
	Cleanup struct {
		Enabled        bool   `json:"enabled"`
		Interval       string `json:"interval"`
		ExpiredVisible int    `json:"expired_visible"`
	} `json:"cleanup"`
}

func (h *Handler) serveHTTPLeases(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity) *apiProblem {
	var selected map[leaseResource]struct{}
	renew := r.Method == http.MethodPost
	if renew && r.ContentLength != 0 {
		body, problem := readJSONObject(w, r)
		if problem != nil {
			return problem
		}
		selected, problem = heartbeatSelection(body)
		if problem != nil {
			return problem
		}
	}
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
	if problem := h.gate.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return problem
	}
	now := time.Now()
	leases, err := h.gate.visibleHTTPLeases(ctx, tx, identity, now.Unix())
	if err != nil {
		return apiUnavailable()
	}
	if renew {
		leases, err = h.gate.heartbeatHTTPLeases(ctx, tx, identity, leases, selected, now)
		if err != nil {
			return apiUnavailable()
		}
	}
	if err := tx.Commit(); err != nil {
		return apiUnavailable()
	}
	response := leaseListing{Leases: leases}
	interval := h.gate.httpLeaseCleanupInterval()
	response.Cleanup.Enabled, response.Cleanup.Interval = interval != 0, interval.String()
	for _, lease := range leases {
		if lease.Expired {
			response.Cleanup.ExpiredVisible++
		}
	}
	writeAPIJSON(w, http.StatusOK, response)
	return nil
}

func (g *Gate) heartbeatHTTPLeases(ctx context.Context, tx *sql.Tx, identity authenticatedIdentity, leases []httpLease,
	selected map[leaseResource]struct{}, now time.Time) ([]httpLease, error) {
	expires, policy, err := g.leaseTerms(identity, now)
	if err != nil {
		return nil, err
	}
	renewed := make([]httpLease, 0, len(leases))
	for _, lease := range leases {
		if _, requested := selected[lease.leaseResource]; selected != nil && !requested {
			continue
		}
		result, err := tx.ExecContext(ctx, `UPDATE leases SET expires_at = ?, last_heartbeat_at = ?, policy = ?
			WHERE service_name = ? AND backend_name IS NULLIF(?, '') AND renewer_principal_id = ?`,
			expires, now.Unix(), policy, lease.Service, lease.Backend, identity.principalID)
		if err != nil {
			return nil, err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return nil, fmt.Errorf("heartbeat lease changed within its transaction")
		}
		lease.ExpiresAt, lease.LastHeartbeatAt, lease.Policy, lease.Expired = expires, now.Unix(), policy, expires <= now.Unix()
		renewed = append(renewed, lease)
	}
	return renewed, nil
}
