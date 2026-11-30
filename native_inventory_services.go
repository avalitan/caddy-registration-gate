package registrationgate

import (
	"context"
	"database/sql"
	"time"
)

const inventoryServiceParent = "SELECT 1 FROM services WHERE name = ?"
const inventoryPrincipalParent = "SELECT 1 FROM principals WHERE id = ?"

const nativeServiceSelect = `SELECT s.name, s.owner_principal_id, s.service_type, s.mode, s.listener_name,
	COALESCE(s.hostname, ''), s.revision, COALESCE(o.status, ''), COALESCE(r.deleting, sh.deleting, 0),
	s.management_denied, s.routing_disabled, s.principal_suspended, s.contributions_paused,
	CASE WHEN s.ssh_gateway THEN 'ssh' ELSE s.l4_protocol END, COALESCE(sh.template, ''), s.empty_policy,
	COALESCE(r.source, ''), COALESCE(r.protocol, ''), l.expires_at
	FROM services s
	LEFT JOIN http_registrations r ON r.name = s.name
	LEFT JOIN shared_http_services sh ON sh.name = s.name
	LEFT JOIN http_operations o ON o.id = s.revision
	LEFT JOIN leases l ON l.service_name = s.name AND l.backend_name IS NULL`

type nativeService struct {
	Name                string     `json:"name"`
	Owner               string     `json:"owner_principal_id"`
	Type                string     `json:"type"`
	Mode                string     `json:"mode"`
	Listener            string     `json:"listener"`
	Hostname            string     `json:"hostname,omitempty"`
	Revision            int64      `json:"revision"`
	ETag                string     `json:"etag"`
	ApplyState          string     `json:"apply_state"`
	Deleting            bool       `json:"deleting"`
	ManagementDenied    bool       `json:"management_denied"`
	RoutingDisabled     bool       `json:"routing_disabled"`
	PrincipalSuspended  bool       `json:"principal_suspended"`
	ContributionsPaused bool       `json:"contributions_paused"`
	Transport           string     `json:"transport,omitempty"`
	Template            string     `json:"template,omitempty"`
	EmptyPolicy         string     `json:"empty_policy,omitempty"`
	UpstreamSource      string     `json:"upstream_source,omitempty"`
	UpstreamProtocol    string     `json:"upstream_protocol,omitempty"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	Conflicts           []string   `json:"conflicts"`
}

type nativeServiceDetail struct {
	nativeService
	Backends   int              `json:"backend_count"`
	Disabled   int              `json:"disabled_backend_count"`
	Nomination *nativeSuccessor `json:"nomination,omitempty"`
}

func scanNativeService(row rowScanner) (string, nativeService, error) {
	var s nativeService
	var expires *int64
	err := row.Scan(&s.Name, &s.Owner, &s.Type, &s.Mode, &s.Listener, &s.Hostname, &s.Revision, &s.ApplyState,
		&s.Deleting, &s.ManagementDenied, &s.RoutingDisabled, &s.PrincipalSuspended, &s.ContributionsPaused,
		&s.Transport, &s.Template, &s.EmptyPolicy, &s.UpstreamSource, &s.UpstreamProtocol, &expires)
	s.ETag = revisionETag(s.Revision)
	s.ExpiresAt = inventoryOptionalTime(expires)
	s.Conflicts = []string{}
	if s.ApplyState == "failed" {
		s.Conflicts = append(s.Conflicts, "apply_failed")
	}
	if s.PrincipalSuspended {
		s.ManagementDenied, s.RoutingDisabled = true, true
	}
	if s.Mode != "shared" {
		s.EmptyPolicy = ""
	}
	if s.ApplyState == "" {
		s.ApplyState = "unknown"
	}
	return s.Name, s, err
}

func nativeServices(ctx context.Context, tx *sql.Tx, route nativeReadRoute) (nativeResponse, error) {
	if !route.collection {
		_, item, err := scanNativeService(tx.QueryRowContext(ctx, nativeServiceSelect+" WHERE s.name = ?", route.target))
		if err != nil {
			return nativeResponse{}, err
		}
		detail := nativeServiceDetail{nativeService: item}
		if err := tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE status = 'disabled')
			FROM backends WHERE service_name = ?`, item.Name).Scan(&detail.Backends, &detail.Disabled); err != nil {
			return nativeResponse{}, err
		}
		detail.Nomination, err = nativeServiceNomination(ctx, tx, item.Name)
		return inventoryVersion(detail, item.Revision), err
	}
	where, args := " WHERE s.name > ?", []any(nil)
	if route.parent != "" {
		if err := inventoryParent(ctx, tx, inventoryPrincipalParent, route.parent); err != nil {
			return nativeResponse{}, err
		}
		where, args = " WHERE s.owner_principal_id = ? AND s.name > ?", []any{route.parent}
	} else if route.filter != "" {
		where, args = " WHERE s.service_type = ? AND s.name > ?", []any{route.filter}
	}
	return inventoryPage(ctx, tx, route, nativeServiceSelect+where+" ORDER BY s.name LIMIT ?", args, scanNativeService)
}

const nativeBackendSelect = `SELECT b.service_name, b.instance_name, b.owner_principal_id, b.status, b.management_denied,
	b.address_source, COALESCE(sh.revision, 0), COALESCE(o.status, ''), l.expires_at,
	b.service_name || '/' || b.instance_name AS page_key
	FROM backends b LEFT JOIN shared_http_backends sh USING(service_name, instance_name)
	LEFT JOIN http_operations o ON o.id = sh.revision
	LEFT JOIN leases l ON l.service_name = b.service_name AND l.backend_name = b.instance_name`

type nativeBackend struct {
	Service          string     `json:"service"`
	Instance         string     `json:"instance"`
	Owner            string     `json:"owner_principal_id"`
	Status           string     `json:"status"`
	ManagementDenied bool       `json:"management_denied"`
	AddressSource    string     `json:"address_source"`
	Revision         int64      `json:"revision,omitempty"`
	ETag             string     `json:"etag,omitempty"`
	ApplyState       string     `json:"apply_state,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
}

func scanNativeBackend(row rowScanner) (string, nativeBackend, error) {
	var b nativeBackend
	var key string
	var expires *int64
	err := row.Scan(&b.Service, &b.Instance, &b.Owner, &b.Status, &b.ManagementDenied, &b.AddressSource,
		&b.Revision, &b.ApplyState, &expires, &key)
	if b.Revision > 0 {
		b.ETag = revisionETag(b.Revision)
	}
	b.ExpiresAt = inventoryOptionalTime(expires)
	return key, b, err
}

func nativeBackends(ctx context.Context, tx *sql.Tx, route nativeReadRoute) (nativeResponse, error) {
	if !route.collection {
		_, item, err := scanNativeBackend(tx.QueryRowContext(ctx, nativeBackendSelect+
			" WHERE b.service_name = ? AND b.instance_name = ?", route.parent, route.target))
		return inventoryVersion(item, item.Revision), err
	}
	parent, where := inventoryServiceParent, " WHERE b.service_name = ? AND page_key > ?"
	if route.action == "principals/backends" {
		parent, where = inventoryPrincipalParent, " WHERE b.owner_principal_id = ? AND page_key > ?"
	}
	if err := inventoryParent(ctx, tx, parent, route.parent); err != nil {
		return nativeResponse{}, err
	}
	return inventoryPage(ctx, tx, route, nativeBackendSelect+where+" ORDER BY page_key LIMIT ?", []any{route.parent}, scanNativeBackend)
}

type nativeLease struct {
	ID            string    `json:"id"`
	Service       string    `json:"service"`
	Backend       string    `json:"backend,omitempty"`
	Renewer       string    `json:"renewer_principal_id"`
	Policy        string    `json:"policy"`
	ExpiresAt     time.Time `json:"expires_at"`
	LastHeartbeat time.Time `json:"last_heartbeat_at"`
	Expired       bool      `json:"expired"`
}

func nativeLeases(ctx context.Context, tx *sql.Tx, route nativeReadRoute) (nativeResponse, error) {
	now := time.Now().Unix()
	where, args := " WHERE page_key > ?", []any(nil)
	if route.filter == "true" {
		where, args = " WHERE expires_at <= ? AND page_key > ?", []any{now}
	}
	return inventoryPage(ctx, tx, route, `SELECT service_name, COALESCE(backend_name, ''), renewer_principal_id,
		policy, expires_at, last_heartbeat_at, service_name || '/' || COALESCE(backend_name, '') AS page_key
		FROM leases`+where+" ORDER BY page_key LIMIT ?", args,
		func(row rowScanner) (string, nativeLease, error) {
			var l nativeLease
			var key string
			var expires, heartbeat int64
			err := row.Scan(&l.Service, &l.Backend, &l.Renewer, &l.Policy, &expires, &heartbeat, &key)
			l.ID = inventoryLeaseID(key)
			l.ExpiresAt, l.LastHeartbeat, l.Expired = inventoryTime(expires), inventoryTime(heartbeat), expires <= now
			return key, l, err
		})
}
