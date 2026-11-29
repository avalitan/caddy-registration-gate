package registrationgate

import (
	"context"
	"database/sql"
	"fmt"
)

// The application ID identifies a Registration Gate store independently of
// user_version, which is also used by the legacy SQLite Leases module.
const storeApplicationID = 0x43524547 // CREG

// Keep each released migration intact. Append later changes so that an older
// store can be upgraded in one transaction without losing existing state.
var storeMigrations = []string{`
CREATE TABLE store_scope (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    managed_anchor TEXT NOT NULL,
    namespace TEXT NOT NULL
) STRICT;

CREATE TABLE trust_domains (
    name TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
) STRICT;

CREATE TABLE principals (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    created_at INTEGER NOT NULL,
    disabled_at INTEGER
) STRICT;

CREATE TABLE credentials (
    trust_domain TEXT NOT NULL REFERENCES trust_domains(name),
    spki_sha256 BLOB NOT NULL CHECK (length(spki_sha256) = 32),
    principal_id TEXT NOT NULL REFERENCES principals(id),
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'revoked', 'retired')),
    enrolled_at INTEGER NOT NULL,
    retired_at INTEGER,
    PRIMARY KEY (trust_domain, spki_sha256)
) STRICT;
CREATE INDEX credentials_by_principal ON credentials(principal_id);

CREATE TABLE certificate_authorizations (
    trust_domain TEXT NOT NULL,
    spki_sha256 BLOB NOT NULL,
    certificate_sha256 BLOB NOT NULL CHECK (length(certificate_sha256) = 32),
    scope_kind TEXT NOT NULL,
    scope_name TEXT NOT NULL,
    authorized_at INTEGER NOT NULL,
    revoked_at INTEGER,
    PRIMARY KEY (trust_domain, spki_sha256, certificate_sha256, scope_kind, scope_name),
    FOREIGN KEY (trust_domain, spki_sha256) REFERENCES credentials(trust_domain, spki_sha256)
) STRICT;
CREATE INDEX certificate_authorizations_by_fingerprint ON certificate_authorizations(certificate_sha256);

CREATE TABLE capability_policies (
    scope_kind TEXT NOT NULL,
    scope_name TEXT NOT NULL,
    capability TEXT NOT NULL,
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    identity_mode TEXT CHECK (identity_mode IN ('spki', 'certificate')),
    PRIMARY KEY (scope_kind, scope_name, capability)
) STRICT;

CREATE TABLE services (
    name TEXT PRIMARY KEY,
    owner_principal_id TEXT NOT NULL REFERENCES principals(id),
    service_type TEXT NOT NULL CHECK (service_type IN ('http', 'tcp')),
    mode TEXT NOT NULL CHECK (mode IN ('independent', 'shared')),
    listener_name TEXT NOT NULL,
    hostname TEXT,
    empty_policy TEXT NOT NULL DEFAULT 'unavailable' CHECK (empty_policy IN ('delete', 'retain', 'unavailable')),
    revision INTEGER NOT NULL CHECK (revision > 0)
) STRICT;
CREATE INDEX services_by_owner ON services(owner_principal_id);

CREATE TABLE backends (
    service_name TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
    instance_name TEXT NOT NULL,
    owner_principal_id TEXT NOT NULL REFERENCES principals(id),
    address_source TEXT NOT NULL,
    address TEXT NOT NULL,
    port INTEGER CHECK (port BETWEEN 1 AND 65535),
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    PRIMARY KEY (service_name, instance_name)
) STRICT;
CREATE INDEX backends_by_owner ON backends(owner_principal_id);

-- All timestamps are Unix seconds in UTC. A NULL backend identifies a service lease.
CREATE TABLE leases (
    service_name TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
    backend_name TEXT,
    renewer_principal_id TEXT NOT NULL REFERENCES principals(id),
    expires_at INTEGER NOT NULL,
    last_heartbeat_at INTEGER NOT NULL,
    policy TEXT NOT NULL,
    FOREIGN KEY (service_name, backend_name) REFERENCES backends(service_name, instance_name) ON DELETE CASCADE,
    CHECK (expires_at >= last_heartbeat_at)
) STRICT;
CREATE UNIQUE INDEX service_leases_by_resource ON leases(service_name) WHERE backend_name IS NULL;
CREATE UNIQUE INDEX backend_leases_by_resource ON leases(service_name, backend_name) WHERE backend_name IS NOT NULL;
CREATE INDEX leases_by_expiry ON leases(expires_at);
CREATE INDEX leases_by_renewer ON leases(renewer_principal_id);

CREATE VIEW lease_diagnostics AS
SELECT service_name, backend_name, expires_at, last_heartbeat_at, policy FROM leases;
`, `
CREATE TABLE http_registrations (
    name TEXT PRIMARY KEY REFERENCES services(name) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK (source IN ('explicit', 'peer')),
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol TEXT NOT NULL CHECK (protocol IN ('http', 'https')),
    dials TEXT NOT NULL CHECK (json_valid(dials)),
    deleting INTEGER NOT NULL DEFAULT 0 CHECK (deleting IN (0, 1))
) STRICT;

-- One writer serializes these complete-anchor changes. Retain metadata after
-- deletion so an ETag issued for an old service can never be reused.
CREATE TABLE http_operations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('put', 'delete')),
    previous_revision INTEGER NOT NULL,
    prior_hash TEXT NOT NULL,
    desired_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'applied', 'failed')),
    created_at INTEGER NOT NULL
) STRICT;
`, `
CREATE INDEX http_operations_by_status ON http_operations(status, id);

-- The journal outlives snapshot retention and owns apply outcomes and
-- revision IDs. Parent links remain meaningful after their payload is pruned.
CREATE TABLE config_snapshots (
    revision INTEGER PRIMARY KEY REFERENCES http_operations(id),
    parent_revision INTEGER REFERENCES http_operations(id) CHECK (parent_revision < revision),
    generator_version INTEGER NOT NULL,
    schema_version INTEGER NOT NULL,
    normalized_input TEXT NOT NULL CHECK (json_valid(normalized_input)),
    generated_config TEXT NOT NULL CHECK (json_valid(generated_config)),
    digest TEXT NOT NULL,
    generated_at INTEGER NOT NULL
) STRICT;

-- Recovery work can pin any of its dependencies until it finishes.
CREATE TABLE config_snapshot_pins (
    kind TEXT NOT NULL CHECK (kind IN ('rollback', 'reconcile')),
    work_id TEXT NOT NULL,
    revision INTEGER NOT NULL REFERENCES config_snapshots(revision) ON DELETE RESTRICT,
    PRIMARY KEY (kind, work_id, revision)
) STRICT;
CREATE INDEX config_snapshot_pins_by_revision ON config_snapshot_pins(revision);
`, `
ALTER TABLE http_operations ADD COLUMN expires_backends INTEGER NOT NULL DEFAULT 0 CHECK (expires_backends IN (0, 1));

CREATE TABLE shared_http_services (
    name TEXT PRIMARY KEY REFERENCES services(name) ON DELETE CASCADE,
    template TEXT NOT NULL,
    deleting INTEGER NOT NULL DEFAULT 0 CHECK (deleting IN (0, 1)),
    delete_when_empty INTEGER NOT NULL DEFAULT 0 CHECK (delete_when_empty IN (0, 1))
) STRICT;

CREATE TABLE shared_http_backends (
    service_name TEXT NOT NULL,
    instance_name TEXT NOT NULL,
    revision INTEGER NOT NULL REFERENCES http_operations(id),
    dials TEXT NOT NULL CHECK (json_valid(dials)),
    max_requests INTEGER NOT NULL CHECK (max_requests BETWEEN 0 AND 10000),
    PRIMARY KEY (service_name, instance_name),
    FOREIGN KEY (service_name, instance_name)
        REFERENCES backends(service_name, instance_name) ON DELETE CASCADE
) STRICT;
`, `
CREATE TABLE http_operation_resources (
    operation_id INTEGER NOT NULL REFERENCES http_operations(id),
    service_name TEXT NOT NULL,
    previous_revision INTEGER NOT NULL REFERENCES http_operations(id),
    PRIMARY KEY (operation_id, service_name)
) STRICT;

-- Give existing independent registrations a first lease during upgrade.
INSERT INTO leases (service_name, backend_name, renewer_principal_id, expires_at, last_heartbeat_at, policy)
SELECT s.name, NULL, s.owner_principal_id, unixepoch() + 86400, unixepoch(), 'default'
FROM services s JOIN http_registrations r ON r.name = s.name
WHERE r.deleting = 0 AND s.mode = 'independent'
ON CONFLICT (service_name) WHERE backend_name IS NULL DO NOTHING;
`, `
ALTER TABLE credentials ADD COLUMN enrolled_via_rotation INTEGER NOT NULL DEFAULT 0 CHECK (enrolled_via_rotation IN (0, 1));

CREATE TABLE credential_enrollments (
    token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    trust_domain TEXT NOT NULL,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    sponsor_spki BLOB NOT NULL CHECK (length(sponsor_spki) = 32),
    sponsor_certificate BLOB NOT NULL CHECK (length(sponsor_certificate) = 32),
    target_spki BLOB NOT NULL CHECK (length(target_spki) = 32),
    target_certificate BLOB NOT NULL CHECK (length(target_certificate) = 32),
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (trust_domain, sponsor_spki) REFERENCES credentials(trust_domain, spki_sha256)
) STRICT;
CREATE INDEX credential_enrollments_by_expiry ON credential_enrollments(expires_at);
CREATE INDEX credential_enrollments_by_sponsor ON credential_enrollments(trust_domain, sponsor_spki);
`, `
ALTER TABLE http_operations ADD COLUMN request_id TEXT NOT NULL DEFAULT '';

CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    request_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    outcome TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    revision INTEGER NOT NULL
) STRICT;
CREATE INDEX audit_events_by_time ON audit_events(created_at);
CREATE INDEX audit_events_by_request ON audit_events(request_id);
`, `
ALTER TABLE services ADD COLUMN management_denied INTEGER NOT NULL DEFAULT 0 CHECK (management_denied IN (0, 1));
ALTER TABLE services ADD COLUMN routing_disabled INTEGER NOT NULL DEFAULT 0 CHECK (routing_disabled IN (0, 1));
ALTER TABLE backends ADD COLUMN management_denied INTEGER NOT NULL DEFAULT 0 CHECK (management_denied IN (0, 1));

CREATE TABLE revocations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL CHECK (scope IN ('certificate', 'credential', 'principal', 'service', 'backend')),
    trust_domain TEXT NOT NULL,
    target TEXT NOT NULL,
    backend TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('deny_management', 'suspend', 'disable', 'delete')),
    request_id TEXT NOT NULL,
    revision INTEGER REFERENCES http_operations(id),
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX revocations_by_target ON revocations(scope, trust_domain, target);
`, `
ALTER TABLE services ADD COLUMN contributions_paused INTEGER NOT NULL DEFAULT 0 CHECK (contributions_paused IN (0, 1));
ALTER TABLE services ADD COLUMN principal_suspended INTEGER NOT NULL DEFAULT 0 CHECK (principal_suspended IN (0, 1));

-- Recover the provenance of existing principal-only route suspensions. Keep
-- explicit or ambiguous service-level restrictions in place.
UPDATE services AS s SET principal_suspended = 1, routing_disabled = 0,
    management_denied = EXISTS (SELECT 1 FROM revocations m WHERE m.scope = 'service'
        AND m.target = s.name AND m.action = 'deny_management')
WHERE s.routing_disabled = 1
    AND EXISTS (SELECT 1 FROM revocations r WHERE r.scope = 'principal' AND r.action = 'suspend'
        AND r.target = s.owner_principal_id AND r.revision = s.revision)
    AND NOT EXISTS (SELECT 1 FROM revocations d WHERE d.scope = 'service'
        AND d.target = s.name AND d.action = 'disable');

CREATE TABLE takeover_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    service_name TEXT NOT NULL,
    expected_owner TEXT NOT NULL REFERENCES principals(id),
    service_revision INTEGER NOT NULL REFERENCES http_operations(id),
    requester TEXT NOT NULL REFERENCES principals(id),
    trust_domain TEXT NOT NULL,
    spki BLOB NOT NULL CHECK (length(spki) = 32),
    certificate BLOB NOT NULL CHECK (length(certificate) = 32),
    issuer BLOB NOT NULL CHECK (length(issuer) = 32),
    expires_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'stale')),
    decision TEXT NOT NULL DEFAULT '',
    result_revision INTEGER REFERENCES http_operations(id),
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX takeover_requests_by_service ON takeover_requests(service_name, status, id);

CREATE TABLE service_successors (
    service_name TEXT PRIMARY KEY REFERENCES services(name) ON DELETE CASCADE,
    nominated_by TEXT NOT NULL REFERENCES principals(id),
    successor TEXT NOT NULL REFERENCES principals(id),
    delay_seconds INTEGER NOT NULL CHECK (delay_seconds BETWEEN 1 AND 2592000),
    contributions TEXT NOT NULL CHECK (contributions IN ('', 'retain', 'pause')),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE takeover_transfers (
    revision INTEGER PRIMARY KEY REFERENCES http_operations(id),
    service_name TEXT NOT NULL,
    previous_owner TEXT NOT NULL REFERENCES principals(id),
    successor TEXT NOT NULL REFERENCES principals(id),
    method TEXT NOT NULL,
    contributions TEXT NOT NULL,
    request_id TEXT NOT NULL
) STRICT;
`, `
CREATE TABLE delegations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    service_name TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
    issuer TEXT NOT NULL REFERENCES principals(id),
    grantee TEXT NOT NULL REFERENCES principals(id),
    issuer_domain TEXT NOT NULL,
    issuer_spki BLOB NOT NULL CHECK (length(issuer_spki) = 32),
    issuer_certificate BLOB NOT NULL CHECK (length(issuer_certificate) = 32),
    issuer_ca BLOB NOT NULL CHECK (length(issuer_ca) = 32),
    capabilities INTEGER NOT NULL CHECK (capabilities BETWEEN 1 AND 3),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    accepted_at INTEGER,
    revoked_at INTEGER,
    CHECK (issuer != grantee)
) STRICT;
CREATE INDEX delegations_by_grantee ON delegations(service_name, grantee, revoked_at, expires_at);
`, `
CREATE TABLE http_registrations_next (
    name TEXT PRIMARY KEY REFERENCES services(name) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK (source IN ('explicit', 'peer', 'mapping', 'proxy', 'overlay', 'unix')),
    host TEXT NOT NULL,
    port INTEGER CHECK (port BETWEEN 1 AND 65535),
    protocol TEXT NOT NULL CHECK (protocol IN ('http', 'https')),
    dials TEXT NOT NULL CHECK (json_valid(dials)),
    deleting INTEGER NOT NULL DEFAULT 0 CHECK (deleting IN (0, 1)),
    binding TEXT NOT NULL DEFAULT '',
    CHECK ((source = 'unix') = (port IS NULL))
) STRICT;
INSERT INTO http_registrations_next (name, source, host, port, protocol, dials, deleting)
SELECT name, source, host, port, protocol, dials, deleting FROM http_registrations;
DROP TABLE http_registrations;
ALTER TABLE http_registrations_next RENAME TO http_registrations;
ALTER TABLE shared_http_backends ADD COLUMN binding TEXT NOT NULL DEFAULT '';
`, `
CREATE TABLE listeners (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    bind TEXT NOT NULL UNIQUE,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocols TEXT NOT NULL,
    trust_domains TEXT NOT NULL,
    owner_principal_id TEXT REFERENCES principals(id)
) STRICT;
CREATE INDEX listeners_by_port ON listeners(port);
`, `
ALTER TABLE services ADD COLUMN l4_protocol TEXT NOT NULL DEFAULT '' CHECK (l4_protocol IN ('', 'tcp', 'tls'));
ALTER TABLE services ADD COLUMN l4_domain TEXT NOT NULL DEFAULT '';
CREATE TABLE network_registrations_next (
    name TEXT PRIMARY KEY REFERENCES services(name) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK (source IN ('explicit', 'peer', 'mapping', 'proxy', 'overlay', 'unix')),
    host TEXT NOT NULL,
    port INTEGER CHECK (port BETWEEN 1 AND 65535),
    protocol TEXT NOT NULL CHECK (protocol IN ('http', 'https', 'tcp')),
    dials TEXT NOT NULL CHECK (json_valid(dials)),
    deleting INTEGER NOT NULL DEFAULT 0 CHECK (deleting IN (0, 1)),
    binding TEXT NOT NULL DEFAULT '',
    CHECK ((source = 'unix') = (port IS NULL))
) STRICT;
INSERT INTO network_registrations_next (name, source, host, port, protocol, dials, deleting, binding)
SELECT name, source, host, port, protocol, dials, deleting, binding FROM http_registrations;
DROP TABLE http_registrations;
ALTER TABLE network_registrations_next RENAME TO http_registrations;
`, `
ALTER TABLE services ADD COLUMN ssh_gateway INTEGER NOT NULL DEFAULT 0
    CHECK (ssh_gateway IN (0, 1) AND (ssh_gateway = 0 OR l4_protocol = 'tcp'));
`, `
CREATE TABLE traffic_transitions (
    revocation_id INTEGER PRIMARY KEY REFERENCES revocations(id),
    mode TEXT NOT NULL CHECK (mode IN ('drain', 'emergency')),
    wait_seconds INTEGER NOT NULL CHECK ((mode = 'emergency' AND wait_seconds = 0)
        OR (mode = 'drain' AND wait_seconds BETWEEN 1 AND 3600)),
    applied_ms INTEGER,
    deadline_ms INTEGER,
    reported_ms INTEGER,
    CHECK ((applied_ms IS NULL AND deadline_ms IS NULL) OR
        (applied_ms IS NOT NULL AND deadline_ms IS applied_ms + wait_seconds * 1000)),
    CHECK (reported_ms IS NULL OR (deadline_ms IS NOT NULL AND reported_ms >= deadline_ms))
) STRICT;
CREATE INDEX traffic_transitions_due ON traffic_transitions(deadline_ms)
    WHERE reported_ms IS NULL AND deadline_ms IS NOT NULL;
`}

func migrateStore(ctx context.Context, db *sql.DB, scope storeScope) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var applicationID, version int
	if err := tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&applicationID); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	fresh := applicationID == 0 && version == 0
	if fresh {
		var hasSchema bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM sqlite_schema)").Scan(&hasSchema); err != nil {
			return err
		}
		if hasSchema {
			return fmt.Errorf("refusing to initialize an existing unrecognized SQLite database")
		}
	} else if applicationID != storeApplicationID || version < 1 {
		return fmt.Errorf("not a Registration Gate database (application ID %d, schema version %d)", applicationID, version)
	}
	if version > len(storeMigrations) {
		return fmt.Errorf("Registration Gate database schema version %d is newer than supported version %d", version, len(storeMigrations))
	}

	for i := version; i < len(storeMigrations); i++ {
		if _, err := tx.ExecContext(ctx, storeMigrations[i]); err != nil {
			return fmt.Errorf("apply schema version %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			return err
		}
	}
	if fresh {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", storeApplicationID)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO store_scope VALUES (1, ?, ?)", scope.anchor, scope.namespace); err != nil {
			return err
		}
	} else {
		var stored storeScope
		if err := tx.QueryRowContext(ctx, "SELECT managed_anchor, namespace FROM store_scope WHERE singleton = 1").Scan(&stored.anchor, &stored.namespace); err != nil {
			return fmt.Errorf("read database scope: %w", err)
		}
		if stored != scope {
			return errStoreScope
		}
	}

	var integrity string
	if err := tx.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&integrity); err != nil {
		return err
	}
	if integrity != "ok" {
		return fmt.Errorf("SQLite quick check failed: %s", integrity)
	}
	var brokenReferences bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pragma_foreign_key_check)").Scan(&brokenReferences); err != nil {
		return err
	}
	if brokenReferences {
		return fmt.Errorf("SQLite foreign key check failed")
	}
	return tx.Commit()
}
