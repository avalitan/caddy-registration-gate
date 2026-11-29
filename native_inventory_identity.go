package registrationgate

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

const nativePrincipalSelect = `SELECT p.id, p.status, p.created_at, p.disabled_at,
	(SELECT count(*) FROM credentials c WHERE c.principal_id = p.id),
	(SELECT count(*) FROM services s WHERE s.owner_principal_id = p.id),
	(SELECT count(*) FROM backends b WHERE b.owner_principal_id = p.id)
	FROM principals p`

type nativePrincipal struct {
	ID          string     `json:"id"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	DisabledAt  *time.Time `json:"disabled_at,omitempty"`
	Credentials int        `json:"credential_count"`
	Services    int        `json:"service_count"`
	Backends    int        `json:"backend_count"`
}

func scanNativePrincipal(row rowScanner) (string, nativePrincipal, error) {
	var p nativePrincipal
	var created int64
	var disabled *int64
	err := row.Scan(&p.ID, &p.Status, &created, &disabled, &p.Credentials, &p.Services, &p.Backends)
	p.CreatedAt, p.DisabledAt = inventoryTime(created), inventoryOptionalTime(disabled)
	return p.ID, p, err
}

func nativePrincipals(ctx context.Context, tx *sql.Tx, route nativeReadRoute) (nativeResponse, error) {
	if !route.collection {
		_, item, err := scanNativePrincipal(tx.QueryRowContext(ctx, nativePrincipalSelect+" WHERE p.id = ?", route.target))
		return nativeResponse{Data: item}, err
	}
	return inventoryPage(ctx, tx, route, nativePrincipalSelect+" WHERE p.id > ? ORDER BY p.id LIMIT ?", nil, scanNativePrincipal)
}

type nativeCredential struct {
	ID              string     `json:"id"`
	TrustDomain     string     `json:"trust_domain"`
	SPKI            string     `json:"spki_sha256"`
	Status          string     `json:"status"`
	EnrolledAt      time.Time  `json:"enrolled_at"`
	RetiredAt       *time.Time `json:"retired_at,omitempty"`
	AuthorizedCerts int        `json:"authorized_certificate_count"`
	DomainEnabled   bool       `json:"trust_domain_enabled"`
}

func nativeCredentials(ctx context.Context, tx *sql.Tx, route nativeReadRoute) (nativeResponse, error) {
	if err := inventoryParent(ctx, tx, inventoryPrincipalParent, route.parent); err != nil {
		return nativeResponse{}, err
	}
	return inventoryPage(ctx, tx, route, `SELECT c.trust_domain, c.spki_sha256, c.status, c.enrolled_at, c.retired_at, d.enabled,
		(SELECT count(DISTINCT a.certificate_sha256) FROM certificate_authorizations a
		 WHERE a.trust_domain = c.trust_domain AND a.spki_sha256 = c.spki_sha256 AND a.revoked_at IS NULL
		 AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.scope = 'certificate'
			AND r.trust_domain = c.trust_domain AND r.target = lower(hex(a.certificate_sha256)))),
		c.trust_domain || '/' || hex(c.spki_sha256) AS page_key
		FROM credentials c JOIN trust_domains d ON d.name = c.trust_domain
		WHERE c.principal_id = ? AND page_key > ? ORDER BY page_key LIMIT ?`, []any{route.parent},
		func(row rowScanner) (string, nativeCredential, error) {
			var c nativeCredential
			var raw []byte
			var enrolled int64
			var retired *int64
			var key string
			err := row.Scan(&c.TrustDomain, &raw, &c.Status, &enrolled, &retired, &c.DomainEnabled, &c.AuthorizedCerts, &key)
			c.SPKI = hex.EncodeToString(raw)
			credential := credentialKey{domain: c.TrustDomain}
			copy(credential.spki[:], raw)
			id := credential.id()
			c.ID = hex.EncodeToString(id[:])
			c.EnrolledAt, c.RetiredAt = inventoryTime(enrolled), inventoryOptionalTime(retired)
			return key, c, err
		})
}

type nativeRevocation struct {
	ID          int64     `json:"id"`
	Scope       string    `json:"scope"`
	TrustDomain string    `json:"trust_domain,omitempty"`
	Target      string    `json:"target"`
	Backend     string    `json:"backend,omitempty"`
	Action      string    `json:"action"`
	Revision    int64     `json:"revision,omitempty"`
	ApplyState  string    `json:"apply_state"`
	Reason      *string   `json:"reason"`
	RequestID   string    `json:"request_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

func nativeRevocations(ctx context.Context, tx *sql.Tx, route nativeReadRoute) (nativeResponse, error) {
	return inventoryPage(ctx, tx, route, `SELECT r.id, r.scope, r.trust_domain, r.target, r.backend, r.action,
		COALESCE(r.revision, 0), COALESCE(o.status, 'applied'), r.request_id, r.created_at,
		printf('%020d', r.id) AS page_key
		FROM revocations r LEFT JOIN http_operations o ON o.id = r.revision
		WHERE r.id > CAST(? AS INTEGER) ORDER BY r.id LIMIT ?`, nil,
		func(row rowScanner) (string, nativeRevocation, error) {
			var r nativeRevocation
			var key string
			var created int64
			err := row.Scan(&r.ID, &r.Scope, &r.TrustDomain, &r.Target, &r.Backend, &r.Action, &r.Revision,
				&r.ApplyState, &r.RequestID, &created, &key)
			r.CreatedAt = inventoryTime(created)
			return key, r, err
		})
}

type nativeSuccessor struct {
	Principal     string `json:"principal_id"`
	DelaySeconds  int64  `json:"delay_seconds"`
	Contributions string `json:"contributions,omitempty"`
	DelayMet      bool   `json:"delay_met"`
}

func nativeServiceNomination(ctx context.Context, tx *sql.Tx, service string) (*nativeSuccessor, error) {
	var record nativeSuccessor
	err := tx.QueryRowContext(ctx, `SELECT n.successor, n.delay_seconds, n.contributions,
		owner.status IN ('suspended', 'revoked') AND COALESCE(owner.disabled_at + n.delay_seconds <= ?, 0)
		FROM service_successors n JOIN services s ON s.name = n.service_name AND s.owner_principal_id = n.nominated_by
		JOIN principals owner ON owner.id = s.owner_principal_id WHERE s.name = ?`, time.Now().Unix(), service).
		Scan(&record.Principal, &record.DelaySeconds, &record.Contributions, &record.DelayMet)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &record, err
}

type nativeTakeover struct {
	ID                 int64     `json:"id"`
	Service            string    `json:"service"`
	Requester          string    `json:"requester_principal_id"`
	ExpectedOwner      string    `json:"expected_owner_principal_id"`
	ServiceRevision    int64     `json:"service_revision"`
	Status             string    `json:"status"`
	Decision           string    `json:"decision,omitempty"`
	ResultRevision     int64     `json:"result_revision,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	Nominated          bool      `json:"nominated"`
	NominationDelayMet bool      `json:"nomination_delay_met"`
	RequesterActive    bool      `json:"requester_active"`
}

func nativeTakeovers(ctx context.Context, tx *sql.Tx, route nativeReadRoute) (nativeResponse, error) {
	now := time.Now().Unix()
	return inventoryPage(ctx, tx, route, `SELECT t.id, t.service_name, t.requester, t.expected_owner, t.service_revision,
		CASE WHEN t.status = 'pending' AND (s.name IS NULL OR s.revision != t.service_revision
			OR s.owner_principal_id != t.expected_owner OR t.expires_at <= ?) THEN 'stale' ELSE t.status END,
		t.decision, COALESCE(t.result_revision, 0), t.created_at, t.expires_at, n.successor IS NOT NULL,
		COALESCE(n.successor IS NOT NULL AND owner.status IN ('suspended', 'revoked')
			AND owner.disabled_at + n.delay_seconds <= ?, 0),
		requester.status = 'active', printf('%020d', t.id) AS page_key
		FROM takeover_requests t LEFT JOIN services s ON s.name = t.service_name
		JOIN principals owner ON owner.id = t.expected_owner JOIN principals requester ON requester.id = t.requester
		LEFT JOIN service_successors n ON n.service_name = s.name AND n.nominated_by = s.owner_principal_id AND n.successor = t.requester
		WHERE t.id > CAST(? AS INTEGER) ORDER BY t.id LIMIT ?`, []any{now, now},
		func(row rowScanner) (string, nativeTakeover, error) {
			var t nativeTakeover
			var key string
			var created, expires int64
			err := row.Scan(&t.ID, &t.Service, &t.Requester, &t.ExpectedOwner, &t.ServiceRevision, &t.Status, &t.Decision,
				&t.ResultRevision, &created, &expires, &t.Nominated, &t.NominationDelayMet, &t.RequesterActive, &key)
			t.CreatedAt, t.ExpiresAt = inventoryTime(created), inventoryTime(expires)
			return key, t, err
		})
}

type nativeDelegation struct {
	ID           int64        `json:"id"`
	Issuer       string       `json:"issuer_principal_id"`
	Principal    string       `json:"grantee_principal_id"`
	Capabilities []permission `json:"capabilities"`
	Status       string       `json:"status"`
	CreatedAt    time.Time    `json:"created_at"`
	ExpiresAt    time.Time    `json:"expires_at"`
}

func nativeDelegations(ctx context.Context, tx *sql.Tx, route nativeReadRoute) (nativeResponse, error) {
	if err := inventoryParent(ctx, tx, inventoryServiceParent, route.parent); err != nil {
		return nativeResponse{}, err
	}
	now := time.Now().Unix()
	return inventoryPage(ctx, tx, route, delegationSelect+
		" WHERE service_name = ? AND id > CAST(? AS INTEGER) ORDER BY id LIMIT ?", []any{route.parent},
		func(row rowScanner) (string, nativeDelegation, error) {
			d, err := readDelegation(row)
			response := d.response(now)
			return inventoryNumericKey(d.id), nativeDelegation{
				ID: d.id, Issuer: d.issuer, Principal: d.grantee, Capabilities: response.Capabilities, Status: response.Status,
				CreatedAt: inventoryTime(d.created), ExpiresAt: inventoryTime(d.expires),
			}, err
		})
}
