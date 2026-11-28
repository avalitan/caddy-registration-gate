package registrationgate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"
)

var errUnauthenticated = errors.New("client credential is not authorized")

type credentialKey struct {
	domain string
	spki   [sha256.Size]byte
}

// The format is a fixed version tag, the big-endian domain length, the domain
// bytes, and the fixed-width SPKI fingerprint. Keep it stable across releases.
func (k credentialKey) id() [sha256.Size]byte {
	encoded := binary.BigEndian.AppendUint32([]byte("caddy-registration-gate:credential:v1\x00"), uint32(len(k.domain)))
	encoded = append(encoded, k.domain...)
	return sha256.Sum256(append(encoded, k.spki[:]...))
}

type authenticatedIdentity struct {
	principalID            string
	trustDomain            string
	credentialID           [sha256.Size]byte
	certificateFingerprint [sha256.Size]byte
	// The current verified leaf contains the SANs for this request. The store
	// holds credential status and ownership, never a cached set of SAN grants.
	certificate      *x509.Certificate
	exactCertificate bool
	strictIdentity   identityPolicy
}

func parseBootstrapCredentials(domains, bootstrap map[string][]string) (map[credentialKey]struct{}, error) {
	keys := make(map[credentialKey]struct{})
	for domain, fingerprints := range bootstrap {
		if _, ok := domains[domain]; !ok {
			return nil, fmt.Errorf("bootstrap credential refers to unknown trust domain %q", domain)
		}
		for _, fingerprint := range fingerprints {
			key := credentialKey{domain: domain}
			if len(fingerprint) != hex.EncodedLen(len(key.spki)) {
				return nil, fmt.Errorf("bootstrap credentials for trust domain %q must be 64-digit SHA-256 hex fingerprints", domain)
			}
			if _, err := hex.Decode(key.spki[:], []byte(fingerprint)); err != nil {
				return nil, fmt.Errorf("invalid bootstrap credential fingerprint for trust domain %q", domain)
			}
			keys[key] = struct{}{}
		}
	}
	return keys, nil
}

// Import approvals at startup. A previously associated credential keeps its
// principal and status, including revocation, through every configuration load.
func (s *desiredStore) bootstrapIdentity(domains map[string][]string, keys map[credentialKey]struct{}) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for domain := range domains {
		if _, err := tx.ExecContext(ctx, "INSERT INTO trust_domains (name) VALUES (?) ON CONFLICT DO NOTHING", domain); err != nil {
			return err
		}
	}
	for key := range keys {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM credentials WHERE trust_domain = ? AND spki_sha256 = ?
		)`, key.domain, key.spki[:]).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		principalID := rand.Text()
		now := time.Now().Unix()
		if _, err := tx.ExecContext(ctx, `INSERT INTO principals (id, status, created_at)
			VALUES (?, 'active', ?)`, principalID, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO credentials (trust_domain, spki_sha256, principal_id, status, enrolled_at)
			VALUES (?, ?, ?, 'active', ?)`, key.domain, key.spki[:], principalID, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (g *Gate) verifiedClient(r *http.Request) (certificateKey, *x509.Certificate, error) {
	domain := g.trustDomain(r.TLS)
	if domain == "" {
		return certificateKey{}, nil, errUnauthenticated
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(leaf.Raw) == 0 || len(leaf.RawSubjectPublicKeyInfo) == 0 {
		return certificateKey{}, nil, errUnauthenticated
	}
	return certificateKey{
		credential:  credentialKey{domain: domain, spki: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)},
		fingerprint: sha256.Sum256(leaf.Raw),
	}, leaf, nil
}

func (g *Gate) authenticate(r *http.Request) (authenticatedIdentity, error) {
	key, leaf, err := g.verifiedClient(r)
	if err != nil {
		return authenticatedIdentity{}, err
	}
	store := g.store.Load()
	if store == nil {
		return authenticatedIdentity{}, fmt.Errorf("registration database is unavailable")
	}
	identity, err := g.resolveCredential(r.Context(), store.db, key)
	identity.certificate = leaf
	return identity, err
}

type registryQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (g *Gate) resolveCredential(ctx context.Context, query registryQuery, key certificateKey) (authenticatedIdentity, error) {
	var principalID string
	var enrolled, approved, revoked bool
	err := query.QueryRowContext(ctx, `
		SELECT p.id, c.enrolled_via_rotation,
		    COALESCE(a.authorized_at IS NOT NULL, 0), COALESCE(a.revoked_at IS NOT NULL, 0)
		FROM credentials c
		JOIN principals p ON p.id = c.principal_id
		JOIN trust_domains t ON t.name = c.trust_domain
		LEFT JOIN certificate_authorizations a
		    ON a.trust_domain = c.trust_domain AND a.spki_sha256 = c.spki_sha256
		    AND a.certificate_sha256 = ? AND a.scope_kind = 'credential' AND a.scope_name = '*'
		WHERE c.trust_domain = ? AND c.spki_sha256 = ?
		  AND t.enabled = 1 AND c.status = 'active' AND p.status = 'active'
		  AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.scope = 'certificate'
		    AND r.trust_domain = c.trust_domain AND r.target = lower(hex(?)))`,
		key.fingerprint[:], key.credential.domain, key.credential.spki[:], key.fingerprint[:]).Scan(&principalID, &enrolled, &approved, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return authenticatedIdentity{}, errUnauthenticated
	}
	if err != nil {
		return authenticatedIdentity{}, fmt.Errorf("look up registration credential: %w", err)
	}
	_, bootstrap := g.bootstrapCredentials[key.credential]
	_, exactBootstrap := g.bootstrapCertificates[key]
	exact := approved || exactBootstrap
	if revoked || (!bootstrap && !enrolled) || (g.strictIdentity.strictPrincipal(principalID) && !exact) {
		return authenticatedIdentity{}, errUnauthenticated
	}
	return authenticatedIdentity{
		principalID: principalID, trustDomain: key.credential.domain, credentialID: key.credential.id(),
		certificateFingerprint: key.fingerprint, exactCertificate: exact, strictIdentity: g.strictIdentity,
	}, nil
}
