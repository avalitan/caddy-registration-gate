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
	certificate *x509.Certificate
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

func (g *Gate) authenticate(r *http.Request) (authenticatedIdentity, error) {
	domain := g.trustDomain(r.TLS)
	if domain == "" {
		return authenticatedIdentity{}, errUnauthenticated
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(leaf.Raw) == 0 || len(leaf.RawSubjectPublicKeyInfo) == 0 {
		return authenticatedIdentity{}, errUnauthenticated
	}
	key := credentialKey{domain: domain, spki: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}
	if _, approved := g.bootstrapCredentials[key]; !approved {
		return authenticatedIdentity{}, errUnauthenticated
	}
	store := g.store.Load()
	if store == nil {
		return authenticatedIdentity{}, fmt.Errorf("registration database is unavailable")
	}
	principalID, err := activePrincipal(r.Context(), store.db, key)
	if err != nil {
		return authenticatedIdentity{}, err
	}
	return authenticatedIdentity{
		principalID: principalID, trustDomain: domain, credentialID: key.id(),
		certificateFingerprint: sha256.Sum256(leaf.Raw), certificate: leaf,
	}, nil
}

type registryQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func activePrincipal(ctx context.Context, query registryQuery, key credentialKey) (string, error) {
	var principalID string
	err := query.QueryRowContext(ctx, `
		SELECT p.id FROM credentials c
		JOIN principals p ON p.id = c.principal_id
		JOIN trust_domains t ON t.name = c.trust_domain
		WHERE c.trust_domain = ? AND c.spki_sha256 = ?
		  AND t.enabled = 1 AND c.status = 'active' AND p.status = 'active'`,
		key.domain, key.spki[:]).Scan(&principalID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errUnauthenticated
	}
	if err != nil {
		return "", fmt.Errorf("look up registration principal: %w", err)
	}
	return principalID, nil
}
