package registrationgate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"
)

const credentialResource = "credentials"
const enrollmentLifetime = 10 * time.Minute
const maxPendingEnrollments = 8
const enrollmentPath = "/api/v1/credentials/enrollments"
const activationPath = "/api/v1/credentials/activate"

type enrollmentRequest struct {
	spki, certificate [sha256.Size]byte
}

func readEnrollment(w http.ResponseWriter, r *http.Request) (enrollmentRequest, *apiProblem) {
	body, problem := readJSONObject(w, r)
	if problem != nil {
		return enrollmentRequest{}, problem
	}
	rawSPKI, _ := body["spki_sha256"].(string)
	rawCertificate, _ := body["certificate_sha256"].(string)
	spki, valid := decodeFingerprint(rawSPKI)
	certificate, certValid := decodeFingerprint(rawCertificate)
	if len(body) != 2 || !valid || !certValid {
		return enrollmentRequest{}, invalidInput("enrollment requires the replacement SPKI and certificate SHA-256 fingerprints")
	}
	return enrollmentRequest{spki, certificate}, nil
}

func (h *Handler) beginEnrollment(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity) *apiProblem {
	request, problem := readEnrollment(w, r)
	if problem != nil {
		return problem
	}
	g := h.gate
	if !g.authorization.permits(identity, credentialEnroll, credentialResource) {
		return apiDenied()
	}
	store := g.store.Load()
	if store == nil {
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
	target := credentialKey{domain: identity.trustDomain, spki: request.spki}
	if _, problem := checkEnrollmentTarget(ctx, tx, target, identity.principalID); problem != nil {
		return problem
	}
	sponsor := sha256.Sum256(identity.certificate.RawSubjectPublicKeyInfo)
	now := time.Now()
	expires := now.Add(enrollmentLifetime)
	if identity.certificate.NotAfter.Before(expires) {
		expires = identity.certificate.NotAfter
	}
	if expires.Unix() <= now.Unix() {
		return apiDenied()
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM credential_enrollments WHERE expires_at <= ?", now.Unix()); err != nil {
		return apiUnavailable()
	}
	var pending int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM credential_enrollments WHERE trust_domain = ? AND sponsor_spki = ?",
		identity.trustDomain, sponsor[:]).Scan(&pending); err != nil {
		return apiUnavailable()
	}
	if pending >= maxPendingEnrollments {
		return &apiProblem{http.StatusTooManyRequests, "pending_enrollments", "too many active enrollment challenges"}
	}
	var challenge [32]byte
	rand.Read(challenge[:])
	digest := sha256.Sum256(challenge[:])
	if _, err := tx.ExecContext(ctx, `INSERT INTO credential_enrollments VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		digest[:], identity.trustDomain, identity.principalID, sponsor[:], identity.certificateFingerprint[:], request.spki[:], request.certificate[:], expires.Unix()); err != nil {
		return apiUnavailable()
	}
	if err := tx.Commit(); err != nil {
		return apiUnavailable()
	}
	writeAPIJSON(w, http.StatusCreated, struct {
		Status    string `json:"status"`
		Challenge string `json:"challenge"`
		ExpiresAt int64  `json:"expires_at"`
	}{"pending", base64.RawURLEncoding.EncodeToString(challenge[:]), expires.Unix()})
	return nil
}

func checkEnrollmentTarget(ctx context.Context, tx *sql.Tx, key credentialKey, principal string) (string, *apiProblem) {
	var owner, status string
	err := tx.QueryRowContext(ctx, "SELECT principal_id, status FROM credentials WHERE trust_domain = ? AND spki_sha256 = ?",
		key.domain, key.spki[:]).Scan(&owner, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", apiUnavailable()
	}
	if owner != principal || (status != "active" && status != "pending") {
		return "", apiDenied()
	}
	return status, nil
}

func (h *Handler) activateEnrollment(w http.ResponseWriter, r *http.Request) *apiProblem {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return &apiProblem{http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed"}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return invalidInput("this endpoint does not accept query parameters")
	}
	g := h.gate
	key, _, err := g.verifiedClient(r)
	if err != nil {
		return &apiProblem{http.StatusUnauthorized, "unauthenticated", "a verified replacement certificate is required"}
	}
	if !h.allowAPIMutation(w) {
		return rateLimitProblem()
	}
	if problem := h.beginRequestAudit(r); problem != nil {
		return problem
	}
	body, problem := readJSONObject(w, r)
	if problem != nil {
		return problem
	}
	token, _ := body["challenge"].(string)
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if len(body) != 1 || err != nil || len(challenge) != 32 {
		return invalidInput("a valid enrollment challenge is required")
	}
	digest := sha256.Sum256(challenge)
	store := g.store.Load()
	if store == nil {
		return apiUnavailable()
	}
	ctx := r.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return apiUnavailable()
	}
	defer tx.Rollback()
	if g.store.Load() != store {
		return apiUnavailable()
	}
	sponsorKey := certificateKey{credential: credentialKey{domain: key.credential.domain}}
	var sponsorSPKI, sponsorCertificate []byte
	var principal string
	now := time.Now().Unix()
	err = tx.QueryRowContext(ctx, `SELECT sponsor_spki, sponsor_certificate, principal_id FROM credential_enrollments
		WHERE token_hash = ? AND trust_domain = ? AND target_spki = ? AND target_certificate = ? AND expires_at > ?`,
		digest[:], key.credential.domain, key.credential.spki[:], key.fingerprint[:], now).Scan(&sponsorSPKI, &sponsorCertificate, &principal)
	if errors.Is(err, sql.ErrNoRows) {
		return apiDenied()
	}
	if err != nil {
		return apiUnavailable()
	}
	copy(sponsorKey.credential.spki[:], sponsorSPKI)
	copy(sponsorKey.fingerprint[:], sponsorCertificate)
	sponsor, err := g.resolveCredential(ctx, tx, sponsorKey)
	if errors.Is(err, errUnauthenticated) {
		return apiDenied()
	}
	if err != nil {
		return apiUnavailable()
	}
	// Enrollment uses an administrator rule without SAN grants. The sponsor's
	// verified leaf was checked at challenge issuance and bounds its expiry.
	sponsor.certificate = &x509.Certificate{}
	if sponsor.principalID != principal || !g.authorization.permits(sponsor, credentialEnroll, credentialResource) {
		return apiDenied()
	}
	status, problem := checkEnrollmentTarget(ctx, tx, key.credential, sponsor.principalID)
	if problem != nil {
		return problem
	}
	if status == "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO credentials (trust_domain, spki_sha256, principal_id, status, enrolled_at, enrolled_via_rotation)
			VALUES (?, ?, ?, 'active', ?, 1)`, key.credential.domain, key.credential.spki[:], sponsor.principalID, now); err != nil {
			return apiUnavailable()
		}
	} else if status == "pending" {
		if _, err := tx.ExecContext(ctx, `UPDATE credentials SET status = 'active', enrolled_at = ?, enrolled_via_rotation = 1
			WHERE trust_domain = ? AND spki_sha256 = ?`, now, key.credential.domain, key.credential.spki[:]); err != nil {
			return apiUnavailable()
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO certificate_authorizations
		(trust_domain, spki_sha256, certificate_sha256, scope_kind, scope_name, authorized_at)
		VALUES (?, ?, ?, 'credential', '*', ?) ON CONFLICT DO NOTHING`,
		key.credential.domain, key.credential.spki[:], key.fingerprint[:], now); err != nil {
		return apiUnavailable()
	}
	active, err := g.resolveCredential(ctx, tx, key)
	if errors.Is(err, errUnauthenticated) {
		return apiDenied()
	}
	if err != nil || active.principalID != sponsor.principalID {
		return apiUnavailable()
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM credential_enrollments WHERE token_hash = ?", digest[:]); err != nil {
		return apiUnavailable()
	}
	if err := tx.Commit(); err != nil {
		return apiUnavailable()
	}
	if event := requestAudit(ctx); event != nil {
		event.setActor(active)
	}
	writeAPIJSON(w, http.StatusOK, struct {
		Status       string `json:"status"`
		CredentialID string `json:"credential_id"`
	}{"active", hex.EncodeToString(active.credentialID[:])})
	return nil
}

func (h *Handler) retireCredential(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, id [32]byte) *apiProblem {
	g := h.gate
	if !g.authorization.permits(identity, credentialRetire, credentialResource) {
		return apiDenied()
	}
	if r.ContentLength != 0 {
		return invalidInput("DELETE does not accept a request body")
	}
	if id == identity.credentialID {
		return invalidInput("use another active credential to retire this key")
	}
	store := g.store.Load()
	if store == nil {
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
	key, found, err := findPrincipalCredential(ctx, tx, identity, id)
	if err != nil {
		return apiUnavailable()
	}
	if !found {
		return apiNotFound()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE credentials SET status = 'retired', retired_at = ?
		WHERE trust_domain = ? AND spki_sha256 = ? AND status = 'active'`, time.Now().Unix(), key.domain, key.spki[:]); err != nil {
		return apiUnavailable()
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM credential_enrollments WHERE trust_domain = ? AND sponsor_spki = ?", key.domain, key.spki[:]); err != nil {
		return apiUnavailable()
	}
	if err := tx.Commit(); err != nil {
		return apiUnavailable()
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func findPrincipalCredential(ctx context.Context, tx *sql.Tx, identity authenticatedIdentity, id [32]byte) (credentialKey, bool, error) {
	key := credentialKey{domain: identity.trustDomain}
	rows, err := tx.QueryContext(ctx, `SELECT spki_sha256 FROM credentials
		WHERE principal_id = ? AND trust_domain = ? AND status IN ('active', 'retired')`, identity.principalID, key.domain)
	if err != nil {
		return key, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var spki []byte
		if err := rows.Scan(&spki); err != nil {
			return key, false, err
		}
		copy(key.spki[:], spki)
		if key.id() == id {
			return key, true, nil
		}
	}
	return key, false, rows.Err()
}
