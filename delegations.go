package registrationgate

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type delegatedCapabilities int

const (
	delegateContribute delegatedCapabilities = 1 << iota
	delegateManageOwn
)

type delegationInput struct {
	action, grantee string
	id, ttl         int64
	capabilities    delegatedCapabilities
}

func parseDelegation(w http.ResponseWriter, r *http.Request) (delegationInput, *apiProblem) {
	var input delegationInput
	body, problem := readJSONObject(w, r)
	if problem != nil {
		return input, problem
	}
	input.action, _ = body["action"].(string)
	switch input.action {
	case "invite":
		input.grantee, _ = body["principal_id"].(string)
		ttl, _ := body["ttl_seconds"].(json.Number)
		input.ttl, _ = ttl.Int64()
		capabilities, ok := body["capabilities"].([]any)
		if len(body) != 4 || !configName.MatchString(input.grantee) || input.ttl < 1 || input.ttl > 30*86400 ||
			!ok || len(capabilities) == 0 || len(capabilities) > 2 {
			return input, invalidInput("invite requires a principal, allowed capabilities, and a TTL from one second to thirty days")
		}
		for _, raw := range capabilities {
			name, _ := raw.(string)
			var flag delegatedCapabilities
			switch permission(name) {
			case backendContribute:
				flag = delegateContribute
			case backendManageOwn:
				flag = delegateManageOwn
			default:
				return input, invalidInput("only backend contribution and management of own backends can be delegated")
			}
			if input.capabilities&flag != 0 {
				return input, invalidInput("duplicate delegated capability")
			}
			input.capabilities |= flag
		}
	case "accept", "revoke":
		id, _ := body["invitation_id"].(json.Number)
		input.id, _ = id.Int64()
		if len(body) != 2 || input.id < 1 {
			return input, invalidInput("a valid invitation ID is required")
		}
	default:
		return input, invalidInput("unknown delegation action")
	}
	return input, nil
}

type delegationRecord struct {
	id, created, expires int64
	accepted, revoked    sql.NullInt64
	flags                delegatedCapabilities
	grantee, issuer      string
	proof                certificateKey
	ca                   [sha256.Size]byte
}

const delegationSelect = `SELECT id, created_at, expires_at, accepted_at, revoked_at,
	capabilities, grantee, issuer, issuer_domain, issuer_spki, issuer_certificate, issuer_ca FROM delegations`

func readDelegation(row rowScanner) (delegationRecord, error) {
	var record delegationRecord
	var spki, cert, ca []byte
	err := row.Scan(&record.id, &record.created, &record.expires, &record.accepted, &record.revoked,
		&record.flags, &record.grantee, &record.issuer, &record.proof.credential.domain, &spki, &cert, &ca)
	copy(record.proof.credential.spki[:], spki)
	copy(record.proof.fingerprint[:], cert)
	copy(record.ca[:], ca)
	return record, err
}

type delegationResponse struct {
	ID           int64        `json:"invitation_id"`
	Issuer       string       `json:"issuer"`
	Principal    string       `json:"principal_id"`
	Capabilities []permission `json:"capabilities"`
	Status       string       `json:"status"`
	ExpiresAt    int64        `json:"expires_at"`
}

func (d delegationRecord) response(now int64) delegationResponse {
	status := "pending"
	switch {
	case d.revoked.Valid:
		status = "revoked"
	case d.expires <= now:
		status = "expired"
	case d.accepted.Valid:
		status = "accepted"
	}
	capabilities := make([]permission, 0, 2)
	if d.flags&delegateContribute != 0 {
		capabilities = append(capabilities, backendContribute)
	}
	if d.flags&delegateManageOwn != 0 {
		capabilities = append(capabilities, backendManageOwn)
	}
	return delegationResponse{d.id, d.issuer, d.grantee, capabilities, status, d.expires}
}

func (g *Gate) delegationCeiling(i authenticatedIdentity, target resourceAccess) delegatedCapabilities {
	if !target.shared || target.contributionsPaused || !g.authorization.allows(i, serviceDelegate, target) {
		return 0
	}
	var ceiling delegatedCapabilities
	target.backendOwner = i.principalID
	if g.authorization.allows(i, backendContribute, target) {
		ceiling |= delegateContribute
	}
	if g.authorization.allows(i, backendManageOwn, target) {
		ceiling |= delegateManageOwn
	}
	return ceiling
}

func (g *Gate) liveDelegation(ctx context.Context, tx *sql.Tx, target resourceAccess, d delegationRecord, now int64) (delegatedCapabilities, error) {
	if d.issuer != target.serviceOwner || d.revoked.Valid || d.expires <= now ||
		g.domainsByCA[d.ca] != d.proof.credential.domain {
		return 0, nil
	}
	issuer, err := g.resolveCredential(ctx, tx, d.proof)
	if errors.Is(err, errUnauthenticated) || err == nil && issuer.principalID != d.issuer {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	// The issuer's delegable capabilities use the owner role and current
	// administrator policy, never a captured SAN resource grant.
	issuer.certificate = &x509.Certificate{}
	return d.flags & g.delegationCeiling(issuer, target), nil
}

// Resolve invitations in the same transaction as the authorization decision.
// A valid certificate grant can independently authorize its own operation.
func (g *Gate) loadDelegation(ctx context.Context, tx *sql.Tx, identity authenticatedIdentity, target *resourceAccess) error {
	if !target.shared || target.contributionsPaused || target.managementDenied || target.serviceOwner == identity.principalID ||
		hasCertificateGrant(identity, "resource:"+target.name) {
		return nil
	}
	now := time.Now().Unix()
	record, err := readDelegation(tx.QueryRowContext(ctx, delegationSelect+` WHERE service_name = ? AND grantee = ? AND issuer = ?
		AND accepted_at IS NOT NULL AND revoked_at IS NULL AND expires_at > ? ORDER BY id DESC LIMIT 1`,
		target.name, identity.principalID, target.serviceOwner, now))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	target.delegation, err = g.liveDelegation(ctx, tx, *target, record, now)
	return err
}

func (h *Handler) serveDelegations(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity, name string) *apiProblem {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return invalidInput("this endpoint does not accept query parameters")
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		return &apiProblem{http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed"}
	}
	var input delegationInput
	var condition revisionCondition
	if r.Method == http.MethodPost {
		if !h.allowAPIMutation(w) {
			return rateLimitProblem()
		}
		var problem *apiProblem
		input, problem = parseDelegation(w, r)
		if problem != nil {
			return problem
		}
		condition, problem = requestedRevision(r.Header)
		if problem != nil {
			return problem
		}
		if input.action == "invite" && condition.match == 0 {
			return revisionFailed()
		}
		if event := requestAudit(r.Context()); event != nil {
			event.Action = "delegation_" + input.action
		}
		if problem := h.beginRequestAudit(r); problem != nil {
			return problem
		}
	}
	g, ctx := h.gate, r.Context()
	store := g.store.Load()
	if store == nil {
		return apiUnavailable()
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return apiUnavailable()
	}
	defer tx.Rollback()
	if problem := g.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return problem
	}
	s, err := findSharedHTTPService(ctx, tx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return apiNotFound()
	}
	if err != nil {
		return apiUnavailable()
	}
	target := s.access()
	owner := g.authorization.allows(identity, serviceDelegate, target)
	if r.Method == http.MethodGet {
		return readDelegations(w, ctx, tx, s, identity.principalID, owner)
	}
	if !condition.matches(s.revision) {
		return revisionFailed()
	}
	var record delegationRecord
	var problem *apiProblem
	status := http.StatusOK
	if input.action == "invite" {
		record, problem = g.inviteContributor(r, tx, s, target, identity, input)
		status = http.StatusCreated
	} else {
		record, problem = g.decideInvitation(ctx, tx, s, target, identity, owner, input)
	}
	if problem != nil {
		return problem
	}
	if err := tx.Commit(); err != nil {
		return apiUnavailable()
	}
	writeAPIJSON(w, status, record.response(time.Now().Unix()))
	return nil
}

func readDelegations(w http.ResponseWriter, ctx context.Context, tx *sql.Tx, s httpService, principal string, owner bool) *apiProblem {
	rows, err := tx.QueryContext(ctx, delegationSelect+` WHERE service_name = ? AND (? OR grantee = ?)
		ORDER BY id DESC LIMIT 100`, s.name, owner, principal)
	if err != nil {
		return apiUnavailable()
	}
	defer rows.Close()
	results := make([]delegationResponse, 0)
	now := time.Now().Unix()
	for rows.Next() {
		record, err := readDelegation(rows)
		if err != nil {
			return apiUnavailable()
		}
		results = append(results, record.response(now))
	}
	if rows.Err() != nil {
		return apiUnavailable()
	}
	if !owner && len(results) == 0 {
		return apiNotFound()
	}
	w.Header().Set("ETag", revisionETag(s.revision))
	writeAPIJSON(w, http.StatusOK, struct {
		Invitations []delegationResponse `json:"invitations"`
	}{results})
	return nil
}

func (g *Gate) inviteContributor(r *http.Request, tx *sql.Tx, s httpService, target resourceAccess, identity authenticatedIdentity,
	input delegationInput) (delegationRecord, *apiProblem) {
	var record delegationRecord
	if input.grantee == identity.principalID || input.capabilities&g.delegationCeiling(identity, target) != input.capabilities {
		return record, apiDenied()
	}
	ctx := r.Context()
	now := time.Now().Unix()
	var active, exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM principals WHERE id = ? AND status = 'active'),
		EXISTS (SELECT 1 FROM delegations WHERE service_name = ? AND issuer = ? AND grantee = ? AND revoked_at IS NULL AND expires_at > ?)`,
		input.grantee, s.name, identity.principalID, input.grantee, now).Scan(&active, &exists); err != nil {
		return record, apiUnavailable()
	}
	if !active {
		return record, apiNotFound()
	}
	if exists {
		return record, &apiProblem{http.StatusConflict, "invitation_exists", "revoke the current invitation before replacing it"}
	}
	ca, proofExpiry, ok := g.verifiedIssuer(r, identity.trustDomain)
	expires := min(now+input.ttl, proofExpiry.Unix())
	if !ok || expires <= now {
		return record, apiDenied()
	}
	spki := sha256.Sum256(identity.certificate.RawSubjectPublicKeyInfo)
	err := tx.QueryRowContext(ctx, `INSERT INTO delegations
		(service_name, issuer, grantee, issuer_domain, issuer_spki, issuer_certificate, issuer_ca, capabilities, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`, s.name, identity.principalID, input.grantee, identity.trustDomain,
		spki[:], identity.certificateFingerprint[:], ca[:], input.capabilities, now, expires).Scan(&record.id)
	if err != nil {
		return record, apiUnavailable()
	}
	record.issuer, record.grantee, record.flags, record.expires = identity.principalID, input.grantee, input.capabilities, expires
	return record, nil
}

func (g *Gate) decideInvitation(ctx context.Context, tx *sql.Tx, s httpService, target resourceAccess, identity authenticatedIdentity,
	owner bool, input delegationInput) (delegationRecord, *apiProblem) {
	record, err := readDelegation(tx.QueryRowContext(ctx, delegationSelect+" WHERE id = ? AND service_name = ?", input.id, s.name))
	if errors.Is(err, sql.ErrNoRows) {
		return record, apiNotFound()
	}
	if err != nil {
		return record, apiUnavailable()
	}
	if record.grantee != identity.principalID && !(owner && input.action == "revoke") {
		return record, apiNotFound()
	}
	now := time.Now().Unix()
	if input.action == "revoke" {
		_, err = tx.ExecContext(ctx, "UPDATE delegations SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", now, record.id)
		record.revoked = sql.NullInt64{Int64: now, Valid: true}
	} else {
		live, err := g.liveDelegation(ctx, tx, target, record, now)
		if err != nil {
			return record, apiUnavailable()
		}
		if live != record.flags || !g.granteeCanAccept(identity, target, live) {
			return record, apiDenied()
		}
		_, err = tx.ExecContext(ctx, "UPDATE delegations SET accepted_at = COALESCE(accepted_at, ?) WHERE id = ?", now, record.id)
		if err != nil {
			return record, apiUnavailable()
		}
		record.accepted = sql.NullInt64{Int64: now, Valid: true}
	}
	if err != nil {
		return record, apiUnavailable()
	}
	return record, nil
}

func (g *Gate) granteeCanAccept(identity authenticatedIdentity, target resourceAccess, flags delegatedCapabilities) bool {
	target.delegation = flags
	target.backendOwner = identity.principalID
	return (flags&delegateContribute == 0 || g.authorization.allows(identity, backendContribute, target)) &&
		(flags&delegateManageOwn == 0 || g.authorization.allows(identity, backendManageOwn, target))
}
