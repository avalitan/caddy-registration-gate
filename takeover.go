package registrationgate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

const takeoverLifetime = 24 * time.Hour
const maxSuccessionDelay = 30 * 24 * 60 * 60

type takeoverInput struct {
	action, principal, contributions string
	requestID, delay                 int64
}

func parseTakeover(w http.ResponseWriter, r *http.Request) (takeoverInput, *apiProblem) {
	var input takeoverInput
	body, problem := readJSONObject(w, r)
	if problem != nil {
		return input, problem
	}
	input.action, _ = body["action"].(string)
	var fields int
	switch input.action {
	case "request", "claim", "withdraw":
		fields = 1
	case "approve", "recover", "reject":
		number, _ := body["request_id"].(json.Number)
		input.requestID, _ = number.Int64()
		if input.requestID < 1 {
			return input, invalidInput("a valid takeover request ID is required")
		}
		fields = 2
	case "nominate":
		input.principal, _ = body["principal_id"].(string)
		number, _ := body["delay_seconds"].(json.Number)
		input.delay, _ = number.Int64()
		if !configName.MatchString(input.principal) || input.delay < 1 || input.delay > maxSuccessionDelay {
			return input, invalidInput("nomination requires an eligible principal and a delay from one second to thirty days")
		}
		fields = 3
	default:
		return input, invalidInput("unknown takeover action")
	}
	if value, exists := body["contributions"]; exists {
		if input.action != "approve" && input.action != "recover" && input.action != "nominate" {
			return input, invalidInput("contributions are reviewed on approval, recovery, or nomination")
		}
		fields++
		input.contributions, _ = value.(string)
		if input.contributions != "retain" && input.contributions != "pause" {
			return input, invalidInput("contributions must be retain or pause")
		}
	}
	if len(body) != fields {
		return input, invalidInput("invalid takeover fields")
	}
	return input, nil
}

type takeoverRecord struct {
	ID              int64  `json:"id"`
	Requester       string `json:"requester"`
	ServiceRevision int64  `json:"service_revision"`
	Status          string `json:"status"`
	Decision        string `json:"decision,omitempty"`
	ResultRevision  int64  `json:"result_revision,omitempty"`
	ExpiresAt       int64  `json:"expires_at"`
}

type takeoverConsent struct {
	takeoverRecord
	owner  string
	key    certificateKey
	issuer [sha256.Size]byte
}

type takeoverResult struct {
	RequestID int64  `json:"request_id,omitempty"`
	Status    string `json:"status"`
	Revision  int64  `json:"revision,omitempty"`
}

type successorNomination struct {
	Principal     string `json:"principal_id"`
	Delay         int64  `json:"delay_seconds"`
	Contributions string `json:"contributions,omitempty"`
}

func (g *Gate) takeoverAdmin(i authenticatedIdentity, service string) bool {
	return i.exactCertificate && g.authorization.permits(i, adminTakeover, service)
}

func (g *Gate) takeoverReceiver(i authenticatedIdentity, s httpService) bool {
	return g.authorization.allows(i, serviceTakeover, s.access())
}

func (g *Gate) takeoverOwner(i authenticatedIdentity, s httpService) bool {
	return g.authorization.allows(i, serviceTransfer, s.access())
}

func (h *Handler) serveTakeover(w http.ResponseWriter, r *http.Request, i authenticatedIdentity, name string) *apiProblem {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return invalidInput("this endpoint does not accept query parameters")
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		return &apiProblem{http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed"}
	}
	g := h.gate
	store := g.store.Load()
	if store == nil {
		return apiUnavailable()
	}
	if r.Method == http.MethodGet {
		return h.readTakeover(w, r, store, i, name)
	}
	if !store.adminWrites.Allow() {
		w.Header().Set("Retry-After", "1")
		return rateLimitProblem()
	}
	input, problem := parseTakeover(w, r)
	if problem != nil {
		return problem
	}
	condition, problem := requestedRevision(r.Header)
	if problem != nil {
		return problem
	}
	if condition.match == 0 {
		return revisionFailed()
	}
	if problem := h.beginRequestAudit(r); problem != nil {
		return problem
	}

	var view *managedHTTPView
	var client *http.Client
	switch input.action {
	case "approve", "recover", "claim":
		capability := serviceTransfer
		if input.action == "claim" {
			capability = serviceTakeover
		}
		permitted := g.authorization.permits(i, capability, name)
		if input.action == "recover" {
			permitted = g.takeoverAdmin(i, name)
		}
		if !permitted {
			return apiDenied()
		}
		if g.HTTPRegistration == nil || !store.httpMu.TryLock() {
			return apiUnavailable()
		}
		defer store.httpMu.Unlock()
		client = adminHTTPClient(g.AdminSocket)
		var err error
		view, err = g.readManagedHTTP(r.Context(), client)
		if errors.Is(err, errManagedConflict) {
			return managedConflict()
		}
		if err != nil {
			return apiUnavailable()
		}
	}
	result, change, problem := g.prepareTakeover(r, store, i, name, input, condition, view)
	if problem != nil {
		return problem
	}
	status := http.StatusOK
	if result.Status == "pending" {
		status = http.StatusAccepted
	}
	if change.service.revision != 0 {
		applied, problem := g.applyHTTPChange(r.Context(), store, client, view, change)
		if problem != nil {
			return problem
		}
		if !applied {
			status, result.Status = http.StatusAccepted, "pending_apply"
		}
	}
	writeAPIJSON(w, status, result)
	return nil
}

func takeoverService(ctx context.Context, tx *sql.Tx, name string) (httpService, *apiProblem) {
	s, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return s, apiNotFound()
	}
	if err != nil {
		return s, apiUnavailable()
	}
	if s.kind != "http" || s.deleting || (s.source == "" && s.template == "") {
		return s, apiNotFound()
	}
	return s, nil
}

func (h *Handler) readTakeover(w http.ResponseWriter, r *http.Request, store *desiredStore, identity authenticatedIdentity, name string) *apiProblem {
	g, ctx := h.gate, r.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return apiUnavailable()
	}
	defer tx.Rollback()
	if problem := g.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return problem
	}
	s, problem := takeoverService(ctx, tx, name)
	if problem != nil {
		return problem
	}
	admin, owner := g.takeoverAdmin(identity, name), g.takeoverOwner(identity, s)
	all := admin || owner
	if !all && !g.takeoverReceiver(identity, s) {
		return apiNotFound()
	}
	nominated, err := readNomination(ctx, tx, s)
	if err != nil {
		return apiUnavailable()
	}
	if nominated != nil && !all && nominated.Principal != identity.principalID {
		nominated = nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, requester, service_revision, status, decision, COALESCE(result_revision, 0), expires_at
		FROM takeover_requests WHERE service_name = ? AND (? OR requester = ? OR (? AND expected_owner = ?))
		ORDER BY id DESC LIMIT 100`, name, admin, identity.principalID, owner, identity.principalID)
	if err != nil {
		return apiUnavailable()
	}
	records := make([]takeoverRecord, 0)
	for rows.Next() {
		var record takeoverRecord
		if err := rows.Scan(&record.ID, &record.Requester, &record.ServiceRevision, &record.Status, &record.Decision,
			&record.ResultRevision, &record.ExpiresAt); err != nil {
			rows.Close()
			return apiUnavailable()
		}
		if record.Status == "pending" && (record.ServiceRevision != s.revision || record.ExpiresAt <= time.Now().Unix()) {
			record.Status = "stale"
		}
		records = append(records, record)
	}
	rows.Close()
	if rows.Err() != nil || tx.Commit() != nil {
		return apiUnavailable()
	}
	w.Header().Set("ETag", revisionETag(s.revision))
	writeAPIJSON(w, http.StatusOK, struct {
		Revision   int64                `json:"revision"`
		Requests   []takeoverRecord     `json:"requests"`
		Nomination *successorNomination `json:"nomination,omitempty"`
	}{s.revision, records, nominated})
	return nil
}

func (g *Gate) prepareTakeover(r *http.Request, store *desiredStore, identity authenticatedIdentity, name string,
	input takeoverInput, condition revisionCondition, view *managedHTTPView) (takeoverResult, preparedHTTPChange, *apiProblem) {
	var result takeoverResult
	var change preparedHTTPChange
	ctx := r.Context()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return result, change, apiUnavailable()
	}
	defer tx.Rollback()
	if problem := g.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return result, change, problem
	}
	s, problem := takeoverService(ctx, tx, name)
	if problem != nil {
		return result, change, problem
	}
	owner, admin := g.takeoverOwner(identity, s), g.takeoverAdmin(identity, name)
	receiver := g.takeoverReceiver(identity, s)
	if !owner && !admin && !receiver {
		return result, change, apiNotFound()
	}
	if !condition.matches(s.revision) || s.status != "applied" {
		return result, change, revisionFailed()
	}

	switch input.action {
	case "request":
		if !receiver {
			return result, change, apiDenied()
		}
		result, problem = g.requestTakeover(r, tx, s, identity)
	case "approve", "reject", "recover":
		if (input.action == "approve" && !owner) || (input.action == "recover" && !admin) ||
			(input.action == "reject" && !owner && !admin) {
			return result, change, apiDenied()
		}
		consent, problem := readTakeoverConsent(ctx, tx, s, input.requestID)
		if problem != nil {
			return result, change, problem
		}
		if input.action == "reject" {
			if _, err := tx.ExecContext(ctx, "UPDATE takeover_requests SET status = 'rejected', decision = 'rejected' WHERE id = ?", consent.ID); err != nil {
				return result, change, apiUnavailable()
			}
			result = takeoverResult{RequestID: consent.ID, Status: "rejected", Revision: s.revision}
			break
		}
		incoming, problem := g.verifyTakeoverConsent(ctx, tx, s, consent)
		if problem != nil {
			return result, change, problem
		}
		return g.transferService(ctx, tx, view, s, incoming, consent.ID, input.action, input.contributions, consent.ExpiresAt)
	case "nominate", "withdraw":
		if !owner {
			return result, change, apiDenied()
		}
		result, problem = writeNomination(ctx, tx, s, input)
	case "claim":
		if !receiver {
			return result, change, apiDenied()
		}
		nomination, problem := eligibleNomination(ctx, tx, s, identity.principalID)
		if problem != nil {
			return result, change, problem
		}
		return g.transferService(ctx, tx, view, s, identity, 0, "successor", nomination.Contributions, identity.certificate.NotAfter.Unix())
	}
	if problem != nil {
		return result, change, problem
	}
	if err := tx.Commit(); err != nil {
		return result, change, apiUnavailable()
	}
	return result, change, nil
}

func (g *Gate) requestTakeover(r *http.Request, tx *sql.Tx, s httpService, i authenticatedIdentity) (takeoverResult, *apiProblem) {
	ctx := r.Context()
	now := time.Now()
	issuer, proofExpiry, allowed := g.verifiedTakeoverIssuer(r, i.trustDomain)
	if !allowed {
		return takeoverResult{}, apiDenied()
	}
	var existing int64
	var certificate, recordedIssuer []byte
	err := tx.QueryRowContext(ctx, `SELECT id, certificate, issuer FROM takeover_requests WHERE service_name = ? AND service_revision = ?
		AND expected_owner = ? AND requester = ? AND status = 'pending' AND expires_at > ?`,
		s.name, s.revision, s.owner, i.principalID, now.Unix()).Scan(&existing, &certificate, &recordedIssuer)
	if err == nil && bytes.Equal(certificate, i.certificateFingerprint[:]) && bytes.Equal(recordedIssuer, issuer[:]) {
		return takeoverResult{RequestID: existing, Status: "pending", Revision: s.revision}, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return takeoverResult{}, apiUnavailable()
	}
	if existing != 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE takeover_requests SET status = 'stale', decision = 'consent_replaced' WHERE id = ?", existing); err != nil {
			return takeoverResult{}, apiUnavailable()
		}
	}
	expires := now.Add(takeoverLifetime)
	if i.certificate.NotAfter.Before(expires) {
		expires = i.certificate.NotAfter
	}
	if proofExpiry.Before(expires) {
		expires = proofExpiry
	}
	if expires.Unix() <= now.Unix() {
		return takeoverResult{}, apiDenied()
	}
	spki := sha256.Sum256(i.certificate.RawSubjectPublicKeyInfo)
	inserted, err := tx.ExecContext(ctx, `INSERT INTO takeover_requests
		(service_name, expected_owner, service_revision, requester, trust_domain, spki, certificate, issuer, expires_at, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`, s.name, s.owner, s.revision, i.principalID, i.trustDomain,
		spki[:], i.certificateFingerprint[:], issuer[:], expires.Unix(), now.Unix())
	if err != nil {
		return takeoverResult{}, apiUnavailable()
	}
	id, err := inserted.LastInsertId()
	if err != nil {
		return takeoverResult{}, apiUnavailable()
	}
	return takeoverResult{RequestID: id, Status: "pending", Revision: s.revision}, nil
}

func (g *Gate) verifiedTakeoverIssuer(r *http.Request, domain string) ([sha256.Size]byte, time.Time, bool) {
	for _, chain := range r.TLS.VerifiedChains {
		// Reuse the same verified leaf-to-CA binding as authentication.
		if len(chain) < 2 || !chain[0].Equal(r.TLS.PeerCertificates[0]) {
			continue
		}
		expires := chain[0].NotAfter
		for _, ca := range chain[1:] {
			if ca.NotAfter.Before(expires) {
				expires = ca.NotAfter
			}
		}
		for _, ca := range chain[1:] {
			fingerprint := sha256.Sum256(ca.Raw)
			if g.domainsByCA[fingerprint] == domain {
				return fingerprint, expires, true
			}
		}
	}
	return [sha256.Size]byte{}, time.Time{}, false
}

func readTakeoverConsent(ctx context.Context, tx *sql.Tx, s httpService, id int64) (takeoverConsent, *apiProblem) {
	var consent takeoverConsent
	var spki, certificate, issuer []byte
	consent.ID = id
	err := tx.QueryRowContext(ctx, `SELECT requester, expected_owner, service_revision, status, trust_domain, spki,
		certificate, issuer, expires_at FROM takeover_requests WHERE id = ? AND service_name = ?`, id, s.name).
		Scan(&consent.Requester, &consent.owner, &consent.ServiceRevision, &consent.Status, &consent.key.credential.domain,
			&spki, &certificate, &issuer, &consent.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return consent, apiNotFound()
	}
	if err != nil {
		return consent, apiUnavailable()
	}
	if consent.Status != "pending" || consent.owner != s.owner || consent.ServiceRevision != s.revision ||
		consent.ExpiresAt <= time.Now().Unix() {
		return consent, &apiProblem{http.StatusConflict, "stale_takeover", "the takeover request must match the current service revision"}
	}
	copy(consent.key.credential.spki[:], spki)
	copy(consent.key.fingerprint[:], certificate)
	copy(consent.issuer[:], issuer)
	return consent, nil
}

func (g *Gate) verifyTakeoverConsent(ctx context.Context, tx *sql.Tx, s httpService, consent takeoverConsent) (authenticatedIdentity, *apiProblem) {
	if g.domainsByCA[consent.issuer] != consent.key.credential.domain {
		return authenticatedIdentity{}, apiDenied()
	}
	identity, err := g.resolveCredential(ctx, tx, consent.key)
	if errors.Is(err, errUnauthenticated) {
		return authenticatedIdentity{}, apiDenied()
	}
	if err != nil {
		return authenticatedIdentity{}, apiUnavailable()
	}
	// Receiver permission depends on administrator rules, exact-certificate
	// approval and scope. It grants no SAN-derived capabilities.
	identity.certificate = &x509.Certificate{}
	if identity.principalID != consent.Requester || !g.takeoverReceiver(identity, s) {
		return authenticatedIdentity{}, apiDenied()
	}
	return identity, nil
}
