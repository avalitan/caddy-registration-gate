package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"
)

func validContributionReview(service httpService, decision string) bool {
	if service.mode == "shared" {
		return decision == "retain" || decision == "pause"
	}
	return decision == ""
}

func writeNomination(ctx context.Context, tx *sql.Tx, s httpService, input takeoverInput) (takeoverResult, *apiProblem) {
	result := takeoverResult{Revision: s.revision}
	if input.action == "withdraw" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM service_successors WHERE service_name = ?", s.name); err != nil {
			return result, apiUnavailable()
		}
		result.Status = "withdrawn"
		return result, nil
	}
	if !validContributionReview(s, input.contributions) {
		return result, invalidInput("shared nominations require explicit contribution review")
	}
	var eligible bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM principals WHERE id = ? AND status = 'active')",
		input.principal).Scan(&eligible); err != nil {
		return result, apiUnavailable()
	}
	if !eligible || input.principal == s.owner {
		return result, apiDenied()
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO service_successors (service_name, nominated_by, successor, delay_seconds, contributions, created_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(service_name) DO UPDATE SET nominated_by = excluded.nominated_by,
		successor = excluded.successor, delay_seconds = excluded.delay_seconds, contributions = excluded.contributions,
		created_at = excluded.created_at`, s.name, s.owner, input.principal, input.delay, input.contributions, time.Now().Unix()); err != nil {
		return result, apiUnavailable()
	}
	result.Status = "nominated"
	return result, nil
}

func readNomination(ctx context.Context, tx *sql.Tx, s httpService) (*successorNomination, error) {
	var entry successorNomination
	err := tx.QueryRowContext(ctx, `SELECT successor, delay_seconds, contributions FROM service_successors
		WHERE service_name = ? AND nominated_by = ?`, s.name, s.owner).Scan(&entry.Principal, &entry.Delay, &entry.Contributions)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &entry, err
}

func eligibleNomination(ctx context.Context, tx *sql.Tx, s httpService, principal string) (*successorNomination, *apiProblem) {
	entry, err := readNomination(ctx, tx, s)
	if err != nil {
		return nil, apiUnavailable()
	}
	if entry == nil || entry.Principal != principal {
		return nil, apiDenied()
	}
	var eligible bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM principals
		WHERE id = ? AND status IN ('suspended', 'revoked') AND disabled_at + ? <= ?)`,
		s.owner, entry.Delay, time.Now().Unix()).Scan(&eligible); err != nil {
		return nil, apiUnavailable()
	}
	if !eligible {
		return nil, &apiProblem{http.StatusConflict, "succession_ineligible", "the owner has not met the succession conditions"}
	}
	return entry, nil
}

func (g *Gate) transferService(ctx context.Context, tx *sql.Tx, view *managedHTTPView, s httpService, successor authenticatedIdentity,
	requestID int64, method, contributions string, leaseLimit int64) (takeoverResult, preparedHTTPChange, *apiProblem) {
	var result takeoverResult
	var change preparedHTTPChange
	if !validContributionReview(s, contributions) {
		return result, change, invalidInput("shared transfers require explicit contribution review")
	}
	if s.source == "unix" && !g.authorization.permits(successor, upstreamUnix, s.name) {
		return result, change, apiDenied()
	}
	if problem := checkSharedAnchor(ctx, tx, view); problem != nil {
		return result, change, problem
	}
	op, err := beginHTTPChange(ctx, tx, "", "put", 0, view.activeHash)
	if err != nil {
		return result, change, apiUnavailable()
	}
	if err := recordHTTPResourceRevision(ctx, tx, op.id, s); err != nil {
		return result, change, apiUnavailable()
	}
	// Service-level flags belong to the registration. Only the former
	// principal's own suspension is removed by the ownership change.
	if _, err := tx.ExecContext(ctx, `UPDATE services SET owner_principal_id = ?, principal_suspended = 0,
		contributions_paused = ? WHERE name = ?`, successor.principalID, contributions == "pause", s.name); err != nil {
		return result, change, apiUnavailable()
	}
	if s.mode == "independent" {
		if err := g.transferServiceLease(ctx, tx, s.name, successor.principalID, leaseLimit); err != nil {
			return result, change, apiUnavailable()
		}
	}
	if requestID != 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE takeover_requests SET status = 'approved', decision = ?, result_revision = ?
			WHERE id = ?`, method, op.id, requestID); err != nil {
			return result, change, apiUnavailable()
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE takeover_requests SET status = 'stale', decision = 'owner_changed'
		WHERE service_name = ? AND status = 'pending'`, s.name); err != nil {
		return result, change, apiUnavailable()
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM service_successors WHERE service_name = ?", s.name); err != nil {
		return result, change, apiUnavailable()
	}
	if _, err := tx.ExecContext(ctx, "UPDATE delegations SET revoked_at = ? WHERE service_name = ? AND revoked_at IS NULL", time.Now().Unix(), s.name); err != nil {
		return result, change, apiUnavailable()
	}
	var correlation string
	if event := requestAudit(ctx); event != nil {
		correlation = event.ID
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO takeover_transfers VALUES (?, ?, ?, ?, ?, ?, ?)`,
		op.id, s.name, s.owner, successor.principalID, method, contributions, correlation); err != nil {
		return result, change, apiUnavailable()
	}
	result = takeoverResult{RequestID: requestID, Status: "transferred", Revision: op.id}
	change, problem := g.finishHTTPChange(ctx, tx, view, preparedHTTPChange{service: httpService{revision: op.id}}, op)
	return result, change, problem
}

func (g *Gate) transferServiceLease(ctx context.Context, tx *sql.Tx, name, successor string, leaseLimit int64) error {
	var restricted bool
	if err := tx.QueryRowContext(ctx, "SELECT management_denied OR routing_disabled FROM services WHERE name = ?", name).Scan(&restricted); err != nil {
		return err
	}
	if restricted {
		_, err := tx.ExecContext(ctx, "UPDATE leases SET renewer_principal_id = ? WHERE service_name = ? AND backend_name IS NULL", successor, name)
		return err
	}
	now := time.Now()
	expiry, policy := now.Add(defaultHTTPLeaseTTL).Unix(), "default"
	if g.LeaseCapToCertificate {
		expiry, policy = min(expiry, leaseLimit), "certificate"
	}
	if expiry <= now.Unix() {
		return errors.New("successor credential expires before the transfer can apply")
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO leases (service_name, backend_name, renewer_principal_id, expires_at, last_heartbeat_at, policy)
		VALUES (?, NULL, ?, ?, ?, ?) ON CONFLICT (service_name) WHERE backend_name IS NULL DO UPDATE SET
		renewer_principal_id = excluded.renewer_principal_id, expires_at = excluded.expires_at,
		last_heartbeat_at = excluded.last_heartbeat_at, policy = excluded.policy`,
		name, successor, expiry, now.Unix(), policy)
	return err
}

// Run only with the shared HTTP writer lock and an observed applied anchor.
func (g *Gate) processAutomaticSuccession(ctx context.Context, store *desiredStore, client *http.Client, view *managedHTTPView) (bool, error) {
	if !g.AutomaticSuccession {
		return false, nil
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var name string
	var id int64
	now := time.Now().Unix()
	err = tx.QueryRowContext(ctx, `SELECT s.name, q.id FROM service_successors n
		JOIN services s ON s.name = n.service_name AND s.owner_principal_id = n.nominated_by
		JOIN principals p ON p.id = s.owner_principal_id
		JOIN takeover_requests q ON q.service_name = s.name AND q.expected_owner = s.owner_principal_id
			AND q.service_revision = s.revision AND q.requester = n.successor
		WHERE q.status = 'pending' AND q.expires_at > ? AND p.status IN ('suspended', 'revoked')
			AND p.disabled_at + n.delay_seconds <= ?
		ORDER BY q.id LIMIT 1`, now, now).Scan(&name, &id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if g.store.Load() != store {
		return false, nil
	}
	s, problem := takeoverService(ctx, tx, name)
	if problem != nil {
		return false, fmt.Errorf("read succession service: %s", problem.code)
	}
	consent, problem := readTakeoverConsent(ctx, tx, s, id)
	if problem != nil {
		return false, fmt.Errorf("read succession consent: %s", problem.code)
	}
	successor, problem := g.verifyTakeoverConsent(ctx, tx, s, consent)
	if problem != nil {
		if problem.status == http.StatusForbidden {
			if _, err := tx.ExecContext(ctx, "UPDATE takeover_requests SET status = 'stale', decision = 'authorization_changed' WHERE id = ?", id); err != nil {
				return false, err
			}
			if event := requestAudit(ctx); event != nil {
				event.Action, event.Resource, event.Outcome = "service_takeover", name, "authorization_changed"
			}
			return false, tx.Commit()
		}
		return false, fmt.Errorf("verify succession consent: %s", problem.code)
	}
	nomination, problem := eligibleNomination(ctx, tx, s, successor.principalID)
	if problem != nil {
		return false, fmt.Errorf("check succession conditions: %s", problem.code)
	}
	if event := requestAudit(ctx); event != nil {
		event.Action, event.Resource = "service_takeover", name
	}
	_, change, problem := g.transferService(ctx, tx, view, s, successor, id, "automatic", nomination.Contributions, consent.ExpiresAt)
	if problem != nil {
		return false, fmt.Errorf("journal automatic succession: %s", problem.code)
	}
	applied, problem := g.applyHTTPChange(ctx, store, client, view, change)
	if problem != nil {
		return true, fmt.Errorf("apply automatic succession: %s", problem.code)
	}
	if applied {
		markReconciliation(ctx, "transferred")
	} else {
		markReconciliation(ctx, "pending")
	}
	return true, nil
}
