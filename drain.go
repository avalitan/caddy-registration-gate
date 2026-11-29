package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/caddyserver/caddy/v2"
)

const defaultDrainTimeout = 30 * time.Second

// DrainRule sets the waiting period for a service, a protocol, or both.
type DrainRule struct {
	Service  string         `json:"service,omitempty"`
	Protocol string         `json:"protocol,omitempty"`
	Timeout  caddy.Duration `json:"timeout"`
}

type drainScope struct{ service, protocol string }

func compileDrainPolicy(rules []DrainRule) (map[drainScope]time.Duration, error) {
	policy := make(map[drainScope]time.Duration)
	for _, rule := range rules {
		switch rule.Protocol {
		case "", "http", "tcp", "tls", "ssh":
		default:
			return nil, fmt.Errorf("invalid drain protocol %q", rule.Protocol)
		}
		key := drainScope{rule.Service, rule.Protocol}
		wait := time.Duration(rule.Timeout)
		if (rule.Service != "" && !configName.MatchString(rule.Service)) || wait < time.Second || wait > time.Hour || wait%time.Second != 0 || policy[key] != 0 {
			return nil, fmt.Errorf("drain timeouts must have a unique scope and be whole seconds from 1s through 1h")
		}
		policy[key] = wait
	}
	return policy, nil
}

func (g *Gate) drainTimeout(s httpService) time.Duration {
	protocol := s.l4Protocol
	if protocol == "" {
		protocol = "http"
	}
	for _, key := range []drainScope{{s.name, protocol}, {s.name, ""}, {"", protocol}, {}} {
		if wait := g.drainPolicy[key]; wait != 0 {
			return wait
		}
	}
	return defaultDrainTimeout
}

type trafficTransition struct {
	ID               int64      `json:"revocation_id"`
	Revision         int64      `json:"revision"`
	Service          string     `json:"service"`
	Backend          string     `json:"backend,omitempty"`
	Mode             string     `json:"mode"`
	WaitSeconds      int64      `json:"wait_seconds"`
	NewSessions      string     `json:"new_sessions"`
	ExistingSessions string     `json:"existing_sessions"`
	AppliedAt        *time.Time `json:"applied_at,omitempty"`
	Deadline         *time.Time `json:"deadline,omitempty"`
	ReportedAt       *time.Time `json:"reported_at,omitempty"`
}

const trafficTransitionSelect = `SELECT r.id, r.revision, r.target, r.backend, t.mode, t.wait_seconds,
	t.applied_ms, t.deadline_ms, t.reported_ms, o.status
	FROM traffic_transitions t JOIN revocations r ON r.id = t.revocation_id
	JOIN http_operations o ON o.id = r.revision`

func readTrafficTransition(row rowScanner) (trafficTransition, error) {
	var result trafficTransition
	var applied, deadline, reported sql.NullInt64
	var status string
	err := row.Scan(&result.ID, &result.Revision, &result.Service, &result.Backend, &result.Mode, &result.WaitSeconds,
		&applied, &deadline, &reported, &status)
	if err != nil {
		return result, err
	}
	result.NewSessions, result.ExistingSessions = "pending", "pending_withdrawal"
	switch {
	case applied.Valid:
		result.NewSessions, result.ExistingSessions = "withdrawn", "draining"
		start, end := time.UnixMilli(applied.Int64).UTC(), time.UnixMilli(deadline.Int64).UTC()
		result.AppliedAt, result.Deadline = &start, &end
		if reported.Valid {
			checked := time.UnixMilli(reported.Int64).UTC()
			result.ReportedAt, result.ExistingSessions = &checked, "closure_unavailable"
		}
	case status == "failed":
		result.NewSessions, result.ExistingSessions = "withdrawal_failed", "pending_withdrawal"
	}
	return result, nil
}

func readRecentTrafficTransitions(ctx context.Context, tx *sql.Tx) ([]trafficTransition, error) {
	rows, err := tx.QueryContext(ctx, trafficTransitionSelect+" ORDER BY r.id DESC LIMIT 20")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []trafficTransition
	for rows.Next() {
		item, err := readTrafficTransition(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// Start the waiting period only after the withdrawal has been acknowledged.
func activateTrafficTransitions(ctx context.Context, tx *sql.Tx, revision int64, now time.Time) (bool, error) {
	result, err := tx.ExecContext(ctx, `UPDATE traffic_transitions SET applied_ms = ?, deadline_ms = ? + wait_seconds * 1000
		WHERE applied_ms IS NULL AND revocation_id IN (SELECT id FROM revocations WHERE revision = ?)`,
		now.UnixMilli(), now.UnixMilli(), revision)
	if err != nil {
		return false, err
	}
	activated, err := result.RowsAffected()
	return activated > 0, err
}

// The installed Caddy modules have no scoped closer for an old route revision.
// Record that outcome once, with the original request and affected resource.
func reportDueTrafficTransitions(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events
		(created_at, request_id, principal_id, credential_id, action, resource, outcome, http_status, revision)
		SELECT ?, r.request_id, '', '', 'connection_closure',
			r.scope || '/' || r.target || CASE WHEN r.backend = '' THEN '' ELSE '/' || r.backend END,
			'unavailable', 0, r.revision
		FROM traffic_transitions t JOIN revocations r ON r.id = t.revocation_id
		WHERE t.reported_ms IS NULL AND t.deadline_ms <= ?`, now.Unix(), now.UnixMilli()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE traffic_transitions SET reported_ms = ?
		WHERE reported_ms IS NULL AND deadline_ms <= ?`, now.UnixMilli(), now.UnixMilli())
	return err
}

func (g *Gate) processTrafficTransitions(ctx context.Context, store *desiredStore, idle time.Duration) (time.Duration, error) {
	var next sql.NullInt64
	const nextDeadline = "SELECT min(deadline_ms) FROM traffic_transitions WHERE reported_ms IS NULL"
	if err := store.db.QueryRowContext(ctx, nextDeadline).Scan(&next); err != nil {
		return time.Second, err
	}
	if !next.Valid {
		return idle, nil
	}
	if remaining := time.Until(time.UnixMilli(next.Int64)); remaining > 0 {
		return min(remaining, idle), nil
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return time.Second, err
	}
	defer tx.Rollback()
	if err := reportDueTrafficTransitions(ctx, tx, time.Now()); err != nil {
		return time.Second, err
	}
	if err := tx.QueryRowContext(ctx, nextDeadline).Scan(&next); err != nil {
		return time.Second, err
	}
	if err := tx.Commit(); err != nil {
		return time.Second, err
	}
	if next.Valid {
		return max(0, min(time.Until(time.UnixMilli(next.Int64)), idle)), nil
	}
	return idle, nil
}

func (g *Gate) runTrafficTransitions(ctx context.Context, timer *time.Timer, store *desiredStore, idle time.Duration) {
	pass, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	next, err := g.processTrafficTransitions(pass, store, idle)
	if err != nil && !errors.Is(err, context.Canceled) {
		g.logger.Error("record connection closure outcome", "error", err)
	}
	timer.Reset(next)
}
