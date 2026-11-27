package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const defaultHTTPBackendCleanupInterval = 10 * time.Minute

func (g *Gate) expireHTTPBackends(ctx context.Context, store *desiredStore, client *http.Client, view *managedHTTPView, now time.Time) error {
	interval := defaultHTTPBackendCleanupInterval
	if g.BackendCleanupInterval != nil {
		interval = time.Duration(*g.BackendCleanupInterval)
	}
	if interval == 0 || now.Before(store.lastBackendCleanup.Add(interval)) {
		return nil
	}

	change, err := g.prepareExpiredHTTPBackends(ctx, store, view, now.Unix())
	if err != nil {
		return err
	}
	if change.service.revision == 0 {
		store.lastBackendCleanup = now
		return nil
	}
	if _, problem := g.applyHTTPChange(ctx, store, client, view, change); problem != nil {
		return fmt.Errorf("apply backend expiry for %q: %s", change.service.name, problem.code)
	}
	return nil
}

func (g *Gate) prepareExpiredHTTPBackends(ctx context.Context, store *desiredStore, view *managedHTTPView, cutoff int64) (preparedHTTPChange, error) {
	var change preparedHTTPChange
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return change, err
	}
	defer tx.Rollback()
	if g.store.Load() != store {
		return change, nil
	}

	var name string
	err = tx.QueryRowContext(ctx, `
		SELECT l.service_name FROM leases l JOIN shared_http_backends b
		ON b.service_name = l.service_name AND b.instance_name = l.backend_name
		WHERE l.expires_at <= ?
		UNION SELECT sh.name FROM shared_http_services sh WHERE sh.delete_when_empty = 1
		AND NOT EXISTS (SELECT 1 FROM config_snapshot_pins)
		ORDER BY 1 LIMIT 1`, cutoff).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return change, nil
	}
	if err != nil {
		return change, err
	}
	s, err := findSharedHTTPService(ctx, tx, name)
	if err != nil {
		return change, err
	}
	if problem := checkSharedAnchor(ctx, tx, view); problem != nil {
		return change, fmt.Errorf("cannot expire backends for %q: %s", name, problem.code)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM backends WHERE service_name = ? AND instance_name IN (
			SELECT l.backend_name FROM leases l JOIN shared_http_backends b
			ON b.service_name = l.service_name AND b.instance_name = l.backend_name
			WHERE l.service_name = ? AND l.expires_at <= ?)`, name, name, cutoff); err != nil {
		return change, err
	}
	if err := markEmptySharedHTTPService(ctx, tx, &s); err != nil {
		return change, err
	}
	op, err := reviseSharedHTTPService(ctx, tx, view, &s)
	if err != nil {
		return change, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE http_operations SET expires_backends = 1 WHERE id = ?", op.id); err != nil {
		return change, err
	}
	change, problem := g.finishHTTPChange(ctx, tx, view, preparedHTTPChange{service: s}, op)
	if problem != nil {
		return change, fmt.Errorf("prepare backend expiry for %q: %s", name, problem.code)
	}
	return change, nil
}
