package registrationgate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const defaultReconcileInterval = 30 * time.Second

func (g *Gate) runHTTPReconciler(ctx context.Context, store *desiredStore) {
	defer func() {
		if _, err := desiredStores.Delete(store.scope.anchor); err != nil {
			g.logger.Error("release registration database", "error", err)
		}
	}()

	interval := time.Duration(g.ReconcileInterval)
	if interval == 0 {
		interval = defaultReconcileInterval
	}
	client := adminHTTPClient(g.AdminSocket)
	var lastError string
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		// Each pass has a deadline of its own. Stop can be called by the very
		// reload this pass initiated, before the Admin API acknowledges it.
		pass, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		err := g.reconcileHTTP(pass, store, client)
		cancel()
		if err == nil {
			lastError = ""
		} else if err.Error() != lastError {
			lastError = err.Error()
			g.logger.Warn("reconcile managed HTTP routes", "error", err)
		}
		timer.Reset(interval)
	}
}

func (g *Gate) reconcileHTTP(ctx context.Context, store *desiredStore, client *http.Client) error {
	if g.store.Load() != store || !store.httpMu.TryLock() {
		return nil
	}
	defer store.httpMu.Unlock()

	op, err := lastHTTPOperation(ctx, store.db)
	if err != nil {
		return fmt.Errorf("read operation journal: %w", err)
	}
	view, err := g.readManagedHTTP(ctx, client)
	if err != nil {
		return err
	}
	if g.store.Load() != store {
		return nil
	}

	if op.id != 0 && op.status == "applied" && view.activeHash == op.desired {
		return g.expireHTTPLeases(ctx, store, client, view, time.Now())
	}
	if op.id == 0 {
		emptyHash, _ := managedRoutesHash([]any{})
		if view.activeHash != emptyHash {
			return fmt.Errorf("managed anchor is not empty before the first revision: %w", errManagedConflict)
		}
		return nil
	}

	var svc httpService
	unresolved := op.status != "applied"
	if unresolved {
		if op.name == "" {
			var count, matching int
			err := store.db.QueryRowContext(ctx, `SELECT count(*), count(s.name) FROM http_operation_resources r
				LEFT JOIN services s ON s.name = r.service_name AND s.revision = r.operation_id
				WHERE r.operation_id = ?`, op.id).Scan(&count, &matching)
			if err != nil || count == 0 || matching != count {
				return fmt.Errorf("operation %d has incomplete lifecycle targets", op.id)
			}
			svc.revision = op.id
		} else {
			svc, err = readHTTPService(store.db.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", op.name))
			if err != nil || svc.revision != op.id || svc.deleting != (op.action == "delete") {
				return fmt.Errorf("operation %d has no matching desired service", op.id)
			}
		}
	}

	routes, err := g.reconcileDesiredHTTP(ctx, store, view, op)
	if g.store.Load() != store {
		return nil
	}
	candidateValid := err == nil
	switch {
	case err != nil && !errors.Is(err, errManagedConflict) && !errors.Is(err, errForbidden):
		return err
	case err == nil && view.activeHash == op.desired:
		return g.confirmHTTPChange(ctx, store, svc, "applied")
	case err == nil:
		status, applyErr := view.apply(ctx, client, routes)
		if applyErr != nil {
			return fmt.Errorf("apply revision %d: %w", op.id, applyErr)
		}
		if status == http.StatusPreconditionFailed {
			// The root ETag changed. The next pass can start with a fresh view.
			return nil
		}
		if status >= 200 && status < 300 {
			if unresolved {
				return g.confirmHTTPChange(ctx, store, svc, "applied")
			}
			return nil
		}
		err = fmt.Errorf("Caddy rejected revision %d with HTTP %d", op.id, status)
	}
	if !unresolved {
		return err
	}
	if op.status != "failed" {
		if confirmErr := g.confirmHTTPChange(ctx, store, svc, "failed"); confirmErr != nil {
			return errors.Join(err, confirmErr)
		}
	}
	if op.name == "" || op.expiresBackends {
		// An older snapshot can contain a route or backend this revision withdrew.
		return err
	}

	// Compare against a fresh document after rejection. Caddy normally keeps
	// the previous config, but the live anchor may already have drifted.
	view, readErr := g.readManagedHTTP(ctx, client)
	if readErr != nil {
		return errors.Join(err, readErr)
	}
	if candidateValid && view.activeHash == op.desired {
		// A later pass can validate and acknowledge the observed revision.
		return err
	}
	return errors.Join(err, g.recoverHTTP(ctx, store, client, view, op))
}

func (g *Gate) readManagedHTTP(ctx context.Context, client *http.Client) (*managedHTTPView, error) {
	return readManagedHTTP(ctx, client, g.HTTPRegistration.Listener, g.ManagedAnchor)
}

func (g *Gate) reconcileDesiredHTTP(ctx context.Context, store *desiredStore, view *managedHTTPView, op httpOperation) ([]any, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	routes, normalized, err := g.renderHTTPRoutes(ctx, tx, view)
	if err != nil {
		return nil, fmt.Errorf("render desired revision %d: %w", op.id, err)
	}
	digest, err := managedRoutesHash(routes)
	if err != nil {
		return nil, err
	}
	if digest != op.desired {
		return nil, fmt.Errorf("desired revision %d differs from its journal digest: %w", op.id, errManagedConflict)
	}
	if op.status != "applied" {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM config_snapshots WHERE revision = ?)", op.id).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			if err := saveHTTPSnapshot(ctx, tx, op.id, normalized, routes, digest); err != nil {
				return nil, err
			}
		}
	}
	return routes, tx.Commit()
}

func (g *Gate) recoverHTTP(ctx context.Context, store *desiredStore, client *http.Client, view *managedHTTPView, op httpOperation) error {
	empty := []any{}
	emptyHash, _ := managedRoutesHash(empty)
	expected := op.before
	if view.activeHash == expected || g.store.Load() != store {
		return nil
	}

	routes := empty
	if expected != emptyHash {
		var err error
		routes, err = g.loadRecoveryRoutes(ctx, store.db, view, expected)
		if err != nil {
			return fmt.Errorf("restore last applied revision: %w", err)
		}
	}
	status, err := view.apply(ctx, client, routes)
	if err != nil {
		return fmt.Errorf("restore last applied revision: %w", err)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("restore last applied revision: Caddy returned HTTP %d", status)
	}
	return nil
}

func (g *Gate) loadRecoveryRoutes(ctx context.Context, db *sql.DB, view *managedHTTPView, expected string) ([]any, error) {
	var input, digest string
	var generatorVersion, schemaVersion int
	err := db.QueryRowContext(ctx, `
		SELECT s.normalized_input, s.digest, s.generator_version, s.schema_version
		FROM config_snapshots s JOIN http_operations o ON o.id = s.revision
		WHERE o.id = (SELECT max(id) FROM http_operations WHERE status = 'applied')
			AND o.desired_hash = ?`, expected).Scan(&input, &digest, &generatorVersion, &schemaVersion)
	if err != nil {
		return nil, err
	}
	if generatorVersion != httpSnapshotGeneratorVersion || schemaVersion != httpSnapshotSchemaVersion || digest != expected {
		return nil, fmt.Errorf("unsupported or inconsistent recovery snapshot")
	}

	var registrations []normalizedHTTPRegistration
	if err := json.Unmarshal([]byte(input), &registrations); err != nil {
		return nil, fmt.Errorf("decode recovery snapshot: %w", err)
	}
	routes, err := g.renderHTTPRegistrations(registrations, view)
	if err != nil {
		return nil, err
	}
	actual, err := managedRoutesHash(routes)
	if err != nil {
		return nil, err
	}
	if actual != expected {
		return nil, fmt.Errorf("recovery routes differ from their journal digest")
	}
	return routes, nil
}
