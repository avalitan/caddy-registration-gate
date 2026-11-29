package registrationgate

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const defaultReconcileInterval = 30 * time.Second

var errReconcileRejected = errors.New("Caddy rejected reconciliation")
var errReconcileObservation = errors.New("Caddy configuration observation failed")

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
	trafficTimer := time.NewTimer(0)
	defer trafficTimer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-store.trafficWake:
			g.runTrafficTransitions(ctx, trafficTimer, store, interval)
			continue
		case <-trafficTimer.C:
			g.runTrafficTransitions(ctx, trafficTimer, store, interval)
			continue
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		// Each pass has a deadline of its own. Stop can be called by the very
		// reload this pass initiated, before the Admin API acknowledges it.
		deadline, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		event := &auditRequest{ID: rand.Text(), Action: "reconciliation", store: store}
		pass := context.WithValue(deadline, auditContextKey{}, event)
		err := g.reconcileHTTP(pass, store, client)
		cancel()
		if err == nil {
			lastError = ""
		} else {
			code := reconciliationCode(err)
			if code != lastError || event.recovery != "" {
				event.Outcome = code
			}
			lastError = code
		}
		if event.Outcome != "" {
			g.reportReconciliation(*event)
		}
		if event.recovery != "" {
			recovery := *event
			recovery.Action, recovery.Outcome = "recovery", event.recovery
			g.reportReconciliation(recovery)
		}
		timer.Reset(interval)
	}
}

func reconciliationCode(err error) string {
	switch {
	case errors.Is(err, errManagedConflict):
		return "config_conflict"
	case errors.Is(err, errForbidden):
		return "policy_denied"
	case errors.Is(err, errReconcileObservation):
		return "observation_failed"
	case errors.Is(err, errReconcileRejected):
		return "apply_rejected"
	default:
		return "reconciliation_failed"
	}
}

func (g *Gate) reportReconciliation(event auditRequest) {
	err := g.publishAudit(event)
	g.logger.Info("registration reconciliation", "request_id", event.ID, "action", event.Action,
		"outcome", event.Outcome, "revision", event.Revision, "stored", err == nil)
}

func markReconciliation(ctx context.Context, outcome string) {
	if event := requestAudit(ctx); event != nil {
		event.Outcome = outcome
	}
}

type maintenanceResult struct {
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"`
	Failed  bool      `json:"failed"`
}

func (g *Gate) reconcileHTTP(ctx context.Context, store *desiredStore, client *http.Client) (err error) {
	if g.store.Load() != store || !store.httpMu.TryLock() {
		return nil
	}
	defer store.httpMu.Unlock()
	defer func() {
		outcome := "healthy"
		if event := requestAudit(ctx); event != nil && event.Outcome != "" {
			outcome = event.Outcome
		}
		if err != nil {
			outcome = reconciliationCode(err)
		}
		store.reconciliation.Store(&maintenanceResult{time.Now().UTC(), outcome, err != nil})
	}()

	op, err := lastHTTPOperation(ctx, store.db)
	if err != nil {
		return fmt.Errorf("read operation journal: %w", err)
	}
	if event := requestAudit(ctx); event != nil {
		event.Revision = op.id
	}
	view, err := g.readManagedHTTP(ctx, client)
	if err != nil {
		return errors.Join(errReconcileObservation, err)
	}
	if g.store.Load() != store {
		return nil
	}

	if op.id != 0 && op.status == "applied" && view.activeHash == op.desired {
		if changed, err := g.processAutomaticSuccession(ctx, store, client, view); changed || err != nil {
			return err
		}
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
		if err := g.confirmHTTPChange(ctx, store, svc, "applied"); err != nil {
			return err
		}
		markReconciliation(ctx, "already_active")
		return nil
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
				if err := g.confirmHTTPChange(ctx, store, svc, "applied"); err != nil {
					return err
				}
				markReconciliation(ctx, "revision_applied")
				return nil
			}
			markReconciliation(ctx, "drift_repaired")
			return nil
		}
		err = fmt.Errorf("%w for revision %d with HTTP %d", errReconcileRejected, op.id, status)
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
		if event := requestAudit(ctx); event != nil {
			event.recovery = "withheld_for_withdrawal"
		}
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
	needed := view.activeHash != op.before
	recoveryErr := g.recoverHTTP(ctx, store, client, view, op)
	if event := requestAudit(ctx); event != nil {
		switch {
		case recoveryErr != nil:
			event.recovery = "restore_failed"
		case !needed:
			event.recovery = "last_applied_preserved"
		}
	}
	return errors.Join(err, recoveryErr)
}

func (g *Gate) readManagedHTTP(ctx context.Context, client *http.Client) (*managedHTTPView, error) {
	if g.L4Registration == nil {
		return readManagedHTTP(ctx, client, g.HTTPRegistration.Listener, g.ManagedAnchor)
	}
	root, tag, err := readAdminConfig(ctx, client)
	if err != nil {
		return nil, err
	}
	store := g.store.Load()
	if store == nil {
		return nil, errReconcileObservation
	}
	return g.inspectManagedRoutes(ctx, root, tag, store.db)
}

func (g *Gate) inspectManagedRoutes(ctx context.Context, root map[string]any, tag string, db *sql.DB) (*managedHTTPView, error) {
	view, err := inspectManagedHTTP(root, g.HTTPRegistration.Listener, g.ManagedAnchor, tag)
	if err != nil || g.L4Registration == nil {
		return view, err
	}
	view.l4, err = g.managedL4View(ctx, root, db)
	if err != nil {
		return nil, err
	}
	routes, _ := view.anchor["routes"].([]any)
	if routes == nil {
		routes = []any{}
	}
	view.activeHash, err = managedRoutesHash(includeL4State(routes, view.l4.active))
	return view, err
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
	if event := requestAudit(ctx); event != nil {
		event.recovery = "last_applied_restored"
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
