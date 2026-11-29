package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"
)

func (g *Gate) expireHTTPLeases(ctx context.Context, store *desiredStore, client *http.Client, view *managedHTTPView, now time.Time) (err error) {
	interval := g.httpLeaseCleanupInterval()
	if interval == 0 || now.Before(store.lastLeaseCleanup.Add(interval)) {
		return nil
	}
	outcome := "healthy"
	defer func() {
		if err != nil {
			outcome = "cleanup_failed"
		}
		store.leaseCleanup.Store(&maintenanceResult{time.Now().UTC(), outcome, err != nil})
	}()

	change, err := g.prepareExpiredHTTPLeases(ctx, store, view, now.Unix())
	if err != nil {
		return err
	}
	if change.service.revision == 0 {
		store.lastLeaseCleanup = now
		return nil
	}
	event := requestAudit(ctx)
	if event != nil {
		event.Action = "lease_cleanup"
	}
	applied, problem := g.applyHTTPChange(ctx, store, client, view, change)
	if problem != nil {
		return fmt.Errorf("apply lease expiry: %s", problem.code)
	}
	if applied {
		outcome = "revision_applied"
		markReconciliation(ctx, "revision_applied")
	} else {
		outcome = "pending"
		markReconciliation(ctx, "pending")
	}
	return nil
}

func (g *Gate) prepareExpiredHTTPLeases(ctx context.Context, store *desiredStore, view *managedHTTPView, cutoff int64) (preparedHTTPChange, error) {
	var change preparedHTTPChange
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return change, err
	}
	defer tx.Rollback()
	if g.store.Load() != store {
		return change, nil
	}
	// Select and remove within the same immediate transaction. A heartbeat
	// that wins the writer first moves the expiry beyond this cutoff.
	rows, err := tx.QueryContext(ctx, `
		SELECT l.service_name, COALESCE(l.backend_name, '') FROM leases l JOIN services s ON s.name = l.service_name
		LEFT JOIN http_registrations r ON r.name = l.service_name
		LEFT JOIN shared_http_backends b ON b.service_name = l.service_name AND b.instance_name = l.backend_name
		LEFT JOIN shared_http_services sh ON sh.name = b.service_name
		LEFT JOIN backends raw ON raw.service_name = b.service_name AND raw.instance_name = b.instance_name
		WHERE l.expires_at <= ? AND s.routing_disabled = 0 AND s.principal_suspended = 0 AND ((l.backend_name IS NULL AND r.deleting = 0)
			OR (l.backend_name IS NOT NULL AND sh.deleting = 0 AND raw.status = 'active'
				AND (s.contributions_paused = 0 OR raw.owner_principal_id = s.owner_principal_id)))
		UNION SELECT sh.name, '' FROM shared_http_services sh JOIN services s ON s.name = sh.name
			WHERE s.routing_disabled = 0 AND s.principal_suspended = 0 AND sh.delete_when_empty = 1 AND sh.deleting = 0
			AND NOT EXISTS (SELECT 1 FROM config_snapshot_pins)
			AND NOT EXISTS (SELECT 1 FROM service_successors WHERE service_name = sh.name)
			AND NOT EXISTS (SELECT 1 FROM takeover_requests WHERE service_name = sh.name
				AND expected_owner = s.owner_principal_id AND status = 'pending' AND expires_at > unixepoch())
		ORDER BY 1, 2`, cutoff)
	if err != nil {
		return change, err
	}
	var expired []leaseResource
	for rows.Next() {
		var resource leaseResource
		if err := rows.Scan(&resource.Service, &resource.Backend); err != nil {
			rows.Close()
			return change, err
		}
		expired = append(expired, resource)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(expired) == 0 {
		return change, err
	}
	change, problem := g.prepareHTTPLeaseRemoval(ctx, tx, view, expired, true)
	if problem != nil {
		return change, fmt.Errorf("prepare lease expiry: %s", problem.code)
	}
	return change, nil
}

// Journal one complete-anchor update for the entire batch. The empty operation
// name denotes system-managed lifecycle changes and cannot match an API name.
func (g *Gate) prepareHTTPLeaseRemoval(ctx context.Context, tx *sql.Tx, view *managedHTTPView, resources []leaseResource,
	expiring bool) (preparedHTTPChange, *apiProblem) {
	var change preparedHTTPChange
	if problem := checkSharedAnchor(ctx, tx, view); problem != nil {
		return change, problem
	}
	op, err := beginHTTPChange(ctx, tx, "", "delete", 0, view.activeHash)
	if err != nil {
		return change, apiUnavailable()
	}
	if expiring {
		if _, err := tx.ExecContext(ctx, "UPDATE http_operations SET expires_backends = 1 WHERE id = ?", op.id); err != nil {
			return change, apiUnavailable()
		}
	}

	services := make(map[string][]string)
	for _, resource := range resources {
		services[resource.Service] = append(services[resource.Service], resource.Backend)
	}
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := removeHTTPLeaseResources(ctx, tx, op.id, name, services[name], expiring); err != nil {
			return change, apiUnavailable()
		}
	}
	change.service.revision = op.id
	return g.finishHTTPChange(ctx, tx, view, change, op)
}

func removeHTTPLeaseResources(ctx context.Context, tx *sql.Tx, revision int64, name string, backends []string, expiring bool) error {
	s, err := readHTTPService(tx.QueryRowContext(ctx, httpServiceSelect+" WHERE s.name = ?", name))
	if err != nil {
		return err
	}
	if s.deleting {
		return errors.New("lease service is already deleting")
	}
	if err := recordHTTPResourceRevision(ctx, tx, revision, s); err != nil {
		return err
	}
	switch s.mode {
	case "independent":
		if len(backends) != 1 || backends[0] != "" {
			return errors.New("independent service lease has an invalid resource")
		}
		if expiring {
			var nominatedRecovery bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM service_successors n JOIN principals p ON p.id = n.nominated_by
				WHERE n.service_name = ? AND n.nominated_by = ? AND p.status != 'active')`, s.name, s.owner).Scan(&nominatedRecovery); err != nil {
				return err
			}
			if nominatedRecovery {
				_, err := tx.ExecContext(ctx, "UPDATE services SET principal_suspended = 1 WHERE name = ?", name)
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "UPDATE http_registrations SET deleting = 1 WHERE name = ?", name)
		return err
	case "shared":
		for _, backend := range backends {
			if backend == "" {
				// A previously pinned, empty shared definition can now be deleted.
				continue
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM backends WHERE service_name = ? AND instance_name = ?", name, backend); err != nil {
				return err
			}
		}
		if err := markEmptySharedHTTPService(ctx, tx, &s); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE shared_http_services SET deleting = ?, delete_when_empty = ? WHERE name = ?",
			s.deleting, s.deleteWhenEmpty, name)
		return err
	default:
		return errors.New("lease service has an unsupported mode")
	}
}

func recordHTTPResourceRevision(ctx context.Context, tx *sql.Tx, revision int64, s httpService) error {
	if _, err := tx.ExecContext(ctx, "INSERT INTO http_operation_resources VALUES (?, ?, ?)", revision, s.name, s.revision); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE services SET revision = ? WHERE name = ?", revision, s.name); err != nil {
		return err
	}
	return nil
}

func (h *Handler) unregisterHTTPLeases(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity) *apiProblem {
	if r.ContentLength != 0 {
		return invalidInput("DELETE does not accept a request body")
	}
	store := h.gate.store.Load()
	if store == nil || h.gate.HTTPRegistration == nil || !store.httpMu.TryLock() {
		return apiUnavailable()
	}
	defer store.httpMu.Unlock()
	ctx := r.Context()
	client := adminHTTPClient(h.gate.AdminSocket)
	view, err := h.gate.readManagedHTTP(ctx, client)
	if errors.Is(err, errManagedConflict) {
		return managedConflict()
	}
	if err != nil {
		return apiUnavailable()
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return apiUnavailable()
	}
	defer tx.Rollback()
	if problem := h.gate.checkHTTPWriter(ctx, tx, store, identity); problem != nil {
		return problem
	}
	leases, err := h.gate.visibleHTTPLeases(ctx, tx, identity, time.Now().Unix())
	if err != nil {
		return apiUnavailable()
	}
	if len(leases) == 0 {
		if problem := checkSharedAnchor(ctx, tx, view); problem != nil {
			return problem
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	resources := make([]leaseResource, 0, len(leases))
	for _, lease := range leases {
		resources = append(resources, lease.leaseResource)
	}
	change, problem := h.gate.prepareHTTPLeaseRemoval(ctx, tx, view, resources, false)
	if problem != nil {
		return problem
	}
	applied, problem := h.gate.applyHTTPChange(ctx, store, client, view, change)
	if problem != nil {
		return problem
	}
	if applied {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	writeAPIJSON(w, http.StatusAccepted, struct {
		Status   string `json:"status"`
		Revision int64  `json:"revision"`
	}{"pending", change.service.revision})
	return nil
}
