package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"runtime/debug"
	"time"
)

type nativeHealth struct {
	Ready   bool     `json:"ready"`
	State   string   `json:"state"`
	Reasons []string `json:"reasons"`
}

type nativeCleanup struct {
	Enabled        bool               `json:"enabled"`
	State          string             `json:"state"`
	Interval       string             `json:"interval"`
	ExpiredVisible bool               `json:"expired_visible"`
	Last           *maintenanceResult `json:"last,omitempty"`
}

type nativeObserved struct {
	State     string    `json:"state"`
	CheckedAt time.Time `json:"checked_at"`
	Digest    string    `json:"digest,omitempty"`
}

type nativeStatus struct {
	nativeHealth
	ModuleVersion    string              `json:"module_version"`
	APIVersion       string              `json:"api_version"`
	GeneratorVersion int                 `json:"generator_version"`
	SQLite           string              `json:"sqlite"`
	JournalMode      string              `json:"journal_mode"`
	Cleanup          nativeCleanup       `json:"cleanup"`
	Desired          *nativeRevision     `json:"desired"`
	Applied          *nativeRevision     `json:"applied"`
	RevisionMismatch bool                `json:"revision_mismatch"`
	Observed         nativeObserved      `json:"observed"`
	Reconciliation   *maintenanceResult  `json:"last_reconciliation"`
	RecentDecisions  []nativeAuditRecord `json:"recent_decisions"`
}

var nativeModuleVersion = registrationGateBuildVersion()

func registrationGateBuildVersion() string {
	const path = "github.com/avalitan/caddy-registration-gate"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == path {
				if dep.Replace != nil {
					dep = dep.Replace
				}
				if dep.Version != "" {
					return dep.Version
				}
			}
		}
	}
	return "(devel)"
}

type nativeConfigObservation struct {
	root map[string]any
	tag  string
	at   time.Time
	err  error
}

func observeNativeConfig(ctx context.Context, gate *Gate, includeListeners bool) nativeConfigObservation {
	sample := nativeConfigObservation{at: time.Now().UTC()}
	if gate.HTTPRegistration != nil || includeListeners {
		// Caddy's config lock can be held while retiring the outgoing app.
		// Fetch the active config before acquiring the gate's read handle.
		ctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		defer cancel()
		sample.root, sample.tag, sample.err = readAdminConfig(ctx, adminHTTPClient(gate.AdminSocket))
		sample.at = time.Now().UTC()
	}
	return sample
}

var emptyManagedDigest, _ = managedRoutesHash([]any{})

func nativeObservedRoutes(ctx context.Context, gate *Gate, store *desiredStore, sample nativeConfigObservation,
	desired, applied *nativeRevision) (nativeObserved, *managedHTTPView) {
	observed := nativeObserved{State: "disabled", CheckedAt: sample.at}
	if gate.HTTPRegistration == nil {
		return observed, nil
	}
	if sample.err != nil {
		observed.State = "unavailable"
		return observed, nil
	}
	view, err := gate.inspectManagedRoutes(ctx, sample.root, sample.tag, store.db)
	if err != nil {
		observed.State = "unavailable"
		if errors.Is(err, errManagedConflict) {
			observed.State = "config_conflict"
		}
		return observed, nil
	}
	observed.Digest = view.activeHash
	switch {
	case desired == nil && observed.Digest == emptyManagedDigest,
		desired != nil && observed.Digest == desired.DesiredDigest:
		observed.State = "matches_desired"
	case applied != nil && observed.Digest == applied.DesiredDigest:
		observed.State = "matches_last_applied"
	default:
		observed.State = "drifted"
	}
	return observed, view
}

func readNativeDiagnostics(ctx context.Context, gate *Gate, store *desiredStore, sample nativeConfigObservation) (nativeStatus, error) {
	data := nativeStatus{
		ModuleVersion: nativeModuleVersion, APIVersion: "v1", GeneratorVersion: httpSnapshotGeneratorVersion,
		SQLite: "healthy", RecentDecisions: make([]nativeAuditRecord, 0),
	}
	interval := gate.httpLeaseCleanupInterval()
	data.Cleanup.Interval = interval.String()
	data.Cleanup.Enabled = interval > 0 && gate.HTTPRegistration != nil
	data.Cleanup.State = "disabled"
	if data.Cleanup.Enabled {
		data.Cleanup.State = "waiting"
		data.Cleanup.Last = store.leaseCleanup.Load()
		if data.Cleanup.Last != nil {
			data.Cleanup.State = data.Cleanup.Last.Outcome
		}
	}
	if gate.HTTPRegistration != nil {
		data.Reconciliation = store.reconciliation.Load()
	}

	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return data, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&data.JournalMode); err != nil {
		return data, err
	}
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM leases WHERE expires_at <= ?)", time.Now().Unix()).
		Scan(&data.Cleanup.ExpiredVisible); err != nil {
		return data, err
	}
	data.Desired, err = latestNativeRevision(ctx, tx, "")
	if err != nil {
		return data, err
	}
	data.Applied, err = latestNativeRevision(ctx, tx, " WHERE o.status = 'applied'")
	if err != nil {
		return data, err
	}
	events, err := readAuditEvents(ctx, tx, `WHERE action IN ('reconciliation', 'recovery', 'lease_cleanup')
		ORDER BY id DESC LIMIT 8`)
	if err != nil {
		return data, err
	}
	if err := tx.Commit(); err != nil {
		return data, err
	}
	for _, event := range events {
		data.RecentDecisions = append(data.RecentDecisions, auditRecord(event))
	}

	data.Observed, _ = nativeObservedRoutes(ctx, gate, store, sample, data.Desired, data.Applied)
	data.RevisionMismatch = data.Desired != nil && (data.Applied == nil || data.Desired.Revision != data.Applied.Revision)
	health := nativeHealth{State: "ready", Reasons: make([]string, 0)}
	if data.JournalMode != "wal" {
		health.Reasons = append(health.Reasons, "sqlite_wal_unavailable")
	}
	if data.RevisionMismatch {
		health.Reasons = append(health.Reasons, "revision_mismatch")
	}
	if data.Observed.State != "disabled" && data.Observed.State != "matches_desired" {
		health.Reasons = append(health.Reasons, data.Observed.State)
	}
	if data.Reconciliation != nil && data.Reconciliation.Failed {
		health.Reasons = append(health.Reasons, data.Reconciliation.Outcome)
	}
	if data.Cleanup.Last != nil && data.Cleanup.Last.Failed {
		health.Reasons = append(health.Reasons, data.Cleanup.Last.Outcome)
	}
	health.Ready = len(health.Reasons) == 0
	if !health.Ready {
		health.State = "degraded"
	}
	data.nativeHealth = health
	return data, nil
}
