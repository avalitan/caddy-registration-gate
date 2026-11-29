package registrationgate

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

const (
	defaultSnapshotRetention     = 10
	httpSnapshotGeneratorVersion = 1
	httpSnapshotSchemaVersion    = 1
)

// Keep this an explicit projection of the fields needed to reconstruct the
// HTTP registrations. Request headers, credentials and policy are outside it.
type normalizedHTTPRegistration struct {
	Name        string                  `json:"name"`
	Owner       string                  `json:"owner"`
	Listener    string                  `json:"listener"`
	Hostname    string                  `json:"hostname"`
	Revision    int64                   `json:"revision"`
	Source      string                  `json:"source"`
	Host        string                  `json:"host"`
	Port        int                     `json:"port"`
	Protocol    string                  `json:"protocol"`
	Dials       json.RawMessage         `json:"dials,omitempty"`
	Mode        string                  `json:"mode,omitempty"`
	Template    string                  `json:"template,omitempty"`
	EmptyPolicy string                  `json:"empty_policy,omitempty"`
	Backends    []normalizedHTTPBackend `json:"backends,omitempty"`
	Binding     string                  `json:"binding,omitempty"`
	L4Protocol  string                  `json:"l4_protocol,omitempty"`
	L4Domain    string                  `json:"l4_domain,omitempty"`
}

func (g *Gate) snapshotRetention() int {
	if g.SnapshotRetention == 0 {
		return defaultSnapshotRetention
	}
	return g.SnapshotRetention
}

func saveHTTPSnapshot(ctx context.Context, tx *sql.Tx, revision int64, input []normalizedHTTPRegistration, routes []any, digest string) error {
	normalized, err := json.Marshal(input)
	if err != nil {
		return err
	}
	// Store only routes emitted by the restricted HTTP generator. The observed
	// Caddy configuration and its anchor body can contain unrelated settings.
	generated, err := json.Marshal(routes)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO config_snapshots (revision, parent_revision, generator_version, schema_version,
			normalized_input, generated_config, digest, generated_at)
		VALUES (?, (SELECT max(id) FROM http_operations WHERE status = 'applied' AND id < ?),
			?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision) DO NOTHING`,
		revision, revision, httpSnapshotGeneratorVersion, httpSnapshotSchemaVersion,
		string(normalized), string(generated), digest, time.Now().Unix())
	return err
}

func pruneSnapshots(ctx context.Context, tx *sql.Tx, limit int) error {
	_, err := tx.ExecContext(ctx, `
		WITH unresolved(revision) AS (
			SELECT id FROM http_operations WHERE status IN ('pending', 'failed')
			UNION SELECT previous_revision FROM http_operations WHERE status IN ('pending', 'failed')
			UNION SELECT r.previous_revision FROM http_operation_resources r
				JOIN http_operations o ON o.id = r.operation_id WHERE o.status IN ('pending', 'failed')
			UNION SELECT s.parent_revision FROM config_snapshots s
				JOIN http_operations o ON o.id = s.revision
				WHERE o.status IN ('pending', 'failed') AND s.parent_revision IS NOT NULL
		)
		DELETE FROM config_snapshots AS s
		WHERE s.revision IN (SELECT revision FROM config_snapshots ORDER BY revision DESC LIMIT -1 OFFSET ?)
			AND s.revision IS NOT (SELECT max(id) FROM http_operations WHERE status = 'applied')
			AND s.revision NOT IN (SELECT revision FROM unresolved)
			AND NOT EXISTS (SELECT 1 FROM config_snapshot_pins p WHERE p.revision = s.revision)`, limit)
	return err
}
