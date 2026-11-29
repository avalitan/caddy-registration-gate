package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const nativeJournalSelect = `SELECT o.id, o.name, o.action, o.previous_revision, o.prior_hash,
	o.desired_hash, o.status, o.created_at, o.request_id, o.expires_backends,
	s.revision IS NOT NULL, s.parent_revision, s.generator_version, s.schema_version, s.generated_at,
	(SELECT count(*) FROM http_operation_resources r WHERE r.operation_id = o.id)
	FROM http_operations o LEFT JOIN config_snapshots s ON s.revision = o.id`

type nativeRevision struct {
	Revision        int64      `json:"revision"`
	OperationID     string     `json:"operation_id"`
	State           string     `json:"state"`
	DesiredDigest   string     `json:"desired_digest"`
	PriorDigest     string     `json:"prior_digest"`
	Previous        int64      `json:"previous_resource_revision,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	SnapshotPresent bool       `json:"snapshot_present"`
	ParentRevision  *int64     `json:"parent_revision,omitempty"`
	Generator       *int64     `json:"generator_version,omitempty"`
	Schema          *int64     `json:"schema_version,omitempty"`
	GeneratedAt     *time.Time `json:"generated_at,omitempty"`
}

type nativeOperation struct {
	ID               string    `json:"id"`
	State            string    `json:"state"`
	Action           string    `json:"action"`
	Service          string    `json:"service,omitempty"`
	AffectedServices int64     `json:"affected_services"`
	Revision         int64     `json:"revision"`
	CreatedAt        time.Time `json:"created_at"`
	RequestID        string    `json:"request_id,omitempty"`
	ExpiresBackends  bool      `json:"expires_backends"`
}

type nativeJournalEntry struct {
	revision  nativeRevision
	operation nativeOperation
}

func nativeID(id string) (int64, bool) {
	n, err := strconv.ParseInt(id, 10, 64)
	return n, err == nil && n > 0 && strconv.FormatInt(n, 10) == id
}

func scanNativeJournal(row rowScanner) (nativeJournalEntry, error) {
	var entry nativeJournalEntry
	rev, op := &entry.revision, &entry.operation
	var created int64
	var generated *int64
	err := row.Scan(&rev.Revision, &op.Service, &op.Action, &rev.Previous, &rev.PriorDigest,
		&rev.DesiredDigest, &rev.State, &created, &op.RequestID, &op.ExpiresBackends,
		&rev.SnapshotPresent, &rev.ParentRevision, &rev.Generator, &rev.Schema, &generated, &op.AffectedServices)
	if err != nil {
		return entry, err
	}
	rev.OperationID = fmt.Sprintf("op_%d", rev.Revision)
	rev.CreatedAt = time.Unix(created, 0).UTC()
	if generated != nil {
		t := time.Unix(*generated, 0).UTC()
		rev.GeneratedAt = &t
	}
	op.ID, op.Revision, op.State, op.CreatedAt = rev.OperationID, rev.Revision, rev.State, rev.CreatedAt
	if op.AffectedServices == 0 && op.Service != "" {
		op.AffectedServices = 1
	}
	return entry, nil
}

func nativeJournal(ctx context.Context, db *sql.DB, route nativeReadRoute) (nativeResponse, error) {
	response := nativeResponse{}
	if route.id != 0 {
		entry, err := scanNativeJournal(db.QueryRowContext(ctx, nativeJournalSelect+" WHERE o.id = ?", route.id))
		if err != nil {
			return response, err
		}
		response.Revision = &entry.revision.Revision
		response.OperationID = entry.operation.ID
		if route.action == "operations" {
			response.Data = entry.operation
		} else {
			response.Data = entry.revision
		}
		return response, nil
	}
	rows, err := db.QueryContext(ctx, nativeJournalSelect+
		" WHERE (? = 0 OR o.id < ?) ORDER BY o.id DESC LIMIT ?", route.before, route.before, route.limit+1)
	if err != nil {
		return response, err
	}
	defer rows.Close()
	operations := make([]nativeOperation, 0)
	revisions := make([]nativeRevision, 0)
	var last int64
	for rows.Next() {
		if len(operations)+len(revisions) == route.limit {
			response.NextCursor = nativePageCursor(route.action, strconv.FormatInt(last, 10))
			break
		}
		entry, err := scanNativeJournal(rows)
		if err != nil {
			return response, err
		}
		last = entry.revision.Revision
		if route.action == "operations" {
			operations = append(operations, entry.operation)
		} else {
			revisions = append(revisions, entry.revision)
		}
	}
	if route.action == "operations" {
		response.Data = operations
	} else {
		response.Data = revisions
	}
	return response, rows.Err()
}

type nativeAuditRecord struct {
	ID              int64     `json:"id"`
	Timestamp       time.Time `json:"timestamp"`
	RequestID       string    `json:"request_id,omitempty"`
	Action          string    `json:"action"`
	Target          string    `json:"target,omitempty"`
	Result          string    `json:"result"`
	HTTPStatus      int       `json:"http_status,omitempty"`
	Revision        int64     `json:"revision,omitempty"`
	AuthenticatedAs *string   `json:"authenticated_as"`
}

func auditRecord(event auditEvent) nativeAuditRecord {
	record := nativeAuditRecord{
		ID: event.Sequence, Timestamp: time.Unix(event.CreatedAt, 0).UTC(),
		RequestID: event.ID, Action: event.Action, Result: event.Outcome,
		HTTPStatus: event.HTTPStatus, Revision: event.Revision,
	}
	if event.Principal != "" {
		record.AuthenticatedAs = &event.Principal
	}
	if event.Resource != "" {
		parts := strings.Split(event.Resource, "/")
		safe := len(parts) <= 3
		for _, part := range parts {
			safe = safe && configName.MatchString(part)
		}
		if safe {
			record.Target = event.Resource
		}
	}
	return record
}

func nativeAuditPage(ctx context.Context, db *sql.DB, route nativeReadRoute) (nativeResponse, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nativeResponse{}, err
	}
	defer tx.Rollback()
	events, err := readAuditEvents(ctx, tx, "WHERE (? = 0 OR id < ?) ORDER BY id DESC LIMIT ?",
		route.before, route.before, route.limit+1)
	if err != nil {
		return nativeResponse{}, err
	}
	response := nativeResponse{}
	if len(events) > route.limit {
		events = events[:route.limit]
		response.NextCursor = nativePageCursor(route.action, strconv.FormatInt(events[len(events)-1].Sequence, 10))
	}
	data := make([]nativeAuditRecord, 0, len(events))
	for _, event := range events {
		data = append(data, auditRecord(event))
	}
	response.Data = data
	return response, nil
}

func latestNativeRevision(ctx context.Context, tx *sql.Tx, suffix string) (*nativeRevision, error) {
	entry, err := scanNativeJournal(tx.QueryRowContext(ctx, nativeJournalSelect+suffix+" ORDER BY o.id DESC LIMIT 1"))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &entry.revision, err
}
