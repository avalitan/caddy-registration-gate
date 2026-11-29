package registrationgate

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeDiagnosticsAndDiffWithPendingRevision(t *testing.T) {
	ctx := t.Context()
	gate := &Gate{
		Database:      filepath.Join(t.TempDir(), "registrations.db"),
		ManagedAnchor: "test-anchor", Namespace: "native-diagnostics",
	}
	if err := gate.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := gate.Stop(); err != nil {
			t.Error(err)
		}
	})
	gate.HTTPRegistration = &HTTPRegistrationConfig{Listener: "test"}
	store := gate.store.Load()
	id := gate.Namespace + "~http~" + strings.Repeat("a", 64)
	wanted := managedHTTPRoute(id, "test.example", []any{map[string]any{"handler": "static_response", "body": "private desired body"}})
	active := managedHTTPRoute(id, "test.example", []any{map[string]any{"handler": "static_response", "body": "private active body"}})
	wantedRoutes := []any{wanted}
	digest, err := managedRoutesHash(wantedRoutes)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO http_operations
		(id,name,action,previous_revision,prior_hash,desired_hash,status,created_at)
		VALUES (1,'test','put',0,?,?,'pending',12345)`, emptyManagedDigest, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveHTTPSnapshot(ctx, tx, 1, nil, wantedRoutes, digest); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	store.reconciliation.Store(&maintenanceResult{time.Now().UTC(), "apply_rejected", true})

	root := map[string]any{}
	err = json.Unmarshal([]byte(`{"apps":{"http":{"servers":{"test":{"routes":[
		{"handle":[{"@id":"test-anchor","handler":"subroute","routes":[]}]},
		{"handle":[{"handler":"static_response","body":"private unmanaged body"}]}
	]}}}}}`), &root)
	if err != nil {
		t.Fatal(err)
	}
	walkConfig(root, func(object map[string]any) bool {
		if object["@id"] == gate.ManagedAnchor {
			object["routes"] = []any{active, map[string]any{"@id": "unrelated secret id"}}
			return false
		}
		return true
	})
	sample := nativeConfigObservation{root: root, at: time.Now().UTC()}
	status, err := readNativeDiagnostics(ctx, gate, store, sample)
	if err != nil {
		t.Fatal(err)
	}
	if status.Ready || !status.RevisionMismatch || status.Desired == nil || status.Applied != nil ||
		status.Observed.State != "drifted" || status.Reconciliation.Outcome != "apply_rejected" {
		t.Fatalf("unexpected status: %+v", status)
	}
	diff, err := readNativeDiff(ctx, gate, store, sample)
	if err != nil {
		t.Fatal(err)
	}
	if diff.State != "different" || len(diff.Changed) != 1 || diff.Changed[0] != id || diff.UnrecognizedHTTP != 1 {
		t.Fatalf("unexpected diff: %+v", diff)
	}
	encoded, err := json.Marshal(diff)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private") || strings.Contains(string(encoded), "secret") {
		t.Fatalf("diff exposed raw config: %s", encoded)
	}
}
