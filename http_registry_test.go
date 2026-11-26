package registrationgate

import (
	"net/http/httptest"
	"testing"
)

func TestHTTPChangePersistsAndResumesTheSamePendingRevision(t *testing.T) {
	h, state, store := apiTestHandler(t)
	h.gate.HTTPRegistration = &HTTPRegistrationConfig{Listener: "web", Domain: "example.test"}
	h.gate.Namespace = "test"
	h.gate.SnapshotRetention = 1
	h.gate.authorization[authorizationKey{"fleet", serviceCreate, "second"}] = true
	r := httptest.NewRequest("PUT", "/api/v1/services/website", nil)
	r.TLS = state
	identity, err := h.gate.authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	emptyHash, err := managedRoutesHash([]any{})
	if err != nil {
		t.Fatal(err)
	}
	view := &managedHTTPView{activeHash: emptyHash}
	input := upstreamTarget{host: "192.0.2.20", port: 8080}
	condition := revisionCondition{requireEmpty: true}
	prepared, problem := h.prepareHTTPChange(r, identity, store, view, "website", "put", condition, input)
	if problem != nil || prepared.service.status != "pending" || !prepared.created || len(prepared.routes) != 1 {
		t.Fatalf("unexpected prepared change %+v, problem %+v", prepared, problem)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM http_operations WHERE status = 'pending'", 1)
	if _, p := h.prepareHTTPChange(r, identity, store, view, "second", "put", condition, input); p == nil || p.code != "pending_change" {
		t.Fatalf("an unrelated request displaced the pending operation: %+v", p)
	}

	// Caddy applied the routes, but the first caller lost the response. Replay
	// with the original create precondition and acknowledge the same revision.
	view.activeHash = prepared.desired
	replayed, problem := h.prepareHTTPChange(r, identity, store, view, "website", "put", condition, input)
	if problem != nil || replayed.service.revision != prepared.service.revision || replayed.desired != prepared.desired {
		t.Fatalf("pending retry changed the revision or payload: %+v (%+v)", replayed, problem)
	}
	if err := h.gate.confirmHTTPChange(t.Context(), store, replayed.service, "applied"); err != nil {
		t.Fatal(err)
	}
	unchanged, problem := h.prepareHTTPChange(r, identity, store, view, "website", "put", revisionCondition{}, input)
	if problem != nil || !unchanged.noop || unchanged.service.status != "applied" {
		t.Fatalf("identical PUT required an apply: %+v (%+v)", unchanged, problem)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM http_operations", 1)

	input.host = "192.0.2.21"
	condition = revisionCondition{match: prepared.service.revision}
	replacement, problem := h.prepareHTTPChange(r, identity, store, view, "website", "put", condition, input)
	if problem != nil {
		t.Fatalf("prepare replacement: %+v", problem)
	}
	const pairQuery = `SELECT count(*) FROM config_snapshots s
		JOIN config_snapshots p ON p.revision = s.parent_revision
		JOIN http_operations o ON o.id = s.revision
		WHERE s.digest = o.desired_hash AND p.digest = o.prior_hash
			AND json_extract(p.normalized_input, '$[0].host') = '192.0.2.20'
			AND json_extract(s.normalized_input, '$[0].host') = '192.0.2.21'`
	assertStoreValue(t, t.Context(), store.db, pairQuery, 1)
	if err := h.gate.confirmHTTPChange(t.Context(), store, replacement.service, "failed"); err != nil {
		t.Fatal(err)
	}
	assertStoreValue(t, t.Context(), store.db, pairQuery, 1)

	// An applied change can be observed before its acknowledgment is saved.
	view.activeHash = replacement.desired
	retry, problem := h.prepareHTTPChange(r, identity, store, view, "website", "put", condition, input)
	if problem != nil || retry.service.revision != replacement.service.revision {
		t.Fatalf("replacement was not resumed: %+v, %+v", retry, problem)
	}
	assertStoreValue(t, t.Context(), store.db, pairQuery, 1)
	execStoreSQL(t, t.Context(), store.db, `INSERT INTO config_snapshot_pins
		SELECT 'rollback', 'work-1', min(revision) FROM config_snapshots
		UNION ALL SELECT 'reconcile', 'work-2', min(revision) FROM config_snapshots`)
	if err := h.gate.confirmHTTPChange(t.Context(), store, retry.service, "applied"); err != nil {
		t.Fatal(err)
	}
	assertStoreValue(t, t.Context(), store.db, pairQuery, 1)
	execStoreSQL(t, t.Context(), store.db, "DELETE FROM config_snapshot_pins WHERE kind = 'rollback'")
	if err := h.gate.confirmHTTPChange(t.Context(), store, retry.service, "applied"); err != nil {
		t.Fatal(err)
	}
	assertStoreValue(t, t.Context(), store.db, pairQuery, 1)
	execStoreSQL(t, t.Context(), store.db, "DELETE FROM config_snapshot_pins WHERE kind = 'reconcile'")
	if err := h.gate.confirmHTTPChange(t.Context(), store, retry.service, "applied"); err != nil {
		t.Fatal(err)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM config_snapshots", 1)
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM http_operations WHERE status = 'applied'", 2)
}

func TestManagedHTTPNamesAndConflicts(t *testing.T) {
	id, host := serviceRouteNames("test", "website", "example.test")
	if host != "website.example.test" {
		t.Fatalf("ordinary label was changed: %s", host)
	}
	encodedID, encoded := serviceRouteNames("test", "Web.Site", "example.test")
	if encodedID == id || encoded == host || canonicalHostname(encoded) != encoded {
		t.Fatalf("unexpected encoded service %s %s", encodedID, encoded)
	}
	view := &managedHTTPView{otherIDs: map[string]bool{id: true}}
	if !view.conflicts(id, host) || view.conflicts(encodedID, encoded) {
		t.Fatal("generated IDs were not checked against other configuration")
	}
	view.after = []any{map[string]any{"match": []any{map[string]any{"host": []any{"*.example.test"}}}}}
	if !view.conflicts(encodedID, encoded) {
		t.Fatal("an unmanaged wildcard host was overwritten")
	}
	view.after = nil
	view.before = []any{map[string]any{"handle": []any{map[string]any{"handler": "static_response"}}}}
	if !view.conflicts(encodedID, encoded) {
		t.Fatal("a preceding catch-all route was ignored")
	}
}
