package registrationgate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPReconcilerRecoversFailedApplyAndRollback(t *testing.T) {
	h, state, store := apiTestHandler(t)
	g := h.gate
	g.HTTPRegistration = &HTTPRegistrationConfig{Listener: "web", Domain: "example.test"}
	g.ManagedAnchor = "managed"
	g.Namespace = "test"
	g.SnapshotRetention = 1
	r := httptest.NewRequest(http.MethodPut, "/api/v1/services/website", nil)
	r.TLS = state
	identity, err := g.authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	hashOf := func(routes []any) string {
		t.Helper()
		hash, err := managedRoutesHash(routes)
		if err != nil {
			t.Fatal(err)
		}
		return hash
	}
	view := &managedHTTPView{activeHash: hashOf([]any{})}
	input := upstreamTarget{host: "192.0.2.20", port: 8080}
	prior, problem := h.prepareHTTPChange(r, identity, store, view, "website", "put", revisionCondition{}, input)
	if problem != nil {
		t.Fatal(problem)
	}
	if err := g.confirmHTTPChange(t.Context(), store, prior.service, "applied"); err != nil {
		t.Fatal(err)
	}
	view.activeHash = prior.desired
	input.host = "192.0.2.21"
	wanted, problem := h.prepareHTTPChange(r, identity, store, view, "website", "put", revisionCondition{match: prior.service.revision}, input)
	if problem != nil {
		t.Fatal(problem)
	}

	admin := &reconcileTestAdmin{routes: []any{}, rejected: map[string]bool{wanted.desired: true, prior.desired: true}}
	client := &http.Client{Transport: admin}
	if err := g.reconcileHTTP(t.Context(), store, client); err == nil || !strings.Contains(err.Error(), "restore last applied revision") {
		t.Fatalf("failed rollback was not reported: %v", err)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM http_operations WHERE status = 'failed'", 1)
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM config_snapshots", 2)
	if admin.patches != 2 || hashOf(admin.routes) == prior.desired {
		t.Fatal("failed rollback changed the active routes")
	}

	delete(admin.rejected, prior.desired)
	if err := g.reconcileHTTP(t.Context(), store, client); err == nil || hashOf(admin.routes) != prior.desired {
		t.Fatalf("failed apply did not restore the last applied routes: %v", err)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM http_operations WHERE status = 'failed'", 1)

	// The next attempt was applied, but its acknowledgment was interrupted.
	admin.routes = wanted.routes
	patches := admin.patches
	if err := g.reconcileHTTP(t.Context(), store, client); err != nil {
		t.Fatal(err)
	}
	if admin.patches != patches {
		t.Fatal("reconciler reapplied an already active revision")
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM http_operations WHERE status = 'applied'", 2)
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM config_snapshots", 1)
}

type reconcileTestAdmin struct {
	routes   []any
	rejected map[string]bool
	patches  int
}

func (a *reconcileTestAdmin) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	const etag = `"/config/ fixture"`
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/config/":
		w.Header().Set("ETag", etag)
		generated, _ := json.Marshal(a.routes)
		w.WriteString(`{"apps":{"http":{"servers":{"web":{"routes":[{"handle":[{"@id":"managed","handler":"subroute","routes":` +
			string(generated) + `}]}]}}}}}`)
	case r.Method == http.MethodPatch && r.URL.Path == "/config/apps/http/servers/web/routes/0/handle/0" && r.Header.Get("If-Match") == etag:
		a.patches++
		defer r.Body.Close()
		var body struct {
			Routes []any `json:"routes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return nil, err
		}
		digest, err := managedRoutesHash(body.Routes)
		if err != nil {
			return nil, err
		}
		if a.rejected[digest] {
			w.WriteHeader(http.StatusBadRequest)
		} else {
			a.routes = body.Routes
			w.WriteHeader(http.StatusOK)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
	return w.Result(), nil
}
