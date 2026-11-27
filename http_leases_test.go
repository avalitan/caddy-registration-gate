package registrationgate

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPLeaseHeartbeatAndExpiryUseTheCurrentOwnership(t *testing.T) {
	h, state, store := apiTestHandler(t)
	g := h.gate
	g.HTTPRegistration = &HTTPRegistrationConfig{Listener: "web", Domain: "example.test"}
	g.Namespace = "test"
	g.LeaseCapToCertificate = true
	r := httptest.NewRequest(http.MethodPut, "/api/v1/services/website", nil)
	r.TLS = state
	identity, err := g.authenticate(r)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := managedRoutesHash([]any{})
	if err != nil {
		t.Fatal(err)
	}
	view := &managedHTTPView{activeHash: empty}
	created, problem := h.prepareHTTPChange(r, identity, store, view, "website", "put", revisionCondition{}, upstreamTarget{host: "192.0.2.20", port: 8080})
	if problem != nil {
		t.Fatal(problem)
	}
	if err := g.confirmHTTPChange(t.Context(), store, created.service, "applied"); err != nil {
		t.Fatal(err)
	}
	view.activeHash = created.desired

	var expiry int64
	if err := store.db.QueryRow("SELECT expires_at FROM leases WHERE service_name = 'website'").Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	if expiry != state.PeerCertificates[0].NotAfter.Unix() {
		t.Fatalf("expiry was %d, expected cap at %d", expiry, state.PeerCertificates[0].NotAfter.Unix())
	}

	const expire = "UPDATE leases SET last_heartbeat_at = 0, expires_at = 1"
	execStoreSQL(t, t.Context(), store.db, expire)
	response := apiTestRequest(t, h, state, http.MethodPost, "/api/v1/heartbeat", `{"leases":[{"service":"website"}]}`, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("heartbeat failed: %d %s", response.Code, response.Body)
	}
	if removal, err := g.prepareExpiredHTTPLeases(t.Context(), store, view, time.Now().Unix()); err != nil || removal.service.revision != 0 {
		t.Fatalf("cleanup displaced a renewed lease: %+v (%v)", removal, err)
	}

	execStoreSQL(t, t.Context(), store.db, expire+`;
		INSERT INTO principals VALUES ('successor', 'active', 1, NULL);
		UPDATE services SET owner_principal_id = 'successor' WHERE name = 'website'`)
	response = apiTestRequest(t, h, state, http.MethodPost, "/api/v1/heartbeat", `{}`, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("heartbeat failed: %d %s", response.Code, response.Body)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT expires_at FROM leases WHERE service_name = 'website'", 1)
	if _, err := store.db.Exec("UPDATE services SET owner_principal_id = ? WHERE name = 'website'", identity.principalID); err != nil {
		t.Fatal(err)
	}

	removal, err := g.prepareExpiredHTTPLeases(t.Context(), store, view, time.Now().Unix())
	if err != nil || removal.service.revision == 0 {
		t.Fatalf("cleanup did not select an expired lease: %+v (%v)", removal, err)
	}
	// The desired route is pending removal. A later heartbeat cannot revive it.
	response = apiTestRequest(t, h, state, http.MethodPost, "/api/v1/heartbeat", `{}`, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("heartbeat during apply: %d %s", response.Code, response.Body)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT expires_at FROM leases WHERE service_name = 'website'", 1)
	if err := g.confirmHTTPChange(t.Context(), store, removal.service, "applied"); err != nil {
		t.Fatal(err)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM leases", 0)
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM http_operations", 2)
}
