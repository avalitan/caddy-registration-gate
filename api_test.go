package registrationgate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/time/rate"
)

func TestAPIIdentityAndExactDispatch(t *testing.T) {
	h, state, _ := apiTestHandler(t)
	w := apiTestRequest(t, h, state, "GET", "/api/v1/me", "", nil)
	var me struct {
		PrincipalID  string             `json:"principal_id"`
		TrustDomain  string             `json:"trust_domain"`
		CredentialID string             `json:"credential_id"`
		Fingerprint  string             `json:"certificate_sha256"`
		Grants       []certificateGrant `json:"grants"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil || w.Code != 200 ||
		me.PrincipalID == "" || me.TrustDomain != "fleet" || len(me.CredentialID) != 64 || len(me.Fingerprint) != 64 {
		t.Fatalf("unexpected identity response %d %s (%v)", w.Code, w.Body, err)
	}
	if len(me.Grants) != 2 || me.Grants[0].Capability != backendContribute || me.Grants[0].Resource != "shared" ||
		me.Grants[1].Capability != l4TCP || me.Grants[1].Resource != "db-listener" {
		t.Fatalf("unexpected grants %+v", me.Grants)
	}
	for _, tt := range []struct {
		method, path string
		status       int
		code         string
	}{
		{"GET", "/api/v1/me/", 404, "not_found"},
		{"GET", "/api/v1/%6de", 404, "not_found"},
		{"GET", "/api/v1//me", 404, "not_found"},
		{"GET", "/api/v1/me?unused=true", 400, "invalid_input"},
		{"GET", "/init", 404, "not_found"},
		{"HEAD", "/api/v1/me", 405, "method_not_allowed"},
		{"GET", "/api/v1/validate", 405, "method_not_allowed"},
	} {
		assertAPIProblem(t, apiTestRequest(t, h, state, tt.method, tt.path, "", nil), tt.status, tt.code)
	}
	assertAPIProblem(t, apiTestRequest(t, h, nil, "GET", "/api/v1/me", "", nil), 401, "unauthenticated")
}

func TestAPIValidateIsStrictAndReadOnly(t *testing.T) {
	h, state, store := apiTestHandler(t)
	const candidate = `{"name":"website","service":{"port":8080,"upstream":{"host":"192.0.2.20"}}}`
	w := apiTestRequest(t, h, state, "POST", "/api/v1/validate", candidate, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"validated"`) || !strings.Contains(w.Body.String(), `"operation":"create"`) {
		t.Fatalf("unexpected validation response %d %s", w.Code, w.Body)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM services", 0)
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM leases", 0)

	for _, tt := range []struct {
		body   string
		status int
		code   string
	}{
		{`{"name":"website","name":"website","service":{"port":8080}}`, 400, "invalid_input"},
		{`{"name":"website","service":{"port":8080,"upstream":{"host":"192.0.2.20","\u0068ost":"192.0.2.21"}}}`, 400, "invalid_input"},
		{`{"name":"website","service":{"port":8080,"upstream":{"host":"192.0.2.20","field":[{"x":1,"x":2}]}}}`, 400, "invalid_input"},
		{`{"name":"website","service":{"port":8080,"upstream":{"hostname":"192.0.2.20"}}}`, 400, "invalid_input"},
		{`{"name":"website","service":{"Port":8080}}`, 400, "invalid_input"},
		{`{"name":"website","service":{"port":8080.0}}`, 400, "invalid_input"},
		{`{"name":"website","service":{"port":8080,"upstream":null}}`, 400, "invalid_input"},
		{`{"name":"website","service":{"port":8080,"upstream":{"protocol":"tcp"}}}`, 422, "unsupported"},
		{`{"name":"website","service":{"port":8080,"upstream":{"host":"198.51.100.2"}}}`, 403, "denied"},
		{`{"name":"reserved","service":{"port":8080,"upstream":{"host":"192.0.2.20"}}}`, 403, "denied"},
		{candidate + ` {}`, 400, "invalid_input"},
		{"{\"name\":\"" + string([]byte{0xff}) + "\"}", 400, "invalid_input"},
		{strings.Repeat(" ", maxAPIBodyBytes) + candidate, 413, "body_too_large"},
	} {
		assertAPIProblem(t, apiTestRequest(t, h, state, "POST", "/api/v1/validate", tt.body, nil), tt.status, tt.code)
	}
	assertAPIProblem(t, apiTestRequest(t, h, state, "POST", "/api/v1/validate", candidate,
		http.Header{"If-Match": {`"rev-1"`}}), 412, "precondition_failed")
	assertAPIProblem(t, apiTestRequest(t, h, state, "POST", "/api/v1/validate", candidate,
		http.Header{"If-Match": {`W/"rev-1"`}}), 400, "invalid_input")
	assertAPIProblem(t, apiTestRequest(t, h, state, "POST", "/api/v1/validate", candidate,
		http.Header{"If-Match": {`"rev-1"`, `"rev-2"`}}), 400, "invalid_input")

	execStoreSQL(t, t.Context(), store.db, `
		INSERT INTO principals (id, status, created_at) VALUES ('other', 'active', 1);
		INSERT INTO services (name, owner_principal_id, service_type, mode, listener_name, revision)
		VALUES ('private', 'other', 'http', 'independent', 'web', 1);
		INSERT INTO services (name, owner_principal_id, service_type, mode, listener_name, revision)
		SELECT 'website', principal_id, 'http', 'independent', 'web', 4 FROM credentials;
	`)
	assertAPIProblem(t, apiTestRequest(t, h, state, "POST", "/api/v1/validate", strings.Replace(candidate, "website", "private", 1), nil), 404, "not_found")
	assertAPIProblem(t, apiTestRequest(t, h, state, "POST", "/api/v1/validate", candidate,
		http.Header{"If-None-Match": {"*"}}), 412, "precondition_failed")
	w = apiTestRequest(t, h, state, "POST", "/api/v1/validate", candidate, http.Header{"If-Match": {`"rev-4"`}})
	if w.Code != 200 || w.Header().Get("ETag") != `"rev-4"` || !strings.Contains(w.Body.String(), `"operation":"replace"`) {
		t.Fatalf("unexpected replacement response %d %s", w.Code, w.Body)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT revision FROM services WHERE name = 'website'", 4)
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM leases", 0)

	h.gate.validationLimit = rate.NewLimiter(0, 1)
	if w := apiTestRequest(t, h, state, "POST", "/api/v1/validate", candidate, nil); w.Code != 200 {
		t.Fatalf("first request should be allowed: %d %s", w.Code, w.Body)
	}
	assertAPIProblem(t, apiTestRequest(t, h, state, "POST", "/api/v1/validate", candidate, nil), 429, "rate_limited")
}

func apiTestHandler(t *testing.T) (*Handler, *tls.ConnectionState, *desiredStore) {
	t.Helper()
	ca, signingKey := identityTestCA(t, "api test")
	clientKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	req := identityTestRequest(t, ca, signingKey, clientKey, 2, testGrant(t, "cap:l4-tcp"),
		testGrant(t, "resource:db-listener"), testGrant(t, "resource:shared"), testGrant(t, "cap:unknown"))
	credential := credentialKey{domain: "fleet", spki: sha256.Sum256(req.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)}
	upstreams, err := compileUpstreamPolicy(&UpstreamPolicyConfig{CIDRs: []string{"192.0.2.0/24"}, Ports: []string{"8080"}})
	if err != nil {
		t.Fatal(err)
	}
	gate := &Gate{
		TrustDomains:         map[string][]string{"fleet": nil},
		domainsByCA:          map[[sha256.Size]byte]string{sha256.Sum256(ca.Raw): "fleet"},
		bootstrapCredentials: map[credentialKey]struct{}{credential: {}},
		upstreamPolicy:       upstreams,
		validationLimit:      rate.NewLimiter(rate.Inf, 0),
	}
	gate.authorization = testAuthorization(t,
		AuthorizationRule{"allow", "fleet", serviceCreate, "website"},
		AuthorizationRule{"allow", "fleet", serviceRead, "*"},
		AuthorizationRule{"allow", "fleet", serviceManage, "website"},
		AuthorizationRule{"allow", "fleet", l4TCP, "db-listener"},
		AuthorizationRule{"allow", "fleet", l4TCP, "other-listener"},
		AuthorizationRule{"allow", "fleet", backendContribute, "shared"})
	return &Handler{gate: gate}, req.TLS, identityTestStore(t, gate)
}

func apiTestRequest(t *testing.T, handler *Handler, state *tls.ConnectionState, method, path, body string, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.TLS = state
	r.Header.Set("Content-Type", "application/json")
	for name, values := range headers {
		for _, value := range values {
			r.Header.Add(name, value)
		}
	}
	w := httptest.NewRecorder()
	if err := handler.ServeHTTP(w, r, nil); err != nil {
		t.Fatal(err)
	}
	return w
}

func assertAPIProblem(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var envelope struct {
		Error     string `json:"error"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	err := json.Unmarshal(w.Body.Bytes(), &envelope)
	if err != nil || w.Code != status || envelope.Error != code || envelope.Message == "" || envelope.RequestID == "" ||
		envelope.RequestID != w.Header().Get("X-Request-ID") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("wanted %d %s, got %d %s (%v)", status, code, w.Code, w.Body, err)
	}
}
