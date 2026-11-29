package registrationgate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/url"
	"testing"
)

func TestAuthorizationReevaluatesCertificateOnEachRequest(t *testing.T) {
	ca, signingKey := identityTestCA(t, "fleet CA")
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issued := identityTestRequest(t, ca, signingKey, key, 2,
		testGrant(t, "cap:l4-tcp"), testGrant(t, "resource:db-listener"), testGrant(t, "profile:advanced"))
	renewed := identityTestRequest(t, ca, signingKey, key, 3,
		testGrant(t, "cap:unknown"), testGrant(t, "resource:db-listener"))
	credential := credentialKey{domain: "fleet", spki: sha256.Sum256(issued.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)}
	gate := Gate{
		TrustDomains:         map[string][]string{"fleet": nil},
		domainsByCA:          map[[sha256.Size]byte]string{sha256.Sum256(ca.Raw): "fleet"},
		bootstrapCredentials: map[credentialKey]struct{}{credential: {}},
	}
	gate.authorization = testAuthorization(t,
		AuthorizationRule{"allow", "fleet", serviceCreate, "*"},
		AuthorizationRule{"allow", "fleet", l4TCP, "db-listener"},
		AuthorizationRule{"allow", "fleet", l4TCP, "other-listener"},
		AuthorizationRule{"allow", "fleet", configAdvanced, "website"})
	store := identityTestStore(t, &gate)

	web := resourceAccess{name: "website", route: httpRoute}
	db := resourceAccess{name: "database", route: string(l4TCP), listener: "db-listener"}
	advancedWeb := web
	advancedWeb.advanced = true
	for _, target := range []resourceAccess{web, db, advancedWeb} {
		if _, err := gate.authorize(issued, serviceCreate, target); err != nil {
			t.Fatalf("the approved certificate lost access to %+v: %v", target, err)
		}
	}
	other := db
	other.listener = "other-listener"
	if _, err := gate.authorize(issued, serviceCreate, other); !errors.Is(err, errForbidden) {
		t.Fatalf("a named grant extended to a different listener: %v", err)
	}
	for _, target := range []resourceAccess{db, advancedWeb} {
		if _, err := gate.authorize(renewed, serviceCreate, target); !errors.Is(err, errForbidden) {
			t.Fatalf("a removed or unknown grant authorized %+v: %v", target, err)
		}
	}
	if _, err := gate.authorize(renewed, serviceCreate, web); err != nil {
		t.Fatalf("ordinary HTTP access was lost during renewal: %v", err)
	}
	execStoreSQL(t, t.Context(), store.db, "UPDATE credentials SET status = 'revoked'")
	if _, err := gate.authorize(issued, serviceCreate, web); !errors.Is(err, errUnauthenticated) {
		t.Fatalf("the policy did not enforce credential status: %v", err)
	}
}

func TestAuthorizationProtectsServiceAndBackendOwnership(t *testing.T) {
	policy := testAuthorization(t,
		AuthorizationRule{"allow", "fleet", serviceRead, "*"},
		AuthorizationRule{"allow", "fleet", serviceManage, "*"},
		AuthorizationRule{"allow", "fleet", serviceDelegate, "*"},
		AuthorizationRule{"allow", "fleet", serviceCreate, "*"},
		AuthorizationRule{"allow", "fleet", backendContribute, "*"},
		AuthorizationRule{"allow", "fleet", backendManageOwn, "*"},
		AuthorizationRule{"deny", "fleet", serviceCreate, "reserved"},
		AuthorizationRule{"allow", "fleet", serviceCreate, "reserved"})
	member := authenticatedIdentity{principalID: "member", trustDomain: "fleet", certificate: &x509.Certificate{URIs: []*url.URL{testGrant(t, "resource:shared")}}}
	plain := member
	plain.certificate = &x509.Certificate{}
	shared := resourceAccess{name: "shared", route: httpRoute, serviceOwner: "owner", shared: true}
	foreign := shared
	foreign.backendOwner = "owner"
	own := shared
	own.backendOwner = "member"
	delegated := shared
	delegated.delegation = delegateContribute | delegateManageOwn
	independent := own
	independent.shared = false
	owner := plain
	owner.principalID = "owner"
	for _, tt := range []struct {
		name     string
		actor    authenticatedIdentity
		action   permission
		resource resourceAccess
		want     bool
	}{
		{"owner manages", owner, serviceManage, shared, true},
		{"owner delegates", owner, serviceDelegate, shared, true},
		{"plain client cannot read", plain, serviceRead, shared, false},
		{"contributor reads", member, serviceRead, shared, true},
		{"contributor cannot manage service", member, serviceManage, shared, false},
		{"contributor cannot delegate", member, serviceDelegate, shared, false},
		{"contributor creates own backend", member, backendContribute, shared, true},
		{"contributor cannot replace another backend", member, backendContribute, foreign, false},
		{"contributor manages own backend", member, backendManageOwn, own, true},
		{"owner cannot manage another contributor's backend", owner, backendManageOwn, own, false},
		{"revoked delegation or missing SAN denies own backend", plain, backendManageOwn, own, false},
		{"delegated principal can contribute", plain, backendContribute, delegated, true},
		{"resource grant cannot change an independent backend", member, backendManageOwn, independent, false},
		{"existing service cannot be claimed", member, serviceCreate, shared, false},
		{"explicit denial overrides all matching allows", member, serviceCreate, resourceAccess{name: "reserved", route: httpRoute}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := policy.allows(tt.actor, tt.action, tt.resource); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAuthorizationRejectsInvalidAdministratorRules(t *testing.T) {
	domains := map[string][]string{"fleet": nil}
	for _, invalid := range []AuthorizationRule{
		{"allow", "unknown", serviceRead, "*"},
		{"allow", "fleet", "unknown", "*"},
		{"maybe", "fleet", serviceRead, "*"},
		{"allow", "fleet", l4SSH, "*"},
		{"allow", "fleet", l4TLS, "other/path"},
	} {
		if _, err := compileAuthorization(domains, []AuthorizationRule{invalid}); err == nil {
			t.Errorf("accepted invalid rule %+v", invalid)
		}
	}
}

func testAuthorization(t *testing.T, rules ...AuthorizationRule) authorizationPolicy {
	t.Helper()
	policy, err := compileAuthorization(map[string][]string{"fleet": nil}, rules)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func testGrant(t *testing.T, grant string) *url.URL {
	t.Helper()
	uri, err := url.Parse(grantURN + grant)
	if err != nil {
		t.Fatal(err)
	}
	return uri
}
