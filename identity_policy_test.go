package registrationgate

import (
	"crypto/x509"
	"testing"
)

func TestIdentityPolicyUsesStrictestApplicableScope(t *testing.T) {
	policy, err := compileIdentityPolicy([]IdentityRule{
		{Scope: "service", Name: "sensitive", Mode: "certificate"},
		{Scope: "service", Name: "sensitive", Mode: "spki"},
		{Scope: "resource", Name: "secure-listener", Mode: "certificate"},
		{Scope: "capability", Name: string(backendManageOwn), Mode: "certificate"},
		{Scope: "principal", Name: "strict-principal", Mode: "certificate"},
	})
	if err != nil {
		t.Fatal(err)
	}
	perms := testAuthorization(t,
		AuthorizationRule{"allow", "fleet", serviceManage, "*"},
		AuthorizationRule{"allow", "fleet", backendManageOwn, "*"})
	identity := authenticatedIdentity{principalID: "owner", trustDomain: "fleet", certificate: &x509.Certificate{}, strictIdentity: policy}
	basic := resourceAccess{name: "normal", serviceOwner: "owner", route: httpRoute, listener: "normal-listener"}
	if !perms.allows(identity, serviceManage, basic) {
		t.Fatal("unrelated scopes incorrectly require an exact certificate")
	}
	for _, target := range []resourceAccess{
		{name: "sensitive", serviceOwner: "owner", route: httpRoute},
		{name: "normal", serviceOwner: "owner", route: httpRoute, listener: "secure-listener"},
	} {
		if perms.allows(identity, serviceManage, target) {
			t.Fatalf("a strict scope was bypassed: %+v", target)
		}
		approved := identity
		approved.exactCertificate = true
		if !perms.allows(approved, serviceManage, target) {
			t.Fatalf("an approved certificate did not satisfy its scope: %+v", target)
		}
	}
	backend := resourceAccess{name: "normal", backendOwner: "owner", serviceOwner: "owner", route: httpRoute, shared: true}
	if perms.allows(identity, backendManageOwn, backend) || !policy.strictPrincipal("strict-principal") {
		t.Fatal("capability or principal strictness was missed")
	}
}
