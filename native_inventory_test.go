package registrationgate

import (
	"strings"
	"testing"
)

func TestNativeInventoryCursorWithMaximumResourceNames(t *testing.T) {
	route := nativeReadRoute{action: "principals/backends", parent: strings.Repeat("p", 128), collection: true}
	key := strings.Repeat("s", 128) + "/" + strings.Repeat("b", 128)
	cursor := nativePageCursor(route.cursorScope(), key)
	page, problem := parseNativePage("cursor="+cursor, route.cursorScope())
	if problem != nil || page.After != key {
		t.Fatalf("large resource key did not round-trip: %v", problem)
	}
	route.parent = strings.Repeat("q", 128)
	if _, problem := parseNativePage("cursor="+cursor, route.cursorScope()); problem == nil {
		t.Fatal("cursor crossed principal scope")
	}
}

func TestNativeIdentityPolicyReportsEffectiveDefault(t *testing.T) {
	rules := []IdentityRule{{Scope: "default", Mode: "certificate"}, {Scope: "service", Name: "example", Mode: "spki"}}
	policy, err := compileIdentityPolicy(rules)
	if err != nil {
		t.Fatal(err)
	}
	gate := &Gate{IdentityPolicies: rules, strictIdentity: policy}
	response, err := nativePolicies(gate, nativeReadRoute{action: "policies", target: "identity"})
	if err != nil {
		t.Fatal(err)
	}
	record := response.Data.(nativePolicy)
	if record.Settings.(map[string]any)["default"] != "certificate" || record.ETag != response.etag {
		t.Fatalf("unexpected effective identity policy: %+v", record)
	}
}
