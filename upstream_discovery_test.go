package registrationgate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProxyAttestationIsBoundToVerifiedPeerAndResource(t *testing.T) {
	key, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := compileUpstreamPolicy(&UpstreamPolicyConfig{
		CIDRs: []string{"192.0.2.0/24"}, Ports: []string{"8080"},
		ProxyAttestors: []ProxyAttestorConfig{{Name: "fixture", PublicKey: hex.EncodeToString(key), PeerCIDRs: []string{"198.51.100.10/32"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddr("198.51.100.10")
	identity := authenticatedIdentity{certificateFingerprint: [32]byte{1, 2, 3}}
	resource := discoveryResource{domain: "fixture", service: "site", backend: "one"}
	target := upstreamTarget{port: 8080}
	now := time.Unix(1000, 0)
	seconds, address := strconv.FormatInt(now.Unix(), 10), "192.0.2.20"
	message := strings.Join([]string{
		"caddy-registration-gate:proxy:v1", "fixture", seconds, peer.String(),
		hex.EncodeToString(identity.certificateFingerprint[:]), resource.domain, resource.service, resource.backend,
		"8080", "http", address,
	}, "\n")
	signature := ed25519.Sign(private, []byte(message))
	header := "fixture." + seconds + "." + base64.RawURLEncoding.EncodeToString([]byte(address)) + "." + base64.RawURLEncoding.EncodeToString(signature)
	if host, binding, err := policy.discovery.proxyAddress([]string{header}, peer, identity, resource, target, now); err != nil || host != address || binding == "" {
		t.Fatalf("verified attestation was not accepted: %q, %q, %v", host, binding, err)
	}
	for _, tc := range []struct {
		peer    netip.Addr
		cert    authenticatedIdentity
		backend string
		at      time.Time
	}{
		{netip.MustParseAddr("198.51.100.11"), identity, "one", now},
		{peer, authenticatedIdentity{}, "one", now},
		{peer, identity, "two", now},
		{peer, identity, "one", now.Add(61 * time.Second)},
	} {
		candidate := resource
		candidate.backend = tc.backend
		if _, _, err := policy.discovery.proxyAddress([]string{header}, tc.peer, tc.cert, candidate, target, tc.at); err == nil {
			t.Fatal("attestation worked outside its verified context")
		}
	}
}
