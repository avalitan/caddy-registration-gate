package registrationgate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

type BootstrapCertificate struct {
	TrustDomain string `json:"trust_domain"`
	SPKI        string `json:"spki_sha256"`
	Certificate string `json:"certificate_sha256"`
}

type certificateKey struct {
	credential  credentialKey
	fingerprint [sha256.Size]byte
}

func decodeFingerprint(value string) ([sha256.Size]byte, bool) {
	var result [sha256.Size]byte
	if len(value) != hex.EncodedLen(len(result)) {
		return result, false
	}
	_, err := hex.Decode(result[:], []byte(value))
	return result, err == nil
}

func parseBootstrapCertificates(entries []BootstrapCertificate, credentials map[credentialKey]struct{}) (map[certificateKey]struct{}, error) {
	certificates := make(map[certificateKey]struct{}, len(entries))
	for _, entry := range entries {
		spki, valid := decodeFingerprint(entry.SPKI)
		fingerprint, certValid := decodeFingerprint(entry.Certificate)
		key := credentialKey{domain: entry.TrustDomain, spki: spki}
		if _, approved := credentials[key]; !valid || !certValid || !approved {
			return nil, fmt.Errorf("bootstrap_certificate requires SHA-256 fingerprints and a configured bootstrap credential")
		}
		certificates[certificateKey{credential: key, fingerprint: fingerprint}] = struct{}{}
	}
	return certificates, nil
}

type IdentityRule struct {
	Scope string `json:"scope"`
	Name  string `json:"name,omitempty"`
	Mode  string `json:"mode"`
}

type identityScope struct{ scope, name string }
type identityPolicy map[identityScope]bool

func compileIdentityPolicy(rules []IdentityRule) (identityPolicy, error) {
	strict := make(identityPolicy)
	for _, rule := range rules {
		valid := false
		switch rule.Scope {
		case "default":
			valid = rule.Name == ""
		case "principal", "service", "resource":
			valid = configName.MatchString(rule.Name)
		case "capability":
			_, valid = permissionRules[permission(rule.Name)]
		}
		if !valid || (rule.Mode != "spki" && rule.Mode != "certificate") {
			return nil, fmt.Errorf("invalid identity policy scope or mode")
		}
		if rule.Mode == "certificate" {
			strict[identityScope{rule.Scope, rule.Name}] = true
		}
	}
	return strict, nil
}

func (p identityPolicy) strictPrincipal(principal string) bool {
	return p[identityScope{"default", ""}] || p[identityScope{"principal", principal}]
}

func (i authenticatedIdentity) satisfiesIdentityPolicy(capability permission, resource, listener string) bool {
	policy := i.strictIdentity
	if i.exactCertificate {
		return true
	}
	return !policy.strictPrincipal(i.principalID) &&
		!policy[identityScope{"capability", string(capability)}] &&
		!policy[identityScope{"service", resource}] &&
		!policy[identityScope{"resource", resource}] &&
		!policy[identityScope{"resource", listener}]
}
