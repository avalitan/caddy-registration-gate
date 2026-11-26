package registrationgate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

func TestPrincipalFollowsVerifiedSPKIWithinTrustDomain(t *testing.T) {
	ca1, signingKey1 := identityTestCA(t, "first")
	ca2, signingKey2 := identityTestCA(t, "replacement")
	ca3, signingKey3 := identityTestCA(t, "different domain")
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	grant := &url.URL{Scheme: "urn", Opaque: "test:grant"}
	initial := identityTestRequest(t, ca1, signingKey1, publicKey, 2, grant)
	renewed := identityTestRequest(t, ca2, signingKey2, publicKey, 3, nil)
	otherDomain := identityTestRequest(t, ca3, signingKey3, publicKey, 4, nil)
	otherKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unknown := identityTestRequest(t, ca1, signingKey1, otherKey, 5, grant)
	spki := sha256.Sum256(initial.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	first := credentialKey{domain: "test", spki: spki}
	second := credentialKey{domain: "another", spki: spki}
	gate := Gate{
		TrustDomains: map[string][]string{"test": nil, "another": nil},
		domainsByCA: map[[sha256.Size]byte]string{
			sha256.Sum256(ca1.Raw): "test", sha256.Sum256(ca2.Raw): "test", sha256.Sum256(ca3.Raw): "another",
		},
		bootstrapCredentials: map[credentialKey]struct{}{first: {}, second: {}},
	}
	store := identityTestStore(t, &gate)
	before, err := gate.authenticate(initial)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.certificate.URIs) != 1 || before.certificate.URIs[0].String() != grant.String() ||
		before.certificateFingerprint != sha256.Sum256(initial.TLS.PeerCertificates[0].Raw) {
		t.Fatal("the authenticated identity does not reflect the verified certificate")
	}
	after, err := gate.authenticate(renewed)
	if err != nil {
		t.Fatal(err)
	}
	if before.principalID != after.principalID || before.credentialID != after.credentialID ||
		before.certificateFingerprint == after.certificateFingerprint || len(after.certificate.URIs) != 0 {
		t.Fatal("renewal changed the principal or retained stale certificate attributes")
	}
	crossDomain, err := gate.authenticate(otherDomain)
	if err != nil {
		t.Fatal(err)
	}
	if crossDomain.trustDomain != "another" || crossDomain.principalID == before.principalID || crossDomain.credentialID == before.credentialID {
		t.Fatal("the same key was implicitly associated across trust domains")
	}
	if _, err := gate.authenticate(unknown); !errors.Is(err, errUnauthenticated) {
		t.Fatalf("two certificates with the same subject or SAN were accepted as the same identity: %v", err)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM principals", 2)

	if err := store.bootstrapIdentity(gate.TrustDomains, gate.bootstrapCredentials); err != nil {
		t.Fatal(err)
	}
	assertStoreValue(t, t.Context(), store.db, "SELECT count(*) FROM principals", 2)
	execStoreSQL(t, t.Context(), store.db, "UPDATE credentials SET status = 'revoked' WHERE trust_domain = 'test'")
	if err := store.bootstrapIdentity(gate.TrustDomains, gate.bootstrapCredentials); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.authenticate(renewed); !errors.Is(err, errUnauthenticated) {
		t.Fatalf("reapplying bootstrap settings restored a revoked credential: %v", err)
	}
	if _, err := gate.authenticate(otherDomain); err != nil {
		t.Fatalf("revocation crossed trust domains: %v", err)
	}
}

func identityTestStore(t *testing.T, gate *Gate) *desiredStore {
	t.Helper()
	store, err := openDesiredStore(filepath.Join(t.TempDir(), "identity.db"), testScope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Destruct() })
	if err := store.bootstrapIdentity(gate.TrustDomains, gate.bootstrapCredentials); err != nil {
		t.Fatal(err)
	}
	gate.store.Store(store)
	return store
}

func identityTestCA(t *testing.T, name string) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	return identityTestCertificate(t, ca, ca, pub, key), key
}

func identityTestRequest(t *testing.T, ca *x509.Certificate, signingKey ed25519.PrivateKey, key ed25519.PublicKey, serial int64, uri *url.URL) *http.Request {
	t.Helper()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "same client name"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if uri != nil {
		leaf.URIs = []*url.URL{uri}
	}
	cert := identityTestCertificate(t, leaf, ca, key, signingKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	chains, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://gate.example/api/v1/me", nil)
	req.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: chains}
	return req
}

func identityTestCertificate(t *testing.T, template, issuer *x509.Certificate, key ed25519.PublicKey, signingKey ed25519.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
