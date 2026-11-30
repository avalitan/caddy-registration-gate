package registrationgate

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/spf13/cobra"
)

func TestGateEndpointSelection(t *testing.T) {
	t.Setenv("GATE_TEST_ADMIN", "unix//run/test-gate.sock|0600")
	config := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(config, []byte(`{"admin":{"listen":"{env.GATE_TEST_ADMIN}"},"apps":{"intentionally_unavailable":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := gateCLIOptions{config: config, address: "tcp/localhost:3219"}
	lookup := func(string) (string, bool) { return "https://admin.example.test:444/", true }
	for _, test := range []struct {
		name            string
		options         gateCLIOptions
		explicit        bool
		env             func(string) (string, bool)
		address, source string
	}{
		{"flag", opts, true, lookup, "localhost:3219", "--address"},
		{"env", opts, false, lookup, "https://admin.example.test:444", "CADDY_ADMIN"},
		{"config", opts, false, noGateTestEnv, "unix//run/test-gate.sock", "--config"},
		{"default", gateCLIOptions{}, false, noGateTestEnv, "localhost:2019", "default"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveGateEndpoint(test.options, test.explicit, test.env)
			if err != nil || got.Address != test.address || got.Source != test.source {
				t.Fatalf("endpoint = %+v, error = %v", got, err)
			}
		})
	}
}

func noGateTestEnv(string) (string, bool) { return "", false }

func TestGateEndpointDiscoveryRejectsAmbiguity(t *testing.T) {
	config := filepath.Join(t.TempDir(), "config.json")
	for _, test := range []struct{ input, diagnostic string }{
		{`{"admin":{"disabled":true}}`, "disabled"},
		{`{"database_url":"private-credential"}`, "not Caddy JSON"},
		{`{"admin":{"listen":"{not_a_caddy_placeholder}"}}`, "cannot resolve"},
		{`null`, "not Caddy JSON"},
	} {
		if err := os.WriteFile(config, []byte(test.input), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := resolveGateEndpoint(gateCLIOptions{config: config}, false, noGateTestEnv)
		if err == nil || !strings.Contains(err.Error(), test.diagnostic) || strings.Contains(err.Error(), "private-credential") {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	for _, endpoint := range []string{
		"https://user:private-credential@localhost:2019", "admin.example.test:0", "fd/3", "localhost:2019-2020",
		"http://localhost/config/", "http://localhost?token=private-credential", "http://localhost#private-credential",
		"localhost", "unix/relative.sock", "http://localhost:65536",
	} {
		_, err := parseGateEndpoint(endpoint, "--address")
		if err == nil || strings.Contains(err.Error(), "private-credential") {
			t.Fatalf("invalid endpoint returned error %v", err)
		}
	}
}

func TestGateEndpointShowAdaptsCaddyfile(t *testing.T) {
	t.Setenv("CADDY_ADMIN", "localhost:4040")
	file := filepath.Join(t.TempDir(), "Caddyfile")
	if err := os.WriteFile(file, []byte("{\n\tadmin unix//run/caddy/admin-discovery.sock|0600\n}\n:12345 {\n\trespond \"nothing is started\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	address, err := discoverGateAddress(file, "")
	if err != nil || address != "unix//run/caddy/admin-discovery.sock|0600" {
		t.Fatalf("discovered %q, error %v", address, err)
	}
	root := &cobra.Command{Use: "gate"}
	configureGateCommand(root)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"endpoint", "show", "--config", file, "--address", "127.0.0.1:1", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	var endpoint gateEndpoint
	if err := json.Unmarshal(out.Bytes(), &endpoint); err != nil || endpoint.Address != "127.0.0.1:1" || endpoint.Source != "--address" {
		t.Fatalf("show result %s, error %v", out.Bytes(), err)
	}
}

func TestGateClientTransport(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://192.0.2.1:1")
	t.Setenv("HTTPS_PROXY", "http://192.0.2.1:1")
	var redirects atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("gate client sent credential headers")
		}
		switch r.URL.Path {
		case "/gate/v1/services":
			if r.URL.Query().Get("cursor") != "a+b" || r.Method != http.MethodGet {
				t.Errorf("unexpected request %s %s", r.Method, r.URL)
			}
			w.Header().Set("ETag", `"rev-42"`)
			io.WriteString(w, `{"data":[],"request_id":"req_test"}`)
		case "/gate/v1/redirect":
			http.Redirect(w, r, "/destination", http.StatusFound)
		case "/destination":
			redirects.Add(1)
		case "/gate/v1/denied":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"error":"private-credential"}`)
		case "/gate/v1/wait":
			<-r.Context().Done()
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)

	endpoint, err := parseGateEndpoint(server.URL, "--address")
	if err != nil {
		t.Fatal(err)
	}
	client := newGateClient(endpoint, 2*time.Second)
	t.Cleanup(client.http.CloseIdleConnections)
	result, err := client.get(t.Context(), "/services", url.Values{"cursor": {"a+b"}})
	if err != nil || result.ETag != `"rev-42"` || result.RequestID != "req_test" || result.Status != http.StatusOK {
		t.Fatalf("GET failed: %+v, %v", result, err)
	}
	_, err = client.get(t.Context(), "/redirect", nil)
	var statusErr *gateHTTPError
	if !errors.As(err, &statusErr) || statusErr.Status != http.StatusFound || redirects.Load() != 0 {
		t.Fatalf("unexpected redirect handling: %v", err)
	}
	_, err = client.get(t.Context(), "/denied", nil)
	if !errors.As(err, &statusErr) || statusErr.Code != "admin_access_denied" || strings.Contains(err.Error(), "private-credential") {
		t.Fatalf("unexpected access error: %v", err)
	}
	timeout, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	_, err = client.get(timeout, "/wait", nil)
	var connection *gateConnectionError
	if !errors.As(err, &connection) || connection.Code != "timeout" || connection.Endpoint != endpoint {
		t.Fatalf("unexpected timeout: %v", err)
	}
	if problem := client.connectionError(&net.OpError{Op: "dial", Err: syscall.EACCES}); problem.Code != "permission_denied" {
		t.Fatalf("unexpected Unix permission result: %v", problem)
	}
}

func TestGateClientVerifiesTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"data":{"ready":true},"request_id":"req_tls"}`)
	}))
	t.Cleanup(server.Close)
	endpoint, err := parseGateEndpoint(server.URL, "--address")
	if err != nil {
		t.Fatal(err)
	}
	untrusted := newGateClient(endpoint, 2*time.Second)
	t.Cleanup(untrusted.http.CloseIdleConnections)
	_, err = untrusted.get(t.Context(), "/status", nil)
	var connection *gateConnectionError
	if !errors.As(err, &connection) || connection.Code != "tls_verification_failed" {
		t.Fatalf("unexpected TLS result: %v", err)
	}
	trusted := newGateClient(endpoint, 2*time.Second)
	t.Cleanup(trusted.http.CloseIdleConnections)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	trusted.http.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
	if _, err := trusted.get(t.Context(), "/status", nil); err != nil {
		t.Fatal(err)
	}
}

func TestGateClientAgainstCaddy(t *testing.T) {
	binary := os.Getenv("CADDY_GATE_TEST_BINARY")
	if binary == "" {
		t.Skip("requires the Docker-built Caddy binary")
	}
	dir := t.TempDir()
	socket, config := filepath.Join(dir, "admin.sock"), filepath.Join(dir, "config.json")
	address := "unix/" + socket + "|0600"
	raw := fmt.Sprintf(`{"admin":{"listen":%q,"config":{"persist":false}}}`, address)
	if err := os.WriteFile(config, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "run", "--config", config)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	endpoint, err := resolveGateEndpoint(gateCLIOptions{config: config}, false, noGateTestEnv)
	if err != nil {
		t.Fatal(err)
	}
	client := newGateClient(endpoint, 500*time.Millisecond)
	t.Cleanup(client.http.CloseIdleConnections)
	var last error
	for range 100 {
		response, err := client.get(t.Context(), "/status", nil)
		var problem *gateHTTPError
		if errors.As(err, &problem) && problem.Status == http.StatusServiceUnavailable &&
			problem.Code == "gate_unavailable" && response.RequestID != "" {
			return
		}
		last = err
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("native Caddy endpoint did not respond on its Unix socket: %v", last)
}
