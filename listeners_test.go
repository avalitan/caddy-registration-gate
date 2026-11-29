package registrationgate

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestListenerPolicyRestoresPreviousConfiguration(t *testing.T) {
	store, err := openDesiredStore(filepath.Join(t.TempDir(), "registrations.db"), storeScope{"anchor", "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Destruct() })
	ctx := t.Context()
	domains := map[string][]string{"test": nil}
	compile := func(name string) *listenerPolicy {
		t.Helper()
		policy, err := compileListeners([]ListenerConfig{{Name: name, Bind: "127.0.0.1:9100", Protocols: []string{"tcp"}, TrustDomains: []string{"test"}}}, nil, domains)
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	current, incoming := compile("current"), compile("incoming")
	if _, err := store.startListeners(ctx, current); err != nil {
		t.Fatal(err)
	}
	previous, err := store.startListeners(ctx, incoming)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.stopListeners(ctx, incoming, previous); err != nil {
		t.Fatal(err)
	}
	var name string
	if err := store.db.QueryRowContext(ctx, "SELECT name FROM listeners").Scan(&name); err != nil || name != "current" || store.activeListeners != current {
		t.Fatalf("previous configuration was not restored: %q, %v", name, err)
	}
}

func TestLiveListenerConflicts(t *testing.T) {
	const config = `{"apps":{"http":{"http_port":8080,"servers":{"data":{"listen":["127.0.0.1:443"]}}},"layer4":{"servers":{"existing":{"listen":["tcp4/0.0.0.0:9100-9102","udp/:9200"]}}}},"admin":{"listen":"unix//tmp/caddy.sock"}}`
	decoder := json.NewDecoder(strings.NewReader(config))
	decoder.UseNumber()
	var root map[string]any
	if err := decoder.Decode(&root); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		bind     string
		conflict bool
	}{
		{"127.0.0.1:443", true},
		{"127.0.0.2:443", false},
		{"127.0.0.2:8080", true},
		{"127.0.0.2:9101", true},
		{"[::1]:9101", false},
		{"127.0.0.1:9200", false},
	} {
		conflict, err := liveListenerOverlap(root, netip.MustParseAddrPort(test.bind))
		if err != nil || conflict != test.conflict {
			t.Errorf("bind %s: overlap %v, error %v, want %v", test.bind, conflict, err, test.conflict)
		}
	}
}
