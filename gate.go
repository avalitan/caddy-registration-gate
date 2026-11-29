package registrationgate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/avalitan/caddy-config-guard/routeguard"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"golang.org/x/time/rate"
)

const moduleName = "registration_gate"

var configName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.~-]{0,127}$`)

func init() {
	caddy.RegisterModule(&Gate{})
	caddy.RegisterModule(&Handler{})
	caddy.RegisterModule(nativeAdmin{})
}

// Gate holds administrator settings shared by the registration handlers.
type Gate struct {
	AdminSocket            string                  `json:"admin_socket"`
	Database               string                  `json:"database,omitempty"`
	ManagedAnchor          string                  `json:"managed_anchor"`
	Namespace              string                  `json:"namespace"`
	TrustDomains           map[string][]string     `json:"trust_domains"`
	BootstrapCredentials   map[string][]string     `json:"bootstrap_credentials,omitempty"`
	BootstrapCertificates  []BootstrapCertificate  `json:"bootstrap_certificates,omitempty"`
	IdentityPolicies       []IdentityRule          `json:"identity_policies,omitempty"`
	AuditRetention         caddy.Duration          `json:"audit_retention,omitempty"`
	AutomaticSuccession    bool                    `json:"automatic_succession,omitempty"`
	UpstreamPolicy         *UpstreamPolicyConfig   `json:"upstream_policy,omitempty"`
	Authorization          []AuthorizationRule     `json:"authorization,omitempty"`
	HTTPRegistration       *HTTPRegistrationConfig `json:"http_registration,omitempty"`
	L4Registration         *L4RegistrationConfig   `json:"l4_registration,omitempty"`
	Listeners              []ListenerConfig        `json:"listeners,omitempty"`
	DynamicListeners       *DynamicListenerConfig  `json:"dynamic_listeners,omitempty"`
	SnapshotRetention      int                     `json:"snapshot_retention,omitempty"`
	ReconcileInterval      caddy.Duration          `json:"reconcile_interval,omitempty"`
	SharedHTTPTemplates    []string                `json:"shared_http_templates,omitempty"`
	BackendCleanupInterval *caddy.Duration         `json:"backend_cleanup_interval,omitempty"`
	LeaseCapToCertificate  bool                    `json:"lease_cap_to_certificate,omitempty"`
	ConfigGuard            routeguard.Policy       `json:"config_guard,omitempty,omitzero"`
	DrainTimeouts          []DrainRule             `json:"drain_timeouts,omitempty"`

	domainsByCA           map[[sha256.Size]byte]string
	bootstrapCredentials  map[credentialKey]struct{}
	bootstrapCertificates map[certificateKey]struct{}
	strictIdentity        identityPolicy
	store                 atomic.Pointer[desiredStore]
	nativeAdminReads      sync.RWMutex
	upstreamPolicy        upstreamPolicy
	sshGateways           map[string]sshGateway
	drainPolicy           map[drainScope]time.Duration
	listenerPolicy        *listenerPolicy
	previousListeners     *listenerPolicy
	authorization         authorizationPolicy
	validationLimit       *rate.Limiter
	logger                *slog.Logger
	stopReconciler        context.CancelFunc
}

func (*Gate) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: moduleName, New: func() caddy.Module { return &Gate{} }}
}

func (g *Gate) Provision(ctx caddy.Context) error {
	drainPolicy, err := compileDrainPolicy(g.DrainTimeouts)
	if err != nil {
		return err
	}
	if g.AuditRetention < 0 {
		return fmt.Errorf("audit_retention must be positive when set")
	}
	if err := g.ConfigGuard.Check(hasCaddyHTTPHandler); err != nil {
		return fmt.Errorf("config_guard: %w", err)
	}
	if g.ReconcileInterval < 0 {
		return fmt.Errorf("reconcile_interval must be positive when set")
	}
	if g.BackendCleanupInterval != nil && *g.BackendCleanupInterval < 0 {
		return fmt.Errorf("backend_cleanup_interval must be nonnegative")
	}
	for _, name := range g.SharedHTTPTemplates {
		if _, ok := sharedHTTPTemplates[name]; !ok {
			return fmt.Errorf("unknown shared HTTP template %q", name)
		}
	}
	if g.SnapshotRetention < 0 {
		return fmt.Errorf("snapshot_retention must be positive when set")
	}
	if g.Database == "" {
		g.Database = filepath.Join(caddy.AppDataDir(), "registration-gate", "registrations.db")
	}
	if !filepath.IsAbs(g.Database) || filepath.Clean(g.Database) != g.Database ||
		g.Database == "/" || strings.ContainsAny(g.Database, "\x00\r\n") {
		return fmt.Errorf("database must be an absolute SQLite file path")
	}
	if !filepath.IsAbs(g.AdminSocket) || filepath.Clean(g.AdminSocket) != g.AdminSocket ||
		g.AdminSocket == "/" || strings.ContainsAny(g.AdminSocket, "\x00\r\n") {
		return fmt.Errorf("admin_socket must be an absolute Unix socket path")
	}
	if !configName.MatchString(g.ManagedAnchor) || !configName.MatchString(g.Namespace) {
		return fmt.Errorf("managed_anchor and namespace must be valid configuration names")
	}
	if len(g.TrustDomains) == 0 {
		return fmt.Errorf("at least one trust domain is required")
	}
	if g.HTTPRegistration != nil {
		if !configName.MatchString(g.HTTPRegistration.Listener) || canonicalHostname(g.HTTPRegistration.Domain) == "" {
			return fmt.Errorf("http_registration requires a valid listener name and DNS domain")
		}
		g.HTTPRegistration.Domain = canonicalHostname(g.HTTPRegistration.Domain)
	}
	if err := g.checkL4Registration(); err != nil {
		return err
	}
	policy, err := compileUpstreamPolicy(g.UpstreamPolicy)
	if err != nil {
		return fmt.Errorf("upstream_policy: %w", err)
	}
	if policy.discovery.unix[g.AdminSocket] {
		return fmt.Errorf("upstream_policy cannot include the Caddy Admin socket")
	}

	domainsByCA := make(map[[sha256.Size]byte]string)
	for domain, files := range g.TrustDomains {
		if !configName.MatchString(domain) || len(files) == 0 {
			return fmt.Errorf("invalid trust domain %q or missing CA files", domain)
		}
		for _, file := range files {
			if err := loadDomainCAs(domainsByCA, domain, file); err != nil {
				return fmt.Errorf("trust domain %q CA file %q: %w", domain, file, err)
			}
		}
	}
	credentials, err := parseBootstrapCredentials(g.TrustDomains, g.BootstrapCredentials)
	if err != nil {
		return err
	}
	certificates, err := parseBootstrapCertificates(g.BootstrapCertificates, credentials)
	if err != nil {
		return err
	}
	strict, err := compileIdentityPolicy(g.IdentityPolicies)
	if err != nil {
		return err
	}
	authorization, err := compileAuthorization(g.TrustDomains, g.Authorization)
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}
	listeners, err := compileListeners(g.Listeners, g.DynamicListeners, g.TrustDomains)
	if err != nil {
		return err
	}
	gateways, err := compileSSHGateways(g.L4Registration, listeners, policy)
	if err != nil {
		return err
	}
	g.domainsByCA = domainsByCA
	g.bootstrapCredentials = credentials
	g.bootstrapCertificates = certificates
	g.strictIdentity = strict
	g.upstreamPolicy = policy
	g.authorization = authorization
	g.listenerPolicy = listeners
	g.sshGateways = gateways
	g.drainPolicy = drainPolicy
	g.validationLimit = rate.NewLimiter(10, 20)
	g.logger = ctx.Slogger()
	return nil
}

func loadDomainCAs(domains map[[sha256.Size]byte]string, domain, file string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return fmt.Errorf("empty CA file")
	}
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return fmt.Errorf("expected a PEM CA certificate")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return fmt.Errorf("invalid PEM CA certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		if !cert.IsCA || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("certificate is not a signing CA")
		}
		fingerprint := sha256.Sum256(cert.Raw)
		if existing, ok := domains[fingerprint]; ok && existing != domain {
			return fmt.Errorf("CA already assigned to trust domain %q", existing)
		}
		domains[fingerprint] = domain
		data = bytes.TrimSpace(rest)
	}
	return nil
}

func (g *Gate) Start() error {
	path, err := prepareStorePath(g.Database)
	if err != nil {
		return fmt.Errorf("prepare registration database: %w", err)
	}
	scope := storeScope{anchor: g.ManagedAnchor, namespace: g.Namespace}
	value, _, err := desiredStores.LoadOrNew(scope.anchor, func() (caddy.Destructor, error) {
		return openDesiredStore(path, scope)
	})
	if err != nil {
		return fmt.Errorf("open registration database: %w", err)
	}
	store := value.(*desiredStore)
	if store.path != path || store.scope != scope {
		_, err := desiredStores.Delete(scope.anchor)
		return errors.Join(fmt.Errorf("stop Caddy before changing the database path or namespace for managed anchor %q", scope.anchor), err)
	}
	if g.L4Registration == nil {
		var existing bool
		err := store.db.QueryRow("SELECT EXISTS(SELECT 1 FROM services WHERE l4_protocol != '')").Scan(&existing)
		if err != nil || existing {
			_, closeErr := desiredStores.Delete(scope.anchor)
			return errors.Join(fmt.Errorf("remove registered TCP services before disabling l4_registration"), err, closeErr)
		}
	}
	if err := store.bootstrapIdentity(g.TrustDomains, g.bootstrapCredentials); err != nil {
		_, closeErr := desiredStores.Delete(scope.anchor)
		return errors.Join(fmt.Errorf("provision registration credentials: %w", err), closeErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	if err := g.checkStoredSSHGateways(ctx, store.db); err != nil {
		cancel()
		_, closeErr := desiredStores.Delete(scope.anchor)
		return errors.Join(err, closeErr)
	}
	g.previousListeners, err = store.startListeners(ctx, g.listenerPolicy)
	cancel()
	if err != nil {
		_, closeErr := desiredStores.Delete(scope.anchor)
		return errors.Join(fmt.Errorf("provision listener resources: %w", err), closeErr)
	}
	g.store.Store(store)
	if g.HTTPRegistration != nil {
		ctx, cancel := context.WithCancel(context.Background())
		g.stopReconciler = cancel
		go g.runHTTPReconciler(ctx, store)
	}
	return nil
}

func (g *Gate) Stop() error {
	g.nativeAdminReads.Lock()
	store := g.store.Swap(nil)
	g.nativeAdminReads.Unlock()
	if store == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := store.stopListeners(ctx, g.listenerPolicy, g.previousListeners)
	cancel()
	if g.stopReconciler != nil {
		// A reconciler PATCH can itself reload Caddy. The worker releases the
		// store when its current pass finishes, after Stop has returned.
		g.stopReconciler()
		return err
	}
	_, closeErr := desiredStores.Delete(store.scope.anchor)
	return errors.Join(err, closeErr)
}

// Handler is a terminal handler for the registration API route.
type Handler struct {
	gate   *Gate
	logger *slog.Logger
}

func (*Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers." + moduleName, New: func() caddy.Module { return &Handler{} }}
}

func (h *Handler) Provision(ctx caddy.Context) error {
	app, err := ctx.AppIfConfigured(moduleName)
	if err != nil {
		return err
	}
	h.gate = app.(*Gate)
	h.logger = ctx.Slogger()
	if h.gate.upstreamPolicy.allowDirectPeer || len(h.gate.upstreamPolicy.discovery.proxies) != 0 {
		server, ok := ctx.Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server)
		if !ok || server == nil {
			return fmt.Errorf("direct peer discovery requires a Caddy HTTP server context")
		}
		server.RegisterConnContext(captureDirectPeer)
	}
	return nil
}

// trustDomain matches configured CAs only within the verified peer chains.
func (g *Gate) trustDomain(state *tls.ConnectionState) string {
	if state == nil || !state.HandshakeComplete || len(state.PeerCertificates) == 0 {
		return ""
	}
	leaf := state.PeerCertificates[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return ""
	}

	var domain string
	for _, chain := range state.VerifiedChains {
		if len(chain) < 2 || !chain[0].Equal(leaf) {
			continue
		}
		for _, ca := range chain[1:] {
			assigned := g.domainsByCA[sha256.Sum256(ca.Raw)]
			if assigned == "" {
				continue
			}
			if domain != "" && assigned != domain {
				return ""
			}
			domain = assigned
		}
	}
	return domain
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	h.serveAPI(w, r)
	return nil
}

var (
	_ caddy.App                   = (*Gate)(nil)
	_ caddy.Provisioner           = (*Gate)(nil)
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
