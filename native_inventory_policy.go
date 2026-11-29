package registrationgate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
)

type nativeListener struct {
	listenerResource
	Owner       string   `json:"owner_principal_id,omitempty"`
	Domains     []string `json:"trust_domains"`
	Provenance  string   `json:"provenance"`
	ETag        string   `json:"etag,omitempty"`
	Observation string   `json:"observation"`
	Conflicts   []string `json:"conflicts"`
}

func nativeListeners(ctx context.Context, tx *sql.Tx, g *Gate, route nativeReadRoute, sample nativeConfigObservation) (nativeResponse, error) {
	live := unmanagedListenerView(g, sample.root)
	return inventoryPage(ctx, tx, route, "SELECT "+listenerColumns+" FROM listeners WHERE name > ? ORDER BY name LIMIT ?",
		nil, func(row rowScanner) (string, nativeListener, error) {
			entry, err := scanListener(row)
			if err != nil {
				return "", nativeListener{}, err
			}
			item := nativeListener{listenerResource: entry, Owner: entry.owner, Domains: entry.domains,
				Provenance: "caddy_config", Observation: "unavailable", Conflicts: []string{}}
			bind, _ := listenerBind(entry.Bind)
			if entry.Dynamic {
				item.Provenance, item.ETag = "reservation", revisionETag(entry.Revision)
				if !withinDynamicPolicy(g.listenerPolicy, bind, entry) {
					item.Conflicts = append(item.Conflicts, "outside_dynamic_policy")
				}
			}
			if live != nil && sample.err == nil {
				overlap, err := live.conflicts(bind)
				if err == nil {
					item.Observation = "observed"
					if overlap {
						item.Conflicts = append(item.Conflicts, "unmanaged_live_bind_overlap")
					}
				}
			}
			return entry.Name, item, nil
		})
}

func withinDynamicPolicy(policy *listenerPolicy, bind netip.AddrPort, entry listenerResource) bool {
	for _, protocol := range entry.Protocols {
		for _, domain := range entry.domains {
			if policy == nil || !policy.allowsDynamic(bind, protocol, domain) {
				return false
			}
		}
	}
	return true
}

func unmanagedListenerView(g *Gate, root map[string]any) *managedL4View {
	if root == nil {
		return nil
	}
	apps, _ := root["apps"].(map[string]any)
	app, _ := apps["layer4"].(map[string]any)
	servers, _ := app["servers"].(map[string]any)
	view := &managedL4View{root: root, unmanaged: make(map[string]any, len(servers))}
	for id, server := range servers {
		object, _ := server.(map[string]any)
		if g.L4Registration != nil && managedObjectID(id, g.Namespace+"~l4~") && object["@id"] == id {
			continue
		}
		view.unmanaged[id] = server
	}
	return view
}

type nativePolicy struct {
	Name       string `json:"name"`
	Scope      string `json:"scope"`
	Provenance string `json:"provenance"`
	Revision   string `json:"revision"`
	ETag       string `json:"etag"`
	Settings   any    `json:"settings"`
}

func inventoryPolicy(name, scope string, configured bool, settings any, source any) (nativePolicy, error) {
	policy := nativePolicy{Name: name, Scope: scope, Provenance: "default", Settings: settings}
	if configured {
		policy.Provenance = "caddy_config"
	}
	canonical, err := json.Marshal([]any{name, policy.Provenance, settings, source})
	if err != nil {
		return policy, err
	}
	digest := sha256.Sum256(canonical)
	policy.Revision = hex.EncodeToString(digest[:])
	policy.ETag = `"policy-` + policy.Revision + `"`
	return policy, nil
}

func nativePolicies(g *Gate, route nativeReadRoute) (nativeResponse, error) {
	type policyFamily struct {
		name, scope string
		configured  bool
		settings    any
		source      any
	}
	domains := make([]string, 0, len(g.TrustDomains))
	for name := range g.TrustDomains {
		domains = append(domains, name)
	}
	slices.Sort(domains)
	auth := make([]AuthorizationRule, 0, len(g.authorization))
	for key, allowed := range g.authorization {
		effect := "deny"
		if allowed {
			effect = "allow"
		}
		auth = append(auth, AuthorizationRule{effect, key.domain, key.permission, key.resource})
	}
	slices.SortFunc(auth, func(a, b AuthorizationRule) int {
		if domain := strings.Compare(a.TrustDomain, b.TrustDomain); domain != 0 {
			return domain
		}
		if capability := strings.Compare(string(a.Capability), string(b.Capability)); capability != 0 {
			return capability
		}
		return strings.Compare(a.Resource, b.Resource)
	})
	identity := make([]IdentityRule, 0, len(g.strictIdentity))
	identityDefault := "spki"
	for key := range g.strictIdentity {
		if key.scope == "default" {
			identityDefault = "certificate"
			continue
		}
		identity = append(identity, IdentityRule{key.scope, key.name, "certificate"})
	}
	slices.SortFunc(identity, func(a, b IdentityRule) int {
		if scope := strings.Compare(a.Scope, b.Scope); scope != 0 {
			return scope
		}
		return strings.Compare(a.Name, b.Name)
	})
	upstream := map[string]any{
		"protocols":         g.upstreamPolicy.protocols,
		"allow_direct_peer": g.upstreamPolicy.allowDirectPeer,
		"source_order":      g.upstreamPolicy.discovery.order,
		"mapping_count":     len(g.upstreamPolicy.discovery.mappings),
		"overlay_count":     len(g.upstreamPolicy.discovery.overlay),
		"attestor_count":    len(g.upstreamPolicy.discovery.proxies),
		"unix_socket_count": len(g.upstreamPolicy.discovery.unix),
	}
	if config := g.UpstreamPolicy; config != nil {
		upstream["cidrs"], upstream["ports"], upstream["hostnames"] = config.CIDRs, config.Ports, config.Hostnames
	}
	templates := make([]string, 0)
	for name := range sharedHTTPTemplates {
		if g.allowsL4Template(name) {
			templates = append(templates, name)
		}
	}
	slices.Sort(templates)
	type gatewayPolicy struct {
		Service       string `json:"service"`
		Listener      string `json:"listener"`
		Shared        bool   `json:"shared"`
		UpstreamCount int    `json:"upstream_count"`
	}
	gateways := make([]gatewayPolicy, 0, len(g.sshGateways))
	for service, gateway := range g.sshGateways {
		gateways = append(gateways, gatewayPolicy{service, gateway.listener, gateway.shared, len(gateway.dials)})
	}
	slices.SortFunc(gateways, func(a, b gatewayPolicy) int { return strings.Compare(a.Service, b.Service) })
	families := []policyFamily{
		{"authorization", "trust_domain/resource", len(g.Authorization) != 0, map[string]any{"default": "deny", "rules": auth}, nil},
		{"config_guard", "managed_routes", len(g.ConfigGuard.AllowedHandlers)+len(g.ConfigGuard.DeniedFields)+len(g.ConfigGuard.AllowedBalancers)+g.ConfigGuard.MaxUpstreams > 0, g.ConfigGuard, nil},
		{"drain", "service/protocol", len(g.DrainTimeouts) != 0, map[string]any{"default_timeout": defaultDrainTimeout.String(), "rules": g.DrainTimeouts}, nil},
		{"identity", "principal/service/resource/capability", len(g.IdentityPolicies) != 0, map[string]any{"default": identityDefault, "rules": identity}, nil},
		{"l4", "l4_services", g.L4Registration != nil, map[string]any{
			"enabled": g.L4Registration != nil, "templates": templates, "ssh_gateways": gateways}, g.L4Registration},
		{"leases", "registrations", g.BackendCleanupInterval != nil || g.LeaseCapToCertificate, map[string]any{
			"cleanup_interval": g.httpLeaseCleanupInterval().String(), "default_ttl": defaultHTTPLeaseTTL.String(),
			"cap_to_certificate": g.LeaseCapToCertificate}, nil},
		{"listeners", "listeners", len(g.Listeners) != 0 || g.DynamicListeners != nil, map[string]any{
			"named": g.Listeners, "dynamic": g.DynamicListeners}, nil},
		{"shared_http_templates", "shared_services", len(g.SharedHTTPTemplates) != 0, g.SharedHTTPTemplates, nil},
		{"succession", "services", g.AutomaticSuccession, map[string]bool{"automatic": g.AutomaticSuccession}, nil},
		{"trust_domains", "credentials", len(domains) != 0, domains, g.TrustDomains},
		{"upstream", "registrations", g.UpstreamPolicy != nil, upstream, g.UpstreamPolicy},
	}
	policies := make([]nativePolicy, 0, route.limit)
	var last, next string
	for _, f := range families {
		if (route.collection && f.name <= route.after) || (!route.collection && f.name != route.target) {
			continue
		}
		if route.collection && len(policies) == route.limit {
			next = nativePageCursor(route.cursorScope(), last)
			break
		}
		policy, err := inventoryPolicy(f.name, f.scope, f.configured, f.settings, f.source)
		if err != nil {
			return nativeResponse{}, err
		}
		if !route.collection {
			return nativeResponse{Data: policy, etag: policy.ETag}, nil
		}
		policies, last = append(policies, policy), f.name
	}
	if !route.collection {
		return nativeResponse{}, sql.ErrNoRows
	}
	return nativeResponse{Data: policies, NextCursor: next}, nil
}
