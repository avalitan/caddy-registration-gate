package registrationgate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2"
)

// L4RegistrationConfig opts into generated Caddy Layer 4 servers and selects
// the shared-service templates clients can request.
type L4RegistrationConfig struct {
	Templates   []string           `json:"templates,omitempty"`
	SSHGateways []SSHGatewayConfig `json:"ssh_gateways,omitempty"`
}

func (g *Gate) checkL4Registration() error {
	if g.L4Registration == nil {
		return nil
	}
	if g.HTTPRegistration == nil {
		return fmt.Errorf("l4_registration requires http_registration")
	}
	for _, name := range []string{"layer4", "layer4.handlers.proxy", "layer4.handlers.close", "layer4.matchers.tls", "layer4.proxy.selection_policies.round_robin", "layer4.proxy.selection_policies.random"} {
		if _, err := caddy.GetModule(name); err != nil {
			return fmt.Errorf("l4_registration requires Caddy module %s", name)
		}
	}
	for _, name := range g.L4Registration.Templates {
		if _, ok := sharedHTTPTemplates[name]; !ok {
			return fmt.Errorf("unknown L4 template %q", name)
		}
	}
	if len(g.L4Registration.SSHGateways) != 0 {
		for _, name := range []string{"layer4.matchers.ssh", "layer4.proxy.selection_policies.ip_hash"} {
			if _, err := caddy.GetModule(name); err != nil {
				return fmt.Errorf("SSH gateways require Caddy module %s", name)
			}
		}
	}
	return nil
}

func (g *Gate) allowsL4Template(name string) bool {
	if g.L4Registration == nil {
		return false
	}
	if len(g.L4Registration.Templates) == 0 {
		return name == "round_robin"
	}
	return slices.Contains(g.L4Registration.Templates, name)
}

func l4Permission(protocol string) permission {
	switch protocol {
	case "tls":
		return l4TLS
	case "ssh":
		return l4SSH
	default:
		return l4TCP
	}
}

func (s httpService) canUseListener(listeners map[string]listenerResource) bool {
	listener, ok := listeners[s.listener]
	return ok && slices.Contains(listener.Protocols, s.l4Protocol) && slices.Contains(listener.domains, s.l4Domain) &&
		(!listener.Dynamic || listener.owner == s.owner)
}

type managedL4View struct {
	root      map[string]any
	unmanaged map[string]any
	active    map[string]any
	listeners map[string]listenerResource
	otherIDs  map[string]bool
}

func (g *Gate) managedL4View(ctx context.Context, root map[string]any, db *sql.DB) (*managedL4View, error) {
	view := &managedL4View{root: root, unmanaged: make(map[string]any), active: make(map[string]any),
		listeners: make(map[string]listenerResource), otherIDs: make(map[string]bool)}
	apps, _ := root["apps"].(map[string]any)
	app, _ := apps["layer4"].(map[string]any)
	servers, _ := app["servers"].(map[string]any)
	prefix := g.Namespace + "~l4~"
	for key, server := range servers {
		item, _ := server.(map[string]any)
		tail, marked := strings.CutPrefix(key, prefix)
		if _, valid := decodeFingerprint(tail); marked && valid && item["@id"] == key {
			view.active[key] = server
		} else {
			view.unmanaged[key] = server
		}
	}
	walkConfig(root, func(value map[string]any) bool {
		if id, _ := value["@id"].(string); id != "" {
			view.otherIDs[id] = true
		}
		return true
	})
	for key := range view.active {
		delete(view.otherIDs, key) // Caddy guarantees global uniqueness of IDs.
	}
	rows, err := db.QueryContext(ctx, "SELECT "+listenerColumns+" FROM listeners")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		listener, err := scanListener(rows)
		if err != nil {
			return nil, err
		}
		view.listeners[listener.Name] = listener
	}
	return view, rows.Err()
}

const l4StateKey = "l4_servers"

func includeL4State(routes []any, servers map[string]any) []any {
	if len(servers) == 0 {
		return routes
	}
	return append(routes, map[string]any{l4StateKey: servers})
}

func splitL4State(routes []any) ([]any, map[string]any) {
	if len(routes) > 0 {
		last, _ := routes[len(routes)-1].(map[string]any)
		if servers, ok := last[l4StateKey].(map[string]any); ok {
			return routes[:len(routes)-1], servers
		}
	}
	return routes, nil
}

func (v *managedL4View) setServers(servers map[string]any) {
	apps := v.root["apps"].(map[string]any)
	app, _ := apps["layer4"].(map[string]any)
	if app == nil {
		app = make(map[string]any)
		apps["layer4"] = app
	}
	merged := make(map[string]any, len(v.unmanaged)+len(servers))
	for key, server := range v.unmanaged {
		merged[key] = server
	}
	for key, server := range servers {
		merged[key] = server
	}
	app["servers"] = merged
}

func (v *managedL4View) conflicts(bind netip.AddrPort) (bool, error) {
	apps := v.root["apps"].(map[string]any)
	root := map[string]any{"admin": v.root["admin"], "apps": map[string]any{
		"http": apps["http"], "layer4": map[string]any{"servers": v.unmanaged},
	}}
	return liveListenerOverlap(root, bind)
}

func (g *Gate) renderL4Registrations(registrations []normalizedHTTPRegistration, view *managedL4View) (map[string]any, error) {
	servers := make(map[string]any)
	if len(registrations) == 0 {
		return servers, nil
	}
	if g.L4Registration == nil || view == nil {
		return nil, errForbidden
	}
	type group struct {
		bind   netip.AddrPort
		claims map[string]bool
		routes []any
		ssh    any
	}
	groups := make(map[string]*group)
	for _, s := range registrations {
		listener := view.listeners[s.Listener]
		if !configName.MatchString(s.Name) || !slices.Contains(listener.Protocols, s.L4Protocol) ||
			!slices.Contains(listener.domains, s.L4Domain) || (listener.Dynamic && s.Owner != listener.owner) {
			return nil, errForbidden
		}
		current := groups[s.Listener]
		if current == nil {
			bind, valid := listenerBind(listener.Bind)
			if !valid {
				return nil, errForbidden
			}
			conflict, err := view.conflicts(bind)
			if err != nil {
				return nil, err
			}
			if conflict {
				return nil, errManagedConflict
			}
			current = &group{bind: bind, claims: make(map[string]bool)}
			groups[s.Listener] = current
		}
		matcher := s.Hostname
		if s.L4Protocol != "tcp" && s.L4Protocol != "tls" && s.L4Protocol != "ssh" ||
			s.L4Protocol == "tcp" && matcher != "" ||
			s.L4Protocol == "tls" && (matcher == "" || canonicalHostname(matcher) != matcher) ||
			s.L4Protocol == "ssh" && (matcher != "" || !g.sshRouteAllowed(s.Name, s.Listener, s.Mode)) {
			return nil, errForbidden
		}
		if s.L4Protocol == "tcp" {
			for _, gateway := range g.sshGateways {
				if gateway.listener == s.Listener {
					return nil, errManagedConflict
				}
			}
		}
		if s.L4Protocol == "ssh" {
			matcher = "\x00ssh"
		}
		if current.claims[matcher] || current.claims[""] || (matcher == "" && len(current.claims) != 0) {
			return nil, errManagedConflict
		}
		current.claims[matcher] = true
		handler, err := g.l4Handler(s, view.listeners)
		if err != nil {
			return nil, err
		}
		if handler == nil {
			continue
		}
		route := map[string]any{"handle": []any{handler}}
		if s.L4Protocol == "ssh" {
			route["match"] = []any{map[string]any{"ssh": map[string]any{}}}
			current.ssh = route
			continue
		}
		if matcher != "" {
			route["match"] = []any{map[string]any{"tls": map[string]any{"sni": []string{matcher}}}}
		}
		current.routes = append(current.routes, route)
	}
	for name, current := range groups {
		if current.ssh != nil {
			current.routes = append([]any{current.ssh}, current.routes...)
		}
		if len(current.routes) == 0 {
			continue
		}
		if !current.claims[""] {
			current.routes = append(current.routes, map[string]any{"handle": []any{map[string]any{"handler": "close"}}})
		}
		digest := sha256.Sum256([]byte(name))
		key := g.Namespace + "~l4~" + hex.EncodeToString(digest[:])
		if _, exists := view.unmanaged[key]; exists || view.otherIDs[key] {
			return nil, errManagedConflict
		}
		servers[key] = map[string]any{"@id": key, "listen": []string{current.bind.String()}, "routes": current.routes}
	}
	return servers, nil
}

func (g *Gate) l4Handler(s normalizedHTTPRegistration, listeners map[string]listenerResource) (map[string]any, error) {
	var backends []normalizedHTTPBackend
	template := "round_robin"
	switch s.Mode {
	case "":
		if s.Protocol != "tcp" {
			return nil, errForbidden
		}
		backends = []normalizedHTTPBackend{{Owner: s.Owner, Host: s.Host, Port: s.Port, Source: s.Source, Binding: s.Binding, Dials: s.Dials}}
	case "shared":
		if !g.allowsL4ServiceTemplate(s.L4Protocol, s.Template) || !validEmptyPolicy(s.EmptyPolicy) {
			return nil, errForbidden
		}
		template, backends = s.Template, s.Backends
		if len(backends) == 0 {
			if s.EmptyPolicy == "unavailable" {
				return map[string]any{"handler": "close"}, nil
			}
			return nil, nil
		}
	default:
		return nil, errForbidden
	}
	upstreams := make([]any, 0, len(backends))
	seen := make(map[netip.AddrPort]bool)
	for _, backend := range backends {
		if backend.Source == "unix" || backend.MaxRequests < 0 || backend.MaxRequests > 10000 {
			return nil, errForbidden
		}
		if s.L4Protocol == "ssh" && !g.sshDestinationAllowed(s.Name, backend.Source, backend.Host, backend.Dials) {
			return nil, errForbidden
		}
		upstream, err := g.upstreamPolicy.tcpPolicy().pinnedHTTPUpstream(httpService{source: backend.Source, host: backend.Host,
			port: backend.Port, protocol: "tcp", dials: string(backend.Dials), name: s.Name, owner: backend.Owner, backend: backend.Name, binding: backend.Binding})
		if err != nil {
			return nil, err
		}
		for _, address := range upstream.dials {
			if seen[address] {
				return nil, errManagedConflict
			}
			seen[address] = true
			for _, listener := range listeners {
				bind, valid := listenerBind(listener.Bind)
				if !valid || listenerBindsOverlap(bind, address) {
					return nil, errForbidden
				}
			}
		}
		entry := map[string]any{"dial": upstream.dialStrings()}
		if backend.MaxRequests > 0 {
			entry["max_connections"] = backend.MaxRequests
		}
		upstreams = append(upstreams, entry)
	}
	selected := sharedHTTPTemplates[template].selection
	if template == "ip_hash" {
		selected = template
	}
	proxy := map[string]any{"handler": "proxy", "upstreams": upstreams, "load_balancing": map[string]any{"selection": map[string]any{"policy": selected}}}
	if template == "round_robin_checked" {
		proxy["health_checks"] = map[string]any{"active": map[string]any{"interval": "10s", "timeout": "2s"}}
	}
	return proxy, nil
}

func (g *Gate) allowsL4ServiceTemplate(protocol, template string) bool {
	if protocol == "ssh" {
		return template == "ip_hash"
	}
	return g.allowsL4Template(template)
}
