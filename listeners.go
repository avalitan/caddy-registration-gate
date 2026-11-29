package registrationgate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
)

// ListenerConfig declares a fixed TCP bind and the protocols and trust domains
// that may assign it to a service, subject to the usual capability checks.
type ListenerConfig struct {
	Name         string   `json:"name"`
	Bind         string   `json:"bind"`
	Protocols    []string `json:"protocols"`
	TrustDomains []string `json:"trust_domains"`
}

// DynamicListenerConfig defines the administrator's limits on TCP reservations.
type DynamicListenerConfig struct {
	CIDRs        []string `json:"cidrs"`
	Ports        []string `json:"ports"`
	Protocols    []string `json:"protocols"`
	TrustDomains []string `json:"trust_domains"`
}

type listenerPolicy struct {
	fixed    map[string]listenerResource
	dynamic  *DynamicListenerConfig
	prefixes []netip.Prefix
	ports    []portRange
}

type listenerResource struct {
	Name      string   `json:"name"`
	Bind      string   `json:"bind"`
	Protocols []string `json:"protocols"`
	Dynamic   bool     `json:"dynamic"`
	Revision  int64    `json:"revision,omitempty"`
	owner     string
	domains   []string
}

func compileListeners(fixed []ListenerConfig, dynamic *DynamicListenerConfig, domains map[string][]string) (*listenerPolicy, error) {
	policy := &listenerPolicy{fixed: make(map[string]listenerResource), dynamic: dynamic}
	for _, config := range fixed {
		bind, ok := listenerBind(config.Bind)
		if _, exists := policy.fixed[config.Name]; exists || !configName.MatchString(config.Name) || !ok {
			return nil, fmt.Errorf("invalid or duplicate named listener %q", config.Name)
		}
		if err := checkListenerScope(config.Protocols, config.TrustDomains, domains); err != nil {
			return nil, fmt.Errorf("listener %q: %w", config.Name, err)
		}
		for _, entry := range policy.fixed {
			if listenerBindsOverlap(bind, netip.MustParseAddrPort(entry.Bind)) {
				return nil, fmt.Errorf("named listeners %q and %q overlap", config.Name, entry.Name)
			}
		}
		policy.fixed[config.Name] = listenerResource{
			Name: config.Name, Bind: bind.String(), Protocols: config.Protocols, domains: config.TrustDomains,
		}
	}
	if dynamic == nil {
		return policy, nil
	}
	if err := checkListenerScope(dynamic.Protocols, dynamic.TrustDomains, domains); err != nil {
		return nil, fmt.Errorf("dynamic_listeners: %w", err)
	}
	if len(dynamic.CIDRs) == 0 || len(dynamic.Ports) == 0 {
		return nil, fmt.Errorf("dynamic_listeners requires cidrs and ports")
	}
	for _, raw := range dynamic.CIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid dynamic listener CIDR %q", raw)
		}
		policy.prefixes = append(policy.prefixes, prefix.Masked())
	}
	var err error
	policy.ports, err = parsePortRanges(dynamic.Ports)
	return policy, err
}

func checkListenerScope(protocols, selected []string, domains map[string][]string) error {
	if len(protocols) == 0 || len(selected) == 0 {
		return fmt.Errorf("protocols and trust_domains are required")
	}
	seen := make(map[string]bool)
	for _, protocol := range protocols {
		if (protocol != "tcp" && protocol != "tls" && protocol != "ssh") || seen[protocol] {
			return fmt.Errorf("unknown or duplicate listener protocol %q", protocol)
		}
		seen[protocol] = true
	}
	clear(seen)
	for _, domain := range selected {
		if _, known := domains[domain]; !known || seen[domain] {
			return fmt.Errorf("unknown or duplicate listener trust domain %q", domain)
		}
		seen[domain] = true
	}
	return nil
}

func listenerBind(value string) (netip.AddrPort, bool) {
	bind, err := netip.ParseAddrPort(value)
	addr := bind.Addr()
	return bind, err == nil && bind.Port() != 0 && addr.Zone() == "" && !addr.Is4In6() &&
		!addr.IsMulticast() && !addr.IsLinkLocalUnicast() && addr.String() != "255.255.255.255"
}

func listenerBindsOverlap(a, b netip.AddrPort) bool {
	return a.Port() == b.Port() && listenerIPsOverlap(a.Addr(), b.Addr())
}

func listenerIPsOverlap(a, b netip.Addr) bool {
	return a == b || a.IsUnspecified() && (a.Is6() || b.Is4()) || b.IsUnspecified() && (b.Is6() || a.Is4())
}

func (p *listenerPolicy) allowsDynamic(bind netip.AddrPort, protocol, domain string) bool {
	return p.dynamic != nil && !bind.Addr().IsUnspecified() &&
		slices.Contains(p.dynamic.TrustDomains, domain) && slices.Contains(p.dynamic.Protocols, protocol) &&
		slices.ContainsFunc(p.prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(bind.Addr()) }) &&
		slices.ContainsFunc(p.ports, func(ports portRange) bool { return ports.first <= bind.Port() && bind.Port() <= ports.last })
}

// Only TCP binds overlap these resources. Hostnames and interface-scoped
// existing Caddy binds are conservatively treated as wildcard on their port.
func liveListenerOverlap(root map[string]any, bind netip.AddrPort) (bool, error) {
	apps, _ := root["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	layer4, _ := apps["layer4"].(map[string]any)
	if automaticRedirectMayBind(httpApp, bind.Port()) {
		return true, nil
	}
	var addresses []string
	for _, app := range []map[string]any{httpApp, layer4} {
		servers, _ := app["servers"].(map[string]any)
		for _, item := range servers {
			server, _ := item.(map[string]any)
			listeners, _ := server["listen"].([]any)
			for _, value := range listeners {
				address, ok := value.(string)
				if !ok {
					return false, fmt.Errorf("invalid live listener address")
				}
				addresses = append(addresses, address)
			}
		}
	}
	admin, _ := root["admin"].(map[string]any)
	if admin["disabled"] != true {
		address, _ := admin["listen"].(string)
		if address == "" {
			address = "localhost:2019"
		}
		addresses = append(addresses, address)
	}
	for _, raw := range addresses {
		address, err := caddy.ParseNetworkAddress(raw)
		if err != nil {
			return false, err
		}
		if address.Network != "tcp" && address.Network != "tcp4" && address.Network != "tcp6" {
			continue
		}
		if uint(bind.Port()) < address.StartPort || uint(bind.Port()) > address.EndPort {
			continue
		}
		if address.Network == "tcp4" && !bind.Addr().Is4() && !bind.Addr().IsUnspecified() ||
			address.Network == "tcp6" && bind.Addr().Is4() {
			continue
		}
		ip, err := netip.ParseAddr(address.Host)
		if err != nil || ip.Zone() != "" || listenerIPsOverlap(bind.Addr(), ip.Unmap()) {
			return true, nil
		}
	}
	return false, nil
}

func automaticRedirectMayBind(app map[string]any, port uint16) bool {
	redirectPort := 80
	if value, ok := app["http_port"].(json.Number); ok {
		if parsed, err := strconv.Atoi(string(value)); err == nil && parsed > 0 {
			redirectPort = parsed
		}
	}
	if int(port) != redirectPort {
		return false
	}
	servers, _ := app["servers"].(map[string]any)
	for _, item := range servers {
		server, _ := item.(map[string]any)
		auto, _ := server["automatic_https"].(map[string]any)
		if auto["disable"] != true && auto["disable_redirects"] != true {
			return true
		}
	}
	return false
}

func (s *desiredStore) startListeners(ctx context.Context, policy *listenerPolicy) (*listenerPolicy, error) {
	s.listenerMu.Lock()
	defer s.listenerMu.Unlock()
	previous := s.activeListeners
	if err := s.syncListeners(ctx, policy); err != nil {
		return nil, err
	}
	if s.runningListeners == nil {
		s.runningListeners = make(map[*listenerPolicy]bool)
	}
	s.runningListeners[policy] = true
	return previous, nil
}

func (s *desiredStore) stopListeners(ctx context.Context, current, previous *listenerPolicy) error {
	s.listenerMu.Lock()
	defer s.listenerMu.Unlock()
	delete(s.runningListeners, current)
	// Caddy starts the incoming configuration before retiring the previous
	// one. If the incoming configuration fails to start, the previous
	// instance still owns the live configuration.
	if s.activeListeners == current && s.runningListeners[previous] {
		return s.syncListeners(ctx, previous)
	}
	return nil
}

// The caller holds listenerMu across the policy handoff and SQLite update.
func (s *desiredStore) syncListeners(ctx context.Context, policy *listenerPolicy) error {
	if reflect.DeepEqual(s.activeListeners, policy) {
		s.activeListeners = policy
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT "+listenerColumns+" FROM listeners")
	if err != nil {
		return err
	}
	var current []listenerResource
	for rows.Next() {
		entry, err := scanListener(rows)
		if err != nil {
			rows.Close()
			return err
		}
		current = append(current, entry)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, entry := range current {
		next, present := policy.fixed[entry.Name]
		if entry.Dynamic {
			for _, fixed := range policy.fixed {
				if fixed.Name == entry.Name || listenerBindsOverlap(netip.MustParseAddrPort(fixed.Bind), netip.MustParseAddrPort(entry.Bind)) {
					return fmt.Errorf("named listener %q conflicts with an existing reservation", fixed.Name)
				}
			}
			continue
		}
		if !present || next.Bind != entry.Bind || !slices.Equal(next.Protocols, entry.Protocols) || !slices.Equal(next.domains, entry.domains) {
			used, err := listenerInUse(ctx, tx, entry.Name)
			if err != nil {
				return err
			}
			if used {
				return fmt.Errorf("named listener %q is assigned to a service", entry.Name)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM listeners WHERE owner_principal_id IS NULL"); err != nil {
		return err
	}
	for _, entry := range policy.fixed {
		if err := saveListener(ctx, tx, &entry); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.activeListeners = policy
	return nil
}

func listenerInUse(ctx context.Context, tx *sql.Tx, name string) (bool, error) {
	var used bool
	err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM services WHERE listener_name = ? AND service_type = 'tcp')", name).Scan(&used)
	return used, err
}

const listenerColumns = "id, name, bind, protocols, trust_domains, owner_principal_id"

func scanListener(row rowScanner) (listenerResource, error) {
	var entry listenerResource
	var protocols, domains string
	var owner sql.NullString
	var id int64
	if err := row.Scan(&id, &entry.Name, &entry.Bind, &protocols, &domains, &owner); err != nil {
		return entry, err
	}
	if _, valid := listenerBind(entry.Bind); !valid {
		return entry, fmt.Errorf("invalid stored listener bind")
	}
	entry.Protocols = strings.Split(protocols, ",")
	entry.domains = strings.Split(domains, ",")
	entry.owner, entry.Dynamic = owner.String, owner.Valid
	if entry.Dynamic {
		entry.Revision = id
	}
	return entry, nil
}

func saveListener(ctx context.Context, tx *sql.Tx, entry *listenerResource) error {
	bind, valid := listenerBind(entry.Bind)
	if !valid {
		return fmt.Errorf("invalid listener bind")
	}
	result, err := tx.ExecContext(ctx, "INSERT INTO listeners (name, bind, port, protocols, trust_domains, owner_principal_id) VALUES (?, ?, ?, ?, ?, NULLIF(?, ''))",
		entry.Name, entry.Bind, bind.Port(), strings.Join(entry.Protocols, ","), strings.Join(entry.domains, ","), entry.owner)
	if err == nil && entry.Dynamic {
		entry.Revision, err = result.LastInsertId()
	}
	return err
}

func reservedListenerOverlap(ctx context.Context, tx *sql.Tx, bind netip.AddrPort) (bool, error) {
	rows, err := tx.QueryContext(ctx, "SELECT bind FROM listeners WHERE port = ?", bind.Port())
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return false, err
		}
		other, valid := listenerBind(value)
		if !valid {
			return false, errors.New("invalid stored listener bind")
		}
		if listenerBindsOverlap(bind, other) {
			return true, nil
		}
	}
	return false, rows.Err()
}
