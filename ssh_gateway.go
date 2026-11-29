package registrationgate

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// SSHGatewayConfig reserves a logical SSH gateway and its administrator-approved destinations.
type SSHGatewayConfig struct {
	Service            string   `json:"service"`
	Listener           string   `json:"listener"`
	Upstreams          []string `json:"upstreams"`
	HostKeyFingerprint string   `json:"host_key_fingerprint,omitempty"`
}

type sshGateway struct {
	listener string
	dials    map[netip.AddrPort]bool
	shared   bool
}

func compileSSHGateways(config *L4RegistrationConfig, listeners *listenerPolicy, policy upstreamPolicy) (map[string]sshGateway, error) {
	if config == nil || len(config.SSHGateways) == 0 {
		return nil, nil
	}
	gateways := make(map[string]sshGateway)
	used := make(map[string]bool)
	for _, entry := range config.SSHGateways {
		listener := listeners.fixed[entry.Listener]
		if !configName.MatchString(entry.Service) || !slices.Contains(listener.Protocols, "ssh") || used[entry.Listener] ||
			gateways[entry.Service].listener != "" || len(entry.Upstreams) == 0 {
			return nil, fmt.Errorf("SSH gateway %q requires a unique service, a fixed SSH listener, and upstreams", entry.Service)
		}
		if entry.HostKeyFingerprint != "" {
			value, ok := strings.CutPrefix(entry.HostKeyFingerprint, "SHA256:")
			digest, err := base64.RawStdEncoding.Strict().DecodeString(value)
			if !ok || err != nil || len(digest) != 32 || len(entry.Upstreams) < 2 {
				return nil, fmt.Errorf("SSH gateway %q requires at least two upstreams and an OpenSSH SHA256 host key fingerprint for a pool", entry.Service)
			}
		}
		gateway := sshGateway{listener: entry.Listener, dials: make(map[netip.AddrPort]bool), shared: entry.HostKeyFingerprint != ""}
		for _, value := range entry.Upstreams {
			bind, valid := listenerBind(value)
			if !valid || !policy.allowsIP(bind.Addr()) || !policy.allowsPort(bind.Port()) || gateway.dials[bind] {
				return nil, fmt.Errorf("SSH gateway %q has an invalid, duplicate or prohibited upstream", entry.Service)
			}
			for _, resource := range listeners.fixed {
				local, _ := listenerBind(resource.Bind)
				if listenerBindsOverlap(local, bind) {
					return nil, fmt.Errorf("SSH gateway %q upstream overlaps a listener", entry.Service)
				}
			}
			gateway.dials[bind] = true
		}
		gateways[entry.Service] = gateway
		used[entry.Listener] = true
	}
	return gateways, nil
}

func (g *Gate) sshRouteAllowed(name, listener, mode string) bool {
	gateway := g.sshGateways[name]
	return gateway.listener != "" && gateway.listener == listener && (mode != "shared" || gateway.shared)
}

func (g *Gate) checkStoredSSHGateways(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for name, gateway := range g.sshGateways {
		var conflict bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM services
			WHERE ssh_gateway = 0 AND (name = ? OR (listener_name = ? AND l4_protocol = 'tcp')))`,
			name, gateway.listener).Scan(&conflict); err != nil {
			return err
		}
		if conflict {
			return fmt.Errorf("SSH gateway %q conflicts with an existing registration", name)
		}
	}
	var existing bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM services WHERE ssh_gateway = 1)").Scan(&existing); err != nil {
		return err
	}
	if !existing {
		return nil
	}
	registrations, err := readNormalizedRegistrations(ctx, tx)
	if err != nil {
		return err
	}
	for _, item := range registrations {
		if item.L4Protocol != "ssh" {
			continue
		}
		if !g.sshRouteAllowed(item.Name, item.Listener, item.Mode) {
			return fmt.Errorf("stored SSH gateway %q conflicts with its configured resource", item.Name)
		}
		if item.Mode == "shared" {
			if item.Template != "ip_hash" {
				return fmt.Errorf("stored SSH gateway %q must use IP hashing", item.Name)
			}
			for _, backend := range item.Backends {
				if !g.sshDestinationAllowed(item.Name, backend.Source, backend.Host, backend.Dials) {
					return fmt.Errorf("stored SSH gateway %q has an unapproved backend", item.Name)
				}
			}
		} else if !g.sshDestinationAllowed(item.Name, item.Source, item.Host, item.Dials) {
			return fmt.Errorf("stored SSH gateway %q has an unapproved upstream", item.Name)
		}
	}
	return nil
}

func (g *Gate) sshDestinationAllowed(service, source, host string, encoded json.RawMessage) bool {
	ip, err := netip.ParseAddr(host)
	var dials []netip.AddrPort
	if source != "explicit" || err != nil || json.Unmarshal(encoded, &dials) != nil ||
		len(dials) != 1 || dials[0].Addr() != ip {
		return false
	}
	return g.sshGateways[service].dials[dials[0]]
}

func (g *Gate) sshTargetAllowed(service string, target upstreamTarget) bool {
	ip, err := netip.ParseAddr(target.host)
	return err == nil && g.sshGateways[service].dials[netip.AddrPortFrom(ip, uint16(target.port))]
}
