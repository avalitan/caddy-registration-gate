package registrationgate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const proxyAttestationHeader = "X-Registration-Proxy"

type UpstreamAddressRecord struct {
	TrustDomain string `json:"trust_domain"`
	Principal   string `json:"principal_id"`
	Service     string `json:"service"`
	Backend     string `json:"backend,omitempty"`
	Host        string `json:"host"`
}

type ProxyAttestorConfig struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	PeerCIDRs []string `json:"peer_cidrs"`
}

type discoveryResource struct{ domain, principal, service, backend string }

type proxyAttestor struct {
	key     ed25519.PublicKey
	binding string
	peers   []netip.Prefix
}

type upstreamDiscovery struct {
	order    []string
	mappings map[discoveryResource]string
	overlay  map[discoveryResource]string
	proxies  map[string]proxyAttestor
	unix     map[string]bool
}

func compileUpstreamDiscovery(config *UpstreamPolicyConfig, policy upstreamPolicy) (upstreamDiscovery, error) {
	discovery := upstreamDiscovery{
		order: slices.Clone(config.SourceOrder), mappings: make(map[discoveryResource]string),
		overlay: make(map[discoveryResource]string), proxies: make(map[string]proxyAttestor), unix: make(map[string]bool),
	}
	if config.SourceOrder == nil {
		discovery.order = []string{"mapping", "peer", "proxy", "overlay"}
	}
	seen := make(map[string]bool)
	for _, source := range discovery.order {
		if !slices.Contains([]string{"mapping", "peer", "proxy", "overlay"}, source) || seen[source] {
			return discovery, fmt.Errorf("invalid or duplicate discovery source")
		}
		seen[source] = true
	}
	if err := compileAddressRecords(discovery.mappings, config.Mappings, policy); err != nil {
		return discovery, err
	}
	if err := compileAddressRecords(discovery.overlay, config.OverlayRecords, policy); err != nil {
		return discovery, err
	}
	for _, entry := range config.ProxyAttestors {
		key, valid := decodeFingerprint(entry.PublicKey)
		if !configName.MatchString(entry.Name) || !valid || len(entry.PeerCIDRs) == 0 || discovery.proxies[entry.Name].key != nil {
			return discovery, fmt.Errorf("proxy attestor requires a unique name, Ed25519 public key, and peer CIDRs")
		}
		hash := sha256.Sum256(key[:])
		attestor := proxyAttestor{key: ed25519.PublicKey(key[:]), binding: entry.Name + ":" + hex.EncodeToString(hash[:])}
		for _, raw := range entry.PeerCIDRs {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || prefix.Addr().Is4In6() || prefix.Bits() == 0 {
				return discovery, fmt.Errorf("invalid proxy peer CIDR")
			}
			attestor.peers = append(attestor.peers, prefix.Masked())
		}
		discovery.proxies[entry.Name] = attestor
	}
	for _, path := range config.UnixSockets {
		if !canonicalUnixSocket(path) || !protectedUnixSocket(path) {
			return discovery, fmt.Errorf("Unix upstream requires an exact path under protected directories")
		}
		discovery.unix[path] = true
	}
	return discovery, nil
}

func compileAddressRecords(records map[discoveryResource]string, input []UpstreamAddressRecord, policy upstreamPolicy) error {
	for _, record := range input {
		key := discoveryResource{record.TrustDomain, record.Principal, record.Service, record.Backend}
		if !configName.MatchString(key.domain) || !configName.MatchString(key.principal) || !configName.MatchString(key.service) ||
			(key.backend != "" && !configName.MatchString(key.backend)) || records[key] != "" {
			return fmt.Errorf("invalid or duplicate administrator discovery record")
		}
		host := canonicalHostname(record.Host)
		if ip, err := netip.ParseAddr(record.Host); err == nil {
			if !policy.allowsIP(ip) {
				return fmt.Errorf("discovery record address is denied by destination policy")
			}
			host = ip.Unmap().String()
		} else if host == "" || !policy.allowsHostname(host) {
			return fmt.Errorf("discovery record host is denied by destination policy")
		}
		records[key] = host
	}
	return nil
}

func (g *Gate) resolveRegistrationUpstream(r *http.Request, identity authenticatedIdentity, service, backend string,
	target upstreamTarget) (resolvedUpstream, error) {
	p := g.upstreamPolicy
	if target.protocol == "tcp" {
		p = p.tcpPolicy()
	}
	if target.unixSocket != "" {
		if !g.authorization.permits(identity, upstreamUnix, service) || !slices.Contains(p.protocols, "http") ||
			!p.discovery.unix[target.unixSocket] || !protectedUnixSocket(target.unixSocket) {
			return resolvedUpstream{}, errForbidden
		}
		return resolvedUpstream{source: "unix", protocol: "http", host: target.unixSocket, unixSocket: target.unixSocket}, nil
	}
	if target.host != "" {
		return p.resolve(r.Context(), target, systemUpstreamResolver)
	}

	key := discoveryResource{identity.trustDomain, identity.principalID, service, backend}
	peer, _ := r.Context().Value(directPeerKey{}).(netip.Addr)
	order := p.discovery.order
	for _, source := range order {
		var host, binding string
		switch source {
		case "mapping":
			host = p.discovery.mappings[key]
			binding = key.domain
		case "overlay":
			host = p.discovery.overlay[key]
			binding = key.domain
		case "peer":
			if p.allowDirectPeer && peer.IsValid() && !p.discovery.trustedProxyPeer(peer) {
				host = peer.Unmap().String()
			}
		case "proxy":
			values := r.Header.Values(proxyAttestationHeader)
			if len(values) == 0 || len(p.discovery.proxies) == 0 {
				continue
			}
			var err error
			host, binding, err = p.discovery.proxyAddress(values, peer, identity, key, target, time.Now())
			if err != nil {
				return resolvedUpstream{}, err
			}
		}
		if host != "" {
			target.host = host
			resolved, err := p.resolve(r.Context(), target, systemUpstreamResolver)
			resolved.source, resolved.binding = source, binding
			return resolved, err
		}
	}
	return resolvedUpstream{}, fmt.Errorf("no permitted discovery source: %w", errForbidden)
}

func (d upstreamDiscovery) trustedProxyPeer(peer netip.Addr) bool {
	for _, proxy := range d.proxies {
		if proxy.matches(peer) {
			return true
		}
	}
	return false
}

func (p proxyAttestor) matches(peer netip.Addr) bool {
	return peer.IsValid() && slices.ContainsFunc(p.peers, func(prefix netip.Prefix) bool { return prefix.Contains(peer.Unmap()) })
}

func (d upstreamDiscovery) proxyAddress(headers []string, peer netip.Addr, identity authenticatedIdentity, resource discoveryResource,
	target upstreamTarget, now time.Time) (string, string, error) {
	if len(headers) != 1 || len(headers[0]) > 512 {
		return "", "", errForbidden
	}
	parts := strings.Split(headers[0], ".")
	if len(parts) != 4 {
		return "", "", errForbidden
	}
	attestor, known := d.proxies[parts[0]]
	if !known || !attestor.matches(peer) {
		return "", "", errForbidden
	}
	seconds, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || strconv.FormatInt(seconds, 10) != parts[1] || seconds < now.Unix()-60 || seconds > now.Unix()+5 {
		return "", "", errForbidden
	}
	addressBytes, addressErr := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	signature, signatureErr := base64.RawURLEncoding.Strict().DecodeString(parts[3])
	address, parseErr := netip.ParseAddr(string(addressBytes))
	if addressErr != nil || signatureErr != nil || parseErr != nil || address.Zone() != "" || address.Unmap().String() != string(addressBytes) {
		return "", "", errForbidden
	}
	protocol := target.protocol
	if protocol == "" {
		protocol = "http"
	}
	message := strings.Join([]string{
		"caddy-registration-gate:proxy:v1", parts[0], parts[1], peer.Unmap().String(),
		hex.EncodeToString(identity.certificateFingerprint[:]), resource.domain, resource.service, resource.backend,
		strconv.Itoa(target.port), protocol, address.String(),
	}, "\n")
	if !ed25519.Verify(attestor.key, []byte(message), signature) {
		return "", "", errForbidden
	}
	return address.String(), attestor.binding, nil
}

func canonicalUnixSocket(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" &&
		!strings.ContainsAny(path, "{}|\x00\r\n\t ")
}

// A trusted Unix destination lives under root- or Caddy-owned directories,
// with no symlink components. Root-owned sticky directories permit a private
// child such as a fixture below /tmp. A socket need not be listening yet.
func protectedUnixSocket(path string) bool {
	if !canonicalUnixSocket(path) {
		return false
	}
	if file, err := os.Lstat(path); err == nil {
		if file.Mode()&os.ModeSocket == 0 || !trustedUnixOwner(file) {
			return false
		}
	} else if !os.IsNotExist(err) {
		return false
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		file, err := os.Lstat(parent)
		if err != nil || !file.IsDir() || !trustedUnixOwner(file) ||
			(file.Mode().Perm()&0o022 != 0 && (file.Mode()&os.ModeSticky == 0 || parent == filepath.Dir(path))) {
			return false
		}
		if parent == "/" {
			return true
		}
	}
}

func trustedUnixOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid()))
}

func (d upstreamDiscovery) allowsPinned(source, binding, host, owner, service, backend string) bool {
	key := discoveryResource{binding, owner, service, backend}
	switch source {
	case "mapping":
		return d.mappings[key] == host && slices.Contains(d.order, source)
	case "overlay":
		return d.overlay[key] == host && slices.Contains(d.order, source)
	case "proxy":
		name, _, valid := strings.Cut(binding, ":")
		return valid && d.proxies[name].binding == binding && slices.Contains(d.order, source)
	case "peer":
		return binding == "" && slices.Contains(d.order, source)
	case "explicit":
		return binding == ""
	default:
		return false
	}
}
