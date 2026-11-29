package registrationgate

import (
	"encoding/json"
	"strconv"

	"github.com/avalitan/caddy-config-guard/routeguard"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	httpcaddyfile.RegisterGlobalOption(moduleName, parseGate)
	httpcaddyfile.RegisterHandlerDirective(moduleName, parseHandler)
}

func parseGate(d *caddyfile.Dispenser, existing any) (any, error) {
	if existing != nil {
		return nil, d.Errf("%s can only be configured once", moduleName)
	}
	d.Next()
	if d.NextArg() {
		return nil, d.ArgErr()
	}

	gate := Gate{TrustDomains: make(map[string][]string)}
	guardSet := false
	for d.NextBlock(0) {
		switch d.Val() {
		case "admin_socket":
			if gate.AdminSocket != "" || !d.AllArgs(&gate.AdminSocket) {
				return nil, d.ArgErr()
			}
		case "database":
			if gate.Database != "" || !d.AllArgs(&gate.Database) {
				return nil, d.ArgErr()
			}
		case "snapshot_retention":
			var value string
			if gate.SnapshotRetention != 0 || !d.AllArgs(&value) {
				return nil, d.ArgErr()
			}
			limit, err := strconv.Atoi(value)
			if err != nil || limit < 1 {
				return nil, d.Errf("snapshot_retention must be a positive integer")
			}
			gate.SnapshotRetention = limit
		case "reconcile_interval":
			var value string
			if gate.ReconcileInterval != 0 || !d.AllArgs(&value) {
				return nil, d.ArgErr()
			}
			interval, err := caddy.ParseDuration(value)
			if err != nil || interval <= 0 {
				return nil, d.Errf("reconcile_interval must be a positive duration")
			}
			gate.ReconcileInterval = caddy.Duration(interval)
		case "drain_timeout":
			args := d.RemainingArgs()
			if len(args) == 0 || len(args) > 3 {
				return nil, d.ArgErr()
			}
			wait, err := caddy.ParseDuration(args[0])
			if err != nil {
				return nil, d.Errf("invalid drain_timeout: %v", err)
			}
			rule := DrainRule{Timeout: caddy.Duration(wait)}
			if len(args) >= 2 && args[1] != "*" {
				rule.Protocol = args[1]
			}
			if len(args) == 3 {
				rule.Service = args[2]
			}
			gate.DrainTimeouts = append(gate.DrainTimeouts, rule)
		case "audit_retention":
			var value string
			if gate.AuditRetention != 0 || !d.AllArgs(&value) {
				return nil, d.ArgErr()
			}
			retention, err := caddy.ParseDuration(value)
			if err != nil || retention <= 0 {
				return nil, d.Errf("audit_retention must be a positive duration")
			}
			gate.AuditRetention = caddy.Duration(retention)
		case "automatic_succession":
			if gate.AutomaticSuccession || d.NextArg() {
				return nil, d.ArgErr()
			}
			gate.AutomaticSuccession = true
		case "shared_http_templates":
			names := d.RemainingArgs()
			if len(names) == 0 {
				return nil, d.ArgErr()
			}
			gate.SharedHTTPTemplates = append(gate.SharedHTTPTemplates, names...)
		case "backend_cleanup_interval":
			var value string
			if gate.BackendCleanupInterval != nil || !d.AllArgs(&value) {
				return nil, d.ArgErr()
			}
			interval, err := caddy.ParseDuration(value)
			if err != nil || interval < 0 {
				return nil, d.Errf("backend_cleanup_interval must be a nonnegative duration")
			}
			duration := caddy.Duration(interval)
			gate.BackendCleanupInterval = &duration
		case "lease_cap_to_certificate":
			if d.NextArg() || gate.LeaseCapToCertificate {
				return nil, d.ArgErr()
			}
			gate.LeaseCapToCertificate = true
		case "config_guard":
			if guardSet || d.NextArg() {
				return nil, d.ArgErr()
			}
			policy, err := parseConfigGuard(d)
			if err != nil {
				return nil, err
			}
			gate.ConfigGuard, guardSet = policy, true
		case "managed_anchor":
			if gate.ManagedAnchor != "" || !d.AllArgs(&gate.ManagedAnchor) {
				return nil, d.ArgErr()
			}
		case "namespace":
			if gate.Namespace != "" || !d.AllArgs(&gate.Namespace) {
				return nil, d.ArgErr()
			}
		case "http_registration":
			var config HTTPRegistrationConfig
			if gate.HTTPRegistration != nil || !d.AllArgs(&config.Listener, &config.Domain) {
				return nil, d.ArgErr()
			}
			gate.HTTPRegistration = &config
		case "l4_registration":
			if gate.L4Registration != nil || d.NextArg() {
				return nil, d.ArgErr()
			}
			config := &L4RegistrationConfig{}
			for depth := d.Nesting(); d.NextBlock(depth); {
				switch d.Val() {
				case "templates":
					if len(config.Templates) != 0 {
						return nil, d.Errf("duplicate l4_registration templates")
					}
					config.Templates = d.RemainingArgs()
					if len(config.Templates) == 0 {
						return nil, d.ArgErr()
					}
				case "ssh_gateway":
					var gateway SSHGatewayConfig
					if !d.AllArgs(&gateway.Service, &gateway.Listener) {
						return nil, d.ArgErr()
					}
					for depth := d.Nesting(); d.NextBlock(depth); {
						switch d.Val() {
						case "upstreams":
							gateway.Upstreams = append(gateway.Upstreams, d.RemainingArgs()...)
						case "host_key_fingerprint":
							if gateway.HostKeyFingerprint != "" || !d.AllArgs(&gateway.HostKeyFingerprint) {
								return nil, d.ArgErr()
							}
						default:
							return nil, d.Errf("unknown SSH gateway option %q", d.Val())
						}
					}
					config.SSHGateways = append(config.SSHGateways, gateway)
				default:
					return nil, d.Errf("unknown l4_registration option %q", d.Val())
				}
			}
			gate.L4Registration = config
		case "listener":
			var config ListenerConfig
			if !d.AllArgs(&config.Name, &config.Bind) {
				return nil, d.ArgErr()
			}
			policy, err := parseListenerPolicy(d, false)
			if err != nil {
				return nil, err
			}
			config.Protocols, config.TrustDomains = policy.Protocols, policy.TrustDomains
			gate.Listeners = append(gate.Listeners, config)
		case "dynamic_listeners":
			if gate.DynamicListeners != nil || d.NextArg() {
				return nil, d.ArgErr()
			}
			policy, err := parseListenerPolicy(d, true)
			if err != nil {
				return nil, err
			}
			gate.DynamicListeners = &policy
		case "upstream_policy":
			if gate.UpstreamPolicy != nil || d.NextArg() {
				return nil, d.ArgErr()
			}
			policy, err := parseUpstreamPolicy(d)
			if err != nil {
				return nil, err
			}
			gate.UpstreamPolicy = policy
		case "authorization":
			if d.NextArg() {
				return nil, d.ArgErr()
			}
			for depth := d.Nesting(); d.NextBlock(depth); {
				rule := AuthorizationRule{Effect: d.Val()}
				var capability string
				if !d.AllArgs(&rule.TrustDomain, &capability, &rule.Resource) {
					return nil, d.ArgErr()
				}
				rule.Capability = permission(capability)
				gate.Authorization = append(gate.Authorization, rule)
			}
		case "trust_domain":
			args := d.RemainingArgs()
			if len(args) < 2 {
				return nil, d.ArgErr()
			}
			gate.TrustDomains[args[0]] = append(gate.TrustDomains[args[0]], args[1:]...)
		case "bootstrap_credential":
			var domain string
			var fingerprint string
			if !d.AllArgs(&domain, &fingerprint) {
				return nil, d.ArgErr()
			}
			if gate.BootstrapCredentials == nil {
				gate.BootstrapCredentials = make(map[string][]string)
			}
			gate.BootstrapCredentials[domain] = append(gate.BootstrapCredentials[domain], fingerprint)
		case "bootstrap_certificate":
			var certificate BootstrapCertificate
			if !d.AllArgs(&certificate.TrustDomain, &certificate.SPKI, &certificate.Certificate) {
				return nil, d.ArgErr()
			}
			gate.BootstrapCertificates = append(gate.BootstrapCertificates, certificate)
		case "identity_policy":
			args := d.RemainingArgs()
			if len(args) < 2 || len(args) > 3 {
				return nil, d.ArgErr()
			}
			rule := IdentityRule{Mode: args[0], Scope: args[1]}
			if len(args) == 3 {
				rule.Name = args[2]
			}
			gate.IdentityPolicies = append(gate.IdentityPolicies, rule)
		default:
			return nil, d.Errf("unrecognized %s option %q", moduleName, d.Val())
		}
	}

	raw, err := json.Marshal(&gate)
	if err != nil {
		return nil, err
	}
	return httpcaddyfile.App{Name: moduleName, Value: raw}, nil
}

func parseConfigGuard(d *caddyfile.Dispenser) (routeguard.Policy, error) {
	policy := routeguard.Policy{DeniedFields: make(map[string][]string)}
	for depth := d.Nesting(); d.NextBlock(depth); {
		option := d.Val()
		args := d.RemainingArgs()
		if len(args) == 0 {
			return policy, d.ArgErr()
		}
		switch option {
		case "allowed_handlers":
			policy.AllowedHandlers = append(policy.AllowedHandlers, args...)
		case "allowed_balancers":
			policy.AllowedBalancers = append(policy.AllowedBalancers, args...)
		case "denied_fields":
			if len(args) < 2 {
				return policy, d.ArgErr()
			}
			policy.DeniedFields[args[0]] = append(policy.DeniedFields[args[0]], args[1:]...)
		case "max_upstreams":
			limit, err := strconv.Atoi(args[0])
			if len(args) != 1 || err != nil || limit < 1 {
				return policy, d.ArgErr()
			}
			policy.MaxUpstreams = limit
		default:
			return policy, d.Errf("unrecognized config_guard option %q", option)
		}
	}
	return policy, nil
}

func parseListenerPolicy(d *caddyfile.Dispenser, dynamic bool) (DynamicListenerConfig, error) {
	var policy DynamicListenerConfig
	for depth := d.Nesting(); d.NextBlock(depth); {
		option := d.Val()
		values := d.RemainingArgs()
		if len(values) == 0 {
			return policy, d.ArgErr()
		}
		switch {
		case option == "protocols":
			policy.Protocols = append(policy.Protocols, values...)
		case option == "trust_domains":
			policy.TrustDomains = append(policy.TrustDomains, values...)
		case dynamic && option == "cidrs":
			policy.CIDRs = append(policy.CIDRs, values...)
		case dynamic && option == "ports":
			policy.Ports = append(policy.Ports, values...)
		default:
			return policy, d.Errf("unrecognized listener option %q", option)
		}
	}
	return policy, nil
}

func parseUpstreamPolicy(d *caddyfile.Dispenser) (*UpstreamPolicyConfig, error) {
	var policy UpstreamPolicyConfig
	for depth := d.Nesting(); d.NextBlock(depth); {
		option := d.Val()
		args := d.RemainingArgs()
		if option == "allow_direct_peer" {
			if len(args) != 0 {
				return nil, d.ArgErr()
			}
			policy.AllowDirectPeer = true
			continue
		}
		if len(args) == 0 {
			return nil, d.ArgErr()
		}
		switch option {
		case "source_order":
			policy.SourceOrder = append(policy.SourceOrder, args...)
		case "unix_sockets":
			policy.UnixSockets = append(policy.UnixSockets, args...)
		case "mapping", "overlay_record":
			if len(args) != 4 && len(args) != 5 {
				return nil, d.ArgErr()
			}
			record := UpstreamAddressRecord{TrustDomain: args[0], Principal: args[1], Service: args[2], Host: args[3]}
			if len(args) == 5 {
				record.Backend = args[4]
			}
			if option == "mapping" {
				policy.Mappings = append(policy.Mappings, record)
			} else {
				policy.OverlayRecords = append(policy.OverlayRecords, record)
			}
		case "proxy_attestor":
			if len(args) < 3 {
				return nil, d.ArgErr()
			}
			policy.ProxyAttestors = append(policy.ProxyAttestors, ProxyAttestorConfig{Name: args[0], PublicKey: args[1], PeerCIDRs: args[2:]})
		case "cidrs":
			policy.CIDRs = append(policy.CIDRs, args...)
		case "ports":
			policy.Ports = append(policy.Ports, args...)
		case "hostnames":
			policy.Hostnames = append(policy.Hostnames, args...)
		case "protocols":
			policy.Protocols = append(policy.Protocols, args...)
		default:
			return nil, d.Errf("unrecognized upstream policy option %q", option)
		}
	}
	return &policy, nil
}

func parseHandler(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h.Next()
	if h.NextArg() || h.NextBlock(0) {
		return nil, h.ArgErr()
	}
	return &Handler{}, nil
}
