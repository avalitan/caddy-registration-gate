package registrationgate

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
)

const gateDefaultAdmin = "localhost:2019"
const gateConfigLimit = 100 * 1024 * 1024

type gateEndpoint struct {
	Address string `json:"address"`
	Source  string `json:"source"`

	base    url.URL
	network string
	socket  string
}

func resolveGateEndpoint(options gateCLIOptions, addressSet bool, lookup func(string) (string, bool)) (gateEndpoint, error) {
	if addressSet {
		return parseGateEndpoint(options.address, "--address")
	}
	if address, exists := lookup("CADDY_ADMIN"); exists {
		return parseGateEndpoint(address, "CADDY_ADMIN")
	}
	if options.config != "" {
		address, err := discoverGateAddress(options.config, options.adapter)
		if err != nil {
			return gateEndpoint{}, err
		}
		return parseGateEndpoint(address, "--config")
	}
	if options.adapter != "" {
		return gateEndpoint{}, errors.New("--adapter requires --config for endpoint discovery")
	}
	return parseGateEndpoint(gateDefaultAdmin, "default")
}

func discoverGateAddress(filename, adapterName string) (string, error) {
	info, err := os.Stat(filename)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("--config must be a readable regular file")
	}
	file, err := os.Open(filename)
	if err != nil {
		return "", errors.New("cannot open --config for endpoint discovery")
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("--config must be a readable regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, gateConfigLimit+1))
	if err != nil || len(raw) > gateConfigLimit {
		return "", errors.New("cannot read --config or the config exceeds 100 MiB")
	}
	if adapterName == "" {
		base := strings.ToLower(filepath.Base(filename))
		if filepath.Ext(base) != ".json" && (strings.HasPrefix(base, "caddyfile") || strings.HasSuffix(base, ".caddyfile")) {
			adapterName = "caddyfile"
		}
	}
	if adapterName != "" {
		adapter := caddyconfig.GetAdapter(adapterName)
		if adapter == nil {
			return "", errors.New("unknown --adapter for endpoint discovery")
		}
		raw, _, err = adapter.Adapt(raw, map[string]any{"filename": filename})
		if err != nil {
			return "", errors.New("cannot adapt --config for endpoint discovery")
		}
	}
	var config *caddy.Config
	if !utf8.Valid(raw) || caddy.StrictUnmarshalJSON(caddy.RemoveMetaFields(raw), &config) != nil || config == nil {
		return "", errors.New("--config is not Caddy JSON; specify --adapter for other formats")
	}
	if config.Admin == nil {
		return gateDefaultAdmin, nil
	}
	if config.Admin.Disabled {
		return "", errors.New("the Caddy Admin API is disabled in --config; supply --address for a different running instance")
	}
	address, err := caddy.NewReplacer().ReplaceOrErr(config.Admin.Listen, true, true)
	if err != nil {
		return "", errors.New("cannot resolve the admin listen address in --config; supply --address")
	}
	if address == "" {
		address = gateDefaultAdmin
	}
	return address, nil
}

func parseGateEndpoint(value, source string) (gateEndpoint, error) {
	invalid := fmt.Errorf("invalid Caddy Admin API endpoint from %s; use unix//absolute/path, host:port, or an HTTP(S) origin", source)
	endpoint := gateEndpoint{Source: source}
	if value == "" || strings.TrimSpace(value) != value || !utf8.ValidString(value) ||
		strings.ContainsFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return gateEndpoint{}, invalid
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil ||
			parsed.Opaque != "" || strings.ContainsAny(value, "?#") ||
			(parsed.Path != "" && parsed.Path != "/") || !gateEndpointHost(parsed.Hostname()) {
			return gateEndpoint{}, invalid
		}
		if (parsed.Port() == "" && strings.HasSuffix(parsed.Host, ":")) || !gateEndpointPort(parsed.Port()) {
			return gateEndpoint{}, invalid
		}
		parsed.Path, parsed.RawPath = "", ""
		endpoint.base, endpoint.Address = *parsed, parsed.String()
		return endpoint, nil
	}

	address, err := caddy.ParseNetworkAddress(value)
	if err != nil {
		return gateEndpoint{}, invalid
	}
	endpoint.network = address.Network
	switch address.Network {
	case "unix", "unixpacket":
		socket, _, _ := strings.Cut(address.Host, "|")
		if !filepath.IsAbs(socket) && !(strings.HasPrefix(socket, "@") && len(socket) > 1) {
			return gateEndpoint{}, invalid
		}
		endpoint.Address, endpoint.socket = address.Network+"/"+socket, socket
		endpoint.base = url.URL{Scheme: "http", Host: "localhost"}
	case "tcp", "tcp4", "tcp6":
		if address.StartPort == 0 || address.StartPort != address.EndPort {
			return gateEndpoint{}, invalid
		}
		if ip, err := netip.ParseAddr(address.Host); err == nil && ip.IsUnspecified() {
			if ip.Is4() {
				address.Host = "127.0.0.1"
			} else {
				address.Host = "::1"
			}
		}
		if address.Host == "" {
			address.Host = "localhost"
		}
		if !gateEndpointHost(address.Host) {
			return gateEndpoint{}, invalid
		}
		endpoint.base = url.URL{Scheme: "http", Host: net.JoinHostPort(address.Host, strconv.FormatUint(uint64(address.StartPort), 10))}
		endpoint.Address = address.String()
	default:
		return gateEndpoint{}, invalid
	}
	return endpoint, nil
}

func gateEndpointHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() == "" {
			return true
		}
		host = ip.Zone()
	}
	return host != "" && !strings.ContainsFunc(host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
	})
}

func gateEndpointPort(port string) bool {
	if port == "" {
		return true
	}
	value, err := strconv.ParseUint(port, 10, 16)
	return err == nil && value > 0
}
