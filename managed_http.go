package registrationgate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// HTTPRegistrationConfig identifies the existing Caddy server and DNS suffix.
type HTTPRegistrationConfig struct {
	Listener string `json:"listener"`
	Domain   string `json:"domain"`
}

var serviceDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var errManagedConflict = errors.New("managed routes conflict with the live Caddy configuration")

func serviceRouteNames(namespace, name, domain string) (id, host string) {
	digest := sha256.Sum256([]byte(name))
	label := name
	if !serviceDNSLabel.MatchString(label) || strings.HasPrefix(label, "rg--") {
		label = "rg--" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:]))
	}
	return namespace + "~http~" + hex.EncodeToString(digest[:]), label + "." + domain
}

// A dedicated local client prevents environment proxies or redirects from
// changing the destination of a privileged configuration request.
func adminHTTPClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type managedHTTPView struct {
	path       string
	etag       string
	activeHash string
	anchor     map[string]any
	otherIDs   map[string]bool
	before     []any
	after      []any
	l4         *managedL4View
}

func readManagedHTTP(ctx context.Context, client *http.Client, listener, anchorID string) (*managedHTTPView, error) {
	root, tag, err := readAdminConfig(ctx, client)
	if err != nil {
		return nil, err
	}
	return inspectManagedHTTP(root, listener, anchorID, tag)
}

func readAdminConfig(ctx context.Context, client *http.Client) (map[string]any, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/config/", nil)
	if err != nil {
		return nil, "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	tag := res.Header.Get("ETag")
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(tag, `"/config/ `) {
		return nil, "", fmt.Errorf("Caddy admin did not return a tagged configuration")
	}
	const maxConfigBytes = 100 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(res.Body, maxConfigBytes+1))
	if err != nil || len(data) > maxConfigBytes {
		return nil, "", fmt.Errorf("read Caddy configuration: response unreadable or oversized")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return nil, "", err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, "", fmt.Errorf("invalid Caddy configuration response")
	}
	return root, tag, nil
}

func inspectManagedHTTP(root map[string]any, listener, anchorID, tag string) (*managedHTTPView, error) {
	apps, _ := root["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	server, _ := servers[listener].(map[string]any)
	routes, _ := server["routes"].([]any)
	view := &managedHTTPView{etag: tag, otherIDs: make(map[string]bool)}
	var anchorCount int
	walkConfig(root, func(object map[string]any) bool {
		id, _ := object["@id"].(string)
		if id == anchorID {
			anchorCount++
		}
		return true
	})
	if anchorCount != 1 {
		return nil, errManagedConflict
	}
	for index, item := range routes {
		route, _ := item.(map[string]any)
		handlers, _ := route["handle"].([]any)
		if len(handlers) != 1 || len(route) != 1 {
			continue
		}
		handler, _ := handlers[0].(map[string]any)
		if handler["@id"] != anchorID || handler["handler"] != "subroute" {
			continue
		}
		for key := range handler {
			if key != "@id" && key != "handler" && key != "routes" {
				return nil, errManagedConflict
			}
		}
		children := []any{}
		if value, present := handler["routes"]; present {
			var ok bool
			children, ok = value.([]any)
			if !ok {
				return nil, errManagedConflict
			}
		}
		view.path = fmt.Sprintf("/config/apps/http/servers/%s/routes/%d/handle/0", listener, index)
		view.anchor = handler
		view.before, view.after = routes[:index], routes[index+1:]
		var err error
		view.activeHash, err = managedRoutesHash(children)
		if err != nil {
			return nil, err
		}
		break
	}
	if view.anchor == nil {
		return nil, errManagedConflict
	}
	walkConfig(root, func(object map[string]any) bool {
		if id, ok := object["@id"].(string); ok {
			view.otherIDs[id] = true
			if id == anchorID {
				return false
			}
		}
		return true
	})
	return view, nil
}

func walkConfig(value any, visit func(map[string]any) bool) {
	switch item := value.(type) {
	case map[string]any:
		if visit(item) {
			for _, child := range item {
				walkConfig(child, visit)
			}
		}
	case []any:
		for _, child := range item {
			walkConfig(child, visit)
		}
	}
}

func managedRoutesHash(routes []any) (string, error) {
	encoded, err := json.Marshal(routes)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func (v *managedHTTPView) conflicts(id, hostname string) bool {
	if v.otherIDs[id] {
		return true
	}
	for _, route := range v.before {
		object, _ := route.(map[string]any)
		matches, _ := object["match"].([]any)
		if len(matches) == 0 {
			return true
		}
		for _, match := range matches {
			set, _ := match.(map[string]any)
			hosts, _ := set["host"].([]any)
			if len(hosts) == 0 || anyMatchingHost(hosts, hostname) {
				return true
			}
		}
	}
	for _, route := range v.after {
		conflict := false
		walkConfig(route, func(object map[string]any) bool {
			sets, _ := object["match"].([]any)
			for _, matcher := range sets {
				set, _ := matcher.(map[string]any)
				hosts, _ := set["host"].([]any)
				conflict = conflict || anyMatchingHost(hosts, hostname)
			}
			return !conflict
		})
		if conflict {
			return true
		}
	}
	return false
}

func anyMatchingHost(patterns []any, hostname string) bool {
	labels := strings.Split(hostname, ".")
	for _, value := range patterns {
		pattern, ok := value.(string)
		if !ok || strings.ContainsAny(pattern, "{}") {
			return true
		}
		parts := strings.Split(strings.TrimSuffix(strings.ToLower(pattern), "."), ".")
		if pattern == "*" {
			return true
		}
		if len(parts) != len(labels) {
			continue
		}
		matches := true
		for i, part := range parts {
			matches = matches && (part == "*" || part == labels[i])
		}
		if matches {
			return true
		}
	}
	return false
}

func (v *managedHTTPView) apply(ctx context.Context, client *http.Client, routes []any) (int, error) {
	httpRoutes, l4Servers := splitL4State(routes)
	v.anchor["routes"] = httpRoutes
	path := v.path
	var payload any = v.anchor
	if v.l4 != nil && (len(l4Servers) != 0 || len(v.l4.active) != 0) {
		v.l4.setServers(l4Servers)
		path, payload = "/config/apps", v.l4.root["apps"]
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, "http://localhost"+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("If-Match", v.etag)
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	return res.StatusCode, nil
}
