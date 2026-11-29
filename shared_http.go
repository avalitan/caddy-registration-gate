package registrationgate

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
)

type sharedHTTPTemplate struct {
	selection string
	passive   bool
}

var sharedHTTPTemplates = map[string]sharedHTTPTemplate{
	"round_robin":         {selection: "round_robin"},
	"random":              {selection: "random"},
	"round_robin_checked": {selection: "round_robin", passive: true},
}

type normalizedHTTPBackend struct {
	managementDenied bool
	routingDisabled  bool
	tcp              bool
	Name             string          `json:"name"`
	Owner            string          `json:"owner"`
	Revision         int64           `json:"revision"`
	Host             string          `json:"host"`
	Source           string          `json:"source"`
	Port             int             `json:"port"`
	Dials            json.RawMessage `json:"dials"`
	MaxRequests      int             `json:"max_requests,omitempty"`
	Binding          string          `json:"binding,omitempty"`
}

const sharedBackendSelect = `SELECT b.instance_name, b.owner_principal_id, h.revision, b.address, b.address_source,
	COALESCE(b.port, 0), h.dials, h.binding, h.max_requests, b.management_denied, b.status = 'disabled'
	FROM backends b JOIN shared_http_backends h USING (service_name, instance_name)
	WHERE b.service_name = ?`

func readSharedBackend(row rowScanner) (normalizedHTTPBackend, error) {
	var b normalizedHTTPBackend
	var dials string
	err := row.Scan(&b.Name, &b.Owner, &b.Revision, &b.Host, &b.Source, &b.Port, &dials, &b.Binding, &b.MaxRequests, &b.managementDenied, &b.routingDisabled)
	b.Dials = json.RawMessage(dials)
	return b, err
}

func readSharedBackends(ctx context.Context, tx *sql.Tx, name string) ([]normalizedHTTPBackend, error) {
	rows, err := tx.QueryContext(ctx, sharedBackendSelect+` AND b.status = 'active' AND EXISTS (
		SELECT 1 FROM services s WHERE s.name = b.service_name
			AND (s.contributions_paused = 0 OR b.owner_principal_id = s.owner_principal_id))
		ORDER BY b.instance_name`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var backends []normalizedHTTPBackend
	for rows.Next() {
		b, err := readSharedBackend(rows)
		if err != nil {
			return nil, err
		}
		backends = append(backends, b)
	}
	return backends, rows.Err()
}

func (g *Gate) allowsSharedTemplate(name string) bool {
	return slices.Contains(g.SharedHTTPTemplates, name)
}

func (g *Gate) sharedHTTPHandler(s normalizedHTTPRegistration) (any, error) {
	template, known := sharedHTTPTemplates[s.Template]
	if !known || !g.allowsSharedTemplate(s.Template) || !validEmptyPolicy(s.EmptyPolicy) {
		return nil, errForbidden
	}
	if len(s.Backends) == 0 {
		if s.EmptyPolicy == "unavailable" {
			return map[string]any{"handler": "static_response", "status_code": 503}, nil
		}
		return nil, nil
	}

	dials := make(map[string]bool)
	upstreams := make([]map[string]any, 0, len(s.Backends))
	for _, b := range s.Backends {
		if !configName.MatchString(b.Name) || b.MaxRequests < 0 || b.MaxRequests > 10000 {
			return nil, errForbidden
		}
		upstream, err := g.upstreamPolicy.pinnedHTTPUpstream(httpService{
			host: b.Host, source: b.Source, port: b.Port, protocol: "http", dials: string(b.Dials),
			name: s.Name, owner: b.Owner, backend: b.Name, binding: b.Binding,
		})
		if err != nil {
			return nil, err
		}
		for _, dial := range upstream.dialStrings() {
			if dials[dial] {
				return nil, errManagedConflict
			}
			dials[dial] = true
			u := map[string]any{"dial": dial}
			if b.MaxRequests != 0 {
				u["max_requests"] = b.MaxRequests
			}
			upstreams = append(upstreams, u)
		}
	}
	handler := map[string]any{
		"handler":        "reverse_proxy",
		"transport":      map[string]any{"protocol": "http", "network_proxy": map[string]string{"from": "none"}},
		"load_balancing": map[string]any{"selection_policy": map[string]string{"policy": template.selection}},
		"upstreams":      upstreams,
	}
	if template.passive {
		handler["health_checks"] = map[string]any{"passive": map[string]any{"fail_duration": "10s", "max_fails": 1, "unhealthy_status": []int{5}}}
	}
	return handler, nil
}

func validEmptyPolicy(value string) bool {
	return value == "unavailable" || value == "retain" || value == "delete"
}
