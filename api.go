package registrationgate

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
)

type apiProblem struct {
	status  int
	code    string
	message string
}

func invalidInput(message string) *apiProblem {
	return &apiProblem{http.StatusBadRequest, "invalid_input", message}
}

func apiNotFound() *apiProblem {
	return &apiProblem{http.StatusNotFound, "not_found", "resource not found"}
}

func apiDenied() *apiProblem {
	return &apiProblem{http.StatusForbidden, "denied", "operation is not permitted"}
}

func apiUnavailable() *apiProblem {
	return &apiProblem{http.StatusServiceUnavailable, "unavailable", "registration service is temporarily unavailable"}
}

func writeAPIJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (h *Handler) serveAPI(w http.ResponseWriter, r *http.Request) {
	requestID := rand.Text()
	w.Header().Set("X-Request-ID", requestID)
	w.Header().Set("Cache-Control", "no-store")
	event := auditForRequest(r, requestID)
	event.store = h.gate.store.Load()
	r = r.WithContext(context.WithValue(r.Context(), auditContextKey{}, event))
	captured := &auditResponse{ResponseWriter: w}
	w = captured
	defer func() { h.completeRequestAudit(event, captured.status) }()
	if r.URL.EscapedPath() == activationPath {
		if problem := h.activateEnrollment(w, r); problem != nil {
			event.Outcome = problem.code
			h.writeProblem(w, requestID, problem)
		}
		return
	}
	identity, err := h.gate.authenticate(r)
	if err != nil {
		problem := apiUnavailable()
		if errors.Is(err, errUnauthenticated) {
			problem = &apiProblem{http.StatusUnauthorized, "unauthenticated", "an active client credential is required"}
		}
		if event.Action == "" {
			event.Action = "authentication"
		}
		event.Outcome = problem.code
		h.writeProblem(w, requestID, problem)
		return
	}
	event.setActor(identity)
	if problem := h.dispatchAPI(w, r, identity); problem != nil {
		event.Outcome = problem.code
		h.writeProblem(w, requestID, problem)
	}
}

func (h *Handler) writeProblem(w http.ResponseWriter, requestID string, problem *apiProblem) {
	if h.logger != nil && (problem.status == http.StatusUnauthorized || problem.status == http.StatusForbidden) {
		h.logger.Warn("registration API denied request", "request_id", requestID, "error_code", problem.code)
	}
	writeAPIJSON(w, problem.status, struct {
		Error     string `json:"error"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}{problem.code, problem.message, requestID})
}

func (h *Handler) dispatchAPI(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity) *apiProblem {
	path := r.URL.EscapedPath()
	if path == revocationPath {
		return h.serveRevocation(w, r, identity)
	}
	if path == diagnosticsPath || path == auditPath {
		return h.serveAdministration(w, r, identity, path)
	}
	if name, listener := strings.CutPrefix(path, listenerPath); listener {
		return h.serveListener(w, r, identity, name)
	}
	name, named := strings.CutPrefix(path, "/api/v1/services/")
	if service, takeover := strings.CutSuffix(name, "/takeover"); named && takeover && configName.MatchString(service) {
		return h.serveTakeover(w, r, identity, service)
	}
	if service, delegation := strings.CutSuffix(name, "/delegations"); named && delegation && configName.MatchString(service) {
		return h.serveDelegations(w, r, identity, service)
	}
	service, instance, backend := strings.Cut(name, "/backends/")
	if named && (!configName.MatchString(service) || (backend && !configName.MatchString(instance))) {
		return apiNotFound()
	}
	credentialName, credentialRoute := strings.CutPrefix(path, "/api/v1/credentials/")
	credentialID, credentialDelete := decodeFingerprint(credentialName)
	var allow string
	switch {
	case path == "/api/v1/me", path == "/api/v1/services", path == "/api/v1/leases":
		if r.Method != http.MethodGet {
			allow = http.MethodGet
		}
	case path == "/api/v1/validate", path == "/api/v1/heartbeat", path == enrollmentPath:
		if r.Method != http.MethodPost {
			allow = http.MethodPost
		}
	case path == "/api/v1/registration", credentialRoute && credentialDelete:
		if r.Method != http.MethodDelete {
			allow = http.MethodDelete
		}
	case named:
		if r.Method != http.MethodGet && r.Method != http.MethodPut && r.Method != http.MethodDelete {
			allow = "GET, PUT, DELETE"
		}
	default:
		return apiNotFound()
	}
	if allow != "" {
		w.Header().Set("Allow", allow)
		return &apiProblem{http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed"}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return invalidInput("this endpoint does not accept query parameters")
	}
	if r.Method == http.MethodGet {
		switch path {
		case "/api/v1/me":
			h.writeIdentity(w, identity)
			return nil
		case "/api/v1/leases":
			return h.serveHTTPLeases(w, r, identity)
		case "/api/v1/services":
			return h.listHTTPServices(w, r, identity)
		default:
			if backend {
				return h.getHTTPBackend(w, r, identity, service, instance)
			}
			return h.getHTTPService(w, r, identity, name)
		}
	}
	if !h.allowAPIMutation(w) {
		return rateLimitProblem()
	}
	if problem := h.beginRequestAudit(r); problem != nil {
		return problem
	}
	if path == enrollmentPath {
		return h.beginEnrollment(w, r, identity)
	}
	if credentialRoute && credentialDelete {
		return h.retireCredential(w, r, identity, credentialID)
	}
	if path == "/api/v1/heartbeat" {
		return h.serveHTTPLeases(w, r, identity)
	}
	if path == "/api/v1/registration" {
		return h.unregisterHTTPLeases(w, r, identity)
	}
	if path == "/api/v1/validate" {
		return h.validate(w, r, identity)
	}
	if backend {
		return h.writeHTTPBackend(w, r, identity, service, instance)
	}
	return h.writeHTTPService(w, r, identity, name)
}

func (h *Handler) allowAPIMutation(w http.ResponseWriter) bool {
	if h.gate.validationLimit.Allow() {
		return true
	}
	w.Header().Set("Retry-After", "1")
	return false
}

func rateLimitProblem() *apiProblem {
	return &apiProblem{http.StatusTooManyRequests, "rate_limited", "too many registration requests"}
}

type certificateGrant struct {
	Capability      permission `json:"capability"`
	Resource        string     `json:"resource"`
	DeniedResources []string   `json:"denied_resources,omitempty"`
}

func (p authorizationPolicy) certificateGrants(identity authenticatedIdentity) []certificateGrant {
	grants := make([]certificateGrant, 0)
	for rule, allowed := range p {
		requirements := permissionRules[rule.permission]
		if !allowed || rule.domain != identity.trustDomain || requirements.san == "" {
			continue
		}
		grant := certificateGrant{Capability: rule.permission, Resource: rule.resource}
		if rule.resource != "*" {
			if !p.permits(identity, rule.permission, rule.resource) {
				continue
			}
		} else {
			if requirements.namedResource || !hasCertificateGrant(identity, requirements.san) {
				continue
			}
			for denied, allowed := range p {
				if !allowed && denied.domain == rule.domain && denied.permission == rule.permission {
					grant.DeniedResources = append(grant.DeniedResources, denied.resource)
				}
			}
			sort.Strings(grant.DeniedResources)
		}
		grants = append(grants, grant)
	}
	seen := make(map[string]bool)
	for _, uri := range identity.certificate.URIs {
		if uri == nil {
			continue
		}
		name, ok := strings.CutPrefix(uri.String(), grantURN+"resource:")
		if ok && !seen[name] && p.permits(identity, backendContribute, name) {
			grants = append(grants, certificateGrant{Capability: backendContribute, Resource: name})
			seen[name] = true
		}
	}
	sort.Slice(grants, func(i, j int) bool {
		if grants[i].Capability != grants[j].Capability {
			return grants[i].Capability < grants[j].Capability
		}
		return grants[i].Resource < grants[j].Resource
	})
	return grants
}

type identityPolicySummary struct {
	AuthorizationDefault string   `json:"authorization_default"`
	UpstreamProtocols    []string `json:"upstream_protocols"`
	DirectPeerAllowed    bool     `json:"direct_peer_allowed"`
}

func (h *Handler) writeIdentity(w http.ResponseWriter, identity authenticatedIdentity) {
	writeAPIJSON(w, http.StatusOK, struct {
		PrincipalID       string                `json:"principal_id"`
		TrustDomain       string                `json:"trust_domain"`
		CredentialID      string                `json:"credential_id"`
		CertificateSHA256 string                `json:"certificate_sha256"`
		Grants            []certificateGrant    `json:"grants"`
		Policies          identityPolicySummary `json:"policies"`
	}{
		PrincipalID: identity.principalID, TrustDomain: identity.trustDomain,
		CredentialID: hex.EncodeToString(identity.credentialID[:]), CertificateSHA256: hex.EncodeToString(identity.certificateFingerprint[:]),
		Grants: h.gate.authorization.certificateGrants(identity),
		Policies: identityPolicySummary{
			AuthorizationDefault: "deny",
			UpstreamProtocols:    append([]string{}, h.gate.upstreamPolicy.protocols...),
			DirectPeerAllowed:    h.gate.upstreamPolicy.allowDirectPeer,
		},
	})
}

func (h *Handler) validate(w http.ResponseWriter, r *http.Request, identity authenticatedIdentity) *apiProblem {
	object, problem := readJSONObject(w, r)
	if problem != nil {
		return problem
	}
	for key := range object {
		if key != "name" && key != "service" && key != "advanced" {
			return invalidInput("unknown validation field")
		}
	}
	name, ok := object["name"].(string)
	if !ok || !configName.MatchString(name) {
		return invalidInput("invalid service name")
	}
	if advanced, exists := object["advanced"]; exists {
		if _, alsoService := object["service"]; alsoService {
			return invalidInput("provide service settings or advanced handlers")
		}
		return h.validateAdvancedHTTP(w, r, identity, name, advanced)
	}
	service, ok := object["service"].(map[string]any)
	if !ok {
		return invalidInput("service must be a JSON object")
	}
	if service["type"] == "tcp" {
		return h.validateL4(w, r, identity, name, service)
	}
	if _, reserved := h.gate.sshGateways[name]; reserved {
		return apiDenied()
	}
	var upstream upstreamTarget
	var settings sharedServiceSettings
	shared := service["mode"] == "shared"
	if shared {
		settings, problem = sharedServiceInput(service)
	} else {
		upstream, problem = serviceInput(service)
	}
	if problem != nil {
		return problem
	}
	condition, problem := requestedRevision(r.Header)
	if problem != nil {
		return problem
	}
	store := h.gate.store.Load()
	if store == nil {
		return apiUnavailable()
	}

	target := resourceAccess{name: name, route: httpRoute}
	var listener string
	if config := h.gate.HTTPRegistration; config != nil {
		listener = config.Listener
	}
	var mode, serviceType string
	var revision int64
	err := store.db.QueryRowContext(r.Context(), `
		SELECT owner_principal_id, service_type, mode, listener_name, revision, (management_denied OR principal_suspended)
		FROM services WHERE name = ?`, name).Scan(&target.serviceOwner, &serviceType, &mode, &target.listener, &revision, &target.managementDenied)
	policy := h.gate.authorization
	var operation string
	switch {
	case errors.Is(err, sql.ErrNoRows):
		operation = "create"
		target.listener = listener
		if !policy.allows(identity, serviceCreate, target) {
			return apiDenied()
		}
	case err != nil:
		return apiUnavailable()
	default:
		operation = "replace"
		target.shared = mode == "shared"
		if serviceType == "tcp" {
			target.route = string(l4TCP)
		}
		if !policy.allows(identity, serviceRead, target) {
			return apiNotFound()
		}
		if !policy.allows(identity, serviceManage, target) {
			return apiDenied()
		}
		if serviceType != "http" || target.shared != shared {
			return &apiProblem{http.StatusUnprocessableEntity, "unsupported", "an existing service cannot change mode or type"}
		}
	}
	if !condition.matches(revision) {
		return &apiProblem{http.StatusPreconditionFailed, "precondition_failed", "service revision precondition failed"}
	}
	if shared {
		if h.gate.HTTPRegistration == nil || !h.gate.allowsSharedTemplate(settings.template) {
			return apiDenied()
		}
	} else if _, err := h.gate.resolveRegistrationUpstream(r, identity, name, "", upstream); err != nil {
		if errors.Is(err, errUpstreamResolution) {
			return apiUnavailable()
		}
		return apiDenied()
	}
	if revision != 0 {
		w.Header().Set("ETag", revisionETag(revision))
	}
	writeAPIJSON(w, http.StatusOK, struct {
		Name      string `json:"name"`
		Operation string `json:"operation"`
		Status    string `json:"status"`
		Revision  int64  `json:"revision,omitempty"`
	}{name, operation, "validated", revision})
	return nil
}
