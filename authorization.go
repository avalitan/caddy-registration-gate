package registrationgate

import (
	"errors"
	"fmt"
	"net/http"
)

const grantURN = "urn:avalitan:caddy:gate:"

var errForbidden = errors.New("operation is not permitted")

type permission string

const (
	serviceCreate     permission = "service:create"
	serviceRead       permission = "service:read"
	serviceManage     permission = "service:manage"
	serviceDelegate   permission = "service:delegate"
	serviceTransfer   permission = "service:transfer"
	serviceTakeover   permission = "service:takeover-request"
	backendContribute permission = "backend:contribute"
	backendManageOwn  permission = "backend:manage-own"
	listenerAssign    permission = "listener:assign"
	listenerCreate    permission = "listener:create"
	l4TCP             permission = "l4-tcp"
	l4TLS             permission = "l4-tls"
	l4SSH             permission = "ssh"
	configAdvanced    permission = "config:advanced"
	upstreamUnix      permission = "upstream:unix"
	credentialEnroll  permission = "credential:enroll"
	credentialRetire  permission = "credential:retire"
	adminTakeover     permission = "admin:takeover"
	adminRevoke       permission = "admin:revoke"
	adminDiagnostics  permission = "admin:diagnostics"
)

type permissionRequirements struct {
	san           string
	namedResource bool
}

var permissionRules = map[permission]permissionRequirements{
	serviceCreate: {}, serviceRead: {}, serviceManage: {}, serviceDelegate: {}, serviceTransfer: {}, serviceTakeover: {},
	backendContribute: {}, backendManageOwn: {}, listenerAssign: {},
	credentialEnroll: {}, credentialRetire: {},
	listenerCreate:   {san: "cap:listener-create", namedResource: true},
	l4TCP:            {san: "cap:l4-tcp", namedResource: true},
	l4TLS:            {san: "cap:l4-tls", namedResource: true},
	l4SSH:            {san: "cap:ssh", namedResource: true},
	configAdvanced:   {san: "profile:advanced"},
	upstreamUnix:     {san: "cap:upstream-unix", namedResource: true},
	adminTakeover:    {san: "cap:admin-takeover", namedResource: true},
	adminRevoke:      {san: "cap:admin-revoke", namedResource: true},
	adminDiagnostics: {san: "cap:admin-diagnostics", namedResource: true},
}

// AuthorizationRule is an administrator decision for a trust domain, capability,
// and logical resource. A deny always overrides a matching allow.
type AuthorizationRule struct {
	Effect      string     `json:"effect"`
	TrustDomain string     `json:"trust_domain"`
	Capability  permission `json:"capability"`
	Resource    string     `json:"resource"`
}

type authorizationKey struct {
	domain     string
	permission permission
	resource   string
}

type authorizationPolicy map[authorizationKey]bool

func compileAuthorization(domains map[string][]string, rules []AuthorizationRule) (authorizationPolicy, error) {
	policy := make(authorizationPolicy, len(rules))
	for _, rule := range rules {
		if _, ok := domains[rule.TrustDomain]; !ok {
			return nil, fmt.Errorf("unknown trust domain %q", rule.TrustDomain)
		}
		requirements, known := permissionRules[rule.Capability]
		if !known {
			return nil, fmt.Errorf("unknown capability %q", rule.Capability)
		}
		allow := rule.Effect == "allow"
		if !allow && rule.Effect != "deny" {
			return nil, fmt.Errorf("invalid effect %q", rule.Effect)
		}
		if rule.Resource != "*" && !configName.MatchString(rule.Resource) {
			return nil, fmt.Errorf("invalid resource scope %q for %s", rule.Resource, rule.Capability)
		}
		if allow && requirements.namedResource && rule.Resource == "*" {
			return nil, fmt.Errorf("%s requires a named resource", rule.Capability)
		}
		key := authorizationKey{rule.TrustDomain, rule.Capability, rule.Resource}
		if existing, present := policy[key]; !present || existing {
			policy[key] = allow
		}
	}
	return policy, nil
}

func (p authorizationPolicy) permits(identity authenticatedIdentity, capability permission, resource string) bool {
	requirements, known := permissionRules[capability]
	if !known || identity.principalID == "" || identity.certificate == nil || !configName.MatchString(resource) ||
		!identity.satisfiesIdentityPolicy(capability, resource, "") {
		return false
	}
	exact, exactSet := p[authorizationKey{identity.trustDomain, capability, resource}]
	global, globalSet := p[authorizationKey{identity.trustDomain, capability, "*"}]
	if (exactSet && !exact) || (globalSet && !global) || (!exact && !global) {
		return false
	}
	if requirements.san != "" && !hasCertificateGrant(identity, requirements.san) {
		return false
	}
	return !requirements.namedResource || hasCertificateGrant(identity, "resource:"+resource)
}

func hasCertificateGrant(identity authenticatedIdentity, grant string) bool {
	for _, uri := range identity.certificate.URIs {
		if uri != nil && uri.String() == grantURN+grant {
			return true
		}
	}
	return false
}

const httpRoute = "http"

// resourceAccess is populated from trusted service/backend state or from a
// validated candidate for service creation. The server supplies owner IDs and
// delegation results from the stored resource state.
type resourceAccess struct {
	name                string
	serviceOwner        string
	backendOwner        string
	shared              bool
	delegation          delegatedCapabilities
	route               string
	listener            string
	advanced            bool
	managementDenied    bool
	contributionsPaused bool
}

// authorize checks the credential through the store's connection pool. A caller
// holding a transaction must use that transaction for its credential lookup
// before evaluating allows. Route changes still require network and config validation.
func (g *Gate) authorize(r *http.Request, action permission, target resourceAccess) (authenticatedIdentity, error) {
	identity, err := g.authenticate(r)
	if err != nil {
		return authenticatedIdentity{}, err
	}
	if !g.authorization.allows(identity, action, target) {
		return authenticatedIdentity{}, errForbidden
	}
	return identity, nil
}

func (p authorizationPolicy) allows(identity authenticatedIdentity, action permission, target resourceAccess) bool {
	if target.managementDenied {
		switch action {
		case serviceManage, serviceDelegate, serviceTransfer, backendContribute, backendManageOwn:
			return false
		}
	}
	if !p.permits(identity, action, target.name) || !identity.satisfiesIdentityPolicy(action, target.name, target.listener) {
		return false
	}
	switch action {
	case serviceCreate, serviceRead, serviceManage, serviceDelegate, serviceTransfer, serviceTakeover, backendContribute, backendManageOwn:
		if !p.allowsServiceRoute(identity, target) {
			return false
		}
	}
	owner := target.serviceOwner == identity.principalID
	contributionAllowed := target.shared && !target.contributionsPaused
	certificateGrant := contributionAllowed && hasCertificateGrant(identity, "resource:"+target.name)
	switch action {
	case serviceCreate:
		return target.serviceOwner == ""
	case serviceRead:
		return target.serviceOwner != "" && (owner || certificateGrant || contributionAllowed && target.delegation != 0)
	case serviceManage, serviceDelegate, serviceTransfer:
		return owner
	case serviceTakeover:
		return target.serviceOwner != "" && !owner
	case backendContribute:
		return target.serviceOwner != "" && target.shared && (owner || certificateGrant || contributionAllowed && target.delegation&delegateContribute != 0) &&
			(target.backendOwner == "" || target.backendOwner == identity.principalID)
	case backendManageOwn:
		return target.serviceOwner != "" && (owner || certificateGrant || contributionAllowed && target.delegation&delegateManageOwn != 0) &&
			target.backendOwner == identity.principalID
	default:
		return true
	}
}

func (p authorizationPolicy) allowsServiceRoute(identity authenticatedIdentity, target resourceAccess) bool {
	switch permission(target.route) {
	case httpRoute:
	case l4TCP, l4TLS, l4SSH:
		if !p.permits(identity, permission(target.route), target.listener) {
			return false
		}
	default:
		return false
	}
	return !target.advanced || p.permits(identity, configAdvanced, target.name)
}
