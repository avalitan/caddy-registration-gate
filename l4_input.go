package registrationgate

import "net/http"

type l4RouteInput struct {
	listener, protocol, hostname string
}

func registrationInput(body map[string]any) (upstreamTarget, sharedServiceSettings, bool, *apiProblem) {
	var route l4RouteInput
	if body["type"] == "tcp" {
		route.listener, _ = body["listener"].(string)
		route.protocol = "tcp"
		if value, present := body["transport"]; present {
			route.protocol, _ = value.(string)
		}
		if value, present := body["hostname"]; present && route.protocol == "tls" {
			host, _ := value.(string)
			route.hostname = canonicalHostname(host)
		}
		_, hasHost := body["hostname"]
		if !configName.MatchString(route.listener) || (route.protocol != "tcp" && route.protocol != "tls" && route.protocol != "ssh") ||
			(route.protocol != "tls" && hasHost) || (route.protocol == "tls" && route.hostname == "") {
			return upstreamTarget{}, sharedServiceSettings{}, false, invalidInput("TCP services require a named listener and TLS transport requires an exact hostname")
		}
		for _, key := range []string{"type", "listener", "transport", "hostname"} {
			delete(body, key)
		}
	}
	if body["mode"] == "shared" {
		settings, problem := parseSharedServiceInput(body, route.protocol == "ssh")
		settings.route = route
		return upstreamTarget{}, settings, true, problem
	}
	input, problem := parseServiceUpstream(body, route.listener != "")
	input.route = route
	if problem == nil && route.listener != "" {
		problem = tcpUpstreamInput(&input)
	}
	return input, sharedServiceSettings{}, false, problem
}

func tcpUpstreamInput(input *upstreamTarget) *apiProblem {
	if input.unixSocket != "" || (input.protocol != "" && input.protocol != "tcp") {
		return &apiProblem{http.StatusUnprocessableEntity, "unsupported", "L4 services require network TCP upstreams"}
	}
	input.protocol = "tcp"
	return nil
}

func (g *Gate) serviceCandidate(view *managedHTTPView, identity authenticatedIdentity, name, mode string, input l4RouteInput) (httpService, *apiProblem) {
	s := httpService{name: name, owner: identity.principalID, kind: "http", mode: mode}
	if _, reserved := g.sshGateways[name]; reserved && input.protocol != "ssh" {
		return s, apiDenied()
	}
	if input.listener == "" {
		s.listener = g.HTTPRegistration.Listener
		_, s.hostname = serviceRouteNames(g.Namespace, name, g.HTTPRegistration.Domain)
		return s, nil
	}
	if g.L4Registration == nil || view == nil || view.l4 == nil {
		return s, &apiProblem{http.StatusUnprocessableEntity, "unsupported", "TCP routing is disabled"}
	}
	s.kind, s.listener, s.hostname, s.l4Protocol, s.l4Domain = "tcp", input.listener, input.hostname, input.protocol, identity.trustDomain
	if !s.canUseListener(view.l4.listeners) || !g.authorization.permits(identity, listenerAssign, s.listener) {
		return s, apiDenied()
	}
	if s.l4Protocol == "ssh" && !g.sshRouteAllowed(name, s.listener, mode) {
		return s, apiDenied()
	}
	return s, nil
}

func (s httpService) storageProtocol() string {
	if s.l4Protocol == "ssh" {
		return "tcp"
	}
	return s.l4Protocol
}

func (s httpService) sameAssignment(other httpService) bool {
	return s.kind == other.kind && s.mode == other.mode && s.listener == other.listener && s.hostname == other.hostname &&
		s.l4Protocol == other.l4Protocol && s.l4Domain == other.l4Domain
}

func immutableAssignment() *apiProblem {
	return &apiProblem{http.StatusUnprocessableEntity, "unsupported", "an existing service cannot change type, mode, listener or match"}
}
