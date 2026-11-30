package registrationgate

import (
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

type nativeAuditEvent struct {
	Timestamp       time.Time       `json:"timestamp"`
	RequestID       string          `json:"request_id"`
	CorrelationID   string          `json:"correlation_id,omitempty"`
	AuthSource      string          `json:"auth_source"`
	AuthMethod      string          `json:"auth_method"`
	Source          string          `json:"source"`
	AuthenticatedAs *string         `json:"authenticated_as"`
	Initiator       string          `json:"initiator,omitempty"`
	Reason          string          `json:"reason,omitempty"`
	Transport       nativeTransport `json:"transport"`
	Action          string          `json:"action"`
	Target          string          `json:"target,omitempty"`
	Result          string          `json:"result"`
	HTTPStatus      int             `json:"http_status"`
}

type nativeTransport struct {
	Network string `json:"network"`
	PeerIP  string `json:"peer_ip,omitempty"`
	TLS     bool   `json:"tls"`
}

func (req *nativeRequest) auditEvent() nativeAuditEvent {
	return nativeAuditEvent{
		Timestamp:     time.Now().UTC(),
		RequestID:     req.id,
		CorrelationID: req.correlationID,
		AuthSource:    "caddy_admin_api",
		AuthMethod:    "listener_access",
		Source:        "native_admin",
		Initiator:     req.initiator,
		Reason:        req.reason,
		Transport:     nativeTransportFor(req.r),
		Action:        req.action,
		Target:        req.target,
		Result:        req.result,
		HTTPStatus:    req.status,
	}
}

func (req *nativeRequest) audit() {
	caddy.Log().Named("admin.api.registration_gate").Info("registration audit", zap.Any("event", req.auditEvent()))
}

func nativeTransportFor(r *http.Request) nativeTransport {
	result := nativeTransport{Network: "unknown", TLS: r.TLS != nil}
	// net/http populates this value from the server-side connection.
	switch r.Context().Value(http.LocalAddrContextKey).(type) {
	case *net.UnixAddr:
		result.Network = "unix"
	case *net.TCPAddr:
		result.Network = "tcp"
		if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			result.PeerIP = peer.Addr().Unmap().WithZone("").String()
		}
	}
	return result
}
