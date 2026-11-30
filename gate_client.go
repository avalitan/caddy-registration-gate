package registrationgate

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

const gateResponseLimit = 8 * 1024 * 1024

type gateClient struct {
	endpoint      gateEndpoint
	http          *http.Client
	initiator     string
	correlationID string
}

func newGateClient(endpoint gateEndpoint, timeout time.Duration) *gateClient {
	dialer := &net.Dialer{}
	transport := &http.Transport{
		// Use the selected endpoint directly, independent of proxy environment variables.
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if endpoint.network != "" {
				network = endpoint.network
			}
			if endpoint.socket != "" {
				address = endpoint.socket
			}
			return dialer.DialContext(ctx, network, address)
		},
	}
	return &gateClient{endpoint: endpoint, http: &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

type gateCLIResponse struct {
	Status     int
	ETag       string
	RequestID  string
	JSON       json.RawMessage
	Data       json.RawMessage
	NextCursor string
	Details    json.RawMessage
}

type gateConnectionError struct {
	Code     string
	Endpoint gateEndpoint
	cause    error
}

func (e *gateConnectionError) Error() string {
	var message string
	switch e.Code {
	case "permission_denied":
		message = "permission denied connecting to the Caddy Admin API"
	case "timeout":
		message = "Caddy Admin API request timed out"
	case "canceled":
		message = "Caddy Admin API request canceled"
	case "tls_verification_failed":
		message = "Caddy Admin API TLS verification failed"
	case "invalid_response":
		message = "invalid response from the Caddy Admin API"
	default:
		message = "cannot connect to the Caddy Admin API"
	}
	return fmt.Sprintf("%s at %s (%s)", message, e.Endpoint.Address, e.Endpoint.Source)
}

func (e *gateConnectionError) Unwrap() error { return e.cause }

func (c *gateClient) connectionError(err error) *gateConnectionError {
	result := &gateConnectionError{Code: "transport_error", Endpoint: c.endpoint, cause: err}
	var networkError net.Error
	var tlsError *tls.CertificateVerificationError
	switch {
	case errors.Is(err, fs.ErrPermission):
		result.Code = "permission_denied"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &networkError) && networkError.Timeout():
		result.Code = "timeout"
	case errors.Is(err, context.Canceled):
		result.Code = "canceled"
	case errors.As(err, &tlsError):
		result.Code = "tls_verification_failed"
	}
	return result
}

type gateHTTPError struct {
	Status    int
	Code      string
	RequestID string
}

func (e *gateHTTPError) Error() string {
	return fmt.Sprintf("Caddy Admin API returned HTTP %d (%s)", e.Status, e.Code)
}

func (c *gateClient) get(ctx context.Context, resource string, query url.Values) (gateCLIResponse, error) {
	var response gateCLIResponse
	if !strings.HasPrefix(resource, "/") || path.Clean(resource) != resource || strings.ContainsAny(resource, "?#%") {
		return response, errors.New("invalid native API resource path")
	}
	endpoint := c.endpoint.base
	endpoint.Path, endpoint.RawQuery = nativeBasePath+resource, query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return response, errors.New("cannot construct Caddy Admin API request")
	}
	req.Header.Set("Accept", "application/json")
	if c.initiator != "" {
		req.Header.Set("X-Gate-Initiator", c.initiator)
	}
	if c.correlationID != "" {
		req.Header.Set("X-Request-ID", c.correlationID)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return response, c.connectionError(err)
	}
	defer res.Body.Close()
	response.Status, response.ETag = res.StatusCode, res.Header.Get("ETag")

	raw, err := io.ReadAll(io.LimitReader(res.Body, gateResponseLimit+1))
	if err != nil {
		return response, c.connectionError(err)
	}
	var payload struct {
		Data       json.RawMessage `json:"data"`
		RequestID  string          `json:"request_id"`
		NextCursor string          `json:"next_cursor"`
		Error      *struct {
			Code    string          `json:"code"`
			Details json.RawMessage `json:"details"`
		} `json:"error"`
	}
	valid := len(raw) <= gateResponseLimit && utf8.Valid(raw) && json.Unmarshal(raw, &payload) == nil
	if valid && configName.MatchString(payload.RequestID) {
		response.RequestID = payload.RequestID
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		problem := &gateHTTPError{Status: res.StatusCode, Code: "http_error", RequestID: response.RequestID}
		if res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusUnauthorized {
			problem.Code = "admin_access_denied"
		}
		if valid && payload.Error != nil && gateAPIErrorCode(payload.Error.Code) {
			problem.Code = payload.Error.Code
			response.JSON, response.Details = raw, payload.Error.Details
		}
		return response, problem
	}
	if !valid || len(payload.Data) == 0 || payload.Error != nil {
		return response, &gateConnectionError{Code: "invalid_response", Endpoint: c.endpoint}
	}
	response.JSON, response.Data, response.NextCursor = raw, payload.Data, payload.NextCursor
	return response, nil
}

func gateAPIErrorCode(code string) bool {
	return code != "" && len(code) <= 64 && !strings.ContainsFunc(code, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_')
	})
}
