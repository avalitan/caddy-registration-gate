package registrationgate

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type nativeRequest struct {
	w       http.ResponseWriter
	r       *http.Request
	id      string
	problem *apiProblem

	initiator     string
	correlationID string
	reason        string
	action        string
	target        string
	result        string
	status        int
}

type nativeResponse struct {
	etag        string
	Data        any          `json:"data,omitempty"`
	Error       *nativeError `json:"error,omitempty"`
	Revision    *int64       `json:"revision,omitempty"`
	OperationID string       `json:"operation_id,omitempty"`
	NextCursor  string       `json:"next_cursor,omitempty"`
	RequestID   string       `json:"request_id"`
}

type nativeError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

func newNativeRequest(w http.ResponseWriter, r *http.Request) *nativeRequest {
	req := &nativeRequest{w: w, r: r, id: "req_" + rand.Text(), action: "unknown"}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Request-ID", req.id)

	labels := r.Header.Values("X-Gate-Initiator")
	if len(labels) == 1 {
		req.initiator, req.problem = nativeAuditText(labels[0], 128, "initiator")
	} else if len(labels) > 1 {
		req.problem = invalidInput("supply at most one X-Gate-Initiator header")
	}
	ids := r.Header.Values("X-Request-ID")
	if len(ids) == 1 && configName.MatchString(ids[0]) {
		req.correlationID = ids[0]
	} else if len(ids) != 0 && req.problem == nil {
		req.problem = invalidInput("supply one valid X-Request-ID header")
	}
	return req
}

func (req *nativeRequest) respond(status int, response nativeResponse) {
	req.status = status
	req.result = "ok"
	if response.Error != nil {
		req.result = response.Error.Code
	}
	if status == http.StatusNoContent {
		req.w.WriteHeader(status)
		return
	}
	response.RequestID = req.id
	writeAPIJSON(req.w, status, response)
}

func (req *nativeRequest) fail(status int, code, message string) {
	req.respond(status, nativeResponse{Error: &nativeError{Code: code, Message: message}})
}

// readNativeJSONObject checks the wire format and the exact set of fields at
// this object level. Callers validate field types and nested object schemas.
func (req *nativeRequest) readObject(fields ...string) (map[string]any, *apiProblem) {
	object, problem := readJSONObject(req.w, req.r)
	if problem != nil {
		return nil, problem
	}
	if problem := checkNativeFields(object, fields...); problem != nil {
		return nil, problem
	}
	if value, ok := object["reason"]; ok {
		reason, ok := value.(string)
		if !ok {
			return nil, invalidInput("reason must be a string")
		}
		req.reason, problem = nativeAuditText(reason, 1024, "reason")
		if problem != nil {
			return nil, problem
		}
	}
	return object, nil
}

func checkNativeFields(object map[string]any, fields ...string) *apiProblem {
	for key := range object {
		if !slices.Contains(fields, key) {
			return invalidInput("unknown JSON field")
		}
	}
	return nil
}

const (
	defaultNativePageSize = 50
	maxNativePageSize     = 100
	maxNativeCursorBytes  = 512
)

type nativePage struct {
	Limit int
	After string
}

// Each collection supplies a stable, unique ordering key and a cursor scope.
// Include any filters in the scope so cursors cannot cross result sets.
func parseNativePage(rawQuery, scope string) (nativePage, *apiProblem) {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nativePage{}, invalidInput("invalid pagination query")
	}
	for key, values := range query {
		if (key != "limit" && key != "cursor") || len(values) != 1 {
			return nativePage{}, invalidInput("only one limit and one cursor are accepted")
		}
	}
	page := nativePage{Limit: defaultNativePageSize}
	if query.Has("limit") {
		limit := query.Get("limit")
		n, err := strconv.Atoi(limit)
		if err != nil || n < 1 || n > maxNativePageSize || strconv.Itoa(n) != limit {
			return nativePage{}, invalidInput("limit must be an integer from 1 to 100")
		}
		page.Limit = n
	}
	if query.Has("cursor") {
		cursor := query.Get("cursor")
		if len(cursor) == 0 || len(cursor) > maxNativeCursorBytes {
			return nativePage{}, invalidInput("invalid page cursor")
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
		versionedScope, key, ok := strings.Cut(string(raw), "\x00")
		if err != nil || !ok || versionedScope != "v1:"+scope || key == "" || !utf8.ValidString(key) ||
			strings.ContainsRune(key, 0) || base64.RawURLEncoding.EncodeToString(raw) != cursor {
			return nativePage{}, invalidInput("invalid page cursor")
		}
		page.After = key
	}
	return page, nil
}

func nativePageCursor(scope, key string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("v1:" + scope + "\x00" + key))
}

func nativeAuditText(value string, maxBytes int, field string) (string, *apiProblem) {
	if len(value) > maxBytes || !utf8.ValidString(value) {
		return "", invalidInput("invalid " + field)
	}
	for _, char := range value {
		if !unicode.IsPrint(char) {
			return "", invalidInput("invalid " + field)
		}
	}
	text := strings.TrimSpace(value)
	if text == "" {
		return "", invalidInput("invalid " + field)
	}
	return text, nil
}
