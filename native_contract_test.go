package registrationgate

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestNativeMutationJSONContract(t *testing.T) {
	tests := []struct {
		name string
		body string
		code string
	}{
		{"valid", `{"service":"test","reason":" planned maintenance "}`, ""},
		{"duplicate nested key", `{"service":{"name":"a","n\u0061me":"b"}}`, "invalid_input"},
		{"unknown field", `{"Service":"test"}`, "invalid_input"},
		{"trailing value", `{"service":"test"} null`, "invalid_input"},
		{"malformed", `{"service":`, "invalid_input"},
		{"invalid UTF-8", "{\"service\":\"\xff\"}", "invalid_input"},
		{"unsafe reason", `{"reason":"bad\u202evalue"}`, "invalid_input"},
		{"oversized", strings.Repeat(" ", maxAPIBodyBytes) + "{}", "body_too_large"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/gate/v1/example", strings.NewReader(test.body))
			r.Header.Set("Content-Type", "application/json; charset=utf-8")
			r.Header.Set("X-Gate-Initiator", "console operator")
			req := newNativeRequest(httptest.NewRecorder(), r)
			_, problem := req.readObject("service", "reason")
			if test.code != "" {
				if problem == nil || problem.code != test.code {
					t.Fatalf("got %v, want %s", problem, test.code)
				}
				if req.auditEvent().Reason != "" {
					t.Fatal("invalid body contributed an audit reason")
				}
				return
			}
			if problem != nil {
				t.Fatal(problem)
			}
			event := req.auditEvent()
			if event.Initiator != "console operator" || event.Reason != "planned maintenance" || event.AuthenticatedAs != nil {
				t.Fatalf("unexpected audit event: %+v", event)
			}
		})
	}
}

func TestNativePageCursor(t *testing.T) {
	page, problem := parseNativePage("", "audit")
	if problem != nil || page.Limit != 50 || page.After != "" {
		t.Fatalf("default page: %+v, %v", page, problem)
	}
	cursor := nativePageCursor("audit", "101")
	page, problem = parseNativePage("limit=3&cursor="+url.QueryEscape(cursor), "audit")
	if problem != nil || page.Limit != 3 || page.After != "101" {
		t.Fatalf("resumed page: %+v, %v", page, problem)
	}
	for _, query := range []string{
		"limit=0", "limit=101", "limit=01", "limit=1&limit=2", "cursor=", "offset=3", "cursor=%xx",
		"cursor=" + nativePageCursor("services", "101"), "cursor=" + strings.Repeat("A", maxNativeCursorBytes+1),
	} {
		if _, problem := parseNativePage(query, "audit"); problem == nil {
			t.Errorf("accepted invalid pagination query %q", query)
		}
	}
}
