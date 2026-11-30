package registrationgate

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
)

const nativeBasePath = "/gate/v1"

var errGateUnavailable = errors.New("registration gate is unavailable")

type nativeAdmin struct{}

func (nativeAdmin) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "admin.api." + moduleName,
		New: func() caddy.Module { return nativeAdmin{} },
	}
}

func (nativeAdmin) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{
		{Pattern: nativeBasePath, Handler: caddy.AdminHandlerFunc(serveNativeAdmin)},
		{Pattern: nativeBasePath + "/", Handler: caddy.AdminHandlerFunc(serveNativeAdmin)},
	}
}

type nativeReadRoute struct {
	action     string
	id         int64
	target     string
	before     int64
	limit      int
	collection bool
	after      string
	parent     string
	filter     string
}

func matchNativeRead(path string) nativeReadRoute {
	tail, _ := strings.CutPrefix(path, nativeBasePath+"/")
	switch tail {
	case "status", "health":
		return nativeReadRoute{action: tail, target: "gate"}
	case "config/diff":
		return nativeReadRoute{action: "config_diff", target: "managed_config"}
	case "operations", "revisions", "audit":
		return nativeReadRoute{action: tail, collection: true}
	}
	collection, id, _ := strings.Cut(tail, "/")
	number := id
	switch collection {
	case "operations":
		var prefixed bool
		number, prefixed = strings.CutPrefix(id, "op_")
		if !prefixed {
			return nativeReadRoute{}
		}
	case "revisions":
	default:
		return matchNativeInventory(tail)
	}
	if parsed, ok := nativeID(number); ok {
		return nativeReadRoute{action: collection, id: parsed, target: id}
	}
	return nativeReadRoute{}
}

func serveNativeAdmin(w http.ResponseWriter, r *http.Request) error {
	req := newNativeRequest(w, r)
	req.serveRead(matchNativeRead(r.URL.EscapedPath()))
	req.audit()
	return nil
}

func (req *nativeRequest) serveRead(route nativeReadRoute) {
	if route.action == "" {
		req.fail(http.StatusNotFound, "not_found", "unknown registration gate endpoint")
		return
	}
	req.action, req.target = route.action, route.target
	if req.r.Method != http.MethodGet {
		req.w.Header().Set("Allow", http.MethodGet)
		req.fail(http.StatusMethodNotAllowed, "method_not_allowed", "registration gate read requires GET")
		return
	}
	if req.problem != nil {
		req.fail(req.problem.status, req.problem.code, req.problem.message)
		return
	}
	if req.r.ContentLength != 0 || len(req.r.TransferEncoding) != 0 {
		req.fail(http.StatusBadRequest, "invalid_input", "registration gate reads accept no request body")
		return
	}
	if problem := route.parseQuery(req.r); problem != nil {
		req.fail(problem.status, problem.code, problem.message)
		return
	}

	response, err := readNativeRoute(req.r.Context(), route)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		req.fail(http.StatusNotFound, "not_found", "registration gate record not found")
	case err != nil:
		req.fail(http.StatusServiceUnavailable, "gate_unavailable", errGateUnavailable.Error())
	case response.Error != nil:
		req.respond(http.StatusServiceUnavailable, response)
	default:
		if response.etag != "" {
			req.w.Header().Set("ETag", response.etag)
		}
		req.respond(http.StatusOK, response)
	}
}

func (route *nativeReadRoute) parseQuery(r *http.Request) *apiProblem {
	if route.collection {
		rawQuery, problem := route.inventoryQuery(r.URL.RawQuery)
		if problem != nil {
			return problem
		}
		page, problem := parseNativePage(rawQuery, route.cursorScope())
		if problem != nil {
			return problem
		}
		route.limit = page.Limit
		route.after = page.After
		if page.After == "" {
			return nil
		}
		switch route.action {
		case "operations", "audit", "revisions":
			var valid bool
			route.before, valid = nativeID(page.After)
			if !valid {
				return invalidInput("invalid page cursor")
			}
		case "revocations", "takeovers", "services/delegations":
			id, valid := nativeID(strings.TrimLeft(page.After, "0"))
			if !valid || inventoryNumericKey(id) != page.After {
				return invalidInput("invalid page cursor")
			}
		}
	} else if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return invalidInput("this endpoint does not accept query parameters")
	}
	return nil
}

func activeNativeGate() *Gate {
	app, err := caddy.ActiveContext().AppIfConfigured(moduleName)
	if err != nil {
		return nil
	}
	gate, _ := app.(*Gate)
	return gate
}

func readNativeRoute(ctx context.Context, route nativeReadRoute) (nativeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	gate := activeNativeGate()
	if gate == nil {
		return nativeResponse{}, errGateUnavailable
	}
	var sample nativeConfigObservation
	switch route.action {
	case "status", "health", "config_diff", "listeners":
		sample = observeNativeConfig(ctx, gate, route.action == "listeners")
		if activeNativeGate() != gate {
			return nativeResponse{}, errGateUnavailable
		}
	}
	var response nativeResponse
	err := gate.withNativeAdminRead(ctx, func(store *desiredStore) error {
		var err error
		switch route.action {
		case "status", "health":
			status, readErr := readNativeDiagnostics(ctx, gate, store, sample)
			if readErr != nil {
				return readErr
			}
			response.Data = status
			if route.action == "health" {
				response.Data = status.nativeHealth
				if !status.Ready {
					response = nativeResponse{Error: &nativeError{
						Code: "gate_degraded", Message: "registration gate is degraded", Details: status.nativeHealth,
					}}
				}
			}
		case "config_diff":
			response.Data, err = readNativeDiff(ctx, gate, store, sample)
		case "operations", "revisions":
			response, err = nativeJournal(ctx, store.db, route)
		case "audit":
			response, err = nativeAuditPage(ctx, store.db, route)
		default:
			response, err = nativeInventory(ctx, gate, store.db, route, sample)
		}
		return err
	})
	return response, err
}

// withNativeAdminRead holds the store through a bounded read. The callback
// must honor ctx and must never call an operation that can reload Caddy.
func (g *Gate) withNativeAdminRead(ctx context.Context, read func(*desiredStore) error) error {
	if !g.nativeAdminReads.TryRLock() {
		return errGateUnavailable
	}
	defer g.nativeAdminReads.RUnlock()
	store := g.store.Load()
	if store == nil || ctx.Err() != nil {
		return errGateUnavailable
	}
	return read(store)
}

var _ caddy.AdminRouter = nativeAdmin{}
