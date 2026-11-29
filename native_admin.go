package registrationgate

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/caddyserver/caddy/v2"
)

const nativeBasePath = "/gate/v1"
const nativeStatusPath = nativeBasePath + "/status"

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

func serveNativeAdmin(w http.ResponseWriter, r *http.Request) error {
	req := newNativeRequest(w, r)
	if r.URL.EscapedPath() == nativeStatusPath {
		req.action, req.target = "status", "gate"
		req.serveStatus()
	} else {
		req.fail(http.StatusNotFound, "not_found", "unknown registration gate endpoint")
	}
	req.audit()
	return nil
}

func (req *nativeRequest) serveStatus() {
	if req.r.Method != http.MethodGet {
		req.w.Header().Set("Allow", http.MethodGet)
		req.fail(http.StatusMethodNotAllowed, "method_not_allowed", "registration gate status requires GET")
		return
	}
	if req.problem != nil {
		req.fail(req.problem.status, req.problem.code, req.problem.message)
		return
	}
	if req.r.URL.RawQuery != "" || req.r.URL.ForceQuery || req.r.ContentLength != 0 || len(req.r.TransferEncoding) != 0 {
		req.fail(http.StatusBadRequest, "invalid_input", "registration gate status accepts no query or body")
		return
	}
	ctx, cancel := context.WithTimeout(req.r.Context(), time.Second)
	defer cancel()
	app, err := caddy.ActiveContext().AppIfConfigured(moduleName)
	gate, ok := app.(*Gate)
	if err != nil || !ok || gate == nil || gate.withNativeAdminRead(ctx, func(store *desiredStore) error {
		return store.db.PingContext(ctx)
	}) != nil {
		req.fail(http.StatusServiceUnavailable, "gate_unavailable", errGateUnavailable.Error())
		return
	}
	req.respond(http.StatusOK, nativeResponse{Data: nativeStatus{Ready: true}})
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
