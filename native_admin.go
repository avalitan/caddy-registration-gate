package registrationgate

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/caddyserver/caddy/v2"
)

const nativeStatusPath = "/gate/v1/status"

var errGateUnavailable = errors.New("registration gate is unavailable")

type nativeAdmin struct{}

func (nativeAdmin) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "admin.api." + moduleName,
		New: func() caddy.Module { return nativeAdmin{} },
	}
}

func (nativeAdmin) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{{
		Pattern: nativeStatusPath,
		Handler: caddy.AdminHandlerFunc(serveNativeStatus),
	}}
}

func serveNativeStatus(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != nativeStatusPath {
		writeNativeError(w, http.StatusNotFound, "not_found", "unknown registration gate endpoint")
		return nil
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeNativeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "registration gate status requires GET")
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	app, err := caddy.ActiveContext().AppIfConfigured(moduleName)
	gate, ok := app.(*Gate)
	if err != nil || !ok || gate == nil || gate.withNativeAdminRead(ctx, func(store *desiredStore) error {
		return store.db.PingContext(ctx)
	}) != nil {
		writeNativeError(w, http.StatusServiceUnavailable, "gate_unavailable", errGateUnavailable.Error())
		return nil
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"data": map[string]bool{"ready": true}})
	return nil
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

func writeNativeError(w http.ResponseWriter, status int, code, message string) {
	writeAPIJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}

var _ caddy.AdminRouter = nativeAdmin{}
