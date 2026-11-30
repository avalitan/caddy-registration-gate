package registrationgate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func matchNativeInventory(tail string) nativeReadRoute {
	parts := strings.Split(tail, "/")
	switch len(parts) {
	case 1:
		switch parts[0] {
		case "services", "principals", "revocations", "takeovers", "leases", "listeners", "policies":
			return nativeReadRoute{action: parts[0], collection: true}
		}
	case 2, 3, 4:
		if !configName.MatchString(parts[1]) {
			break
		}
		if len(parts) == 2 {
			switch parts[0] {
			case "services", "principals", "policies":
				return nativeReadRoute{action: parts[0], target: parts[1]}
			}
		} else if len(parts) == 3 {
			switch parts[0] + "/" + parts[2] {
			case "services/backends", "services/delegations", "principals/credentials",
				"principals/services", "principals/backends":
				return nativeReadRoute{action: parts[0] + "/" + parts[2], parent: parts[1], target: parts[1], collection: true}
			}
		} else if parts[0] == "services" && parts[2] == "backends" && configName.MatchString(parts[3]) {
			return nativeReadRoute{action: "services/backends", parent: parts[1], target: parts[3]}
		}
	}
	return nativeReadRoute{}
}

func (r nativeReadRoute) cursorScope() string {
	scope := r.action
	if r.filter != "" {
		scope += ":" + r.filter
	}
	if r.parent != "" {
		digest := sha256.Sum256([]byte(r.parent))
		return scope + ":" + hex.EncodeToString(digest[:])
	}
	return scope
}

func (r *nativeReadRoute) inventoryQuery(raw string) (string, *apiProblem) {
	var field string
	switch r.action {
	case "services":
		field = "type"
	case "leases":
		field = "expired"
	default:
		return raw, nil
	}
	query, err := url.ParseQuery(raw)
	if err != nil {
		return "", invalidInput("invalid inventory query")
	}
	values, present := query[field]
	if !present {
		return raw, nil
	}
	if len(values) != 1 || (field == "type" && values[0] != "http" && values[0] != "tcp") ||
		(field == "expired" && values[0] != "true") {
		return "", invalidInput("invalid inventory filter")
	}
	r.filter = values[0]
	query.Del(field)
	return query.Encode(), nil
}

func nativeInventory(ctx context.Context, g *Gate, db *sql.DB, route nativeReadRoute, sample nativeConfigObservation) (nativeResponse, error) {
	if route.action == "policies" {
		return nativePolicies(g, route)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nativeResponse{}, err
	}
	defer tx.Rollback()

	switch route.action {
	case "services", "principals/services":
		return nativeServices(ctx, tx, route)
	case "services/backends", "principals/backends":
		return nativeBackends(ctx, tx, route)
	case "principals":
		return nativePrincipals(ctx, tx, route)
	case "principals/credentials":
		return nativeCredentials(ctx, tx, route)
	case "revocations":
		return nativeRevocations(ctx, tx, route)
	case "takeovers":
		return nativeTakeovers(ctx, tx, route)
	case "services/delegations":
		return nativeDelegations(ctx, tx, route)
	case "leases":
		return nativeLeases(ctx, tx, route)
	case "listeners":
		return nativeListeners(ctx, tx, g, route, sample)
	}
	return nativeResponse{}, sql.ErrNoRows
}

// The last selected column may be used as the cursor key if it differs from the
// public ID. All inventory lists use unique, ascending keys.
func inventoryPage[T any](ctx context.Context, tx *sql.Tx, route nativeReadRoute, query string, args []any,
	scan func(rowScanner) (string, T, error)) (nativeResponse, error) {
	rows, err := tx.QueryContext(ctx, query, append(args, route.after, route.limit+1)...)
	if err != nil {
		return nativeResponse{}, err
	}
	defer rows.Close()
	data := make([]T, 0, route.limit)
	var key, next string
	for rows.Next() {
		if len(data) == route.limit {
			next = nativePageCursor(route.cursorScope(), key)
			break
		}
		last, item, err := scan(rows)
		if err != nil {
			return nativeResponse{}, err
		}
		data, key = append(data, item), last
	}
	return nativeResponse{Data: data, NextCursor: next}, rows.Err()
}

func inventoryParent(ctx context.Context, tx *sql.Tx, query, name string) error {
	var exists int
	return tx.QueryRowContext(ctx, query, name).Scan(&exists)
}

func inventoryVersion(data any, revision int64) nativeResponse {
	response := nativeResponse{Data: data}
	if revision > 0 {
		response.Revision, response.etag = &revision, revisionETag(revision)
	}
	return response
}

func inventoryTime(value int64) time.Time { return time.Unix(value, 0).UTC() }

func inventoryOptionalTime(value *int64) *time.Time {
	if value == nil {
		return nil
	}
	t := inventoryTime(*value)
	return &t
}

func inventoryNumericKey(id int64) string {
	value := strconv.FormatInt(id, 10)
	return strings.Repeat("0", 20-len(value)) + value
}

func inventoryLeaseID(key string) string {
	return "lease_" + base64.RawURLEncoding.EncodeToString([]byte(key))
}
