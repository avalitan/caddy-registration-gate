package registrationgate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

const maxDiffSnapshotBytes = 8 * 1024 * 1024
const maxDiffObjects = 100

type nativeManagedDiff struct {
	State            string         `json:"state"`
	DesiredRevision  *int64         `json:"desired_revision"`
	DesiredDigest    string         `json:"desired_digest"`
	Observed         nativeObserved `json:"observed"`
	Added            []string       `json:"added"`
	Removed          []string       `json:"removed"`
	Changed          []string       `json:"changed"`
	UnrecognizedHTTP int            `json:"unrecognized_active_http_routes"`
	Truncated        bool           `json:"truncated"`
}

func readNativeDiff(ctx context.Context, gate *Gate, store *desiredStore, sample nativeConfigObservation) (nativeManagedDiff, error) {
	diff := nativeManagedDiff{
		DesiredDigest: emptyManagedDigest, Added: []string{}, Removed: []string{}, Changed: []string{},
	}
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return diff, err
	}
	defer tx.Rollback()
	desired, err := latestNativeRevision(ctx, tx, "")
	if err != nil {
		return diff, err
	}
	var snapshot string
	if desired != nil {
		diff.DesiredRevision, diff.DesiredDigest = &desired.Revision, desired.DesiredDigest
		err := tx.QueryRowContext(ctx, `SELECT generated_config FROM config_snapshots
			WHERE revision = ? AND length(CAST(generated_config AS BLOB)) <= ?`,
			desired.Revision, maxDiffSnapshotBytes).Scan(&snapshot)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return diff, err
		}
	}
	if err := tx.Commit(); err != nil {
		return diff, err
	}

	var view *managedHTTPView
	diff.Observed, view = nativeObservedRoutes(ctx, gate, store, sample, desired, nil)
	if view == nil {
		diff.State = diff.Observed.State
		return diff, nil
	}
	if diff.Observed.Digest == diff.DesiredDigest {
		diff.State = "matches_desired"
		return diff, nil
	}
	diff.State = "different"
	desiredRoutes := []any{}
	if desired != nil {
		decoder := json.NewDecoder(strings.NewReader(snapshot))
		decoder.UseNumber()
		if err := decoder.Decode(&desiredRoutes); err != nil {
			diff.State = "snapshot_unavailable"
			return diff, nil
		}
		if hash, err := managedRoutesHash(desiredRoutes); err != nil || hash != diff.DesiredDigest {
			diff.State = "snapshot_unavailable"
			return diff, nil
		}
	}

	routes, servers := splitL4State(desiredRoutes)
	wanted, _ := managedObjectDigests(gate.Namespace, routes, servers)
	activeRoutes, _ := view.anchor["routes"].([]any)
	var activeServers map[string]any
	if view.l4 != nil {
		activeServers = view.l4.active
	}
	active, unrecognized := managedObjectDigests(gate.Namespace, activeRoutes, activeServers)
	diff.UnrecognizedHTTP = unrecognized
	for id, digest := range wanted {
		if current, exists := active[id]; !exists {
			diff.Added = append(diff.Added, id)
		} else if current != digest {
			diff.Changed = append(diff.Changed, id)
		}
	}
	for id := range active {
		if _, exists := wanted[id]; !exists {
			diff.Removed = append(diff.Removed, id)
		}
	}
	for _, results := range []*[]string{&diff.Added, &diff.Removed, &diff.Changed} {
		slices.Sort(*results)
		if len(*results) > maxDiffObjects {
			diff.Truncated = true
			*results = (*results)[:maxDiffObjects]
		}
	}
	return diff, nil
}

// Compare content internally, and only disclose IDs in the generator's namespace.
func managedObjectDigests(namespace string, routes []any, servers map[string]any) (map[string]string, int) {
	digests := make(map[string]string, len(routes)+len(servers))
	unrecognized := 0
	for _, route := range routes {
		object, _ := route.(map[string]any)
		id, _ := object["@id"].(string)
		if !managedObjectID(id, namespace+"~http~") {
			unrecognized++
			continue
		}
		digests[id], _ = managedRoutesHash([]any{route})
	}
	for id, server := range servers {
		if managedObjectID(id, namespace+"~l4~") {
			digests[id], _ = managedRoutesHash([]any{server})
		}
	}
	return digests, unrecognized
}

func managedObjectID(id, prefix string) bool {
	tail, ok := strings.CutPrefix(id, prefix)
	_, fingerprint := decodeFingerprint(tail)
	return ok && fingerprint && strings.ToLower(tail) == tail
}
