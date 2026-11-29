package registrationgate

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

func TestDrainTimeoutPrecedence(t *testing.T) {
	g := Gate{}
	var err error
	g.drainPolicy, err = compileDrainPolicy([]DrainRule{
		{Timeout: caddy.Duration(10 * time.Second)},
		{Protocol: "tcp", Timeout: caddy.Duration(20 * time.Second)},
		{Service: "example", Timeout: caddy.Duration(30 * time.Second)},
		{Service: "example", Protocol: "ssh", Timeout: caddy.Duration(40 * time.Second)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		service, protocol string
		seconds           int
	}{
		{"other", "", 10}, {"other", "tcp", 20}, {"example", "tcp", 30}, {"example", "ssh", 40},
	} {
		got := g.drainTimeout(httpService{name: test.service, l4Protocol: test.protocol})
		if got != time.Duration(test.seconds)*time.Second {
			t.Errorf("timeout for %s/%s = %s, want %ds", test.service, test.protocol, got, test.seconds)
		}
	}
	if _, err := compileDrainPolicy([]DrainRule{{Timeout: caddy.Duration(100 * time.Millisecond)}}); err == nil {
		t.Fatal("accepted a subsecond drain timeout")
	}
}

func TestTrafficTransitionAnchorsDeadlineToAcknowledgment(t *testing.T) {
	store, err := openDesiredStore(filepath.Join(t.TempDir(), "registrations.db"), testScope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Destruct() })
	ctx := context.WithValue(t.Context(), auditContextKey{}, &auditRequest{ID: "closure-test"})
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	op, err := beginHTTPChange(ctx, tx, "", "delete", 0, "prior")
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := saveRevocation(ctx, tx, revocationRequest{scope: "backend", target: "database", backend: "one", action: "drain"}, op.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO traffic_transitions (revocation_id, mode, wait_seconds) VALUES (?, 'drain', 2)", revocation.ID); err != nil {
		t.Fatal(err)
	}
	read := func() trafficTransition {
		t.Helper()
		result, err := readTrafficTransition(tx.QueryRowContext(ctx, trafficTransitionSelect+" WHERE r.id = ?", revocation.ID))
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if pending := read(); pending.NewSessions != "pending" || pending.Deadline != nil {
		t.Fatalf("a pending withdrawal reported a deadline: %+v", pending)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE http_operations SET status = 'failed' WHERE id = ?", op.id); err != nil {
		t.Fatal(err)
	}
	if failed := read(); failed.NewSessions != "withdrawal_failed" || failed.Deadline != nil {
		t.Fatalf("a rejected withdrawal reported a deadline: %+v", failed)
	}
	now := time.Unix(5000, 123*time.Millisecond.Nanoseconds())
	activated, err := activateTrafficTransitions(ctx, tx, op.id, now)
	if err != nil || !activated {
		t.Fatalf("activate transition: %v, %v", activated, err)
	}
	if draining := read(); draining.NewSessions != "withdrawn" || draining.ExistingSessions != "draining" ||
		draining.Deadline == nil || !draining.Deadline.Equal(now.Add(2*time.Second)) {
		t.Fatalf("invalid drain state after acknowledgment: %+v", draining)
	}
	activated, err = activateTrafficTransitions(ctx, tx, op.id, now.Add(time.Second))
	if err != nil || activated {
		t.Fatalf("repeat acknowledgment changed the transition: %v, %v", activated, err)
	}
	if err := reportDueTrafficTransitions(ctx, tx, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if early := read(); early.ReportedAt != nil {
		t.Fatalf("a closure outcome was reported before the deadline: %+v", early)
	}
	for range 2 {
		if err := reportDueTrafficTransitions(ctx, tx, now.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if finished := read(); finished.ExistingSessions != "closure_unavailable" || finished.ReportedAt == nil {
		t.Fatalf("invalid established-session outcome: %+v", finished)
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_events
		WHERE request_id = 'closure-test' AND revision = ? AND resource = 'backend/database/one'
		AND action = 'connection_closure' AND outcome = 'unavailable'`, op.id).Scan(&count); err != nil || count != 1 {
		t.Fatalf("closure must be correlated and recorded once: count %d, error %v", count, err)
	}
}
