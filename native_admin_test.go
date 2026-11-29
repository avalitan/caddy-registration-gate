package registrationgate

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeAdminReadKeepsStoreUntilStop(t *testing.T) {
	gate := &Gate{
		Database:      filepath.Join(t.TempDir(), "registrations.db"),
		ManagedAnchor: "native-admin-test",
		Namespace:     "test",
	}
	if err := gate.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := gate.Stop(); err != nil {
			t.Error(err)
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	acquired := make(chan struct{})
	release := make(chan struct{})
	readResult := make(chan error, 1)
	go func() {
		readResult <- gate.withNativeAdminRead(ctx, func(store *desiredStore) error {
			close(acquired)
			select {
			case <-release:
				return store.db.PingContext(ctx)
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-acquired:
	case err := <-readResult:
		t.Fatalf("could not acquire read: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	stopResult := make(chan error, 1)
	go func() { stopResult <- gate.Stop() }()
	for {
		err := gate.withNativeAdminRead(ctx, func(*desiredStore) error { return nil })
		if errors.Is(err, errGateUnavailable) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if gate.store.Load() == nil {
		t.Error("shutdown removed the store during an in-flight read")
	}
	close(release)
	if err := <-readResult; err != nil {
		t.Errorf("in-flight read lost the store: %v", err)
	}
	select {
	case err := <-stopResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := gate.withNativeAdminRead(t.Context(), func(*desiredStore) error { return nil }); !errors.Is(err, errGateUnavailable) {
		t.Fatalf("read after stop returned %v, want %v", err, errGateUnavailable)
	}
}
