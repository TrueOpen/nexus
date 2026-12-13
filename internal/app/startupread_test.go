package app

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRetryStartupReadRetriesUntilTheReadSucceeds(t *testing.T) {
	calls := 0
	err := retryStartupRead(context.Background(), nil, "test", func(context.Context) error {
		calls++
		if calls < 3 {
			return errors.New("rpc error: invalid height")
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Fatalf("err=%v calls=%d, want success on the third call", err, calls)
	}
}

func TestRetryStartupReadGivesUpWithTheContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	want := errors.New("endpoint unavailable")
	calls := 0
	err := retryStartupRead(ctx, nil, "test", func(context.Context) error { calls++; return want })
	if !errors.Is(err, want) || calls < 2 {
		t.Fatalf("err=%v calls=%d, want the read's error after more than one try", err, calls)
	}
}
