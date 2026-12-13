package app

import (
	"context"
	"log/slog"
	"time"
)

// Backoff of retryStartupRead: the first retry after startupReadFirstBackoff, doubling up to
// startupReadMaxBackoff.
const (
	startupReadFirstBackoff = 250 * time.Millisecond
	startupReadMaxBackoff   = 2 * time.Second
)

// retryStartupRead runs read until it succeeds or ctx is done, and returns its last error. The
// chain values Nexus reads once at startup used to be read once: a node that had just restarted
// answers its first queries with "invalid height" until it commits a block of its own, and Nexus
// then exited. Each try gets the remaining ctx; between tries it backs off.
func retryStartupRead(ctx context.Context, log *slog.Logger, what string, read func(context.Context) error) error {
	backoff := startupReadFirstBackoff
	for attempt := 1; ; attempt++ {
		err := read(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		if log != nil {
			log.Warn("startup chain read failed; retrying", "what", what, "attempt", attempt, "retry_in", backoff, "err", err)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
		backoff = min(2*backoff, startupReadMaxBackoff)
	}
}
