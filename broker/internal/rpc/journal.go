package rpc

import (
	"context"

	"agent-broker/internal/audit"
	"agent-broker/internal/policy"
)

type Journal interface {
	Append(audit.Event) error
	Tail(context.Context, int, int) (audit.Tail, error)
}

func NewHandler(p *policy.Config, ops Operations, j Journal) *Handler {
	return &Handler{Policy: p, Ops: ops, Audit: j, writer: make(chan struct{}, 1), reader: make(chan struct{}, 1)}
}

// File I/O (including fsync) cannot be canceled. Keep its slot until the actual
// syscall returns, even when the request has already timed out.
func waitForIO[T any](ctx context.Context, slot chan struct{}, work func() (T, error)) (T, error) {
	var zero T
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case slot <- struct{}{}:
	}
	if err := ctx.Err(); err != nil {
		<-slot
		return zero, err
	}
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-slot }()
		v, err := work()
		done <- result{v, err}
	}()
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case r := <-done:
		return r.value, r.err
	}
}
