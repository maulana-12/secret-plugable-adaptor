package secret

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// OpResult holds the finished output committed to one OpCall along with
// the vault secret version used for that execution.
type OpResult struct {
	// SecretVersion is the backend version identifier of the secret used
	// when executing this call (empty when the vault reports no version).
	SecretVersion string
	// Out is the finished module output (never raw plaintext).
	Out []byte
}

// OpCall is a single-use, isolated execution handle that binds one
// request to one lifecycle and one result slot. Creating a distinct
// OpCall per request guarantees concurrent calls never mix results.
type OpCall struct {
	ctx     context.Context
	in      []byte
	started atomic.Bool
	once    sync.Once
	done    chan struct{}
	res     OpResult
	err     error
}

// NewOpCall creates a single-use OpCall with an immutable copy of in.
func NewOpCall(ctx context.Context, in []byte) *OpCall {
	if ctx == nil {
		ctx = context.Background()
	}
	return &OpCall{
		ctx:  ctx,
		in:   bytes.Clone(in),
		done: make(chan struct{}),
	}
}

func (c *OpCall) claim() bool {
	if c == nil {
		return false
	}
	return c.started.CompareAndSwap(false, true)
}

func (c *OpCall) finish(res OpResult, err error) {
	if c == nil {
		return
	}
	c.once.Do(func() {
		c.res = OpResult{
			SecretVersion: res.SecretVersion,
			Out:           bytes.Clone(res.Out),
		}
		c.err = err
		close(c.done)
	})
}

// WatchResult blocks until this OpCall finishes and invokes fn with the
// result bound exclusively to this instance. Safe to call before, during,
// or after Exec finishes (no lost wakeups). Exec must be invoked exactly
// once for this call: a WatchResult on an OpCall that is never Exec'd
// blocks forever by design (the single-use contract has no timeout).
func (c *OpCall) WatchResult(fn func(res OpResult, err error)) {
	if c == nil {
		if fn != nil {
			fn(OpResult{}, errors.New("secret: nil op call"))
		}
		return
	}
	<-c.done
	if fn != nil {
		fn(OpResult{
			SecretVersion: c.res.SecretVersion,
			Out:           bytes.Clone(c.res.Out),
		}, c.err)
	}
}

// OpRunner is the exclusive handle returned by Hub.RegisterOp. It is
// permanently bound to the registered module adaptor and its unique Ref.
type OpRunner interface {
	// Exec claims call (failing closed with ErrCallAlreadyExecuted if
	// reused), opens the module's secret inside locked RAM, runs the
	// module's Run method, wipes plaintext in defer, and commits the
	// finished result exclusively into call.
	Exec(call *OpCall) error
}

type opRunner struct {
	hub  *Hub
	name string
}

func (r *opRunner) Exec(call *OpCall) error {
	if r == nil || r.hub == nil {
		if call == nil {
			return ErrHubClosed
		}
		if !call.claim() {
			return ErrCallAlreadyExecuted
		}
		call.finish(OpResult{}, ErrHubClosed)
		return ErrHubClosed
	}
	return r.hub.execOpCall(r.name, call)
}
