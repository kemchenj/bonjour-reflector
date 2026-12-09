package protocol

import (
	"context"

	"github.com/Gandem/bonjour-reflector/internal/netx"
)

// Runtime carries shared infrastructure passed into each Protocol on Open.
type Runtime struct {
	Endpoints *netx.Endpoints
	Logger    *netx.AsyncLogger
	Debug     bool
}

// Protocol defines a pluggable cross-VLAN discovery reflector (homogeneous or
// heterogeneous). Open acquires sockets synchronously so startup errors fail
// fast before entering packet loops.
type Protocol interface {
	Name() string
	Open(ctx context.Context, rt Runtime) (Runner, error)
}

// Runner executes an opened Protocol until ctx is cancelled or Close is called.
type Runner interface {
	Run(ctx context.Context) error
	Close()
}
