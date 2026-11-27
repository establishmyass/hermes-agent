package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"agent-broker/internal/audit"
	"agent-broker/internal/ops"
	"agent-broker/internal/policy"
	"agent-broker/internal/rpc"
)

func run() error {
	socket := flag.String("socket", "/run/agent-broker/broker.sock", "Unix socket in a host-owned directory")
	lock := flag.String("lock-file", "/run/agent-broker-lock/broker.lock", "startup lock in an unmounted broker-owned 0700 directory")
	gid := flag.Int("socket-gid", os.Getegid(), "socket group ID")
	path := flag.String("policy", "/etc/agent-broker/policy.yaml", "host policy (JSON subset of YAML)")
	insecure := flag.Bool("dev-insecure-policy", false, "allow a test policy with insecure ownership or mode")
	auditPath := flag.String("audit", "/var/log/agent-broker/audit.jsonl", "audit log in a host-owned directory")
	timeout := flag.Duration("timeout", 30*time.Second, "request deadline including read, operation and write (maximum 30s)")
	maxConn := flag.Int("max-connections", 64, "maximum active connections (1-64)")
	engine := flag.String("container-runtime", "docker", "local socket client: docker or podman")
	flag.Parse()
	c, err := policy.Load(*path, *insecure)
	if err != nil {
		return err
	}
	host, err := ops.New(c, ops.Local{}, *engine)
	if err != nil {
		return err
	}
	journal, err := audit.Open(*auditPath)
	if err != nil {
		return err
	}
	defer journal.Close()
	ctx, done := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer done()
	ln, err := rpc.Listen(*socket, *gid, *lock)
	if err != nil {
		return err
	}
	defer ln.Close()
	s := rpc.Server{Handler: rpc.NewHandler(c, host, journal), Peers: rpc.KernelPeer{}, Timeout: *timeout, MaxConnections: *maxConn}
	return s.Serve(ctx, ln)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
