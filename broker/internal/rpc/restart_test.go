package rpc

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"agent-broker/internal/audit"
	"agent-broker/internal/ops"
	"agent-broker/internal/policy"
)

func TestSocketDirectoryReconnect(t *testing.T) {
	if os.Getenv("WP05_RECONNECT_CLIENT") == "1" {
		// The same process keeps its directory (and mount) for both calls.
		for generation := 1; generation <= 2; generation++ {
			c := (fixture{path: "broker.sock"}).connect(t)
			resp := c.send(t, generation, "host.metrics", map[string]any{"actor_role": "owner", "actor_user_id": "usr", "workspace_id": "ws"}, 0)
			c.Close()
			if resp.Result != float64(generation) {
				t.Fatalf("wrong server: %v", resp.Result)
			}
			if generation == 1 {
				var signal [1]byte
				if _, err := io.ReadFull(os.Stdin, signal[:]); err != nil {
					t.Fatal(err)
				}
			}
		}
		return
	}
	for _, mode := range []string{"directory", "read-only-bind"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			socket := filepath.Join(dir, "broker.sock")
			log, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { log.Close() })
			firstCall := make(chan struct{})
			start := func(generation int) func() {
				p := &policy.Config{PeerUIDs: []uint32{uint32(os.Getuid())}, PeerGIDs: []uint32{uint32(os.Getgid())}}
				host := testOps(func(context.Context, string, policy.Params) (ops.Action, error) {
					return func(context.Context) (any, error) {
						if generation == 1 {
							close(firstCall)
						}
						return generation, nil
					}, nil
				})
				return serve(t, socket, Server{Handler: NewHandler(p, host, log), Peers: KernelPeer{}, Timeout: time.Second, MaxConnections: 1})
			}
			stop := start(1)
			// Pin the original inode so the filesystem cannot recycle its number.
			old := filepath.Join(t.TempDir(), "old.sock")
			if err := os.Link(socket, old); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			const testFlag = "-test.run=^TestSocketDirectoryReconnect$"
			cmd := exec.CommandContext(ctx, exe, testFlag)
			cmd.Dir = dir
			if mode == "read-only-bind" {
				if err := exec.CommandContext(ctx, "unshare", "-Ur", "-m", "--propagation", "private", "true").Run(); err != nil {
					t.Skipf("private user/mount namespaces unavailable: %v", err)
				}
				const mountClient = `mount --bind "$1" "$2" && mount -o remount,bind,ro "$2" && cd "$2" && exec "$3" "$4"`
				cmd = exec.CommandContext(ctx, "unshare", "-Ur", "-m", "--propagation", "private", "sh", "-ec", mountClient, "client", dir, t.TempDir(), exe, testFlag)
			}
			cmd.Env = append(os.Environ(), "WP05_RECONNECT_CLIENT=1")
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				stdin.Close()
				cancel()
				if cmd.ProcessState == nil {
					cmd.Wait()
				}
			}()
			select {
			case <-firstCall:
			case <-ctx.Done():
				cmd.Wait()
				t.Fatalf("client never reached first server: %s", output.String())
			}
			stop()
			start(2)
			before, err := os.Stat(old)
			if err != nil {
				t.Fatal(err)
			}
			after, err := os.Stat(socket)
			if err != nil || os.SameFile(before, after) {
				t.Fatal("expected a fresh socket inode", err)
			}
			if _, err := stdin.Write([]byte{'\n'}); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("client: %v %s", err, output.String())
			}
		})
	}
}
