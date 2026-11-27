package rpc

import (
	"context"
	"errors"
	"maps"
	"net"
	"testing"
	"time"

	"agent-broker/internal/audit"
	"agent-broker/internal/ops"
	"agent-broker/internal/policy"
)

func TestTier1CredentialScope(t *testing.T) {
	f := setup(t, KernelPeer{}, time.Second, 1, nil)
	c := f.connect(t)
	base := map[string]any{"actor_user_id": "operator", "actor_role": "owner", "workspace_id": "ops", "preset_name": "check", "args": []string{"first", "second"}}
	const method = "script.run"
	now := time.Now().Unix()
	valid := ownerToken(f.key, "1", method, base, now+60)
	for _, tc := range []struct {
		name, token string
		id          int
		change      map[string]any
	}{
		{"bare owner", "", 1, nil}, {"malformed", "junk", 1, nil}, {"invalid signature", ownerToken(make([]byte, 32), "1", method, base, now+60), 1, nil},
		{"expired", ownerToken(f.key, "1", method, base, now-1), 1, nil}, {"long lived", ownerToken(f.key, "1", method, base, now+3600), 1, nil},
		{"other method", ownerToken(f.key, "1", "proxy.reload", base, now+60), 1, nil}, {"other request", valid, 2, nil},
		{"other actor", valid, 1, map[string]any{"actor_user_id": "someone"}}, {"other workspace", valid, 1, map[string]any{"workspace_id": "other"}},
		{"member", valid, 1, map[string]any{"actor_role": "member"}}, {"changed arguments", valid, 1, map[string]any{"args": []string{"second", "first"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := maps.Clone(base)
			maps.Copy(p, tc.change)
			if tc.token != "" {
				p["tier1_owner_token"] = tc.token
			}
			c.send(t, tc.id, method, p, policyDenied)
			if f.runner.count() != 0 {
				t.Fatal("denied request reached the host")
			}
		})
	}
	base["tier1_owner_token"] = valid
	c.send(t, 1, method, base, 0)
	if f.runner.count() != 1 {
		t.Fatal("missing authorized call")
	}
}

func TestUnconfiguredTier1KeyDeniesSignedOwner(t *testing.T) {
	f := setup(t, KernelPeer{}, time.Second, 1, nil, func(s *Server) {
		peers := s.Handler.Policy
		s.Handler.Policy = &policy.Config{PeerUIDs: peers.PeerUIDs, PeerGIDs: peers.PeerGIDs, Units: peers.Units}
	})
	p := map[string]any{"actor_user_id": "usr", "actor_role": "owner", "workspace_id": "ws", "unit": "fixture.service"}
	p["tier1_owner_token"] = ownerToken(f.key, "1", "systemd.restart", p, time.Now().Unix()+60)
	f.connect(t).send(t, 1, "systemd.restart", p, policyDenied)
	if f.runner.count() != 0 {
		t.Fatal("mutation dispatched without a host key")
	}
}

func TestMutationJournalOrderAndOutcome(t *testing.T) {
	for _, outcome := range []string{"completed", "failed", "timeout"} {
		t.Run(outcome, func(t *testing.T) {
			var journal *audit.Log
			host := testOps(func(_ context.Context, _ string, _ policy.Params) (ops.Action, error) {
				return func(ctx context.Context) (any, error) {
					tail, err := journal.Tail(ctx, 2, 65536)
					if err != nil || !tail.ChainOK || len(tail.Entries) != 1 || tail.Entries[0].Decision != "allow" || tail.Entries[0].RequestID != "83" {
						t.Error("authorization missing at dispatch", tail, err)
					}
					switch outcome {
					case "timeout":
						<-ctx.Done()
						return nil, ctx.Err()
					case "failed":
						return nil, errors.New("fixture failure")
					}
					return "ok", nil
				}, nil
			})
			f := setup(t, KernelPeer{}, 500*time.Millisecond, 1, host, func(s *Server) { journal = s.Handler.Audit.(*audit.Log) })
			params := map[string]any{"actor_user_id": "operator", "actor_role": "owner", "workspace_id": "ws", "unit": "fixture.service"}
			params["tier1_owner_token"] = ownerToken(f.key, "83", "systemd.restart", params, time.Now().Unix()+60)
			code := 0
			decision := "completed"
			if outcome != "completed" {
				code = internalError
				decision = "failed"
			}
			f.connect(t).send(t, 83, "systemd.restart", params, code)
			tail, err := f.log.Tail(context.Background(), 3, 65536)
			if err != nil || !tail.ChainOK || len(tail.Entries) != 2 {
				t.Fatal(tail, err)
			}
			auth, completion := tail.Entries[0], tail.Entries[1]
			if completion.Decision != decision || completion.ErrorCode != code || completion.RequestID != auth.RequestID || completion.PrevHash != auth.Hash {
				t.Fatal(completion)
			}
		})
	}
}

type stalledJournal struct {
	Journal
	started, release, finished chan struct{}
}

func (j *stalledJournal) Append(e audit.Event) error {
	if e.RequestID == "" {
		defer close(j.finished)
		close(j.started)
		<-j.release
	}
	return j.Journal.Append(e)
}

type peerFunc func(*net.UnixConn) (uint32, uint32, error)

func (f peerFunc) Credentials(c *net.UnixConn) (uint32, uint32, error) { return f(c) }

func TestBlockedJournalBoundsRejectionsAndRequests(t *testing.T) {
	const budget = 600 * time.Millisecond
	second := make(chan struct{})
	n := 0
	peers := peerFunc(func(c *net.UnixConn) (uint32, uint32, error) {
		n++
		if n == 1 {
			return 0, 0, errors.New("fixture rejection")
		}
		if n == 2 {
			close(second)
		}
		return (KernelPeer{}).Credentials(c)
	})
	j := &stalledJournal{started: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{})}
	f := setup(t, peers, budget, 2, nil, func(s *Server) { j.Journal = s.Handler.Audit; s.Handler.Audit = j })
	rejected := f.connect(t)
	select {
	case <-j.started:
	case <-time.After(time.Second):
		t.Fatal("rejection never reached journal")
	}
	defer func() { close(j.release); <-j.finished }()
	start := time.Now()
	allowed := f.connect(t)
	select {
	case <-second:
	case <-time.After(budget / 2):
		t.Fatal("accept waited for rejection audit")
	}
	p := map[string]any{"actor_role": "owner", "actor_user_id": "operator", "workspace_id": "ws", "unit": "fixture.service"}
	p["tier1_owner_token"] = ownerToken(f.key, "1", "systemd.restart", p, time.Now().Unix()+60)
	allowed.send(t, 1, "systemd.restart", p, internalError)
	rejected.reply(t, internalError)
	if elapsed := time.Since(start); elapsed > budget+100*time.Millisecond {
		t.Fatalf("request exceeded deadline: %v", elapsed)
	}
	if f.runner.count() != 0 {
		t.Fatal("mutation ran with stalled journal")
	}
}
