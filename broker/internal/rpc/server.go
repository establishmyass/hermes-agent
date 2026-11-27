package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const MaxFrame = 1 << 20

var tooLarge = errors.New("frame too large")

// MaxFrame counts payload bytes; the delimiter is consumed separately.
func readFrame(r *bufio.Reader) ([]byte, error) {
	var frame []byte
	for {
		part, err := r.ReadSlice('\n')
		if err == nil {
			part = part[:len(part)-1]
		}
		if len(frame)+len(part) > MaxFrame {
			return nil, tooLarge
		}
		frame = append(frame, part...)
		if err == bufio.ErrBufferFull {
			if len(frame) == MaxFrame {
				c, err := r.ReadByte()
				if err == io.EOF {
					return nil, io.ErrUnexpectedEOF
				}
				if err != nil {
					return nil, err
				}
				if c != '\n' {
					return nil, tooLarge
				}
				return frame, nil
			}
			continue
		}
		if err == io.EOF && len(frame) > 0 {
			err = io.ErrUnexpectedEOF
		}
		return frame, err
	}
}

type Server struct {
	Handler        *Handler
	Peers          PeerChecker
	Timeout        time.Duration
	MaxConnections int
}

func write(conn *net.UnixConn, resp Response, deadline time.Time) error {
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	return json.NewEncoder(conn).Encode(resp)
}

func (s *Server) connection(stop, work context.Context, conn *net.UnixConn, deadline time.Time) {
	reader := bufio.NewReaderSize(conn, 16<<10)
	margin := min(s.Timeout/10, 100*time.Millisecond)
	for {
		if err := conn.SetReadDeadline(deadline.Add(-2 * margin)); err != nil {
			return
		}
		if stop.Err() != nil {
			return
		}
		frame, err := readFrame(reader)
		ctx, cancel := context.WithDeadline(work, deadline.Add(-margin))
		if err != nil {
			if stop.Err() == nil && err != io.EOF {
				msg := "Incomplete frame"
				if errors.Is(err, tooLarge) {
					msg = "Frame too large"
				}
				// A partial read may already have expired. Bound the final error write.
				write(conn, s.Handler.reject(ctx, invalidRequest, msg), deadline)
			}
			cancel()
			return
		}
		resp := s.Handler.Handle(ctx, frame)
		cancel()
		if write(conn, resp, deadline) != nil {
			return
		}
		deadline = time.Now().Add(s.Timeout)
	}
}

func (s *Server) Serve(ctx context.Context, ln *Listener) error {
	if s.Peers == nil || s.Timeout <= 0 || s.Timeout > 30*time.Second || s.MaxConnections < 1 || s.MaxConnections > 64 {
		return errors.New("invalid peer checker, timeout or connection limit")
	}
	stop, cancelStop := context.WithCancel(ctx)
	defer cancelStop()
	work, cancelWork := context.WithCancel(context.Background())
	defer cancelWork()
	closeOnStop := context.AfterFunc(stop, func() { ln.Close() })
	defer closeOnStop()
	var mu sync.Mutex
	active := make(map[*net.UnixConn]bool)
	var wg sync.WaitGroup
	var serveErr error
	// Keep room for rejection replies even when every normal connection is busy.
	slots := make(chan struct{}, s.MaxConnections+64)
accept:
	for {
		select {
		case slots <- struct{}{}:
		case <-stop.Done():
			break accept
		}
		conn, err := ln.AcceptUnix()
		if err != nil {
			<-slots
			if stop.Err() == nil {
				serveErr = err
			}
			break
		}
		deadline := time.Now().Add(s.Timeout)
		uid, gid, err := s.Peers.Credentials(conn)
		code, message := 0, ""
		mu.Lock()
		switch {
		case err != nil || !s.Handler.Policy.AllowsPeer(uid, gid):
			code, message = policyDenied, "POLICY_DENIED"
		case len(active) >= s.MaxConnections:
			code, message = rateLimited, "RATE_LIMITED"
		default:
			active[conn] = true
		}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if code != 0 {
				defer conn.Close()
				ctx, cancel := context.WithDeadline(work, deadline.Add(-min(s.Timeout/10, 100*time.Millisecond)))
				defer cancel()
				write(conn, s.Handler.reject(ctx, code, message), deadline)
				return
			}
			defer func() {
				conn.Close()
				mu.Lock()
				delete(active, conn)
				mu.Unlock()
			}()
			s.connection(stop, work, conn, deadline)
		}()
	}
	cancelStop()
	ln.Close()
	mu.Lock()
	for conn := range active {
		conn.SetReadDeadline(time.Now())
	}
	mu.Unlock()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cancelWork()
		mu.Lock()
		for conn := range active {
			conn.Close()
		}
		mu.Unlock()
	}
	return serveErr
}
