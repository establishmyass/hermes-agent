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

func (s *Server) connection(stop, work context.Context, conn *net.UnixConn) {
	reader := bufio.NewReaderSize(conn, 16<<10)
	for {
		deadline := time.Now().Add(s.Timeout)
		if err := conn.SetReadDeadline(deadline); err != nil {
			return
		}
		if stop.Err() != nil {
			return
		}
		frame, err := readFrame(reader)
		if err != nil {
			if stop.Err() == nil && err != io.EOF {
				msg := "Incomplete frame"
				if errors.Is(err, tooLarge) {
					msg = "Frame too large"
				}
				// A partial read may already have expired. Bound the final error write.
				write(conn, s.Handler.reject(invalidRequest, msg), time.Now().Add(min(s.Timeout, 100*time.Millisecond)))
			}
			return
		}
		// Reserve time in the same request budget to report operation timeouts.
		ctx, cancel := context.WithDeadline(work, deadline.Add(-min(s.Timeout/10, 100*time.Millisecond)))
		resp := s.Handler.Handle(ctx, frame)
		cancel()
		if write(conn, resp, deadline) != nil {
			return
		}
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
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if stop.Err() == nil {
				serveErr = err
			}
			break
		}
		uid, gid, err := s.Peers.Credentials(conn)
		if err != nil || !s.Handler.Policy.AllowsPeer(uid, gid) {
			write(conn, s.Handler.reject(policyDenied, "POLICY_DENIED"), time.Now().Add(s.Timeout))
			conn.Close()
			continue
		}
		mu.Lock()
		if len(active) >= s.MaxConnections {
			mu.Unlock()
			write(conn, s.Handler.reject(rateLimited, "RATE_LIMITED"), time.Now().Add(s.Timeout))
			conn.Close()
			continue
		}
		active[conn] = true
		wg.Add(1)
		mu.Unlock()
		go func() {
			defer wg.Done()
			defer func() {
				conn.Close()
				mu.Lock()
				delete(active, conn)
				mu.Unlock()
			}()
			s.connection(stop, work, conn)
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
