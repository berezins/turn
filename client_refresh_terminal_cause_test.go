// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package turn

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/pion/turn/v5/internal/proto"
	"github.com/stretchr/testify/require"
)

const (
	proofUsername = "proof-user"
	proofPassword = "proof-pass"
	proofRealm    = "proof-realm"
	proofNonce    = "proof-nonce"
)

// proofDroppingRefreshServer performs a real UDP TURN Allocate handshake, then
// deliberately drops every allocation Refresh request so the real Client's
// retransmission state machine reaches ErrAllRetransmissionsFailed.
type proofDroppingRefreshServer struct {
	conn net.PacketConn
	done chan struct{}

	allocateRequests atomic.Int32
	refreshRequests  atomic.Int32
	closeOnce        sync.Once
	errCh            chan error
}

func newProofDroppingRefreshServer(t *testing.T) *proofDroppingRefreshServer {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") //nolint:noctx
	require.NoError(t, err)
	server := &proofDroppingRefreshServer{
		conn: conn, done: make(chan struct{}), errCh: make(chan error, 1),
	}
	go server.serve()
	t.Cleanup(server.close)

	return server
}

func (s *proofDroppingRefreshServer) report(err error) {
	select {
	case s.errCh <- err:
	default:
	}
}

func (s *proofDroppingRefreshServer) close() {
	s.closeOnce.Do(func() {
		_ = s.conn.Close()
		<-s.done
	})
}

func (s *proofDroppingRefreshServer) serve() {
	defer close(s.done)
	buf := make([]byte, 1500)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
		if err := req.Decode(); err != nil {
			s.report(fmt.Errorf("decode request: %w", err))

			continue
		}
		if req.Type.Class != stun.ClassRequest {
			continue
		}

		response := s.buildResponse(req)
		if response == nil {
			continue
		}
		if _, err := s.conn.WriteTo(response.Raw, from); err != nil {
			s.report(fmt.Errorf("write response: %w", err))

			return
		}
	}
}

// buildResponse challenges the first Allocate, accepts the second, and black
// holes every Refresh to force retransmission exhaustion.
func (s *proofDroppingRefreshServer) buildResponse(req *stun.Message) *stun.Message {
	var response *stun.Message
	var err error
	switch req.Type.Method {
	case stun.MethodAllocate:
		if s.allocateRequests.Add(1) == 1 {
			response, err = stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodAllocate, stun.ClassErrorResponse),
				stun.ErrorCodeAttribute{Code: stun.CodeUnauthorized},
				stun.NewRealm(proofRealm),
				stun.NewNonce(proofNonce),
				stun.Fingerprint,
			)
		} else {
			response, err = stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse),
				&proto.RelayedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
				proto.Lifetime{Duration: time.Second},
				stun.NewLongTermIntegrity(proofUsername, proofRealm, proofPassword),
				stun.Fingerprint,
			)
		}
	case stun.MethodRefresh:
		s.refreshRequests.Add(1)

		return nil // Deliberate black hole: force retransmission exhaustion.
	default:
		return nil
	}
	if err != nil {
		s.report(fmt.Errorf("build response: %w", err))

		return nil
	}

	return response
}

// TestProofAllocationHealthPreservesRetransmissionTerminalCause runs the whole
// chain end to end — a real Client, UDP listener, Allocate flow, refresh
// timer, transaction timers, and the AllocationHealth snapshot — and pins that
// after retransmission exhaustion the health snapshot still satisfies
// errors.Is(LastRefreshErr, ErrAllRetransmissionsFailed): the machine-readable
// terminal cause survives to health instead of being flattened to text.
func TestProofAllocationHealthPreservesRetransmissionTerminalCause(t *testing.T) {
	server := newProofDroppingRefreshServer(t)

	clientConn, err := net.ListenPacket("udp4", "127.0.0.1:0") //nolint:noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = clientConn.Close() })

	cl, err := NewClient(&ClientConfig{
		Conn: clientConn, TURNServerAddr: server.conn.LocalAddr().String(),
		Username: proofUsername, Password: proofPassword, RTO: 5 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, cl.Listen())
	t.Cleanup(cl.Close)

	relay, err := cl.Allocate()
	require.NoError(t, err, "real Client Allocate failed")
	t.Cleanup(func() { _ = relay.Close() })

	var lastErr error
	var serverFailure error
	require.Eventually(t, func() bool {
		select {
		case serverErr := <-server.errCh:
			serverFailure = serverErr

			return true
		default:
		}
		health, ok := cl.AllocationHealth()
		if ok && health.RefreshFailing && health.LastRefreshErr != nil {
			lastErr = health.LastRefreshErr

			return true
		}

		return false
	}, 5*time.Second, 10*time.Millisecond, "allocation health never reported retransmission exhaustion")

	require.NoError(t, serverFailure, "proof TURN server failed")
	requests := server.refreshRequests.Load()
	require.GreaterOrEqual(t, requests, int32(7),
		"health failed before full exhaustion: observed only %d Refresh datagrams", requests)
	t.Logf("observed %d dropped Refresh datagrams; LastRefreshErr=%q", requests, lastErr)
	require.ErrorIs(t, lastErr, ErrAllRetransmissionsFailed,
		"the machine-readable terminal cause was flattened to text on its way to health")
}
