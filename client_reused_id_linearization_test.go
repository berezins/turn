// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package turn

import (
	"encoding/base64"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/require"
)

var errProofInitialWrite = errors.New("proof: first write fails")

const proofStepTimeout = time.Second

// proofGatedAddr pauses response validation after handleSTUNMessage has looked
// up the old transaction while it is still holding Client.mutexTrMap.
type proofGatedAddr struct {
	value   string
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newProofGatedAddr(value string) *proofGatedAddr {
	return &proofGatedAddr{
		value: value, entered: make(chan struct{}), release: make(chan struct{}),
	}
}

func (*proofGatedAddr) Network() string { return "udp" }

func (a *proofGatedAddr) String() string {
	a.once.Do(func() { close(a.entered) })
	<-a.release

	return a.value
}

// proofStagedWriteConn creates the other two deterministic scheduling points:
// the old incarnation's initial write fails on command, while the new
// incarnation remains inside its successful initial write until released.
type proofStagedWriteConn struct {
	net.PacketConn
	writes atomic.Int32

	firstEntered   chan struct{}
	firstRelease   chan struct{}
	secondEntered  chan struct{}
	secondRelease  chan struct{}
	secondReturned chan struct{}

	firstReleaseOnce  sync.Once
	secondReleaseOnce sync.Once
}

func newProofStagedWriteConn(pc net.PacketConn) *proofStagedWriteConn {
	return &proofStagedWriteConn{
		PacketConn:   pc,
		firstEntered: make(chan struct{}), firstRelease: make(chan struct{}),
		secondEntered: make(chan struct{}), secondRelease: make(chan struct{}),
		secondReturned: make(chan struct{}),
	}
}

func (c *proofStagedWriteConn) releaseFirst() {
	c.firstReleaseOnce.Do(func() { close(c.firstRelease) })
}

func (c *proofStagedWriteConn) releaseSecond() {
	c.secondReleaseOnce.Do(func() { close(c.secondRelease) })
}

func (c *proofStagedWriteConn) WriteTo(payload []byte, _ net.Addr) (int, error) {
	switch c.writes.Add(1) {
	case 1:
		close(c.firstEntered)
		<-c.firstRelease

		return 0, errProofInitialWrite
	case 2:
		close(c.secondEntered)
		<-c.secondRelease
		close(c.secondReturned)

		return len(payload), nil
	default:
		return len(payload), nil
	}
}

func proofWait(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(proofStepTimeout):
		require.FailNowf(t, "timed out", "waiting for %s", what)
	}
}

func proofWaitError(t *testing.T, what string, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(proofStepTimeout):
		require.FailNowf(t, "timed out", "waiting for %s", what)

		return nil
	}
}

// proofReusedIDHarness carries the shared state of the reused-ID
// linearization scenario between its stages.
type proofReusedIDHarness struct {
	conn     *proofStagedWriteConn
	client   *Client
	request  *stun.Message
	response *stun.Message
	key      string
}

func newProofReusedIDHarness(t *testing.T) *proofReusedIDHarness {
	t.Helper()
	rawConn, err := net.ListenPacket("udp4", "127.0.0.1:0") //nolint:noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawConn.Close() })

	conn := newProofStagedWriteConn(rawConn)
	cl, err := NewClient(&ClientConfig{Conn: conn, RTO: time.Hour})
	require.NoError(t, err)
	t.Cleanup(cl.Close)
	t.Cleanup(conn.releaseFirst)
	t.Cleanup(conn.releaseSecond)

	transactionID := [stun.TransactionIDSize]byte{
		0x52, 0x45, 0x55, 0x53, 0x45, 0x44, 0x2d, 0x49, 0x44, 0x2d, 0x41, 0x21,
	}
	request := &stun.Message{Type: stun.BindingRequest, TransactionID: transactionID}
	request.Encode()
	response, err := stun.Build(
		&stun.Message{TransactionID: transactionID},
		stun.BindingSuccess,
		&stun.XORMappedAddress{IP: net.IPv4(192, 0, 2, 10), Port: 5000},
	)
	require.NoError(t, err)

	return &proofReusedIDHarness{
		conn:     conn,
		client:   cl,
		request:  request,
		response: response,
		key:      base64.StdEncoding.EncodeToString(transactionID[:]),
	}
}

// TestProofRegistryReusedIDResponseCannotOrphanNewWaiter pins this invariant:
// every transaction-registry mutation linearizes on Client.mutexTrMap and
// cleanup is instance-exact. Without it this forced order becomes possible —
// the split-brain registry defect:
//
//	response Find(old) [mutexTrMap held]
//	old initial-write Delete(key)
//	Insert(key, new); new initial write begins
//	response Delete(key) terminalizes new; response result goes to old
//
// The recovery replay of a persisted Allocate transaction reuses its
// transaction ID by design, so an orphaned new incarnation would wedge that
// replay forever. While the response is gated inside validation, neither the
// old cleanup nor the new Insert may cross mutexTrMap; after release the new
// transaction must remain registered and its own response must complete its
// waiter.
func TestProofRegistryReusedIDResponseCannotOrphanNewWaiter(t *testing.T) {
	harness := newProofReusedIDHarness(t)
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478}

	firstDone := make(chan error, 1)
	go func() {
		_, performErr := harness.client.PerformTransaction(harness.request, to, false)
		firstDone <- performErr
	}()
	proofWait(t, "old initial write", harness.conn.firstEntered)

	oldTr, ok := harness.client.trMap.Find(harness.key)
	require.True(t, ok, "old transaction was not registered")

	from := newProofGatedAddr(to.String())
	responseDone := make(chan error, 1)
	go func() { responseDone <- harness.client.handleSTUNMessage(harness.response.Raw, from) }()
	proofWait(t, "response validation after Find(old)", from.entered)

	// Let the old initial write fail while the response owns mutexTrMap.
	harness.conn.releaseFirst()
	select {
	case firstErr := <-firstDone:
		require.ErrorIs(t, firstErr, errProofInitialWrite)
		require.FailNow(t, "old initial-write cleanup crossed mutexTrMap while response validation was gated")
	case <-time.After(500 * time.Millisecond):
		t.Log("invariant observed: old initial-write cleanup is serialized behind response mutexTrMap")
	}

	secondDone := make(chan error, 1)
	go func() {
		_, performErr := harness.client.PerformTransaction(harness.request, to, false)
		secondDone <- performErr
	}()
	select {
	case <-harness.conn.secondEntered:
		require.FailNow(t, "new Insert crossed mutexTrMap while response validation was gated")
	case <-time.After(150 * time.Millisecond):
		t.Log("invariant observed: reused-ID Insert is serialized behind response mutexTrMap")
	}

	// Releasing the response lets its exact old instance complete; old cleanup
	// cannot remove whichever incarnation owns the key afterward.
	close(from.release)
	require.NoError(t, proofWaitError(t, "serialized old response handler", responseDone))
	require.ErrorIs(t, proofWaitError(t, "serialized old cleanup", firstDone), errProofInitialWrite)
	proofWait(t, "new initial write after response linearization", harness.conn.secondEntered)

	newTr, found := harness.client.trMap.Find(harness.key)
	require.True(t, found, "new reused-ID incarnation is not registered")
	require.NotSame(t, oldTr, newTr, "new reused-ID incarnation must be a fresh registration")

	harness.conn.releaseSecond()
	proofWait(t, "new initial write return", harness.conn.secondReturned)
	require.NoError(t, harness.client.handleSTUNMessage(harness.response.Raw, to))
	require.NoError(t, proofWaitError(t, "new waiter completion", secondDone))
	require.Equal(t, 0, harness.client.trMap.Size(), "registry leaked transactions")
}
