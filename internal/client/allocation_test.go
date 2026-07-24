// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package client

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v3"
	"github.com/pion/turn/v5/internal/proto"
	"github.com/stretchr/testify/assert"
)

var errTransientRefresh = errors.New("temporary refresh failure")

func newHealthTestAllocation() *allocation {
	return &allocation{permMap: newPermissionMap()}
}

// TestRecordRefreshOutcomeLatchesConfirmedLoss ensures a 437 confirmed loss is
// sticky in the health snapshot: a later refresh success — which may be a
// stale response for an allocation that has since died — must not erase it.
func TestRecordRefreshOutcomeLatchesConfirmedLoss(t *testing.T) {
	alloc := newHealthTestAllocation()

	mismatch := &stun.TurnError{
		StunMessageType: stun.NewType(stun.MethodCreatePermission, stun.ClassErrorResponse),
		ErrorCodeAttr:   stun.ErrorCodeAttribute{Code: stun.CodeAllocMismatch},
	}
	alloc.recordRefreshOutcome(mismatch)
	assert.True(t, alloc.Health().RefreshFailing)

	// A later (stale) success must not clear a confirmed loss.
	alloc.recordRefreshOutcome(nil)
	h := alloc.Health()
	assert.True(t, h.RefreshFailing, "a 437 confirmed loss must stay latched")
	assert.Error(t, h.LastRefreshErr)
}

// TestRecordRefreshOutcomeTransientFailureRecovers ensures a transient
// (non-437) refresh failure is cleared by a subsequent success.
func TestRecordRefreshOutcomeTransientFailureRecovers(t *testing.T) {
	alloc := newHealthTestAllocation()

	alloc.recordRefreshOutcome(errTransientRefresh)
	assert.True(t, alloc.Health().RefreshFailing)

	alloc.recordRefreshOutcome(nil)
	h := alloc.Health()
	assert.False(t, h.RefreshFailing, "a transient failure must recover on success")
	assert.NoError(t, h.LastRefreshErr)
}

// recordingPermissionClient records every transaction and answers each with a
// CreatePermission success, or fails with err when set.
type recordingPermissionClient struct {
	transactions []*stun.Message
	err          error
}

func (c *recordingPermissionClient) WriteTo(data []byte, _ net.Addr) (int, error) {
	return len(data), nil
}

func (c *recordingPermissionClient) PerformTransaction(
	msg *stun.Message, _ net.Addr, _ bool,
) (TransactionResult, error) {
	c.transactions = append(c.transactions, msg)
	if c.err != nil {
		return TransactionResult{}, c.err
	}
	res, err := stun.Build(
		&stun.Message{TransactionID: msg.TransactionID},
		stun.NewType(stun.MethodCreatePermission, stun.ClassSuccessResponse),
	)
	if err != nil {
		return TransactionResult{}, err
	}

	return TransactionResult{Msg: res}, nil
}

func (c *recordingPermissionClient) OnDeallocated(net.Addr) {}

// TestRefreshPermissionsSkipsInFlightFirstUse ensures the periodic permission
// refresh never starts a duplicate CreatePermission for a peer whose first-use
// CreatePermission is still in flight (exactly one CreatePermission per peer):
// only permitted permissions are refreshed.
func TestRefreshPermissionsSkipsInFlightFirstUse(t *testing.T) {
	client := &recordingPermissionClient{}
	alloc := &allocation{
		permMap: newPermissionMap(),
		client:  client,
		log:     logging.NewDefaultLoggerFactory().NewLogger("test"),
	}

	inFlight := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5000}
	permitted := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 2), Port: 5000}

	_, ok := alloc.permMap.getOrCreate(inFlight, 0, time.Now())
	assert.True(t, ok)

	assert.NoError(t, alloc.refreshPermissions())
	assert.Empty(t, client.transactions,
		"a refresh with only an in-flight first-use permission must send nothing")

	perm, ok := alloc.permMap.getOrCreate(permitted, 0, time.Now())
	assert.True(t, ok)
	perm.markPermitted()

	assert.NoError(t, alloc.refreshPermissions())
	assert.Len(t, client.transactions, 1)
	refresh := client.transactions[0]
	var peers int
	for _, attr := range refresh.Attributes {
		if attr.Type == stun.AttrXORPeerAddress {
			peers++
		}
	}
	assert.Equal(t, 1, peers, "the refresh must carry the permitted peer only")
	var peer proto.PeerAddress
	assert.NoError(t, peer.GetFrom(refresh))
	assert.True(t, peer.IP.Equal(permitted.IP),
		"the refreshed peer must be the permitted one, not the in-flight one")
}

// TestPermissionRefreshFailureSurfacesInHealth ensures a failed periodic
// permission refresh is visible in the health snapshot instead of vanishing
// into a log: without refresh the server-side permissions expire and peer
// datagrams are dropped silently. A later successful refresh recovers.
func TestPermissionRefreshFailureSurfacesInHealth(t *testing.T) {
	client := &recordingPermissionClient{}
	alloc := &allocation{
		permMap: newPermissionMap(),
		client:  client,
		log:     logging.NewDefaultLoggerFactory().NewLogger("test"),
	}
	peer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 3), Port: 5000}
	perm, ok := alloc.permMap.getOrCreate(peer, 0, time.Now())
	assert.True(t, ok)
	perm.markPermitted()

	client.err = errTransientRefresh
	alloc.onRefreshTimers(timerIDRefreshPerms)
	h := alloc.Health()
	assert.True(t, h.PermissionRefreshFailing,
		"a failed permission refresh must be visible in health")
	assert.Error(t, h.LastPermissionRefreshErr)

	client.err = nil
	alloc.onRefreshTimers(timerIDRefreshPerms)
	h = alloc.Health()
	assert.False(t, h.PermissionRefreshFailing,
		"a successful permission refresh must recover the health snapshot")
	assert.NoError(t, h.LastPermissionRefreshErr)
}

// TestHealthErrorsAreImmutableSnapshots ensures a health snapshot shares no
// mutable error instance with the allocation: mutating whatever a caller can
// unwrap must not change a later snapshot, while the message, sentinel
// identity for errors.Is, and the TurnError code stay available.
func TestHealthErrorsAreImmutableSnapshots(t *testing.T) {
	alloc := newHealthTestAllocation()

	op := &net.OpError{Op: "write", Net: "udp", Err: errTransientRefresh}
	alloc.recordPermissionRefreshOutcome(op)

	first := alloc.Health().LastPermissionRefreshErr
	assert.Error(t, first)
	assert.Contains(t, first.Error(), "write")
	assert.ErrorIs(t, first, errTransientRefresh,
		"sentinel identity must survive the snapshot")

	var extracted *net.OpError
	if errors.As(first, &extracted) {
		extracted.Op = "tampered"
	}
	second := alloc.Health().LastPermissionRefreshErr
	assert.NotContains(t, second.Error(), "tampered",
		"mutating what a caller unwraps must not change a later snapshot")

	mismatch := &stun.TurnError{
		StunMessageType: stun.NewType(stun.MethodRefresh, stun.ClassErrorResponse),
		ErrorCodeAttr:   stun.ErrorCodeAttribute{Code: stun.CodeAllocMismatch},
	}
	alloc.recordRefreshOutcome(mismatch)
	var turnErr *stun.TurnError
	assert.ErrorAs(t, alloc.Health().LastRefreshErr, &turnErr)
	assert.Equal(t, stun.CodeAllocMismatch, turnErr.ErrorCodeAttr.Code)
	turnErr.ErrorCodeAttr.Code = stun.CodeUnauthorized
	var turnErrAgain *stun.TurnError
	assert.ErrorAs(t, alloc.Health().LastRefreshErr, &turnErrAgain)
	assert.Equal(t, stun.CodeAllocMismatch, turnErrAgain.ErrorCodeAttr.Code,
		"a TurnError handed to a caller must be a fresh copy every time")
}

// TestStoredHealthErrorDetachedFromCallerMutation ensures the stored health
// error is detached when it is recorded, not only when a snapshot is read:
// the same error instance is returned to the operation's caller, and mutating
// that instance must not change what health reports afterwards.
func TestStoredHealthErrorDetachedFromCallerMutation(t *testing.T) {
	alloc := newHealthTestAllocation()

	mismatch := &stun.TurnError{
		StunMessageType: stun.NewType(stun.MethodCreatePermission, stun.ClassErrorResponse),
		ErrorCodeAttr:   stun.ErrorCodeAttribute{Code: stun.CodeAllocMismatch},
	}
	alloc.recordRefreshOutcome(mismatch)

	// The operation's caller mutates the instance it was handed.
	mismatch.ErrorCodeAttr.Code = stun.CodeUnauthorized

	var turnErr *stun.TurnError
	assert.ErrorAs(t, alloc.Health().LastRefreshErr, &turnErr)
	assert.Equal(t, stun.CodeAllocMismatch, turnErr.ErrorCodeAttr.Code,
		"health must keep the recorded 437, not the caller-mutated code")
}

// errTimeoutSentinel stands in for a retransmission-exhaustion terminal cause.
var errTimeoutSentinel = errors.New("all retransmissions failed")

// timeoutRefreshClient fails every transaction with a wrapped terminal cause,
// like a retransmission exhaustion reaching the refresh path.
type timeoutRefreshClient struct{}

func (timeoutRefreshClient) WriteTo(data []byte, _ net.Addr) (int, error) { return len(data), nil }
func (timeoutRefreshClient) PerformTransaction(
	*stun.Message, net.Addr, bool,
) (TransactionResult, error) {
	return TransactionResult{}, fmt.Errorf("perform: %w", errTimeoutSentinel)
}
func (timeoutRefreshClient) OnDeallocated(net.Addr) {}

// TestAllocationRefreshHealthKeepsTypedCause ensures a failed allocation
// refresh keeps its terminal cause machine-readable in the health snapshot:
// errors.Is must still match the wrapped sentinel, so a caller can classify
// timeout vs write instead of parsing text.
func TestAllocationRefreshHealthKeepsTypedCause(t *testing.T) {
	alloc := &allocation{
		permMap:  newPermissionMap(),
		client:   timeoutRefreshClient{},
		username: stun.NewUsername("foo"),
		realm:    stun.NewRealm("pion.ly"),
		log:      logging.NewDefaultLoggerFactory().NewLogger("test"),
	}
	alloc.setLifetime(time.Minute)

	alloc.onRefreshTimers(timerIDRefreshAlloc)

	h := alloc.Health()
	assert.True(t, h.RefreshFailing)
	assert.ErrorIs(t, h.LastRefreshErr, errTimeoutSentinel,
		"the terminal cause must stay machine-readable through the health snapshot")
}
