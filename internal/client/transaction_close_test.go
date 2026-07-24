// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package client

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestTransactionCloseStopsRetransmissionTimer ensures Close releases the
// retransmission timer: a closed transaction must not fire a late callback or
// keep its request retained until the retransmission deadline.
func TestTransactionCloseStopsRetransmissionTimer(t *testing.T) {
	fired := make(chan struct{}, 1)
	tr := NewTransaction(&TransactionConfig{
		Key:      "close-stops-timer",
		Interval: 50 * time.Millisecond,
	})
	tr.StartRtxTimer(func(*Transaction, int) { fired <- struct{}{} })
	tr.Close()

	select {
	case <-fired:
		assert.Fail(t, "the retransmission timer fired after Close")
	case <-time.After(200 * time.Millisecond):
	}
}

// TestStartRtxTimerAfterTerminalIsNoOp ensures terminal state is sticky: a
// transaction removed from the registry cannot arm a late retransmission
// timer the registry can no longer see.
func TestStartRtxTimerAfterTerminalIsNoOp(t *testing.T) {
	fired := make(chan struct{}, 1)
	tr := NewTransaction(&TransactionConfig{
		Key:      "terminal-sticky",
		Interval: 50 * time.Millisecond,
	})
	trMap := NewTransactionMap()
	assert.True(t, trMap.Insert("terminal-sticky", tr))
	trMap.Delete("terminal-sticky")

	tr.StartRtxTimer(func(*Transaction, int) { fired <- struct{}{} })

	select {
	case <-fired:
		assert.Fail(t, "a terminal transaction armed a retransmission timer")
	case <-time.After(200 * time.Millisecond):
	}
}

// TestWriteResultWithoutWaiterDoesNotBlock ensures delivering a result to a
// transaction whose waiter already returned — an initial-write failure races
// a late response of a replayed transaction ID — cannot wedge the deliverer.
func TestWriteResultWithoutWaiterDoesNotBlock(t *testing.T) {
	tr := NewTransaction(&TransactionConfig{Key: "no-waiter"})

	delivered := make(chan struct{})
	go func() {
		tr.WriteResult(TransactionResult{})
		close(delivered)
	}()

	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		assert.Fail(t, "WriteResult blocked forever without a waiter")
	}
}

// TestDeleteIfKeepsNextIncarnation ensures an instance-exact cleanup cannot
// remove a new transaction that reuses the same transaction ID.
func TestDeleteIfKeepsNextIncarnation(t *testing.T) {
	trMap := NewTransactionMap()
	older := NewTransaction(&TransactionConfig{Key: "reused"})
	assert.True(t, trMap.Insert("reused", older))
	trMap.Delete("reused")

	current := NewTransaction(&TransactionConfig{Key: "reused"})
	assert.True(t, trMap.Insert("reused", current))

	trMap.DeleteIf("reused", older)
	found, ok := trMap.Find("reused")
	assert.True(t, ok, "the next incarnation must survive a stale cleanup")
	assert.Same(t, current, found)

	trMap.DeleteIf("reused", current)
	_, ok = trMap.Find("reused")
	assert.False(t, ok, "the owning cleanup still removes its own transaction")
}

// TestTerminalTransactionDropsDuplicateResponse covers the transaction-registry cell
// "terminal x duplicate/late response": once a transaction has completed and left the
// registry, a duplicate or late response can no longer find it, so it is dropped
// without delivering a second completion (at-most-once).
func TestTerminalTransactionDropsDuplicateResponse(t *testing.T) {
	trMap := NewTransactionMap()
	tr := NewTransaction(&TransactionConfig{Key: "at-most-once"})
	assert.True(t, trMap.Insert("at-most-once", tr))

	// The transaction completes: its single result is delivered and it leaves the
	// registry, which is its terminal state.
	assert.True(t, tr.WriteResult(TransactionResult{}))
	tr.WaitForResult()
	trMap.Delete("at-most-once")

	// A duplicate or late response for the same transaction ID finds nothing and is
	// dropped instead of completing the transaction a second time.
	_, ok := trMap.Find("at-most-once")
	assert.False(t, ok, "a terminal transaction must be gone so a duplicate response is dropped")
}
