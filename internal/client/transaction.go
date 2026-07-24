// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package client

import (
	"net"
	"sync"
	"time"

	"github.com/pion/stun/v3"
)

const (
	maxRtxInterval time.Duration = 1600 * time.Millisecond
)

// TransactionResult is a bag of result values of a transaction.
type TransactionResult struct {
	Msg     *stun.Message
	From    net.Addr
	Retries int
	Err     error
}

// TransactionConfig is a set of config params used by NewTransaction.
type TransactionConfig struct {
	Key           string
	Raw           []byte
	To            net.Addr
	Method        stun.Method // Request method, for response method/class correlation
	Authenticated bool        // Whether the request carried MESSAGE-INTEGRITY
	// Integrity is the key that signed the request; the response is verified
	// against it even if the client credentials change while it is in flight.
	Integrity    stun.MessageIntegrity
	Interval     time.Duration
	IgnoreResult bool // True to throw away the result of this transaction (it will not be readable using WaitForResult)
}

// Transaction represents a transaction.
type Transaction struct {
	Key           string                 // Read-only
	Raw           []byte                 // Read-only
	To            net.Addr               // Read-only
	Method        stun.Method            // Read-only
	Authenticated bool                   // Read-only
	Integrity     stun.MessageIntegrity  // Read-only
	terminated    bool                   // Protected by mutex; sticky
	nRtx          int                    // Modified only by the timer thread
	interval      time.Duration          // Modified only by the timer thread
	timer         *time.Timer            // Thread-safe, set only by the creator, and stopper
	resultCh      chan TransactionResult // Thread-safe
	mutex         sync.RWMutex
}

// NewTransaction creates a new instance of Transaction.
func NewTransaction(config *TransactionConfig) *Transaction {
	var resultCh chan TransactionResult
	if !config.IgnoreResult {
		// One slot: the result is written at most once (delete-from-registry
		// precedes delivery), and a buffered write cannot wedge the listener
		// when the waiter already returned on an initial-write failure.
		resultCh = make(chan TransactionResult, 1)
	}

	return &Transaction{
		Key:           config.Key,           // Read-only
		Raw:           config.Raw,           // Read-only
		To:            config.To,            // Read-only
		Method:        config.Method,        // Read-only
		Authenticated: config.Authenticated, // Read-only
		Integrity:     config.Integrity,     // Read-only
		interval:      config.Interval,      // Modified only by the timer thread
		resultCh:      resultCh,             // Thread-safe
	}
}

// StartRtxTimer starts the transaction timer.
func (t *Transaction) StartRtxTimer(onTimeout func(tr *Transaction, nRtx int)) {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	// Terminal state is sticky: a transaction that reached its outcome — a
	// delivered response foremost — must not arm a late timer the registry
	// can no longer see.
	if t.terminated {
		return
	}

	t.timer = time.AfterFunc(t.interval, func() {
		t.mutex.Lock()
		t.nRtx++
		nRtx := t.nRtx
		t.interval *= 2
		if t.interval > maxRtxInterval {
			t.interval = maxRtxInterval
		}
		t.mutex.Unlock()
		onTimeout(t, nRtx)
	})
}

// StopRtxTimer stop the transaction timer.
func (t *Transaction) StopRtxTimer() {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	if t.timer != nil {
		t.timer.Stop()
	}
}

// WriteResult writes the result to the result channel.
func (t *Transaction) WriteResult(res TransactionResult) bool {
	if t.resultCh == nil {
		return false
	}

	t.resultCh <- res

	return true
}

// WaitForResult waits for the transaction result.
func (t *Transaction) WaitForResult() TransactionResult {
	if t.resultCh == nil {
		return TransactionResult{
			Err: errWaitForResultOnNonResultTransaction,
		}
	}

	result, ok := <-t.resultCh
	if !ok {
		result.Err = errTransactionClosed
	}

	return result
}

// markTerminal makes the terminal state sticky and releases the
// retransmission timer: a terminal transaction neither arms a new timer nor
// fires a late callback, and does not stay retained until its deadline.
func (t *Transaction) markTerminal() {
	t.mutex.Lock()
	defer t.mutex.Unlock()

	t.terminated = true
	if t.timer != nil {
		t.timer.Stop()
	}
}

// Close closes the transaction: the terminal state latches, the
// retransmission timer stops, and the result channel closes.
func (t *Transaction) Close() {
	t.markTerminal()
	if t.resultCh != nil {
		close(t.resultCh)
	}
}

// Retries returns the number of retransmission it has made.
func (t *Transaction) Retries() int {
	t.mutex.RLock()
	defer t.mutex.RUnlock()

	return t.nRtx
}

// TransactionMap is a thread-safe transaction map.
type TransactionMap struct {
	trMap map[string]*Transaction
	mutex sync.RWMutex
}

// NewTransactionMap create a new instance of the transaction map.
func NewTransactionMap() *TransactionMap {
	return &TransactionMap{
		trMap: map[string]*Transaction{},
	}
}

// Insert inserts a transaction to the map unless the key is already taken by
// a live transaction; it reports whether the transaction was inserted.
func (m *TransactionMap) Insert(key string, tr *Transaction) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if _, taken := m.trMap[key]; taken {
		return false
	}

	m.trMap[key] = tr

	return true
}

// Find looks up a transaction by its key.
func (m *TransactionMap) Find(key string) (*Transaction, bool) {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	tr, ok := m.trMap[key]

	return tr, ok
}

// Delete deletes a transaction by its key.
func (m *TransactionMap) Delete(key string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if tr, ok := m.trMap[key]; ok {
		tr.markTerminal()
	}
	delete(m.trMap, key)
}

// DeleteIf removes the key only while it still maps to the given transaction
// and reports whether it did: a cleanup racing a completed-and-reused
// transaction ID must not remove the next incarnation registered under the
// same key, and only the remover owns the terminal result delivery.
func (m *TransactionMap) DeleteIf(key string, tr *Transaction) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	if found, ok := m.trMap[key]; !ok || found != tr {
		return false
	}
	tr.markTerminal()
	delete(m.trMap, key)

	return true
}

// CloseAndDeleteAll closes and deletes all transactions.
func (m *TransactionMap) CloseAndDeleteAll() {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	for trKey, tr := range m.trMap {
		tr.Close()
		delete(m.trMap, trKey)
	}
}

// Size returns the length of the transaction map.
func (m *TransactionMap) Size() int {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	return len(m.trMap)
}
