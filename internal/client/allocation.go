// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package client

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v3"
	"github.com/pion/transport/v4"
	"github.com/pion/turn/v5/internal/proto"
)

// AllocationConfig is a set of configuration params use by NewUDPConn and NewTCPAllocation.
type AllocationConfig struct {
	Client                    Client
	RelayedAddr               net.Addr
	ServerAddr                net.Addr
	Integrity                 stun.MessageIntegrity
	Nonce                     stun.Nonce
	Username                  stun.Username
	Realm                     stun.Realm
	Lifetime                  time.Duration
	Net                       transport.Net
	Log                       logging.LeveledLogger
	PermissionRefreshInterval time.Duration
	BindingRefreshInterval    time.Duration
	BindingCheckInterval      time.Duration

	// AllocationRefreshInterval overrides the periodic allocation refresh
	// cadence; zero keeps the default of half the granted lifetime. The
	// cadence bounds how quickly a refresh against a dead allocation
	// surfaces the confirmed-loss answer in the health snapshot.
	AllocationRefreshInterval time.Duration

	// DisableChannelBind keeps the connection on Send indications for its
	// whole lifetime: no channel is ever bound. An adoptable allocation needs
	// this, because a fresh process cannot safely resume channel state.
	DisableChannelBind bool

	// MaxPermissions bounds the number of live permissions; zero is unbounded.
	MaxPermissions int

	// PermissionIdleTimeout garbage-collects permissions unused for longer than
	// this on the refresh cycle; zero disables idle collection.
	PermissionIdleTimeout time.Duration
}

type allocation struct {
	client            Client                // Read-only
	relayedAddr       net.Addr              // Read-only
	serverAddr        net.Addr              // Read-only
	permMap           *permissionMap        // Thread-safe
	integrity         stun.MessageIntegrity // Read-only
	username          stun.Username         // Read-only
	realm             stun.Realm            // Read-only
	_nonce            stun.Nonce            // Needs mutex x
	_lifetime         time.Duration         // Needs mutex x
	net               transport.Net         // Thread-safe
	refreshAllocTimer *PeriodicTimer        // Thread-safe
	refreshPermsTimer *PeriodicTimer        // Thread-safe
	readTimer         *time.Timer           // Thread-safe
	mutex             sync.RWMutex          // Thread-safe
	log               logging.LeveledLogger // Read-only

	healthMutex        sync.RWMutex // Thread-safe
	refreshFailing     bool         // Protected by healthMutex
	lastRefreshErr     error        // Protected by healthMutex
	confirmedLost      bool         // Protected by healthMutex
	permRefreshFailing bool         // Protected by healthMutex
	lastPermRefreshErr error        // Protected by healthMutex

	permissionIdleTimeout time.Duration // Read-only
}

// AllocationHealth is an immutable machine-readable snapshot of an
// allocation's local health.
type AllocationHealth struct {
	// RefreshFailing reports whether the most recent allocation refresh
	// failed and has not since recovered.
	RefreshFailing bool
	// LastRefreshErr is the cause of the most recent refresh failure, or nil
	// when the last refresh succeeded.
	LastRefreshErr error
	// ConfirmedLost reports a latched confirmed allocation loss: the server
	// answered 437 to an authenticated request of this allocation, so the
	// allocation no longer exists (RFC 8656 §5). Once set it never clears.
	ConfirmedLost bool
	// PermissionRefreshFailing reports whether the most recent periodic
	// permission refresh failed and has not since recovered; without refresh
	// the server-side permissions expire.
	PermissionRefreshFailing bool
	// LastPermissionRefreshErr is the cause of the most recent permission
	// refresh failure, or nil when the last one succeeded.
	LastPermissionRefreshErr error
	// PermissionCount is the number of live permissions.
	PermissionCount int
}

// Health returns an immutable snapshot of the allocation's local health. The
// refresh errors are stored already detached, so neither the operation's
// caller (who holds the original instance) nor a snapshot consumer can mutate
// what health reports.
func (a *allocation) Health() AllocationHealth {
	a.healthMutex.RLock()
	defer a.healthMutex.RUnlock()

	return AllocationHealth{
		RefreshFailing:           a.refreshFailing,
		LastRefreshErr:           a.lastRefreshErr,
		ConfirmedLost:            a.confirmedLost,
		PermissionRefreshFailing: a.permRefreshFailing,
		LastPermissionRefreshErr: a.lastPermRefreshErr,
		PermissionCount:          len(a.permMap.addrs()),
	}
}

// detachRefreshErr returns an immutable snapshot of a refresh error, safe to
// hand to a caller whatever the chain holds: the message is rendered once,
// every chain link keeps its identity for errors.Is, and a TurnError is
// available through errors.As as a fresh copy per call. No mutable instance
// is shared, so mutating whatever a caller unwraps cannot change the stored
// value or a later snapshot.
func detachRefreshErr(err error) error {
	if err == nil {
		return nil
	}

	det := &detachedRefreshError{msg: err.Error()}
	collectRefreshErrLinks(err, det)

	return det
}

// collectRefreshErrLinks walks the whole error chain, keeping each link's
// identity for errors.Is and deep-copying the first TurnError for errors.As.
func collectRefreshErrLinks(err error, det *detachedRefreshError) {
	for err != nil {
		det.links = append(det.links, err)
		// The chain is walked link by link, so each link is inspected
		// directly rather than through another chain search.
		if turnErr, ok := err.(*stun.TurnError); ok && det.turnErr == nil { //nolint:errorlint
			det.turnErr = copyTurnError(turnErr)
		}
		switch unwrapped := err.(type) { //nolint:errorlint // capability switch of the walk itself
		case interface{ Unwrap() error }:
			err = unwrapped.Unwrap()
		case interface{ Unwrap() []error }:
			for _, e := range unwrapped.Unwrap() {
				collectRefreshErrLinks(e, det)
			}

			return
		default:
			return
		}
	}
}

func copyTurnError(turnErr *stun.TurnError) *stun.TurnError {
	reason := append([]byte(nil), turnErr.ErrorCodeAttr.Reason...)

	return &stun.TurnError{
		StunMessageType: turnErr.StunMessageType,
		ErrorCodeAttr: stun.ErrorCodeAttribute{
			Code:   turnErr.ErrorCodeAttr.Code,
			Reason: reason,
		},
	}
}

// detachedRefreshError is the immutable snapshot form of a refresh error.
type detachedRefreshError struct {
	msg     string
	links   []error
	turnErr *stun.TurnError
}

func (d *detachedRefreshError) Error() string { return d.msg }

// Is reports whether any recorded chain link is the target, by identity: the
// links are held privately for comparison only and never handed out.
func (d *detachedRefreshError) Is(target error) bool {
	return slices.Contains(d.links, target)
}

// As exposes only the deep-copied TurnError, fresh per call; every other
// chain type stays unreachable, so a caller cannot mutate shared state.
func (d *detachedRefreshError) As(target any) bool {
	turnTarget, ok := target.(**stun.TurnError)
	if !ok || d.turnErr == nil {
		return false
	}
	*turnTarget = copyTurnError(d.turnErr)

	return true
}

// recordRefreshOutcome updates the health snapshot after a refresh attempt. A
// confirmed allocation loss (437) latches: once set, a later — possibly stale
// — success cannot clear it, so a confirmed-loss signal is never lost
// (A8 "refresh failures не губляться"). A transient failure still recovers on
// success.
func (a *allocation) recordRefreshOutcome(err error) {
	a.healthMutex.Lock()
	defer a.healthMutex.Unlock()

	if a.confirmedLost {
		return
	}

	// The loss check reads the original; the store is detached at record
	// time, because the same instance is returned to the operation's caller.
	a.refreshFailing = err != nil
	a.lastRefreshErr = detachRefreshErr(err)

	var turnErr *stun.TurnError
	if errors.As(err, &turnErr) && turnErr.ErrorCodeAttr.Code == stun.CodeAllocMismatch {
		a.confirmedLost = true
	}
}

// recordPermissionRefreshOutcome updates the health snapshot after a periodic
// permission refresh: a failure is surfaced instead of vanishing into a log,
// and a later success recovers. A 437 additionally latches the confirmed
// allocation loss through the shared CreatePermission error path.
func (a *allocation) recordPermissionRefreshOutcome(err error) {
	a.healthMutex.Lock()
	defer a.healthMutex.Unlock()

	a.permRefreshFailing = err != nil
	a.lastPermRefreshErr = detachRefreshErr(err)
}

// QuiesceLocal stops the allocation's local refresh workers without sending
// anything to the server: the server-side allocation stays alive for later
// adoption.
func (a *allocation) QuiesceLocal() {
	a.refreshAllocTimer.Stop()
	a.refreshPermsTimer.Stop()
}

// ServerAddr returns the TURN server transport address serving the
// allocation.
func (a *allocation) ServerAddr() net.Addr {
	return a.serverAddr
}

// Lifetime returns the last lifetime the server granted for the allocation.
func (a *allocation) Lifetime() time.Duration {
	return a.lifetime()
}

func (a *allocation) setNonceFromMsg(msg *stun.Message) {
	// Update nonce
	var nonce stun.Nonce
	if err := nonce.GetFrom(msg); err == nil {
		a.setNonce(nonce)
		a.log.Debug("Refresh allocation: 438, got new nonce.")
	} else {
		a.log.Warn("Refresh allocation: 438 but no nonce.")
	}
}

func (a *allocation) refreshAllocation(lifetime time.Duration, dontWait bool) error {
	msg, err := stun.Build(
		stun.TransactionID,
		stun.NewType(stun.MethodRefresh, stun.ClassRequest),
		proto.Lifetime{Duration: lifetime},
		a.username,
		a.realm,
		a.nonce(),
		a.integrity,
		stun.Fingerprint,
	)
	if err != nil {
		return fmt.Errorf("%w: %s", errFailedToBuildRefreshRequest, err.Error())
	}

	a.log.Debugf("Send refresh request (dontWait=%v)", dontWait)
	trRes, err := a.client.PerformTransaction(msg, a.serverAddr, dontWait)
	if err != nil {
		// Keep the transaction cause wrapped, not flattened to text: the
		// health snapshot must stay machine-readable so a caller can tell a
		// timeout from a write failure (errors.Is on the terminal sentinels).
		return fmt.Errorf("%w: %w", errFailedToRefreshAllocation, err)
	}

	if dontWait {
		a.log.Debug("Refresh request sent")

		return nil
	}

	a.log.Debug("Refresh request sent, and waiting response")

	res := trRes.Msg
	if res.Type.Class == stun.ClassErrorResponse {
		var code stun.ErrorCodeAttribute
		if err = code.GetFrom(res); err == nil {
			if code.Code == stun.CodeStaleNonce {
				a.setNonceFromMsg(res)

				return errTryAgain
			}

			// A non-stale-nonce error response is a refresh failure, not a
			// success: surface it instead of swallowing it.
			return &stun.TurnError{StunMessageType: res.Type, ErrorCodeAttr: code}
		}

		return fmt.Errorf("%s", res.Type) //nolint:err113
	}

	// Getting lifetime from response
	var updatedLifetime proto.Lifetime
	if err := updatedLifetime.GetFrom(res); err != nil {
		return fmt.Errorf("%w: %s", errFailedToGetLifetime, err.Error())
	}

	a.setLifetime(updatedLifetime.Duration)
	a.log.Debugf("Updated lifetime: %d seconds", int(a.lifetime().Seconds()))

	return nil
}

func (a *allocation) refreshPermissions() error {
	// Garbage-collect permissions that have been idle past the configured
	// timeout: the check and removal are atomic, so a permission revived by a
	// concurrent write is not collected.
	if a.permissionIdleTimeout > 0 {
		for _, addr := range a.permMap.deleteIdle(time.Now().Add(-a.permissionIdleTimeout)) {
			a.log.Debugf("Garbage-collected idle permission for %s", addr)
		}
	}

	// Refresh only permissions whose first-use CreatePermission completed: an
	// idle permission is being installed by its first-use owner right now, and
	// a refresh must not race it with a duplicate transaction for the peer.
	addrs := a.permMap.permittedAddrs()
	if len(addrs) == 0 {
		a.log.Debug("No permission to refresh")

		return nil
	}
	if err := a.CreatePermissions(addrs...); err != nil {
		if errors.Is(err, errTryAgain) {
			return errTryAgain
		}
		a.log.Errorf("Fail to refresh permissions: %s", err)

		return err
	}
	a.log.Debug("Refresh permissions successful")

	return nil
}

func (a *allocation) onRefreshTimers(id int) {
	a.log.Debugf("Refresh timer %d expired", id)
	switch id {
	case timerIDRefreshAlloc:
		var err error
		lifetime := a.lifetime()
		// Limit the max retries on errTryAgain to 3
		// when stale nonce returns, sencond retry should succeed
		for range maxRetryAttempts {
			err = a.refreshAllocation(lifetime, false)
			if !errors.Is(err, errTryAgain) {
				break
			}
		}
		// A refresh failure must not be swallowed into a log: surface it in
		// the machine-readable health snapshot.
		a.recordRefreshOutcome(err)
		if err != nil {
			a.log.Warnf("Failed to refresh allocation: %s", err)
		}
	case timerIDRefreshPerms:
		var err error
		for range maxRetryAttempts {
			err = a.refreshPermissions()
			if !errors.Is(err, errTryAgain) {
				break
			}
		}
		// A permission-refresh failure must not vanish into a log: without
		// refresh the server-side permissions expire and peer traffic drops
		// silently, so the outcome lives in the health snapshot.
		a.recordPermissionRefreshOutcome(err)
		if err != nil {
			a.log.Warnf("Failed to refresh permissions: %s", err)
		}
	}
}

func (a *allocation) nonce() stun.Nonce {
	a.mutex.RLock()
	defer a.mutex.RUnlock()

	return a._nonce
}

func (a *allocation) setNonce(nonce stun.Nonce) {
	a.mutex.Lock()
	defer a.mutex.Unlock()

	a.log.Debugf("Set new nonce with %d bytes", len(nonce))
	a._nonce = nonce
}

func (a *allocation) lifetime() time.Duration {
	a.mutex.RLock()
	defer a.mutex.RUnlock()

	return a._lifetime
}

func (a *allocation) setLifetime(lifetime time.Duration) {
	a.mutex.Lock()
	defer a.mutex.Unlock()

	a._lifetime = lifetime
}
