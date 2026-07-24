// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package turn

import (
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/pion/transport/v4/test"
	"github.com/stretchr/testify/require"
)

// The confirmed allocation loss latch is part of the machine-readable health
// snapshot: after a 437 the snapshot reports the loss even though a later
// stale success recovers nothing.
func TestAllocationHealthExportsConfirmedLost(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()

	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "pion.ly", "nonce-1"),
		allocationSuccess(t, "pion.ly"),
		allocationChallenge(t, stun.CodeAllocMismatch, "pion.ly", "nonce-1"),
	)
	cl := newAllocationTaxonomyClient(t, server)

	relayedConn, err := cl.Allocate()
	require.NoError(t, err)
	defer func() { _ = relayedConn.Close() }()

	health, ok := cl.AllocationHealth()
	require.True(t, ok)
	require.False(t, health.ConfirmedLost)

	// The scripted 437 answers the first-use CreatePermission and latches the
	// confirmed loss.
	peer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 7000}
	_, err = relayedConn.WriteTo([]byte("payload"), peer)
	require.Error(t, err)

	health, ok = cl.AllocationHealth()
	require.True(t, ok)
	require.True(t, health.ConfirmedLost, "the 437 confirmed loss is part of the snapshot")
}

// The allocation health snapshot is part of the public API surface: consumers
// outside this module need the type name to declare variables and interfaces.
func TestAllocationHealthHasPublicTypeName(t *testing.T) {
	var health AllocationHealth
	require.False(t, health.ConfirmedLost)

	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "pion.ly", "nonce-1"),
		allocationSuccess(t, "pion.ly"),
	)
	cl := newAllocationTaxonomyClient(t, server)
	relayedConn, err := cl.Allocate()
	require.NoError(t, err)
	defer func() { _ = relayedConn.Close() }()

	health, ok := cl.AllocationHealth()
	require.True(t, ok)
	require.False(t, health.RefreshFailing)
}
