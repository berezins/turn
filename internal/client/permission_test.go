// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package client

import (
	"net"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestPermission(t *testing.T) {
	t.Run("Getter and setter", func(t *testing.T) {
		perm := &permission{}

		assert.Equal(t, permStateIdle, perm.state())
		perm.markPermitted()
		assert.Equal(t, permStatePermitted, perm.state())
	})
}

func TestPermissionMap(t *testing.T) {
	t.Run("Basic operations", func(t *testing.T) {
		pm := newPermissionMap()
		assert.NotNil(t, pm)
		assert.NotNil(t, pm.permMap)

		perm1 := &permission{st: permStateIdle}
		perm2 := &permission{st: permStatePermitted}
		perm3 := &permission{st: permStateIdle}
		udpAddr1, _ := net.ResolveUDPAddr("udp", "1.2.3.4:5000")
		udpAddr2, _ := net.ResolveUDPAddr("udp", "5.6.7.8:8888")
		tcpAddr, _ := net.ResolveTCPAddr("tcp", "7.8.9.10:5000")
		assert.True(t, pm.insert(udpAddr1, perm1))
		assert.Equal(t, 1, len(pm.permMap))
		assert.True(t, pm.insert(udpAddr2, perm2))
		assert.Equal(t, 2, len(pm.permMap))
		assert.True(t, pm.insert(tcpAddr, perm3))
		assert.Equal(t, 3, len(pm.permMap))

		perms, ok := pm.find(udpAddr1)
		assert.True(t, ok)
		assert.Equal(t, perm1, perms)
		assert.Equal(t, permStateIdle, perms.st)

		perms, ok = pm.find(udpAddr2)
		assert.True(t, ok)
		assert.Equal(t, perm2, perms)
		assert.Equal(t, permStatePermitted, perms.st)

		perms, ok = pm.find(tcpAddr)
		assert.True(t, ok)
		assert.Equal(t, perm3, perms)
		assert.Equal(t, permStateIdle, perms.st)

		addrs := pm.addrs()
		ips := []net.IP{}

		for _, addr := range addrs {
			switch addr.(type) {
			case *net.UDPAddr:
				addr, err := net.ResolveUDPAddr(addr.Network(), addr.String())
				assert.NoError(t, err)

				ips = append(ips, addr.IP)
			case *net.TCPAddr:
				addr, err := net.ResolveTCPAddr(addr.Network(), addr.String())
				assert.NoError(t, err)

				ips = append(ips, addr.IP)
			}
		}

		assert.Equal(t, 3, len(ips))
		sort.Slice(ips, func(i, j int) bool {
			return strings.Compare(ips[i].String(), ips[j].String()) < 0
		})

		assert.True(t, ips[0].Equal(udpAddr1.IP))
		assert.True(t, ips[1].Equal(udpAddr2.IP))
		assert.True(t, ips[2].Equal(tcpAddr.IP))

		pm.delete(tcpAddr)
		assert.Equal(t, 2, len(pm.permMap))
		pm.delete(udpAddr1)
		assert.Equal(t, 1, len(pm.permMap))
		pm.delete(udpAddr2)
		assert.Equal(t, 0, len(pm.permMap))
	})
}

func TestPermissionMapGetOrCreateMarksUsedAtomicWithGC(t *testing.T) {
	permMap := newPermissionMap()
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5000}

	base := time.Now()

	// A permission acquired at `base` must not be collected by a GC pass whose
	// cutoff is just before `base`: getOrCreate marks it used under the same
	// lock deleteIdle holds.
	perm, ok := permMap.getOrCreate(addr, 0, base)
	assert.True(t, ok)
	assert.NotNil(t, perm)

	collected := permMap.deleteIdle(base.Add(-time.Millisecond))
	assert.Empty(t, collected, "a just-used permission must not be garbage-collected")
	_, stillThere := permMap.find(addr)
	assert.True(t, stillThere, "the permission must survive the GC pass")

	// Once established and genuinely idle past the cutoff, it is collected.
	perm.markPermitted()
	collected = permMap.deleteIdle(base.Add(time.Millisecond))
	assert.Len(t, collected, 1, "an idle permission must be collected")
	_, gone := permMap.find(addr)
	assert.False(t, gone, "the collected permission must be removed")
}

func TestPermissionMapGetOrCreateBounded(t *testing.T) {
	permMap := newPermissionMap()
	now := time.Now()

	_, ok := permMap.getOrCreate(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 1)}, 1, now)
	assert.True(t, ok)
	_, ok = permMap.getOrCreate(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 2)}, 1, now)
	assert.False(t, ok, "a new permission beyond the bound must be rejected")

	// An existing permission is still returned even at the bound.
	_, ok = permMap.getOrCreate(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 1)}, 1, now)
	assert.True(t, ok, "an existing permission must be returned even at the bound")
}

func TestPermissionMapDeleteIdleSkipsInFlight(t *testing.T) {
	permMap := newPermissionMap()
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5000}
	base := time.Now()

	// A permission whose CreatePermission has not yet succeeded stays in the
	// idle state; even past the cutoff it must not be collected.
	perm, ok := permMap.getOrCreate(addr, 0, base.Add(-time.Hour))
	assert.True(t, ok)
	assert.Equal(t, permStateIdle, perm.state())

	collected := permMap.deleteIdle(base)
	assert.Empty(t, collected, "an in-flight (not yet permitted) permission must not be collected")
	_, stillThere := permMap.find(addr)
	assert.True(t, stillThere)

	// Once established, an idle permission is collected.
	perm.markPermitted()
	collected = permMap.deleteIdle(base)
	assert.Len(t, collected, 1, "an established idle permission is collected")
}

// TestPermissionMapRetiredReuseCreatesFresh covers the permission-lifecycle cell
// "retired x use": once a permission is garbage-collected, a later use for the same
// address creates a fresh idle permission, exactly like the absent state.
func TestPermissionMapRetiredReuseCreatesFresh(t *testing.T) {
	permMap := newPermissionMap()
	addr, err := net.ResolveUDPAddr("udp", "1.2.3.4:5000")
	assert.NoError(t, err)
	base := time.Now()

	first, ok := permMap.getOrCreate(addr, 0, base)
	assert.True(t, ok)
	first.markPermitted() // established, so it is eligible for idle collection

	collected := permMap.deleteIdle(base.Add(time.Hour))
	assert.Len(t, collected, 1, "the established idle permission is retired")
	_, present := permMap.find(addr)
	assert.False(t, present, "the retired permission must be gone from the map")

	second, ok := permMap.getOrCreate(addr, 0, base.Add(2*time.Hour))
	assert.True(t, ok)
	assert.NotSame(t, first, second, "use after retirement must create a fresh permission")
	assert.Equal(t, permStateIdle, second.state(),
		"the recreated permission starts idle, like an absent one")
}
