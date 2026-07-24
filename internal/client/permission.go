// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package client

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/turn/v5/internal/ipnet"
)

type permState int32

const (
	permStateIdle permState = iota
	permStatePermitted
)

type permission struct {
	addr     net.Addr
	st       permState    // Thread-safe (atomic op)
	lastUsed atomic.Int64 // Unix nanos of the last write; thread-safe
	mutex    sync.RWMutex // Thread-safe
}

func (p *permission) markUsed(now time.Time) {
	p.lastUsed.Store(now.UnixNano())
}

func (p *permission) idleSince(cutoff time.Time) bool {
	return p.lastUsed.Load() < cutoff.UnixNano()
}

func (p *permission) markPermitted() {
	atomic.StoreInt32((*int32)(&p.st), int32(permStatePermitted))
}

func (p *permission) state() permState {
	return permState(atomic.LoadInt32((*int32)(&p.st)))
}

// Thread-safe permission map.
type permissionMap struct {
	permMap map[string]*permission
	mutex   sync.RWMutex
}

func (m *permissionMap) insert(addr net.Addr, p *permission) bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	p.addr = addr
	m.permMap[ipnet.FingerprintAddr(addr)] = p

	return true
}

// getOrCreate atomically returns the permission for addr, marking it used at
// now, and creating and inserting a fresh one if absent. Concurrent first uses
// of the same peer therefore share one permission, so exactly one
// CreatePermission is sent. Marking used under the same lock the idle GC holds
// means a permission returned here is never collected by a concurrent GC pass.
// When maxPermissions is positive and creating a new permission would exceed
// it, no permission is created and ok is false.
func (m *permissionMap) getOrCreate(addr net.Addr, maxPermissions int, now time.Time) (perm *permission, ok bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	key := ipnet.FingerprintAddr(addr)
	if p, exists := m.permMap[key]; exists {
		p.markUsed(now)

		return p, true
	}

	if maxPermissions > 0 && len(m.permMap) >= maxPermissions {
		return nil, false
	}

	p := &permission{addr: addr}
	p.markUsed(now)
	m.permMap[key] = p

	return p, true
}

// deleteIdle atomically removes and returns the addresses whose permissions
// have not been used since cutoff. The check and delete happen under one lock
// hold, so a permission revived by a concurrent write after the cutoff read is
// not collected.
func (m *permissionMap) deleteIdle(cutoff time.Time) []net.Addr {
	m.mutex.Lock()
	defer m.mutex.Unlock()

	var collected []net.Addr
	for key, p := range m.permMap {
		// A permission whose CreatePermission is still in flight is in the idle
		// state but not inactive, so only established (permitted) permissions
		// are eligible for idle collection.
		if p.state() == permStatePermitted && p.idleSince(cutoff) {
			collected = append(collected, p.addr)
			delete(m.permMap, key)
		}
	}

	return collected
}

func (m *permissionMap) find(addr net.Addr) (*permission, bool) {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	p, ok := m.permMap[ipnet.FingerprintAddr(addr)]

	return p, ok
}

func (m *permissionMap) delete(addr net.Addr) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	delete(m.permMap, ipnet.FingerprintAddr(addr))
}

func (m *permissionMap) addrs() []net.Addr {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	addrs := []net.Addr{}
	for _, p := range m.permMap {
		addrs = append(addrs, p.addr)
	}

	return addrs
}

// permittedAddrs returns only the addresses whose first-use CreatePermission
// has completed. An idle permission is still being installed by its first-use
// owner, so a periodic refresh must not start a duplicate transaction for the
// same peer.
func (m *permissionMap) permittedAddrs() []net.Addr {
	m.mutex.RLock()
	defer m.mutex.RUnlock()

	addrs := []net.Addr{}
	for _, p := range m.permMap {
		if p.state() == permStatePermitted {
			addrs = append(addrs, p.addr)
		}
	}

	return addrs
}

func newPermissionMap() *permissionMap {
	return &permissionMap{
		permMap: map[string]*permission{},
	}
}
