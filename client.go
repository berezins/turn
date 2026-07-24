// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package turn

import (
	b64 "encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v3"
	"github.com/pion/transport/v4"
	"github.com/pion/transport/v4/stdnet"
	"github.com/pion/turn/v5/internal/client"
	"github.com/pion/turn/v5/internal/proto"
)

const (
	defaultRTO        = 200 * time.Millisecond
	maxRtxCount       = 7              // Total 7 requests (Rc)
	stunHeaderSize    = 20             // STUN header length ahead of the encoded message length
	maxDataBufferSize = math.MaxUint16 // Message size limit for Chromium
)

//              interval [msec]
// 0: 0 ms      +500
// 1: 500 ms	+1000
// 2: 1500 ms   +2000
// 3: 3500 ms   +4000
// 4: 7500 ms   +8000
// 5: 15500 ms  +16000
// 6: 31500 ms  +32000
// -: 63500 ms  failed

// ClientConfig is a bag of config parameters for Client.
type ClientConfig struct {
	STUNServerAddr string // STUN server address (e.g. "stun.abc.com:3478")
	TURNServerAddr string // TURN server address (e.g. "turn.abc.com:3478")
	Username       string
	Password       string //nolint:gosec // runtime credential, not hardcoded.
	Realm          string
	Software       string
	RTO            time.Duration
	Conn           net.PacketConn // Listening socket (net.PacketConn)
	Net            transport.Net
	LoggerFactory  logging.LoggerFactory

	// PermissionTimeout sets the refresh interval of permissions. Defaults to 2 minutes.
	PermissionRefreshInterval time.Duration

	// AllocationRefreshInterval overrides the periodic allocation refresh
	// cadence; zero keeps the default of half the granted lifetime. A
	// tighter cadence bounds how quickly a refresh against a dead
	// allocation surfaces the confirmed-loss answer in the health snapshot.
	AllocationRefreshInterval time.Duration

	// DisableChannelBind keeps relayed connections on Send indications for
	// their whole lifetime: no channel is ever bound. Required for
	// allocations that are meant to stay adoptable across restarts.
	DisableChannelBind bool

	// MaxPermissions bounds the number of live permissions per allocation;
	// zero is unbounded.
	MaxPermissions int

	// PermissionIdleTimeout garbage-collects permissions unused for longer
	// than this on the refresh cycle; zero disables idle collection.
	PermissionIdleTimeout time.Duration

	// RequestedAddressFamily is the address family to request in allocations (IPv4 or IPv6).
	// If not specified (zero value), the client will attempt to infer from the PacketConn's
	// local address, falling back to IPv4 if inference fails. See RFC 6156.
	RequestedAddressFamily RequestedAddressFamily

	evenPort               bool   // If EVEN-PORT Attribute should be sent in Allocation
	reservationToken       []byte // If Server responds with RESERVATION-TOKEN or if Client wishes to send one
	bindingRefreshInterval time.Duration
	bindingCheckInterval   time.Duration
}

// Client is a STUN server client.
type Client struct {
	conn           net.PacketConn // Read-only
	net            transport.Net  // Read-only
	stunServerAddr net.Addr       // Read-only
	turnServerAddr net.Addr       // Read-only

	username      stun.Username          // Read-only
	password      string                 // Read-only
	realm         stun.Realm             // Read-only
	integrity     stun.MessageIntegrity  // Read-only
	software      stun.Software          // Read-only
	trMap         *client.TransactionMap // Thread-safe
	rto           time.Duration          // Read-only
	relayedConn   *client.UDPConn        // Protected by mutex ***
	tcpAllocation *client.TCPAllocation  // Protected by mutex ***
	allocTryLock  client.TryLock         // Thread-safe
	listenTryLock client.TryLock         // Thread-safe
	mutex         sync.RWMutex           // Thread-safe
	mutexTrMap    sync.Mutex             // Thread-safe
	credMu        sync.RWMutex           // Protects realm and integrity: an
	// allocate flow recomputes them on a 401 challenge while the listener
	// validates a response of another live transaction against them.
	log logging.LeveledLogger // Read-only

	// closed makes Close a sticky terminal state; listenerActive and
	// listenerWG let Close join the Listen reader.
	closed         atomic.Bool    // Thread-safe
	listenerActive atomic.Bool    // Thread-safe
	listenerWG     sync.WaitGroup // Thread-safe

	// If EVEN-PORT Attribute should be sent in Allocation
	evenPort bool

	// If Server responds with RESERVATION-TOKEN or if Client wishes to send one
	reservationToken []byte

	// REQUESTED-ADDRESS-FAMILY attribute for allocations (RFC 6156)
	requestedAddressFamily proto.RequestedAddressFamily

	permissionRefreshInterval time.Duration
	allocationRefreshInterval time.Duration
	bindingRefreshInterval    time.Duration
	bindingCheckInterval      time.Duration
	disableChannelBind        bool
	maxPermissions            int
	permissionIdleTimeout     time.Duration
}

// inferAddressFamilyFromConn attempts to determine the address
// family (IPv4 or IPv6) from a PacketConn's local address.
// Returns an error if the address type is not IP-based.
func inferAddressFamilyFromConn(
	conn net.PacketConn,
) (proto.RequestedAddressFamily, error) {
	addr := conn.LocalAddr()

	switch a := addr.(type) {
	case *net.UDPAddr:
		if a.IP.To4() != nil {
			return proto.RequestedFamilyIPv4, nil
		}

		return proto.RequestedFamilyIPv6, nil
	case *net.TCPAddr:
		if a.IP.To4() != nil {
			return proto.RequestedFamilyIPv4, nil
		}

		return proto.RequestedFamilyIPv6, nil
	default:
		return 0, fmt.Errorf("cannot infer address family from %T", addr) //nolint:err113
	}
}

// getRequestedAddressFamily determines the address family to use
// for TURN allocations. It follows this priority:
//  1. Use explicitly configured RequestedAddressFamily if set
//  2. Try to infer from the PacketConn's local address
//  3. Fall back to IPv4 default per RFC 6156
func getRequestedAddressFamily(
	log logging.LeveledLogger,
	config *ClientConfig,
) proto.RequestedAddressFamily {
	// If explicitly set, use it
	if config.RequestedAddressFamily != 0 {
		return config.RequestedAddressFamily
	}

	// Try to infer from the PacketConn
	if inferred, err := inferAddressFamilyFromConn(config.Conn); err == nil {
		log.Debugf("Inferred address family %v from connection", inferred)

		return inferred
	}

	log.Debugf("Could not infer address family, defaulting to IPv4")

	// Default to IPv4 per RFC 6156
	return proto.RequestedFamilyIPv4
}

// appendRequestedAddressFamilyOrReservation adds either RESERVATION-TOKEN or
// REQUESTED-ADDRESS-FAMILY to the provided setters slice, respecting mutual
// exclusivity rules from RFC 6156.
// The REQUESTED-ADDRESS-FAMILY attribute is
// only included when IPv6 is desired.
func appendRequestedAddressFamilyOrReservation(
	setters []stun.Setter,
	requestedFamily proto.RequestedAddressFamily,
	reservationToken []byte,
) []stun.Setter {
	// Clients MUST NOT include a REQUESTED-ADDRESS-FAMILY attribute in an
	// Allocate request that contains a RESERVATION-TOKEN attribute.
	// https://www.rfc-editor.org/rfc/rfc6156#section-4.1
	if len(reservationToken) != 0 {
		return append(setters, proto.ReservationToken(reservationToken))
	}

	// Only include the attribute when IPv6 is explicitly requested.
	// This indirectly implied by the specification:
	// If the REQUESTED-ADDRESS-FAMILY attribute is absent, the server MUST
	// allocate an IPv4-relayed transport address for the TURN client.
	// https://www.rfc-editor.org/rfc/rfc6156#section-4.2
	if requestedFamily == proto.RequestedFamilyIPv6 {
		return append(setters, requestedFamily)
	}

	return setters
}

// NewClient returns a new Client instance. listeningAddress is the address and port to listen on,
// default "0.0.0.0:0".
func NewClient(config *ClientConfig) (*Client, error) { //nolint:gocyclo,cyclop
	loggerFactory := config.LoggerFactory
	if loggerFactory == nil {
		loggerFactory = logging.NewDefaultLoggerFactory()
	}

	log := loggerFactory.NewLogger("turnc")

	if config.Conn == nil {
		return nil, errNilConn
	}

	rto := defaultRTO
	if config.RTO > 0 {
		rto = config.RTO
	}

	if config.Net == nil {
		n, err := stdnet.NewNet()
		if err != nil {
			return nil, err
		}
		config.Net = n
	}

	// Determine the requested address family (RFC 6156)
	requestedAddressFamily := getRequestedAddressFamily(log, config)

	var stunServ, turnServ net.Addr
	var err error

	if len(config.STUNServerAddr) > 0 {
		stunServ, err = config.Net.ResolveUDPAddr("udp", config.STUNServerAddr)
		if err != nil {
			return nil, err
		}

		log.Debugf("Resolved STUN server %s to %s", config.STUNServerAddr, stunServ)
	}

	if len(config.TURNServerAddr) > 0 {
		turnServ, err = config.Net.ResolveUDPAddr("udp", config.TURNServerAddr)
		if err != nil {
			return nil, err
		}

		log.Debugf("Resolved TURN server %s to %s", config.TURNServerAddr, turnServ)
	}

	client := &Client{
		conn:                      config.Conn,
		stunServerAddr:            stunServ,
		turnServerAddr:            turnServ,
		username:                  stun.NewUsername(config.Username),
		password:                  config.Password,
		realm:                     stun.NewRealm(config.Realm),
		software:                  stun.NewSoftware(config.Software),
		trMap:                     client.NewTransactionMap(),
		net:                       config.Net,
		rto:                       rto,
		log:                       log,
		evenPort:                  config.evenPort,
		reservationToken:          config.reservationToken,
		requestedAddressFamily:    requestedAddressFamily,
		permissionRefreshInterval: config.PermissionRefreshInterval,
		allocationRefreshInterval: config.AllocationRefreshInterval,
		disableChannelBind:        config.DisableChannelBind,
		maxPermissions:            config.MaxPermissions,
		permissionIdleTimeout:     config.PermissionIdleTimeout,
		bindingRefreshInterval:    config.bindingRefreshInterval,
		bindingCheckInterval:      config.bindingCheckInterval,
	}

	return client, nil
}

// TURNServerAddr return the TURN server address.
func (c *Client) TURNServerAddr() net.Addr {
	return c.turnServerAddr
}

// STUNServerAddr return the STUN server address.
func (c *Client) STUNServerAddr() net.Addr {
	return c.stunServerAddr
}

// Username returns username.
func (c *Client) Username() stun.Username {
	return c.username
}

// Realm return realm.
func (c *Client) Realm() stun.Realm {
	c.credMu.RLock()
	defer c.credMu.RUnlock()

	return c.realm
}

// WriteTo sends data to the specified destination using the base socket.
func (c *Client) WriteTo(data []byte, to net.Addr) (int, error) {
	return c.conn.WriteTo(data, to)
}

// Listen will have this client start listening on the conn provided via the config.
// This is optional. If not used, you will need to call HandleInbound method
// to supply incoming data, instead.
func (c *Client) Listen() error {
	if c.closed.Load() {
		return ErrClientClosed
	}

	if err := c.listenTryLock.Lock(); err != nil {
		return fmt.Errorf("%w: %s", errAlreadyListening, err.Error())
	}

	c.listenerActive.Store(true)
	c.listenerWG.Add(1)

	go func() {
		defer c.listenerWG.Done()

		buf := make([]byte, maxDataBufferSize)
		for {
			n, from, err := c.conn.ReadFrom(buf)
			if err != nil {
				c.log.Debugf("Failed to read: %s. Exiting loop", err)

				break
			}

			if _, err = c.HandleInbound(buf[:n], from); err != nil {
				// A malformed or unexpected datagram is a bounded drop: it must
				// not tear the reader down and block subsequent valid traffic.
				c.log.Debugf("Dropping inbound datagram: %s", err)
			}
		}

		c.listenTryLock.Unlock()
	}()

	return nil
}

// Close closes this client. It is a sticky terminal state: new TURN
// operations are rejected, the Listen reader and the allocation's local
// refresh workers are joined, and nothing is sent to the server — a live
// allocation stays alive for later adoption.
func (c *Client) Close() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}

	c.mutexTrMap.Lock()
	c.trMap.CloseAndDeleteAll()
	c.mutexTrMap.Unlock()

	// Quiesce allocation-owned local workers without deallocating.
	if relayedConn := c.relayedUDPConn(); relayedConn != nil {
		relayedConn.QuiesceLocal()
		c.setRelayedUDPConn(nil)
	}
	if tcpAlloc := c.getTCPAllocation(); tcpAlloc != nil {
		tcpAlloc.QuiesceLocal()
		c.setTCPAllocation(nil)
	}

	// Join the Listen reader: a read deadline in the past unblocks its
	// pending read; the deadline is cleared once the reader has exited so the
	// connection returns to its owner untouched.
	if c.listenerActive.Load() {
		if err := c.conn.SetReadDeadline(time.Now()); err != nil {
			c.log.Debugf("Failed to set read deadline joining the listener: %s", err)
		}
		c.listenerWG.Wait()
		if err := c.conn.SetReadDeadline(time.Time{}); err != nil {
			c.log.Debugf("Failed to clear read deadline joining the listener: %s", err)
		}
	}
}

// TransactionID & Base64: https://play.golang.org/p/EEgmJDI971P

// SendBindingRequestTo sends a new STUN request to the given transport address.
func (c *Client) SendBindingRequestTo(to net.Addr) (net.Addr, error) {
	attrs := []stun.Setter{stun.TransactionID, stun.BindingRequest}
	if len(c.software) > 0 {
		attrs = append(attrs, c.software)
	}

	msg, err := stun.Build(attrs...)
	if err != nil {
		return nil, err
	}
	trRes, err := c.PerformTransaction(msg, to, false)
	if err != nil {
		return nil, err
	}

	var reflAddr stun.XORMappedAddress
	if err := reflAddr.GetFrom(trRes.Msg); err != nil {
		return nil, err
	}

	return &net.UDPAddr{
		IP:   reflAddr.IP,
		Port: reflAddr.Port,
	}, nil
}

// SendBindingRequest sends a new STUN request to the STUN server.
func (c *Client) SendBindingRequest() (net.Addr, error) {
	if c.stunServerAddr == nil {
		return nil, errSTUNServerAddressNotSet
	}

	return c.SendBindingRequestTo(c.stunServerAddr)
}

// sendAllocateRequest runs the anonymous probe, the 401 challenge, and the
// authenticated Allocate.
func (c *Client) sendAllocateRequest(protocol proto.Protocol) ( //nolint:cyclop
	relayed proto.RelayedAddress,
	lifetime proto.Lifetime,
	nonce stun.Nonce,
	reservationToken proto.ReservationToken,
	err error,
) {
	allocationSetters := []stun.Setter{
		stun.TransactionID,
		stun.NewType(stun.MethodAllocate, stun.ClassRequest),
		proto.RequestedTransport{Protocol: protocol},
	}

	allocationSetters = appendRequestedAddressFamilyOrReservation(
		allocationSetters, c.requestedAddressFamily, c.reservationToken,
	)
	if c.evenPort {
		allocationSetters = append(allocationSetters, proto.EvenPort{ReservePort: true})
	}

	// FINGERPRINT must be the last attribute per RFC 5389
	allocationSetters = append(allocationSetters, stun.Fingerprint)

	msg, err := stun.Build(allocationSetters...)
	if err != nil {
		return relayed, lifetime, nonce, reservationToken, err
	}

	trRes, err := c.PerformTransaction(msg, c.turnServerAddr, false)
	if err != nil {
		return relayed, lifetime, nonce, reservationToken, err
	}

	res := trRes.Msg

	// The anonymous first attempt normally earns a 401 challenge carrying
	// the authentication attributes (RFC 8489 §9.2.5). Any other error
	// response — foremost a 437 for a five-tuple that already owns a live
	// allocation (RFC 8656 §7.2), which real servers send without challenge
	// attributes — must stay machine-readable instead of degrading into a
	// missing-attribute error while the challenge is extracted.
	if res.Type.Class == stun.ClassErrorResponse {
		var code stun.ErrorCodeAttribute
		if err = code.GetFrom(res); err != nil {
			return relayed, lifetime, nonce, reservationToken, fmt.Errorf("%s", res.Type) //nolint:err113
		}
		if code.Code != stun.CodeUnauthorized {
			return relayed, lifetime, nonce, reservationToken, &stun.TurnError{
				StunMessageType: res.Type,
				ErrorCodeAttr:   code,
			}
		}
	}

	// Anonymous allocate failed, trying to authenticate.
	if err = nonce.GetFrom(res); err != nil {
		return relayed, lifetime, nonce, reservationToken, err
	}
	var freshRealm stun.Realm
	if err = freshRealm.GetFrom(res); err != nil {
		return relayed, lifetime, nonce, reservationToken, err
	}
	c.setCredentials(freshRealm)
	// Trying to authorize. The authenticated attempt earns at most one repair
	// (RFC 8489 §9.2.5): a stale-nonce challenge refreshes the nonce and
	// retries with a fresh transaction ID, and a 401 carrying a changed realm
	// is a credential input change retried once with recomputed integrity. A
	// repeated challenge after the repair is terminal.
	repairUsed := false
	for {
		msg, err = stun.Build(c.authenticatedAllocateSetters(protocol, &nonce)...)
		if err != nil {
			return relayed, lifetime, nonce, reservationToken, err
		}

		trRes, err = c.PerformTransaction(msg, c.turnServerAddr, false)
		if err != nil {
			return relayed, lifetime, nonce, reservationToken, err
		}
		res = trRes.Msg

		if res.Type.Class != stun.ClassErrorResponse {
			break
		}

		var code stun.ErrorCodeAttribute
		if err = code.GetFrom(res); err != nil {
			return relayed, lifetime, nonce, reservationToken, fmt.Errorf("%s", res.Type) //nolint:err113
		}
		if !repairUsed && c.repairAllocationChallenge(code.Code, res, &nonce) {
			repairUsed = true

			continue
		}

		turnError := &stun.TurnError{
			StunMessageType: res.Type,
			ErrorCodeAttr:   code,
		}

		return relayed, lifetime, nonce, reservationToken, turnError
	}

	// Getting relayed addresses from response.
	if err := relayed.GetFrom(res); err != nil {
		return relayed, lifetime, nonce, reservationToken, err
	}

	// Getting lifetime from response
	if err := lifetime.GetFrom(res); err != nil {
		return relayed, lifetime, nonce, reservationToken, err
	}

	// Getting reservation-token from response
	if c.evenPort {
		if err := reservationToken.GetFrom(res); err != nil {
			return relayed, lifetime, nonce, reservationToken, err
		}
	}

	return relayed, lifetime, nonce, reservationToken, nil
}

// authenticatedAllocateSetters builds the attribute profile of an
// authenticated Allocate request under the client's current credentials. The
// builders read credential fields lock-free: allocation flows are serialized
// by allocTryLock.
func (c *Client) authenticatedAllocateSetters(protocol proto.Protocol, nonce *stun.Nonce) []stun.Setter {
	setters := []stun.Setter{
		stun.TransactionID,
		stun.NewType(stun.MethodAllocate, stun.ClassRequest),
		proto.RequestedTransport{Protocol: protocol},
		&c.username,
		&c.realm,
		nonce,
		&c.integrity,
	}

	setters = appendRequestedAddressFamilyOrReservation(
		setters, c.requestedAddressFamily, c.reservationToken,
	)
	if c.evenPort {
		setters = append(setters, proto.EvenPort{ReservePort: true})
	}

	// FINGERPRINT must be the last attribute per RFC 5389
	return append(setters, stun.Fingerprint)
}

// DetachedAllocation carries the adoption-relevant state of a live allocation
// whose local workers were quiesced by DetachAllocation.
type DetachedAllocation struct {
	// RelayedAddr is the allocation's relayed transport address.
	RelayedAddr net.Addr
	// ServerAddr is the TURN server transport address serving the allocation.
	ServerAddr net.Addr
	// Lifetime is the last lifetime the server granted.
	Lifetime time.Duration
}

// DetachAllocation hands the live allocation back to the caller for later
// adoption. It quiesces the client exactly like Close — local timers and the
// Listen reader are joined, new operations are rejected — but nothing is ever
// sent for the allocation: even a later Close of its relayed connection stays
// a local no-op. The connection is usable by its owner once DetachAllocation
// returns.
func (c *Client) DetachAllocation() (DetachedAllocation, error) {
	if c.closed.Load() {
		return DetachedAllocation{}, ErrClientClosed
	}
	relayedConn := c.relayedUDPConn()
	if relayedConn == nil {
		return DetachedAllocation{}, ErrNoDetachableAllocation
	}
	if !c.closed.CompareAndSwap(false, true) {
		return DetachedAllocation{}, ErrClientClosed
	}

	c.mutexTrMap.Lock()
	c.trMap.CloseAndDeleteAll()
	c.mutexTrMap.Unlock()

	relayedConn.DetachLocal()
	c.setRelayedUDPConn(nil)

	// Join the Listen reader the same way Close does.
	if c.listenerActive.Load() {
		if err := c.conn.SetReadDeadline(time.Now()); err != nil {
			c.log.Debugf("Failed to set read deadline joining the listener: %s", err)
		}
		c.listenerWG.Wait()
		if err := c.conn.SetReadDeadline(time.Time{}); err != nil {
			c.log.Debugf("Failed to clear read deadline joining the listener: %s", err)
		}
	}

	// The snapshot carries private address copies: the caller and the
	// library must never share mutable address storage across the detach
	// boundary.
	return DetachedAllocation{
		RelayedAddr: detachAddr(relayedConn.LocalAddr()),
		ServerAddr:  detachAddr(relayedConn.ServerAddr()),
		Lifetime:    relayedConn.Lifetime(),
	}, nil
}

// detachAddr returns a private copy of a network address, so a caller-held
// address and the library state never alias each other across the detach and
// adoption boundaries.
func detachAddr(addr net.Addr) net.Addr {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return &net.UDPAddr{IP: append(net.IP(nil), a.IP...), Port: a.Port, Zone: a.Zone}
	case *net.TCPAddr:
		return &net.TCPAddr{IP: append(net.IP(nil), a.IP...), Port: a.Port, Zone: a.Zone}
	default:
		return addr
	}
}

// repairAllocationChallenge applies the single allowed repair of the
// authenticated Allocate attempt and reports whether a retry is warranted: a
// stale-nonce challenge refreshes the nonce, and a 401 with a changed realm
// switches the realm and recomputes the integrity. Any other challenge — in
// particular a repeated 401 with the same realm — earns no retry.
func (c *Client) repairAllocationChallenge(code stun.ErrorCode, res *stun.Message, nonce *stun.Nonce) bool {
	switch code {
	case stun.CodeStaleNonce:
		return nonce.GetFrom(res) == nil
	case stun.CodeUnauthorized:
		var freshRealm stun.Realm
		if err := freshRealm.GetFrom(res); err != nil || freshRealm.String() == c.realm.String() {
			return false
		}
		if err := nonce.GetFrom(res); err != nil {
			return false
		}
		c.setCredentials(freshRealm)

		return true
	default:
		return false
	}
}

// AdoptAllocation resurrects a live server-side allocation on this client's
// five-tuple without sending Allocate: an authenticated non-zero Refresh —
// including the initial 401 challenge — proves the allocation, and only its
// success yields the relayed connection, carried at the caller-saved relayed
// address. A 437 answer means no allocation lives on this five-tuple and
// adopts nothing. The adopted connection stays on Send indications for its
// whole lifetime.
func (c *Client) AdoptAllocation(relayedAddr net.Addr) (net.PacketConn, error) {
	if c.closed.Load() {
		return nil, ErrClientClosed
	}
	if relayedAddr == nil {
		return nil, errNilRelayedAddr
	}
	// A private copy of the caller-owned address: mutating the input after
	// adoption must not move the active allocation address.
	relayedAddr = detachAddr(relayedAddr)
	if err := c.allocTryLock.Lock(); err != nil {
		return nil, fmt.Errorf("%w: %s", errOneAllocateOnly, err.Error())
	}
	defer c.allocTryLock.Unlock()

	if relayedConn := c.relayedUDPConn(); relayedConn != nil {
		return nil, fmt.Errorf("%w: %s", errAlreadyAllocated, relayedConn.LocalAddr().String())
	}

	lifetime, nonce, err := c.adoptionRefresh()
	if err != nil {
		return nil, err
	}

	relayedConn := client.NewUDPConn(&client.AllocationConfig{
		Client:                    c,
		RelayedAddr:               relayedAddr,
		ServerAddr:                c.turnServerAddr,
		Realm:                     c.realm,
		Username:                  c.username,
		Integrity:                 c.integrity,
		Nonce:                     nonce,
		Lifetime:                  lifetime,
		Net:                       c.net,
		Log:                       c.log,
		PermissionRefreshInterval: c.permissionRefreshInterval,
		AllocationRefreshInterval: c.allocationRefreshInterval,
		DisableChannelBind:        true,
		MaxPermissions:            c.maxPermissions,
		PermissionIdleTimeout:     c.permissionIdleTimeout,
		BindingRefreshInterval:    c.bindingRefreshInterval,
		BindingCheckInterval:      c.bindingCheckInterval,
	})
	c.setRelayedUDPConn(relayedConn)

	return relayedConn, nil
}

// adoptionRefresh performs the authenticated non-zero Refresh proving a live
// allocation on this five-tuple, including the initial 401 challenge and the
// single allowed repair. It returns the granted lifetime and the nonce in
// force.
func (c *Client) adoptionRefresh() (time.Duration, stun.Nonce, error) { //nolint:cyclop
	var nonce stun.Nonce

	msg, err := stun.Build(
		stun.TransactionID,
		stun.NewType(stun.MethodRefresh, stun.ClassRequest),
		stun.Fingerprint,
	)
	if err != nil {
		return 0, nonce, err
	}

	trRes, err := c.PerformTransaction(msg, c.turnServerAddr, false)
	if err != nil {
		return 0, nonce, err
	}
	res := trRes.Msg

	if res.Type.Class == stun.ClassSuccessResponse {
		if len(c.username) > 0 {
			// Credentials are configured, so a live allocation must be proven
			// by an authenticated Refresh: an unsigned success to the
			// anonymous probe is not acceptable proof and must not adopt.
			return 0, nonce, errAdoptionNeedsAuth
		}

		// A server without authentication refreshed the allocation directly.
		var lifetime proto.Lifetime
		if err = lifetime.GetFrom(res); err != nil {
			return 0, nonce, err
		}

		return lifetime.Duration, nonce, nil
	}

	// The challenge carries the realm and nonce to authenticate with.
	if err = c.adoptionChallengeInputs(res, &nonce); err != nil {
		return 0, nonce, err
	}

	repairUsed := false
	for {
		msg, err = stun.Build(
			stun.TransactionID,
			stun.NewType(stun.MethodRefresh, stun.ClassRequest),
			&c.username,
			&c.realm,
			&nonce,
			&c.integrity,
			stun.Fingerprint,
		)
		if err != nil {
			return 0, nonce, err
		}

		trRes, err = c.PerformTransaction(msg, c.turnServerAddr, false)
		if err != nil {
			return 0, nonce, err
		}
		res = trRes.Msg

		if res.Type.Class != stun.ClassErrorResponse {
			var lifetime proto.Lifetime
			if err = lifetime.GetFrom(res); err != nil {
				return 0, nonce, err
			}

			return lifetime.Duration, nonce, nil
		}

		var code stun.ErrorCodeAttribute
		if err = code.GetFrom(res); err != nil {
			return 0, nonce, fmt.Errorf("%s", res.Type) //nolint:err113
		}
		if code.Code == stun.CodeAllocMismatch {
			return 0, nonce, ErrAllocationMismatch
		}
		if !repairUsed && c.repairAllocationChallenge(code.Code, res, &nonce) {
			repairUsed = true

			continue
		}

		return 0, nonce, &stun.TurnError{
			StunMessageType: res.Type,
			ErrorCodeAttr:   code,
		}
	}
}

// adoptionChallengeInputs extracts the realm and nonce of the initial 401
// challenge and prepares the long-term integrity.
func (c *Client) adoptionChallengeInputs(res *stun.Message, nonce *stun.Nonce) error {
	if err := nonce.GetFrom(res); err != nil {
		return err
	}
	var freshRealm stun.Realm
	if err := freshRealm.GetFrom(res); err != nil {
		return err
	}
	c.setCredentials(freshRealm)

	return nil
}

// setCredentials installs the realm of a 401 challenge and the long-term
// integrity derived from it. It synchronizes with the listener goroutine,
// which validates responses of other live transactions — a lingering
// fire-and-forget deallocation foremost — against these credentials.
func (c *Client) setCredentials(freshRealm stun.Realm) {
	c.credMu.Lock()
	defer c.credMu.Unlock()

	c.realm = append(stun.Realm(nil), freshRealm...)
	c.integrity = stun.NewLongTermIntegrity(c.username.String(), c.realm.String(), c.password)
}

// Allocate sends a TURN allocation request to the given transport address.
func (c *Client) Allocate() (net.PacketConn, error) {
	if err := c.allocTryLock.Lock(); err != nil {
		return nil, fmt.Errorf("%w: %s", errOneAllocateOnly, err.Error())
	}
	defer c.allocTryLock.Unlock()

	relayedConn := c.relayedUDPConn()
	if relayedConn != nil {
		return nil, fmt.Errorf("%w: %s", errAlreadyAllocated, relayedConn.LocalAddr().String())
	}

	relayed, lifetime, nonce, reservationToken, err := c.sendAllocateRequest(proto.ProtoUDP)
	if err != nil {
		return nil, err
	}
	c.setReservationToken(reservationToken)

	return c.commitUDPAllocation(relayed, lifetime, nonce), nil
}

// commitUDPAllocation builds and registers the relayed connection of a
// successful UDP allocation under the client's current credentials.
func (c *Client) commitUDPAllocation(
	relayed proto.RelayedAddress, lifetime proto.Lifetime, nonce stun.Nonce,
) net.PacketConn {
	relayedAddr := &net.UDPAddr{
		IP:   relayed.IP,
		Port: relayed.Port,
	}

	relayedConn := client.NewUDPConn(&client.AllocationConfig{
		Client:                    c,
		RelayedAddr:               relayedAddr,
		ServerAddr:                c.turnServerAddr,
		Realm:                     c.realm,
		Username:                  c.username,
		Integrity:                 c.integrity,
		Nonce:                     nonce,
		Lifetime:                  lifetime.Duration,
		Net:                       c.net,
		Log:                       c.log,
		PermissionRefreshInterval: c.permissionRefreshInterval,
		AllocationRefreshInterval: c.allocationRefreshInterval,
		DisableChannelBind:        c.disableChannelBind,
		MaxPermissions:            c.maxPermissions,
		PermissionIdleTimeout:     c.permissionIdleTimeout,
		BindingRefreshInterval:    c.bindingRefreshInterval,
		BindingCheckInterval:      c.bindingCheckInterval,
	})
	c.setRelayedUDPConn(relayedConn)

	return relayedConn
}

// AllocateTCP creates a new TCP allocation at the TURN server.
func (c *Client) AllocateTCP() (*client.TCPAllocation, error) {
	if err := c.allocTryLock.Lock(); err != nil {
		return nil, fmt.Errorf("%w: %s", errOneAllocateOnly, err.Error())
	}
	defer c.allocTryLock.Unlock()

	allocation := c.getTCPAllocation()
	if allocation != nil {
		return nil, fmt.Errorf("%w: %s", errAlreadyAllocated, allocation.Addr())
	}

	relayed, lifetime, nonce, reservationToken, err := c.sendAllocateRequest(proto.ProtoTCP)
	if err != nil {
		return nil, err
	}

	relayedAddr := &net.TCPAddr{
		IP:   relayed.IP,
		Port: relayed.Port,
	}

	allocation = client.NewTCPAllocation(&client.AllocationConfig{
		Client:      c,
		RelayedAddr: relayedAddr,
		ServerAddr:  c.turnServerAddr,
		Realm:       c.realm,
		Username:    c.username,
		Integrity:   c.integrity,
		Nonce:       nonce,
		Lifetime:    lifetime.Duration,
		Net:         c.net,
		Log:         c.log,
	})

	c.setTCPAllocation(allocation)
	c.setReservationToken(reservationToken)

	return allocation, nil
}

// CreatePermission Issues a CreatePermission request for the supplied addresses
// as described in https://datatracker.ietf.org/doc/html/rfc5766#section-9
func (c *Client) CreatePermission(addrs ...net.Addr) error {
	if c.closed.Load() {
		return ErrClientClosed
	}

	if conn := c.relayedUDPConn(); conn != nil {
		if err := conn.CreatePermissions(addrs...); err != nil {
			return err
		}
	}

	if allocation := c.getTCPAllocation(); allocation != nil {
		if err := allocation.CreatePermissions(addrs...); err != nil {
			return err
		}
	}

	return nil
}

// PerformTransaction performs STUN transaction.
func (c *Client) PerformTransaction(msg *stun.Message, to net.Addr, ignoreResult bool) (client.TransactionResult,
	error,
) {
	if c.closed.Load() && !ignoreResult {
		// Close is sticky for new awaited operations; fire-and-forget
		// teardown writes (a relayed connection deallocating after the client
		// closed) keep their historical behavior.
		return client.TransactionResult{}, ErrClientClosed
	}

	trKey := b64.StdEncoding.EncodeToString(msg.TransactionID[:])

	raw := make([]byte, len(msg.Raw))
	copy(raw, msg.Raw)

	// The credentials of the moment the request goes out are the ones its
	// response must be verified with (RFC 8489 §9.2.5), so the transaction
	// carries them past any later challenge recomputation.
	c.credMu.RLock()
	integrity := c.integrity
	c.credMu.RUnlock()

	tr := client.NewTransaction(&client.TransactionConfig{
		Key:           trKey,
		Raw:           raw,
		To:            to,
		Method:        msg.Type.Method,
		Authenticated: msg.Contains(stun.AttrMessageIntegrity),
		Integrity:     integrity,
		Interval:      c.rto,
		IgnoreResult:  ignoreResult,
	})

	// Every registry mutation linearizes on mutexTrMap, the same lock the
	// response and timer paths hold: Insert under it keeps the key→instance
	// mapping stable for those paths, so a completion cannot remove or end a
	// different incarnation of a reused transaction ID.
	c.mutexTrMap.Lock()
	inserted := c.trMap.Insert(trKey, tr)
	c.mutexTrMap.Unlock()
	if !inserted {
		// A live transaction owns this ID; replacing it would orphan its
		// retransmission timer and waiters.
		return client.TransactionResult{}, ErrDuplicateTransactionID
	}

	c.log.Tracef("Start %s transaction %s to %s", msg.Type, trKey, tr.To)
	_, err := c.conn.WriteTo(tr.Raw, to)
	if err != nil {
		// The request never left the socket: the transaction is terminal and
		// must not stay registered without a retransmission timer. The
		// removal is instance-exact under the registry lock — a late response
		// of a reused transaction ID may have completed this registration
		// and a new incarnation may already own the key.
		c.mutexTrMap.Lock()
		c.trMap.DeleteIf(trKey, tr)
		c.mutexTrMap.Unlock()

		return client.TransactionResult{}, err
	}

	tr.StartRtxTimer(c.onRtxTimeout)

	// If ignoreResult is true, get the transaction going and return immediately
	if ignoreResult {
		return client.TransactionResult{}, nil
	}

	res := tr.WaitForResult()
	if res.Err != nil {
		return res, res.Err
	}

	return res, nil
}

// AllocationHealth is the immutable machine-readable snapshot of an
// allocation's local health, named in the public package so consumers can
// declare variables and interfaces over it.
type AllocationHealth = client.AllocationHealth

// AllocationHealth returns an immutable machine-readable snapshot of the
// client's live UDP allocation health, reporting false when no allocation
// exists.
func (c *Client) AllocationHealth() (AllocationHealth, bool) {
	relayedConn := c.relayedUDPConn()
	if relayedConn == nil {
		return AllocationHealth{}, false
	}

	return relayedConn.Health(), true
}

// OnDeallocated is called when de-allocation of relay address has been complete.
// (Called by UDPConn).
func (c *Client) OnDeallocated(net.Addr) {
	c.setRelayedUDPConn(nil)
	c.setTCPAllocation(nil)
}

// HandleInbound handles data received.
// This method handles incoming packet de-multiplex it by the source address
// and the types of the message.
// This return a boolean (handled or not) and if there was an error.
// Caller should check if the packet was handled by this client or not.
// If not handled, it is assumed that the packet is application data.
// If an error is returned, the caller should discard the packet regardless.
func (c *Client) HandleInbound(data []byte, from net.Addr) (bool, error) {
	// +-------------------+-------------------------------+
	// |   Return Values   |                               |
	// +-------------------+       Meaning / Action        |
	// | handled |  error  |                               |
	// |=========+=========+===============================+
	// |  false  |   nil   | Handle the packet as app data |
	// |---------+---------+-------------------------------+
	// |  true   |   nil   |        Nothing to do          |
	// |---------+---------+-------------------------------+
	// |  false  |  error  |     (shouldn't happen)        |
	// |---------+---------+-------------------------------+
	// |  true   |  error  | Error occurred while handling |
	// +---------+---------+-------------------------------+
	// Possible causes of the error:
	//  - Malformed packet (parse error)
	//  - STUN message was a request
	//  - Non-STUN message from the STUN server

	switch {
	case stun.IsMessage(data):
		return true, c.handleSTUNMessage(data, from)
	case proto.IsChannelData(data):
		return true, c.handleChannelData(data)
	case c.stunServerAddr != nil && from.String() == c.stunServerAddr.String():
		// Received from STUN server but it is not a STUN message
		return true, errNonSTUNMessage
	default:
		// Assume, this is an application data
		c.log.Tracef("Ignoring non-STUN/TURN packet")
	}

	return false, nil
}

func (c *Client) handleSTUNMessage(data []byte, from net.Addr) error { //nolint:cyclop
	// RFC 8489 §5: the encoded message length covers the whole body, so a
	// datagram with trailing bytes past it is not an exact STUN message and
	// must not touch a live transaction.
	if len(data) != stunHeaderSize+int(binary.BigEndian.Uint16(data[2:4])) {
		return fmt.Errorf("%w: %d bytes for length %d", errInexactSTUNMessage,
			len(data), binary.BigEndian.Uint16(data[2:4]))
	}

	raw := make([]byte, len(data))
	copy(raw, data)

	msg := &stun.Message{Raw: raw}
	if err := msg.Decode(); err != nil {
		return fmt.Errorf("%w: %s", errFailedToDecodeSTUN, err.Error())
	}

	if msg.Type.Class == stun.ClassRequest {
		return fmt.Errorf("%w : %s", errUnexpectedSTUNRequestMessage, msg.String())
	}

	if msg.Type.Class == stun.ClassIndication { // nolint:nestif
		switch msg.Type.Method {
		case stun.MethodData:
			var peerAddr proto.PeerAddress
			if err := peerAddr.GetFrom(msg); err != nil {
				return err
			}
			from = &net.UDPAddr{
				IP:   peerAddr.IP,
				Port: peerAddr.Port,
			}

			var data proto.Data
			if err := data.GetFrom(msg); err != nil {
				return err
			}

			c.log.Tracef("Data indication received from %s", from)

			relayedConn := c.relayedUDPConn()
			if relayedConn == nil {
				c.log.Debug("No relayed conn allocated")

				return nil // Silently discard
			}
			relayedConn.HandleInbound(data, from)
		case stun.MethodConnectionAttempt:
			var peerAddr proto.PeerAddress
			if err := peerAddr.GetFrom(msg); err != nil {
				return err
			}

			addr := &net.TCPAddr{
				IP:   peerAddr.IP,
				Port: peerAddr.Port,
			}

			var cid proto.ConnectionID
			if err := cid.GetFrom(msg); err != nil {
				return err
			}

			c.log.Debugf("Connection attempt from %s", addr)

			allocation := c.getTCPAllocation()
			if allocation == nil {
				c.log.Debug("No TCP allocation exists")

				return nil // Silently discard
			}

			allocation.HandleConnectionAttempt(addr, cid)
		default:
			c.log.Debug("Received unsupported STUN method")
		}

		return nil
	}

	// This is a STUN response message (transactional)
	// The type is either:
	// - stun.ClassSuccessResponse
	// - stun.ClassErrorResponse

	trKey := b64.StdEncoding.EncodeToString(msg.TransactionID[:])

	c.mutexTrMap.Lock()
	tr, ok := c.trMap.Find(trKey)
	if !ok {
		c.mutexTrMap.Unlock()
		// Silently discard
		c.log.Debugf("No transaction for %s", msg)

		return nil
	}

	// Validate the response against the live transaction before ending it: a
	// response that fails validation must leave the transaction pending so it
	// can still complete with the genuine answer or retransmit.
	if err := c.validateResponse(tr, msg, from); err != nil {
		c.mutexTrMap.Unlock()
		c.log.Debugf("Discarding response for %s: %s", trKey, err.Error())

		return nil
	}

	// End the transaction. The removal is instance-exact: the key may have
	// been reused by a newer transaction whose registration must survive.
	tr.StopRtxTimer()
	c.trMap.DeleteIf(trKey, tr)
	c.mutexTrMap.Unlock()

	if !tr.WriteResult(client.TransactionResult{
		Msg:     msg,
		From:    from,
		Retries: tr.Retries(),
	}) {
		c.log.Debugf("No listener for %s", msg)
	}

	return nil
}

// validateResponse checks a STUN response against its live transaction: the
// source must match the transaction destination, the method must match the
// request, a present FINGERPRINT must verify (and is required under policy),
// and a present MESSAGE-INTEGRITY must verify against the client credentials.
func (c *Client) validateResponse(tr *client.Transaction, msg *stun.Message, from net.Addr) error {
	if tr.To != nil && from != nil && tr.To.String() != from.String() {
		return fmt.Errorf("%w: from %s, expected %s", errResponseWrongSource, from, tr.To)
	}
	if msg.Type.Method != tr.Method {
		return fmt.Errorf("%w: got %s, expected %s", errResponseWrongMethod, msg.Type.Method, tr.Method)
	}

	return c.validateResponseAttributes(tr, msg)
}

// validateResponseAttributes verifies a response FINGERPRINT (present or
// required by policy) and its MESSAGE-INTEGRITY. A valid MESSAGE-INTEGRITY is
// required on a success response to an authenticated request (A8 "required
// message integrity"), so a forged unsigned success cannot complete it. Error
// responses may legitimately omit it — RFC 8489 §10.2.2 has the server send
// 400/401/438 and cached-mismatch errors unsigned — so there it is verified
// only when present.
func (c *Client) validateResponseAttributes(tr *client.Transaction, msg *stun.Message) error {
	if err := c.validateResponseFingerprint(msg); err != nil {
		return err
	}

	return c.validateResponseIntegrity(tr, msg)
}

// validateResponseFingerprint verifies a FINGERPRINT whenever one is present;
// its absence is not a protocol error.
func (c *Client) validateResponseFingerprint(msg *stun.Message) error {
	if msg.Contains(stun.AttrFingerprint) {
		if err := stun.Fingerprint.Check(msg); err != nil {
			return fmt.Errorf("%w: %s", errResponseBadFingerprint, err.Error())
		}
	}

	return nil
}

// validateResponseIntegrity verifies MESSAGE-INTEGRITY: required on a success
// response to an authenticated request, verified whenever present for an
// authenticated transaction or when this client holds a key.
func (c *Client) validateResponseIntegrity(tr *client.Transaction, msg *stun.Message) error {
	hasIntegrity := msg.Contains(stun.AttrMessageIntegrity)
	if tr.Authenticated && msg.Type.Class == stun.ClassSuccessResponse && !hasIntegrity {
		return errResponseMissingIntegrity
	}

	// RFC 8489 §9.2.5: the response is verified with the key its request
	// used, carried by the transaction — the client credentials may have been
	// recomputed by a later challenge while this response was in flight.
	if hasIntegrity && (tr.Authenticated || len(tr.Integrity) > 0) {
		if err := tr.Integrity.Check(msg); err != nil {
			return fmt.Errorf("%w: %s", errResponseBadIntegrity, err.Error())
		}
	}

	return nil
}

func (c *Client) handleChannelData(data []byte) error {
	chData := &proto.ChannelData{
		Raw: make([]byte, len(data)),
	}
	copy(chData.Raw, data)
	if err := chData.Decode(); err != nil {
		return err
	}

	relayedConn := c.relayedUDPConn()
	if relayedConn == nil {
		c.log.Debug("No relayed conn allocated")

		return nil // Silently discard
	}

	addr, ok := relayedConn.FindAddrByChannelNumber(uint16(chData.Number))
	if !ok {
		return fmt.Errorf("%w: %d", errChannelBindNotFound, int(chData.Number))
	}

	c.log.Tracef("Channel data received from %s (ch=%d)", addr.String(), int(chData.Number))

	relayedConn.HandleInbound(chData.Data, addr)

	return nil
}

func (c *Client) onRtxTimeout(tr *client.Transaction, nRtx int) { //nolint:cyclop
	c.mutexTrMap.Lock()

	// The callback authenticates by instance, not by key: a late callback of
	// a terminated incarnation must not touch a new transaction that reuses
	// the same transaction ID.
	found, ok := c.trMap.Find(tr.Key)
	if !ok || found != tr {
		c.mutexTrMap.Unlock()

		return // Already gone or the key belongs to a new transaction
	}
	trKey := tr.Key

	if nRtx == maxRtxCount {
		// All retransmissions failed. The removal is instance-exact for the
		// same reused-ID reason as the response path.
		c.trMap.DeleteIf(trKey, tr)
		c.mutexTrMap.Unlock()
		if !tr.WriteResult(client.TransactionResult{
			Err: fmt.Errorf("%w %s", ErrAllRetransmissionsFailed, trKey),
		}) {
			c.log.Debug("No listener for transaction")
		}

		return
	}
	c.mutexTrMap.Unlock()

	// The retransmission write happens outside every lock: a blocking
	// caller-owned socket must not stall the response demux or Close. A
	// concurrent completion makes this a benign duplicate send, and the
	// sticky terminal fence keeps a stale re-arm a no-op.
	c.log.Tracef("Retransmitting transaction %s to %s (nRtx=%d)",
		trKey, tr.To, nRtx)
	_, err := c.conn.WriteTo(tr.Raw, tr.To)
	if err != nil {
		c.mutexTrMap.Lock()
		removed := c.trMap.DeleteIf(trKey, tr)
		c.mutexTrMap.Unlock()
		// Only the remover delivers the terminal result: a concurrent
		// completion already delivered its own.
		if !removed {
			return
		}
		// The outbound write failure is the terminal cause: keep it wrapped,
		// so a caller can classify the outcome as a write failure instead of
		// a bare timeout.
		if !tr.WriteResult(client.TransactionResult{
			Err: fmt.Errorf("%w %s: %w", ErrFailedToRetransmitTransaction, trKey, err),
		}) {
			c.log.Debug("No listener for transaction")
		}

		return
	}
	tr.StartRtxTimer(c.onRtxTimeout)
}

func (c *Client) setRelayedUDPConn(conn *client.UDPConn) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	c.relayedConn = conn
}

func (c *Client) relayedUDPConn() *client.UDPConn {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	return c.relayedConn
}

func (c *Client) setTCPAllocation(alloc *client.TCPAllocation) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	c.tcpAllocation = alloc
}

func (c *Client) getTCPAllocation() *client.TCPAllocation {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	return c.tcpAllocation
}

func (c *Client) setReservationToken(reservationToken []byte) {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	c.reservationToken = reservationToken
}

func (c *Client) getReservationToken() []byte {
	c.mutex.RLock()
	defer c.mutex.RUnlock()

	return c.reservationToken
}
