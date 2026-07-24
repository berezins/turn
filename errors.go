// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package turn

import (
	"errors"

	"github.com/pion/turn/v5/internal/client"
)

// ErrDuplicateTransactionID indicates a request reused the transaction ID of a
// live transaction; the live transaction stays registered untouched.
var ErrDuplicateTransactionID = errors.New("turn: transaction ID is already in use by a live transaction")

// ErrClientClosed indicates an operation was attempted on a closed client:
// Close is a sticky terminal state.
var ErrClientClosed = errors.New("turn: client is closed")

// ErrTooManyPermissions indicates a write was rejected because the allocation
// reached its configured permission limit; the incumbent permissions are
// unchanged.
var ErrTooManyPermissions = client.ErrTooManyPermissions

// ErrNoDetachableAllocation indicates DetachAllocation was called on a client
// without a live UDP allocation.
var ErrNoDetachableAllocation = errors.New("turn: no live allocation to detach")

// ErrAllocationMismatch indicates the server answered 437: no allocation
// lives on this five-tuple, so there is nothing to adopt.
var ErrAllocationMismatch = errors.New("turn: allocation mismatch: no allocation on this five-tuple")

// ErrAllRetransmissionsFailed indicates a transaction spent its whole
// retransmission budget without a response: the request timed out.
var ErrAllRetransmissionsFailed = errors.New("turn: all retransmissions failed for")

// ErrFailedToRetransmitTransaction indicates a retransmission could not be
// written to the socket; the underlying write error is wrapped.
var ErrFailedToRetransmitTransaction = errors.New("turn: failed to retransmit transaction")

var (
	errRelayAddressInvalid          = errors.New("turn: RelayAddress must be valid IP to use RelayAddressGeneratorStatic")
	errNoAvailableConns             = errors.New("turn: PacketConnConfigs and ConnConfigs are empty, unable to proceed")
	errConnUnset                    = errors.New("turn: PacketConnConfig must have a non-nil Conn")
	errListenerUnset                = errors.New("turn: ListenerConfig must have a non-nil Listener")
	errListeningAddressInvalid      = errors.New("turn: RelayAddressGenerator has invalid ListeningAddress")
	errRelayAddressGeneratorUnset   = errors.New("turn: RelayAddressGenerator in RelayConfig is unset")
	errInexactSTUNMessage           = errors.New("turn: STUN message length does not match the datagram")
	errMaxRetriesExceeded           = errors.New("turn: max retries exceeded")
	errMaxPortNotZero               = errors.New("turn: MaxPort must be not 0")
	errMinPortNotZero               = errors.New("turn: MaxPort must be not 0")
	errNilConn                      = errors.New("turn: conn cannot not be nil")
	errNilRelayedAddr               = errors.New("turn: relayed address cannot be nil")
	errResponseWrongSource          = errors.New("turn: response from unexpected source")
	errResponseWrongMethod          = errors.New("turn: response method does not match request")
	errResponseBadFingerprint       = errors.New("turn: response fingerprint invalid")
	errResponseBadIntegrity         = errors.New("turn: response message integrity invalid")
	errResponseMissingIntegrity     = errors.New("turn: authenticated success response has no message integrity")
	errAdoptionNeedsAuth            = errors.New("turn: adoption requires an authenticated Refresh")
	errAlreadyListening             = errors.New("turn: already listening")
	errFailedToClose                = errors.New("turn: Server failed to close")
	errChannelBindNotFound          = errors.New("no binding found for channel")
	errSTUNServerAddressNotSet      = errors.New("STUN server address is not set for the client")
	errOneAllocateOnly              = errors.New("only one Allocate() caller is allowed")
	errAlreadyAllocated             = errors.New("already allocated")
	errNonSTUNMessage               = errors.New("non-STUN message from STUN server")
	errFailedToDecodeSTUN           = errors.New("failed to decode STUN message")
	errUnexpectedSTUNRequestMessage = errors.New("unexpected STUN request message")
	errRelayAddressGeneratorNil     = errors.New("RelayAddressGenerator is nil")
)
