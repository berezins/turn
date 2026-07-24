// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package turn

import (
	b64 "encoding/base64"
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/stretchr/testify/require"
)

// FuzzClientHandleInbound drives the client inbound demux with arbitrary
// datagrams: no input may panic, and no garbage datagram may complete a live
// transaction (only a genuine, validated response can).
func FuzzClientHandleInbound(f *testing.F) {
	// Seed corpus: empty, truncated STUN header, magic-cookie-only, malformed
	// ChannelData, and a structurally plausible but unmatched response.
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0x00, 0x01, 0x00, 0x00})
	f.Add([]byte{0x00, 0x01, 0x00, 0x08, 0x21, 0x12, 0xA4, 0x42})
	f.Add([]byte{0x40, 0x00, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF})
	longChannelData := make([]byte, 64)
	longChannelData[0] = 0x40
	f.Add(longChannelData)

	f.Fuzz(func(t *testing.T, data []byte) {
		conn := newDiscardingPacketConn()
		defer func() { _ = conn.Close() }()

		client, err := NewClient(&ClientConfig{Conn: conn, RTO: time.Hour})
		require.NoError(t, err)
		defer client.Close()

		serverIP := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478}
		msg, err := stun.Build(stun.TransactionID, stun.BindingRequest)
		require.NoError(t, err)
		go func() { _, _ = client.PerformTransaction(msg, serverIP, false) }()

		trKey := b64.StdEncoding.EncodeToString(msg.TransactionID[:])
		require.Eventually(t, func() bool {
			_, ok := client.trMap.Find(trKey)

			return ok
		}, 2*time.Second, time.Millisecond)

		// Must not panic on any input.
		_, _ = client.HandleInbound(data, serverIP)

		// A garbage datagram never completes the live transaction. Only when
		// the fuzzer reproduces the exact valid response (right cookie, txn,
		// method, well-formed) may the transaction be gone.
		if _, stillPending := client.trMap.Find(trKey); !stillPending {
			require.True(t, stun.IsMessage(data),
				"only a STUN message may complete the transaction")
			decoded := &stun.Message{Raw: append([]byte(nil), data...)}
			require.NoError(t, decoded.Decode(),
				"only a decodable STUN message may complete the transaction")
			require.Equal(t, msg.TransactionID, decoded.TransactionID,
				"only the matching transaction ID may complete the transaction")
		}
	})
}
