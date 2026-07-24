// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package turn

import (
	"context"
	b64 "encoding/base64"
	stderrors "errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v3"
	"github.com/pion/transport/v4/test"
	"github.com/pion/turn/v5/internal/client"
	"github.com/pion/turn/v5/internal/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildMsg(
	transactionID [stun.TransactionIDSize]byte,
	msgType stun.MessageType,
	additional ...stun.Setter,
) []stun.Setter {
	return append([]stun.Setter{&stun.Message{TransactionID: transactionID}, msgType}, additional...)
}

func createListeningTestClient(t *testing.T, loggerFactory logging.LoggerFactory) (*Client, net.PacketConn, bool) {
	t.Helper()

	conn, err := net.ListenPacket("udp4", "0.0.0.0:0") // nolint: noctx
	assert.NoError(t, err)

	c, err := NewClient(&ClientConfig{
		Conn:          conn,
		Software:      "TEST SOFTWARE",
		LoggerFactory: loggerFactory,
	})
	assert.NoError(t, err)
	assert.NoError(t, c.Listen())

	return c, conn, true
}

func createListeningTestClientWithSTUNServ(t *testing.T, loggerFactory logging.LoggerFactory) ( // nolint:lll
	*Client, net.PacketConn,
	bool,
) {
	t.Helper()

	conn, err := net.ListenPacket("udp4", "0.0.0.0:0") // nolint: noctx
	assert.NoError(t, err)

	addr := "stun1.l.google.com:19302"

	c, err := NewClient(&ClientConfig{
		STUNServerAddr: addr,
		Conn:           conn,
		LoggerFactory:  loggerFactory,
	})
	assert.NoError(t, err)
	assert.NoError(t, c.Listen())

	return c, conn, true
}

func TestClientWithSTUN(t *testing.T) {
	loggerFactory := logging.NewDefaultLoggerFactory()
	log := loggerFactory.NewLogger("test")

	t.Run("SendBindingRequest", func(t *testing.T) {
		client, pc, ok := createListeningTestClientWithSTUNServ(t, loggerFactory)
		if !ok {
			return
		}
		defer client.Close()

		resp, err := client.SendBindingRequest()
		assert.NoError(t, err, "should succeed")
		log.Debugf("mapped-addr: %s", resp)
		assert.Equal(t, 0, client.trMap.Size(), "should be no transaction left")
		assert.NoError(t, pc.Close())
	})

	t.Run("SendBindingRequestTo Parallel", func(t *testing.T) {
		client, pc, ok := createListeningTestClient(t, loggerFactory)
		if !ok {
			return
		}
		defer client.Close()

		// Simple channel fo go routine start signaling
		started := make(chan struct{})
		finished := make(chan struct{})
		var err1 error

		to, err := net.ResolveUDPAddr("udp4", "stun1.l.google.com:19302")
		assert.NoError(t, err)

		// stun1.l.google.com:19302, more at https://gist.github.com/zziuni/3741933#file-stuns-L5
		go func() {
			close(started)
			_, err1 = client.SendBindingRequestTo(to)
			close(finished)
		}()

		// Block until go routine is started to make two almost parallel requests
		<-started

		_, err = client.SendBindingRequestTo(to)
		assert.NoError(t, err)

		<-finished
		assert.NoErrorf(t, err1, "should succeed: %v", err)
		assert.NoError(t, pc.Close())
	})

	t.Run("NewClient should fail if Conn is nil", func(t *testing.T) {
		_, err := NewClient(&ClientConfig{
			LoggerFactory: loggerFactory,
		})
		assert.Error(t, err, "should fail")
	})

	t.Run("SendBindingRequestTo timeout", func(t *testing.T) {
		c, pc, ok := createListeningTestClient(t, loggerFactory)
		if !ok {
			return
		}
		defer c.Close()

		to, err := net.ResolveUDPAddr("udp4", "127.0.0.1:9")
		assert.NoError(t, err)

		c.rto = 10 * time.Millisecond // Force short timeout

		_, err = c.SendBindingRequestTo(to)
		assert.NotNil(t, err)
		assert.NoError(t, pc.Close())
	})
}

// Create an allocation, and then delete all nonces
// The subsequent Write on the allocation will cause a CreatePermission
// which will be forced to handle a stale nonce response.
func TestClientNonceExpiration(t *testing.T) {
	udpListener, err := net.ListenPacket("udp4", "0.0.0.0:3478") // nolint: noctx
	assert.NoError(t, err)

	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		PacketConnConfigs: []PacketConnConfig{
			{
				PacketConn: udpListener,
				RelayAddressGenerator: &RelayAddressGeneratorStatic{
					RelayAddress: net.ParseIP("127.0.0.1"),
					Address:      "0.0.0.0",
				},
			},
		},
		Realm: "pion.ly",
	})
	assert.NoError(t, err)

	conn, err := net.ListenPacket("udp4", "0.0.0.0:0") // nolint: noctx
	assert.NoError(t, err)

	client, err := NewClient(&ClientConfig{
		Conn:           conn,
		STUNServerAddr: testAddr,
		TURNServerAddr: testAddr,
		Username:       "foo",
		Password:       "pass",
	})
	assert.NoError(t, err)
	assert.NoError(t, client.Listen())

	allocation, err := client.Allocate()
	assert.NoError(t, err)

	_, err = allocation.WriteTo([]byte{0x00}, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080})
	assert.NoError(t, err)

	// Shutdown
	assert.NoError(t, allocation.Close())
	assert.NoError(t, conn.Close())
	assert.NoError(t, server.Close())
}

// Create a TCP-based allocation and verify allocation can be created.
func TestTCPClient(t *testing.T) {
	// Setup server
	tcpListener, err := net.Listen("tcp4", "0.0.0.0:13478") //nolint: gosec,noctx
	require.NoError(t, err)

	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		ListenerConfigs: []ListenerConfig{
			{
				Listener: tcpListener,
				RelayAddressGenerator: &RelayAddressGeneratorStatic{
					RelayAddress: net.ParseIP("127.0.0.1"),
					Address:      "0.0.0.0",
				},
			},
		},
		Realm: "pion.ly",
	})
	require.NoError(t, err)

	// Setup clients
	conn, err := net.Dial("tcp", "127.0.0.1:13478") // nolint: noctx
	require.NoError(t, err)

	serverAddr := "127.0.0.1:13478"

	client, err := NewClient(&ClientConfig{
		Conn:           NewSTUNConn(conn),
		STUNServerAddr: serverAddr,
		TURNServerAddr: serverAddr,
		Username:       "foo",
		Password:       "pass",
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())

	require.Equal(t, serverAddr, client.STUNServerAddr().String())

	allocation, err := client.AllocateTCP()
	require.NoError(t, err)

	peerAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:12345")
	require.NoError(t, err)
	require.NoError(t, client.CreatePermission(peerAddr))

	var cid proto.ConnectionID = 5
	transactionID := [stun.TransactionIDSize]byte{1, 2, 3}
	attrs := buildMsg(
		transactionID,
		stun.NewType(stun.MethodConnectionAttempt, stun.ClassIndication),
		cid,
		proto.PeerAddress{IP: peerAddr.IP, Port: peerAddr.Port},
	)

	msg, err := stun.Build(attrs...)
	require.NoError(t, err)

	require.NoError(t, client.handleSTUNMessage(msg.Raw, peerAddr))

	// Shutdown
	require.NoError(t, allocation.Close())
	require.NoError(t, conn.Close())
	require.NoError(t, server.Close())
}

func TestTCPClientWithoutAddress(t *testing.T) {
	// Setup server
	tcpListener, err := net.Listen("tcp4", "0.0.0.0:13478") //nolint: gosec,noctx
	assert.NoError(t, err)

	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			// Sleep needed for sending retransmission.
			if runtime.GOOS == "windows" {
				time.Sleep(20 * time.Millisecond)
			} else {
				time.Sleep(time.Millisecond)
			}

			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		ListenerConfigs: []ListenerConfig{
			{
				Listener: tcpListener,
				RelayAddressGenerator: &RelayAddressGeneratorStatic{
					RelayAddress: net.ParseIP("127.0.0.1"),
					Address:      "0.0.0.0",
				},
			},
		},
		Realm: "pion.ly",
	})
	assert.NoError(t, err)

	// Test tcp client without turn server address with small RTO.
	conn, err := net.Dial("tcp", "127.0.0.1:13478") // nolint: noctx
	assert.NoError(t, err)

	client, err := NewClient(&ClientConfig{
		Conn:     NewSTUNConn(conn),
		Username: "foo",
		Password: "pass",
		RTO:      time.Nanosecond,
	})
	assert.NoError(t, err)
	assert.NoError(t, client.Listen())
	defer client.Close()

	_, err = client.Allocate()
	// Due to small RTO all retrasmissions fail.
	assert.ErrorIs(t, err, ErrAllRetransmissionsFailed)
	assert.NoError(t, conn.Close())

	// Test tcp client without turn server with successful allocation.
	conn, err = net.Dial("tcp", "127.0.0.1:13478") // nolint: noctx

	assert.NoError(t, err)

	client, err = NewClient(&ClientConfig{
		Conn:     NewSTUNConn(conn),
		Username: "foo",
		Password: "pass",
	})
	assert.NoError(t, err)
	assert.NoError(t, client.Listen())

	relayConn, err := client.Allocate()
	assert.NoError(t, err)

	// Shutdown
	assert.NoError(t, relayConn.Close())
	assert.NoError(t, conn.Close())
	assert.NoError(t, server.Close())
}

func TestClientReadTimout(t *testing.T) {
	udpListener, err := net.ListenPacket("udp4", "0.0.0.0:3478") // nolint: noctx
	assert.NoError(t, err)

	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		PacketConnConfigs: []PacketConnConfig{
			{
				PacketConn: udpListener,
				RelayAddressGenerator: &RelayAddressGeneratorStatic{
					RelayAddress: net.ParseIP("127.0.0.1"),
					Address:      "0.0.0.0",
				},
			},
		},
		Realm: "pion.ly",
	})
	assert.NoError(t, err)

	stunClientConn, err := net.ListenPacket("udp4", "0.0.0.0:0") // nolint: noctx
	assert.NoError(t, err)

	client, err := NewClient(&ClientConfig{
		Conn:           stunClientConn,
		STUNServerAddr: testAddr,
		TURNServerAddr: testAddr,
		Username:       "foo",
		Password:       "pass",
	})
	assert.NoError(t, err)
	assert.NoError(t, client.Listen())

	allocation, err := client.Allocate()
	assert.NoError(t, err)

	assert.NoError(t, allocation.SetReadDeadline(time.Now().Add(time.Nanosecond)))
	_, _, err = allocation.ReadFrom(nil)
	assert.Contains(t, err.Error(), "i/o timeout")

	// Shutdown
	assert.NoError(t, allocation.Close())
	assert.NoError(t, stunClientConn.Close())
	assert.NoError(t, server.Close())

	_, _, err = allocation.ReadFrom(nil)
	assert.Contains(t, err.Error(), "use of closed network connection")
}

func TestTCPClientDial(t *testing.T) {
	tcpListener, err := net.Listen("tcp4", "0.0.0.0:3478") //nolint: gosec,noctx
	require.NoError(t, err)

	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		ListenerConfigs: []ListenerConfig{
			{
				Listener: tcpListener,
				RelayAddressGenerator: &RelayAddressGeneratorStatic{
					RelayAddress: net.ParseIP("127.0.0.1"),
					Address:      "0.0.0.0",
				},
			},
		},
		Realm: "pion.ly",
	})
	require.NoError(t, err)

	clientConn, err := net.Dial("tcp", testAddr) // nolint: noctx
	require.NoError(t, err)

	client, err := NewClient(&ClientConfig{
		Conn:           NewSTUNConn(clientConn),
		STUNServerAddr: testAddr,
		TURNServerAddr: testAddr,
		Username:       "foo",
		Password:       "pass",
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())

	allocation, err := client.AllocateTCP()
	assert.NoError(t, err)

	remotePeerConn, err := net.Listen("tcp4", "127.0.0.1:0") // nolint: noctx
	assert.NoError(t, err)

	hasReadCtx, hasReadCancel := context.WithCancel(context.Background())
	hasClosedCtx, hasClosedCancel := context.WithCancel(context.Background())

	expectedMsg := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	go func() {
		inboundTCPConn, inboundErr := remotePeerConn.Accept()
		assert.NoError(t, inboundErr)

		remoteAddr := inboundTCPConn.RemoteAddr()
		assert.Equal(t, allocation.Addr().String(), remoteAddr.String(), "peer conn: remote address = relay address")

		_, inboundErr = inboundTCPConn.Write(expectedMsg)
		assert.NoError(t, inboundErr)

		inboundBuffer := make([]byte, len(expectedMsg))
		_, inboundErr = inboundTCPConn.Read(inboundBuffer)
		assert.NoError(t, inboundErr)
		assert.Equal(t, expectedMsg, inboundBuffer)
		hasReadCancel()

		_, inboundErr = inboundTCPConn.Read(inboundBuffer)
		assert.ErrorIs(t, inboundErr, io.EOF)
		hasClosedCancel()
	}()

	remotePeerAddr, ok := remotePeerConn.Addr().(*net.TCPAddr)
	assert.True(t, ok)

	connectionBindConn, err := allocation.Dial("tcp4", remotePeerAddr.String())
	assert.NoError(t, err)

	localAddr := connectionBindConn.LocalAddr()
	assert.Equal(t, allocation.Addr().String(), localAddr.String(), "client conn: local address = relay address")

	channelBindConnBuffer := make([]byte, len(expectedMsg))
	_, err = connectionBindConn.Read(channelBindConnBuffer)
	assert.NoError(t, err)
	assert.Equal(t, expectedMsg, channelBindConnBuffer)

	_, err = connectionBindConn.Write(expectedMsg)
	assert.NoError(t, err)
	<-hasReadCtx.Done()

	// Closing the ConnectionBind must close the TCP Socket
	assert.NoError(t, connectionBindConn.Close())

	// Shutdown
	<-hasClosedCtx.Done()
	assert.NoError(t, allocation.Close())
	assert.NoError(t, clientConn.Close())
	assert.NoError(t, server.Close())
	assert.NoError(t, remotePeerConn.Close())
}

func TestTCPClientAccept(t *testing.T) {
	tcpListener, err := net.Listen("tcp4", "0.0.0.0:3478") //nolint: gosec,noctx
	require.NoError(t, err)

	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		ListenerConfigs: []ListenerConfig{
			{
				Listener: tcpListener,
				RelayAddressGenerator: &RelayAddressGeneratorStatic{
					RelayAddress: net.ParseIP("127.0.0.1"),
					Address:      "0.0.0.0",
				},
			},
		},
		Realm: "pion.ly",
	})
	require.NoError(t, err)

	clientConn, err := net.Dial("tcp", testAddr) // nolint: noctx
	require.NoError(t, err)

	client, err := NewClient(&ClientConfig{
		Conn:           NewSTUNConn(clientConn),
		STUNServerAddr: testAddr,
		TURNServerAddr: testAddr,
		Username:       "foo",
		Password:       "pass",
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())

	allocation, err := client.AllocateTCP()
	assert.NoError(t, err)

	// Install a permission for the loopback peer before it connects (RFC 6062 §5).
	require.NoError(t, client.CreatePermission(&net.TCPAddr{IP: net.ParseIP("127.0.0.1")}))

	expectedMsg := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	peerConn, err := net.Dial("tcp4", allocation.Addr().String()) // nolint: noctx
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_, wErr := peerConn.Write(expectedMsg)
		assert.NoError(t, wErr)

		peerBuf := make([]byte, len(expectedMsg))
		_, rErr := peerConn.Read(peerBuf)
		assert.NoError(t, rErr)
		assert.Equal(t, expectedMsg, peerBuf)

		cancel()
	}()

	allocationConn, err := allocation.Accept()
	assert.NoError(t, err)

	allocationConnBuffer := make([]byte, len(expectedMsg))
	_, err = allocationConn.Read(allocationConnBuffer)
	assert.NoError(t, err)
	assert.Equal(t, expectedMsg, allocationConnBuffer)

	_, err = allocationConn.Write(expectedMsg)
	assert.NoError(t, err)
	<-ctx.Done()

	// Shutdown
	assert.NoError(t, peerConn.Close())
	assert.NoError(t, allocation.Close())
	assert.NoError(t, clientConn.Close())
	assert.NoError(t, server.Close())
}

func TestTCPClientMultipleConns(t *testing.T) {
	tcpListener, err := net.Listen("tcp4", "0.0.0.0:3478") //nolint: gosec,noctx
	require.NoError(t, err)

	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		ListenerConfigs: []ListenerConfig{
			{
				Listener: tcpListener,
				RelayAddressGenerator: &RelayAddressGeneratorStatic{
					RelayAddress: net.ParseIP("127.0.0.1"),
					Address:      "0.0.0.0",
				},
			},
		},
		Realm: "pion.ly",
	})
	require.NoError(t, err)

	clientConn, err := net.Dial("tcp", testAddr) // nolint: noctx
	require.NoError(t, err)

	client, err := NewClient(&ClientConfig{
		Conn:           NewSTUNConn(clientConn),
		STUNServerAddr: testAddr,
		TURNServerAddr: testAddr,
		Username:       "foo",
		Password:       "pass",
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())

	allocation, err := client.AllocateTCP()
	assert.NoError(t, err)

	// Install a permission for the loopback peer before it connects (RFC 6062 §5).
	require.NoError(t, client.CreatePermission(&net.TCPAddr{IP: net.ParseIP("127.0.0.1")}))

	var wg sync.WaitGroup
	runPeerDialer := func(i int) net.Conn {
		relayAddr, ok := allocation.Addr().(*net.TCPAddr)
		assert.True(t, ok)

		expectedMsg := []byte{0xDE, 0xAD, 0xBE, 0xEF, byte(i)} //nolint:gosec // no overflow, test sample.
		peerConn, peerErr := net.DialTCP("tcp4", nil, relayAddr)
		assert.NoError(t, peerErr)

		peerBuffer := make([]byte, len(expectedMsg))
		_, peerErr = peerConn.Read(peerBuffer)
		assert.NoError(t, peerErr)
		assert.Equal(t, expectedMsg, peerBuffer)

		_, peerErr = peerConn.Write(expectedMsg)
		assert.NoError(t, peerErr)

		return peerConn
	}

	runPeerAcceptor := func(ctx context.Context, i int) (net.Listener, net.Addr) {
		remotePeerListener, err := net.Listen("tcp4", "127.0.0.1:0") // nolint: noctx
		assert.NoError(t, err)

		expectedMsg := []byte{0xDE, 0xAD, 0xBE, 0xEF, byte(i)} //nolint:gosec // no overflow, test sample.
		wg.Add(1)
		go func() {
			defer wg.Done()

			peerConn, peerErr := remotePeerListener.Accept()
			assert.NoError(t, peerErr)

			peerBuffer := make([]byte, len(expectedMsg))
			_, peerErr = peerConn.Read(peerBuffer)
			assert.NoError(t, peerErr)
			assert.Equal(t, expectedMsg, peerBuffer)

			_, peerErr = peerConn.Write(expectedMsg)
			assert.NoError(t, peerErr)

			<-ctx.Done()

			assert.NoError(t, peerConn.Close())
		}()

		return remotePeerListener, remotePeerListener.Addr()
	}

	runClientDialer := func(remotePeerAddr net.Addr, i int) net.Conn {
		dialerConn, err := allocation.Dial("tcp4", remotePeerAddr.String())
		assert.NoError(t, err)

		expectedMsg := []byte{0xDE, 0xAD, 0xBE, 0xEF, byte(i)} //nolint:gosec // no overflow, test sample.
		_, err = dialerConn.Write(expectedMsg)
		assert.NoError(t, err)

		clientBuffer := make([]byte, len(expectedMsg))
		_, err = dialerConn.Read(clientBuffer)
		assert.NoError(t, err)
		assert.Equal(t, expectedMsg, clientBuffer)

		return dialerConn
	}

	runClientAcceptor := func(ctx context.Context, i int) {
		wg.Add(1)
		go func() {
			defer wg.Done()

			acceptorConn, err := allocation.Accept()
			assert.NoError(t, err)

			expectedMsg := []byte{0xDE, 0xAD, 0xBE, 0xEF, byte(i)} //nolint:gosec // no overflow, test sample.
			_, err = acceptorConn.Write(expectedMsg)
			assert.NoError(t, err)

			clientBuffer := make([]byte, len(expectedMsg))
			_, err = acceptorConn.Read(clientBuffer)
			assert.NoError(t, err)
			assert.Equal(t, expectedMsg, clientBuffer)

			<-ctx.Done()

			assert.NoError(t, acceptorConn.Close())
		}()
	}

	ctx, cancel := context.WithCancel(context.Background())
	clientConns := []net.Conn{}
	peerConns := []net.Conn{}
	peerListeners := []net.Listener{}
	for i := range 3 {
		// client -> server -> peer
		peerListener, peerAddr := runPeerAcceptor(ctx, i)
		time.Sleep(time.Second)
		peerListeners = append(peerListeners, peerListener)
		dialerConn := runClientDialer(peerAddr, i)
		clientConns = append(clientConns, dialerConn)

		// peer -> server -> client
		runClientAcceptor(ctx, i)
		peerConn := runPeerDialer(i)
		peerConns = append(peerConns, peerConn)
	}

	cancel()
	wg.Wait()

	// Shutdown
	for i := range 3 {
		assert.NoError(t, peerListeners[i].Close())
		assert.NoError(t, peerConns[i].Close())
		assert.NoError(t, clientConns[i].Close())
	}
	assert.NoError(t, allocation.Close())
	assert.NoError(t, server.Close())
	assert.NoError(t, clientConn.Close())
}

func TestInferAddressFamilyFromConn(t *testing.T) {
	t.Run("IPv4 UDP connection", func(t *testing.T) {
		conn, err := net.ListenPacket("udp4", "0.0.0.0:0") //nolint:noctx
		assert.NoError(t, err)
		defer conn.Close() //nolint:errcheck

		family, err := inferAddressFamilyFromConn(conn)
		assert.NoError(t, err)
		assert.Equal(t, proto.RequestedFamilyIPv4, family)
	})

	t.Run("IPv6 UDP connection", func(t *testing.T) {
		conn, err := net.ListenPacket("udp6", "[::]:0") //nolint:noctx
		assert.NoError(t, err)
		defer conn.Close() //nolint:errcheck

		family, err := inferAddressFamilyFromConn(conn)
		assert.NoError(t, err)
		assert.Equal(t, proto.RequestedFamilyIPv6, family)
	})
}

func TestGetRequestedAddressFamily(t *testing.T) {
	log := logging.NewDefaultLoggerFactory().NewLogger("test")

	t.Run("Explicit IPv4 in config", func(t *testing.T) {
		conn, err := net.ListenPacket("udp6", "[::]:0") //nolint:noctx
		assert.NoError(t, err)
		defer conn.Close() //nolint:errcheck

		config := &ClientConfig{
			Conn:                   conn,
			RequestedAddressFamily: proto.RequestedFamilyIPv4,
		}

		// Should use explicit config even though conn is IPv6
		family := getRequestedAddressFamily(log, config)
		assert.Equal(t, proto.RequestedFamilyIPv4, family)
	})

	t.Run("Explicit IPv6 in config", func(t *testing.T) {
		conn, err := net.ListenPacket("udp4", "0.0.0.0:0") //nolint:noctx
		assert.NoError(t, err)
		defer conn.Close() //nolint:errcheck

		config := &ClientConfig{
			Conn:                   conn,
			RequestedAddressFamily: proto.RequestedFamilyIPv6,
		}

		// Should use explicit config even though conn is IPv4
		family := getRequestedAddressFamily(log, config)
		assert.Equal(t, proto.RequestedFamilyIPv6, family)
	})

	t.Run("Infer IPv4 from connection", func(t *testing.T) {
		conn, err := net.ListenPacket("udp4", "0.0.0.0:0") //nolint:noctx
		assert.NoError(t, err)
		defer conn.Close() //nolint:errcheck

		config := &ClientConfig{
			Conn: conn,
			// RequestedAddressFamily not set (zero value)
		}

		// Should infer IPv4 from connection
		family := getRequestedAddressFamily(log, config)
		assert.Equal(t, proto.RequestedFamilyIPv4, family)
	})

	t.Run("Infer IPv6 from connection", func(t *testing.T) {
		conn, err := net.ListenPacket("udp6", "[::]:0") //nolint:noctx
		assert.NoError(t, err)
		defer conn.Close() //nolint:errcheck

		config := &ClientConfig{
			Conn: conn,
			// RequestedAddressFamily not set (zero value)
		}

		// Should infer IPv6 from connection
		family := getRequestedAddressFamily(log, config)
		assert.Equal(t, proto.RequestedFamilyIPv6, family)
	})
}

func TestAppendRequestedAddressFamilyOrReservation(t *testing.T) {
	t.Run("IPv4 omits attribute", func(t *testing.T) {
		setters := appendRequestedAddressFamilyOrReservation(
			[]stun.Setter{stun.TransactionID, stun.NewType(stun.MethodAllocate, stun.ClassRequest)},
			proto.RequestedFamilyIPv4,
			nil,
		)

		msg, err := stun.Build(setters...)
		require.NoError(t, err)

		assert.False(t, msg.Contains(stun.AttrRequestedAddressFamily))
	})

	t.Run("IPv6 includes attribute", func(t *testing.T) {
		setters := appendRequestedAddressFamilyOrReservation(
			[]stun.Setter{stun.TransactionID, stun.NewType(stun.MethodAllocate, stun.ClassRequest)},
			proto.RequestedFamilyIPv6,
			nil,
		)

		msg, err := stun.Build(setters...)
		require.NoError(t, err)

		var raf proto.RequestedAddressFamily
		require.NoError(t, raf.GetFrom(msg))
		assert.Equal(t, proto.RequestedFamilyIPv6, raf)
	})

	t.Run("Reservation token takes precedence", func(t *testing.T) {
		token := proto.ReservationToken{1, 2, 3, 4, 5, 6, 7, 8}
		setters := appendRequestedAddressFamilyOrReservation(
			[]stun.Setter{stun.TransactionID, stun.NewType(stun.MethodAllocate, stun.ClassRequest)},
			proto.RequestedFamilyIPv6,
			token,
		)

		msg, err := stun.Build(setters...)
		require.NoError(t, err)

		var parsedToken proto.ReservationToken
		require.NoError(t, parsedToken.GetFrom(msg))
		assert.Equal(t, token, parsedToken)
		assert.False(t, msg.Contains(stun.AttrRequestedAddressFamily))
	})
}

type channelBindFilterConn struct {
	net.PacketConn

	doFilter bool
}

func (c *channelBindFilterConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	for {
		n, addr, err = c.PacketConn.ReadFrom(p)

		if c.doFilter {
			stunMsg := &stun.Message{Raw: p[:n]}
			if err := stunMsg.Decode(); err == nil && stunMsg.Type.Method == stun.MethodChannelBind {
				continue
			}
		}

		return
	}
}

func TestClientE2E(t *testing.T) {
	doTest := func(disableChannelBind bool) {
		udpListener, err := net.ListenPacket("udp4", "0.0.0.0:3478") // nolint: noctx
		assert.NoError(t, err)

		server, err := NewServer(ServerConfig{
			AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
				return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
			},
			PacketConnConfigs: []PacketConnConfig{
				{
					PacketConn: &channelBindFilterConn{udpListener, disableChannelBind},
					RelayAddressGenerator: &RelayAddressGeneratorStatic{
						RelayAddress: net.ParseIP("127.0.0.1"),
						Address:      "0.0.0.0",
					},
				},
			},
			Realm:              "pion.ly",
			AllocationLifetime: time.Second,
			PermissionTimeout:  time.Millisecond * 100,
			ChannelBindTimeout: time.Millisecond * 100,
		})
		assert.NoError(t, err)

		stunClientConn, err := net.ListenPacket("udp4", "0.0.0.0:0") // nolint: noctx
		assert.NoError(t, err)

		client, err := NewClient(&ClientConfig{
			Conn:                      stunClientConn,
			STUNServerAddr:            testAddr,
			TURNServerAddr:            testAddr,
			Username:                  "foo",
			Password:                  "pass",
			PermissionRefreshInterval: time.Millisecond * 50,
			bindingRefreshInterval:    time.Millisecond * 50,
			bindingCheckInterval:      time.Millisecond * 50,
		})
		assert.NoError(t, err)
		assert.NoError(t, client.Listen())

		allocation, err := client.Allocate()
		assert.NoError(t, err)

		remotePeerConn, err := net.ListenPacket("udp4", "0.0.0.0:0") // nolint: noctx
		assert.NoError(t, err)

		remotePeerAddr, ok := remotePeerConn.LocalAddr().(*net.UDPAddr)
		assert.True(t, ok)

		allocationAddr, ok := allocation.LocalAddr().(*net.UDPAddr)
		assert.True(t, ok)

		sendPackets := func(src, dst net.PacketConn, port int) {
			const expectedPktCount = 25
			expectedPacket := []byte{0xDE, 0xAD, 0xBE, 0xEF}

			pktCount := atomic.Uint32{}
			go func() {
				buff := make([]byte, len(expectedPacket))
				for pktCount.Load() < expectedPktCount {
					i, _, readErr := dst.ReadFrom(buff)
					assert.NoError(t, readErr)

					assert.Equal(t, expectedPacket, buff[:i])
					pktCount.Add(1)
				}
			}()
			for pktCount.Load() < expectedPktCount {
				_, err = src.WriteTo(expectedPacket, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
				assert.NoError(t, err)

				time.Sleep(time.Millisecond * 25)
			}
		}

		sendPackets(allocation, remotePeerConn, remotePeerAddr.Port)
		sendPackets(remotePeerConn, allocation, allocationAddr.Port)

		assert.NotNil(t, client.TURNServerAddr())
		assert.NotNil(t, client.Username())
		assert.NotNil(t, client.Realm())

		// Shutdown
		assert.NoError(t, remotePeerConn.Close())
		assert.NoError(t, allocation.Close())
		assert.NoError(t, stunClientConn.Close())
		assert.NoError(t, server.Close())
	}

	doTest(true)
	doTest(false)
}

// failingSendPacketConn fails every write and blocks reads until closed.
type failingSendPacketConn struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newFailingSendPacketConn() *failingSendPacketConn {
	return &failingSendPacketConn{closed: make(chan struct{})}
}

func (c *failingSendPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed

	return 0, nil, io.EOF
}

func (c *failingSendPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	return 0, errFakeSendFailure
}

func (c *failingSendPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })

	return nil
}

func (c *failingSendPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478}
}

func (c *failingSendPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *failingSendPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failingSendPacketConn) SetWriteDeadline(time.Time) error { return nil }

var errFakeSendFailure = stderrors.New("simulated send failure")

// TestPerformTransactionInitialWriteFailureCleansRegistry ensures a transaction
// whose initial send failed is removed from the registry and reported as a
// terminal error: no pending entry without a retransmission timer may survive.
func TestPerformTransactionInitialWriteFailureCleansRegistry(t *testing.T) {
	conn := newFailingSendPacketConn()
	defer func() { _ = conn.Close() }()

	client, err := NewClient(&ClientConfig{Conn: conn})
	require.NoError(t, err)
	defer client.Close()

	msg, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	require.NoError(t, err)

	_, err = client.PerformTransaction(msg, conn.LocalAddr(), false)
	require.ErrorIs(t, err, errFakeSendFailure)

	trKey := b64.StdEncoding.EncodeToString(msg.TransactionID[:])
	_, stillRegistered := client.trMap.Find(trKey)
	require.False(t, stillRegistered,
		"a transaction whose initial send failed must not stay registered")
	require.Zero(t, client.trMap.Size())
}

// discardingPacketConn accepts every write and blocks reads until closed.
type discardingPacketConn struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newDiscardingPacketConn() *discardingPacketConn {
	return &discardingPacketConn{closed: make(chan struct{})}
}

func (c *discardingPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed

	return 0, nil, io.EOF
}

func (c *discardingPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return len(b), nil
}

func (c *discardingPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })

	return nil
}

func (c *discardingPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478}
}

func (c *discardingPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *discardingPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *discardingPacketConn) SetWriteDeadline(time.Time) error { return nil }

// TestPerformTransactionDuplicateTransactionIDRejected ensures a request
// reusing a live transaction ID is rejected with a machine-readable error and
// the live operation stays registered untouched.
func TestPerformTransactionDuplicateTransactionIDRejected(t *testing.T) {
	conn := newDiscardingPacketConn()
	defer func() { _ = conn.Close() }()

	client, err := NewClient(&ClientConfig{Conn: conn})
	require.NoError(t, err)
	defer client.Close()

	msg, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	require.NoError(t, err)

	_, err = client.PerformTransaction(msg, conn.LocalAddr(), true)
	require.NoError(t, err)

	trKey := b64.StdEncoding.EncodeToString(msg.TransactionID[:])
	original, registered := client.trMap.Find(trKey)
	require.True(t, registered)

	_, err = client.PerformTransaction(msg, conn.LocalAddr(), true)
	require.ErrorIs(t, err, ErrDuplicateTransactionID,
		"a duplicate transaction ID must be rejected with the machine-readable cause")

	still, registered := client.trMap.Find(trKey)
	require.True(t, registered, "the live operation must stay registered")
	require.Same(t, original, still, "the live operation must not be replaced")
	require.Equal(t, 1, client.trMap.Size())
}

// refreshWatchConn records whether a zero-lifetime Refresh request (a
// deallocation) left through the wrapped connection.
type refreshWatchConn struct {
	net.PacketConn
	sawDeallocation atomic.Bool
}

func (c *refreshWatchConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if stun.IsMessage(b) {
		msg := &stun.Message{Raw: append([]byte(nil), b...)}
		if err := msg.Decode(); err == nil &&
			msg.Type.Method == stun.MethodRefresh && msg.Type.Class == stun.ClassRequest {
			var lifetime proto.Lifetime
			if err := lifetime.GetFrom(msg); err == nil && lifetime.Duration == 0 {
				c.sawDeallocation.Store(true)
			}
		}
	}

	return c.PacketConn.WriteTo(b, addr)
}

// TestClientCloseJoinsWorkers ensures Close is a sticky terminal state that
// joins every client-owned worker — the Listen reader and the allocation's
// local refresh timers — without deallocating the server-side allocation.
func TestClientCloseJoinsWorkers(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		PacketConnConfigs: []PacketConnConfig{{
			PacketConn: serverConn,
			RelayAddressGenerator: &RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
		Realm:              "pion.ly",
		AllocationLifetime: time.Second,
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, server.Close()) }()

	rawClientConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	defer func() { _ = rawClientConn.Close() }()
	clientConn := &refreshWatchConn{PacketConn: rawClientConn}

	serverAddr := serverConn.LocalAddr().String()
	client, err := NewClient(&ClientConfig{
		Conn:           clientConn,
		STUNServerAddr: serverAddr,
		TURNServerAddr: serverAddr,
		Username:       "foo",
		Password:       "pass",
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())

	relayConn, err := client.Allocate()
	require.NoError(t, err)
	_ = relayConn // deliberately left open: Close must quiesce its workers

	client.Close()

	// The listener is joined by Close itself, not by the connection close: a
	// datagram sent to the client socket now reaches the socket's owner.
	poker, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	defer func() { _ = poker.Close() }()
	_, err = poker.WriteTo([]byte("post-close-poke"), rawClientConn.LocalAddr())
	require.NoError(t, err)
	require.NoError(t, rawClientConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, _, err := rawClientConn.ReadFrom(buf)
	require.NoError(t, err,
		"the Listen reader must be joined by Close so the socket read returns to its owner")
	require.Equal(t, "post-close-poke", string(buf[:n]))

	// Sticky terminal state: new TURN operations are rejected machine-readably.
	msg, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	require.NoError(t, err)
	_, err = client.PerformTransaction(msg, serverConn.LocalAddr(), false)
	require.ErrorIs(t, err, ErrClientClosed)
	require.ErrorIs(t, client.Listen(), ErrClientClosed)

	// Close is idempotent.
	client.Close()

	// Close itself must not deallocate: the live allocation stays adoptable.
	// (An explicit relayed-connection Close keeps its historical
	// fire-and-forget deallocation attempt — pinned by the upstream suite.)
	require.False(t, clientConn.sawDeallocation.Load(),
		"Close must not send a zero-lifetime Refresh for the live allocation")
}

// scriptedAllocationServer answers each received STUN request with the next
// scripted response builder, exposing every received request for assertions.
type scriptedAllocationServer struct {
	conn     net.PacketConn
	mu       sync.Mutex
	requests []*stun.Message
	script   []func(req *stun.Message) *stun.Message
	done     chan struct{}
}

func newScriptedAllocationServer(
	t *testing.T, script ...func(req *stun.Message) *stun.Message,
) *scriptedAllocationServer {
	t.Helper()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)

	server := &scriptedAllocationServer{conn: conn, script: script, done: make(chan struct{})}
	go server.serve()
	t.Cleanup(func() {
		_ = conn.Close()
		<-server.done
	})

	return server
}

func (s *scriptedAllocationServer) serve() {
	defer close(s.done)
	buf := make([]byte, 1500)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
		if err := req.Decode(); err != nil {
			continue
		}

		s.mu.Lock()
		index := len(s.requests)
		s.requests = append(s.requests, req)
		var build func(req *stun.Message) *stun.Message
		if index < len(s.script) {
			build = s.script[index]
		}
		s.mu.Unlock()

		if build == nil {
			continue
		}
		res := build(req)
		if res == nil {
			continue
		}
		if _, err := s.conn.WriteTo(res.Raw, from); err != nil {
			return
		}
	}
}

func (s *scriptedAllocationServer) request(t *testing.T, index int) *stun.Message {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.Greater(t, len(s.requests), index, "expected request %d to have been received", index)

	return s.requests[index]
}

func (s *scriptedAllocationServer) requestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.requests)
}

func allocationChallenge(t *testing.T, code stun.ErrorCode, realm, nonce string) func(req *stun.Message) *stun.Message {
	t.Helper()

	return func(req *stun.Message) *stun.Message {
		res, err := stun.Build(
			&stun.Message{TransactionID: req.TransactionID},
			stun.NewType(req.Type.Method, stun.ClassErrorResponse),
			stun.ErrorCodeAttribute{Code: code},
			stun.NewRealm(realm),
			stun.NewNonce(nonce),
		)
		require.NoError(t, err)

		return res
	}
}

func allocationSuccess(t *testing.T, realm string) func(req *stun.Message) *stun.Message {
	t.Helper()

	return func(req *stun.Message) *stun.Message {
		res, err := stun.Build(
			&stun.Message{TransactionID: req.TransactionID},
			stun.NewType(req.Type.Method, stun.ClassSuccessResponse),
			&proto.RelayedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
			proto.Lifetime{Duration: 10 * time.Minute},
			stun.NewLongTermIntegrity("foo", realm, "pass"),
		)
		require.NoError(t, err)

		return res
	}
}

func newAllocationTaxonomyClient(t *testing.T, server *scriptedAllocationServer) *Client {
	t.Helper()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	client, err := NewClient(&ClientConfig{
		Conn:           conn,
		TURNServerAddr: server.conn.LocalAddr().String(),
		Username:       "foo",
		Password:       "pass",
		RTO:            50 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())
	t.Cleanup(client.Close)

	return client
}

// requestRealmNonce extracts the REALM and NONCE a request carried.
func requestRealmNonce(t *testing.T, req *stun.Message) (string, string) {
	t.Helper()
	var realm stun.Realm
	var nonce stun.Nonce
	require.NoError(t, realm.GetFrom(req))
	require.NoError(t, nonce.GetFrom(req))

	return realm.String(), nonce.String()
}

// TestAllocateChangedRealmChallengeRetriesOnce ensures a 401 carrying a new
// realm after an authenticated Allocate is treated as a credential input
// change: exactly one retry with the new realm and recomputed integrity.
func TestAllocateChangedRealmChallengeRetriesOnce(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		allocationChallenge(t, stun.CodeUnauthorized, "realm-two", "nonce-two"),
		allocationSuccess(t, "realm-two"),
	)
	client := newAllocationTaxonomyClient(t, server)

	relayConn, err := client.Allocate()
	require.NoError(t, err,
		"a 401 with a changed realm is a credential input change and must earn one retry")
	defer func() { _ = relayConn.Close() }()

	require.Equal(t, 3, server.requestCount())
	realm, nonce := requestRealmNonce(t, server.request(t, 2))
	require.Equal(t, "realm-two", realm)
	require.Equal(t, "nonce-two", nonce)
}

// TestAllocateRepeatedSameRealmChallengeIsTerminal pins the fail-closed arm of
// the 401 taxonomy: a repeated 401 with the same realm after an authenticated
// request is terminal, without a challenge loop.
func TestAllocateRepeatedSameRealmChallengeIsTerminal(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-two"),
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-three"),
	)
	client := newAllocationTaxonomyClient(t, server)

	_, err := client.Allocate()
	require.Error(t, err, "a repeated same-realm 401 after authentication is terminal")
	var turnErr *stun.TurnError
	require.ErrorAs(t, err, &turnErr)
	require.Equal(t, stun.CodeUnauthorized, turnErr.ErrorCodeAttr.Code)
	require.Equal(t, 2, server.requestCount(),
		"the client must stop after the authenticated attempt, without a challenge loop")
}

// TestAllocateStaleNonceRetriesWithFreshTransaction ensures a 438 on the
// authenticated Allocate refreshes the nonce and retries once with a new
// transaction ID.
func TestAllocateStaleNonceRetriesWithFreshTransaction(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		allocationChallenge(t, stun.CodeStaleNonce, "realm-one", "nonce-two"),
		allocationSuccess(t, "realm-one"),
	)
	client := newAllocationTaxonomyClient(t, server)

	relayConn, err := client.Allocate()
	require.NoError(t, err, "a stale-nonce challenge must refresh the nonce and retry")
	defer func() { _ = relayConn.Close() }()

	require.Equal(t, 3, server.requestCount())
	realm, nonce := requestRealmNonce(t, server.request(t, 2))
	require.Equal(t, "realm-one", realm)
	require.Equal(t, "nonce-two", nonce)
	require.NotEqual(t, server.request(t, 1).TransactionID, server.request(t, 2).TransactionID,
		"the stale-nonce retry must use a fresh transaction ID")
}

// TestAllocateAnonymousMismatchStaysMachineReadable ensures a 437 answering
// the anonymous first Allocate — the five-tuple already owns a live
// allocation (RFC 8656 §7.2), and real servers send this rejection without
// challenge attributes — surfaces as a typed TURN error instead of degrading
// into a missing-attribute error while the challenge is extracted.
func TestAllocateAnonymousMismatchStaysMachineReadable(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	anonymousMismatch := func(req *stun.Message) *stun.Message {
		res, buildErr := stun.Build(
			&stun.Message{TransactionID: req.TransactionID},
			stun.NewType(stun.MethodAllocate, stun.ClassErrorResponse),
			stun.ErrorCodeAttribute{Code: stun.CodeAllocMismatch},
			stun.Fingerprint,
		)
		require.NoError(t, buildErr)

		return res
	}
	server := newScriptedAllocationServer(t, anonymousMismatch)
	client := newAllocationTaxonomyClient(t, server)

	_, err := client.Allocate()
	require.Error(t, err)
	var turnErr *stun.TurnError
	require.ErrorAs(t, err, &turnErr,
		"an anonymous 437 must stay machine-readable for recovery-bind rotation")
	require.Equal(t, stun.CodeAllocMismatch, turnErr.ErrorCodeAttr.Code)
	require.Equal(t, 1, server.requestCount(),
		"a 437 on the anonymous Allocate is terminal for this bind, not a challenge to retry")
}

// TestAllocateAuthenticatedMismatchStaysMachineReadable ensures a 437
// answering the authenticated Allocate — the challenged five-tuple already
// owns a live allocation, foremost one created by an interrupted earlier
// attempt (RFC 8656 §7.2) — surfaces as the typed TURN error without a retry,
// so the caller can fence this bind and rotate.
func TestAllocateAuthenticatedMismatchStaysMachineReadable(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		allocationChallenge(t, stun.CodeAllocMismatch, "realm-one", "nonce-one"),
	)
	client := newAllocationTaxonomyClient(t, server)

	_, err := client.Allocate()
	require.Error(t, err)
	var turnErr *stun.TurnError
	require.ErrorAs(t, err, &turnErr,
		"an authenticated 437 must stay machine-readable for recovery-bind rotation")
	require.Equal(t, stun.CodeAllocMismatch, turnErr.ErrorCodeAttr.Code)
	require.Equal(t, 2, server.requestCount(),
		"a 437 on the authenticated Allocate is terminal for this bind, not a challenge to repair")
}

var errSimulatedSendFailure = stderrors.New("simulated send failure")

// failingRetransmitConn lets the first write through and fails every
// following one, so the initial request registers and the retransmission
// write fails.
type failingRetransmitConn struct {
	net.PacketConn
	writes atomic.Int32
}

func (c *failingRetransmitConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.writes.Add(1) > 1 {
		return 0, errSimulatedSendFailure
	}

	return c.PacketConn.WriteTo(p, addr)
}

// TestRetransmitWriteFailureKeepsCause ensures a transaction that dies on a
// failed retransmission write carries the underlying write error, so a caller
// can classify the outcome as a write failure instead of a bare timeout.
func TestRetransmitWriteFailureKeepsCause(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	sink, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = sink.Close() })

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client, err := NewClient(&ClientConfig{
		Conn:           &failingRetransmitConn{PacketConn: conn},
		STUNServerAddr: sink.LocalAddr().String(),
		Username:       "foo", Password: "pass", RTO: 20 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())
	t.Cleanup(client.Close)

	_, err = client.SendBindingRequest()
	require.ErrorIs(t, err, ErrFailedToRetransmitTransaction)
	require.ErrorIs(t, err, errSimulatedSendFailure,
		"the underlying write failure must stay wrapped in the terminal error")
}

// TestResponseIntegrityVerifiedWithTransactionKey ensures a response is
// verified with the key its request used (RFC 8489 §9.2.5): a later challenge
// recomputing the client credentials must not reject the late response of a
// transaction signed under the previous realm — and a response signed with
// neither key stays rejected.
func TestResponseIntegrityVerifiedWithTransactionKey(t *testing.T) {
	lim := test.TimeOut(20 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	sink, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = sink.Close() })

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client, err := NewClient(&ClientConfig{
		Conn: conn, TURNServerAddr: sink.LocalAddr().String(),
		Username: "foo", Password: "pass", RTO: 30 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())
	t.Cleanup(client.Close)

	client.setCredentials(stun.NewRealm("realm-one"))
	keyOne := client.integrity

	request, err := stun.Build(
		stun.TransactionID,
		stun.NewType(stun.MethodRefresh, stun.ClassRequest),
		stun.NewUsername("foo"),
		stun.NewRealm("realm-one"),
		stun.NewNonce("nonce-one"),
		keyOne,
		stun.Fingerprint,
	)
	require.NoError(t, err)

	resultCh := make(chan error, 1)
	go func() {
		_, trErr := client.PerformTransaction(request, sink.LocalAddr(), false)
		resultCh <- trErr
	}()

	buf := make([]byte, 1500)
	require.NoError(t, sink.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, clientAddr, err := sink.ReadFrom(buf)
	require.NoError(t, err)

	// A later challenge changes the realm while the response is in flight.
	client.setCredentials(stun.NewRealm("realm-two"))

	response, err := stun.Build(
		&stun.Message{TransactionID: request.TransactionID},
		stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse),
		proto.Lifetime{Duration: time.Minute},
		keyOne,
		stun.Fingerprint,
	)
	require.NoError(t, err)
	_, err = sink.WriteTo(response.Raw, clientAddr)
	require.NoError(t, err)

	require.NoError(t, <-resultCh,
		"a response signed with the key of its own request must be accepted after a realm change")

	// A response signed with neither the transaction key nor the current one
	// stays rejected: the transaction times out instead of completing.
	forged, err := stun.Build(
		stun.TransactionID,
		stun.NewType(stun.MethodRefresh, stun.ClassRequest),
		stun.NewUsername("foo"),
		stun.NewRealm("realm-two"),
		stun.NewNonce("nonce-two"),
		client.integrity,
		stun.Fingerprint,
	)
	require.NoError(t, err)
	go func() {
		_, trErr := client.PerformTransaction(forged, sink.LocalAddr(), false)
		resultCh <- trErr
	}()
	require.NoError(t, sink.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, clientAddr, err = sink.ReadFrom(buf)
	require.NoError(t, err)
	tampered, err := stun.Build(
		&stun.Message{TransactionID: forged.TransactionID},
		stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse),
		proto.Lifetime{Duration: time.Minute},
		stun.NewLongTermIntegrity("foo", "evil-realm", "wrong"),
		stun.Fingerprint,
	)
	require.NoError(t, err)
	_, err = sink.WriteTo(tampered.Raw, clientAddr)
	require.NoError(t, err)
	require.Error(t, <-resultCh,
		"a response signed with a foreign key must not complete the transaction")
}

// flakyResponderConn answers some transactions and drops others, so the
// client both completes and retransmits/times out concurrently while writes
// occasionally fail — driving the registry's insert/find/delete/replay paths
// against each other.
type flakyResponderConn struct {
	net.PacketConn
	writes atomic.Int32
}

func (c *flakyResponderConn) WriteTo(payload []byte, addr net.Addr) (int, error) {
	// Fail roughly one write in four, forcing the initial-write cleanup path.
	if c.writes.Add(1)%4 == 0 {
		return 0, errSimulatedSendFailure
	}
	req := &stun.Message{Raw: append([]byte(nil), payload...)}
	if req.Decode() == nil {
		// Echo a matching success for half the requests, so completion races
		// retransmission and the reused-ID replay path.
		if req.TransactionID[0]%2 == 0 {
			res, err := stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.BindingSuccess,
				&stun.XORMappedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 4000},
			)
			if err == nil {
				go func() { _, _ = c.PacketConn.WriteTo(res.Raw, c.PacketConn.LocalAddr()) }()
			}
		}
	}

	return len(payload), nil
}

// TestRegistryLinearizationUnderReusedIDs stresses the transaction registry:
// many transactions over a small pool of reused IDs, with completions,
// retransmission timeouts and failing writes all racing. Every call must
// return (no wedged waiter) and the race detector must stay clean.
func TestRegistryLinearizationUnderReusedIDs(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	cl, err := NewClient(&ClientConfig{
		Conn: &flakyResponderConn{PacketConn: conn}, STUNServerAddr: conn.LocalAddr().String(),
		RTO: 5 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, cl.Listen())
	t.Cleanup(cl.Close)

	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func(seed byte) {
			defer wg.Done()
			for j := range 25 {
				var id [stun.TransactionIDSize]byte
				id[0] = byte(j % 6) // small pool → reused transaction IDs
				req := &stun.Message{
					Type: stun.BindingRequest, TransactionID: id,
				}
				req.Encode()
				// Both awaited and fire-and-forget, to exercise every path.
				if seed%2 == 0 {
					_, _ = cl.PerformTransaction(req, conn.LocalAddr(), false)
				} else {
					_, _ = cl.PerformTransaction(req, conn.LocalAddr(), true)
				}
			}
		}(byte(i))
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(25 * time.Second):
		require.FailNow(t, "a registry operation wedged: not every transaction returned")
	}
}

// TestLateTimerCallbackIgnoresReusedTransactionID ensures a late
// retransmission callback of a terminated transaction cannot touch a new
// transaction that reuses the same transaction ID: the recovery replay path
// reuses IDs by design, so the callback authenticates by instance.
func TestLateTimerCallbackIgnoresReusedTransactionID(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	turnClient, err := NewClient(&ClientConfig{
		Conn: conn, TURNServerAddr: "127.0.0.1:3478",
		Username: "foo", Password: "pass", RTO: time.Hour,
	})
	require.NoError(t, err)

	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478}
	oldTr := client.NewTransaction(&client.TransactionConfig{
		Key: "reused-id", Raw: []byte{0}, To: to, Interval: time.Hour, IgnoreResult: true,
	})
	require.True(t, turnClient.trMap.Insert("reused-id", oldTr))
	turnClient.trMap.Delete("reused-id")

	newTr := client.NewTransaction(&client.TransactionConfig{
		Key: "reused-id", Raw: []byte{0}, To: to, Interval: time.Hour, IgnoreResult: true,
	})
	require.True(t, turnClient.trMap.Insert("reused-id", newTr))

	// The late callback of the terminated incarnation fires at exhaustion.
	turnClient.onRtxTimeout(oldTr, maxRtxCount)
	found, ok := turnClient.trMap.Find("reused-id")
	require.True(t, ok, "the reused-ID transaction must survive a stale callback")
	require.Same(t, newTr, found)

	// The current incarnation still reaches its own terminal outcome.
	turnClient.onRtxTimeout(newTr, maxRtxCount)
	_, ok = turnClient.trMap.Find("reused-id")
	require.False(t, ok, "the current transaction still exhausts normally")
}

// TestInboundDropsTrailingBytesDatagram ensures a datagram longer than its
// encoded STUN length cannot complete a live transaction (RFC 8489 §5): only
// the exact response finishes it.
func TestInboundDropsTrailingBytesDatagram(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	sink, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = sink.Close() })

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	cl, err := NewClient(&ClientConfig{
		Conn: conn, STUNServerAddr: sink.LocalAddr().String(),
		RTO: time.Second,
	})
	require.NoError(t, err)
	require.NoError(t, cl.Listen())
	t.Cleanup(cl.Close)

	done := make(chan error, 1)
	go func() {
		_, bindErr := cl.SendBindingRequest()
		done <- bindErr
	}()

	buf := make([]byte, 1500)
	require.NoError(t, sink.SetReadDeadline(time.Now().Add(5*time.Second)))
	n, from, err := sink.ReadFrom(buf)
	require.NoError(t, err)
	req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
	require.NoError(t, req.Decode())

	res, err := stun.Build(
		&stun.Message{TransactionID: req.TransactionID},
		stun.BindingSuccess,
		&stun.XORMappedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 5000},
	)
	require.NoError(t, err)

	// A matching response with trailing bytes must be dropped whole.
	_, err = sink.WriteTo(append(append([]byte(nil), res.Raw...), 0xde, 0xad), from)
	require.NoError(t, err)
	select {
	case bindErr := <-done:
		require.FailNow(t, "a trailing-bytes datagram completed the transaction", "err=%v", bindErr)
	case <-time.After(300 * time.Millisecond):
	}

	// The exact response still completes it.
	_, err = sink.WriteTo(res.Raw, from)
	require.NoError(t, err)
	select {
	case bindErr := <-done:
		require.NoError(t, bindErr)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the exact response did not complete the transaction")
	}
}

// blockingRetransmitConn lets the first write through and blocks every
// following one until released, so a retransmission write can be held
// mid-flight deterministically.
type blockingRetransmitConn struct {
	net.PacketConn
	writes  atomic.Int32
	release chan struct{}
}

func (c *blockingRetransmitConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.writes.Add(1) > 1 {
		<-c.release
	}

	return c.PacketConn.WriteTo(p, addr)
}

// TestCloseNotBlockedByRetransmitWrite ensures a blocking caller-owned socket
// cannot stall the client: Close completes while a retransmission write is
// still held in flight.
func TestCloseNotBlockedByRetransmitWrite(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	sink, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = sink.Close() })

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	blocking := &blockingRetransmitConn{PacketConn: conn, release: make(chan struct{})}
	t.Cleanup(func() { close(blocking.release) })

	cl, err := NewClient(&ClientConfig{
		Conn: blocking, STUNServerAddr: sink.LocalAddr().String(),
		RTO: 50 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, cl.Listen())

	request, err := stun.Build(
		stun.TransactionID,
		stun.NewType(stun.MethodBinding, stun.ClassRequest),
		stun.Fingerprint,
	)
	require.NoError(t, err)
	_, err = cl.PerformTransaction(request, sink.LocalAddr(), true)
	require.NoError(t, err)

	// The first retransmission is now held inside the blocked write.
	require.Eventually(t, func() bool { return blocking.writes.Load() >= 2 },
		5*time.Second, 10*time.Millisecond)

	closed := make(chan struct{})
	go func() {
		cl.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		require.FailNow(t, "Close hung behind a blocked retransmission write")
	}
}

// TestReallocateDuringLingeringDeallocation ensures a sequential reconnect —
// closing the relayed connection and allocating again on the same client — is
// race-free while the fire-and-forget deallocation transaction of the previous
// allocation is still live: its late response is validated on the listener
// goroutine while the new Allocate challenge recomputes the credentials.
func TestReallocateDuringLingeringDeallocation(t *testing.T) { //nolint:cyclop
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = serverConn.Close() })

	type heldRefresh struct {
		txnID [stun.TransactionIDSize]byte
		from  net.Addr
	}
	var (
		heldMu sync.Mutex
		held   []heldRefresh
	)
	respond := func(res *stun.Message, to net.Addr) { _, _ = serverConn.WriteTo(res.Raw, to) }
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, readErr := serverConn.ReadFrom(buf)
			if readErr != nil {
				return
			}
			req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if req.Decode() != nil {
				continue
			}
			switch {
			case req.Type == stun.NewType(stun.MethodRefresh, stun.ClassRequest):
				// The deallocation of the closed relayed connection: hold the
				// response until the next anonymous Allocate opens the window
				// in which the challenge recomputes the credentials.
				heldMu.Lock()
				held = append(held, heldRefresh{req.TransactionID, from})
				heldMu.Unlock()
			case req.Type == stun.NewType(stun.MethodAllocate, stun.ClassRequest) &&
				!req.Contains(stun.AttrMessageIntegrity):
				challenge, buildErr := stun.Build(
					&stun.Message{TransactionID: req.TransactionID},
					stun.NewType(stun.MethodAllocate, stun.ClassErrorResponse),
					stun.ErrorCodeAttribute{Code: stun.CodeUnauthorized},
					stun.NewRealm("pion.ly"),
					stun.NewNonce("nonce-reconnect"),
				)
				if buildErr != nil {
					continue
				}
				respond(challenge, from)
				heldMu.Lock()
				release := held
				held = nil
				heldMu.Unlock()
				for _, h := range release {
					res, refreshErr := stun.Build(
						&stun.Message{TransactionID: h.txnID},
						stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse),
						proto.Lifetime{},
						stun.NewLongTermIntegrity("foo", "pion.ly", "pass"),
					)
					if refreshErr == nil {
						respond(res, h.from)
					}
				}
			case req.Type == stun.NewType(stun.MethodAllocate, stun.ClassRequest):
				res, allocErr := stun.Build(
					&stun.Message{TransactionID: req.TransactionID},
					stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse),
					&proto.RelayedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
					proto.Lifetime{Duration: 10 * time.Minute},
					stun.NewLongTermIntegrity("foo", "pion.ly", "pass"),
				)
				if allocErr == nil {
					respond(res, from)
				}
			}
		}
	}()

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client, err := NewClient(&ClientConfig{
		Conn: conn, TURNServerAddr: serverConn.LocalAddr().String(),
		Username: "foo", Password: "pass", RTO: 50 * time.Millisecond,
		DisableChannelBind: true,
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())
	t.Cleanup(client.Close)

	for range 20 {
		relayConn, allocErr := client.Allocate()
		require.NoError(t, allocErr)
		require.NoError(t, relayConn.Close())
	}
}

// TestClientDetachAllocation ensures the detach operation quiesces every
// local worker, exports the adoption-relevant allocation state, never sends a
// deallocation — even through a later relayed-connection Close — and leaves
// the socket usable by its owner.
func TestClientDetachAllocation(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		PacketConnConfigs: []PacketConnConfig{{
			PacketConn: serverConn,
			RelayAddressGenerator: &RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
		Realm:              "pion.ly",
		AllocationLifetime: time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, server.Close()) })

	rawClientConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawClientConn.Close() })
	clientConn := &refreshWatchConn{PacketConn: rawClientConn}

	serverAddr := serverConn.LocalAddr().String()
	client, err := NewClient(&ClientConfig{
		Conn:           clientConn,
		STUNServerAddr: serverAddr,
		TURNServerAddr: serverAddr,
		Username:       "foo",
		Password:       "pass",
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())

	relayConn, err := client.Allocate()
	require.NoError(t, err)

	detached, err := client.DetachAllocation()
	require.NoError(t, err)
	require.Equal(t, relayConn.LocalAddr().String(), detached.RelayedAddr.String(),
		"the detached state must carry the live relayed address")
	require.Equal(t, serverAddr, detached.ServerAddr.String(),
		"the detached state must carry the server transport address")
	require.Positive(t, detached.Lifetime,
		"the detached state must carry the last known allocation lifetime")

	// The socket returned to its owner: a datagram is readable by the test.
	poker, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = poker.Close() })
	_, err = poker.WriteTo([]byte("post-detach-poke"), rawClientConn.LocalAddr())
	require.NoError(t, err)
	require.NoError(t, rawClientConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, _, err := rawClientConn.ReadFrom(buf)
	require.NoError(t, err, "the Listen reader must be joined by the detach")
	require.Equal(t, "post-detach-poke", string(buf[:n]))

	// Detach is a terminal state for the client and detaches at most once.
	_, err = client.DetachAllocation()
	require.ErrorIs(t, err, ErrClientClosed)
	msg, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	require.NoError(t, err)
	_, err = client.PerformTransaction(msg, serverConn.LocalAddr(), false)
	require.ErrorIs(t, err, ErrClientClosed)

	// Unlike a plain Close, nothing may deallocate after a detach — not even
	// an explicit relayed-connection Close.
	require.NoError(t, relayConn.Close())
	client.Close()
	require.False(t, clientConn.sawDeallocation.Load(),
		"a detached allocation must never be deallocated locally")
}

// channelBindWatchConn records whether a ChannelBind request left through the
// wrapped connection.
type channelBindWatchConn struct {
	net.PacketConn
	sawChannelBind atomic.Bool
}

func (c *channelBindWatchConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if stun.IsMessage(b) {
		msg := &stun.Message{Raw: append([]byte(nil), b...)}
		if err := msg.Decode(); err == nil && msg.Type.Method == stun.MethodChannelBind {
			c.sawChannelBind.Store(true)
		}
	}

	return c.PacketConn.WriteTo(b, addr)
}

// TestAllocationDisableChannelBindStaysOnIndications ensures the
// send-indications-only mode never binds a channel while data still flows,
// and that the watcher is sensitive: the default mode does bind one.
func TestAllocationDisableChannelBindStaysOnIndications(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	run := func(t *testing.T, disable bool) bool {
		t.Helper()

		serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
		require.NoError(t, err)
		server, err := NewServer(ServerConfig{
			AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
				return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
			},
			PacketConnConfigs: []PacketConnConfig{{
				PacketConn: serverConn,
				RelayAddressGenerator: &RelayAddressGeneratorStatic{
					RelayAddress: net.ParseIP("127.0.0.1"),
					Address:      "127.0.0.1",
				},
			}},
			Realm:              "pion.ly",
			AllocationLifetime: time.Minute,
		})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, server.Close()) })

		rawConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
		require.NoError(t, err)
		t.Cleanup(func() { _ = rawConn.Close() })
		watchConn := &channelBindWatchConn{PacketConn: rawConn}

		serverAddr := serverConn.LocalAddr().String()
		client, err := NewClient(&ClientConfig{
			Conn:                 watchConn,
			STUNServerAddr:       serverAddr,
			TURNServerAddr:       serverAddr,
			Username:             "foo",
			Password:             "pass",
			DisableChannelBind:   disable,
			bindingCheckInterval: 20 * time.Millisecond,
		})
		require.NoError(t, err)
		require.NoError(t, client.Listen())
		t.Cleanup(client.Close)

		relayConn, err := client.Allocate()
		require.NoError(t, err)
		t.Cleanup(func() { _ = relayConn.Close() })

		peer, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
		require.NoError(t, err)
		t.Cleanup(func() { _ = peer.Close() })

		payload := []byte{0xDE, 0xAD, 0xBE, 0xEF}
		received := make(chan struct{})
		go func() {
			buf := make([]byte, 64)
			_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
			for {
				n, _, readErr := peer.ReadFrom(buf)
				if readErr != nil {
					return
				}
				if string(buf[:n]) == string(payload) {
					close(received)

					return
				}
			}
		}()

		for range 30 {
			_, err = relayConn.WriteTo(payload, peer.LocalAddr())
			require.NoError(t, err)
			time.Sleep(5 * time.Millisecond)
		}

		select {
		case <-received:
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the peer never received relayed data")
		}

		return watchConn.sawChannelBind.Load()
	}

	t.Run("indications only", func(t *testing.T) {
		require.False(t, run(t, true),
			"send-indications-only mode must never bind a channel")
	})
	t.Run("default binds", func(t *testing.T) {
		require.True(t, run(t, false),
			"the watcher must observe the default mode binding a channel")
	})
}

// allocateWatchConn records whether an Allocate request left through the
// wrapped connection.
type allocateWatchConn struct {
	net.PacketConn
	sawAllocate atomic.Bool
}

func (c *allocateWatchConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if stun.IsMessage(b) {
		msg := &stun.Message{Raw: append([]byte(nil), b...)}
		if err := msg.Decode(); err == nil &&
			msg.Type.Method == stun.MethodAllocate && msg.Type.Class == stun.ClassRequest {
			c.sawAllocate.Store(true)
		}
	}

	return c.PacketConn.WriteTo(b, addr)
}

// TestAdoptAllocationAcrossClients ensures a detached live allocation is
// adopted on the same five-tuple by a fresh client without any Allocate:
// two-way relayed data flows again through the same relayed address.
func TestAdoptAllocationAcrossClients(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		PacketConnConfigs: []PacketConnConfig{{
			PacketConn: serverConn,
			RelayAddressGenerator: &RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
		Realm:              "pion.ly",
		AllocationLifetime: time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, server.Close()) })

	// The socket outlives both clients: the five-tuple is the allocation key.
	rawConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawConn.Close() })

	serverAddr := serverConn.LocalAddr().String()
	first, err := NewClient(&ClientConfig{
		Conn:               rawConn,
		TURNServerAddr:     serverAddr,
		Username:           "foo",
		Password:           "pass",
		DisableChannelBind: true,
	})
	require.NoError(t, err)
	require.NoError(t, first.Listen())

	relayConn, err := first.Allocate()
	require.NoError(t, err)

	detached, err := first.DetachAllocation()
	require.NoError(t, err)

	// A fresh client on the same socket adopts without any Allocate.
	watchConn := &allocateWatchConn{PacketConn: rawConn}
	second, err := NewClient(&ClientConfig{
		Conn:               watchConn,
		TURNServerAddr:     serverAddr,
		Username:           "foo",
		Password:           "pass",
		DisableChannelBind: true,
	})
	require.NoError(t, err)
	require.NoError(t, second.Listen())
	t.Cleanup(second.Close)

	adopted, err := second.AdoptAllocation(detached.RelayedAddr)
	require.NoError(t, err, "a live same-five-tuple allocation must be adoptable")
	t.Cleanup(func() { _ = adopted.Close() })
	require.False(t, watchConn.sawAllocate.Load(),
		"adoption must not send any Allocate request")
	require.Equal(t, detached.RelayedAddr.String(), adopted.LocalAddr().String(),
		"the adopted connection must carry the saved relayed address")

	peer, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })

	// Outbound: the peer receives data relayed through the adopted allocation.
	payload := []byte{0xCA, 0xFE, 0xBA, 0xBE}
	expectRelayedDelivery(t, payload,
		func(b []byte) (int, error) { return adopted.WriteTo(b, peer.LocalAddr()) }, peer,
		"the peer never received data through the adopted allocation")

	// Inbound: data sent to the saved relayed address reaches the adopted
	// connection (the write above established the permission).
	answer := []byte{0x0D, 0x15, 0xEA, 0x5E}
	relayedUDPAddr, ok := detached.RelayedAddr.(*net.UDPAddr)
	require.True(t, ok)
	expectRelayedDelivery(t, answer,
		func(b []byte) (int, error) { return peer.WriteTo(b, relayedUDPAddr) }, adopted,
		"the adopted connection never received data at the saved relayed address")

	_ = relayConn // the first client's connection was handed over by the detach
}

// expectRelayedDelivery keeps writing payload with write until reader observes
// it, failing the test with failMsg otherwise.
func expectRelayedDelivery(
	t *testing.T, payload []byte, write func([]byte) (int, error), reader net.PacketConn, failMsg string,
) {
	t.Helper()

	received := make(chan struct{})
	go func() {
		buf := make([]byte, 64)
		_ = reader.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			n, _, readErr := reader.ReadFrom(buf)
			if readErr != nil {
				return
			}
			if string(buf[:n]) == string(payload) {
				close(received)

				return
			}
		}
	}()

	for range 20 {
		_, err := write(payload)
		require.NoError(t, err)
		time.Sleep(5 * time.Millisecond)
	}

	select {
	case <-received:
	case <-time.After(5 * time.Second):
		require.FailNow(t, failMsg)
	}
}

// TestAdoptionBoundaryCopiesRelayedAddress ensures the detach and adoption
// boundaries never share mutable address storage with the caller: mutating
// the address a caller holds must change neither the detached connection nor
// the adopted allocation.
func TestAdoptionBoundaryCopiesRelayedAddress(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		PacketConnConfigs: []PacketConnConfig{{
			PacketConn: serverConn,
			RelayAddressGenerator: &RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
		Realm:              "pion.ly",
		AllocationLifetime: time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, server.Close()) })

	rawConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawConn.Close() })

	first, err := NewClient(&ClientConfig{
		Conn: rawConn, TURNServerAddr: serverConn.LocalAddr().String(),
		Username: "foo", Password: "pass", DisableChannelBind: true,
	})
	require.NoError(t, err)
	require.NoError(t, first.Listen())

	relayConn, err := first.Allocate()
	require.NoError(t, err)

	detached, err := first.DetachAllocation()
	require.NoError(t, err)
	relayedUDP, ok := detached.RelayedAddr.(*net.UDPAddr)
	require.True(t, ok)
	originalPort := relayedUDP.Port

	// The detach boundary: the snapshot must not alias the connection state.
	relayedUDP.Port = 1
	require.Equal(t, originalPort, relayConn.LocalAddr().(*net.UDPAddr).Port, //nolint:forcetypeassert
		"mutating the detached snapshot must not change the detached connection")
	relayedUDP.Port = originalPort

	second, err := NewClient(&ClientConfig{
		Conn: rawConn, TURNServerAddr: serverConn.LocalAddr().String(),
		Username: "foo", Password: "pass", DisableChannelBind: true,
	})
	require.NoError(t, err)
	require.NoError(t, second.Listen())
	t.Cleanup(second.Close)

	adopted, err := second.AdoptAllocation(detached.RelayedAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = adopted.Close() })

	// The adoption boundary: the caller keeps its input; mutating it must not
	// move the active allocation address.
	relayedUDP.Port = 12345
	require.Equal(t, originalPort, adopted.LocalAddr().(*net.UDPAddr).Port, //nolint:forcetypeassert
		"mutating the adoption input must not change the active allocation address")
}

// TestAdoptAllocationMismatchFailsClosed ensures adopting on a five-tuple the
// server answers with 437 fails with the machine-readable outcome and adopts
// nothing.
func TestAdoptAllocationMismatchFailsClosed(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	// The 437 answers the authenticated Refresh, so a spec-compliant server
	// signs it; an unsigned one would be discarded by response validation.
	signed437 := func(req *stun.Message) *stun.Message {
		res, err := stun.Build(
			&stun.Message{TransactionID: req.TransactionID},
			stun.NewType(req.Type.Method, stun.ClassErrorResponse),
			stun.ErrorCodeAttribute{Code: stun.CodeAllocMismatch},
			stun.NewLongTermIntegrity("foo", "realm-one", "pass"),
			stun.Fingerprint,
		)
		require.NoError(t, err)

		return res
	}
	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		signed437,
	)
	client := newAllocationTaxonomyClient(t, server)

	_, err := client.AdoptAllocation(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40001})
	require.ErrorIs(t, err, ErrAllocationMismatch,
		"adopting a dead five-tuple must fail with the machine-readable 437 outcome")
	require.Equal(t, 2, server.requestCount(),
		"a 437 is terminal for the adoption: no further requests")
}

// pendingTransactionClient registers a live transaction on a discarding
// connection and exposes HandleInbound for response-validation tests.
type pendingTransactionClient struct {
	client   *Client
	conn     *discardingPacketConn
	trKey    string
	serverIP *net.UDPAddr
}

func newPendingTransactionClient(t *testing.T) *pendingTransactionClient {
	t.Helper()

	conn := newDiscardingPacketConn()
	client, err := NewClient(&ClientConfig{Conn: conn, RTO: time.Hour})
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
		_ = conn.Close()
	})

	serverIP := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478}
	msg, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	require.NoError(t, err)

	go func() { _, _ = client.PerformTransaction(msg, serverIP, false) }()

	trKey := b64.StdEncoding.EncodeToString(msg.TransactionID[:])
	require.Eventually(t, func() bool {
		_, ok := client.trMap.Find(trKey)

		return ok
	}, 2*time.Second, 5*time.Millisecond)

	return &pendingTransactionClient{client: client, conn: conn, trKey: trKey, serverIP: serverIP}
}

func (p *pendingTransactionClient) stillPending() bool {
	_, ok := p.client.trMap.Find(p.trKey)

	return ok
}

func decodeTransactionID(raw []byte) [stun.TransactionIDSize]byte {
	var id [stun.TransactionIDSize]byte
	copy(id[:], raw[8:8+stun.TransactionIDSize])

	return id
}

// TestHandleInboundResponseRejectsWrongSource ensures a response arriving from
// a source other than the transaction destination is discarded and the live
// transaction stays pending.
func TestHandleInboundResponseRejectsWrongSource(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))
	pending := newPendingTransactionClient(t)

	tr, ok := pending.client.trMap.Find(pending.trKey)
	require.True(t, ok)
	res, err := stun.Build(
		&stun.Message{TransactionID: decodeTransactionID(tr.Raw)},
		stun.BindingSuccess,
		stun.Fingerprint,
	)
	require.NoError(t, err)

	wrongSource := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 9), Port: 3478}
	handled, err := pending.client.HandleInbound(res.Raw, wrongSource)
	require.NoError(t, err)
	require.True(t, handled, "a STUN response is handled by the client even when rejected")
	require.True(t, pending.stillPending(),
		"a response from the wrong source must not complete the transaction")
}

// TestHandleInboundResponseRejectsWrongMethod ensures a response whose method
// differs from the request is discarded.
func TestHandleInboundResponseRejectsWrongMethod(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))
	pending := newPendingTransactionClient(t)

	tr, ok := pending.client.trMap.Find(pending.trKey)
	require.True(t, ok)
	res, err := stun.Build(
		&stun.Message{TransactionID: decodeTransactionID(tr.Raw)},
		stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse),
		stun.Fingerprint,
	)
	require.NoError(t, err)

	handled, err := pending.client.HandleInbound(res.Raw, pending.serverIP)
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, pending.stillPending(),
		"a response whose method differs from the request must not complete the transaction")
}

// TestHandleInboundResponseRejectsBadFingerprint ensures a response carrying a
// malformed FINGERPRINT is discarded even though its source, transaction and
// method are correct.
func TestHandleInboundResponseRejectsBadFingerprint(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))
	pending := newPendingTransactionClient(t)

	tr, ok := pending.client.trMap.Find(pending.trKey)
	require.True(t, ok)
	res, err := stun.Build(
		&stun.Message{TransactionID: decodeTransactionID(tr.Raw)},
		stun.BindingSuccess,
		stun.Fingerprint,
	)
	require.NoError(t, err)
	// Corrupt the FINGERPRINT value (last 4 bytes of the message).
	res.Raw[len(res.Raw)-1] ^= 0xFF

	handled, err := pending.client.HandleInbound(res.Raw, pending.serverIP)
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, pending.stillPending(),
		"a response with a bad fingerprint must not complete the transaction")
}

// TestHandleInboundResponseAcceptsMissingFingerprint pins the
// verify-when-present arm: a response without a FINGERPRINT is not a protocol
// error and completes its transaction.
func TestHandleInboundResponseAcceptsMissingFingerprint(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))

	pending := newPendingTransactionClient(t)
	tr, ok := pending.client.trMap.Find(pending.trKey)
	require.True(t, ok)
	res, err := stun.Build(
		&stun.Message{TransactionID: decodeTransactionID(tr.Raw)},
		stun.BindingSuccess,
	)
	require.NoError(t, err)

	handled, err := pending.client.HandleInbound(res.Raw, pending.serverIP)
	require.NoError(t, err)
	require.True(t, handled)
	require.False(t, pending.stillPending(),
		"a response without a fingerprint is accepted; absence is not a protocol error")
}

// TestListenSurvivesGarbageDatagram ensures a malformed datagram on the relay
// lane is a bounded drop: the Listen reader stays alive and a following valid
// response still completes its transaction.
func TestListenSurvivesGarbageDatagram(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	// A server double that first receives the client's Binding request, then
	// answers — but only after the client was fed a garbage datagram.
	serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = serverConn.Close() })

	rawClientConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawClientConn.Close() })

	client, err := NewClient(&ClientConfig{
		Conn:           rawClientConn,
		STUNServerAddr: serverConn.LocalAddr().String(),
		TURNServerAddr: serverConn.LocalAddr().String(),
		RTO:            50 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())
	t.Cleanup(client.Close)

	// Inject a malformed STUN datagram straight to the client socket first: it
	// carries the magic cookie (so it is classified as a STUN message) but a
	// header length that overruns the buffer (so it fails to decode).
	poker, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = poker.Close() })
	malformed := make([]byte, 20)
	malformed[0], malformed[1] = 0x01, 0x01 // Binding success response type
	malformed[2], malformed[3] = 0xFF, 0xFF // lie: message length far exceeds the buffer
	malformed[4], malformed[5], malformed[6], malformed[7] = 0x21, 0x12, 0xA4, 0x42
	_, err = poker.WriteTo(malformed, rawClientConn.LocalAddr())
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)

	// The server answers the binding request, proving the reader survived.
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		buf := make([]byte, 1500)
		_ = serverConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, from, readErr := serverConn.ReadFrom(buf)
		if readErr != nil {
			return
		}
		req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
		if req.Decode() != nil {
			return
		}
		res, buildErr := stun.Build(
			&stun.Message{TransactionID: req.TransactionID},
			stun.BindingSuccess,
			&stun.XORMappedAddress{IP: net.IPv4(203, 0, 113, 5), Port: 55555},
			stun.Fingerprint,
		)
		if buildErr != nil {
			return
		}
		_, _ = serverConn.WriteTo(res.Raw, from)
	}()

	mapped, err := client.SendBindingRequest()
	require.NoError(t, err,
		"a garbage datagram must not tear down the reader; the binding request must still complete")
	<-serverDone
	require.Equal(t, "203.0.113.5:55555", mapped.String())
}

// TestAllocationHealthSurfacesRefreshFailure ensures a failed allocation
// refresh is not swallowed into a log but surfaced in an immutable
// machine-readable health snapshot, and that a later successful refresh clears
// it.
func TestAllocationHealthSurfacesRefreshFailure(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	// Script: challenge, allocate success (short lifetime so the refresh timer
	// fires soon), then the refresh is answered with a hard error, then a
	// success.
	refreshError := func(t *testing.T) func(req *stun.Message) *stun.Message {
		t.Helper()

		return func(req *stun.Message) *stun.Message {
			res, err := stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodRefresh, stun.ClassErrorResponse),
				stun.ErrorCodeAttribute{Code: stun.CodeServerError},
				stun.NewLongTermIntegrity("foo", "realm-one", "pass"),
				stun.Fingerprint,
			)
			require.NoError(t, err)

			return res
		}
	}
	refreshSuccess := func(t *testing.T) func(req *stun.Message) *stun.Message {
		t.Helper()

		return func(req *stun.Message) *stun.Message {
			res, err := stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse),
				proto.Lifetime{Duration: 2 * time.Second},
				stun.NewLongTermIntegrity("foo", "realm-one", "pass"),
				stun.Fingerprint,
			)
			require.NoError(t, err)

			return res
		}
	}

	allocShortLifetime := func(t *testing.T, realm string) func(*stun.Message) *stun.Message {
		t.Helper()

		return func(req *stun.Message) *stun.Message {
			res, err := stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse),
				&proto.RelayedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
				proto.Lifetime{Duration: time.Second},
				stun.NewLongTermIntegrity("foo", realm, "pass"),
			)
			require.NoError(t, err)

			return res
		}
	}

	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		allocShortLifetime(t, "realm-one"),
		refreshError(t),
		refreshSuccess(t),
	)
	client := newAllocationTaxonomyClient(t, server)

	relayConn, err := client.Allocate()
	require.NoError(t, err)
	defer func() { _ = relayConn.Close() }()

	// Initially healthy.
	health, ok := client.AllocationHealth()
	require.True(t, ok)
	require.False(t, health.RefreshFailing)
	require.NoError(t, health.LastRefreshErr)

	// The refresh timer (lifetime/2 ≈ 500ms) fires and gets the error.
	require.Eventually(t, func() bool {
		h, ok := client.AllocationHealth()

		return ok && h.RefreshFailing
	}, 5*time.Second, 20*time.Millisecond,
		"a failed refresh must surface in the health snapshot")

	failing, _ := client.AllocationHealth()
	require.Error(t, failing.LastRefreshErr)

	// A snapshot is an immutable value: mutating it does not affect later
	// reads.
	failing.RefreshFailing = false
	failing.LastRefreshErr = nil
	reread, _ := client.AllocationHealth()
	require.True(t, reread.RefreshFailing,
		"the health snapshot must be an immutable copy")

	// The next successful refresh clears the failing state.
	require.Eventually(t, func() bool {
		h, ok := client.AllocationHealth()

		return ok && !h.RefreshFailing
	}, 5*time.Second, 20*time.Millisecond,
		"a subsequent successful refresh must clear the failing state")
}

// createPermissionCountConn counts outgoing CreatePermission requests.
type createPermissionCountConn struct {
	net.PacketConn
	count atomic.Int32
}

func (c *createPermissionCountConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if stun.IsMessage(b) {
		msg := &stun.Message{Raw: append([]byte(nil), b...)}
		if err := msg.Decode(); err == nil &&
			msg.Type.Method == stun.MethodCreatePermission && msg.Type.Class == stun.ClassRequest {
			c.count.Add(1)
		}
	}

	return c.PacketConn.WriteTo(b, addr)
}

// TestConcurrentFirstWriteCreatesSinglePermission ensures concurrent first
// writes to the same peer create exactly one permission — one CreatePermission
// request, no duplicate state.
func TestConcurrentFirstWriteCreatesSinglePermission(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		PacketConnConfigs: []PacketConnConfig{{
			PacketConn: serverConn,
			RelayAddressGenerator: &RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
		Realm:              "pion.ly",
		AllocationLifetime: time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, server.Close()) })

	rawConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawConn.Close() })
	countConn := &createPermissionCountConn{PacketConn: rawConn}

	serverAddr := serverConn.LocalAddr().String()
	client, err := NewClient(&ClientConfig{
		Conn:               countConn,
		TURNServerAddr:     serverAddr,
		Username:           "foo",
		Password:           "pass",
		DisableChannelBind: true,
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())
	t.Cleanup(client.Close)

	relayConn, err := client.Allocate()
	require.NoError(t, err)
	t.Cleanup(func() { _ = relayConn.Close() })

	peer, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer.Close() })

	const writers = 16
	var wg sync.WaitGroup
	wg.Add(writers)
	start := make(chan struct{})
	for range writers {
		go func() {
			defer wg.Done()
			<-start
			_, _ = relayConn.WriteTo([]byte{0x01}, peer.LocalAddr())
		}()
	}
	close(start)
	wg.Wait()

	require.Equal(t, int32(1), countConn.count.Load(),
		"concurrent first writes to one peer must create exactly one permission")
}

// countTwoWayFork boots a fork server and returns a client wired through it.
func newForkServerClient(t *testing.T, cfg func(*ClientConfig)) (*Client, func()) {
	t.Helper()

	serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		PacketConnConfigs: []PacketConnConfig{{
			PacketConn: serverConn,
			RelayAddressGenerator: &RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
		Realm:              "pion.ly",
		AllocationLifetime: time.Minute,
	})
	require.NoError(t, err)

	rawConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)

	conf := &ClientConfig{
		Conn:               rawConn,
		TURNServerAddr:     serverConn.LocalAddr().String(),
		Username:           "foo",
		Password:           "pass",
		DisableChannelBind: true,
	}
	cfg(conf)
	client, err := NewClient(conf)
	require.NoError(t, err)
	require.NoError(t, client.Listen())

	cleanup := func() {
		client.Close()
		_ = rawConn.Close()
		require.NoError(t, server.Close())
	}

	return client, cleanup
}

// TestPermissionCountBounded ensures a configured maximum bounds the number of
// live permissions: a write to a peer beyond the limit is rejected with a
// machine-readable cause and the incumbent permissions are unchanged.
func TestPermissionCountBounded(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	client, cleanup := newForkServerClient(t, func(c *ClientConfig) { c.MaxPermissions = 2 })
	defer cleanup()

	relayConn, err := client.Allocate()
	require.NoError(t, err)
	defer func() { _ = relayConn.Close() }()

	// TURN permissions are keyed by peer IP, so distinct IPs need distinct
	// permissions.
	peer := func(n byte) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv4(203, 0, 113, n), Port: 5000} }

	_, err = relayConn.WriteTo([]byte{0x01}, peer(1))
	require.NoError(t, err)
	_, err = relayConn.WriteTo([]byte{0x01}, peer(2))
	require.NoError(t, err)

	_, err = relayConn.WriteTo([]byte{0x01}, peer(3))
	require.Error(t, err, "a write beyond the permission limit must be rejected")

	require.ErrorIs(t, err, ErrTooManyPermissions,
		"the overflow cause must be machine-readable at the public boundary")

	health, ok := client.AllocationHealth()
	require.True(t, ok)
	require.Equal(t, 2, health.PermissionCount,
		"the incumbent permission set must stay at the configured limit")
}

// TestAdoptedAllocationHonorsPermissionBound ensures a configured permission
// bound is applied to an adopted allocation, not silently dropped on the
// adoption path.
func TestAdoptedAllocationHonorsPermissionBound(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	serverConn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	server, err := NewServer(ServerConfig{
		AuthHandler: func(ra *RequestAttributes) (userID string, key []byte, ok bool) {
			return ra.Username, GenerateAuthKey(ra.Username, ra.Realm, "pass"), true
		},
		PacketConnConfigs: []PacketConnConfig{{
			PacketConn: serverConn,
			RelayAddressGenerator: &RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
		Realm:              "pion.ly",
		AllocationLifetime: time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, server.Close()) })

	sock, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = sock.Close() })
	serverAddr := serverConn.LocalAddr().String()

	first, err := NewClient(&ClientConfig{
		Conn: sock, TURNServerAddr: serverAddr, Username: "foo", Password: "pass",
		DisableChannelBind: true, MaxPermissions: 1,
	})
	require.NoError(t, err)
	require.NoError(t, first.Listen())
	relayConn, err := first.Allocate()
	require.NoError(t, err)
	_ = relayConn
	detached, err := first.DetachAllocation()
	require.NoError(t, err)

	second, err := NewClient(&ClientConfig{
		Conn: sock, TURNServerAddr: serverAddr, Username: "foo", Password: "pass",
		DisableChannelBind: true, MaxPermissions: 1,
	})
	require.NoError(t, err)
	require.NoError(t, second.Listen())
	t.Cleanup(second.Close)
	adopted, err := second.AdoptAllocation(detached.RelayedAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = adopted.Close() })

	_, err = adopted.WriteTo([]byte{0x01}, &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5000})
	require.NoError(t, err)
	_, err = adopted.WriteTo([]byte{0x01}, &net.UDPAddr{IP: net.IPv4(203, 0, 113, 2), Port: 5000})
	require.ErrorIs(t, err, ErrTooManyPermissions,
		"the configured permission bound must apply to an adopted allocation")
}

// TestPermissionIdleGarbageCollected ensures a permission left idle past the
// configured timeout is garbage-collected on the refresh cycle while an active
// one survives.
func TestPermissionIdleGarbageCollected(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	client, cleanup := newForkServerClient(t, func(c *ClientConfig) {
		c.PermissionIdleTimeout = 60 * time.Millisecond
		c.PermissionRefreshInterval = 30 * time.Millisecond
	})
	defer cleanup()

	relayConn, err := client.Allocate()
	require.NoError(t, err)
	defer func() { _ = relayConn.Close() }()

	// Distinct peer IPs so the two permissions are independent.
	idlePeer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5000}
	activePeer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 2), Port: 5000}

	_, err = relayConn.WriteTo([]byte{0x01}, idlePeer)
	require.NoError(t, err)
	_, err = relayConn.WriteTo([]byte{0x01}, activePeer)
	require.NoError(t, err)

	health, _ := client.AllocationHealth()
	require.Equal(t, 2, health.PermissionCount)

	// Keep the active peer alive while the idle one ages out.
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_, _ = relayConn.WriteTo([]byte{0x01}, activePeer)
			}
		}
	}()
	defer close(stop)

	require.Eventually(t, func() bool {
		h, ok := client.AllocationHealth()

		return ok && h.PermissionCount == 1
	}, 5*time.Second, 20*time.Millisecond,
		"an idle permission must be garbage-collected while the active one survives")
}

// buildIntegrityMessage builds a Refresh request carrying MESSAGE-INTEGRITY so
// PerformTransaction records the transaction as authenticated.
func newAuthenticatedPendingClient(t *testing.T) (*pendingTransactionClient, stun.MessageIntegrity) {
	t.Helper()

	conn := newDiscardingPacketConn()
	client, err := NewClient(&ClientConfig{
		Conn: conn, TURNServerAddr: "127.0.0.1:3478",
		Username: "foo", Password: "pass", Realm: "pion.ly", RTO: time.Hour,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
		_ = conn.Close()
	})

	integrity := stun.NewLongTermIntegrity("foo", "pion.ly", "pass")
	// The client holds the verifier key, as it would after the auth challenge,
	// so the response MESSAGE-INTEGRITY is actually verified against it.
	client.integrity = integrity
	serverIP := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478}
	msg, err := stun.Build(
		stun.TransactionID,
		stun.NewType(stun.MethodRefresh, stun.ClassRequest),
		stun.NewUsername("foo"),
		stun.NewRealm("pion.ly"),
		integrity,
		stun.Fingerprint,
	)
	require.NoError(t, err)

	go func() { _, _ = client.PerformTransaction(msg, serverIP, false) }()
	trKey := b64.StdEncoding.EncodeToString(msg.TransactionID[:])
	require.Eventually(t, func() bool {
		_, ok := client.trMap.Find(trKey)

		return ok
	}, 2*time.Second, 5*time.Millisecond)

	return &pendingTransactionClient{client: client, conn: conn, trKey: trKey, serverIP: serverIP}, integrity
}

// TestAuthenticatedResponseRequiresMessageIntegrity ensures a success response
// to an authenticated request is discarded unless it carries a valid
// MESSAGE-INTEGRITY (A8 "required message integrity"), while a validly signed
// response completes the transaction. Error responses may legitimately omit
// integrity (RFC 8489 §10.2.2), so this gate is scoped to success responses.
func TestAuthenticatedResponseRequiresMessageIntegrity(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))

	pending, integrity := newAuthenticatedPendingClient(t)
	tr, ok := pending.client.trMap.Find(pending.trKey)
	require.True(t, ok)
	txnID := decodeTransactionID(tr.Raw)

	build := func(setters ...stun.Setter) []byte {
		attrs := []stun.Setter{
			&stun.Message{TransactionID: txnID},
			stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse),
			proto.Lifetime{Duration: time.Minute},
		}
		attrs = append(attrs, setters...)
		attrs = append(attrs, stun.Fingerprint)
		msg, err := stun.Build(attrs...)
		require.NoError(t, err)

		return msg.Raw
	}

	handled, err := pending.client.HandleInbound(build(), pending.serverIP)
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, pending.stillPending(),
		"an unsigned success response to an authenticated request must be discarded")

	handled, err = pending.client.HandleInbound(build(integrity), pending.serverIP)
	require.NoError(t, err)
	require.True(t, handled)
	require.False(t, pending.stillPending(),
		"a validly signed success response must complete the transaction")
}

// TestAuthenticatedChallengeResponseExemptFromIntegrity ensures a 401/438
// challenge — which legitimately carries no MESSAGE-INTEGRITY — still ends the
// authenticated transaction so the challenge can be processed.
func TestAuthenticatedChallengeResponseExemptFromIntegrity(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))

	pending, _ := newAuthenticatedPendingClient(t)
	tr, ok := pending.client.trMap.Find(pending.trKey)
	require.True(t, ok)
	txnID := decodeTransactionID(tr.Raw)

	challenge, err := stun.Build(
		&stun.Message{TransactionID: txnID},
		stun.NewType(stun.MethodRefresh, stun.ClassErrorResponse),
		stun.ErrorCodeAttribute{Code: stun.CodeStaleNonce},
		stun.NewRealm("pion.ly"),
		stun.NewNonce("fresh-nonce"),
		stun.Fingerprint,
	)
	require.NoError(t, err)
	handled, err := pending.client.HandleInbound(challenge.Raw, pending.serverIP)
	require.NoError(t, err)
	require.True(t, handled)
	require.False(t, pending.stillPending(),
		"an unsigned 401/438 challenge must still complete the transaction for processing")
}

// TestAllocationHealthErrorDetached ensures the health snapshot's refresh
// error is a detached copy: mutating what a caller unwraps must not change a
// later snapshot.
func TestAllocationHealthErrorDetached(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	allocShortLifetime := func(t *testing.T, realm string) func(*stun.Message) *stun.Message {
		t.Helper()

		return func(req *stun.Message) *stun.Message {
			res, err := stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse),
				&proto.RelayedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
				proto.Lifetime{Duration: time.Second},
				stun.NewLongTermIntegrity("foo", realm, "pass"),
			)
			require.NoError(t, err)

			return res
		}
	}
	refreshError := func(t *testing.T) func(*stun.Message) *stun.Message {
		t.Helper()

		return func(req *stun.Message) *stun.Message {
			res, err := stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodRefresh, stun.ClassErrorResponse),
				stun.ErrorCodeAttribute{Code: stun.CodeServerError},
				stun.NewLongTermIntegrity("foo", "realm-one", "pass"),
				stun.Fingerprint,
			)
			require.NoError(t, err)

			return res
		}
	}

	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		allocShortLifetime(t, "realm-one"),
		refreshError(t),
		refreshError(t),
	)
	client := newAllocationTaxonomyClient(t, server)

	relayConn, err := client.Allocate()
	require.NoError(t, err)
	defer func() { _ = relayConn.Close() }()

	require.Eventually(t, func() bool {
		h, ok := client.AllocationHealth()

		return ok && h.RefreshFailing && h.LastRefreshErr != nil
	}, 5*time.Second, 20*time.Millisecond)

	// Mutate the error the caller unwrapped; a later snapshot must be unaffected.
	failing, _ := client.AllocationHealth()
	var turnErr *stun.TurnError
	if stderrors.As(failing.LastRefreshErr, &turnErr) {
		turnErr.ErrorCodeAttr.Code = 0
		turnErr.ErrorCodeAttr.Reason = []byte("mutated")
	}

	reread, _ := client.AllocationHealth()
	var rereadErr *stun.TurnError
	require.ErrorAs(t, reread.LastRefreshErr, &rereadErr)
	require.NotEqual(t, stun.ErrorCode(0), rereadErr.ErrorCodeAttr.Code,
		"the health snapshot error must be a detached copy, not the stored instance")
}

// TestAdoptAllocationRejectsUnauthenticatedSuccess ensures that when
// credentials are configured, adoption is not completed by an unsigned success
// to the anonymous probe Refresh — a forged unsigned success must not prove a
// live allocation.
func TestAdoptAllocationRejectsUnauthenticatedSuccess(t *testing.T) {
	lim := test.TimeOut(15 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	// The server answers the very first (anonymous) Refresh with an unsigned
	// success instead of a 401 challenge.
	server := newScriptedAllocationServer(t, func(req *stun.Message) *stun.Message {
		res, err := stun.Build(
			&stun.Message{TransactionID: req.TransactionID},
			stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse),
			proto.Lifetime{Duration: 10 * time.Minute},
			stun.Fingerprint,
		)
		require.NoError(t, err)

		return res
	})
	client := newAllocationTaxonomyClient(t, server)

	_, err := client.AdoptAllocation(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40001})
	require.Error(t, err,
		"an unsigned success to the anonymous adoption probe must not prove a live allocation")
	require.Equal(t, 1, server.requestCount(),
		"adoption must stop after the unauthenticated success, not adopt it")
}

// TestPermissionRefresh437SurfacesLoss ensures a 437 (Allocation Mismatch) on
// a periodic permission refresh — confirmed allocation loss per RFC 8656 §8.3
// — is surfaced in the health snapshot, not merely logged.
func TestPermissionRefresh437SurfacesLoss(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	// Long allocation lifetime so the allocation-refresh timer does not fire;
	// a short permission-refresh interval so its 437 is the signal under test.
	allocSuccess := func(t *testing.T) func(*stun.Message) *stun.Message {
		t.Helper()

		return func(req *stun.Message) *stun.Message {
			res, err := stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse),
				&proto.RelayedAddress{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
				proto.Lifetime{Duration: time.Hour},
				stun.NewLongTermIntegrity("foo", "realm-one", "pass"),
			)
			require.NoError(t, err)

			return res
		}
	}
	permSuccess := func(t *testing.T) func(*stun.Message) *stun.Message {
		t.Helper()

		return func(req *stun.Message) *stun.Message {
			res, err := stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodCreatePermission, stun.ClassSuccessResponse),
				stun.NewLongTermIntegrity("foo", "realm-one", "pass"),
				stun.Fingerprint,
			)
			require.NoError(t, err)

			return res
		}
	}
	permMismatch := func(t *testing.T) func(*stun.Message) *stun.Message {
		t.Helper()

		return func(req *stun.Message) *stun.Message {
			res, err := stun.Build(
				&stun.Message{TransactionID: req.TransactionID},
				stun.NewType(stun.MethodCreatePermission, stun.ClassErrorResponse),
				stun.ErrorCodeAttribute{Code: stun.CodeAllocMismatch},
				stun.NewLongTermIntegrity("foo", "realm-one", "pass"),
				stun.Fingerprint,
			)
			require.NoError(t, err)

			return res
		}
	}

	// challenge, allocate, first-write CreatePermission, then refresh 437s.
	script := []func(*stun.Message) *stun.Message{
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		allocSuccess(t),
		permSuccess(t),
	}
	for range 10 {
		script = append(script, permMismatch(t))
	}
	server := newScriptedAllocationServer(t, script...)

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client, err := NewClient(&ClientConfig{
		Conn: conn, TURNServerAddr: server.conn.LocalAddr().String(),
		Username: "foo", Password: "pass", RTO: 50 * time.Millisecond,
		DisableChannelBind:        true,
		PermissionRefreshInterval: 40 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())
	t.Cleanup(client.Close)

	relayConn, err := client.Allocate()
	require.NoError(t, err)
	t.Cleanup(func() { _ = relayConn.Close() })

	_, err = relayConn.WriteTo([]byte{0x01}, &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5000})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		h, ok := client.AllocationHealth()

		return ok && h.RefreshFailing
	}, 5*time.Second, 20*time.Millisecond,
		"a 437 on a periodic permission refresh must surface confirmed loss in health")
}

// TestAuthenticatedUnsignedErrorResponseAccepted ensures an unsigned error
// response to an authenticated request is accepted (not discarded): RFC 8489
// §10.2.2 has the server send 400/401/438 and cached-mismatch errors unsigned,
// so requiring integrity on them would break interoperability (a STUN-only or
// misconfigured server that answers an authenticated Allocate with an
// unsigned 400 must surface, not retransmit forever). Do not reintroduce
// required integrity on error responses.
func TestAuthenticatedUnsignedErrorResponseAccepted(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))

	pending, _ := newAuthenticatedPendingClient(t)
	tr, ok := pending.client.trMap.Find(pending.trKey)
	require.True(t, ok)
	txnID := decodeTransactionID(tr.Raw)

	unsigned400, err := stun.Build(
		&stun.Message{TransactionID: txnID},
		stun.NewType(stun.MethodRefresh, stun.ClassErrorResponse),
		stun.ErrorCodeAttribute{Code: stun.CodeBadRequest},
		stun.Fingerprint,
	)
	require.NoError(t, err)
	handled, err := pending.client.HandleInbound(unsigned400.Raw, pending.serverIP)
	require.NoError(t, err)
	require.True(t, handled)
	require.False(t, pending.stillPending(),
		"an unsigned error response is legitimate and must complete the transaction")
}

// permMethodResponder answers CreatePermission requests with a scripted
// sequence while allocation setup succeeds, so a 438 on the first permission
// can be exercised deterministically.
func signedPermSuccess(t *testing.T) func(*stun.Message) *stun.Message {
	t.Helper()

	return func(req *stun.Message) *stun.Message {
		res, err := stun.Build(
			&stun.Message{TransactionID: req.TransactionID},
			stun.NewType(stun.MethodCreatePermission, stun.ClassSuccessResponse),
			stun.NewLongTermIntegrity("foo", "realm-one", "pass"),
			stun.Fingerprint,
		)
		require.NoError(t, err)

		return res
	}
}

// TestPermissionStaleNonceRetryKeepsSinglePermission ensures a 438 on the first
// CreatePermission — a normal stale-nonce retry — does not orphan the
// permission: it stays in the map, the count is one, and a later write to the
// same peer sends no duplicate CreatePermission.
func TestPermissionStaleNonceRetryKeepsSinglePermission(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	permStale := func(req *stun.Message) *stun.Message {
		res, err := stun.Build(
			&stun.Message{TransactionID: req.TransactionID},
			stun.NewType(stun.MethodCreatePermission, stun.ClassErrorResponse),
			stun.ErrorCodeAttribute{Code: stun.CodeStaleNonce},
			stun.NewRealm("realm-one"),
			stun.NewNonce("nonce-two"),
			stun.Fingerprint,
		)
		require.NoError(t, err)

		return res
	}
	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		allocationSuccess(t, "realm-one"),
		permStale,            // first CreatePermission → 438 (stale nonce)
		signedPermSuccess(t), // retry with fresh nonce → success
	)

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	countConn := &createPermissionCountConn{PacketConn: conn}
	client, err := NewClient(&ClientConfig{
		Conn: countConn, TURNServerAddr: server.conn.LocalAddr().String(),
		Username: "foo", Password: "pass", RTO: 50 * time.Millisecond,
		DisableChannelBind: true, MaxPermissions: 1,
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())
	t.Cleanup(client.Close)

	relayConn, err := client.Allocate()
	require.NoError(t, err)
	t.Cleanup(func() { _ = relayConn.Close() })

	peer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5000}
	_, err = relayConn.WriteTo([]byte{0x01}, peer)
	require.NoError(t, err)

	health, ok := client.AllocationHealth()
	require.True(t, ok)
	require.Equal(t, 1, health.PermissionCount,
		"a stale-nonce retry must not orphan the permission")
	require.Equal(t, int32(2), countConn.count.Load(),
		"the 438 retry sends exactly two CreatePermission requests (stale + fresh nonce)")

	// A later write to the same peer must not create a second permission.
	_, err = relayConn.WriteTo([]byte{0x02}, peer)
	require.NoError(t, err)
	require.Equal(t, int32(2), countConn.count.Load(),
		"a repeat write to a permitted peer must not send another CreatePermission")
}

// TestPermissionFirstUse437SurfacesLoss ensures a 437 on a first-use
// CreatePermission (the WriteTo path, not periodic refresh) surfaces confirmed
// allocation loss in the health snapshot, per D5 "437 on any CreatePermission
// → lost".
func TestPermissionFirstUse437SurfacesLoss(t *testing.T) {
	lim := test.TimeOut(30 * time.Second)
	defer lim.Stop()
	t.Cleanup(test.CheckRoutines(t))

	permMismatch := func(req *stun.Message) *stun.Message {
		res, err := stun.Build(
			&stun.Message{TransactionID: req.TransactionID},
			stun.NewType(stun.MethodCreatePermission, stun.ClassErrorResponse),
			stun.ErrorCodeAttribute{Code: stun.CodeAllocMismatch},
			stun.NewLongTermIntegrity("foo", "realm-one", "pass"),
			stun.Fingerprint,
		)
		require.NoError(t, err)

		return res
	}
	server := newScriptedAllocationServer(t,
		allocationChallenge(t, stun.CodeUnauthorized, "realm-one", "nonce-one"),
		allocationSuccess(t, "realm-one"),
		permMismatch, // first-use CreatePermission → 437
	)

	conn, err := net.ListenPacket("udp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client, err := NewClient(&ClientConfig{
		Conn: conn, TURNServerAddr: server.conn.LocalAddr().String(),
		Username: "foo", Password: "pass", RTO: 50 * time.Millisecond,
		DisableChannelBind: true,
	})
	require.NoError(t, err)
	require.NoError(t, client.Listen())
	t.Cleanup(client.Close)

	relayConn, err := client.Allocate()
	require.NoError(t, err)
	t.Cleanup(func() { _ = relayConn.Close() })

	// Health is healthy right after allocation.
	health, ok := client.AllocationHealth()
	require.True(t, ok)
	require.False(t, health.RefreshFailing)

	// A first write triggers CreatePermission, which the server answers 437.
	_, err = relayConn.WriteTo([]byte{0x01}, &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5000})
	require.Error(t, err, "the first write must surface the 437 to the caller")

	health, ok = client.AllocationHealth()
	require.True(t, ok)
	require.True(t, health.RefreshFailing,
		"a 437 on a first-use CreatePermission must surface confirmed loss in health")
	require.Error(t, health.LastRefreshErr)
}

// TestAuthenticatedResponseRejectsWrongIntegrity ensures the gate verifies the
// HMAC, not just its presence: a success response to an authenticated request
// carrying a MESSAGE-INTEGRITY computed with the wrong key is discarded.
func TestAuthenticatedResponseRejectsWrongIntegrity(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))

	pending, _ := newAuthenticatedPendingClient(t)
	tr, ok := pending.client.trMap.Find(pending.trKey)
	require.True(t, ok)
	txnID := decodeTransactionID(tr.Raw)

	wrongKey := stun.NewLongTermIntegrity("foo", "pion.ly", "wrong-pass")
	forged, err := stun.Build(
		&stun.Message{TransactionID: txnID},
		stun.NewType(stun.MethodRefresh, stun.ClassSuccessResponse),
		proto.Lifetime{Duration: time.Minute},
		wrongKey,
		stun.Fingerprint,
	)
	require.NoError(t, err)

	handled, err := pending.client.HandleInbound(forged.Raw, pending.serverIP)
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, pending.stillPending(),
		"a success response with a wrong-key MESSAGE-INTEGRITY must be discarded")
}

// TestCreatePermissionAfterCloseRejected ensures the public CreatePermission
// respects the sticky-closed state instead of returning a false success.
func TestCreatePermissionAfterCloseRejected(t *testing.T) {
	defer test.TimeOut(10 * time.Second).Stop()

	conn := newDiscardingPacketConn()
	defer func() { _ = conn.Close() }()
	client, err := NewClient(&ClientConfig{Conn: conn, RTO: time.Hour})
	require.NoError(t, err)

	client.Close()
	require.ErrorIs(t, client.CreatePermission(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 5000}),
		ErrClientClosed, "CreatePermission after Close must be rejected, not a false success")
}
