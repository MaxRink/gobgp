package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// A connection collision that GoBGP resolves itself (RFC 4271 Section 6.8):
// GoBGP connects at once to a scripted peer that also connects to GoBGP. The
// peer answers on GoBGP's connection only after GoBGP is in OpenConfirm or
// OpenSent on the peer's connection. GoBGP closes one connection with
// Cease/Connection Collision Resolution and must go on with the other one,
// as the peer does, not go to Idle for the idle hold time.
func TestCollisionResolvedByGoBGPKeepsSurvivingConnection(t *testing.T) {
	for _, tt := range []struct {
		name string
		// GoBGP has the higher BGP Identifier and keeps the connection it
		// opened.
		dominant bool
		// GoBGP is in OpenConfirm on the peer's connection (it got the
		// peer's OPEN there) when the OPEN on its own connection arrives;
		// otherwise it is still in OpenSent.
		openConfirm bool
		// frr: the peer sends OPEN and KEEPALIVE together on GoBGP's
		// connection and at once closes its own connection with Cease/
		// Connection Collision Resolution, as FRR does when it holds an
		// OPEN from GoBGP already.
		frr bool
	}{
		{"openconfirm, gobgp dominant", true, true, false},
		{"openconfirm, peer dominant", false, true, false},
		{"opensent, gobgp dominant", true, false, false},
		{"opensent, peer dominant", false, false, false},
		{"openconfirm, gobgp dominant, frr timing", true, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			lc := &net.ListenConfig{}
			peerL, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { peerL.Close() })
			l, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			gobgpPort := l.Addr().(*net.TCPAddr).Port
			require.NoError(t, l.Close())

			gobgpID, peerID := "192.0.2.17", "10.0.0.1"
			if !tt.dominant {
				gobgpID, peerID = "10.0.0.1", "192.0.2.17"
			}
			s := NewBgpServer()
			go s.Serve()
			require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
				Asn: 65001, RouterId: gobgpID, ListenPort: int32(gobgpPort), ListenAddresses: []string{"127.0.0.1"},
			}}))
			t.Cleanup(func() { _ = s.StopBgp(t.Context(), &api.StopBgpRequest{}) })
			p := &scriptedPeer{t: t, asn: 65002, id: netip.MustParseAddr(peerID)}

			w := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ESTABLISHED)
			start := time.Now()
			require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
				Conf:      &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
				Transport: &api.Transport{RemotePort: uint32(peerL.Addr().(*net.TCPAddr).Port)},
				Timers:    &api.Timers{Config: &api.TimersConfig{ConnectAtOnce: true, IdleHoldTimeAfterReset: 1}},
			}}))

			// GoBGP's connection (A): its OPEN, the peer does not answer yet.
			a, err := peerL.Accept()
			require.NoError(t, err)
			t.Cleanup(func() { a.Close() })
			p.expect(a, bgp.BGP_MSG_OPEN)

			// The peer's connection (B).
			b, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(gobgpPort)))
			require.NoError(t, err)
			t.Cleanup(func() { b.Close() })
			if tt.openConfirm {
				p.write(b, p.open())
				p.expect(b, bgp.BGP_MSG_OPEN)
				if tt.dominant {
					// GoBGP's OPEN is out on A, which it keeps: like FRR,
					// it closes B at once instead of going to OpenConfirm
					// there.
					requireCollisionCease(t, p.expect(b, bgp.BGP_MSG_NOTIFICATION))
				} else {
					p.expect(b, bgp.BGP_MSG_KEEPALIVE) // GoBGP is in OpenConfirm on B
				}
				if tt.frr {
					oa, err := p.open().Serialize()
					require.NoError(t, err)
					ka, err := bgp.NewBGPKeepAliveMessage().Serialize()
					require.NoError(t, err)
					_, err = a.Write(append(oa, ka...))
					require.NoError(t, err)
					n, err := bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_CONNECTION_COLLISION_RESOLUTION, nil).Serialize()
					require.NoError(t, err)
					_, _ = b.Write(n) // GoBGP may have closed B already
					b.Close()
				} else {
					p.write(a, p.open())
				}
			} else {
				p.expect(b, bgp.BGP_MSG_OPEN) // GoBGP is in OpenSent on B
				p.write(a, p.open())
				time.Sleep(50 * time.Millisecond)
				p.write(b, p.open())
			}

			// The peer resolves the collision too and keeps the connection
			// that the speaker with the higher BGP Identifier opened.
			keep, drop := b, a
			if tt.dominant {
				keep, drop = a, b
			}
			if !tt.frr && (keep == a || !tt.openConfirm) {
				// GoBGP's KEEPALIVE on B in OpenConfirm was read above.
				// With FRR timing, the peer sent its KEEPALIVE already.
				p.expect(keep, bgp.BGP_MSG_KEEPALIVE)
			}
			if !tt.frr {
				p.write(keep, bgp.NewBGPKeepAliveMessage())
			}
			go func() {
				// GoBGP closes the other connection, with a NOTIFICATION
				// when it already sent its OPEN there.
				_, _ = io.Copy(io.Discard, drop)
			}()
			w.Wait(t, 10*time.Second)
			require.Less(t, time.Since(start), 2*time.Second, "GoBGP went to Idle instead of keeping the surviving connection")
		})
	}
}

// Like FRR after BFD comes up: the peer holds GoBGP's connection (A) without
// an answer, then at the same moment sends OPEN and KEEPALIVE on A and
// connects to GoBGP (B) with its OPEN. GoBGP has the higher BGP Identifier,
// so both sides keep A; the peer closes B with Cease/Connection Collision
// Resolution once it has GoBGP's OPEN there.
func TestCollisionSimultaneousOpenFRRTiming(t *testing.T) {
	for i := range 40 {
		ctx := t.Context()
		lc := &net.ListenConfig{}
		peerL, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		l, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		gobgpPort := l.Addr().(*net.TCPAddr).Port
		require.NoError(t, l.Close())

		s := NewBgpServer()
		go s.Serve()
		require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
			Asn: 65001, RouterId: "192.0.2.17", ListenPort: int32(gobgpPort), ListenAddresses: []string{"127.0.0.1"},
		}}))
		p := &scriptedPeer{t: t, asn: 65002, id: netip.MustParseAddr("10.0.0.1")}
		w := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ESTABLISHED)
		require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
			Conf:      &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
			Transport: &api.Transport{RemotePort: uint32(peerL.Addr().(*net.TCPAddr).Port)},
			Timers:    &api.Timers{Config: &api.TimersConfig{ConnectAtOnce: true, IdleHoldTimeAfterReset: 1}},
		}}))
		a, err := peerL.Accept()
		require.NoError(t, err)
		p.expect(a, bgp.BGP_MSG_OPEN)
		time.Sleep(20 * time.Millisecond)

		start := time.Now()
		oa, _ := p.open().Serialize()
		ka, _ := bgp.NewBGPKeepAliveMessage().Serialize()
		delay := time.Duration(i%8) * 250 * time.Microsecond
		go func() {
			time.Sleep(delay)
			_, _ = a.Write(append(oa, ka...))
		}()
		b, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(gobgpPort)))
		require.NoError(t, err)
		p.write(b, p.open())
		go func() {
			// The peer closes its own connection after GoBGP's OPEN on it.
			hdr := make([]byte, bgp.BGP_HEADER_LENGTH)
			if _, err := io.ReadFull(b, hdr); err == nil && hdr[18] == bgp.BGP_MSG_OPEN {
				n, _ := bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_CONNECTION_COLLISION_RESOLUTION, nil).Serialize()
				_, _ = b.Write(n)
			}
			b.Close()
		}()
		go func() { _, _ = io.Copy(io.Discard, a) }()
		w.Wait(t, 15*time.Second)
		took := time.Since(start)
		_ = s.StopBgp(context.Background(), &api.StopBgpRequest{})
		a.Close()
		peerL.Close()
		require.Less(t, took, 2*time.Second, "iteration %d (delay %v): GoBGP went to Idle", i, delay)
	}
}

// openconfirmResult runs h.openconfirm() in the background.
func openconfirmResult(t *testing.T, h *fsmHandler) <-chan bgp.FSMState {
	t.Helper()
	done := make(chan bgp.FSMState, 1)
	go func() {
		state, _ := h.openconfirm(t.Context())
		done <- state
	}()
	return done
}

func requireState(t *testing.T, done <-chan bgp.FSMState, want bgp.FSMState) {
	t.Helper()
	select {
	case got := <-done:
		require.Equal(t, want, got)
	case <-time.After(5 * time.Second):
		t.Fatal("the FSM state function did not return")
	}
}

// requireNoNotification checks that GoBGP did not close m with a
// NOTIFICATION.
func requireNoNotification(t *testing.T, m *MockConnection) {
	t.Helper()
	for _, buf := range m.GetSentMessages() {
		msg, err := bgp.ParseBGPMessage(buf)
		require.NoError(t, err)
		require.NotEqual(t, uint8(bgp.BGP_MSG_NOTIFICATION), msg.Header.Type, "GoBGP closed the connection that the peer keeps")
	}
}

// dominantOpenconfirmHandler is GoBGP with the higher BGP Identifier in OpenConfirm on
// the incoming connection: it got the peer's OPEN there and sent its
// KEEPALIVE.
func dominantOpenconfirmHandler(t *testing.T) (*peer, *fsmHandler, *MockConnection, *bgp.BGPMessage) {
	t.Helper()
	incoming := NewMockConnection()
	p, h := makePeerAndHandler(incoming)
	t.Cleanup(func() { cleanPeerAndHandler(p, h) })
	p.fsm.gConf.Config.RouterId = netip.MustParseAddr("192.0.2.17")
	open, err := bgp.NewBGPOpenMessage(65002, 90, netip.MustParseAddr("10.0.0.1"), nil)
	require.NoError(t, err)
	p.fsm.recvOpen = open
	return p, h, incoming, open
}

// FRR after a carrier fault (BOOTy production template lab): GoBGP's OPEN
// went out on its own connection after its KEEPALIVE on the peer's one, and
// the peer, Established on its connection, closes GoBGP's with
// Cease/Connection Collision Resolution (RFC 4271 Section 6.8, collision
// with an Established connection). GoBGP must keep the incoming connection.
// It used to close that one when the peer's OPEN arrived on its own
// connection, so both were gone and the peer counted a second session
// (TestProdTplOneDropPerFault: dropped 2).
func TestOpenconfirmCollisionPeerEstablishedOnIncoming(t *testing.T) {
	p, h, incoming, open := dominantOpenconfirmHandler(t)
	outgoing := NewMockConnection()
	t.Cleanup(func() { outgoing.Close() })
	p.fsm.outgoingConnCh <- outgoingConn{conn: outgoing, open: open}

	done := openconfirmResult(t, h)
	time.Sleep(50 * time.Millisecond) // openconfirm() has our connection
	go outgoing.PushBgpMessage(bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_CONNECTION_COLLISION_RESOLUTION, nil))
	time.Sleep(50 * time.Millisecond)
	go incoming.PushBgpMessage(bgp.NewBGPKeepAliveMessage())

	requireState(t, done, bgp.BGP_FSM_ESTABLISHED)
	require.Same(t, incoming, p.fsm.conn)
	requireNoNotification(t, incoming)
	require.Empty(t, outgoing.GetSentMessages(), "GoBGP answered on the connection that the peer closed")
}

// The same, but the peer keeps GoBGP's connection: its KEEPALIVE arrives
// there. GoBGP goes on with it and closes the incoming one.
func TestOpenconfirmCollisionPeerKeepsOurs(t *testing.T) {
	p, h, incoming, open := dominantOpenconfirmHandler(t)
	outgoing := NewMockConnection()
	t.Cleanup(func() { outgoing.Close() })
	p.fsm.outgoingConnCh <- outgoingConn{conn: outgoing, open: open}

	done := openconfirmResult(t, h)
	time.Sleep(50 * time.Millisecond)
	go outgoing.PushBgpMessage(bgp.NewBGPKeepAliveMessage())

	requireState(t, done, bgp.BGP_FSM_ESTABLISHED)
	require.Same(t, outgoing, p.fsm.conn)
	requireCollisionCease(t, sentMessage(t, incoming, 0))
	require.Equal(t, uint8(bgp.BGP_MSG_KEEPALIVE), sentMessage(t, outgoing, 0).Header.Type)
}

// The mirror case: the peer's KEEPALIVE arrives on the incoming connection
// while GoBGP's OPEN is out on its own connection (the manager is in
// OpenSent). The peer sent that KEEPALIVE for GoBGP's OPEN; when it then
// gets GoBGP's OPEN on the other connection while the incoming one is in
// OpenConfirm, it keeps GoBGP's connection. GoBGP used to go Established at
// the KEEPALIVE and close its own connection, so both were gone (BOOTy lab:
// Peer Up, then the peer's Cease in Established).
func TestOpenconfirmKeepaliveWaitsForOurConnection(t *testing.T) {
	for _, tt := range []struct {
		name string
		// the peer keeps GoBGP's connection; otherwise it closes it
		keepsOurs bool
	}{
		{"peer keeps ours", true},
		{"peer closes ours", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, h, incoming, open := dominantOpenconfirmHandler(t)
			ocm := &outgoingConnManager{fsm: p.fsm, lostOpenSent: make(chan struct{}, 1)}
			ocm.state.Store(bgp.BGP_FSM_OPENSENT)
			p.fsm.outgoingConnMgr = ocm

			done := openconfirmResult(t, h)
			go incoming.PushBgpMessage(bgp.NewBGPKeepAliveMessage())
			select {
			case <-done:
				t.Fatal("Established at the KEEPALIVE on the incoming connection while our OPEN is out")
			case <-time.After(100 * time.Millisecond):
			}
			if !tt.keepsOurs {
				ocm.leaveOpenSent()
				requireState(t, done, bgp.BGP_FSM_ESTABLISHED)
				require.Same(t, incoming, p.fsm.conn)
				requireNoNotification(t, incoming)
				return
			}
			outgoing := NewMockConnection()
			t.Cleanup(func() { outgoing.Close() })
			ocm.handedOver.Store(true)
			p.fsm.outgoingConnCh <- outgoingConn{conn: outgoing, open: open}
			time.Sleep(50 * time.Millisecond)
			go outgoing.PushBgpMessage(bgp.NewBGPKeepAliveMessage())
			requireState(t, done, bgp.BGP_FSM_ESTABLISHED)
			require.Same(t, outgoing, p.fsm.conn)
			requireCollisionCease(t, sentMessage(t, incoming, 0))
		})
	}
}

// GoBGP's OPEN is out on its own connection (the manager is in OpenSent)
// when the peer's OPEN arrives on the incoming connection, and GoBGP has the
// higher BGP Identifier. Like FRR (bgp_collision_detect examines OpenSent
// connections too), GoBGP closes the incoming connection at once and does
// not send its KEEPALIVE there: FRR stops a connection that it closed for a
// collision only with a queued event, so a KEEPALIVE already there still
// made it Established, and it then closed GoBGP's connection too.
func TestOpensentCollisionWithOurOpenSent(t *testing.T) {
	incoming := NewMockConnection()
	p, h := makePeerAndHandler(incoming)
	t.Cleanup(func() { cleanPeerAndHandler(p, h) })
	p.fsm.opensentHoldTime = 10
	p.fsm.gConf.Config.RouterId = netip.MustParseAddr("192.0.2.17")
	ocm := &outgoingConnManager{fsm: p.fsm}
	ocm.state.Store(bgp.BGP_FSM_OPENSENT)
	p.fsm.outgoingConnMgr = ocm

	open, err := bgp.NewBGPOpenMessage(65002, 90, netip.MustParseAddr("10.0.0.1"), nil)
	require.NoError(t, err)
	go incoming.PushBgpMessage(open)
	state, _ := h.opensent(t.Context())
	require.Equal(t, bgp.BGP_FSM_ACTIVE, state)
	require.Len(t, incoming.GetSentMessages(), 1, "GoBGP sent more than the NOTIFICATION")
	requireCollisionCease(t, sentMessage(t, incoming, 0))
	require.True(t, h.collided)
}

// When the connection that survived a collision fails too, both are gone:
// GoBGP starts again after IdleHoldTimeAfterReset (1 s here), not after the
// idle hold time that the NOTIFICATION backs off to (2 s).
func TestCollisionBothConnectionsDropped(t *testing.T) {
	ctx := t.Context()
	lc := &net.ListenConfig{}
	peerL, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { peerL.Close() })
	l, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	gobgpPort := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
		Asn: 65001, RouterId: "192.0.2.17", ListenPort: int32(gobgpPort), ListenAddresses: []string{"127.0.0.1"},
	}}))
	t.Cleanup(func() { _ = s.StopBgp(context.Background(), &api.StopBgpRequest{}) })
	p := &scriptedPeer{t: t, asn: 65002, id: netip.MustParseAddr("10.0.0.1")}
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
		Transport: &api.Transport{RemotePort: uint32(peerL.Addr().(*net.TCPAddr).Port)},
		Timers:    &api.Timers{Config: &api.TimersConfig{ConnectAtOnce: true, IdleHoldTimeAfterReset: 1}},
	}}))

	a, err := peerL.Accept()
	require.NoError(t, err)
	defer a.Close()
	p.expect(a, bgp.BGP_MSG_OPEN)
	b, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(gobgpPort)))
	require.NoError(t, err)
	defer b.Close()
	p.write(b, p.open())
	p.expect(b, bgp.BGP_MSG_OPEN)
	p.expect(b, bgp.BGP_MSG_NOTIFICATION) // GoBGP keeps A, its OPEN is out there
	p.write(a, p.open())
	p.expect(a, bgp.BGP_MSG_KEEPALIVE)
	// The peer drops A as well.
	p.write(a, bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_CONNECTION_COLLISION_RESOLUTION, nil))
	dropped := time.Now()
	a.Close()

	again, err := peerL.Accept()
	require.NoError(t, err)
	defer again.Close()
	took := time.Since(dropped)
	require.Less(t, took, 1800*time.Millisecond, "GoBGP waited the backed-off idle hold time")
	require.Greater(t, took, 500*time.Millisecond, "GoBGP did not wait IdleHoldTimeAfterReset")
}

// The peer sends a NOTIFICATION as its first message on a connection, for
// example a peer that drops the connection before it sends its OPEN (FRR
// sends its OPEN on connect, so its Cease/Connection Collision Resolution
// comes after an OPEN; this test covers peers that do not). GoBGP answers it
// with the FSM Error of RFC 4271 Section 8.2.2, closes that connection and
// goes on with the other one, without the 5 s idle hold.
func TestNotificationInsteadOfOpen(t *testing.T) {
	cease := bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_CEASE, bgp.BGP_ERROR_SUB_CONNECTION_COLLISION_RESOLUTION, nil)
	for _, onIncoming := range []bool{true, false} {
		name := "outgoing connection"
		if onIncoming {
			name = "incoming connection"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			lc := &net.ListenConfig{}
			peerL, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { peerL.Close() })
			l, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			gobgpPort := l.Addr().(*net.TCPAddr).Port
			require.NoError(t, l.Close())

			s := NewBgpServer()
			go s.Serve()
			require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
				Asn: 65001, RouterId: "192.0.2.17", ListenPort: int32(gobgpPort), ListenAddresses: []string{"127.0.0.1"},
			}}))
			t.Cleanup(func() { _ = s.StopBgp(context.Background(), &api.StopBgpRequest{}) })
			p := &scriptedPeer{t: t, asn: 65002, id: netip.MustParseAddr("10.0.0.1")}
			w := newPeerStateWaiter(s, api.PeerState_SESSION_STATE_ESTABLISHED)
			require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
				Conf:      &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
				Transport: &api.Transport{RemotePort: uint32(peerL.Addr().(*net.TCPAddr).Port)},
				Timers:    &api.Timers{Config: &api.TimersConfig{ConnectAtOnce: true, IdleHoldTimeAfterReset: 1}},
			}}))

			// GoBGP's connection (A).
			a, err := peerL.Accept()
			require.NoError(t, err)
			t.Cleanup(func() { a.Close() })
			p.expect(a, bgp.BGP_MSG_OPEN)
			start := time.Now()

			if !onIncoming {
				// (b) The peer drops GoBGP's connection with a
				// NOTIFICATION instead of its OPEN and opens its own.
				p.write(a, cease)
				require.True(t, fsmErrorThenEOF(t, p, a), "GoBGP's answer on its own connection")
				b, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(gobgpPort)))
				require.NoError(t, err)
				t.Cleanup(func() { b.Close() })
				p.write(b, p.open())
				p.expect(b, bgp.BGP_MSG_OPEN)
				p.expect(b, bgp.BGP_MSG_KEEPALIVE)
				p.write(b, bgp.NewBGPKeepAliveMessage())
			} else {
				// (a) The peer opens its own connection (B), gets
				// GoBGP's OPEN there and drops it with a NOTIFICATION
				// instead of its OPEN; it keeps GoBGP's connection.
				b, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(gobgpPort)))
				require.NoError(t, err)
				t.Cleanup(func() { b.Close() })
				p.expect(b, bgp.BGP_MSG_OPEN)
				p.write(b, cease)
				require.True(t, fsmErrorThenEOF(t, p, b), "GoBGP's answer on the peer's connection")
				time.Sleep(20 * time.Millisecond)
				p.write(a, p.open())
				p.expect(a, bgp.BGP_MSG_KEEPALIVE)
				p.write(a, bgp.NewBGPKeepAliveMessage())
			}
			w.Wait(t, 15*time.Second)
			require.Less(t, time.Since(start), 2*time.Second, "GoBGP waited the idle hold time")
		})
	}
}

// RFC 4271 Section 8.2.2, OpenSent, Event 24: a NOTIFICATION with a version
// error gets no answer; other NOTIFICATIONs get the FSM Error.
func TestOpenSentVersionErrorGetsNoAnswer(t *testing.T) {
	ctx := t.Context()
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	gobgpPort := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	s := NewBgpServer()
	go s.Serve()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
		Asn: 65001, RouterId: "192.0.2.17", ListenPort: int32(gobgpPort), ListenAddresses: []string{"127.0.0.1"},
	}}))
	t.Cleanup(func() { _ = s.StopBgp(context.Background(), &api.StopBgpRequest{}) })
	require.NoError(t, s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
		Transport: &api.Transport{PassiveMode: true},
	}}))
	p := &scriptedPeer{t: t, asn: 65002, id: netip.MustParseAddr("10.0.0.1")}
	b, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(gobgpPort)))
	require.NoError(t, err)
	t.Cleanup(func() { b.Close() })
	p.expect(b, bgp.BGP_MSG_OPEN)
	p.write(b, bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_OPEN_MESSAGE_ERROR, bgp.BGP_ERROR_SUB_UNSUPPORTED_VERSION_NUMBER, nil))
	require.True(t, readsEOFOnly(t, b), "GoBGP answered the version error")
}

// readsEOFOnly reports whether c is closed without a message from GoBGP.
func readsEOFOnly(t *testing.T, c net.Conn) bool {
	t.Helper()
	require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
	b := make([]byte, 64)
	n, err := c.Read(b)
	if n > 0 {
		t.Logf("GoBGP sent %d bytes, type %d", n, b[min(n-1, 18)])
		return false
	}
	var ne net.Error
	return err != nil && (!errors.As(err, &ne) || !ne.Timeout())
}

// fsmErrorThenEOF reports whether GoBGP answers the peer's NOTIFICATION only
// with FSM Error/Unexpected Message in OpenSent (RFC 4271 Section 8.2.2,
// Event 25) and closes the connection.
func fsmErrorThenEOF(t *testing.T, p *scriptedPeer, c net.Conn) bool {
	t.Helper()
	m := p.read(c)
	n, ok := m.Body.(*bgp.BGPNotification)
	if !ok || n.ErrorCode != bgp.BGP_ERROR_FSM_ERROR || n.ErrorSubcode != 1 {
		t.Logf("GoBGP sent %v", m.Body)
		return false
	}
	require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err := c.Read(make([]byte, 1))
	return err != nil
}
