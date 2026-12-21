package dvpn

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
)

// Relay is a plain UDP forwarder: datagrams arriving on the listen
// address are forwarded to a fixed target endpoint, and replies are
// forwarded back to the originating client. Each distinct client
// address gets its own session (an upstream socket connected to the
// target, and on Linux a downstream socket connected to the client
// sharing the listen address via SO_REUSEPORT, so replies carry the
// relay's listen address as source, as WireGuard endpoints expect).
// On other platforms replies are sent with WriteToUDP on the listen
// socket, which has the same source address.
//
// The relay is protocol-agnostic and forwards opaque bytes. Its
// intended use is relaying WireGuard's UDP transport (e.g. a public
// relay node in front of a NATed DVPN server); the relay itself
// provides no encryption, authentication, or anonymity.
type Relay struct {
	conn   *net.UDPConn
	target *net.UDPAddr

	mu       sync.Mutex
	sessions map[string]*relaySession
	closed   bool

	forwardedToTarget uint64
	forwardedToClient uint64
}

type relaySession struct {
	upstream   *net.UDPConn // connected to target
	downstream net.Conn     // connected to client; nil = use WriteToUDP fallback
	clientAddr *net.UDPAddr
}

// ListenAndForward starts a Relay listening on listenAddr
// (e.g. "0.0.0.0:51820" or "127.0.0.1:0") forwarding to targetAddr
// (host:port). Forwarding runs in background goroutines until Close.
func ListenAndForward(listenAddr, targetAddr string) (*Relay, error) {
	ta, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("dvpn: resolve target address: %w", err)
	}
	conn, err := listenRelay(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("dvpn: listen %s: %w", listenAddr, err)
	}
	r := &Relay{
		conn:     conn,
		target:   ta,
		sessions: make(map[string]*relaySession),
	}
	go r.serve()
	return r, nil
}

// Addr returns the relay's listen address (useful with port 0).
func (r *Relay) Addr() net.Addr {
	return r.conn.LocalAddr()
}

// Stats returns the number of datagrams forwarded in each direction.
func (r *Relay) Stats() (toTarget, toClient uint64) {
	return atomic.LoadUint64(&r.forwardedToTarget),
		atomic.LoadUint64(&r.forwardedToClient)
}

// Close stops the relay and closes all per-client session sockets.
func (r *Relay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	for _, s := range r.sessions {
		s.upstream.Close()
		if s.downstream != nil {
			s.downstream.Close()
		}
	}
	r.sessions = make(map[string]*relaySession)
	r.mu.Unlock()
	return r.conn.Close()
}

func (r *Relay) serve() {
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			return // listener closed
		}
		s, err := r.sessionFor(clientAddr)
		if err != nil {
			continue
		}
		r.forwardToTarget(s, buf[:n])
	}
}

func (r *Relay) forwardToTarget(s *relaySession, pkt []byte) {
	if _, err := s.upstream.Write(pkt); err == nil {
		atomic.AddUint64(&r.forwardedToTarget, 1)
	}
}

// sessionFor returns (creating if needed) the session for a client,
// starting its reply-forwarding goroutines.
func (r *Relay) sessionFor(clientAddr *net.UDPAddr) (*relaySession, error) {
	key := clientAddr.String()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, fmt.Errorf("dvpn: relay closed")
	}
	if s, ok := r.sessions[key]; ok {
		return s, nil
	}
	upstream, err := net.DialUDP("udp", nil, r.target)
	if err != nil {
		return nil, err
	}
	s := &relaySession{upstream: upstream, clientAddr: clientAddr}
	// Best effort: a connected downstream socket sharing the listen
	// address. If unavailable (non-Linux, no SO_REUSEPORT), replies
	// fall back to WriteToUDP on the listen socket.
	if down, err := dialDownstream(r.conn.LocalAddr(), clientAddr); err == nil {
		s.downstream = down
	}
	r.sessions[key] = s
	go r.pumpReplies(s)
	if s.downstream != nil {
		// Once the downstream socket exists, the kernel delivers
		// this client's packets to it instead of the main listener.
		go r.pumpClient(s)
	}
	return s, nil
}

// pumpReplies forwards target replies back to the client.
func (r *Relay) pumpReplies(s *relaySession) {
	buf := make([]byte, 65535)
	for {
		n, err := s.upstream.Read(buf)
		if err != nil {
			return
		}
		var werr error
		if s.downstream != nil {
			_, werr = s.downstream.Write(buf[:n])
		} else {
			_, werr = r.conn.WriteToUDP(buf[:n], s.clientAddr)
		}
		if werr == nil {
			atomic.AddUint64(&r.forwardedToClient, 1)
		}
	}
}

// pumpClient forwards client packets arriving on the downstream
// socket to the target.
func (r *Relay) pumpClient(s *relaySession) {
	buf := make([]byte, 65535)
	for {
		n, err := s.downstream.Read(buf)
		if err != nil {
			return
		}
		r.forwardToTarget(s, buf[:n])
	}
}
