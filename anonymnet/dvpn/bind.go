package dvpn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
	"golang.zx2c4.com/wireguard/conn"
)

// newBind returns the UDP bind for a tunnel device: wireguard-go's
// default bind (conn.NewDefaultBind) where it works, and a plain
// connected-socket UDP bind where it does not.
//
// Why: on Linux the default bind sends and receives exclusively
// through sendmmsg/recvmmsg (WriteBatch/ReadBatch) with no
// fallback. In restricted sandboxes those syscalls — and even
// plain sendto on an unconnected socket — are blocked with EPERM,
// while connected-socket sends work; that silently makes every
// handshake fail with the default bind. Probing once and falling
// back keeps the tunnel working in such environments at some
// throughput cost (batch size 1, no UDP GSO/GRO); on a normal host
// the default bind is used.
func newBind() conn.Bind {
	if defaultBindWorks() {
		return conn.NewDefaultBind()
	}
	return &plainBind{}
}

var (
	bindProbeOnce sync.Once
	bindProbeOK   bool
)

func defaultBindWorks() bool {
	bindProbeOnce.Do(func() {
		bindProbeOK = probeBatchUDP()
	})
	return bindProbeOK
}

// probeBatchUDP reports whether batched UDP write+read (sendmmsg /
// recvmmsg on Linux) succeed, using one byte to a throwaway
// loopback socket of our own. Off Linux the default bind does not
// use those syscalls, so it is assumed to work.
func probeBatchUDP() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
	batch := ipv4.NewPacketConn(pc)
	msgs := []ipv4.Message{{
		Buffers: [][]byte{{0}},
		Addr:    pc.LocalAddr(),
	}}
	if _, err := batch.WriteBatch(msgs, 0); err != nil {
		return false
	}
	msgs[0].Buffers[0] = make([]byte, 1)
	_, err = batch.ReadBatch(msgs, 0)
	return err == nil
}

// plainBind is a conn.Bind over ordinary UDP sockets, one packet
// at a time, with no sendmmsg/recvmmsg and no GSO/GRO.
//
// Sends go through a per-peer CONNECTED UDP socket sharing the
// listen address (SO_REUSEPORT on Linux, the same mechanism the
// Relay uses), so they use connected-socket sends and replies
// originate from the listen port. Where connected downstream
// sockets are unavailable (non-Linux), sends fall back to
// WriteToUDPAddrPort on the listen socket. Received packets from
// the listen sockets and all session sockets are merged into one
// queue drained by the single ReceiveFunc.
type plainBind struct {
	mu       sync.Mutex
	ipv4     *net.UDPConn
	ipv6     *net.UDPConn
	sessions map[string]net.Conn // dst AddrPort -> connected socket
	packets  chan plainPacket
	done     chan struct{}
	closed   bool
}

type plainPacket struct {
	data []byte
	ep   *plainEndpoint
}

var _ conn.Bind = (*plainBind)(nil)

func (b *plainBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ipv4 != nil || b.ipv6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	v4, err := listenUDPReuse("udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return nil, 0, fmt.Errorf("dvpn: listen udp4 port %d: %w", port, err)
	}
	actualPort := uint16(v4.LocalAddr().(*net.UDPAddr).Port)
	b.ipv4 = v4
	b.sessions = make(map[string]net.Conn)
	b.packets = make(chan plainPacket, 1024)
	b.done = make(chan struct{})
	b.closed = false
	go b.pump(v4)

	// IPv6 on the same port is best-effort: hosts without IPv6
	// still get a working IPv4 tunnel.
	if v6, err := listenUDPReuse("udp6", fmt.Sprintf("[::]:%d", actualPort)); err == nil {
		b.ipv6 = v6
		go b.pump(v6)
	}

	packets, done := b.packets, b.done
	receive := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case pkt := <-packets:
			sizes[0] = copy(bufs[0], pkt.data)
			eps[0] = pkt.ep
			return 1, nil
		case <-done:
			return 0, net.ErrClosed
		}
	}
	return []conn.ReceiveFunc{receive}, actualPort, nil
}

// pump forwards packets arriving on c into the merged queue,
// dropping when the queue is full (UDP semantics; WireGuard
// retransmits handshakes and the data plane tolerates loss).
func (b *plainBind) pump(c net.Conn) {
	udp, isUDP := c.(*net.UDPConn)
	buf := make([]byte, 65535)
	for {
		var (
			n        int
			addrPort netip.AddrPort
			err      error
		)
		if isUDP {
			n, addrPort, err = udp.ReadFromUDPAddrPort(buf)
		} else {
			var addr net.Addr
			n, err = c.Read(buf)
			if err == nil {
				addr = c.RemoteAddr()
				if ua, ok := addr.(*net.UDPAddr); ok {
					addrPort = ua.AddrPort()
				}
			}
		}
		if err != nil {
			return // socket closed
		}
		pkt := plainPacket{
			data: append([]byte(nil), buf[:n]...),
			ep: &plainEndpoint{dst: netip.AddrPortFrom(
				addrPort.Addr().Unmap(), addrPort.Port())},
		}
		b.mu.Lock()
		packets, done := b.packets, b.done
		b.mu.Unlock()
		select {
		case packets <- pkt:
		case <-done:
			return
		default: // queue full: drop
		}
	}
}

func (b *plainBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.done != nil {
		close(b.done)
	}
	var err error
	for _, c := range []*net.UDPConn{b.ipv4, b.ipv6} {
		if c != nil {
			if cerr := c.Close(); err == nil {
				err = cerr
			}
		}
	}
	b.ipv4, b.ipv6 = nil, nil
	for _, s := range b.sessions {
		_ = s.Close()
	}
	b.sessions = nil
	return err
}

// SetMark is a no-op: SO_MARK needs privileges the userspace
// tunnel does not assume, and nothing here sets a fwmark.
func (b *plainBind) SetMark(mark uint32) error { return nil }

func (b *plainBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	pep, ok := ep.(*plainEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	key := pep.dst.String()

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return net.ErrClosed
	}
	if sess, ok := b.sessions[key]; ok {
		b.mu.Unlock()
		return writeAll(sess, bufs)
	}
	listen := b.ipv4
	if pep.dst.Addr().Is6() {
		listen = b.ipv6
	}
	b.mu.Unlock()
	if listen == nil {
		return errors.New("dvpn: no UDP socket for endpoint address family")
	}

	// Connected socket sharing the listen address, so the send is
	// a connected-socket send from the listen port.
	network := "udp4"
	if pep.dst.Addr().Is6() {
		network = "udp6"
	}
	sess, err := dialUDPReuse(network, listen.LocalAddr().(*net.UDPAddr), net.UDPAddrFromAddrPort(pep.dst))
	if err != nil {
		// No connected downstream sockets on this platform:
		// plain unconnected send from the listen socket.
		for _, buf := range bufs {
			if _, err := listen.WriteToUDPAddrPort(buf, pep.dst); err != nil {
				return err
			}
		}
		return nil
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = sess.Close()
		return net.ErrClosed
	}
	if existing, ok := b.sessions[key]; ok {
		b.mu.Unlock()
		_ = sess.Close()
		return writeAll(existing, bufs)
	}
	b.sessions[key] = sess
	b.mu.Unlock()
	go b.pump(sess)
	return writeAll(sess, bufs)
}

func writeAll(c net.Conn, bufs [][]byte) error {
	for _, buf := range bufs {
		if _, err := c.Write(buf); err != nil {
			return err
		}
	}
	return nil
}

func (b *plainBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ua, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		return nil, err
	}
	ap := ua.AddrPort()
	return &plainEndpoint{dst: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

func (b *plainBind) BatchSize() int { return 1 }

// plainEndpoint is a conn.Endpoint holding only the destination;
// the plain bind does not pin a source address.
type plainEndpoint struct {
	dst netip.AddrPort
}

var _ conn.Endpoint = (*plainEndpoint)(nil)

func (e *plainEndpoint) ClearSrc()           {}
func (e *plainEndpoint) SrcToString() string { return "" }
func (e *plainEndpoint) DstToString() string { return e.dst.String() }
func (e *plainEndpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *plainEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (e *plainEndpoint) DstToBytes() []byte {
	ip := e.dst.Addr().AsSlice()
	out := make([]byte, 0, len(ip)+2)
	out = append(out, ip...)
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], e.dst.Port())
	return append(out, port[:]...)
}
