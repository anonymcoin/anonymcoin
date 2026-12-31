//go:build linux
// +build linux

package dvpn

import (
	"context"
	"net"
)

// Linux plainBind sockets use SO_REUSEPORT (reuseControl, shared
// with the Relay) so a per-peer connected socket can share the
// listen address. Networks are explicit udp4/udp6: an unspecified
// "udp" listen on 0.0.0.0 becomes a dual-stack [::] socket, and a
// following "udp" dial can leave over IPv6 even for an IPv4 peer.

func listenUDPReuse(network, addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: reuseControl}
	pc, err := lc.ListenPacket(context.Background(), network, addr)
	if err != nil {
		la, rerr := net.ResolveUDPAddr(network, addr)
		if rerr != nil {
			return nil, err
		}
		return net.ListenUDP(network, la)
	}
	return pc.(*net.UDPConn), nil
}

func dialUDPReuse(network string, local, dst *net.UDPAddr) (net.Conn, error) {
	d := net.Dialer{LocalAddr: local, Control: reuseControl}
	return d.Dial(network, dst.String())
}
