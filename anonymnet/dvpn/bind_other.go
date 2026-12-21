//go:build !linux
// +build !linux

package dvpn

import (
	"errors"
	"net"
)

// Non-Linux plainBind: plain listen sockets, and no connected
// downstream sockets (Send falls back to WriteToUDPAddrPort).
// The default wireguard-go bind is expected to work there anyway;
// plainBind is only a fallback for blocked batch syscalls.

func listenUDPReuse(network, addr string) (*net.UDPConn, error) {
	la, err := net.ResolveUDPAddr(network, addr)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP(network, la)
}

func dialUDPReuse(network string, local, dst *net.UDPAddr) (net.Conn, error) {
	return nil, errors.New("dvpn: connected downstream socket only implemented on Linux")
}
