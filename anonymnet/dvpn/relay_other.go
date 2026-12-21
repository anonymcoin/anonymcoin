//go:build !linux
// +build !linux

package dvpn

import (
	"errors"
	"net"
)

// Non-Linux platforms use a plain listen socket and WriteToUDP for
// replies (see Relay.pumpReplies).

func listenRelay(addr string) (*net.UDPConn, error) {
	la, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP("udp", la)
}

func dialDownstream(listenAddr net.Addr, clientAddr *net.UDPAddr) (net.Conn, error) {
	return nil, errors.New("dvpn: connected downstream socket only implemented on Linux")
}
