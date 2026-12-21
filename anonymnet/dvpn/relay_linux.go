//go:build linux
// +build linux

package dvpn

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// On Linux the relay uses SO_REUSEPORT so each client session can
// have a downstream socket connected to the client while sharing
// the relay's listen address; replies then originate from the
// listen address using connected-socket sends.

func reuseControl(network, address string, c syscall.RawConn) error {
	var err error
	_ = c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		if err == nil {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}
	})
	return err
}

func listenRelay(addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: reuseControl}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		// Fall back to a plain listen; replies will use WriteToUDP.
		la, rerr := net.ResolveUDPAddr("udp", addr)
		if rerr != nil {
			return nil, err
		}
		return net.ListenUDP("udp", la)
	}
	return pc.(*net.UDPConn), nil
}

func dialDownstream(listenAddr net.Addr, clientAddr *net.UDPAddr) (net.Conn, error) {
	d := net.Dialer{LocalAddr: listenAddr, Control: reuseControl}
	return d.Dial("udp", clientAddr.String())
}
