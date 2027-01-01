// SPDX-License-Identifier: MIT
package conn

import (
	"golang.org/x/sys/unix"
	"net"
)

// Method 2 sends 1510 bytes before IP and UDP headers.
func allowFragments(c *net.UDPConn) error {
	fd, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err = fd.Control(func(n uintptr) {
		sockErr = unix.SetsockoptInt(int(n), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT)
	}); err != nil {
		return err
	}
	return sockErr
}
