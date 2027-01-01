//go:build !linux

// SPDX-License-Identifier: MIT
package conn

import "net"

func allowFragments(c *net.UDPConn) error { return nil }
