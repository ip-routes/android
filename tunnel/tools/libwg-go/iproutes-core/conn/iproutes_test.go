// SPDX-License-Identifier: MIT
package conn

import (
	"bytes"
	"golang.zx2c4.com/wireguard/iproutes"
	"net/netip"
	"testing"
)

func TestIPRoutesSelection(t *testing.T) {
	for _, tc := range []struct {
		mode         int
		first, later iproutes.Method
	}{
		{0, iproutes.First, iproutes.Second}, {1, iproutes.First, iproutes.First}, {2, iproutes.Second, iproutes.Second},
	} {
		bind := NewIPRoutesBind(tc.mode)
		if bind.IPRoutesMethod() != tc.first {
			t.Fatal("wrong initial mode")
		}
		// Build the receive callback before switching, as Android does.
		message := []byte{1, 2, 3, 4, 5}
		receive := bind.receiveIPRoutes(func(bufs [][]byte, sizes []int, ends []Endpoint) (int, error) {
			data, err := tc.later.Encode(message)
			if err != nil {
				return 0, err
			}
			port, err := tc.later.WirePort(28121)
			if err != nil {
				return 0, err
			}
			if (tc.later == iproutes.First && port != 28122) || (tc.later == iproutes.Second && port != 28121) {
				t.Fatal("wrong public port")
			}
			ends[0] = &StdNetEndpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
			sizes[0] = copy(bufs[0], data)
			return 1, nil
		})
		bind.IPRoutesFallback()
		if bind.IPRoutesMethod() != tc.later {
			t.Fatal("unexpected fallback")
		}
		b := [][]byte{make([]byte, 1600)}
		sizes := make([]int, 1)
		ends := make([]Endpoint, 1)
		n, err := receive(b, sizes, ends)
		if err != nil || n != 1 || !bytes.Equal(b[0][:sizes[0]], message) || ends[0].DstToString() != "127.0.0.1:28121" {
			t.Fatal("bad response or profile port")
		}
	}
}
