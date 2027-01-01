// SPDX-License-Identifier: MIT
package device

import (
	"golang.zx2c4.com/wireguard/conn"
	"time"
)

// MonitorIPRoutes runs once per automatic Android tunnel. The server issues
// single-peer profiles. Do not change method for a group of unrelated peers.
func (d *Device) MonitorIPRoutes(b *conn.StdNetBind, window time.Duration) {
	started := b.IPRoutesStarted()
	if started == nil {
		return
	}
	select {
	case <-d.Wait():
		return
	case <-started:
	}
	timer := time.NewTimer(window)
	defer timer.Stop()
	select {
	case <-d.Wait():
		return
	case <-timer.C:
	}
	d.peers.RLock()
	defer d.peers.RUnlock()
	if !d.isUp() || len(d.peers.keyMap) != 1 {
		return
	}
	for _, peer := range d.peers.keyMap {
		if peer.lastHandshakeNano.Load() != 0 {
			return
		}
	}
	b.IPRoutesFallback()
	d.log.Verbosef("ip_routes: no initial handshake, trying Method 2")
}
