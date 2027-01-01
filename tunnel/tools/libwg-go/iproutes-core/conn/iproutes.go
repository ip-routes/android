// SPDX-License-Identifier: MIT
package conn

import (
	"golang.zx2c4.com/wireguard/iproutes"
	"net/netip"
	"sync"
	"sync/atomic"
)

// Keep the concrete StdNetBind so Android can protect the sockets and Linux
// can continue using fwmarks and sticky routing. Only these clients opt in.
func NewIPRoutesBind(method int) *StdNetBind {
	if method < 0 || method > 2 {
		panic("invalid ip_routes method")
	}
	s := NewStdNetBind().(*StdNetBind)
	if method == 0 {
		s.iproutesAuto = &autoMode{started: make(chan struct{})}
		method = 1
	}
	s.iproutesMethod = uint8(method)
	return s
}

func (s *StdNetBind) sendIPRoutes(bufs [][]byte, endpoint Endpoint) error {
	ep, ok := endpoint.(*StdNetEndpoint)
	if !ok {
		return ErrWrongEndpointType
	}
	if a := s.iproutesAuto; a != nil {
		a.once.Do(func() { close(a.started) })
	}
	m := s.IPRoutesMethod()
	port, err := m.WirePort(ep.Port())
	if err != nil {
		return err
	}
	target := *ep
	target.AddrPort = netip.AddrPortFrom(ep.Addr(), port)
	batch := make([][]byte, len(bufs))
	for i, p := range bufs {
		batch[i], err = m.Encode(p)
		if err != nil {
			return err
		}
	}
	return s.sendDatagrams(batch, &target)
}

func (s *StdNetBind) receiveIPRoutes(read ReceiveFunc) ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []Endpoint) (int, error) {
		n, err := read(bufs, sizes, eps)
		if err != nil {
			return n, err
		}
		// A blocked read may straddle the switch to Method 2.
		m := s.IPRoutesMethod()
		for i := 0; i < n; i++ {
			if sizes[i] == 0 {
				continue
			}
			ep, ok := eps[i].(*StdNetEndpoint)
			payload := m.Decode(bufs[i][:sizes[i]])
			if !ok || payload == nil || m.ProfilePort(ep.Port()) == 0 {
				sizes[i] = 0
				eps[i] = nil
				continue
			}
			ep.AddrPort = netip.AddrPortFrom(ep.Addr(), m.ProfilePort(ep.Port()))
			sizes[i] = copy(bufs[i], payload)
		}
		return n, nil
	}
}

// The initial mode is immutable. A fallback only changes framing and the
// destination port. Both directions continue using the protected sockets.
type autoMode struct {
	once    sync.Once
	started chan struct{}
	second  atomic.Bool
}

func (s *StdNetBind) IPRoutesMethod() iproutes.Method {
	if a := s.iproutesAuto; a != nil && a.second.Load() {
		return iproutes.Second
	}
	return iproutes.Method(s.iproutesMethod)
}

func (s *StdNetBind) IPRoutesStarted() <-chan struct{} {
	if a := s.iproutesAuto; a != nil {
		return a.started
	}
	return nil
}

func (s *StdNetBind) IPRoutesFallback() {
	if a := s.iproutesAuto; a != nil {
		a.second.Store(true)
	}
}
