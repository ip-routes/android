// SPDX-License-Identifier: MIT
// Package iproutes frames opaque WireGuard UDP datagrams for the v15 relay.
// A valid frame is never proof of identity. WireGuard authenticates the payload.
package iproutes

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
)

type Method uint8

const (
	First      Method = 1
	Second     Method = 2
	maxPayload        = 1504
)

var ErrFrame = errors.New("ip_routes: invalid UDP format or size")

func (m Method) WirePort(base uint16) (uint16, error) {
	if base == 0 || base == 65535 {
		return 0, ErrFrame
	}
	switch m {
	case First:
		return base + 1, nil
	case Second:
		return base, nil
	}
	return 0, ErrFrame
}

func (m Method) ProfilePort(wire uint16) uint16 {
	if m == First && wire > 1 {
		return wire - 1
	}
	if m == Second && wire < 65535 {
		return wire
	}
	return 0
}

func (m Method) Encode(p []byte) ([]byte, error) {
	if len(p) < 4 || len(p) > maxPayload {
		return nil, ErrFrame
	}
	switch m {
	case First:
		f := make([]byte, len(p)+20)
		if _, err := rand.Read(f[:20]); err != nil {
			return nil, err
		}
		copy(f[len(f)-10:], f[10:20])
		f[0] = 0x20 | (f[0] & 31)
		copy(f[10:], p)
		return f, nil
	case Second:
		f := make([]byte, 1510)
		binary.BigEndian.PutUint16(f[3:5], uint16(len(p)))
		copy(f[6:], p)
		return f, nil
	}
	return nil, ErrFrame
}

// Decode returns a view into f. A malformed datagram is discarded.
func (m Method) Decode(f []byte) []byte {
	switch m {
	case First:
		if len(f) < 24 || len(f) > maxPayload+20 || f[0]&0xe0 != 0x20 {
			return nil
		}
		return f[10 : len(f)-10]
	case Second:
		if len(f) != 1510 {
			return nil
		}
		n := int(binary.BigEndian.Uint16(f[3:5]))
		if n < 4 || n > maxPayload {
			return nil
		}
		return f[6 : 6+n]
	}
	return nil
}
