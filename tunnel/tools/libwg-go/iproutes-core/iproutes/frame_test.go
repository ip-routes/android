package iproutes

import (
	"bytes"
	"testing"
)

func TestRoundtrip(t *testing.T) {
	for _, m := range []Method{First, Second} {
		for _, n := range []int{32, 64, 92, 148, 1312, 1504} {
			p := bytes.Repeat([]byte{0x55}, n)
			f, e := m.Encode(p)
			if e != nil || !bytes.Equal(m.Decode(f), p) {
				t.Fatal(m, n)
			}
		}
		for _, n := range []int{0, 1, 3, 1505, 65535} {
			if _, e := m.Encode(make([]byte, n)); e == nil {
				t.Fatal(m, n)
			}
		}
		for _, base := range []uint16{1024, 28121, 65534} {
			w, e := m.WirePort(base)
			if e != nil || m.ProfilePort(w) != base {
				t.Fatal(m, base)
			}
		}
		for _, base := range []uint16{0, 65535} {
			if _, e := m.WirePort(base); e == nil {
				t.Fatal(base)
			}
		}
	}
	bad := make([]byte, 1510)
	bad[3], bad[4] = 255, 255
	if Second.Decode(bad) != nil || First.Decode(make([]byte, 24)) != nil {
		t.Fatal("invalid datagram")
	}
}
