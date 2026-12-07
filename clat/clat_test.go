/* SPDX-License-Identifier: MIT */

package clat

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"

	"golang.zx2c4.com/wireguard/tun"
)

var cfg = Config{
	IPv4:   netip.MustParseAddr("192.0.0.2"),
	IPv6:   netip.MustParseAddr("fd42:42:42::102"),
	Prefix: netip.MustParsePrefix("64:ff9b::/96"),
}

const remote = "8.8.8.8"

func newDevice(t *testing.T, inner tun.Device) *Device {
	t.Helper()
	d, err := Wrap(inner, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// ipv4Packet builds a valid IPv4 packet from src to dst with the given transport payload.
func ipv4Packet(src, dst string, proto byte, payload []byte) []byte {
	p := make([]byte, ipv4HeaderLen+len(payload))
	p[0] = 0x45
	p[1] = 0x10
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[6] = 0x40
	p[8] = 64
	p[9] = proto
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[10:12], ^fold(sum(p[:ipv4HeaderLen], 0)))
	copy(p[ipv4HeaderLen:], payload)
	setChecksum(proto, p[ipv4HeaderLen:], pseudoHeaderV4(p[12:16], p[16:20], proto, len(payload)))
	return p
}

func udpPayload(data string) []byte {
	u := make([]byte, 8+len(data))
	binary.BigEndian.PutUint16(u[0:2], 50000)
	binary.BigEndian.PutUint16(u[2:4], 53)
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	copy(u[8:], data)
	return u
}

func tcpPayload() []byte {
	t := make([]byte, 20+4)
	binary.BigEndian.PutUint16(t[0:2], 50000)
	binary.BigEndian.PutUint16(t[2:4], 443)
	t[12] = 5 << 4
	t[13] = 0x02 // SYN
	copy(t[20:], "data")
	return t
}

func echoPayload(typ byte) []byte {
	e := make([]byte, 8+5)
	e[0] = typ
	binary.BigEndian.PutUint16(e[4:6], 0x1234)
	binary.BigEndian.PutUint16(e[6:8], 1)
	copy(e[8:], "hello")
	return e
}

func checksumValidV4(t *testing.T, p []byte) {
	t.Helper()
	if fold(sum(p[:ipv4HeaderLen], 0)) != 0xffff {
		t.Error("bad IPv4 header checksum")
	}
	proto, payload := p[9], p[ipv4HeaderLen:]
	pseudo := pseudoHeaderV4(p[12:16], p[16:20], proto, len(payload))
	if proto == protoICMP {
		pseudo = 0
	}
	if fold(sum(payload, pseudo)) != 0xffff {
		t.Errorf("bad IPv4 transport checksum for protocol %d", proto)
	}
}

func checksumValidV6(t *testing.T, p []byte) {
	t.Helper()
	payload := p[ipv6HeaderLen:]
	if fold(sum(payload, pseudoHeaderV6(p[8:24], p[24:40], p[6], len(payload)))) != 0xffff {
		t.Errorf("bad IPv6 transport checksum for next header %d", p[6])
	}
}

// translate runs toIPv6 on a copy of pkt in a buffer with room to grow.
func translate(t *testing.T, d *Device, pkt []byte) []byte {
	t.Helper()
	buf := make([]byte, len(pkt)+growth)
	copy(buf, pkt)
	n := d.toIPv6(buf, len(pkt))
	if n == 0 {
		t.Fatal("packet dropped")
	}
	return buf[:n]
}

func TestToIPv6(t *testing.T) {
	d := newDevice(t, nil)
	for _, tc := range []struct {
		name       string
		proto      byte
		payload    []byte
		nextHeader byte
	}{
		{"udp", protoUDP, udpPayload("query"), protoUDP},
		{"tcp", protoTCP, tcpPayload(), protoTCP},
		{"echo request", protoICMP, echoPayload(8), protoICMPv6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v6 := translate(t, d, ipv4Packet("192.0.0.2", remote, tc.proto, tc.payload))
			if v6[0]>>4 != 6 || v6[6] != tc.nextHeader || v6[7] != 64 {
				t.Fatalf("bad header: % x", v6[:8])
			}
			if got := netip.AddrFrom16([16]byte(v6[8:24])); got != cfg.IPv6 {
				t.Errorf("source: got %v", got)
			}
			if got := netip.AddrFrom16([16]byte(v6[24:40])); got != netip.MustParseAddr("64:ff9b::808:808") {
				t.Errorf("destination: got %v", got)
			}
			if tc.proto == protoICMP && v6[ipv6HeaderLen] != 128 {
				t.Errorf("ICMPv6 type: got %d", v6[ipv6HeaderLen])
			}
			checksumValidV6(t, v6)
		})
	}
}

func TestToIPv6Drops(t *testing.T) {
	d := newDevice(t, nil)
	frag := ipv4Packet("192.0.0.2", remote, protoUDP, udpPayload("x"))
	frag[6] = 0x20 // more fragments
	for name, pkt := range map[string][]byte{
		"other source": ipv4Packet("10.0.0.1", remote, protoUDP, udpPayload("x")),
		"fragment":     frag,
		"gre":          ipv4Packet("192.0.0.2", remote, 47, make([]byte, 8)),
		"icmp error":   ipv4Packet("192.0.0.2", remote, protoICMP, echoPayload(3)),
	} {
		buf := make([]byte, len(pkt)+growth)
		copy(buf, pkt)
		if n := d.toIPv6(buf, len(pkt)); n != 0 {
			t.Errorf("%s: not dropped", name)
		}
	}
}

// reply turns a translated IPv6 packet into the server's answer: swap addresses and, for echo,
// make it a reply. Checksums stay valid because a swap does not change the pseudo-header sum.
func reply(v6 []byte) []byte {
	r := bytes.Clone(v6)
	copy(r[8:24], v6[24:40])
	copy(r[24:40], v6[8:24])
	if r[6] == protoICMPv6 {
		r[ipv6HeaderLen] = 129
		setChecksum(protoICMPv6, r[ipv6HeaderLen:], pseudoHeaderV6(r[8:24], r[24:40], protoICMPv6, len(r)-ipv6HeaderLen))
	}
	return r
}

func TestRoundTrip(t *testing.T) {
	d := newDevice(t, nil)
	for name, proto := range map[string]byte{"udp": protoUDP, "tcp": protoTCP, "echo": protoICMP} {
		t.Run(name, func(t *testing.T) {
			var payload []byte
			switch proto {
			case protoUDP:
				payload = udpPayload("query")
			case protoTCP:
				payload = tcpPayload()
			default:
				payload = echoPayload(8)
			}
			orig := ipv4Packet("192.0.0.2", remote, proto, payload)
			r := reply(translate(t, d, orig))
			if !d.isForCLAT(r) {
				t.Fatal("reply not recognised as CLAT traffic")
			}
			if !d.toIPv4(r) {
				t.Fatal("reply dropped")
			}
			v4 := r[growth:]
			checksumValidV4(t, v4)
			if got := netip.AddrFrom4([4]byte(v4[12:16])); got != netip.MustParseAddr(remote) {
				t.Errorf("source: got %v", got)
			}
			if got := netip.AddrFrom4([4]byte(v4[16:20])); got != cfg.IPv4 {
				t.Errorf("destination: got %v", got)
			}
			if proto == protoICMP && v4[ipv4HeaderLen] != 0 {
				t.Errorf("ICMP type: got %d, want echo reply", v4[ipv4HeaderLen])
			}
			// The transport data must survive both translations.
			if proto != protoICMP && !bytes.Equal(v4[ipv4HeaderLen+8:], orig[ipv4HeaderLen+8:]) {
				t.Error("payload changed")
			}
		})
	}
}

// fakeTUN records what the CLAT hands to the OS and serves queued packets on Read.
type fakeTUN struct {
	tun.Device
	toRead  [][]byte
	written [][]byte
}

func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	for ; n < len(f.toRead) && n < len(bufs); n++ {
		sizes[n] = copy(bufs[n][offset:], f.toRead[n])
	}
	f.toRead = f.toRead[n:]
	return n, nil
}

func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		f.written = append(f.written, bytes.Clone(b[offset:]))
	}
	return len(bufs), nil
}

func (f *fakeTUN) File() *os.File { return nil }

func TestDevice(t *testing.T) {
	native := make([]byte, ipv6HeaderLen+8) // ordinary IPv6 traffic must pass untouched
	native[0] = 0x60
	native[6] = protoUDP
	gre := ipv4Packet("192.0.0.2", remote, 47, make([]byte, 8))
	udp := ipv4Packet("192.0.0.2", remote, protoUDP, udpPayload("query"))

	f := &fakeTUN{toRead: [][]byte{udp, native, gre}}
	d := newDevice(t, f)
	const offset = 16
	bufs := [][]byte{make([]byte, 1500), make([]byte, 1500), make([]byte, 1500)}
	sizes := make([]int, 3)
	n, err := d.Read(bufs, sizes, offset)
	if err != nil || n != 3 {
		t.Fatalf("read: n=%d err=%v", n, err)
	}
	if bufs[0][offset]>>4 != 6 || sizes[0] != len(udp)+growth {
		t.Errorf("udp not translated: size %d", sizes[0])
	}
	if !bytes.Equal(bufs[1][offset:offset+sizes[1]], native) {
		t.Error("native IPv6 changed")
	}
	if sizes[2] != 0 {
		t.Error("gre not dropped")
	}

	// Write the reply plus the native packet, each at the device offset.
	in := [][]byte{
		append(make([]byte, offset), reply(bufs[0][offset:offset+sizes[0]])...),
		append(make([]byte, offset), native...),
	}
	if _, err := d.Write(in, offset); err != nil {
		t.Fatal(err)
	}
	if len(f.written) != 2 {
		t.Fatalf("wrote %d packets, want 2", len(f.written))
	}
	if f.written[0][0]>>4 != 4 || len(f.written[0]) != len(udp) {
		t.Errorf("reply not translated to IPv4: % x", f.written[0][:4])
	}
	checksumValidV4(t, f.written[0])
	if !bytes.Equal(f.written[1], native) {
		t.Error("native IPv6 changed on write")
	}
}
