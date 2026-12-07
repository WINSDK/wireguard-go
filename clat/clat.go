/* SPDX-License-Identifier: MIT */

// Package clat is the client side of 464XLAT (RFC 6877): it wraps a tun.Device and translates
// IPv4 packets from the operating system into IPv6 packets towards a NAT64 prefix, and the
// replies back (RFC 7915, stateless). The tunnel then needs no IPv4 address on the server.
//
// Translated: TCP, UDP and ICMP echo. Dropped: IPv4 fragments, IPv6 extension headers and other
// ICMP types, ICMP errors included.
package clat

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	ipv4HeaderLen = 20
	ipv6HeaderLen = 40
	growth        = ipv6HeaderLen - ipv4HeaderLen

	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

type Config struct {
	IPv4   netip.Addr   // address the OS uses on the tunnel, normally 192.0.0.2
	IPv6   netip.Addr   // source of translated packets; the server must route it to this peer
	Prefix netip.Prefix // NAT64 prefix, must be a /96
}

type Device struct {
	tun.Device
	v4     [4]byte
	v6     [16]byte
	prefix [12]byte
}

func Wrap(dev tun.Device, cfg Config) (*Device, error) {
	if !cfg.IPv4.Is4() || !cfg.IPv6.Is6() || !cfg.Prefix.Addr().Is6() || cfg.Prefix.Bits() != 96 {
		return nil, errors.New("clat: need an IPv4 address, an IPv6 address and an IPv6 /96 prefix")
	}
	d := &Device{Device: dev, v4: cfg.IPv4.As4(), v6: cfg.IPv6.As16()}
	p := cfg.Prefix.Masked().Addr().As16()
	copy(d.prefix[:], p[:12])
	return d, nil
}

// Read gets packets from the OS. IPv4 packets become IPv6; untranslatable ones get size 0,
// which the device skips.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.Device.Read(bufs, sizes, offset)
	for i := 0; i < n; i++ {
		if sizes[i] > 0 && bufs[i][offset]>>4 == 4 {
			sizes[i] = d.toIPv6(bufs[i][offset:], sizes[i])
		}
	}
	return n, err
}

// Write sends packets to the OS. IPv6 packets from the NAT64 prefix to the CLAT address become
// IPv4; untranslatable ones are dropped.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	out := make([][]byte, 0, len(bufs))
	for _, buf := range bufs {
		pkt := buf[offset:]
		if !d.isForCLAT(pkt) {
			out = append(out, buf)
			continue
		}
		if d.toIPv4(pkt) {
			// The IPv4 packet now starts growth bytes later; move the slice instead of the data.
			out = append(out, buf[growth:])
		}
	}
	if len(out) == 0 {
		return len(bufs), nil
	}
	_, err := d.Device.Write(out, offset)
	return len(bufs), err
}

func (d *Device) isForCLAT(pkt []byte) bool {
	return len(pkt) >= ipv6HeaderLen && pkt[0]>>4 == 6 &&
		[16]byte(pkt[24:40]) == d.v6 && [12]byte(pkt[8:20]) == d.prefix
}

// toIPv6 translates the IPv4 packet at the start of buf in place and returns its new size, or 0
// to drop it. buf must have growth bytes of room after the packet.
func (d *Device) toIPv6(buf []byte, size int) int {
	if size < ipv4HeaderLen {
		return 0
	}
	ihl := int(buf[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(buf[2:4]))
	fragment := binary.BigEndian.Uint16(buf[6:8]) & 0x3fff // MF flag and offset
	if ihl < ipv4HeaderLen || total < ihl || total > size || fragment != 0 ||
		[4]byte(buf[12:16]) != d.v4 || len(buf) < total+growth {
		return 0
	}
	tos, ttl, proto := buf[1], buf[8], buf[9]
	var dst [4]byte
	copy(dst[:], buf[16:20])

	payloadLen := total - ihl
	copy(buf[ipv6HeaderLen:], buf[ihl:total])
	payload := buf[ipv6HeaderLen : ipv6HeaderLen+payloadLen]

	nextHeader := proto
	switch proto {
	case protoTCP, protoUDP:
	case protoICMP:
		if !echoToV6(payload) {
			return 0
		}
		nextHeader = protoICMPv6
	default:
		return 0
	}

	h := buf[:ipv6HeaderLen]
	h[0] = 0x60 | tos>>4
	h[1] = tos << 4
	h[2], h[3] = 0, 0
	binary.BigEndian.PutUint16(h[4:6], uint16(payloadLen))
	h[6] = nextHeader
	h[7] = ttl
	copy(h[8:24], d.v6[:])
	copy(h[24:36], d.prefix[:])
	copy(h[36:40], dst[:])

	if !setChecksum(nextHeader, payload, pseudoHeaderV6(h[8:24], h[24:40], nextHeader, payloadLen)) {
		return 0
	}
	return ipv6HeaderLen + payloadLen
}

// toIPv4 translates the IPv6 packet at the start of pkt in place. The IPv4 packet starts at
// pkt[growth:]. It returns false to drop the packet.
func (d *Device) toIPv4(pkt []byte) bool {
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if len(pkt) < ipv6HeaderLen+payloadLen {
		return false
	}
	nextHeader, hopLimit := pkt[6], pkt[7]
	tos := pkt[0]<<4 | pkt[1]>>4
	payload := pkt[ipv6HeaderLen : ipv6HeaderLen+payloadLen]

	proto := nextHeader
	switch nextHeader {
	case protoTCP, protoUDP:
	case protoICMPv6:
		if !echoToV4(payload) {
			return false
		}
		proto = protoICMP
	default:
		return false
	}

	var src [4]byte
	copy(src[:], pkt[20:24])
	h := pkt[growth:ipv6HeaderLen]
	h[0] = 0x45
	h[1] = tos
	binary.BigEndian.PutUint16(h[2:4], uint16(ipv4HeaderLen+payloadLen))
	h[4], h[5] = 0, 0    // identification
	h[6], h[7] = 0x40, 0 // don't fragment
	h[8] = hopLimit
	h[9] = proto
	h[10], h[11] = 0, 0
	copy(h[12:16], src[:])
	copy(h[16:20], d.v4[:])
	binary.BigEndian.PutUint16(h[10:12], ^fold(sum(h, 0)))

	return setChecksum(proto, payload, pseudoHeaderV4(h[12:16], h[16:20], proto, payloadLen))
}

// echoToV6 and echoToV4 map ICMP echo request/reply types (RFC 7915 section 4.2 and 5.2).
func echoToV6(icmp []byte) bool {
	if len(icmp) < 8 {
		return false
	}
	switch icmp[0] {
	case 8:
		icmp[0] = 128
	case 0:
		icmp[0] = 129
	default:
		return false
	}
	return true
}

func echoToV4(icmp []byte) bool {
	if len(icmp) < 8 {
		return false
	}
	switch icmp[0] {
	case 128:
		icmp[0] = 8
	case 129:
		icmp[0] = 0
	default:
		return false
	}
	return true
}

// setChecksum recomputes the transport checksum. ICMPv4 has no pseudo-header.
func setChecksum(proto byte, payload []byte, pseudo uint32) bool {
	var field int
	switch proto {
	case protoTCP:
		field = 16
	case protoUDP:
		field = 6
	case protoICMP:
		field, pseudo = 2, 0
	case protoICMPv6:
		field = 2
	default:
		return false
	}
	if len(payload) < field+2 {
		return false
	}
	payload[field], payload[field+1] = 0, 0
	c := ^fold(sum(payload, pseudo))
	if c == 0 && proto == protoUDP {
		c = 0xffff // 0 means "no checksum" in UDP
	}
	binary.BigEndian.PutUint16(payload[field:field+2], c)
	return true
}

func pseudoHeaderV4(src, dst []byte, proto byte, length int) uint32 {
	return sum(src, sum(dst, uint32(proto)+uint32(length)))
}

func pseudoHeaderV6(src, dst []byte, nextHeader byte, length int) uint32 {
	return sum(src, sum(dst, uint32(nextHeader)+uint32(length)))
}

func sum(b []byte, s uint32) uint32 {
	for len(b) >= 2 {
		s += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}
