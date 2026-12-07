# Go Implementation of [WireGuard](https://www.wireguard.com/), with CLAT

This is a fork of [wireguard-go](https://git.zx2c4.com/wireguard-go) that adds CLAT, the
client side of [464XLAT](https://www.rfc-editor.org/rfc/rfc6877). With it, a tunnel that
has only IPv6 on the server can still carry IPv4 traffic from the client.

## Why

On an IPv6-only tunnel, a server with NAT64 (for example
[Jool](https://nicmx.github.io/Jool/)) lets clients reach IPv4 hosts at `64:ff9b::/96`.
Names work through DNS64, but IPv4 addresses do not. CLAT gives the client an IPv4 address
and translates its IPv4 packets into IPv6 packets to the NAT64 prefix.

macOS has CLAT, but it does not use it on VPN tunnels: the CLAT is part of
IPConfiguration, which does not manage `utun` interfaces. This fork puts the CLAT inside
WireGuard.

## How it works

The CLAT wraps the tun device (package [`clat`](clat/clat.go)) and translates without
state ([RFC 7915](https://www.rfc-editor.org/rfc/rfc7915)):

- Out: IPv4 `192.0.0.2 -> 8.8.8.8` becomes IPv6 `<CLAT address> -> 64:ff9b::808:808`.
- In: IPv6 `64:ff9b::808:808 -> <CLAT address>` becomes IPv4 `8.8.8.8 -> 192.0.0.2`.
- Other IPv6 traffic does not change.

It translates TCP, UDP and ICMP echo (ping). It drops IPv4 fragments, IPv6 extension
headers and other ICMP messages, ICMP errors included.

## Configuration

The CLAT is on when `WG_CLAT_IPV6` is set:

| Variable         | Default          | Meaning                                                                 |
| ---------------- | ---------------- | ----------------------------------------------------------------------- |
| `WG_CLAT_IPV6`   | (none, CLAT off) | Source address of translated packets. Use an address only for the CLAT. |
| `WG_CLAT_IPV4`   | `192.0.0.2`      | IPv4 address of the tunnel interface.                                   |
| `WG_CLAT_PREFIX` | `64:ff9b::/96`   | NAT64 prefix of the server. Must be a /96.                              |

The server must:

- run NAT64 for the prefix,
- have the CLAT address in this peer's `AllowedIPs`, for example
  `AllowedIPs = fd42:42:42::2/128, fd42:42:42::102/128`.

## Build

```
nix build github:WINSDK/wireguard-go
```

Or with Go: `go build -o wireguard-go .`

## Use with wg-quick on macOS

Client configuration (`careful-full.conf`):

```
[Interface]
PrivateKey = ...
Address = fd42:42:42::2/128, 192.0.0.2/32
DNS = fd42:42:42::1
# Translated packets are 20 bytes larger. 1400 keeps them inside the tunnel MTU.
MTU = 1400

[Peer]
PublicKey = ...
AllowedIPs = ::/0, 0.0.0.0/0
Endpoint = example.org:51820
```

Start it:

```
sudo WG_CLAT_IPV6=fd42:42:42::102 \
  WG_QUICK_USERSPACE_IMPLEMENTATION="$(nix build --print-out-paths github:WINSDK/wireguard-go)/bin/wireguard-go" \
  wg-quick up ./careful-full.conf
```

`wg-quick` is in `wireguard-tools` (`nix shell nixpkgs#wireguard-tools`).

______________________________________________________________________

The rest of this file is the upstream README.

## Usage

Most Linux kernel WireGuard users are used to adding an interface with
`ip link add wg0 type wireguard`. With wireguard-go, instead simply run:

```
$ wireguard-go wg0
```

This will create an interface and fork into the background. To remove the interface, use
the usual `ip link del wg0`, or if your system does not support removing interfaces
directly, you may instead remove the control socket via
`rm -f /var/run/wireguard/wg0.sock`, which will result in wireguard-go shutting down.

To run wireguard-go without forking to the background, pass `-f` or `--foreground`:

```
$ wireguard-go -f wg0
```

When an interface is running, you may use
[`wg(8)`](https://git.zx2c4.com/wireguard-tools/about/src/man/wg.8) to configure it, as
well as the usual `ip(8)` and `ifconfig(8)` commands.

To run with more logging you may set the environment variable `LOG_LEVEL=debug`.

## Platforms

### Linux

This will run on Linux; however you should instead use the kernel module, which is faster
and better integrated into the OS. See the
[installation page](https://www.wireguard.com/install/) for instructions.

### macOS

This runs on macOS using the utun driver. It does not yet support sticky sockets, and
won't support fwmarks because of Darwin limitations. Since the utun driver cannot have
arbitrary interface names, you must either use `utun[0-9]+` for an explicit interface name
or `utun` to have the kernel select one for you. If you choose `utun` as the interface
name, and the environment variable `WG_TUN_NAME_FILE` is defined, then the actual name of
the interface chosen by the kernel is written to the file specified by that variable.

### Windows

This runs on Windows, but you should instead use it from the more
[fully featured Windows app](https://git.zx2c4.com/wireguard-windows/about/), which uses
this as a module.

### FreeBSD

This will run on FreeBSD. It does not yet support sticky sockets. Fwmark is mapped to
`SO_USER_COOKIE`.

### OpenBSD

This will run on OpenBSD. It does not yet support sticky sockets. Fwmark is mapped to
`SO_RTABLE`. Since the tun driver cannot have arbitrary interface names, you must either
use `tun[0-9]+` for an explicit interface name or `tun` to have the program select one for
you. If you choose `tun` as the interface name, and the environment variable
`WG_TUN_NAME_FILE` is defined, then the actual name of the interface chosen by the kernel
is written to the file specified by that variable.

## Building

This requires an installation of the latest version of [Go](https://go.dev/).

```
$ git clone https://git.zx2c4.com/wireguard-go
$ cd wireguard-go
$ make
```

## License

```
Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
