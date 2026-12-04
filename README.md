# moleproxy

[![Build status](https://github.com/miicat/moleproxy/actions/workflows/build.yml/badge.svg)](https://github.com/miicat/moleproxy/actions/workflows/build.yml)
[![ISC license](https://img.shields.io/badge/license-ISC-blue)](./LICENSE)

**moleproxy** is an unofficial fork of [Wireproxy](https://github.com/windtf/wireproxy) that adds post-quantum WireGuard key exchange for Mullvad VPN. It runs in userspace and exposes SOCKS5, HTTP CONNECT, and transparent TLS (SNI) proxies, plus TCP and UDP forwarding. You can route selected applications through WireGuard without creating a system network interface or requiring root for the tunnel.

moleproxy is an independent project with no affiliation with, endorsement from, or maintenance by Mullvad VPN AB.

## Build and install

Build with Go 1.26 or newer from a source checkout.

```bash
git clone https://github.com/miicat/moleproxy.git
cd moleproxy
make
./moleproxy --help
```

To install the command into your Go binary directory, run `go install ./cmd/moleproxy` from the checkout. The build uses a module replacement for Mullvad's CIRCL fork, which provides the Classic McEliece variant used by its relay protocol.

## Usage

```bash
moleproxy -c /path/to/moleproxy.conf
moleproxy -n -c /path/to/moleproxy.conf
```

Use `-n` to validate the configuration. Without `-c`, moleproxy looks for `/etc/moleproxy/moleproxy.conf` and then `$HOME/.config/moleproxy.conf`. It also checks the previous Wireproxy defaults, `/etc/wireproxy/wireproxy.conf` and `$HOME/.config/wireproxy.conf`, after the new paths. Existing Wireproxy configuration files can also be passed directly with `-c`.

For standard WireGuard, set `QuantumResistance = false` in `[Interface]`. If you use `WGConfig`, set it in the referenced WireGuard file.

See the [systemd guide](systemd/README.md), [FreeBSD rc.d guide](rc.d/README.md), and [Firefox and macOS startup guide](UseWithVPN.md).

### Docker

Build the image from the same checkout. Replace `/path/to/config` with the directory containing `moleproxy.conf`. The process in the container needs read access to that file and any files it references.

```bash
docker build -t moleproxy .
docker run --rm -p 127.0.0.1:25344:25344 \
  -v "/path/to/config:/etc/moleproxy:ro" moleproxy
```

For this example, set the container's `[Socks5]` section to `BindAddress = 0.0.0.0:25344` so Docker can forward the published port. Use container paths for referenced files, or place the WireGuard file alongside `moleproxy.conf` and specify its filename with `WGConfig`.

## Mullvad post-quantum tunnels

Mullvad post-quantum negotiation is enabled by default. Leave `QuantumResistance` unset in `[Interface]` to use the default.

Download a Mullvad WireGuard configuration for a relay and save it as `mullvad.conf` next to `moleproxy.conf`. The WireGuard configuration needs exactly one `[Peer]` with an `Endpoint` and at least one IPv4 `Address` in `[Interface]`. Put the following in `moleproxy.conf` and run `moleproxy -c moleproxy.conf`.

```ini
WGConfig = mullvad.conf

[Socks5]
BindAddress = 127.0.0.1:25344
```

Post-quantum mode uses a temporary WireGuard tunnel to reach Mullvad's registration service and negotiates a preshared key using Classic McEliece 460896f Round 3 and ML-KEM-1024. The proxy listeners start after a handshake with the new ephemeral WireGuard key and negotiated preshared key. If handshakes stop for about three minutes, moleproxy takes the data tunnel down and retries registration with fresh keys. The data tunnel requires post-quantum negotiation during both startup and recovery.

When `DNS` is omitted, post-quantum mode uses Mullvad's in-tunnel DNS at `10.64.0.1`. Explicit `TunnelDomains` rules still govern which destinations use the host network. See [Mullvad's WireGuard guide](https://mullvad.net/en/help/quantum-resistant-tunnels-with-wireguard) for background on relay support.

To build a macOS ARM64 executable that always requires Mullvad post-quantum negotiation, run the following from the source checkout. The linker setting also requires negotiation when the configuration sets `QuantumResistance = false`.

```bash
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o moleproxy \
  -ldflags '-s -w -X github.com/miicat/moleproxy.requireQuantumResistance=true' \
  ./cmd/moleproxy
```

## Sample configuration

This example uses standard WireGuard for a self-hosted peer.

```ini
# The [Interface] and [Peer] configurations follow the same semantics and meaning
# of a wg-quick configuration. To understand what these fields mean, please refer to:
# https://wiki.archlinux.org/title/WireGuard#Persistent_configuration
# https://www.wireguard.com/#simple-network-interface
[Interface]
Address = 10.200.200.2/32 # The subnet should be /32 and /128 for IPv4 and v6 respectively
# MTU = 1420 (optional)
PrivateKey = uCTIK+56CPyCvwJxmU5dBfuyJvPuSXAq1FzHdnIxe1Q=
# PrivateKey = $MY_WIREGUARD_PRIVATE_KEY # Alternatively, reference environment variables
DNS = 10.200.200.1
QuantumResistance = false

[Peer]
PublicKey = QP+A67Z2UBrMgvNIdHv8gPel5URWNLS4B3ZQ2hQIZlg=
# PresharedKey = UItQuvLsyh50ucXHfjF0bbR4IIpVBd74lwKc8uIPXXs= (optional)
Endpoint = my.ddns.example.com:51820
# PersistentKeepalive = 25 (optional)

# TCPClientTunnel is a tunnel listening on your machine,
# and it forwards any TCP traffic received to the specified target via wireguard.
# Flow:
# <an app on your LAN> --> localhost:25565 --(wireguard)--> play.cubecraft.net:25565
[TCPClientTunnel]
BindAddress = 127.0.0.1:25565
Target = play.cubecraft.net:25565

# TCPServerTunnel is a tunnel listening on wireguard,
# and it forwards any TCP traffic received to the specified target via local network.
# Flow:
# <an app on your wireguard network> --(wireguard)--> 172.16.31.2:3422 --> localhost:25545
[TCPServerTunnel]
ListenPort = 3422
Target = localhost:25545

# STDIOTunnel is a tunnel connecting the standard input and output of the moleproxy
# process to the specified TCP target via wireguard.
# This is especially useful to use moleproxy as a ProxyCommand parameter in openssh
# For example:
#    ssh -o ProxyCommand='moleproxy -c myconfig.conf' ssh.myserver.net
# Flow:
# Piped command -->(wireguard)--> ssh.myserver.net:22
[STDIOTunnel]
Target = ssh.myserver.net:22

# Socks5 creates a socks5 proxy on your LAN, and all traffic would be routed via wireguard.
[Socks5]
BindAddress = 127.0.0.1:25344

# Socks5 authentication parameters, specifying username and password enables
# proxy authentication.
#Username = ...
# Avoid using spaces in the password field
#Password = ...

# Domain whitelist routing (optional). When TunnelDomains is set, only connections
# whose destination host matches one of the patterns are routed through wireguard;
# every other connection is dialed directly over your normal network. When
# TunnelDomains is unset, all traffic is routed through wireguard (default).
# Each TunnelDomains line is a single, full Go regular expression (RE2). Repeat
# the key for multiple patterns; do NOT comma-separate (so quantifiers like {2,4}
# keep working). Matching is case-insensitive and a trailing dot is ignored.
#TunnelDomains = ^(.*\.)?example\.com$
#TunnelDomains = ^ipinfo\.io$
# Set LogDomains = true to log every connection's destination host and whether it
# was routed to the TUNNEL or DIRECT. Useful for discovering which domains your
# apps reach before writing TunnelDomains. Off by default.
#LogDomains = true

# http creates a http proxy on your LAN, and all traffic would be routed via wireguard.
[http]
BindAddress = 127.0.0.1:25345

# HTTP authentication parameters, specifying username and password enables
# proxy authentication.
#Username = ...
# Avoid using spaces in the password field
#Password = ...

# Specifying certificate and key enables HTTPS
#CertFile = ...
#KeyFile = ...

# TunnelDomains / LogDomains work here too (same semantics as [Socks5] above).
#TunnelDomains = ^(.*\.)?example\.com$
#LogDomains = true

# SNI creates a transparent TLS proxy on your LAN, and all traffic would be routed via wireguard,
# using Server Name Indication as routing destination.
[SNI]
BindAddress = 0.0.0.0:443

# TunnelDomains / LogDomains work here too, matched against the TLS SNI hostname.
#TunnelDomains = ^(.*\.)?example\.com$
#LogDomains = true
```

Alternatively, if you already have a wireguard config, you can import it in the
moleproxy config file like this:

```ini
WGConfig = <path to the wireguard config>

# Same semantics as above
[TCPClientTunnel]
...

[TCPServerTunnel]
...

[Socks5]
...
```

Standard WireGuard configurations can use multiple peers. Set `AllowedIPs` on each peer to tell moleproxy where to forward traffic.

```ini
[Interface]
Address = 10.254.254.40/32
PrivateKey = XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX=
QuantumResistance = false

[Peer]
Endpoint = 192.168.0.204:51820
PublicKey = YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY=
AllowedIPs = 10.254.254.100/32
PersistentKeepalive = 25

[Peer]
PublicKey = ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ=
AllowedIPs = 10.254.254.1/32, fdee:1337:c000:d00d::1/128
Endpoint = 172.16.0.185:44044
PersistentKeepalive = 25


[TCPServerTunnel]
ListenPort = 5000
Target = service-one.servicenet:5000

[TCPServerTunnel]
ListenPort = 5001
Target = service-two.servicenet:5001

[TCPServerTunnel]
ListenPort = 5080
Target = service-three.servicenet:80

[UDPProxyTunnel]
BindAddress = 127.0.0.1:53
Target = 1.1.1.1:53
InactivityTimeout = 30 # If its set to 0, it will never timeout

[Resolve]
# Set DNS Resovle Strategy
# `ipv4`: Prioritize A records.
# `ipv6`: Prioritize AAAA records       .
# `auto` (Default): If the WireGuard interface has IPv4 address only, it's equivalent to `ipv4`, otherwise it's equivalent to `ipv6`.
ResolveStrategy = auto 
```

You can also configure moleproxy to accept connections from peers:

```ini
[Interface]
ListenPort = 5400
QuantumResistance = false
...

[Peer]
PublicKey = YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY=
AllowedIPs = 10.254.254.100/32
# Note there is no Endpoint defined here.
```

## Health endpoint

moleproxy supports exposing a health endpoint for monitoring purposes.
The argument `--info/-i` specifies an address and port (e.g. `localhost:9080`), which exposes a HTTP server that provides health status metric of the server.

Currently two endpoints are implemented:

`/metrics`: Exposes information of the wireguard daemon, this provides the same information you would get with `wg show`. [This](https://www.wireguard.com/xplatform/#example-dialog) shows an example of what the response would look like.

`/readyz`: This responds with a json which shows the last time a pong is received from an IP specified with `CheckAlive`. When `CheckAlive` is set, a ping is sent out to addresses in `CheckAlive` per `CheckAliveInterval` seconds (defaults to 5) via wireguard. If a pong has not been received from one of the addresses within the last `CheckAliveInterval` seconds (+2 seconds for some leeway to account for latency), then it would respond with a 503, otherwise a 200.

For example:

```ini
[Interface]
PrivateKey = censored
Address = 10.2.0.2/32
DNS = 10.2.0.1
QuantumResistance = false
CheckAlive = 1.1.1.1, 3.3.3.3
CheckAliveInterval = 3

[Peer]
PublicKey = censored
AllowedIPs = 0.0.0.0/0
Endpoint = 149.34.244.174:51820

[Socks5]
BindAddress = 127.0.0.1:25344
```

`/readyz` would respond with

```text
< HTTP/1.1 503 Service Unavailable
< Date: Thu, 11 Apr 2024 00:54:59 GMT
< Content-Length: 35
< Content-Type: text/plain; charset=utf-8
<
{"1.1.1.1":1712796899,"3.3.3.3":0}
```

And for:

```ini
[Interface]
PrivateKey = censored
Address = 10.2.0.2/32
DNS = 10.2.0.1
QuantumResistance = false
CheckAlive = 1.1.1.1
```

`/readyz` would respond with

```text
< HTTP/1.1 200 OK
< Date: Thu, 11 Apr 2024 00:56:21 GMT
< Content-Length: 23
< Content-Type: text/plain; charset=utf-8
<
{"1.1.1.1":1712796979}
```

If nothing is set for `CheckAlive`, an empty JSON object with 200 will be the response.

The peer which the ICMP ping packet is routed to depends on the `AllowedIPs` set for each peers.

## License and attribution

moleproxy is based on Wireproxy and retains its [ISC license and copyright notice](LICENSE). See [third-party notices](NOTICE.txt) for the Mullvad protocol source and CIRCL license notices.
