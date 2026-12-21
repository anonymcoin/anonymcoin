# anonymnet

Lightweight anonymity/privacy integration packages for Anonymcoin.
Each package states plainly what it does and does not do; none of
them pretend to embed a full anonymity network.

| Package | What it really is | What it is NOT |
|---|---|---|
| `socks5` | Minimal SOCKS5 client dialer (RFC 1928 CONNECT, RFC 1929 user/pass). | No BIND, no UDP ASSOCIATE, no GSS-API, no server. |
| `tor` | Dials through a local Tor daemon's SOCKS5 proxy (default `127.0.0.1:9050`); availability probe; `.onion` detection; user/pass stream isolation. | Does **not** embed Tor. Requires an external Tor daemon; without one, dials fail (no direct-connection fallback). Probe only proves a SOCKS5 proxy answers, not that Tor bootstrapped. |
| `i2p` | Dials through a local I2P router's SOCKS5 proxy (default `127.0.0.1:4447`); SAM bridge HELLO probe (default `127.0.0.1:7656`); `.i2p` detection. | Does **not** embed I2P. Requires an external router (Java I2P / i2pd). SAM support is the HELLO handshake only — no sessions/streams. |
| `dvpn` | **Real userspace WireGuard tunnel** (wireguard-go + gVisor netstack, vendored; Noise handshake + ChaCha20-Poly1305 transport, no root/TUN/host routes): `StartTunnel` from a parsed wg-quick config, `Dial`/`Listen` inside the tunnel. Plus X25519 key generation, config render/parse, matched pair generation, and a plain-UDP relay. | Carries only this process's traffic via Dial/Listen; no NAT/forwarding, no capture of other programs. The relay still forwards opaque datagrams and adds no confidentiality. |
| `transport` | Builds the daemon P2P dialer from `--tor/--i2p/--socks-proxy/--dvpn` flags: fail-closed SOCKS5 overlay and/or DVPN underlay, `.onion`/`.b32.i2p` passed unresolved to the proxy, tunnel listener for inbound DVPN peers. | Tor/I2P routers are external programs, not embedded. Tor+I2P together is an error. |
| `falcon512` | **Real Falcon-512** signatures (897 B public key, 1281 B secret key, 666 B padded signature) via Thomas Pornin's pure-Go implementation vendored in-tree at `falcon512/internal/fndsa` (public domain), called in original-Falcon mode. | Not FN-DSA-final (FIPS 206 pending), not externally interop-tested, not independently audited here, no compressed-format signatures. See `falcon512/STATUS.md`. |

## Dependencies

`golang.zx2c4.com/wireguard` v0.0.0-20231010133717-42ec952eadc2
(device + conn + tun/netstack) and `gvisor.dev/gvisor`
v0.0.0-20230927004350 are vendored for the DVPN tunnel; `go.mod`
targets Go 1.20. Everything builds offline with `-mod=vendor`.

## Verify

```
go build ./anonymnet/...
go vet ./anonymnet/...
go test ./anonymnet/...
```

Tests use in-process fakes (SOCKS5 server, SAM bridge, UDP echo);
no Tor daemon, I2P router, or network access is required. The
vendored fndsa upstream tests (including known-answer tests) take
~20 s.
