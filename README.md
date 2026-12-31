# Anonymcoin (COIN)

**Anonymcoin** is a privacy-focused proof-of-work blockchain by **Iury Lee 2026**,
forked from the open-source [derosuite](https://github.com/deroproject/derosuite)
codebase (DERO Atlantis era). Original developers' credits and licenses are
preserved (see `LICENSE`, `license.txt`, `licenses/` and `README_DERO_ORIGINAL.md`).

> **Pre-launch software. Not audited. Do not use with real money.**
> This is a fresh, independent chain: it cannot connect to Dero nodes and
> Dero coins/addresses are not valid here.

## Chain parameters

| Parameter | Anonymcoin mainnet | Anonymcoin testnet |
|---|---|---|
| Ticker | COIN | COIN |
| Proof-of-work | AstroBWT only (CryptoNight removed) | AstroBWT only |
| Block time | 12 seconds | 12 seconds |
| Mining reward unlock (yellow -> green) | 10 blocks (~2 minutes) | 10 blocks (~2 minutes) |
| Transfer unlock (yellow -> green) | 3 blocks (~36 seconds) | 3 blocks (~36 seconds) |
| Total supply cap | 10,000,000 COIN | 10,000,000 COIN |
| Emission | Linear decay over 139,379,400 blocks (~53 years, cap reached by 2080 assuming 2027 launch) | same |
| Initial block reward | 0.143492722965 COIN, decaying linearly to 0 | same |
| Tail emission | None (fees only after cap) | None |
| P2P port | 31202 | 31303 |
| Daemon RPC port | 31206 | 31306 |
| Wallet RPC port | 31209 | 31309 |
| Network ID | `616e6f6e796d636f696e203230323601` | `...0202` |
| Address prefix | 0xa110c (integrated 0x8110c) | 0xa110d (integrated 0x8110d) |
| Genesis nonce | 20260214 | 20260215 |
| Genesis hash | `d11a9d63e5c21b357461b1c9eae1742b9119a90802b1655560833dfd3120eabd` | `385b579d60a0779f7ec041022c1b5a62b42a520a963af1de6a44c1a952e62867` |
| Bootstrap difficulty | 1200 (~100 H/s x 12) | 120 (~10 H/s x 12) |
| Minimum difficulty | 120 (~10 H/s x 12) | 12 (~1 H/s x 12) |
| Seed nodes | mechanism built in (`--seed-node`, `--seed-nodes-file`, see `SEEDS.md`); no public seeds yet — operator must supply servers | same |

Emission math is documented in `emission/emission.go` and verified by
`emission/emission_anonymcoin_test.go`.

## Binaries

- `cmd/anonymcoind` — daemon/node, with unified AstroBWT mining alongside the node
- `cmd/anonymcoin-miner` — standalone CLI AstroBWT miner
- `cmd/anonymcoin-wallet-cli` — command-line wallet
- `cmd/explorer` — personal block explorer

## Lightweight network/privacy packages (`anonymnet/`)

Tor, I2P and DVPN are wired into the daemon's actual P2P transport
(`anonymnet/transport`), not just library packages. All modes are
**fail-closed**: if the configured proxy/tunnel is unavailable, outbound
peer connections fail — there is never a silent direct fallback.

```sh
# Tor (external Tor daemon required, SOCKS5 default 127.0.0.1:9050)
./anonymcoind --tor
./anonymcoind --tor-only --seed-node=<peer>.onion:31202   # no inbound listener
./anonymcoind --tor-proxy=127.0.0.1:9150                  # Tor Browser daemon

# I2P (external I2P router required, SOCKS5 default 127.0.0.1:4447)
./anonymcoind --i2p
./anonymcoind --i2p-only --seed-node=<peer>.b32.i2p:31202 # no inbound listener

# DVPN: real userspace WireGuard tunnel (wireguard-go + gVisor netstack,
# no root/TUN) from a wg-quick config file; peers are dialed at tunnel IPs
# and the daemon also listens inside the tunnel on its tunnel IP.
./anonymcoind --dvpn-config=/path/to/dvpn.conf --seed-node=10.99.0.1:31202

# Combinations: DVPN underlay + Tor/I2P overlay is allowed (a non-loopback
# proxy is reached through the tunnel; a loopback proxy is your local
# Tor/I2P daemon). Tor+I2P together, or --socks-proxy with Tor/I2P, is a
# hard startup error. --dvpn without a config file is an error.
./anonymcoind --dvpn-config=/path/to/dvpn.conf --tor-only
```

Honest limits: Tor and I2P routers are **not embedded** — they are
external programs you run; embedding full Tor/I2P routers is out of
scope. `--tor-only`/`--i2p-only` nodes are outbound-only (no onion
service / I2P destination inbound yet). The DVPN tunnel carries this
daemon's peer traffic only; it does not capture other programs' traffic
or set host routes. See `anonymnet/README.md` for package details.

## Build

Requires Go 1.20+ (built/tested with Go 1.22):

```sh
go build ./...
go build -o anonymcoind ./cmd/anonymcoind
go build -o anonymcoin-miner ./cmd/anonymcoin-miner
go build -o anonymcoin-wallet-cli ./cmd/anonymcoin-wallet-cli
```

Dependencies are vendored (`vendor/`), so the build works offline with
`-mod=vendor` (the default when `vendor/` is present).

## Mining (unified node + mining, one command)

The daemon mines by itself: one command runs the node and mines to your
wallet address. No separate miner program is needed.

Mainnet:

```sh
./anonymcoind --mining-address=<your-anonymcoin-address> --mining-threads=2
```

Testnet:

```sh
./anonymcoind --testnet --mining-address=<your-anonymcoin-address> --mining-threads=2
```

`--mining-threads` is optional; without it the daemon uses the number of
CPUs minus 1 (minimum 1). Mining starts automatically with the daemon,
even with no peers connected yet (solo/bootstrap mode), and the log shows
the address, thread count, hashrate every 30 seconds, and every block
found. Inside the daemon prompt, `start_mining <address> [threads]` and
`stop_mining` start and stop mining without restarting the node.

Create your wallet first, in the same folder (the data directory is
relative to the current folder, so daemon and wallet must start from the
same folder), and mine to that wallet's own address — mining to a
different address leaves the open wallet's balance unchanged:

```sh
./anonymcoin-wallet-cli --testnet
```

Mining rewards are locked (yellow) for 10 blocks (~2 minutes at 12-second
blocks), then become spendable (green). Normal transfers unlock after
3 blocks (~36 seconds).

The standalone miner still exists for mining against a daemon on another
machine:

```sh
./anonymcoin-miner --mining-threads 4 --daemon-rpc-address=http://127.0.0.1:31206 --wallet-address <your-anonymcoin-address>
```

Keep your system clock synchronized (NTP).

## Credits

- Anonymcoin fork, chain parameters and emission schedule: **Iury Lee 2026**
- Original codebase: DERO Project developers (derosuite), credits and
  RESEARCH license preserved in this repository.

## Seed nodes

Seed discovery is wired end-to-end: built-in lists in
`config/seed_nodes.go` (currently placeholders only — no public
Anonymcoin seeds exist yet), plus runtime flags that need no
recompiling:

```sh
./anonymcoind --seed-node=seed1.example.com:31202 --seed-node=203.0.113.10:31202
./anonymcoind --seed-nodes-file=seeds.txt   # one host:port per line
```

See `SEEDS.md` (English) for how to run a seed node (open TCP 31202
mainnet / 31303 testnet) and replace the placeholders with real
servers.

## Genesis wallet

The genesis output (35.184372088831 COIN) pays a fresh Anonymcoin
address generated for this project
(`QXKaoKCfdFHbgVzdHHdgx6cBDBfJssDUeHtYbRFUBQHYaFCvVpA7ewVit5iQjDEZK79vaJyq9swXsTgPdtJeE4kK2wy61KjxHn`),
not the upstream Dero key. No seed or private key is included in this
package.

> **WARNING:** the original genesis wallet seed was exposed and has been
> destroyed by the project owner; treat that genesis wallet as
> compromised. Before any public launch, generate a new genesis wallet
> (and regenerate the genesis block paying it), keeping its seed offline
> and never inside a code package or repository.

## Falcon-512 post-quantum transaction signatures (consensus)

Every non-coinbase transaction MUST carry a Falcon-512 signature;
nodes reject transactions without a valid one in mempool admission
and in block validation. Design:

- The wallet automatically signs each transaction it creates with
  its stored Falcon-512 keypair (generated if absent; no manual step).
- Tx Extra contains `Keccak256(falcon_pubkey)`; Extra is in the tx
  prefix signed by the RingCT signature, so the Anonymcoin ring
  signature commits to exactly one Falcon key.
- A trailer after the RingCT signature carries the Falcon public
  key (897 B) and signature (666 B) over the full serialized
  transaction (domain-separated). Overhead: ~1.6 KB per tx.
- Coinbase/genesis are exempt (no sender inputs; validity comes
  from PoW/emission rules).

Honest scope — this is a **hybrid**: the ring signature still proves
spend authority, and Falcon-512 adds post-quantum authentication
that the committed transaction was authorized by the Falcon key
holder and cannot be altered afterwards. A future quantum attacker
who breaks the classical ring signature could still forge that part
with their own Falcon key; fully quantum-proof spends would require
replacing the ring-signature scheme itself. This is a breaking
change: old-format transactions and old datadirs are incompatible.

Wallets also use the same keypair for message signing / identity.

Wallet CLI: `falcon_address`, `falcon_sign <message>`,
`falcon_verify <pubkey_hex> <message> <sig_hex>`.
Wallet RPC: `falcon_address`, `falcon_sign`, `falcon_verify`.

Note: the Falcon key is **not** derivable from the 25-word mnemonic;
restoring from words creates a new Falcon identity. Back up the wallet
file if the Falcon identity matters.

## Spend signature: Anonymcoin ring signature + Falcon-512

Spend authority is **Anonymcoin's own scheme**, not Dero's:

- **Anonymcoin ring signature** (CryptoNote/RingCT lineage, MLSAG):
  stealth addresses hide the recipient, ring members hide which
  output is spent, Pedersen commitments + range proofs hide amounts.
  It was converted into a distinct Anonymcoin scheme by **domain
  separation**: every MLSAG challenge hash and the pre-signature
  message hash include `Anonymcoin-Spend-v1` domain tags, and key
  images use `H_anonymcoin(P) = HashToEC(Keccak256("Anonymcoin-KeyImage-v1" || P))`.
  An Anonymcoin spend signature therefore does **not** verify under
  the old Dero domain, and a Dero-domain signature does **not**
  verify here, even with identical keys (proven by
  `crypto/ringct/anonymcoin_spend_test.go`). Key images also differ
  from Dero's for the same output.
- **Falcon-512 (post-quantum) is mandatory** on every non-coinbase
  transaction and is bound to the spend: the ring signature commits
  (via tx Extra) to exactly one Falcon public key, and the Falcon
  signature covers the whole transaction. **Both are required;
  neither alone suffices.** The Falcon key is per-wallet, not
  per-output: binding it per stealth output would require a Falcon
  keypair per output and a way for the recipient to derive it,
  which the CryptoNote stealth-address derivation cannot provide
  without revealing the link between outputs; the hybrid binding
  above is the design that keeps CryptoNote privacy intact.
  Replacing the ring signature with a plain Falcon signature was
  rejected because it would make spends linkable to a public key.
- **Transaction version 3.** Old-format (version 2) transactions and
  blocks containing them are rejected. This is a breaking change:
  old datadirs are incompatible; the genesis block hash changed
  (genesis wallet/output unchanged).

What remains public on chain, honestly: block and transaction
existence, timing, transaction size, ring size, fees, and key
images (which only reveal that *some* ring member was spent, and
prevent double-spending). Sender, recipient and amounts are hidden
by the CryptoNote constructions above. This is strong privacy, not
"100% private": network-level metadata (IP unless `--tor-only` /
`--i2p-only` / DVPN is used), timing correlation and endpoint
compromise are outside what the chain itself can hide.

Quantum scope, honestly: Falcon-512 gives post-quantum
authentication that the committed transaction was authorized by the
holder of the committed Falcon key and cannot be altered. The ring
signature itself is classical; a future quantum attacker who breaks
it could forge that part with their own Falcon key. Fully
quantum-proof spends would require replacing the ring signature
with a post-quantum anonymous scheme, which does not exist in
production form today. Not audited, pre-launch, not for real money.
