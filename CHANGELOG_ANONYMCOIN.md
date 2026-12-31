# Anonymcoin (COIN) — fork changes

Fork of [deroproject/derosuite](https://github.com/deroproject/derosuite)
(HEAD `a2b278a`) by **Iury Lee 2026**. Original developers' credits and
licenses are preserved (`LICENSE`, `license.txt`, `licenses/`,
`README_DERO_ORIGINAL.md`, copyright headers in source files).

> **Pre-launch software. Not audited. Do not use with real money.**

## 2026-12-30 fix: faster chain, fast yellow->green unlock, unified mining

Consensus parameter change ordered by Iury Lee ("the fork is slow, the
yellow lock must fall to green, unify node and mining"). Every node and
wallet must run this build; a local chain/datadir mined under the old
27-second / 60 / 11 rules is not compatible and should be restarted from
scratch (wallet files themselves keep working).

- Block time 27s -> **12s** (`BLOCK_TIME_hf4`).
- Bootstrap/minimum difficulty lowered for home CPUs: mainnet bootstrap
  27000 -> **1200** (~100 H/s), mainnet minimum 2700 -> **120**
  (~10 H/s); testnet bootstrap **120**, minimum **12**.
- Difficulty retarget clamped to at most +1% / -2% per block (an
  out-of-order timestamp could previously spike difficulty by >100% in
  one block and stall CPU mining), with a minimum step of 1 so low
  difficulties cannot freeze above the floor.
- Yellow lock falls to green fast: mining reward unlock 60 -> **10
  blocks** (~2 minutes), transfer unlock 11 -> **3 blocks**
  (~36 seconds), wired through daemon maturity validation, wallet
  balance split and output selection.
- Emission pace preserved at the faster block time: window
  61,946,400 -> **139,379,400 blocks**, initial reward
  0.322858626671 -> **0.143492722965 COIN**, same ~53-year schedule to
  the unchanged 10,000,000 COIN hard cap (genesis output still counted).
- Unified node + mining actually wired: `anonymcoind
  --mining-address=<addr> [--mining-threads=N]` now starts mining
  automatically (the start call was previously commented out, so the
  daemon logged that it would mine but never did). Interactive
  `start_mining <address> [threads]` (alias `start_mining_legacy`) and
  `stop_mining` work with a guarded start/stop state machine; default
  threads = CPUs-1 (minimum 1); hashrate logged every 30 seconds.
  Mining-loop fixes: each thread now hashes distinct work (per-thread
  extra nonce set before building the work buffer; previously all
  threads hashed identical work on a shared block), template refresh
  250ms -> 1s, batched hash counter.
- Wallet sync fixes: sync now waits for all output workers before
  reporting height/balance (previously the balance could freeze while
  mining), height/index only move forward (green no longer falls back
  to yellow), and unreachable-daemon / network-mismatch /
  wallet-ahead-of-daemon conditions print a visible WARNING instead of
  freezing silently.
- Wallet CLI `--password` is now honored when creating/restoring a
  wallet (it was previously ignored, creating the wallet with an empty
  password). Malformed transactions no longer panic the deserializer on
  truncated inputs; they return an error.
- `SEEDS.md` is now in English. No seed/private key is included in this
  package; the original genesis wallet seed was exposed and destroyed
  by the owner — a new genesis wallet is required before launch.

## Chain parameters

| Parameter | Mainnet | Testnet |
|---|---|---|
| Name / ticker | Anonymcoin / COIN | Anonymcoin / COIN |
| Proof-of-work | AstroBWT only (CryptoNight removed) | AstroBWT only |
| Block time | 12 seconds (was 27 before 2026-12-30 fix) | 12 seconds |
| Total supply cap | 10,000,000 COIN (10^19 atomic, 1 COIN = 10^12 atomic) | same |
| P2P port | 31202 | 31303 |
| Daemon RPC port | 31206 | 31306 |
| Wallet RPC port | 31209 | 31309 |
| Network ID | `616e6f6e796d636f696e203230323601` ("anonymcoin 2026\x01") | `...0202` |
| Address prefix | 0xa110c (integrated 0x8110c), addresses start `QX...` | 0xa110d (integrated 0x8110d), `Qh2G...` |
| Genesis nonce | 20260214 | 20260215 |
| Genesis hash | `d11a9d63e5c21b357461b1c9eae1742b9119a90802b1655560833dfd3120eabd` | `385b579d60a0779f7ec041022c1b5a62b42a520a963af1de6a44c1a952e62867` |
| Bootstrap difficulty | 1200, ~100 H/s x 12 | 120, ~10 H/s x 12 |
| Minimum difficulty | 120, ~10 H/s x 12 | 12, ~1 H/s x 12 |
| Seed nodes | mechanism built in, placeholders only (see SEEDS.md) | same |
| Version | `1.0.0-Anonymcoin.IuryLee2026` | same |

Network isolation: new Network_ID, ports, address prefixes and genesis;
Dero seed nodes removed, remote daemon default removed
(`REMOTE_DAEMON = ""`), DNS update check disabled
(`config/updates.go`), Dero checkpoint data removed. This chain cannot
connect to Dero nodes and Dero coins/addresses are not valid here.
The Go module path remains `github.com/deroproject/derosuite`
(imports unchanged); this is cosmetic and does not affect networking.

## Emission (10,000,000 COIN by 2080)

Implemented in `emission/emission.go`, verified by
`emission/emission_anonymcoin_test.go`:

- Block time 27 s → 1,168,800 blocks/year.
- Emission window N = 61,946,400 blocks = 53 years (assumed launch
  2027 → cap reached by 2080).
- Linear decay: `reward(h) = R0 * (N - h) / N` for `0 <= h < N`, else 0.
- Genesis output 35.184372088831 COIN counts toward the cap.
- R0 = 322,858,626,671 atomic = 0.322858626671 COIN initial reward.
- Schedule sum (heights 1..N-1) = 9,999,964.654145932 COIN;
  genesis + schedule = 9,999,999.838518020 COIN < 10,000,000 cap.
- Hard cap clamp: reward is truncated so total issuance can never
  exceed 10,000,000 COIN, regardless of side-block rate (side blocks
  earn 8% and count toward already-generated coins).
- No tail emission: after the window/cap, reward is 0, fees only.
- The Dero HF1 imported-supply special case and HF5 zero-reward rule
  were removed; hardfork schedule collapsed to a single AstroBWT
  version (4) from genesis (`blockchain/hardfork_core.go`).

## CryptoNight removal / AstroBWT only

- `cryptonight/` package deleted entirely.
- `block/block.go` `GetPoWHash` always uses `astrobwt.POW_0alloc`.
- Unified miner in the daemon (`cmd/anonymcoind/miner.go`) and the
  standalone CLI miner (`cmd/anonymcoin-miner`) use AstroBWT only.
- Grep for `cryptonight|CryptoNight|SlowHash` in non-vendor Go code:
  only explanatory comments remain (plus one commented-out line in
  `crypto/scrypt_test.go`). No CryptoNight code paths exist.
- Some unreachable v1–v3 branches remain in difficulty/blockchain
  code (chain version is always 4); they are dead paths, kept to
  avoid risky surgery, and do not affect consensus.

## Renames

- `cmd/derod` → `cmd/anonymcoind` (daemon + unified mining)
- `cmd/dero-miner` → `cmd/anonymcoin-miner` (standalone CLI miner)
- `cmd/dero-wallet-cli` → `cmd/anonymcoin-wallet-cli`
- User-facing strings rebranded Anonymcoin/COIN; build scripts
  updated; README/Start.md rewritten (original README preserved as
  `README_DERO_ORIGINAL.md`); address test vectors regenerated.

## Lightweight packages (`anonymnet/`)

See `anonymnet/README.md` for exact capabilities. Honest summary:

- `socks5` — real RFC 1928 CONNECT client dialer (RFC 1929 auth).
  No BIND/UDP ASSOCIATE/server.
- `tor` — dials through a **local external Tor daemon** SOCKS5 proxy
  (default 127.0.0.1:9050), stream isolation, availability probe.
  Does **not** embed Tor; no direct-connection fallback.
- `i2p` — dials through a **local external I2P router** SOCKS5 proxy
  (default 127.0.0.1:4447); SAM HELLO probe only (127.0.0.1:7656).
  Does **not** embed I2P; no SAM sessions/streams.
- `dvpn` — X25519 key generation (WireGuard-compatible clamping),
  wg-quick config rendering incl. matched server/client pairs, and a
  working plain-UDP relay/forwarder. Does **not** embed a WireGuard
  tunnel: no Noise handshake, encryption or TUN; rendered configs
  must be consumed by a real WireGuard; relay adds no confidentiality.
- `falcon512` — **real Falcon-512** (pk 897 B, sk 1281 B, sig 666 B
  padded) via Thomas Pornin's pure-Go implementation vendored
  in-tree at `falcon512/internal/fndsa` (public domain), called in
  original-Falcon mode. See `falcon512/STATUS.md`: FN-DSA/FIPS 206
  not final, external interop not tested, not independently audited
  here, padded signatures only. Not yet wired into consensus/wallet.

## Cleanup

- Dero checkpoint data removed (~77 MB): `checkpoints/*.dat` deleted,
  checksum vars emptied.
- `cryptonight/` package and dead emission code/tests deleted.
- Tree size: 248 MB as cloned (incl. `.git` ~93 MB) → ~171 MB
  working tree; the distributed zip excludes `.git`.

## Build / test verification (Go 1.22.10, `-mod=vendor`)

- `go build ./...` — pass.
- `go vet ./anonymnet/... ./config/... ./emission/... ./block/...
  ./address/... ./blockchain/...` — pass.
- `go test ./anonymnet/... ./emission/... ./config/... ./address/...
  ./block/...` — all pass (incl. vendored fndsa known-answer tests
  and the Anonymcoin supply-cap test projecting ~9,999,999.68 COIN).
- Binaries `anonymcoind`, `anonymcoin-miner`,
  `anonymcoin-wallet-cli` build and run (`--help` verified).

## Limitations / before any launch

- Pre-launch, not audited, no security review of the fork changes.
- Seed mechanism added in fix round below; still no public seed
  servers until the operator supplies them (see SEEDS.md).
- Tor/I2P/DVPN are integration layers, not embedded anonymity
  networks or tunnels (see above). Falcon-512 is available as a
  library, wired into wallet signing in fix round below; not in consensus.
- Genesis regenerated with a project key in fix round below.
- Dead v1–v3 code paths remain (unreachable); module path unchanged.
- Difficulty bootstrap (~1 KH/s) is for a fresh small network and
  must be revisited if real hashrate differs.

## Fix round 2026-12-18 (seeds, genesis key, Falcon in wallet)

Requested by Iury Lee: "Corrige o que faltou: seeds, genesis com
minha chave e Falcon ligado na carteira".

### Seed nodes
- Mechanism wired end-to-end: `config.SeedNodes()` merges built-in
  lists (`config/seed_nodes.go`, placeholders only — no fake public
  addresses), repeatable `--seed-node=<host:port>` flags and
  `--seed-nodes-file=<path>` (one per line, comments allowed), with
  validation/dedup and unit tests (`config/seed_nodes_test.go`).
- `p2p` uses the merged list for non-ban list, bootstrap dial and
  seed-connection maintenance; empty list logs a clear warning
  instead of panicking (modulo-by-zero fixed).
- `SEEDS.md` (pt-BR) explains running a seed (TCP 31202/31303) and
  replacing placeholders with the operator's real servers.
- Verified live: two local daemons, second started with
  `--seed-node=127.0.0.1:31202`, established peer TCP connections;
  both at height 0 on the new genesis, RPC `/getheight` OK.
- Still missing: real public seed servers (operator must supply IPs).

### Genesis with project key
- Genesis regenerated with fresh wallets from the project's own code;
  upstream Dero output key removed. Amount unchanged
  (35.184372088831 COIN, counts toward the 10M cap).
- Mainnet genesis address
  `QXKaoKCfdFHbgVzdHHdgx6cBDBfJssDUeHtYbRFUBQHYaFCvVpA7ewVit5iQjDEZK79vaJyq9swXsTgPdtJeE4kK2wy61KjxHn`,
  block hash `d11a9d63e5c21b357461b1c9eae1742b9119a90802b1655560833dfd3120eabd`,
  tx `b0bc8126f4ee961454f692b677ae721383617d845d4b6077a0e642e8fb3b3329`.
- Testnet genesis address
  `Qh2G2jaF8ddVmj8kY3Sx5i3g89bAk8Qdq9ViHC8YXVbPjnXuwsZ7VnvawnVcJWeEFmGSFzUPZbnP4jARAKaLbxWm9FfobzWitH`,
  block hash `385b579d60a0779f7ec041022c1b5a62b42a520a963af1de6a44c1a952e62867`.
- Spendability proven: mnemonic restore reproduces the address and
  the derived ephemeral private key matches the genesis output key.
- Recovery seed in `GENESIS_WALLET_SEED.txt` (chmod 600) inside the
  zip. **Move it offline and delete it from the zip; anyone with the
  seed controls the genesis coins.**
- New genesis = new chain: old datadirs/peers with the previous
  genesis are incompatible.
- Fresh-daemon panic fixed: early-height difficulty now returns
  bootstrap difficulty instead of dereferencing the genesis block's
  empty past (`blockchain/difficulty.go`); TLS cert serial forced
  positive (`p2p/controller.go`, was intermittent startup fatal).

### Falcon-512 wired into wallet
- Wallets generate/store a Falcon-512 keypair inside the encrypted
  wallet payload (optional/versioned fields; old wallets load and are
  migrated on first open; view-only wallets cannot hold Falcon keys).
- CLI: `falcon_address`, `falcon_sign <message>`,
  `falcon_verify <pubkey_hex> <message> <sig_hex>`.
  RPC: `falcon_address`, `falcon_sign`, `falcon_verify`.
- Tests: keygen, sign/verify roundtrip, tampered message/signature
  fail, save/load preserves keys, old-format wallet loads/migrates.
- Honest scope: message signing/identity only. Consensus transaction
  signatures unchanged; nothing on-chain verifies Falcon. Falcon key
  is NOT derivable from the mnemonic — restoring from words creates a
  new Falcon identity; back up the wallet file.

### Verification (this round, Go 1.22.10, -mod=vendor)
- `go build ./...` pass; `go vet` on anonymnet/config/emission/
  block/address/blockchain/walletapi/p2p pass.
- `go test` anonymnet/emission/config/address/block/walletapi all
  pass (wallet address test vectors regenerated for the Anonymcoin
  prefix); genesis test (mainnet+testnet) pass.
- Two local daemons peered via `--seed-node`, fresh genesis accepted
  (height 0, new genesis hash in log), RPC `/getheight` OK.

### Remaining limitations
- Pre-launch, not audited, do not use with real money.
- No public seed nodes until the operator runs servers and publishes
  their addresses (see SEEDS.md).
- Tor/I2P/DVPN remain integration layers, not embedded networks.
- Falcon identity not mnemonic-derivable, not used on-chain.

## Falcon-512 consensus transaction signatures (2026-12-18, Iury Lee 2026)

Iury ordered Falcon-512 wired into chain transactions as a real
post-quantum signature, not only wallet message signing.

### Design (hybrid)
- New tx Extra tag `0xF1`: `Keccak256(falcon_pubkey)` commitment.
  Extra is part of the tx prefix, which the RingCT signature signs,
  binding the spend to exactly one Falcon key.
- New trailer after the RingCT signature:
  `[0x01][Falcon pubkey 897 B][Falcon signature 666 B]`, signature
  over domain separator + full serialized tx without the trailer.
  Tx hash now also commits to the Falcon fields. Overhead ~1.6 KB/tx.
- `Verify_Transaction_NonCoinbase` (mempool admission AND block
  validation) rejects missing/invalid Falcon signatures and
  pubkey/commitment mismatches. Coinbase/genesis exempt.
- Wallet `Create_TX_v2` automatically commits and signs with the
  wallet Falcon keypair (generated if absent); no manual step.
- Breaking change: old-format txs are rejected; fresh datadirs
  required. Genesis unchanged (coinbase exempt), fresh node verified.

### Honest scope
Hybrid authentication, not a replacement of the ring signature:
spend authority comes from the Anonymcoin ring signature
(CryptoNote lineage, domain-separated; see final section). A quantum
attacker breaking the classical ring signature could forge that part with
their own Falcon key. Fully quantum-proof spends need a new
ring-signature scheme. Pre-launch, not audited, not for real money.

## Tor / I2P / DVPN wired into P2P transport (2026-12-18, Iury Lee 2026)

Iury ordered all three integrated into the node, not delivered as
integration packages only. Done:

### Tor and I2P (fail-closed, external routers)
- Daemon flags: `--tor`, `--tor-only`, `--tor-proxy=<host:port>`
  (default 127.0.0.1:9050), `--i2p`, `--i2p-only`,
  `--i2p-proxy=<host:port>` (default 127.0.0.1:4447).
- Outbound peer dialing (`p2p` via `globals.Dialer`, built by new
  `anonymnet/transport`) goes through the SOCKS5 proxy or fails:
  NO direct fallback, ever. Startup probe logs an ERROR if the
  proxy is down; connections fail closed until it is up.
- No local DNS resolution before dialing: `.onion` and `.b32.i2p`
  seed/peer addresses reach the proxy unresolved. Fixed the old
  `conn.(*net.TCPConn)` panic on proxied connections.
- `--tor-only`/`--i2p-only`: inbound clearnet P2P listener disabled
  (real IP not exposed); node is outbound-only. No onion service /
  I2P destination inbound yet.
- Tor/I2P routers are NOT embedded; they are external programs the
  operator runs. Embedding full routers is out of scope.

### DVPN (real userspace WireGuard tunnel)
- `anonymnet/dvpn` now embeds wireguard-go + gVisor netstack
  (vendored; go.mod raised to Go 1.20): real Noise handshake and
  encrypted transport, no root/TUN/host routes.
- wg-quick config parser (`ParseConfig`/`LoadConfigFile`, roundtrips
  with `Render`); `--dvpn --dvpn-config=<path>` (config implies DVPN;
  DVPN without config is a startup error).
- Peer dials go through the tunnel netstack (dial peers at tunnel
  IPs, e.g. `--seed-node=10.99.0.1:31202`); daemon also listens
  inside the tunnel on its tunnel IP:P2P port for inbound DVPN peers.
- Tunnel carries only this daemon's traffic; no NAT/forwarding, no
  capture of other programs. UDP relay remains an opaque forwarder.
- Sandbox note: where batched UDP syscalls (sendmmsg/recvmmsg) are
  blocked, a probed plain-UDP bind fallback is used; normal hosts
  use wireguard-go's default bind.

### Combination rules (no silent flag ignoring)
- DVPN underlay + Tor/I2P overlay allowed: non-loopback proxy is
  reached through the tunnel; loopback proxy = local Tor/I2P daemon,
  connected locally, peer traffic exits via Tor/I2P.
- Tor+I2P together, or legacy `--socks-proxy` with Tor/I2P: hard
  startup error. Legacy `--socks-proxy` alone remains, now
  fail-closed (user:pass form no longer accepted).

### Verification
- Unit: transport parsing/conflicts/fail-closed (dead proxy dial to a
  real listener fails AND listener receives nothing), fake-SOCKS5
  CONNECT with unresolved `.onion` target; DVPN parser roundtrip and
  two-tunnel loopback test (handshake, TCP+UDP echo, ping through
  tunnel). `go build ./...`, vet and tests of changed packages pass.
- Live (fake local SOCKS5, real Tor/I2P networks unavailable in the
  build VM): daemon `--tor` CONNECTed through the proxy to the peer;
  daemon `--tor` with dead proxy logged fail-closed ERROR and did not
  connect directly; daemon `--i2p` sent the `.b32.i2p` seed
  unresolved to the proxy; two daemons with DVPN configs connected
  peer-to-peer through the tunnel (10.99.0.2 -> 10.99.0.1:31202).
- Still pre-launch, not audited, not for real money. No public seeds
  until the operator supplies servers. Hostname/onion peer identity
  in the peer pool is still second-class (placeholder address).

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
