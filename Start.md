# Anonymcoin (COIN) — quickstart

By Iury Lee 2026. Fork of derosuite; original credits preserved.
Pre-launch, not audited — do not use with real money.

## Build from source
Install Go, then in this directory:

    go build -o anonymcoind ./cmd/anonymcoind
    go build -o anonymcoin-wallet-cli ./cmd/anonymcoin-wallet-cli
    go build -o anonymcoin-miner ./cmd/anonymcoin-miner

## Run the daemon
    ./anonymcoind

P2P port 31202, RPC port 31206 (testnet: 31303 / 31306).
There are no seed nodes yet: connect to a peer manually or add seeds in
config/seed_nodes.go. This chain cannot connect to Dero nodes.

## Run the wallet (local daemon)
    ./anonymcoin-wallet-cli

There is no default remote daemon.

## Mining (AstroBWT only)
    ./anonymcoin-miner --mining-threads 4 --daemon-rpc-address=http://127.0.0.1:31206 --wallet-address <your-anonymcoin-address>

Or use unified mining alongside the daemon. Keep your clock synced with NTP.
