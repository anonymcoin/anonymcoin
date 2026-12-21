1.  (para )README.md[github.com/anonymcoin/anonymcoin](https://github.com/anonymcoin/anonymcoin)
Redução
# Anonymcoin

An open-source Go cryptocurrency fork of `derosuite` powered by **AstroBWT** CPU mining.

> **One CPU, One Vote.** No ASICs, no pre-compiled bloat—clone, build from source, run a node, and mine directly on your CPU.

## Features
- Written in Go (`linux/amd64` tested, cross-platform ready)
- **AstroBWT** Proof-of-Work CPU mining
- Lightweight CLI daemon (`anonymcoind`), miner (`anonymcoin-miner`), wallet (`anonymcoin-wallet-cli`), and block explorer (`explorer`)
- Version: `v1.0.0-Anonymcoin.IuryLee2026`

## Prerequisites
- [Go](https://go.dev/dl/) installed (`go version`)
- Linux, macOS, or Windows

## Build from Source

```bash
git clone [https://github.com/anonymcoin/anonymcoin.git](https://github.com/anonymcoin/anonymcoin.git)
cd anonymcoin

go build ./...

mkdir -p ./bin
for pkg in ./cmd/*; do
  [ -d "$pkg" ] || continue
  name=$(basename "$pkg")
  echo "Building $name..."
  go build -trimpath -o "./bin/$name" "$pkg"
done
Início rápido
Criar uma carteira

Bash
./bin/anonymcoin-wallet-cli
Iniciar o nó (daemon)

Bash
./bin/anonymcoind
Portas Mainnet padrão: P2P31202 | RPC 127.0.0.1:31206

(Para conectar-se aos pares, passe--seed-node=<host:port> ou--add-priority-node=<host:port> .)

Iniciar mineração de CPU

Bash
./bin/anonymcoin-miner \
  --wallet-address=YOUR_FULL_WALLET_ADDRESS \
  --mining-threads=2
Benchmark (não é necessário nó ou carteira)
Bash
./bin/anonymcoin-miner --bench
