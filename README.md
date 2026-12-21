# Anonymcoin

Fork em Go do derosuite com mineracao via CPU (AstroBWT).

## Compilar

```bash
go build ./...
mkdir -p ./bin
for pkg in ./cmd/*; do [ -d "$pkg" ] && go build -trimpath -o "./bin/$(basename "$pkg")" "$pkg"; done
```

## Uso

- No (daemon): `./bin/anonymcoind`
- Minerador CPU: `./bin/anonymcoin-miner --wallet-address=SEU_ENDERECO --mining-threads=2`
- Benchmark: `./bin/anonymcoin-miner --bench`
