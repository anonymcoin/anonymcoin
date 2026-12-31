# Vendored code — do not edit casually

This directory is an unmodified copy of the `fndsa` package from
`github.com/pornin/go-fn-dsa` **v0.1.0** by Thomas Pornin, fetched
with `go get github.com/pornin/go-fn-dsa@v0.1.0` and copied in-tree
so the derosuite module needs no `go.mod`/`go.sum` changes (its only
external dependency, `golang.org/x/crypto/sha3`, is already vendored
in this repository).

License: public domain (Unlicense) — see `LICENSE` in this
directory.

To update: fetch a newer upstream release, replace these files
wholesale (including tests), and re-run
`go test ./anonymnet/falcon512/...`. Check `../../STATUS.md` caveats
first — upstream does not guarantee format stability before v1.0.
