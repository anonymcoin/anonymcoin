# falcon512 status

**This is real Falcon-512, not an interim/placeholder scheme.** No
Ed25519 or other classical fallback is used anywhere in this package.

## What the code is

- The signature implementation is Thomas Pornin's pure-Go FN-DSA
  implementation, `github.com/pornin/go-fn-dsa` **v0.1.0**, fetched
  with `go get` and vendored in-tree at `internal/fndsa/` (source,
  assembly, upstream tests, and its public-domain LICENSE). Pornin is
  a co-author of Falcon; the same code base exists in C and Rust
  variants by the same author.
- The wrapper (`falcon512.go`) calls it in **original-Falcon mode**
  (the implementation's `id = 0xFFFFFFFF` hash-to-point:
  SHAKE256(nonce || message)), producing classic Falcon-512 as
  submitted to NIST, in padded signature format:
  - public key: 897 bytes, header `0x09`
  - secret key: 1281 bytes, header `0x59`
  - signature: exactly 666 bytes, header `0x39`
- Its only external dependency is `golang.org/x/crypto/sha3`, which
  was already vendored in this repository; no `go.mod`/`go.sum`
  changes were made.

## What was verified here

- `go build`, `go vet`, and `go test ./anonymnet/...` pass.
- The upstream test suite in `internal/fndsa/` passes, including its
  known-answer tests (KATs) for degrees 4..1024. Note those KATs
  cover the implementation's FN-DSA mode; the original-Falcon mode
  shares the same key generation, sampler, and codec.
- Wrapper tests cover sign/verify roundtrip, exact sizes and header
  bytes, and rejection of tampered message/signature/key.

## Caveats — read before relying on this

1. **FN-DSA is not final.** Upstream v0.1.0 predates the FN-DSA
   standard (FIPS 206 draft). The wrapper deliberately uses classic
   Falcon mode instead of the prospective FN-DSA domain-separated
   mode, but upstream warns backward compatibility of its formats is
   not guaranteed before its v1.0. If Anonymcoin needs FN-DSA
   compliance later, keys/signatures may need migration.
2. **Interoperability was not externally tested.** Signatures use
   the classic Falcon-512 padded format and should verify with
   other Falcon implementations (e.g. liboqs `Falcon-512` padded),
   but that cross-check was not performed in this task. Do it before
   consensus use.
3. **Not independently audited here.** The code was vendored as-is
   from upstream; this task did not audit the lattice sampler or
   side-channel properties. Falcon signing is notoriously sensitive
   to floating-point and sampler implementation details.
4. **Compressed signatures are not exposed.** Only the fixed
   666-byte padded format is produced/accepted.
