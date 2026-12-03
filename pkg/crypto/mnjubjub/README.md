# mnjubjub — Midnight-compatible JubJub Schnorr signatures in Go

Signs and verifies Schnorr signatures over JubJub exactly as Midnight does, so a CERTEN validator can produce
attestations that a Midnight (Compact) contract checks in-circuit with the standard library's `jubjubSchnorrVerify`.

```
R = r·G
c = Poseidon(R.x, R.y, pk.x, pk.y, msg...) mod n
s = r + c·sk mod n
valid iff s·G == R + c·pk
```

Why JubJub Schnorr rather than the validators' Ed25519 keys: measured on a local Midnight network (compiler 0.36.0,
proof server 9.0.0), a contract circuit checking 5 JubJub Schnorr signatures has an 8.4 MB proving key and proves in
about 2.5 s; the same check over 5 Ed25519 signatures needs a 906 MB key and about 143 s.

## API

| Function | Midnight equivalent |
|---|---|
| `GenerateKey(rand)`, `PublicKey(sk)` | `jubjubSampleScalar`, `jubjubSchnorrVerifyingKey` |
| `Sign(rand, sk, msg)` | `jubjubSchnorrSign` (nonce hedged: SHA-512 of secret key, message and fresh randomness) |
| `Verify(pk, msg, sig)` | `jubjubSchnorrVerify`; also refuses points outside the prime-order subgroup, the identity key and a response outside `[0, n)` |
| `Challenge(R, pk, msg)` | the challenge inside `jubjubSchnorrVerify` |
| `Poseidon(elems)` | `transientHash` over a vector of fields |
| `MulGenerator(k)`, `Mul(p, k)` | `ecMulGenerator`, `ecMul` |
| `DegradeToTransient(digest)` | `degradeToTransient` (a 32-byte `persistentHash` digest to a field element) |

A message is a `[]fr.Element` (Compact `Vector<N, Field>`). To sign a SHA-256 digest `d` for a contract that checks
`jubjubSchnorrVerify<1>([degradeToTransient(d)], sig, pk)`, sign `[]fr.Element{DegradeToTransient(d)}`.

## Where each part comes from

| Part | Source | How it is checked |
|---|---|---|
| Poseidon (width 3, rate 2, 8 full + 60 partial rounds, x^5) | `midnight-circuits` 7.3.0, `src/hash/poseidon` (Apache-2.0); constants generated into `poseidon_constants.go` by `internal/genconstants` | 397 vectors, input lengths 0–12 including edge values |
| JubJub arithmetic | gnark-crypto `ecc/bls12-381/twistededwards` (already a dependency) | 204 scalar-multiplication vectors |
| Generator | Midnight's `ecMulGenerator(1)`; it is not gnark's base point | equality with the runtime's value |
| Schnorr | `@midnight-ntwrk/compact-runtime` `jubjubSchnorrSign` | 400 Midnight-signed signatures verify with matching challenges; 300 tampered ones are refused |
| `DegradeToTransient` | `midnight-ledger` `transient-crypto` `degrade_to_transient` | 100 vectors |

All vectors are in `testdata/vectors.json`, produced by Midnight's own runtime (`testdata/gen`).

The other direction is checked outside this repository: signatures made by this package are accepted by Midnight's
runtime (200/200, and none for a different message), and a quorum of 5 is accepted by a real contract circuit
(`jubjubSchnorrVerify` five times) on a local Midnight network, with the proof generated and the transaction
landing, while the same quorum with one signature over another message is refused. That checker is
`midnight/scratch/jjconf/check-go-signed.mjs`; it reads the file written by
`MNJUBJUB_EXPORT=<file> go test -run TestExportGoSignedForMidnight ./pkg/crypto/mnjubjub/`.

## Pinned to a Midnight release

Compact documents `transientHash` (Poseidon) as not guaranteed stable across Midnight upgrades. A deployed contract's
verifier key is fixed when it is compiled, so the signer must match the Midnight release the contract was compiled
with. The package names that release in `MidnightRuntime` and `MidnightCircuits` (`version.go`), and
`TestVectorsComeFromThePinnedRuntime` refuses vectors from any other release.

For each new Midnight release a contract will be compiled with:

1. In `testdata/gen`, set `@midnight-ntwrk/compact-runtime` to the release's exact version, then `npm install && npm run vectors`.
2. If the release moves `midnight-circuits`, download that crate from crates.io and regenerate the constants:
   `MIDNIGHT_CIRCUITS_SRC=<crate dir> go generate ./pkg/crypto/mnjubjub/` (update the crate version in `version.go`'s
   `go:generate` line and in `MidnightCircuits`).
3. Update `MidnightRuntime`, then `go test ./pkg/crypto/mnjubjub/`. A failure means Midnight changed the scheme: do not
   ship a signer for that release until the port matches again.
4. Re-run the in-circuit check above against a local network on that release.

## Performance

On a 12-thread desktop: `Sign` about 0.26 ms, `Verify` about 0.45 ms.

## Not in this package

How CERTEN validators hold the JubJub key, what they sign for a Midnight execution (the leaf), and how the
attestations reach a Midnight contract belong to the Midnight executor design. This package is only the scheme.
