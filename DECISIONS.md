# Decisions

## ADR-001 The relation is a hard constraint, there is no boolean output

Context: the request reads "return true if the private input corresponds to its sha256sum".
Decision: the circuit has no output signal. `hash === SHA-256(title)` is enforced, so a
proof exists only when the answer is true. "true" is the verifier accepting.
Why: with an `ok` output a prover could publish a valid proof for `ok = 0`, and every
verifier would have to remember to check one more public signal. That is a classic
integration bug for no benefit.
Consequence: `scripts/prove.mjs` prints `false` when witness generation fails.

## ADR-002 Variable-length SHA-256, length private, padding inside the circuit

Context: circomlib `Sha256(nBits)` hashes a fixed length. One circuit (and one trusted
setup) per title length is impractical and the length would leak through the key.
Decision: `Sha256VarBytes(maxBlocks)` takes zero-padded bytes and a private `len`, builds
the FIPS 180-4 padding itself and runs `maxBlocks` circomlib `Sha256compression`. The
chaining value after block `(len + 8) \ 64` is selected.
Parameter: `maxBlocks = 4`, titles of 0..247 bytes, 123201 constraints. It is the largest
value that fits a phase 1 of 2^17 (5 blocks: 154173 constraints, 2^18). The example title
is 126 bytes and needs 3 blocks.
Alternative rejected: padding done by the prover and checked in the circuit (zk-email
style). Same cost, more inputs to get wrong.

## ADR-003 One-hot length selector, everything else linear in it

Decision: `eq[i] = [len == i]` is a hinted signal with `eq[i] * (len - i) === 0` for every
i and `sum(eq) === 1`. This forces `eq` to be the one-hot encoding of `len` and range
checks `len` in [0, 247]. The `0x80` marker, the 64-bit length field, the "bytes after
len are zero" mask and the block selector are linear combinations of `eq`.
Cost of the whole padding logic: about 2500 constraints (248 selector, 247 x 8 byte range
checks, 247 zero mask, 8 digest selection), against about 30300 per compression.
Check: `scripts/test_circuit.mjs` flips every wire of a valid witness and moves the
selector to every other position, each mutant must violate the R1CS.

## ADR-004 Public input is the digest as two big-endian 128-bit limbs

Context: a 256-bit digest does not fit one BN254 scalar (254 bits).
Decision: `hash[0] = digest[0..15]`, `hash[1] = digest[16..31]`. Both are constrained to
packed bits, so each is below 2^128 and the encoding is unique.
Alternative rejected: 256 one-bit public inputs (256 scalar multiplications on-chain).
Consequence: `TitleSha256Verifier.verify(bytes32, uint256[8])` does the split, callers
handle a plain `bytes32`.

## ADR-005 Compile with --O2

Groth16 cost depends on non-linear constraints only. `--O2` substitutes every linear
constraint away (123201 non-linear, 0 linear). Side effect: one `eq` wire and the title
byte wires are eliminated from the witness, which the tests account for.

## ADR-006 Two setups: forgeable dev key, and prod with real contributions

Decision: phase 1 is `powersOfTau28_hez_final_17.ptau` (Hermez ceremony, blake2b checked)
in both modes. `setup.sh dev` derives phase 2 from a public beacon: same key on every
machine, and anyone can forge proofs for it (delta is known). `setup.sh prod` adds a local
phase-2 contribution, `init` and `finalize` split the work between several contributors.
`LOCAL_PTAU=1` (dev only) also derives phase 1 from the beacon, for machines without
network access.
Guards: the setup writes `SetupInfo.DEV`, exposed on-chain as `DEV_SETUP()`, and
`Deploy.s.sol` refuses a dev key outside chain id 31337 unless `ALLOW_DEV_SETUP=true`.
Open point: a phase 2 with the prover as only contributor convinces nobody else. Soundness
for third parties needs at least one contributor they trust.

## ADR-007 Wrapper inherits the unmodified snarkjs verifier

`Groth16Verifier.sol` is the raw `snarkjs zkey export solidityverifier` output so that it
can be diffed against a fresh export. `TitleSha256Verifier` inherits it and calls
`this.verifyProof` (the generated function takes calldata arrays). One contract to deploy.
The proof is passed as `uint256[8]`, ABI-identical to snarkjs `(a, b, c)`.
Known behaviour of the snarkjs template, kept as is and covered by tests: a failed
precompile call yields `false`, never a revert. A point off the curve burns all forwarded
gas, and a valid proof reads `false` when the call is short of gas.

## ADR-008 View-only verifier, no on-chain attestation

Decision: `verify` is a view function, the contract stores nothing.
Why: the proof is not bound to a sender. Anyone who sees it can resubmit it, and Groth16
proofs can be re-randomised. An `attest()` recording `msg.sender` would be front-runnable.
If needed later: add the address as a third public input, constrained in the circuit.

## ADR-009 Licence GPL-3.0

circomlib and the snarkjs verifier template are GPL-3.0. The circuit includes the former,
the wrapper inherits the latter.

## ADR-010 forge-std vendored in lib/

forge-std v1.17.0 is copied into `lib/forge-std` so that `forge test` runs right after
unzip, with no git submodule and no network.

## ADR-011 Phase-1 file identified by its hash, the URL is replaceable

Context: the Google bucket that served the Hermez files answers 403 since September 2026.
The snarkjs README now lists `https://circom.info/`, with the same blake2b values.
Decision: `setup.sh` downloads from circom.info by default, `PTAU_URL` overrides it, and
the file is accepted only if its blake2b-512 equals the value pinned in the script. The
host is not trusted, the pinned hash is.
Not done: automatic fallback to another ceremony snapshot (for instance the PSE
`ppot_0080_17.ptau`). It is a different file with no published hash to pin. It can be
used explicitly with `PTAU=<file>` after `snarkjs powersoftau verify`.

## ADR-012 One script per role: prove from the secret, verify from the public input

Context: in 0.1.x `prove.mjs` expected the title and its hash, and `verify.mjs` read the
digest from a file written by the prover.
Decision: `prove.mjs` takes only the secret and derives the public input itself.
`verify.mjs` takes the hash and a proof file, plus the verification key, and reads nothing
produced by the prover other than the proof. This is the actual trust boundary: the
verifier chooses the hash it checks against.
