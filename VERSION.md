# Changelog

## 0.3.1 (2026-12-01)

- README: the reference title is the first row of the examples table.

## 0.3.0 (2026-11-30)

The project becomes ZKSachoir (repository ZKNoxHQ/ZKSachoir). No change to the circuit,
the keys, the contracts or the scripts.

- README: presentation of the sachoir, nine example strings with their SHA-256, each
  proved and verified.
- `LICENSE`: GPL-3.0 text.
- npm package renamed `zksachoir`.

## 0.2.0 (2026-11-30)

Command line of the two user scripts, one per role. No change to the circuit, the keys,
the contracts or the setup.

- `prove.mjs '<secret>'` takes the secret alone, computes its SHA-256 and the proof. It
  prints the hash on stdout and writes `build/proof/proof.json`. New `--file` and
  `--stdin` for raw bytes. `--hash` remains, to claim a digest and get `false` when it
  is wrong. On success stdout is now the hash, it was `true` in 0.1.x.
- `verify.mjs <hash> [<proof.json>]` verifies from the public input alone. The hash is
  now mandatory, it was read from `calldata.json` by default in 0.1.x. New `--vkey`.
- The 0.1.x flags `--title`, `--title-file`, `--hash` and `--dir` are still accepted.
- Checked on ASCII, UTF-8 with shell metacharacters, the empty string, 247 bytes, 200
  random bytes from a file, stdin, and on-chain on anvil for three other strings.

## 0.1.1 (2026-11-30)

Fix: `setup.sh dev` and `prod` stopped at the phase-1 download with HTTP 403.

- The Hermez file is now fetched from `https://circom.info/`, the location listed in the
  snarkjs README on master. The Google bucket used in 0.1.0
  (`storage.googleapis.com/zkevm/ptau`, still listed in the README of the snarkjs 0.7.6
  npm package) answers 403 since September 2026 (iden3/snarkjs issue 636). Same file,
  same blake2b.
- `PTAU_URL=<url>` downloads the file from another location. The blake2b check applies.
- A failed download now prints the three ways out (`PTAU_URL`, `PTAU`, `LOCAL_PTAU=1`)
  and leaves no partial file.
- Circuit, contracts, shipped verifier and fixture are unchanged.

Not exercised: the download from circom.info (unreachable from the build environment).
The failure path and the blake2b rejection of a wrong file were tested.

## 0.1.0 (2026-11-30)

First version.

- Circuit `TitleSha256(4)`: private title (0..247 bytes) and length, public SHA-256 digest
  as two 128-bit limbs. Variable-length SHA-256 on top of circomlib `Sha256compression`.
  123201 constraints with `--O2`.
- `scripts/setup.sh`: `dev` (public beacon, forgeable), `prod` (local phase-2
  contribution), `init` / `finalize` for several contributors. Hermez phase 1 by default,
  `LOCAL_PTAU=1` for an offline dev setup.
- `scripts/prove.mjs`, `verify.mjs`, `call_verifier.mjs`, `gen_fixture.mjs`.
- `scripts/test_circuit.mjs`: every length 0..247 against node:crypto (`--all-lengths`),
  rejected inputs, single-wire mutation sweep on the R1CS, length selector mutants.
- `src/TitleSha256Verifier.sol` over the snarkjs `Groth16Verifier.sol`, `DEV_SETUP` flag.
- Forge tests on a real proof of the reference title, `script/Deploy.s.sol` with a guard
  against deploying a dev key on a live chain.
- Shipped `Groth16Verifier.sol` and `test/fixtures/proof.json` come from
  `LOCAL_PTAU=1 scripts/setup.sh dev`.

Not exercised in this version: the download of the Hermez file and its blake2b check on
the real file (host unreachable from the build environment). `prod`, `init` and `finalize`
were run with `PTAU=` pointing to the locally generated phase 1.
