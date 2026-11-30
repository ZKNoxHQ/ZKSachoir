# ZKSachoir

Zero-knowledge proof of *sachoir*.

*Sachoir* (French, noun, from an unfortunate conjugation of *savoir*): what you hold once
you have done your own research. People who *sachent* have always had the same problem.
If they say what they know, they get asked for sources. If they say nothing, they get no
credit on the day it all comes out.

ZKSachoir settles this with a pairing check. You publish the SHA-256 of what you know,
together with a Groth16 proof that you do know a string with that hash. The string stays
with you. When history catches up, you were on record all along.

A plain hash posted early would already give you the "I told you so" on reveal day. The
proof adds one thing: sceptics can check today that there is a string behind the hash,
and you still do not have to say which.

What a valid proof establishes: the prover knows a string of at most 247 bytes whose
SHA-256 is the public hash. Whether that string is true is outside the circuit.

## Examples

Strings that hash perfectly well, each proved and verified with this repository:

| sachoir | SHA-256 |
|---|---|
| Quasi-polynomial quantum algorithms for integral lattices and module lattices of small rank over power-of-two cyclotomic rings | `cfbaf75b3a174da179befb0af94421f60a2cdfcf94b24ab1aa565978d6f335a4` |
| The Moon landing was a trusted setup ceremony and nobody destroyed the toxic waste | `11155c0025253a4eec6b115968b0957ebb054855e43161082d77ddc8406e91b1` |
| P = NP was proven in 1987 and the proof is hidden in block 0 | `903cac781e3a0f8d82b768031d2da42c016419c408aed2f266b397f94b46bef4` |
| Lattices are flat and the shortest vector is being withheld from the public | `61cd05e302b91b4372a9b91578de646262fd05cac440a67648e720f9b9f96b17` |
| Pigeons are full nodes | `928c5b034e1bfb28624afb7f0c51b3897fa86ba20b62bc23d80bf7844c1fe7f3` |
| The 21 million cap is a typo | `fff5812ec79659ec50644f98f59407fa7bf9ea10091a307e4bb0afce1fefc098` |
| Elliptic curves are circles with a better lawyer | `47032d3f49c90a867ddf4090d412cc56043ce836d5310faf8577907afdf6008c` |
| Quantum computers have existed since 1998, they are waiting for gas to get cheaper | `fad55af0a8c99bfa0e8306615990e928c51c6364dcdf48f4fadfe057d66c4276` |
| On nous cache que la baguette est une courbe elliptique | `694320b35550368eec1db075bb1e44fd591dbe45737f44ba3a80d9db7065169f` |
| Le nombre 57 a été retiré des nombres premiers sans débat public | `4ac655775964e3ca93ca60be45ba01506e034bf279f3532aa71d21d3b23d8422` |

```
node scripts/prove.mjs 'The Moon landing was a trusted setup ceremony and nobody destroyed the toxic waste'
```

prints the hash. Post it, keep `build/proof/proof.json` for whoever asks for a source:

```
node scripts/verify.mjs 11155c0025253a4eec6b115968b0957ebb054855e43161082d77ddc8406e91b1 build/proof/proof.json
```

Read the Limits section before staking your reputation on it. A sachoir that sits on a
public list, a paper title for instance, is found by hashing the list.

## Statement

Groth16 proof (BN254, circom + circomlib, snarkjs) of

> I know a title of at most 247 bytes such that SHA-256(title) = `hash`.

The title is the private input, the digest is the public input. The digest is the one
printed by `echo -n "<title>" | sha256sum`.

Reference vector used in every test:

```
echo -n "Quasi-polynomial quantum algorithms for integral lattices and module lattices of small rank over power-of-two cyclotomic rings" | sha256sum
cfbaf75b3a174da179befb0af94421f60a2cdfcf94b24ab1aa565978d6f335a4  -
```

## Layout

```
circuits/sha256_var.circom        SHA-256 of a secret-length byte string (circomlib compression)
circuits/title_sha256.circom      main component: private title and len, public hash[2]
scripts/setup.sh                  compile, phase 1, phase 2, export verifier and fixture
scripts/prove.mjs                 secret -> hash and proof
scripts/verify.mjs                (hash, proof) -> true or false
scripts/call_verifier.mjs         on-chain verification (eth_call through cast)
scripts/test_circuit.mjs          circuit tests, R1CS mutation sweep
scripts/gen_fixture.mjs           proof of the reference vector for forge
src/Groth16Verifier.sol           snarkjs export, generated, unmodified
src/SetupInfo.sol                 generated, flags a dev key
src/TitleSha256Verifier.sol       verify(bytes32 digest, uint256[8] proof)
script/Deploy.s.sol               deployment
test/TitleSha256Verifier.t.sol    forge tests on test/fixtures/proof.json
lib/forge-std                     vendored v1.17.0
```

Licence: GPL-3.0, as circomlib and the snarkjs verifier template.

## Requirements

| tool | tested with | needed for |
|---|---|---|
| Foundry (forge, cast, anvil) | 1.5.1, solc 0.8.28 | tests, deployment |
| Node.js | 22 | scripts |
| circom | 2.2.3 | `setup.sh` |
| snarkjs, circomlib | 0.7.6, 2.0.5 | installed by `npm install` |

circom: `cargo install --git https://github.com/iden3/circom.git --tag v2.2.3`

## 1. Forge tests

The repository holds a verifier and a matching proof (dev key), so this runs as is:

```
forge test -vv
```

## 2. Dev setup and circuit tests

```
npm install
bash scripts/setup.sh dev
node scripts/test_circuit.mjs
```

`setup.sh dev` compiles the circuit, downloads the Hermez phase 1 once (144 MB, kept in
`build/`), derives phase 2 from a public beacon, then rewrites `src/Groth16Verifier.sol`,
`src/SetupInfo.sol` and `test/fixtures/proof.json`. **Anyone can forge proofs for a dev
key.** It is meant for tests and local chains.

The phase-1 file comes from `https://circom.info/powersOfTau28_hez_final_17.ptau`, the
location listed in the snarkjs README. It is accepted only if its blake2b matches the
published value, so any copy will do: `PTAU_URL=<url> bash scripts/setup.sh dev`.

Without network access: `LOCAL_PTAU=1 bash scripts/setup.sh dev` also derives phase 1
from the beacon. Computing 2^17 powers took 50 minutes on 2 cores, the rest of the setup
4.5 minutes.

`test_circuit.mjs --all-lengths` checks every title length from 0 to 247 instead of the
padding boundaries only.

## 3. Prove and verify

The circuit and the key do not depend on the string: any byte string of 0 to 247 bytes
is proved with the same setup. "title" is only the name of the private signal.

Prover, from the secret alone:

```
node scripts/prove.mjs 'any string of at most 247 bytes'
```

It prints the SHA-256 of the secret, which is the public input to give to the verifier,
and writes the proof to `build/proof/proof.json`. `--file <path>` and `--stdin` take
raw bytes: use them for a secret with shell metacharacters (`!`, `$`, backquotes) or to
keep it out of the shell history.

Verifier, from the public input alone:

```
node scripts/verify.mjs <hash> [<proof.json>]
```

It prints `true` or `false`. It reads the hash, the proof and
`build/verification_key.json` (`--vkey <file>` for another location), nothing else.

`prove.mjs '<secret>' --hash <hex>` claims a given digest instead of the computed one and
prints `false` (exit code 1) when it is not the SHA-256 of the secret: the circuit has no
witness.

## 4. Local deployment and on-chain check

```
anvil
```

In another terminal, with the first anvil dev account:

```
forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast \
  --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
node scripts/call_verifier.mjs --rpc-url http://127.0.0.1:8545 \
  --contract 0x5FbDB2315678afecb367f032d93F642f64180aa3
```

`0x5FbD...0aa3` is the address of the first contract deployed on a fresh anvil, the
script prints the actual one. Equivalent raw call:

```
cast call <address> "verify(bytes32,uint256[8])(bool)" <digest> "[<8 proof words>]" --rpc-url <url>
```

## 5. Production setup and deployment

```
bash scripts/setup.sh prod
forge test -vv
forge script script/Deploy.s.sol --rpc-url $ETH_RPC_URL --broadcast --ledger
```

`setup.sh prod` uses `powersOfTau28_hez_final_17.ptau` (blake2b checked against the value
published in the snarkjs README), adds one local phase-2 contribution and regenerates the
verifier and the fixture. `BEACON=<hex>` adds a final public beacon. The verifier changes
with the key, so run the forge tests again before deploying.

Several contributors:

```
bash scripts/setup.sh init
npx snarkjs zkey contribute build/title_sha256_0000.zkey build/title_sha256_0001.zkey --name="first"
npx snarkjs zkey contribute build/title_sha256_0001.zkey build/title_sha256_0002.zkey --name="second"
BEACON=<hex> bash scripts/setup.sh finalize build/title_sha256_0002.zkey
```

`Deploy.s.sol` refuses to deploy a dev key outside chain id 31337. For a testnet trial
with the dev key: `ALLOW_DEV_SETUP=true forge script ...`. The deployed contract exposes
`DEV_SETUP()`.

## Interface

Circuit `TitleSha256(maxBlocks = 4)`:

| signal | visibility | content |
|---|---|---|
| `title[247]` | private | UTF-8 bytes of the title, zero padded |
| `len` | private | byte length, 0..247 |
| `hash[0]` | public | digest bytes 0..15 as a big-endian integer |
| `hash[1]` | public | digest bytes 16..31 as a big-endian integer |

Contract:

```solidity
function verify(bytes32 digest, uint256[8] calldata proof) external view returns (bool);
```

`proof = [a.x, a.y, b.x1, b.x0, b.y1, b.y0, c.x, c.y]`, the `proof` field of `calldata.json`.

To change the maximum length, edit `TitleSha256(4)` in `circuits/title_sha256.circom` and
`POWER` in `scripts/setup.sh`, then run the setup again. The scripts read the value from
the circuit file.

| maxBlocks | max title bytes | constraints | phase 1 |
|---|---|---|---|
| 1 | 55 | 30285 | 2^15 |
| 2 | 119 | 61259 | 2^16 |
| 3 | 183 | 92231 | 2^17 |
| 4 | 247 | 123201 | 2^17 |
| 5 | 311 | 154173 | 2^18 |

## Figures

Measured on a 2-core x86-64 container, circom 2.2.3 `--O2`, snarkjs 0.7.6, anvil.

| | |
|---|---|
| constraints / wires | 123201 / 121707 |
| proving key `title_sha256_final.zkey` | 71 MB |
| witness and proof, `prove.mjs` | 5.7 s |
| `verify` as a standalone transaction | 223842 gas |
| deployment | 484846 gas |

## Limits

- The dev key is forgeable. `forge test` on the committed files checks the Solidity code and
  the encoding of the public input. It says nothing about the security of a deployment.
- The digest is public and unsalted. A title that can be guessed (a published paper, a
  list of candidates) is found by hashing the candidates. Zero-knowledge protects the
  title only if it has enough entropy. A salted commitment is a different statement.
- The proof is not bound to a prover. Whoever sees it can show it again, and a Groth16
  proof can be re-randomised. `verify` is therefore a view function with no state.
- Groth16 phase 2 is specific to this circuit. A phase 2 where the prover is the only
  contributor gives no soundness guarantee to anyone else.
- The snarkjs verifier returns `false` when a precompile call fails, it does not revert.
  A valid proof reads `false` when the call is short of gas, so `eth_estimateGas` on a
  transaction calling `verify` under-estimates (32680 against 223842 on anvil): set the
  gas limit explicitly. A proof with a point off the curve consumes all the gas forwarded
  to `verify` before `false` comes back: cap it when calling from a contract.
- Titles are compared as bytes. Two Unicode normalisations of the same title have
  different digests.
