// Verifier side. Checks a proof against the public input (the SHA-256 digest) and
// the verification key. Nothing else is read: no secret, no public.json.
import { existsSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import * as snarkjs from "snarkjs";
import { P, digestToSignals, loadJson, normalizeDigest, requireFiles, run } from "./lib.mjs";

const USAGE = `usage:
  node scripts/verify.mjs <hash> [<proof.json>]

Prints true if the proof shows knowledge of a string whose SHA-256 is <hash>,
false otherwise.

  <hash>        digest as printed by sha256sum or prove.mjs (0x prefix accepted)
  <proof.json>  proof file (default build/proof/proof.json)
  --vkey <file> verification key (default build/verification_key.json)

exit code: 0 = true, 1 = false, 2 = error`;

async function main() {
    const { values: v, positionals } = parseArgs({
        allowPositionals: true,
        options: {
            vkey: { type: "string", default: P.vkey },
            help: { type: "boolean", short: "h" },
            // 0.1.x names, still accepted
            hash: { type: "string" },
            dir: { type: "string" },
        },
    });
    const hash = v.hash ?? positionals.shift();
    const proofFile = positionals.shift() ?? path.join(v.dir ?? P.proofDir, "proof.json");
    if (v.help || hash === undefined || positionals.length) {
        console.error(USAGE);
        return 2;
    }
    const digest = normalizeDigest(hash);
    requireFiles(v.vkey);
    if (!existsSync(proofFile)) throw new Error(`no proof file at ${proofFile}`);

    const ok = await snarkjs.groth16.verify(loadJson(v.vkey), digestToSignals(digest), loadJson(proofFile));
    console.log(ok ? "true" : "false");
    return ok ? 0 : 1;
}

run(main);
