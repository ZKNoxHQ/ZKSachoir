// Prover side. Takes the secret, computes its SHA-256 and a proof that the secret
// is known. Prints the hash (the public input), writes the proof to a file.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import * as snarkjs from "snarkjs";
import { P, buildInput, digestToSignals, loadJson, normalizeDigest, proofToWords, requireFiles, run, sha256Hex } from "./lib.mjs";

const USAGE = `usage:
  node scripts/prove.mjs '<secret>'
  node scripts/prove.mjs --file <path>
  echo -n '<secret>' | node scripts/prove.mjs --stdin

Any byte string of 0 to 247 bytes. A string given on the command line is encoded
as UTF-8, exactly what "echo -n '<secret>' | sha256sum" hashes. --file and --stdin
take the bytes as they are, trailing newline included if there is one.

stdout  the SHA-256 of the secret, to hand to the verifier
files   build/proof/proof.json (the proof), public.json, calldata.json

  --out <dir>   write the files there instead of build/proof
  --hash <hex>  claim this digest instead of the computed one. Prints "false"
                (exit code 1) if it is not the SHA-256 of the secret.

A secret starting with "-" must go through --file or --stdin.
exit code: 0 = proof written, 1 = false, 2 = error`;

// secret: Buffer. Returns { ok: false, actual } when the circuit has no witness.
export async function prove(secret, digestHex) {
    requireFiles(P.wasm, P.zkey, P.vkey);
    const digest = normalizeDigest(digestHex);
    const input = buildInput(secret, digest);

    let res;
    const saved = [console.log, console.error];
    console.log = console.error = () => {}; // hide the circom assert trace
    try {
        res = await snarkjs.groth16.fullProve(input, P.wasm, P.zkey);
    } catch (e) {
        const actual = sha256Hex(secret);
        if (actual === digest) throw e; // not a constraint failure
        return { ok: false, digest, actual };
    } finally {
        [console.log, console.error] = saved;
    }

    const { proof, publicSignals } = res;
    const expected = digestToSignals(digest);
    if (publicSignals.length !== 2 || publicSignals.some((s, i) => s !== expected[i])) {
        throw new Error("public signals do not encode the digest");
    }
    if (!(await snarkjs.groth16.verify(loadJson(P.vkey), publicSignals, proof))) {
        throw new Error("proof rejected by build/verification_key.json (zkey and vkey out of sync?)");
    }
    return {
        ok: true,
        digest,
        proof,
        publicSignals,
        calldata: { digest: "0x" + digest, proof: proofToWords(proof) },
    };
}

async function main() {
    const { values: v, positionals } = parseArgs({
        allowPositionals: true,
        options: {
            file: { type: "string" },
            stdin: { type: "boolean" },
            hash: { type: "string" },
            out: { type: "string", default: P.proofDir },
            help: { type: "boolean", short: "h" },
            // 0.1.x names, still accepted
            title: { type: "string" },
            "title-file": { type: "string" },
        },
    });
    const file = v.file ?? v["title-file"];
    const sources = [
        positionals.length === 1 ? () => Buffer.from(positionals[0], "utf8") : null,
        v.title !== undefined ? () => Buffer.from(v.title, "utf8") : null,
        file !== undefined ? () => readFileSync(file) : null,
        v.stdin ? () => readFileSync(0) : null,
    ].filter(Boolean);
    if (v.help || sources.length !== 1 || positionals.length > 1) {
        console.error(USAGE);
        return 2;
    }
    const secret = sources[0]();

    const r = await prove(secret, v.hash ?? sha256Hex(secret));
    if (!r.ok) {
        console.log("false");
        console.error(`no witness: SHA-256(secret) = ${r.actual}`);
        console.error(`            claimed digest  = ${r.digest}`);
        return 1;
    }

    mkdirSync(v.out, { recursive: true });
    const write = (name, obj) => writeFileSync(path.join(v.out, name), JSON.stringify(obj, null, 2) + "\n");
    write("proof.json", r.proof);
    write("public.json", r.publicSignals);
    write("calldata.json", r.calldata);

    console.log(r.digest);
    const dir = path.relative(process.cwd(), path.resolve(v.out)) || ".";
    console.error(`secret  ${secret.length} bytes`);
    console.error(`proof   ${path.join(dir, "proof.json")}`);
    return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) run(main);
