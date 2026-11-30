// Shared helpers: paths, input encoding, proof formatting.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const NAME = "title_sha256";
export const BUILD = path.join(ROOT, "build");

export const P = {
    circuit: path.join(ROOT, "circuits", `${NAME}.circom`),
    r1cs: path.join(BUILD, `${NAME}.r1cs`),
    sym: path.join(BUILD, `${NAME}.sym`),
    wasm: path.join(BUILD, `${NAME}_js`, `${NAME}.wasm`),
    zkey: path.join(BUILD, `${NAME}_final.zkey`),
    vkey: path.join(BUILD, "verification_key.json"),
    proofDir: path.join(BUILD, "proof"),
    fixture: path.join(ROOT, "test", "fixtures", "proof.json"),
};

export const EXAMPLE_TITLE =
    "Quasi-polynomial quantum algorithms for integral lattices and module lattices " +
    "of small rank over power-of-two cyclotomic rings";

// Read maxBlocks from the main component so that the scripts follow the circuit.
export function maxBlocks() {
    const src = readFileSync(P.circuit, "utf8");
    const m = src.match(/component\s+main[^=]*=\s*TitleSha256\(\s*(\d+)\s*\)/);
    if (!m) throw new Error(`cannot find "component main = TitleSha256(n)" in ${P.circuit}`);
    return Number(m[1]);
}

export function maxLen() {
    return 64 * maxBlocks() - 9;
}

export function sha256Hex(bytes) {
    return createHash("sha256").update(bytes).digest("hex");
}

// Accepts the output of sha256sum, with or without 0x. Returns 64 lowercase hex chars.
export function normalizeDigest(s) {
    const h = String(s).trim().split(/\s+/)[0].replace(/^0x/i, "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(h)) throw new Error(`not a SHA-256 digest: "${s}"`);
    return h;
}

// Public signals of the circuit for a digest: two big-endian 128-bit limbs.
export function digestToSignals(digestHex) {
    const h = normalizeDigest(digestHex);
    return [BigInt("0x" + h.slice(0, 32)).toString(), BigInt("0x" + h.slice(32)).toString()];
}

// Circuit input. title is any string (encoded as UTF-8, exactly what `echo -n` emits)
// or a Buffer of raw bytes.
export function buildInput(title, digestHex) {
    const bytes = Buffer.isBuffer(title) ? title : Buffer.from(title, "utf8");
    const n = maxLen();
    if (bytes.length > n) {
        throw new Error(`the secret is ${bytes.length} bytes, the circuit accepts at most ${n}`);
    }
    const padded = new Array(n).fill("0");
    for (let i = 0; i < bytes.length; i++) padded[i] = bytes[i].toString();
    return { title: padded, len: bytes.length.toString(), hash: digestToSignals(digestHex) };
}

const hex32 = (x) => "0x" + BigInt(x).toString(16).padStart(64, "0");

// Proof as the 8 words expected by TitleSha256Verifier.verify:
// [a.x, a.y, b.x1, b.x0, b.y1, b.y0, c.x, c.y] (G2 coordinates in EVM order).
export function proofToWords(proof) {
    const a = proof.pi_a, b = proof.pi_b, c = proof.pi_c;
    return [a[0], a[1], b[0][1], b[0][0], b[1][1], b[1][0], c[0], c[1]].map(hex32);
}

export function requireFiles(...files) {
    const missing = files.filter((f) => !existsSync(f));
    if (missing.length) {
        const rel = missing.map((f) => path.relative(ROOT, f)).join(", ");
        throw new Error(`missing ${rel}: run "bash scripts/setup.sh dev" first`);
    }
}

export function loadJson(file) {
    return JSON.parse(readFileSync(file, "utf8"));
}

// snarkjs keeps worker threads alive, exit explicitly once done.
export function run(main) {
    main().then(
        (code) => process.exit(code ?? 0),
        (e) => {
            console.error("error:", e.message);
            process.exit(2);
        },
    );
}
