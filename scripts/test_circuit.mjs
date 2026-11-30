// Circuit tests, no proving key needed (only build/*.r1cs, *.sym, *.wasm).
//
//  1. correctness at every SHA-256 padding boundary, against node:crypto
//  2. bad inputs are rejected by the witness generator
//  3. mutation sweep on the R1CS: flipping any single wire of a valid witness
//     must break a constraint (catches free / under-constrained wires)
//  4. the length selector cannot be moved or cleared
//
// usage: node scripts/test_circuit.mjs [--all-lengths]
import { randomBytes } from "node:crypto";
import { createReadStream, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import * as snarkjs from "snarkjs";
import { EXAMPLE_TITLE, P, buildInput, maxLen, requireFiles, run, sha256Hex } from "./lib.mjs";

const tmp = mkdtempSync(path.join(os.tmpdir(), "title-sha256-"));
const wtnsFile = path.join(tmp, "w.wtns");
let failures = 0;

function report(ok, label) {
    console.log(`${ok ? "ok  " : "FAIL"} ${label}`);
    if (!ok) failures++;
}

// The circom wasm prints its assert trace on stderr, keep expected failures quiet.
async function quiet(fn) {
    const saved = [console.log, console.error];
    console.log = console.error = () => {};
    try {
        return await fn();
    } finally {
        [console.log, console.error] = saved;
    }
}

async function witness(input) {
    await snarkjs.wtns.calculate(input, P.wasm, wtnsFile);
    return snarkjs.wtns.exportJson(wtnsFile);
}

async function rejects(input) {
    try {
        await quiet(() => snarkjs.wtns.calculate(input, P.wasm, wtnsFile));
        return false;
    } catch {
        return true;
    }
}

// ---------------------------------------------------------------- R1CS ----
function readR1cs(file) {
    const buf = readFileSync(file);
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    if (buf.toString("latin1", 0, 4) !== "r1cs") throw new Error("not an r1cs file");
    const sections = {};
    let pos = 12;
    for (let i = 0; i < dv.getUint32(8, true); i++) {
        const type = dv.getUint32(pos, true);
        const size = Number(dv.getBigUint64(pos + 4, true));
        sections[type] = pos + 12;
        pos += 12 + size;
    }
    const big = (at, n) => BigInt("0x" + Buffer.from(buf.subarray(at, at + n)).reverse().toString("hex"));

    let h = sections[1];
    const n8 = dv.getUint32(h, true);
    const prime = big(h + 4, n8);
    h += 4 + n8;
    const nWires = dv.getUint32(h, true);
    const nConstraints = dv.getUint32(h + 24, true);

    let c = sections[2];
    const readLC = () => {
        const n = dv.getUint32(c, true);
        c += 4;
        const idx = new Uint32Array(n);
        const coef = new Array(n);
        for (let i = 0; i < n; i++) {
            idx[i] = dv.getUint32(c, true);
            coef[i] = big(c + 4, n8);
            c += 4 + n8;
        }
        return { idx, coef };
    };
    const constraints = new Array(nConstraints);
    for (let i = 0; i < nConstraints; i++) constraints[i] = [readLC(), readLC(), readLC()];
    return { prime, nWires, constraints };
}

function makeChecker(r1cs) {
    const p = r1cs.prime;
    const ev = (lc, w) => {
        let acc = 0n;
        for (let i = 0; i < lc.idx.length; i++) acc += lc.coef[i] * w[lc.idx[i]];
        return acc % p;
    };
    const holds = (k, w) => {
        const [a, b, c] = r1cs.constraints[k];
        return (ev(a, w) * ev(b, w) - ev(c, w)) % p === 0n;
    };
    // wire -> constraints it appears in
    const touching = Array.from({ length: r1cs.nWires }, () => []);
    r1cs.constraints.forEach((abc, k) => {
        const seen = new Set();
        for (const lc of abc) for (const i of lc.idx) seen.add(i);
        for (const i of seen) touching[i].push(k);
    });
    return { p, holds, touching };
}

// name -> wire index for the labels matching `filter` (wire -1 = optimized away)
async function symbols(filter) {
    const out = new Map();
    const rl = readline.createInterface({ input: createReadStream(P.sym) });
    for await (const line of rl) {
        const [, wire, , name] = line.split(",");
        if (filter(name)) out.set(name, Number(wire));
    }
    return out;
}

// ---------------------------------------------------------------- tests ----
async function main() {
    requireFiles(P.r1cs, P.sym, P.wasm);
    const N = maxLen();
    console.log(`circuit accepts titles of 0..${N} bytes\n`);

    // 1. padding boundaries -------------------------------------------------
    // The witness generator asserts every constraint, including hash === digest, so
    // a witness for (random message, node:crypto digest) means the circuit agrees.
    // Boundary lengths are also checked against the r1cs file with snarkjs.
    const boundary = new Set([0, 1, 2, N - 1, N]);
    for (let q = 0; 64 * q <= N + 9; q++) {
        for (const d of [-10, -9, -8, -1, 0, 1]) {
            const l = 64 * q + d;
            if (l >= 0 && l <= N) boundary.add(l);
        }
    }
    const allLengths = process.argv.includes("--all-lengths");
    const lengths = allLengths
        ? Array.from({ length: N + 1 }, (_, i) => i)
        : [...boundary].sort((a, b) => a - b);
    const bad = [];
    for (const l of lengths) {
        const msg = randomBytes(l);
        try {
            await quiet(() => witness(buildInput(msg, sha256Hex(msg))));
            if (boundary.has(l) && !(await snarkjs.wtns.check(P.r1cs, wtnsFile))) bad.push(l);
        } catch {
            bad.push(l);
        }
    }
    report(bad.length === 0,
        `digest matches node:crypto for ${allLengths ? `all lengths 0..${N}` : `lengths ${lengths.join(" ")}`}` +
        (bad.length ? `, failed at ${bad.join(" ")}` : ""));

    const title = Buffer.from(EXAMPLE_TITLE, "utf8");
    const digest = sha256Hex(title);
    const good = buildInput(title, digest);
    const w0 = await witness(good);
    report(await snarkjs.wtns.check(P.r1cs, wtnsFile), `example title (${title.length} bytes) -> ${digest}`);

    // 2. bad inputs ---------------------------------------------------------
    const mut = (f) => {
        const x = structuredClone(good);
        f(x);
        return x;
    };
    const flipped = (BigInt("0x" + digest) ^ 1n).toString(16).padStart(64, "0");
    report(await rejects(buildInput(title, flipped)), "rejects a digest with one flipped bit");
    report(await rejects(buildInput(Buffer.from(EXAMPLE_TITLE + " "), digest)), "rejects another title for the same digest");
    report(await rejects(mut((x) => (x.len = String(title.length - 1)))), "rejects len - 1 (non-zero byte past len)");
    report(await rejects(mut((x) => (x.len = String(title.length + 1)))), "rejects len + 1");
    report(await rejects(mut((x) => (x.len = String(N + 1)))), "rejects len = max + 1");
    report(await rejects(mut((x) => (x.len = "-1"))), "rejects len = -1 mod p");
    report(await rejects(mut((x) => (x.title[N - 1] = "1"))), "rejects a non-zero byte after the title");
    report(await rejects(mut((x) => (x.title[0] = String(256 + title[0])))), "rejects a byte >= 256");
    report(await rejects(mut((x) => (x.hash[1] = (BigInt(x.hash[1]) + (1n << 128n)).toString()))), "rejects a limb >= 2^128");

    // 3. mutation sweep -----------------------------------------------------
    const t0 = Date.now();
    const r1cs = readR1cs(P.r1cs);
    const { p, holds, touching } = makeChecker(r1cs);
    const w = w0.map(BigInt);
    let sane = w.length === r1cs.nWires;
    for (let k = 0; sane && k < r1cs.constraints.length; k++) sane = holds(k, w);
    report(sane, `own r1cs checker accepts the witness (${r1cs.constraints.length} constraints, ${r1cs.nWires} wires)`);

    const free = [];
    for (let i = 1; i < r1cs.nWires; i++) {
        const orig = w[i];
        w[i] = orig <= 1n ? 1n - orig : (orig + 1n) % p;
        if (touching[i].every((k) => holds(k, w))) free.push(i);
        w[i] = orig;
    }
    report(free.length === 0,
        `mutation sweep: ${r1cs.nWires - 1} single-wire flips, ${free.length} undetected ` +
        `(${((Date.now() - t0) / 1000).toFixed(1)} s)`);
    if (free.length) console.log("     undetected wires:", free.slice(0, 20).join(" "));

    // 4. length selector ----------------------------------------------------
    // With --O2 the linear constraint sum(eq) = 1 eliminates one eq wire (it becomes
    // 1 - sum of the others, wire -1 in the .sym file). Writes to it are skipped: the
    // substituted expression follows the other wires by itself.
    const eq = await symbols((n) => n.startsWith("main.h.eq["));
    const wire = (i) => eq.get(`main.h.eq[${i}]`);
    const set = (i, v) => {
        if (wire(i) > 0) w[wire(i)] = v;
    };
    const eqConstraints = [...new Set([...eq.values()].filter((x) => x > 0).flatMap((x) => touching[x]))];
    const len = title.length;
    const eliminated = [...eq.values()].filter((x) => x <= 0).length;
    let okSel = eq.size === N + 1 && eliminated <= 1 && wire(len) > 0 && w[wire(len)] === 1n;
    let moved = 0;
    for (let j = 0; okSel && j <= N; j++) {
        if (j === len) continue;
        set(len, 0n);
        set(j, 1n);
        if (eqConstraints.every((k) => holds(k, w))) okSel = false;
        set(len, 1n);
        set(j, 0n);
        moved++;
    }
    report(okSel, `length selector: moving the one-hot bit to any of the ${moved} other positions is rejected`);

    rmSync(tmp, { recursive: true, force: true });
    console.log(failures ? `\n${failures} FAILED` : "\nall circuit tests passed");
    return failures ? 1 : 0;
}

run(main);
