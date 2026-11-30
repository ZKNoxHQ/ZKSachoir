// Proves the example title and writes test/fixtures/proof.json for the forge tests.
// Run by scripts/setup.sh each time the proving key changes.
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { EXAMPLE_TITLE, P, ROOT, run, sha256Hex } from "./lib.mjs";
import { prove } from "./prove.mjs";

async function main() {
    const title = Buffer.from(EXAMPLE_TITLE, "utf8");
    const r = await prove(title, sha256Hex(title));
    if (!r.ok) throw new Error("the example title has no witness");

    mkdirSync(path.dirname(P.fixture), { recursive: true });
    const fixture = { title: EXAMPLE_TITLE, digest: r.calldata.digest, proof: r.calldata.proof };
    writeFileSync(P.fixture, JSON.stringify(fixture, null, 2) + "\n");
    console.log(`${path.relative(ROOT, P.fixture)}  digest ${fixture.digest}`);
    return 0;
}

run(main);
