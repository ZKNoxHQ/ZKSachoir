// On-chain check of a proof: eth_call to TitleSha256Verifier.verify through `cast`.
// Prints true or false. Nothing is signed or sent.
import { spawnSync } from "node:child_process";
import path from "node:path";
import { parseArgs } from "node:util";
import { P, loadJson, normalizeDigest, requireFiles, run } from "./lib.mjs";

const USAGE = `usage:
  node scripts/call_verifier.mjs --contract <address> [--rpc-url <url>] [--dir <proof dir>]

  --contract  deployed TitleSha256Verifier
  --rpc-url   JSON-RPC endpoint (default: $ETH_RPC_URL)
  --dir       directory holding calldata.json (default build/proof)

exit code: 0 = true, 1 = false, 2 = error`;

async function main() {
    const { values: v } = parseArgs({
        options: {
            contract: { type: "string" },
            "rpc-url": { type: "string", default: process.env.ETH_RPC_URL },
            dir: { type: "string", default: P.proofDir },
            help: { type: "boolean", short: "h" },
        },
    });
    if (v.help || !v.contract || !v["rpc-url"]) {
        console.error(USAGE);
        return 2;
    }
    const file = path.join(v.dir, "calldata.json");
    requireFiles(file);
    const { digest, proof } = loadJson(file);
    if (!Array.isArray(proof) || proof.length !== 8) throw new Error(`${file}: proof must hold 8 words`);

    const r = spawnSync(
        "cast",
        [
            "call", v.contract, "verify(bytes32,uint256[8])(bool)",
            "0x" + normalizeDigest(digest), `[${proof.join(",")}]`,
            "--rpc-url", v["rpc-url"],
        ],
        { encoding: "utf8" },
    );
    if (r.error) throw new Error(`cannot run cast (${r.error.code}), is Foundry installed?`);
    if (r.status !== 0) throw new Error(r.stderr.trim());

    const out = r.stdout.trim();
    console.log(out);
    return out === "true" ? 0 : 1;
}

run(main);
