#!/usr/bin/env bash
# Groth16 setup for circuits/title_sha256.circom.
#
#   scripts/setup.sh dev               phase 2 from a public beacon. Reproducible and
#                                      INSECURE: anyone can forge proofs for this key.
#   scripts/setup.sh prod              one local phase-2 contribution
#   scripts/setup.sh init              initial zkey only, other people then contribute
#   scripts/setup.sh finalize <zkey>   close phase 2 on <zkey> and export everything
#
# dev, prod and finalize end by writing src/Groth16Verifier.sol, src/SetupInfo.sol,
# build/verification_key.json and test/fixtures/proof.json.
#
# Phase 1 is the Hermez ceremony file, downloaded once into build/ (144 MB).
# env  LOCAL_PTAU=1   dev only: no download, phase 1 from the public beacon as well
#                     (slow: 2^17 powers are computed locally)
#      PTAU_URL=<url> download the Hermez file from this location instead
#      PTAU=<file>    use this prepared phase-1 file
#      BEACON=<hex>   public randomness applied as last phase-2 step (prod, finalize)
set -euo pipefail

cd "$(dirname "$0")/.."

NAME=title_sha256
POWER=17 # 123201 constraints < 2^17
BUILD=build
SNARKJS=./node_modules/.bin/snarkjs

LOCAL_PTAU_FILE=$BUILD/pot${POWER}_local.ptau
DEV_BEACON=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
HEZ_PTAU=$BUILD/powersOfTau28_hez_final_${POWER}.ptau
# Location listed in the snarkjs README (master). The former Google bucket
# storage.googleapis.com/zkevm/ptau answers 403 since September 2026.
HEZ_URL=${PTAU_URL:-https://circom.info/powersOfTau28_hez_final_${POWER}.ptau}
# blake2b-512 of the Hermez file, from the snarkjs README. Any mirror will do,
# the file is accepted only if this hash matches.
HEZ_B2=6247a3433948b35fbfae414fa5a9355bfb45f56efa7ab4929e669264a0258976741dfbe3288bfb49828e5df02c2e633df38d2245e30162ae7e3bcca5b8b49345

say() { printf '\n== %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# snark <output file> <snarkjs args>. snarkjs can log an error and still exit 0,
# so the output file is removed first and must exist afterwards.
snark() {
    local out=$1
    shift
    rm -f "$out"
    $SNARKJS "$@"
    [ -s "$out" ] || die "snarkjs $1 $2 failed, $out was not written"
}

preflight() {
    command -v circom >/dev/null || die "circom not found (https://docs.circom.io/getting-started/installation/)"
    command -v node >/dev/null || die "node not found"
    [ -x "$SNARKJS" ] || die "snarkjs not installed, run: npm install"
    mkdir -p "$BUILD"
}

compile() {
    say "compile ($(circom --version))"
    circom circuits/$NAME.circom --r1cs --wasm --sym --O2 -l node_modules -o "$BUILD"
}

# phase1 <dev|prod>: sets PTAU
phase1() {
    if [ -n "${PTAU:-}" ]; then
        [ -f "$PTAU" ] || die "PTAU=$PTAU: no such file"
        return 0
    fi
    if [ "${LOCAL_PTAU:-0}" = 1 ]; then
        [ "$1" = dev ] || die "LOCAL_PTAU=1 is for dev only"
        ptau_local
    else
        ptau_hermez
    fi
}

ptau_local() {
    PTAU=$LOCAL_PTAU_FILE
    [ -f "$PTAU" ] && return 0
    say "phase 1, local: 2^$POWER powers from a public beacon (slow)"
    snark "$BUILD/pot_0.ptau" powersoftau new bn128 $POWER "$BUILD/pot_0.ptau"
    snark "$BUILD/pot_1.ptau" powersoftau beacon "$BUILD/pot_0.ptau" "$BUILD/pot_1.ptau" $DEV_BEACON 10 -n="dev beacon"
    snark "$BUILD/pot_2.ptau" powersoftau prepare phase2 "$BUILD/pot_1.ptau" "$BUILD/pot_2.ptau"
    mv "$BUILD/pot_2.ptau" "$PTAU"
    rm -f "$BUILD/pot_0.ptau" "$BUILD/pot_1.ptau"
}

ptau_hermez() {
    PTAU=$HEZ_PTAU
    if [ ! -f "$PTAU" ]; then
        say "phase 1, Hermez ceremony: download (144 MB) from $HEZ_URL"
        if ! curl -L --fail --retry 2 -o "$PTAU.part" "$HEZ_URL"; then
            rm -f "$PTAU.part"
            cat >&2 <<EOF
error: cannot download $HEZ_URL
  set PTAU_URL=<url> to fetch the same file elsewhere (its blake2b is checked),
  or PTAU=<file> to use a prepared phase-1 file you already have,
  or LOCAL_PTAU=1 with "dev" to compute a throwaway phase 1 locally.
EOF
            exit 1
        fi
        mv "$PTAU.part" "$PTAU"
    fi
    say "phase 1: blake2b check"
    local got
    got=$(node --input-type=module -e '
        import { createHash } from "node:crypto";
        import { createReadStream } from "node:fs";
        const h = createHash("blake2b512");
        for await (const c of createReadStream(process.argv[1])) h.update(c);
        console.log(h.digest("hex"));' "$PTAU")
    [ "$got" = "$HEZ_B2" ] || die "$PTAU: blake2b mismatch, delete it and retry"
    echo "ok"
}

zkey_init() {
    say "phase 2: initial zkey"
    snark "$BUILD/${NAME}_0000.zkey" groth16 setup "$BUILD/$NAME.r1cs" "$PTAU" "$BUILD/${NAME}_0000.zkey"
}

# finish <dev|prod> <last zkey>
finish() {
    local mode=$1 last=$2 final=$BUILD/${NAME}_final.zkey
    if [ "$last" -ef "$final" ]; then
        [ "$mode" = prod ] && [ -z "${BEACON:-}" ] || die "$last is the output file, pass another zkey"
    elif [ "$mode" = dev ]; then
        say "phase 2, dev: public beacon"
        snark "$final" zkey beacon "$last" "$final" $DEV_BEACON 10 -n="dev beacon"
    elif [ -n "${BEACON:-}" ]; then
        say "phase 2: final beacon"
        snark "$final" zkey beacon "$last" "$final" "$BEACON" 10 -n="final beacon"
    else
        cp "$last" "$final"
    fi

    say "verify zkey against r1cs and phase 1"
    $SNARKJS zkey verify "$BUILD/$NAME.r1cs" "$PTAU" "$final" | tee "$BUILD/zkey_verify.log"
    grep -q "ZKey Ok!" "$BUILD/zkey_verify.log" || die "zkey verification failed"

    say "export verification key and Solidity verifier"
    snark "$BUILD/verification_key.json" zkey export verificationkey "$final" "$BUILD/verification_key.json"
    snark src/Groth16Verifier.sol zkey export solidityverifier "$final" src/Groth16Verifier.sol

    local dev=false
    if [ "$mode" = dev ]; then dev=true; fi
    cat >src/SetupInfo.sol <<EOF
// SPDX-License-Identifier: GPL-3.0
// Generated by scripts/setup.sh ($mode). Do not edit.
pragma solidity ^0.8.20;

library SetupInfo {
    /// true: Groth16Verifier.sol comes from the reproducible dev setup. Its toxic
    /// waste is public, anyone can forge proofs. Local chains and tests only.
    bool internal constant DEV = $dev;
}
EOF

    say "forge fixture"
    node scripts/gen_fixture.mjs

    say "done ($mode)"
    if [ "$mode" = dev ]; then
        echo "DEV setup: do not deploy this verifier on a live network."
    fi
    echo "next: forge test"
}

case "${1:-}" in
dev)
    preflight
    compile
    phase1 dev
    zkey_init
    finish dev "$BUILD/${NAME}_0000.zkey"
    ;;
prod)
    preflight
    compile
    phase1 prod
    zkey_init
    say "phase 2: local contribution"
    entropy=$(head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n')
    snark "$BUILD/${NAME}_0001.zkey" zkey contribute "$BUILD/${NAME}_0000.zkey" "$BUILD/${NAME}_0001.zkey" \
        --name="$(whoami)@$(hostname)" -e="$entropy"
    unset entropy
    finish prod "$BUILD/${NAME}_0001.zkey"
    ;;
init)
    preflight
    compile
    phase1 prod
    zkey_init
    say "initial zkey ready: $BUILD/${NAME}_0000.zkey"
    echo "each contributor: npx snarkjs zkey contribute <in.zkey> <out.zkey> --name=<who>"
    echo "then:             bash scripts/setup.sh finalize <last.zkey>"
    ;;
finalize)
    [ -f "${2:-}" ] || die "usage: scripts/setup.sh finalize <zkey>"
    preflight
    [ -f "$BUILD/$NAME.r1cs" ] || die "$BUILD/$NAME.r1cs missing, run init first"
    phase1 prod
    finish prod "$2"
    ;;
*)
    sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
