pragma circom 2.1.6;

include "sha256_var.circom";

// Statement: "I know a title (at most 64*maxBlocks - 9 bytes) such that
// SHA-256(title) = hash".
//
//   private  title[MAXLEN]  UTF-8 bytes of the title, zero padded
//   private  len            byte length of the title
//   public   hash[2]        digest as two big-endian 128-bit limbs
//                           hash[0] = digest[0..15], hash[1] = digest[16..31]
//
// The relation is a hard constraint: no witness exists for a wrong title, so a
// valid proof is the "true" answer. There is no boolean output signal.
template TitleSha256(maxBlocks) {
    var MAXLEN = 64 * maxBlocks - 9;

    signal input title[MAXLEN];
    signal input len;
    signal input hash[2];

    component h = Sha256VarBytes(maxBlocks);
    h.in <== title;
    h.len <== len;

    hash[0] === h.out[0];
    hash[1] === h.out[1];
}

// maxBlocks = 4: titles up to 247 bytes.
component main {public [hash]} = TitleSha256(4);
