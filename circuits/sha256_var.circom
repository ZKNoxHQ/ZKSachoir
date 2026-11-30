pragma circom 2.1.6;

include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/sha256/constants.circom";
include "circomlib/circuits/sha256/sha256compression.circom";

// SHA-256 of a byte string of secret length len, 0 <= len <= 64*maxBlocks - 9.
//
//   in[i]  : message bytes, in[i] = 0 for i >= len (enforced)
//   len    : byte length
//   out[2] : digest as two big-endian 128-bit limbs (out[0] = bytes 0..15)
//
// FIPS 180-4 padding is built inside the circuit, the prover supplies only the
// message and its length. All maxBlocks compressions are evaluated and the
// chaining value after block q = (len + 8) \ 64 is selected, so the constraint
// system does not depend on len.
template Sha256VarBytes(maxBlocks) {
    var PADDED = 64 * maxBlocks;
    var MAXLEN = PADDED - 9;

    // The bit length must fit the last two bytes of the length field.
    assert(8 * MAXLEN < 65536);

    signal input in[MAXLEN];
    signal input len;
    signal output out[2];

    var i;
    var j;
    var k;
    var b;
    var w;

    // ---------------------------------------------------------------- eq ----
    // One-hot selector eq[i] = [len == i], i in [0, MAXLEN].
    //   eq[i] * (len - i) = 0  forces eq[i] = 0 wherever i != len
    //   sum(eq) = 1            forces len into [0, MAXLEN] and eq[len] = 1
    // This is also the range check on len.
    signal eq[MAXLEN + 1];
    var eqSum = 0;
    for (i = 0; i <= MAXLEN; i++) {
        eq[i] <-- (len == i) ? 1 : 0;
        eq[i] * (len - i) === 0;
        eqSum += eq[i];
    }
    eqSum === 1;

    // ------------------------------------------------------------- bytes ----
    // Range check every byte and force the bytes at positions >= len to zero.
    // ge = [len <= i] is the running sum of eq.
    component byteBits[MAXLEN];
    var ge = 0;
    for (i = 0; i < MAXLEN; i++) {
        byteBits[i] = Num2Bits(8);
        byteBits[i].in <== in[i];
        ge += eq[i];
        ge * in[i] === 0;
    }

    // ----------------------------------------------------------- padding ----
    // Padded message bits, MSB first inside each byte. Every entry is a linear
    // combination of byteBits and eq. For a satisfying witness the three
    // contributions below never overlap, so every entry is a bit:
    //   data    occupies bytes [0, len)
    //   0x80    sits at byte len
    //   length  occupies bytes 64q+62 and 64q+63, and 64q+62 >= len+7
    var pad[512 * maxBlocks];
    for (k = 0; k < 512 * maxBlocks; k++) {
        pad[k] = 0;
    }
    for (i = 0; i < MAXLEN; i++) {
        for (j = 0; j < 8; j++) {
            pad[8 * i + j] += byteBits[i].out[7 - j];
        }
    }
    for (i = 0; i <= MAXLEN; i++) {
        pad[8 * i] += eq[i];
    }
    // 64-bit big-endian bit length at the end of block q, and block selector.
    var sel[maxBlocks];
    for (b = 0; b < maxBlocks; b++) {
        sel[b] = 0;
    }
    for (i = 0; i <= MAXLEN; i++) {
        var q = (i + 8) \ 64;
        var bitLen = 8 * i;
        sel[q] += eq[i];
        for (k = 0; k < 64; k++) {
            if (((bitLen >> k) & 1) == 1) {
                pad[512 * q + 511 - k] += eq[i];
            }
        }
    }

    // ------------------------------------------------------- compression ----
    component iv[8];
    for (w = 0; w < 8; w++) {
        iv[w] = H(w);
    }

    component sha[maxBlocks];
    signal pickHi[maxBlocks];
    signal pickLo[maxBlocks];
    var accHi = 0;
    var accLo = 0;

    for (b = 0; b < maxBlocks; b++) {
        sha[b] = Sha256compression();

        // hin is LSB first per word, out is MSB first per word.
        for (w = 0; w < 8; w++) {
            for (k = 0; k < 32; k++) {
                if (b == 0) {
                    sha[b].hin[32 * w + k] <== iv[w].out[k];
                } else {
                    sha[b].hin[32 * w + k] <== sha[b - 1].out[32 * w + 31 - k];
                }
            }
        }
        for (k = 0; k < 512; k++) {
            sha[b].inp[k] <== pad[512 * b + k];
        }

        // Chaining value after block b packed in two limbs, kept iff b == q.
        var hi = 0;
        var lo = 0;
        for (k = 0; k < 128; k++) {
            hi += sha[b].out[k] * (1 << (127 - k));
            lo += sha[b].out[128 + k] * (1 << (127 - k));
        }
        pickHi[b] <== sel[b] * hi;
        pickLo[b] <== sel[b] * lo;
        accHi += pickHi[b];
        accLo += pickLo[b];
    }

    out[0] <== accHi;
    out[1] <== accLo;
}
