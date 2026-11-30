// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {TitleSha256Verifier} from "../src/TitleSha256Verifier.sol";
import {SetupInfo} from "../src/SetupInfo.sol";

/// Runs against test/fixtures/proof.json, a real proof for the example title
/// produced by scripts/gen_fixture.mjs with the current proving key.
contract TitleSha256VerifierTest is Test {
    // echo -n "<TITLE>" | sha256sum
    string constant TITLE =
        "Quasi-polynomial quantum algorithms for integral lattices and module lattices of small rank over power-of-two cyclotomic rings";
    bytes32 constant DIGEST = 0xcfbaf75b3a174da179befb0af94421f60a2cdfcf94b24ab1aa565978d6f335a4;

    // An invalid curve point makes the pairing precompile burn all the gas it is
    // given, so negative cases run under a cap.
    uint256 constant GAS_CAP = 2_000_000;

    TitleSha256Verifier verifier;
    bytes32 digest;
    uint256[8] proof;

    function setUp() public {
        verifier = new TitleSha256Verifier();

        string memory json = vm.readFile("test/fixtures/proof.json");
        assertEq(vm.parseJsonString(json, ".title"), TITLE, "fixture title");
        digest = vm.parseJsonBytes32(json, ".digest");
        uint256[] memory words = vm.parseJsonUintArray(json, ".proof");
        assertEq(words.length, 8, "fixture proof length");
        for (uint256 i = 0; i < 8; i++) {
            proof[i] = words[i];
        }
    }

    function test_DigestIsSha256OfTitle() public view {
        assertEq(bytes(TITLE).length, 126);
        assertEq(sha256(bytes(TITLE)), DIGEST);
        assertEq(digest, DIGEST);
    }

    function test_ValidProof() public view {
        assertTrue(verifier.verify(DIGEST, proof));
    }

    function test_ValidProof_RawVerifier() public view {
        uint256 d = uint256(DIGEST);
        assertEq(d >> 128, 0xcfbaf75b3a174da179befb0af94421f6);
        assertEq(d & type(uint128).max, 0x0a2cdfcf94b24ab1aa565978d6f335a4);
        assertTrue(
            verifier.verifyProof(
                [proof[0], proof[1]],
                [[proof[2], proof[3]], [proof[4], proof[5]]],
                [proof[6], proof[7]],
                [d >> 128, d & type(uint128).max]
            )
        );
    }

    function test_RejectsEveryFlippedDigestBit() public view {
        for (uint256 i = 0; i < 256; i++) {
            assertFalse(verifier.verify{gas: GAS_CAP}(DIGEST ^ bytes32(uint256(1) << i), proof));
        }
    }

    function test_RejectsSwappedLimbs() public view {
        uint256 d = uint256(DIGEST);
        assertFalse(verifier.verify{gas: GAS_CAP}(bytes32((d << 128) | (d >> 128)), proof));
    }

    function test_RejectsDigestOfAnotherTitle() public view {
        assertFalse(verifier.verify{gas: GAS_CAP}(sha256("another title"), proof));
    }

    function testFuzz_RejectsOtherDigest(bytes32 other) public view {
        vm.assume(other != DIGEST);
        assertFalse(verifier.verify{gas: GAS_CAP}(other, proof));
    }

    function test_RejectsEveryTamperedProofWord() public view {
        for (uint256 i = 0; i < 8; i++) {
            uint256[8] memory bad = proof;
            bad[i] ^= 1;
            assertFalse(verifier.verify{gas: GAS_CAP}(DIGEST, bad));
        }
    }

    function test_RejectsZeroProof() public view {
        uint256[8] memory zero;
        assertFalse(verifier.verify{gas: GAS_CAP}(DIGEST, zero));
    }

    function test_DevFlagMatchesSetup() public view {
        assertEq(verifier.DEV_SETUP(), SetupInfo.DEV);
    }

    function test_GasVerify() public {
        // Load everything first so that the storage reads are not measured.
        TitleSha256Verifier v = verifier;
        uint256[8] memory p = proof;
        uint256 g = gasleft();
        bool ok = v.verify(DIGEST, p);
        g -= gasleft();
        assertTrue(ok);
        emit log_named_uint("verify call gas", g);
        assertLt(g, 250_000);
    }

    /// The snarkjs verifier returns false when a precompile call fails, it does not
    /// revert. Short of gas, a valid proof is therefore reported as invalid.
    function test_ValidProofReadsFalseWhenStarvedOfGas() public view {
        assertFalse(verifier.verify{gas: 100_000}(DIGEST, proof));
        assertTrue(verifier.verify{gas: 300_000}(DIGEST, proof));
    }
}
