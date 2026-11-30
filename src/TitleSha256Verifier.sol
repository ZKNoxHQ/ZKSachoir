// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {Groth16Verifier} from "./Groth16Verifier.sol";
import {SetupInfo} from "./SetupInfo.sol";

/// @title On-chain verifier for circuits/title_sha256.circom
/// @notice Checks a Groth16 proof of the statement "I know a title of at most
///         247 bytes whose SHA-256 digest is `digest`". The title stays private.
/// @dev Groth16Verifier.sol is the unmodified snarkjs export. This contract only
///      maps a bytes32 digest to the two 128-bit public signals of the circuit.
contract TitleSha256Verifier is Groth16Verifier {
    /// @notice true when the verification key comes from the reproducible dev
    ///         setup, whose toxic waste is public. Such a verifier accepts forged
    ///         proofs and must not be relied upon.
    bool public constant DEV_SETUP = SetupInfo.DEV;

    /// @param digest SHA-256 digest, as printed by sha256sum
    /// @param proof  [a.x, a.y, b.x1, b.x0, b.y1, b.y0, c.x, c.y], the proof field of
    ///               calldata.json written by scripts/prove.mjs
    /// @return true iff the proof is valid for this digest
    function verify(bytes32 digest, uint256[8] calldata proof) external view returns (bool) {
        uint256 d = uint256(digest);
        return this.verifyProof(
            [proof[0], proof[1]],
            [[proof[2], proof[3]], [proof[4], proof[5]]],
            [proof[6], proof[7]],
            [d >> 128, d & type(uint128).max]
        );
    }
}
