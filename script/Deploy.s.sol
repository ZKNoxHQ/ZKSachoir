// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import {Script, console2} from "forge-std/Script.sol";
import {TitleSha256Verifier} from "../src/TitleSha256Verifier.sol";
import {SetupInfo} from "../src/SetupInfo.sol";

/// forge script script/Deploy.s.sol --rpc-url $ETH_RPC_URL --broadcast --ledger
contract Deploy is Script {
    function run() external returns (TitleSha256Verifier verifier) {
        // The dev verification key accepts forged proofs. Outside a local chain
        // (anvil, chain id 31337) it is only deployed on explicit request.
        if (SetupInfo.DEV && block.chainid != 31337) {
            require(
                vm.envOr("ALLOW_DEV_SETUP", false),
                "dev setup (forgeable proofs): run scripts/setup.sh prod, or set ALLOW_DEV_SETUP=true for a testnet"
            );
        }

        vm.startBroadcast();
        verifier = new TitleSha256Verifier();
        vm.stopBroadcast();

        console2.log("TitleSha256Verifier", address(verifier));
        console2.log("chain id", block.chainid);
        console2.log("dev setup", SetupInfo.DEV);
    }
}
