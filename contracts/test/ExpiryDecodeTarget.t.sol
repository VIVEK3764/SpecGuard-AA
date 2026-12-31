// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import "forge-std/Test.sol";
import "../src/worked_examples/ExpirySessionAccount.sol";

/// @notice Task 2.3 verification: ExpirySessionAccount.decodeTarget must extract the exact
///         target address passed to execute(address,uint256,bytes) (bytes [16:36], not [0:20]).
contract ExpiryDecodeTargetTest is Test {
    ExpirySessionAccount public account;

    function setUp() public {
        account = new ExpirySessionAccount(address(0x1111), address(0x2222));
    }

    function testFuzz_decodeTargetMatchesExecuteArgument(address expectedTarget, uint256 value, bytes memory data) public view {
        bytes memory callData = abi.encodeWithSignature("execute(address,uint256,bytes)", expectedTarget, value, data);
        assertEq(account.decodeTarget(callData), expectedTarget, "decodeTarget offset mismatch");
    }

    function test_decodeTargetShortCalldataReturnsZero() public view {
        assertEq(account.decodeTarget(hex"12345678"), address(0));
    }
}
