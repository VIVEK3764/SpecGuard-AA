// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import "@account-abstraction/contracts/interfaces/IAccount.sol";
import "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";

/// @title ScopeAccountBalancesVar (v0.7, Step F3 verification fixture)
/// @notice Compliant account containing a variable named `_balances` and NO forbidden opcodes.
///         Source-regex matching on "balance" falsely flags this; an EVM trace returns HELD.
contract ScopeAccountBalancesVar is IAccount {
    address public immutable entryPoint;
    address public owner;
    mapping(address => uint256) public _balances;

    constructor(address _entryPoint, address _owner) {
        entryPoint = _entryPoint;
        owner = _owner;
    }

    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32,
        uint256
    ) external view override returns (uint256 validationData) {
        if (_balances[userOp.sender] >= 0) {
            return 0;
        }
        return 1;
    }
}
