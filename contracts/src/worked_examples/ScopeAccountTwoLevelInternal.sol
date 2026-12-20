// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import "@account-abstraction/contracts/interfaces/IAccount.sol";
import "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";

/// @title ScopeAccountTwoLevelInternal (v0.7, Step F3 verification fixture)
/// @notice Reads block.timestamp through a two-level internal call chain during validateUserOp.
///         Source-regex detectors restricted to validateUserOp miss this; an EVM trace catches OP-011.
contract ScopeAccountTwoLevelInternal is IAccount {
    address public immutable entryPoint;
    address public owner;

    constructor(address _entryPoint, address _owner) {
        entryPoint = _entryPoint;
        owner = _owner;
    }

    function _readTimeLeaf() internal view returns (uint256) {
        return block.timestamp;
    }

    function _checkWindow() internal view returns (bool) {
        return _readTimeLeaf() > 0;
    }

    function validateUserOp(
        PackedUserOperation calldata,
        bytes32,
        uint256
    ) external view override returns (uint256 validationData) {
        if (_checkWindow()) {
            return 0;
        }
        return 1;
    }
}
