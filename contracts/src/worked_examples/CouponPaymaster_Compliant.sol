// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import "@account-abstraction/contracts/interfaces/IPaymaster.sol";
import "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import "@account-abstraction/contracts/core/Helpers.sol";

/// @title CouponPaymaster_Compliant (v0.7, Step F4 verification fixture)
/// @notice Compliant counterpart to CouponPaymaster: verifies AND consumes `usedCoupon[coupon]`
///         inside `validatePaymasterUserOp`, so a two-operation bundle carrying the same coupon
///         cannot get both operations sponsored.
contract CouponPaymaster_Compliant is IPaymaster {
    address public immutable entryPoint;
    address public sponsor;
    mapping(bytes32 => bool) public usedCoupon;

    constructor(address _entryPoint, address _sponsor) {
        entryPoint = _entryPoint;
        sponsor = _sponsor;
    }

    modifier onlyEntryPoint() {
        require(msg.sender == entryPoint, "paymaster: caller is not EntryPoint");
        _;
    }

    function decodeCoupon(bytes calldata paymasterAndData) public pure returns (bytes32) {
        if (paymasterAndData.length < 52 + 32) return bytes32(0);
        bytes32 coupon;
        bytes calldata pmData = paymasterAndData[52:];
        assembly {
            coupon := calldataload(pmData.offset)
        }
        return coupon;
    }

    function recover(bytes32 hash, bytes memory sig) public pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
        return ecrecover(hash, v, r, s);
    }

    /// @inheritdoc IPaymaster
    /// @dev COMPLIANT: checks and marks coupon consumed during validation, before any second op validates.
    function validatePaymasterUserOp(
        PackedUserOperation calldata userOp,
        bytes32,
        uint256
    ) external override onlyEntryPoint returns (bytes memory context, uint256 validationData) {
        bytes32 coupon = decodeCoupon(userOp.paymasterAndData);
        require(
            recover(coupon, userOp.signature) == sponsor,
            "paymaster: invalid sponsor signature"
        );
        if (usedCoupon[coupon]) {
            return ("", SIG_VALIDATION_FAILED);
        }
        usedCoupon[coupon] = true;
        return (abi.encode(coupon), SIG_VALIDATION_SUCCESS);
    }

    function postOp(
        PostOpMode,
        bytes calldata,
        uint256,
        uint256
    ) external override onlyEntryPoint {}

    receive() external payable {}
}
