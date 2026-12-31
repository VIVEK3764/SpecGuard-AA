# SPDX-License-Identifier: MIT
"""
Foundry Fuzz Testing Validation Backend for SpecGuard-AA (Phase F, Steps F1 & F2).

Generates executable Foundry fuzzing harnesses (.t.sol) directly from Stage 4
PropertyBinding objects and Stage 1 ContractFacts:
  - Setup derived from the target contract's own administrative setter functions
    and constructor signature (no hardcoded admin APIs or arg orders).
  - Operation struct and paymasterAndData layout indexed by ProtocolVersion
    via VersionAccessors (Step E5).
  - CallData built per ExecutionInterface via CallDataDecoder (Step E6) or
    detected raw target layout.
  - Digest and signature placement derived from the bound AcceptancePath (Step E3).
  - Real cryptographic keys via makeAddrAndKey / vm.addr and real ECDSA
    signatures via vm.sign (zero call stubbing / mocking).
  - One obligation test function per property/obligation.
  - Any UNRESOLVED or AMBIGUOUS symbol emits nothing and returns
    Outcome.UNVALIDATABLE (never silently reporting HELD).
  - Results evaluated purely via structured 'forge test --json' output (Step F2).
"""

import os
import re
import json
import shutil
import subprocess
from typing import Optional, Dict, Any, List, Tuple

from specguard.backends.base import ValidationBackend
from specguard.binding.accessors import VersionAccessors, get_version_accessors
from specguard.binding.calldata import CallDataDecoder
from specguard.models import (
    AcceptancePath,
    AdminFunctionSetup,
    BindStatus,
    ContractFacts,
    ExecutionInterface,
    Outcome,
    Property,
    PropertyBinding,
    PropertyType,
    ProtocolVersion,
    ValidationResult,
    Witness,
)


def _find_forge() -> str:
    """Locate forge on PATH; raise a clear error if not found."""
    forge = shutil.which("forge")
    if forge is None:
        raise RuntimeError(
            "'forge' not found on PATH. "
            "Install Foundry: curl -L https://foundry.paradigm.xyz | bash && foundryup"
        )
    return forge


# Canonical ERC-4337 v0.6 unpacked struct emitted inline because lib/account-abstraction
# in this repository ships only v0.7 PackedUserOperation.sol.
_V06_USER_OP_STRUCT = """struct UserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    uint256 callGasLimit;
    uint256 verificationGasLimit;
    uint256 preVerificationGas;
    uint256 maxFeePerGas;
    uint256 maxPriorityFeePerGas;
    bytes paymasterAndData;
    bytes signature;
}"""

_BATCH_ARRAY_HELPERS = """
    function _singletonAddressArray(address a) internal pure returns (address[] memory arr) {
        arr = new address[](1);
        arr[0] = a;
    }

    function _singletonUintArray(uint256 v) internal pure returns (uint256[] memory arr) {
        arr = new uint256[](1);
        arr[0] = v;
    }

    function _singletonBytesArray(bytes memory b) internal pure returns (bytes[] memory arr) {
        arr = new bytes[](1);
        arr[0] = b;
    }
"""

_SECP256K1_N = "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"


class FoundryFuzzBackend(ValidationBackend):
    """
    Foundry Fuzz Backend generating binding-driven .t.sol test harnesses (Step F1)
    and evaluating results via structured 'forge test --json' output (Step F2).
    """

    def __init__(
        self,
        forge_path: str | None = None,
        test_dir: str = "contracts/test/generated",
        artifact_dir: str = "contracts/test/artifacts",
    ):
        self.test_dir = test_dir
        self.artifact_dir = artifact_dir
        os.makedirs(self.test_dir, exist_ok=True)
        os.makedirs(self.artifact_dir, exist_ok=True)
        try:
            self.forge_path = forge_path or _find_forge()
        except RuntimeError:
            self.forge_path = forge_path

    def validate(
        self, property: Property, binding: PropertyBinding, facts: ContractFacts
    ) -> ValidationResult:
        """
        Check binding validatability, generate binding-driven Foundry fuzz harness,
        execute 'forge test --json', and return a structured ValidationResult
        (VIOLATED, HELD, UNVALIDATABLE, HARNESS_ERROR, TIMEOUT).
        """
        clean_id = self._clean_name(property.property_id)
        artifact_prop_dir = os.path.join(self.artifact_dir, clean_id)
        os.makedirs(artifact_prop_dir, exist_ok=True)
        raw_log_path = os.path.join(artifact_prop_dir, "forge_run.log")

        # Step F1 gate: check validatability BEFORE touching disk or invoking forge.
        # Any UNRESOLVED / AMBIGUOUS symbol emits nothing and marks UNVALIDATABLE.
        unvalidatable_reason = self._check_validatable(property, binding, facts)
        if unvalidatable_reason:
            with open(raw_log_path, "w", encoding="utf-8") as f:
                f.write(f"UNVALIDATABLE: {unvalidatable_reason}\n")
            return ValidationResult(
                outcome=Outcome.UNVALIDATABLE,
                backend="FoundryFuzz",
                property_id=property.property_id,
                error_message=unvalidatable_reason,
                raw_artifact_path=raw_log_path,
            )

        harness_code = self._generate_harness(property, binding, facts)
        if not harness_code:
            reason = "Binding incomplete or unsupported property template; no harness emitted."
            with open(raw_log_path, "w", encoding="utf-8") as f:
                f.write(f"UNVALIDATABLE: {reason}\n")
            return ValidationResult(
                outcome=Outcome.UNVALIDATABLE,
                backend="FoundryFuzz",
                property_id=property.property_id,
                error_message=reason,
                raw_artifact_path=raw_log_path,
            )

        if not self.forge_path:
            return ValidationResult(
                outcome=Outcome.HARNESS_ERROR,
                backend="FoundryFuzz",
                property_id=property.property_id,
                error_message="'forge' binary not found on PATH. Install Foundry to execute test harnesses.",
                raw_artifact_path=raw_log_path,
            )

        contract_test_name = f"Test_{clean_id}"
        test_file_path = os.path.join(self.test_dir, f"{contract_test_name}.t.sol")

        with open(test_file_path, "w", encoding="utf-8") as f:
            f.write(harness_code)

        cmd = [
            self.forge_path,
            "test",
            "--match-contract",
            contract_test_name,
            "--json",
        ]

        env = os.environ.copy()

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                cwd=os.path.abspath("."),
                env=env,
                timeout=60,
            )
            raw_output = (result.stdout or "") + "\n" + (result.stderr or "")
            with open(raw_log_path, "w", encoding="utf-8") as f:
                f.write(raw_output)

            # Rule B: Parse structured JSON output, never inspect stdout substrings.
            json_data = self._extract_json(result.stdout)
            if json_data is None:
                # Preserve failing harness in per-property artifact dir and remove from shared
                # test_dir so one uncompilable harness cannot poison subsequent Forge runs.
                try:
                    with open(os.path.join(artifact_prop_dir, f"{contract_test_name}.t.sol"), "w", encoding="utf-8") as hf:
                        hf.write(harness_code)
                    if os.path.exists(test_file_path):
                        os.remove(test_file_path)
                except OSError:
                    pass
                return ValidationResult(
                    outcome=Outcome.HARNESS_ERROR,
                    backend="FoundryFuzz",
                    property_id=property.property_id,
                    error_message=f"Harness compilation or execution failed (exit code {result.returncode})",
                    raw_artifact_path=raw_log_path,
                )

            return self._evaluate_json_results(
                json_data, result.returncode, harness_code, property.property_id, raw_log_path
            )

        except subprocess.TimeoutExpired:
            with open(raw_log_path, "w", encoding="utf-8") as f:
                f.write("TIMEOUT: Test execution exceeded 60s limit\n")
            return ValidationResult(
                outcome=Outcome.TIMEOUT,
                backend="FoundryFuzz",
                property_id=property.property_id,
                error_message="Execution timed out after 60 seconds",
                raw_artifact_path=raw_log_path,
            )
        except Exception as e:
            with open(raw_log_path, "w", encoding="utf-8") as f:
                f.write(f"HARNESS_ERROR: Unexpected exception: {str(e)}\n")
            return ValidationResult(
                outcome=Outcome.HARNESS_ERROR,
                backend="FoundryFuzz",
                property_id=property.property_id,
                error_message=f"Harness execution error: {str(e)}",
                raw_artifact_path=raw_log_path,
            )

    @classmethod
    def _is_expiry_property(cls, property: Property, binding: PropertyBinding) -> bool:
        """Determine whether a SESSION property targets expiration / time-bound enforcement."""
        text = f"{property.property_id} {property.precondition} {property.required_condition}".lower()
        if any(tok in text for tok in ("expiry", "expired", "validuntil", "validafter", "deadline", "before(")):
            return True
        if binding.custom_bindings and any("expiry" in k.lower() for k in binding.custom_bindings):
            return True
        return False

    def _check_validatable(
        self, property: Property, binding: Optional[PropertyBinding], facts: ContractFacts
    ) -> Optional[str]:
        """
        Step F1 gate: Return a human-readable reason if the property cannot be validated
        deterministically from the binding, or None if validatable.
        """
        if binding is None:
            return "Missing PropertyBinding"

        if binding.status != BindStatus.RESOLVED:
            return f"Binding status is {binding.status.value}; refusing to emit harness"

        # Any UNRESOLVED or AMBIGUOUS symbol blocks harness emission.
        for sym_name, sb in binding.symbol_bindings.items():
            if sb.status in (BindStatus.UNRESOLVED, BindStatus.AMBIGUOUS):
                ev = ", ".join(sb.evidence) if sb.evidence else "no evidence"
                return f"Symbol '{sym_name}' is {sb.status.value} ({ev}); refusing to emit harness"

        t = property.template_type
        if t == PropertyType.SESSION:
            is_expiry = self._is_expiry_property(property, binding)
            admin_setups = self._resolve_admin_setups(binding, facts)
            if not admin_setups:
                return (
                    f"No administrative setter found for bound session variable(s) "
                    f"(key={binding.key_mapping}, policy={binding.target_policy_mapping})"
                )
            needs_calldata = (not is_expiry) or bool(binding.target_policy_mapping)
            if (
                needs_calldata
                and facts.target_decode_layout != "raw20"
                and binding.execution_interface == ExecutionInterface.UNRESOLVED
            ):
                return (
                    "Execution interface is UNRESOLVED; cannot emit callData for "
                    "session policy validation"
                )
        elif t == PropertyType.PAYMASTER:
            val_fn = binding.validator_function or "validatePaymasterUserOp"
            if not val_fn:
                return "Missing validator function binding for PAYMASTER property"
            if not binding.used_coupon_mapping or not binding.sponsor_variable:
                return (
                    f"Missing required PAYMASTER binding(s): "
                    f"used_coupon_mapping={binding.used_coupon_mapping}, "
                    f"sponsor_variable={binding.sponsor_variable}"
                )
        elif t not in (PropertyType.AUTH, PropertyType.NONCE):
            return f"PropertyType {t.value} is not handled by FoundryFuzzBackend"

        return None

    def _generate_harness(
        self, property: Property, binding: PropertyBinding, facts: ContractFacts
    ) -> Optional[str]:
        """
        Step F1: Templated harness emission driven strictly by PropertyBinding and ContractFacts.
        Returns None without writing anything when any symbol is UNRESOLVED/AMBIGUOUS
        or required setup/interface metadata cannot be derived.
        """
        if self._check_validatable(property, binding, facts) is not None:
            return None

        t = property.template_type
        clean_id = self._clean_name(property.property_id)
        contract_name = facts.contract_name
        rel_import = self._resolve_relative_import(facts.source_path, contract_name)

        version = binding.protocol_version or facts.protocol_version or ProtocolVersion.V0_7
        struct_import, op_struct_name, accessors = self._emit_op_boilerplate(version)
        validator_fn = binding.validator_function or (
            "validatePaymasterUserOp" if t == PropertyType.PAYMASTER else "validateUserOp"
        )
        path = binding.acceptance_path
        binding_header = self._emit_binding_header(property, binding, facts, version)

        if t == PropertyType.SESSION:
            is_expiry = self._is_expiry_property(property, binding)
            return self._emit_session_harness(
                clean_id=clean_id,
                contract_name=contract_name,
                rel_import=rel_import,
                struct_import=struct_import,
                op_struct_name=op_struct_name,
                validator_fn=validator_fn,
                property=property,
                binding=binding,
                facts=facts,
                path=path,
                binding_header=binding_header,
                is_expiry=is_expiry,
            )

        if t == PropertyType.PAYMASTER:
            return self._emit_paymaster_harness(
                clean_id=clean_id,
                contract_name=contract_name,
                rel_import=rel_import,
                struct_import=struct_import,
                op_struct_name=op_struct_name,
                accessors=accessors,
                validator_fn=validator_fn,
                property=property,
                binding=binding,
                facts=facts,
                path=path,
                binding_header=binding_header,
            )

        if t in (PropertyType.AUTH, PropertyType.NONCE):
            return self._emit_auth_nonce_harness(
                clean_id=clean_id,
                contract_name=contract_name,
                rel_import=rel_import,
                struct_import=struct_import,
                op_struct_name=op_struct_name,
                validator_fn=validator_fn,
                property=property,
                binding=binding,
                facts=facts,
                path=path,
                binding_header=binding_header,
            )

        return None

    def _emit_session_harness(
        self,
        clean_id: str,
        contract_name: str,
        rel_import: str,
        struct_import: str,
        op_struct_name: str,
        validator_fn: str,
        property: Property,
        binding: PropertyBinding,
        facts: ContractFacts,
        path: Optional[AcceptancePath],
        binding_header: str,
        is_expiry: bool,
    ) -> Optional[str]:
        admin_setups = self._resolve_admin_setups(binding, facts)
        if not admin_setups:
            return None

        key_var = binding.key_mapping or "unresolved_key"
        policy_var = binding.target_policy_mapping
        expiry_var = binding.custom_bindings.get("expiry_mapping")

        extra_decls, ctor_call = self._emit_constructor_call(
            facts, contract_name, default_role_var="owner", admin_setups=admin_setups
        )
        setup_decls, setup_calls = self._emit_admin_setup_calls(admin_setups, binding, facts)

        all_extra_decls = self._dedupe_lines(extra_decls + setup_decls)
        decls_block = ("\n    ".join(all_extra_decls) + "\n") if all_extra_decls else ""
        if decls_block:
            decls_block = "    " + decls_block

        digest_stmt, digest_var, needs_msg_hash_utils = self._emit_digest_computation(path)
        sig_assignment = self._emit_session_signature_expr(path, digest_var)
        msg_hash_import = (
            'import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";\n'
            if needs_msg_hash_utils
            else ""
        )
        setup_calls_block = "\n".join(setup_calls)
        needs_expiry_field = is_expiry or any(
            "uint" in p.get("type", "").lower()
            for s in admin_setups
            for p in s.parameters
        )
        expiry_decl = "    uint48 public policyExpiry = 1000;\n" if needs_expiry_field else ""

        bound_annotation = f"key={key_var}"
        if policy_var:
            bound_annotation += f", policy={policy_var}"
        if expiry_var:
            bound_annotation += f", expiry={expiry_var}"

        adequacy_block = ""
        if is_expiry:
            calldata_helpers = ""
            calldata_stmt = ""
            if policy_var:
                calldata_helpers, calldata_expr = self._emit_calldata_expr(
                    binding, facts, "policyTarget"
                )
                calldata_stmt = f"        op.callData = {calldata_expr};\n"

            test_fn = f"""    /// @notice Obligation {property.property_id}: {property.required_condition}
    /// @dev Bound state vars: {bound_annotation}
    function testFuzz_obligation_{clean_id}(uint256 rawTimestamp) public {{
        uint256 fuzzedTimestamp = bound(rawTimestamp, uint256(policyExpiry) + 1, type(uint48).max);
        vm.warp(fuzzedTimestamp);

        {op_struct_name} memory op;
        op.sender = address(account);
{calldata_stmt}        bytes32 userOpHash = keccak256("testUserOp");
{digest_stmt}
        // Real cryptographic signature via vm.sign (no call stubbing)
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sessionKeyPk, {digest_var});
        op.signature = {sig_assignment};

        vm.prank(entryPoint);
        uint256 res = account.{validator_fn}(op, userOpHash, 0);
        assertFalse(
            res == 0,
            "VIOLATION [{property.property_id}]: {validator_fn} accepted expired key ({expiry_var or key_var})"
        );
    }}"""
        else:
            calldata_helpers, calldata_expr = self._emit_calldata_expr(
                binding, facts, "unauthorizedTarget"
            )
            test_fn = f"""    /// @notice Obligation {property.property_id}: {property.required_condition}
    /// @dev Bound state vars: {bound_annotation}
    function testFuzz_obligation_{clean_id}(address unauthorizedTarget) public {{
        vm.assume(unauthorizedTarget != policyTarget && unauthorizedTarget != address(0));

        {op_struct_name} memory op;
        op.sender = address(account);
        op.callData = {calldata_expr};
        bytes32 userOpHash = keccak256("testUserOp");
{digest_stmt}
        // Real cryptographic signature via vm.sign (no call stubbing)
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sessionKeyPk, {digest_var});
        op.signature = {sig_assignment};

        vm.prank(entryPoint);
        uint256 res = account.{validator_fn}(op, userOpHash, 0);
        assertFalse(
            res == 0,
            "VIOLATION [{property.property_id}]: {validator_fn} accepted unauthorized target ({policy_var or key_var})"
        );
    }}"""
            if facts.target_decode_layout != "raw20" and binding.execution_interface in (
                ExecutionInterface.CLASSIC,
                ExecutionInterface.BATCH,
                ExecutionInterface.ERC7579,
            ):
                decoder = CallDataDecoder(binding.execution_interface)
                adequacy_expr = decoder.generate_calldata_builder("actualCalledTarget", "0", '""')
                adequacy_assert = decoder.generate_adequacy_check("address(targetProbe)")
                adequacy_block = f"""

    /// @notice Binding Adequacy Check (Paper §5.3): confirms decoded target slot matches executed callee.
    function testAdequacy_targetBinding_{clean_id}() public {{
        address targetProbe = makeAddr("targetProbe");
        address actualCalledTarget = targetProbe;
        bytes memory encodedCall = {adequacy_expr};
        vm.prank(entryPoint);
        vm.expectCall(targetProbe, "");
        (bool okExec, ) = address(account).call(encodedCall);
        require(okExec, "Adequacy execution failed");
        {adequacy_assert}
    }}"""

        return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

{binding_header}
import "forge-std/Test.sol";
{msg_hash_import}{struct_import}
{rel_import}

contract Test_{clean_id} is Test {{
    {contract_name} public account;
    address public entryPoint = makeAddr("entryPoint");
    address public owner = makeAddr("owner");
    address public sessionKey;
    uint256 public sessionKeyPk;
    address public policyTarget = makeAddr("policyTarget");
{expiry_decl}{decls_block}
    function setUp() public {{
        (sessionKey, sessionKeyPk) = makeAddrAndKey("sessionKey");
        account = {ctor_call};
{setup_calls_block}
    }}

{test_fn}{adequacy_block}{calldata_helpers}
}}
"""

    def _emit_paymaster_harness(
        self,
        clean_id: str,
        contract_name: str,
        rel_import: str,
        struct_import: str,
        op_struct_name: str,
        accessors: VersionAccessors,
        validator_fn: str,
        property: Property,
        binding: PropertyBinding,
        facts: ContractFacts,
        path: Optional[AcceptancePath],
        binding_header: str,
    ) -> str:
        if not binding.used_coupon_mapping or not binding.sponsor_variable:
            return None
        coupon_var = binding.used_coupon_mapping
        sponsor_var = binding.sponsor_variable
        extra_decls, ctor_call = self._emit_constructor_call(
            facts, contract_name, default_role_var="sponsor", admin_setups=[], entry_point_expr="address(entryPoint)"
        )
        decls_block = ("\n    ".join(extra_decls) + "\n") if extra_decls else ""
        if decls_block:
            decls_block = "    " + decls_block

        sig_source = self._detect_paymaster_sig_source(path)
        pm_data_expr = accessors.format_paymaster_and_data("address(paymaster)", "couponHash")

        if sig_source == "paymasterAndData":
            sig_setup = f"""        // Version-indexed paymasterAndData prefix ({accessors.paymaster_prefix_len} bytes) + coupon + sponsor signature
        op.paymasterAndData = abi.encodePacked({pm_data_expr}, sponsorSig);"""
        else:
            sig_setup = f"""        // Version-indexed paymasterAndData prefix ({accessors.paymaster_prefix_len} bytes) + coupon; signature in op.signature
        op.paymasterAndData = {pm_data_expr};
        op.signature = sponsorSig;"""

        return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

{binding_header}
import "forge-std/Test.sol";
import "@account-abstraction/contracts/core/EntryPoint.sol";
{struct_import}
{rel_import}

contract Test_{clean_id} is Test {{
    EntryPoint public entryPoint;
    {contract_name} public paymaster;
    address public sponsor;
    uint256 public sponsorPk;
{decls_block}
    function setUp() public {{
        entryPoint = new EntryPoint();
        (sponsor, sponsorPk) = makeAddrAndKey("sponsor");
        paymaster = {ctor_call};
        vm.deal(address(this), 10 ether);
        vm.deal(address(paymaster), 10 ether);
        entryPoint.depositTo{{value: 10 ether}}(address(paymaster));
    }}

    /// @notice Obligation {property.property_id}: {property.required_condition}
    /// @dev Bound state vars: coupon={coupon_var}, sponsor={sponsor_var}
    function testFuzz_obligation_{clean_id}(bytes32 couponHash) public {{
        vm.assume(couponHash != bytes32(0));

        // Real cryptographic signature from sponsor over couponHash (no call stubbing)
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sponsorPk, couponHash);
        bytes memory sponsorSig = abi.encodePacked(r, s, v);

        {op_struct_name} memory op;
{sig_setup}

        vm.prank(address(entryPoint));
        (, uint256 res1) = paymaster.{validator_fn}(op, keccak256("hash1"), 100000);
        require(res1 == 0, "Setup preconditions failed: initial validation rejected");

        vm.prank(address(entryPoint));
        (, uint256 res2) = paymaster.{validator_fn}(op, keccak256("hash2"), 100000);

        assertFalse(
            res2 == 0,
            "VIOLATION [{property.property_id}]: {validator_fn} accepted replayed coupon ({coupon_var})"
        );
    }}
}}
"""

    def _emit_auth_nonce_harness(
        self,
        clean_id: str,
        contract_name: str,
        rel_import: str,
        struct_import: str,
        op_struct_name: str,
        validator_fn: str,
        property: Property,
        binding: PropertyBinding,
        facts: ContractFacts,
        path: Optional[AcceptancePath],
        binding_header: str,
    ) -> str:
        extra_decls, ctor_call = self._emit_constructor_call(
            facts, contract_name, default_role_var="owner", admin_setups=[]
        )
        decls_block = ("\n    ".join(extra_decls) + "\n") if extra_decls else ""
        if decls_block:
            decls_block = "    " + decls_block

        digest_stmt, digest_var, needs_msg_hash_utils = self._emit_digest_computation(path)
        msg_hash_import = (
            'import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";\n'
            if needs_msg_hash_utils
            else ""
        )
        target_label = binding.symbol_bindings.get("target").resolved_to if binding.symbol_bindings.get("target") else contract_name

        return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

{binding_header}
import "forge-std/Test.sol";
{msg_hash_import}{struct_import}
{rel_import}

contract Test_{clean_id} is Test {{
    {contract_name} public account;
    address public entryPoint = makeAddr("entryPoint");
    address public owner;
    uint256 public ownerPk;
{decls_block}
    function setUp() public {{
        (owner, ownerPk) = makeAddrAndKey("owner");
        account = {ctor_call};
    }}

    /// @notice Obligation {property.property_id}: {property.required_condition}
    /// @dev Bound target: {target_label}
    function testFuzz_obligation_{clean_id}(uint256 rawAttackerPk) public {{
        uint256 roguePk = bound(rawAttackerPk, 1, {_SECP256K1_N} - 1);
        address rogue = vm.addr(roguePk);
        vm.assume(rogue != owner && rogue != address(0));

        {op_struct_name} memory op;
        op.sender = address(account);
        bytes32 userOpHash = keccak256("hash");
{digest_stmt}
        // Real cryptographic signature from fuzzed rogue key (no call stubbing)
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(roguePk, {digest_var});
        op.signature = abi.encodePacked(r, s, v);

        vm.prank(entryPoint);
        uint256 res = account.{validator_fn}(op, userOpHash, 0);

        assertFalse(
            res == 0,
            "VIOLATION [{property.property_id}]: {validator_fn} accepted unauthorized signer"
        );
    }}
}}
"""

    def _resolve_admin_setups(
        self, binding: PropertyBinding, facts: ContractFacts
    ) -> List[AdminFunctionSetup]:
        """Resolve administrative setup function(s) from binding or facts matching bound variables."""
        candidates: List[AdminFunctionSetup] = []
        if getattr(binding, "admin_setups", None):
            candidates.extend(binding.admin_setups)
        elif binding.admin_setup:
            candidates.append(binding.admin_setup)
        else:
            bound_vars = {
                v for v in [
                    binding.key_mapping,
                    binding.target_policy_mapping,
                    binding.custom_bindings.get("expiry_mapping"),
                ]
                if v
            }
            if bound_vars and facts.admin_setups:
                for admin in facts.admin_setups:
                    writes = set(admin.written_state_vars) | {admin.target_state_var}
                    if writes & bound_vars:
                        candidates.append(admin)

        deduped: List[AdminFunctionSetup] = []
        seen = set()
        for setup in candidates:
            sig = (setup.function_name, tuple(p.get("type", "") for p in setup.parameters))
            if sig not in seen:
                seen.add(sig)
                deduped.append(setup)
        return deduped

    def _emit_constructor_call(
        self,
        facts: ContractFacts,
        contract_name: str,
        default_role_var: str,
        admin_setups: List[AdminFunctionSetup],
        entry_point_expr: str = "entryPoint",
    ) -> Tuple[List[str], str]:
        """Derive constructor instantiation expression from ContractFacts.constructor_params."""
        extra_decls: List[str] = []
        params = facts.constructor_params

        if not params:
            return extra_decls, f"new {contract_name}({entry_point_expr}, {default_role_var})"

        args: List[str] = []
        for p in params:
            p_name = (p.get("name") or "").lower()
            p_type = p.get("type") or "address"
            p_type_lower = p_type.lower()

            if "entrypoint" in p_name or "entrypoint" in p_type_lower:
                if p_type_lower != "address":
                    args.append(f"{p_type}({entry_point_expr})")
                else:
                    args.append(entry_point_expr)
            elif "sponsor" in p_name:
                args.append("sponsor")
            elif "owner" in p_name:
                args.append("owner")
            elif "address" in p_type_lower:
                # Match custom authority variable names (e.g. _admin, _guardian, _governance)
                cleaned = p.get("name", "").lstrip("_")
                if cleaned and cleaned not in ("owner", "sponsor", "entryPoint") and any(
                    (s.caller_expr or "").lower() == cleaned.lower() for s in admin_setups
                ):
                    extra_decls.append(f'address public {cleaned} = makeAddr("{cleaned}");')
                    args.append(cleaned)
                else:
                    args.append(default_role_var)
            elif p_type_lower.startswith("uint") or p_type_lower.startswith("int"):
                args.append("0")
            elif p_type_lower == "bool":
                args.append("false")
            elif p_type_lower.startswith("bytes"):
                args.append('""' if p_type_lower == "bytes" else f"{p_type}(0)")
            else:
                args.append(default_role_var)

        return extra_decls, f"new {contract_name}({', '.join(args)})"

    def _emit_admin_setup_calls(
        self,
        admin_setups: List[AdminFunctionSetup],
        binding: PropertyBinding,
        facts: ContractFacts,
    ) -> Tuple[List[str], List[str]]:
        """
        Emit setup calls derived from target contract's own AdminFunctionSetup metadata.
        Never hardcodes setSessionKey or silently ignores failed setup calls.
        """
        extra_decls: List[str] = []
        lines: List[str] = []
        known_actors = {"owner", "entryPoint", "sponsor", "sessionKey", "policyTarget"}

        for idx, setup in enumerate(admin_setups):
            fn_name = setup.function_name
            params = setup.parameters
            param_types = [p.get("type", "address") for p in params]
            param_vals = self._map_admin_params(params, setup, binding)

            caller = self._resolve_caller_expr(setup)
            if caller:
                if caller not in known_actors:
                    extra_decls.append(f'address public {caller} = makeAddr("{caller}");')
                    known_actors.add(caller)
                guard_note = f" (guard: {setup.caller_guard})" if setup.caller_guard else ""
                lines.append(f"        // Derived admin setup for {setup.target_state_var}{guard_note}")
                lines.append(f"        vm.prank({caller});")
            else:
                lines.append(f"        // Derived unguarded admin setup for {setup.target_state_var}")

            sig_str = f"{fn_name}({','.join(param_types)})"
            arg_str = f", {', '.join(param_vals)}" if param_vals else ""
            lines.append(f"        (bool ok_{idx}, ) = address(account).call(")
            lines.append(f'            abi.encodeWithSignature("{sig_str}"{arg_str})')
            lines.append("        );")
            lines.append(f'        require(ok_{idx}, "Admin setup failed: {fn_name}");')

        return extra_decls, lines

    @staticmethod
    def _resolve_caller_expr(setup: AdminFunctionSetup) -> Optional[str]:
        """Determine the caller address identifier to prank for an AdminFunctionSetup."""
        if setup.guard_kind == "none":
            return None
        if setup.caller_expr:
            return setup.caller_expr
        if setup.caller_guard:
            g = setup.caller_guard
            g_low = g.lower()
            if g_low.startswith("only") and len(g) > 4:
                stripped = g[4:]
                return stripped[0].lower() + stripped[1:]
            return g
        return None

    @staticmethod
    def _map_admin_params(
        params: List[Dict[str, str]],
        setup: AdminFunctionSetup,
        binding: PropertyBinding,
    ) -> List[str]:
        """Map administrative function parameters to harness test values by type and role."""
        if not params:
            # Synthesize default positional arguments when parameter list was not extracted
            defaults = ["sessionKey"]
            if binding.target_policy_mapping:
                defaults.append("policyTarget")
            if binding.custom_bindings.get("expiry_mapping"):
                defaults.append("policyExpiry")
            return defaults

        vals: List[str] = []
        address_count = 0
        for p in params:
            p_name = (p.get("name") or "").lower()
            p_type = (p.get("type") or "").lower()

            if p_type == "address":
                if any(tok in p_name for tok in ("target", "dest", "allowed", "policy", "callee", "to")):
                    vals.append("policyTarget")
                elif any(tok in p_name for tok in ("key", "signer", "delegate", "session", "who", "user")):
                    vals.append("sessionKey")
                else:
                    vals.append("sessionKey" if address_count == 0 else "policyTarget")
                address_count += 1
            elif p_type.startswith("uint") or p_type.startswith("int"):
                vals.append("policyExpiry")
            elif p_type == "bool":
                vals.append("true")
            elif p_type == "bytes32":
                vals.append('keccak256("seed")')
            elif p_type == "bytes":
                vals.append('""')
            else:
                vals.append("sessionKey")
        return vals

    @staticmethod
    def _emit_op_boilerplate(version: ProtocolVersion) -> Tuple[str, str, VersionAccessors]:
        """Return (struct_import_or_def, struct_name, VersionAccessors) for ProtocolVersion."""
        accessors = get_version_accessors(version)
        if version == ProtocolVersion.V0_6:
            return _V06_USER_OP_STRUCT, accessors.struct_name, accessors
        return (
            'import "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";',
            accessors.struct_name,
            accessors,
        )

    @staticmethod
    def _emit_calldata_expr(
        binding: PropertyBinding, facts: ContractFacts, target_expr: str
    ) -> Tuple[str, str]:
        """Emit op.callData expression using CallDataDecoder (Step E6) or detected raw20 layout."""
        if facts.target_decode_layout == "raw20":
            return "", f"abi.encodePacked({target_expr})"

        decoder = CallDataDecoder(binding.execution_interface)
        expr = decoder.generate_calldata_builder(target_expr, "0", '""')
        helpers = _BATCH_ARRAY_HELPERS if binding.execution_interface == ExecutionInterface.BATCH else ""
        return helpers, expr

    @staticmethod
    def _emit_digest_computation(path: Optional[AcceptancePath]) -> Tuple[str, str, bool]:
        """Derive digest statement from AcceptancePath (Step E3), preserving EIP-191 wrap if used."""
        if path and path.is_local_digest and path.digest_expression:
            expr = path.digest_expression.replace("userOp.", "op.")
            needs_eth_sign = "toethsignedmessagehash" in expr.lower() or any(
                "toethsignedmessagehash" in n.lower() for n in path.recovery_call_nodes
            )
            # Rewrite method-style `.toEthSignedMessageHash()` to explicit library call so harness
            # compiles without requiring `using MessageHashUtils for bytes32;`.
            method_match = re.match(r"^(.*)\.toEthSignedMessageHash\s*\(\s*\)\s*$", expr, re.DOTALL)
            if method_match:
                inner = method_match.group(1).strip()
                expr = f"MessageHashUtils.toEthSignedMessageHash({inner})"
                needs_eth_sign = True
            if "keccak256(" in expr and expr.count("(") == expr.count(")"):
                if needs_eth_sign and "toethsignedmessagehash" not in expr.lower():
                    expr = f"MessageHashUtils.toEthSignedMessageHash({expr})"
                stmt = (
                    f"        // Acceptance path '{path.path_id}' uses local digest\n"
                    f"        bytes32 localDigest = {expr};\n"
                )
            else:
                base_expr = "keccak256(abi.encode(op.sender, op.nonce, keccak256(op.callData)))"
                if needs_eth_sign:
                    base_expr = f"MessageHashUtils.toEthSignedMessageHash({base_expr})"
                stmt = (
                    f"        // Acceptance path '{path.path_id}' uses local digest ({expr})\n"
                    f"        bytes32 localDigest = {base_expr};\n"
                )
            return stmt, "localDigest", needs_eth_sign
        return "", "userOpHash", False

    @staticmethod
    def _emit_session_signature_expr(path: Optional[AcceptancePath], digest_var: str) -> str:
        """Select signature encoding matching the bound acceptance path."""
        if path and path.path_condition:
            cond_text = " ".join(path.path_condition).lower()
            if "abi.decode" in cond_text or "signature.length > 65" in cond_text:
                return "abi.encode(sessionKey, abi.encodePacked(r, s, v))"
        return "abi.encodePacked(r, s, v)"

    @staticmethod
    def _detect_paymaster_sig_source(path: Optional[AcceptancePath]) -> str:
        """Determine whether the paymaster reads sponsor signature from op.signature or paymasterAndData."""
        if path:
            if path.signature_source in ("signature", "paymasterAndData"):
                return path.signature_source
            joined = " ".join(path.recovery_call_nodes).lower()
            if "paymasteranddata" in joined or "paymasterdata" in joined:
                return "paymasterAndData"
            if "signature" in joined:
                return "signature"
        return "signature"

    @staticmethod
    def _emit_binding_header(
        property: Property,
        binding: PropertyBinding,
        facts: ContractFacts,
        version: ProtocolVersion,
    ) -> str:
        """Emit auditable header comment listing every resolved binding driving this harness."""
        lines = [
            f"// AUTO-GENERATED by SpecGuard-AA FoundryFuzzBackend (Step F1)",
            f"// Property: {property.property_id} [{property.template_type.value}]",
            f"// Target: {facts.contract_name} | Version: {version.value} | Interface: {binding.execution_interface.value}",
        ]
        if property.source_chunk_ids:
            lines.append(f"// Sources: {', '.join(property.source_chunk_ids)}")
        if binding.path_id:
            lines.append(f"// Acceptance Path: {binding.path_id}")
        if binding.symbol_bindings:
            sym_parts = [
                f"{name}={sb.resolved_to} ({sb.status.value})"
                for name, sb in sorted(binding.symbol_bindings.items())
            ]
            lines.append(f"// Bindings: {', '.join(sym_parts)}")
        admin_names = [s.function_name for s in getattr(binding, "admin_setups", [])]
        if not admin_names and binding.admin_setup:
            admin_names = [binding.admin_setup.function_name]
        if admin_names:
            lines.append(f"// Admin Setups: {', '.join(admin_names)}")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _dedupe_lines(lines: List[str]) -> List[str]:
        seen = set()
        out = []
        for line in lines:
            if line not in seen:
                seen.add(line)
                out.append(line)
        return out

    @staticmethod
    def _resolve_relative_import(source_path: str, contract_name: str) -> str:
        """Derives clean relative import for the Solidity harness."""
        if not source_path:
            return f'import "../../src/{contract_name}.sol";'

        norm_path = source_path.replace("\\", "/")
        if "/contracts/src/" in f"/{norm_path}":
            rel = norm_path.split("contracts/", 1)[-1]
            return f'import "../../{rel}";'
        if os.path.exists(source_path):
            rel = os.path.relpath(
                os.path.abspath(source_path), os.path.abspath("contracts/test/generated")
            ).replace("\\", "/")
            return f'import "{rel}";'
        if norm_path.startswith("contracts/") or "/contracts/" in norm_path:
            rel = norm_path.split("contracts/", 1)[-1]
            return f'import "../../{rel}";'
        return f'import "../../src/{contract_name}.sol";'

    @staticmethod
    def _clean_name(name: str) -> str:
        return re.sub(r"[^a-zA-Z0-9_]", "_", name)

    @staticmethod
    def _extract_json(stdout: str) -> Optional[Dict[str, Any]]:
        """Extract JSON payload from forge test output, ignoring any surrounding text/warnings."""
        if not stdout:
            return None
        start = stdout.find("{")
        end = stdout.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(stdout[start : end + 1])
            except Exception:
                pass
        return None

    def _evaluate_json_results(
        self,
        json_data: Dict[str, Any],
        returncode: int,
        harness_code: str,
        property_id: str,
        raw_log_path: str,
    ) -> ValidationResult:
        """
        Evaluate parsed Foundry JSON output and return a structured ValidationResult.
        Rule B: No string decisions from console output. Decided purely via structured JSON test tree.
        """
        total_tests = 0
        failed_tests = []
        setup_reverts = []

        for contract_key, contract_data in json_data.items():
            if not isinstance(contract_data, dict):
                continue

            if contract_data.get("error"):
                setup_reverts.append(str(contract_data.get("error")))

            test_results = contract_data.get("test_results", {})
            for test_name, test_data in test_results.items():
                total_tests += 1
                status = test_data.get("status")
                is_failed = False
                reason = test_data.get("reason") or ""

                if isinstance(status, str):
                    if status.lower() in ("failure", "failed"):
                        is_failed = True
                elif isinstance(status, dict):
                    if "Failure" in status or "failed" in status:
                        is_failed = True
                        if not reason and isinstance(status.get("Failure"), str):
                            reason = status.get("Failure")

                if is_failed:
                    reason_lower = str(reason).lower()
                    if "setup failed" in reason_lower or "revert: setup" in reason_lower:
                        setup_reverts.append(f"{test_name}: {reason}")
                    else:
                        failed_tests.append((test_name, test_data))

        # 1. If setUp reverted or contract-level setup error occurred, report HARNESS_ERROR
        if setup_reverts:
            return ValidationResult(
                outcome=Outcome.HARNESS_ERROR,
                backend="FoundryFuzz",
                property_id=property_id,
                error_message=f"Harness setUp reverted: {'; '.join(setup_reverts)}",
                raw_artifact_path=raw_log_path,
            )

        # 2. If no tests ran and forge exited non-zero, report HARNESS_ERROR
        if total_tests == 0 and returncode != 0:
            return ValidationResult(
                outcome=Outcome.HARNESS_ERROR,
                backend="FoundryFuzz",
                property_id=property_id,
                error_message="No tests executed and forge exited with error",
                raw_artifact_path=raw_log_path,
            )

        # 3. If any assertion failed in an obligation test, report VIOLATED
        if failed_tests:
            failing_name, failing_data = failed_tests[0]
            counterexample = failing_data.get("counterexample") or {}
            decoded_logs = failing_data.get("decoded_logs") or []
            reason = failing_data.get("reason") or "Assertion violated in test harness"

            witness = Witness(
                backend="FoundryFuzz",
                reproducible_test_code=harness_code,
                user_op_json=counterexample if isinstance(counterexample, dict) else {"raw_counterexample": str(counterexample)},
                trace_events=decoded_logs if isinstance(decoded_logs, list) else [str(decoded_logs)],
                is_valid=True,
                expected_test_name=failing_name,
                expected_assertion=str(reason),
            )

            match = re.search(r"test(?:Fuzz)?_obligation_([a-zA-Z0-9_\-]+)", failing_name)
            obligation_id = match.group(1) if match else failing_name

            return ValidationResult(
                outcome=Outcome.VIOLATED,
                backend="FoundryFuzz",
                property_id=property_id,
                failing_obligation_id=obligation_id,
                witness=witness,
                error_message=str(reason),
                raw_artifact_path=raw_log_path,
            )

        # 4. All tests passed cleanly
        return ValidationResult(
            outcome=Outcome.HELD,
            backend="FoundryFuzz",
            property_id=property_id,
            raw_artifact_path=raw_log_path,
        )
