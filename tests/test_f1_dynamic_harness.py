# SPDX-License-Identifier: MIT
"""
Dedicated Unit Tests for Step F1: Binding-Driven Dynamic Harness Generation.

Verifies:
1. Generated harnesses use real keys (makeAddrAndKey / vm.addr) and real signatures (vm.sign).
2. ZERO call stubbing / mocking exists anywhere in generated harnesses.
3. Administrative setup is derived strictly from the target contract's own setter API,
   caller guard, and constructor signature — no hardcoded setSessionKey or silent fallback.
4. Any UNRESOLVED or AMBIGUOUS symbol emits nothing (no file written) and returns
   Outcome.UNVALIDATABLE (never HELD).
5. Renaming a bound state variable changes the generated harness.
6. Adding a contract with a completely different admin API and swapped constructor order
   requires ZERO backend source change.
7. Operation struct and paymasterAndData prefix follow ProtocolVersion (v0.6 vs v0.7).
8. CallData follows ExecutionInterface (CLASSIC, BATCH with helpers, ERC7579, UNRESOLVED).
9. AcceptancePath drives digest computation and paymaster signature placement.
10. One obligation test function per property (testFuzz_obligation_<id>).
11. Dispatcher propagates Outcome.UNVALIDATABLE cleanly.
"""

import os
import pytest

from specguard.backends.dispatcher import BackendDispatcher
from specguard.backends.foundry_fuzz import FoundryFuzzBackend
from specguard.models import (
    AcceptancePath,
    AdminFunctionSetup,
    BindKind,
    BindStatus,
    ContractFacts,
    ExecutionInterface,
    Outcome,
    Property,
    PropertyBinding,
    PropertyType,
    ProtocolVersion,
    Role,
    SymbolBinding,
)


def _make_facts(
    contract_name: str = "DelegatedAccount",
    source_path: str = "contracts/src/worked_examples/DelegatedAccount.sol",
    admin_setups=None,
    constructor_params=None,
    protocol_version: ProtocolVersion = ProtocolVersion.V0_7,
    target_decode_layout=None,
) -> ContractFacts:
    return ContractFacts(
        contract_name=contract_name,
        source_path=source_path,
        roles=[Role.ACCOUNT],
        admin_setups=admin_setups
        if admin_setups is not None
        else [
            AdminFunctionSetup(
                function_name="setSessionKey",
                target_state_var="sessionKey",
                written_state_vars=["sessionKey", "allowedTarget"],
                parameters=[
                    {"name": "key", "type": "address"},
                    {"name": "target", "type": "address"},
                ],
                caller_guard="onlyOwner",
                caller_expr="owner",
                guard_kind="modifier",
            )
        ],
        constructor_params=constructor_params
        if constructor_params is not None
        else [
            {"name": "_entryPoint", "type": "address"},
            {"name": "_owner", "type": "address"},
        ],
        protocol_version=protocol_version,
        target_decode_layout=target_decode_layout,
    )


def _make_session_binding(
    facts: ContractFacts,
    key_var: str = "sessionKey",
    policy_var: str = "allowedTarget",
    interface: ExecutionInterface = ExecutionInterface.CLASSIC,
    version: ProtocolVersion = ProtocolVersion.V0_7,
    path: AcceptancePath | None = None,
) -> PropertyBinding:
    admin = facts.admin_setups[0] if facts.admin_setups else None
    return PropertyBinding(
        validator_function="validateUserOp",
        key_mapping=key_var,
        target_policy_mapping=policy_var,
        execution_interface=interface,
        protocol_version=version,
        admin_setup=admin,
        admin_setups=[admin] if admin else [],
        acceptance_path=path,
        path_id=path.path_id if path else None,
        status=BindStatus.RESOLVED,
        symbol_bindings={
            "validator": SymbolBinding(
                symbol="validator",
                resolved_to="validateUserOp",
                kind=BindKind.FUNCTION,
                status=BindStatus.RESOLVED,
            ),
            "sessionKey": SymbolBinding(
                symbol="sessionKey",
                resolved_to=key_var,
                kind=BindKind.STATE_VAR,
                status=BindStatus.RESOLVED,
            ),
            "allowedTarget": SymbolBinding(
                symbol="allowedTarget",
                resolved_to=policy_var,
                kind=BindKind.STATE_VAR,
                status=BindStatus.RESOLVED,
            ),
        },
    )


def test_f1_harness_uses_real_keys_and_vm_sign(tmp_path):
    """Harness generates real key pairs via makeAddrAndKey and signs with vm.sign."""
    facts = _make_facts()
    binding = _make_session_binding(facts)
    prop = Property(
        property_id="PROP-SES-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )

    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    harness = backend._generate_harness(prop, binding, facts)

    assert harness is not None
    assert "makeAddrAndKey" in harness
    assert "vm.sign" in harness
    assert "function testFuzz_obligation_PROP_SES_001(" in harness


def test_f1_harness_zero_mock_calls(tmp_path):
    """Step F1 requirement: ZERO vm.mockCall statements in any generated harness."""
    banned = "vm." + "mockCall"
    facts = _make_facts()
    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )

    for p_type in (PropertyType.SESSION, PropertyType.AUTH, PropertyType.NONCE, PropertyType.PAYMASTER):
        prop = Property(
            property_id=f"PROP-TEST-{p_type.value}",
            template_type=p_type,
            target_role=Role.PAYMASTER if p_type == PropertyType.PAYMASTER else Role.ACCOUNT,
            precondition="true",
            required_condition="true",
        )
        if p_type == PropertyType.SESSION:
            binding = _make_session_binding(facts)
        elif p_type == PropertyType.PAYMASTER:
            binding = PropertyBinding(
                validator_function="validatePaymasterUserOp",
                used_coupon_mapping="usedCoupon",
                sponsor_variable="sponsor",
                status=BindStatus.RESOLVED,
            )
        else:
            binding = PropertyBinding(validator_function="validateUserOp", status=BindStatus.RESOLVED)

        harness = backend._generate_harness(prop, binding, facts)
        assert harness is not None
        assert banned not in harness


def test_f1_unresolved_symbol_emits_nothing_and_marks_unvalidatable(tmp_path):
    """Any UNRESOLVED symbol must emit no file and return Outcome.UNVALIDATABLE."""
    gen_dir = tmp_path / "gen"
    art_dir = tmp_path / "art"
    facts = _make_facts()
    binding = _make_session_binding(facts)
    binding.symbol_bindings["allowedTarget"] = SymbolBinding(
        symbol="allowedTarget",
        resolved_to=None,
        kind=BindKind.STATE_VAR,
        evidence=["no_candidate_found"],
        status=BindStatus.UNRESOLVED,
    )
    prop = Property(
        property_id="PROP-UNRES-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )

    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(gen_dir),
        artifact_dir=str(art_dir),
    )
    assert backend._generate_harness(prop, binding, facts) is None

    res = backend.validate(prop, binding, facts)
    assert res.outcome == Outcome.UNVALIDATABLE
    assert "UNRESOLVED" in (res.error_message or "")
    assert list(gen_dir.glob("*.t.sol")) == []


def test_f1_ambiguous_symbol_marks_unvalidatable(tmp_path):
    """AMBIGUOUS symbol must emit no file and return Outcome.UNVALIDATABLE."""
    gen_dir = tmp_path / "gen"
    art_dir = tmp_path / "art"
    facts = _make_facts()
    binding = _make_session_binding(facts)
    binding.status = BindStatus.AMBIGUOUS
    binding.symbol_bindings["sessionKey"] = SymbolBinding(
        symbol="sessionKey",
        resolved_to=None,
        kind=BindKind.STATE_VAR,
        evidence=["ambiguous_candidates:keyA,keyB"],
        status=BindStatus.AMBIGUOUS,
    )
    prop = Property(
        property_id="PROP-AMBIG-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )

    backend = FoundryFuzzBackend(forge_path="forge", test_dir=str(gen_dir), artifact_dir=str(art_dir))
    res = backend.validate(prop, binding, facts)
    assert res.outcome == Outcome.UNVALIDATABLE
    assert list(gen_dir.glob("*.t.sol")) == []


def test_f1_renaming_state_variable_changes_generated_harness(tmp_path):
    """Renaming a bound state variable must change the emitted harness."""
    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    prop = Property(
        property_id="PROP-SES-RENAME",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )

    facts_a = _make_facts()
    harness_a = backend._generate_harness(prop, _make_session_binding(facts_a, "sessionKey", "allowedTarget"), facts_a)

    facts_b = _make_facts(
        admin_setups=[
            AdminFunctionSetup(
                function_name="setSessionKey",
                target_state_var="delegateRegistry",
                written_state_vars=["delegateRegistry", "permittedDestination"],
                parameters=[
                    {"name": "key", "type": "address"},
                    {"name": "dest", "type": "address"},
                ],
                caller_guard="onlyOwner",
                caller_expr="owner",
                guard_kind="modifier",
            )
        ]
    )
    harness_b = backend._generate_harness(
        prop, _make_session_binding(facts_b, "delegateRegistry", "permittedDestination"), facts_b
    )

    assert harness_a is not None and harness_b is not None
    assert harness_a != harness_b
    assert "delegateRegistry" in harness_b
    assert "permittedDestination" in harness_b
    assert "sessionKey=delegateRegistry" in harness_b
    assert "allowedTarget=permittedDestination" in harness_b
    assert "sessionKey=sessionKey" not in harness_b
    assert "allowedTarget=allowedTarget" not in harness_b
    assert "(permittedDestination)" in harness_b


def test_f1_custom_admin_api_and_swapped_constructor_without_backend_change(tmp_path):
    """Adding a contract with a totally different admin API & guard needs zero backend changes."""
    custom_setup = AdminFunctionSetup(
        function_name="authorizeDelegate",
        target_state_var="delegateActive",
        written_state_vars=["delegateActive", "destAllowlist", "validTill"],
        parameters=[
            {"name": "expiresAt", "type": "uint48"},
            {"name": "dest", "type": "address"},
            {"name": "delegate", "type": "address"},
        ],
        caller_guard="onlyAdmin",
        caller_expr="admin",
        guard_kind="modifier",
    )
    facts = _make_facts(
        contract_name="CustomVaultAccount",
        source_path="contracts/src/custom/CustomVaultAccount.sol",
        admin_setups=[custom_setup],
        constructor_params=[
            {"name": "_admin", "type": "address"},
            {"name": "_entryPoint", "type": "IEntryPoint"},
        ],
    )
    binding = _make_session_binding(facts, key_var="delegateActive", policy_var="destAllowlist")
    prop = Property(
        property_id="PROP-CUSTOM-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )

    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    harness = backend._generate_harness(prop, binding, facts)

    assert harness is not None
    assert "setSessionKey" not in harness
    assert 'authorizeDelegate(uint48,address,address)", policyExpiry, policyTarget, sessionKey' in harness
    assert "vm.prank(admin);" in harness
    assert "new CustomVaultAccount(admin, IEntryPoint(entryPoint))" in harness
    assert "require(ok_0," in harness
    assert 'import "../../src/custom/CustomVaultAccount.sol";' in harness


def test_f1_missing_admin_setup_emits_unvalidatable(tmp_path):
    """SESSION property with no discovered admin setter returns UNVALIDATABLE."""
    facts = _make_facts(admin_setups=[])
    binding = _make_session_binding(facts)
    prop = Property(
        property_id="PROP-NOADMIN-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )

    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    assert backend._generate_harness(prop, binding, facts) is None
    res = backend.validate(prop, binding, facts)
    assert res.outcome == Outcome.UNVALIDATABLE


def test_f1_version_indexed_struct_and_paymaster_prefix(tmp_path):
    """v0.6 emits unpacked UserOperation + 20-byte prefix; v0.7 uses PackedUserOperation + 52-byte prefix."""
    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    prop = Property(
        property_id="PROP-PAY-001",
        template_type=PropertyType.PAYMASTER,
        target_role=Role.PAYMASTER,
        precondition="validCoupon(op)",
        required_condition="singleUse(coupon)",
    )

    facts_v06 = _make_facts(
        contract_name="LegacyPaymaster",
        source_path="contracts/src/LegacyPaymaster.sol",
        protocol_version=ProtocolVersion.V0_6,
    )
    binding_v06 = PropertyBinding(
        validator_function="validatePaymasterUserOp",
        used_coupon_mapping="usedCoupon",
        sponsor_variable="sponsor",
        protocol_version=ProtocolVersion.V0_6,
        status=BindStatus.RESOLVED,
        acceptance_path=AcceptancePath(
            path_id="path_pm_0",
            function_name="validatePaymasterUserOp",
            signature_source="signature",
        ),
    )
    h06 = backend._generate_harness(prop, binding_v06, facts_v06)
    assert h06 is not None
    assert "struct UserOperation {" in h06
    assert "PackedUserOperation" not in h06
    assert "20 bytes" in h06
    assert "op.signature = sponsorSig;" in h06

    facts_v07 = _make_facts(
        contract_name="CouponPaymaster",
        source_path="contracts/src/worked_examples/CouponPaymaster.sol",
        protocol_version=ProtocolVersion.V0_7,
    )
    binding_v07 = PropertyBinding(
        validator_function="validatePaymasterUserOp",
        used_coupon_mapping="usedCoupon",
        sponsor_variable="sponsor",
        protocol_version=ProtocolVersion.V0_7,
        status=BindStatus.RESOLVED,
        acceptance_path=AcceptancePath(
            path_id="path_pm_0",
            function_name="validatePaymasterUserOp",
            signature_source="signature",
        ),
    )
    h07 = backend._generate_harness(prop, binding_v07, facts_v07)
    assert h07 is not None
    assert "PackedUserOperation" in h07
    assert "52 bytes" in h07
    assert "op.signature = sponsorSig;" in h07


def test_f1_execution_interface_batch_and_unresolved(tmp_path):
    """BATCH emits singleton helpers; UNRESOLVED blocks target-policy harness emission."""
    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    facts = _make_facts()
    prop = Property(
        property_id="PROP-EXEC-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )

    h_batch = backend._generate_harness(
        prop, _make_session_binding(facts, interface=ExecutionInterface.BATCH), facts
    )
    assert h_batch is not None
    assert "executeBatch(address[],uint256[],bytes[])" in h_batch
    assert "function _singletonAddressArray" in h_batch

    binding_unres_exec = _make_session_binding(facts, interface=ExecutionInterface.UNRESOLVED)
    assert backend._generate_harness(prop, binding_unres_exec, facts) is None
    res = backend.validate(prop, binding_unres_exec, facts)
    assert res.outcome == Outcome.UNVALIDATABLE


def test_f1_acceptance_path_local_digest_and_raw20_expiry(tmp_path):
    """AcceptancePath controls digest computation; raw20 layout triggers expiry path callData."""
    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    facts = _make_facts(
        contract_name="ExpirySessionAccount",
        source_path="contracts/src/worked_examples/ExpirySessionAccount.sol",
        admin_setups=[
            AdminFunctionSetup(
                function_name="setSessionKey",
                target_state_var="sessionExpiry",
                written_state_vars=["sessionKey", "allowedTarget", "sessionExpiry"],
                parameters=[
                    {"name": "key", "type": "address"},
                    {"name": "target", "type": "address"},
                    {"name": "expiry", "type": "uint48"},
                ],
                caller_guard="owner",
                caller_expr="owner",
                guard_kind="require",
            )
        ],
        target_decode_layout="raw20",
    )
    local_path = AcceptancePath(
        path_id="path_1_session",
        function_name="validateUserOp",
        digest_expression="keccak256(abi.encode(userOp.sender, userOp.nonce, keccak256(userOp.callData)))",
        is_local_digest=True,
        state_vars_read=["sessionKey", "allowedTarget"],
    )
    binding = _make_session_binding(facts, path=local_path)
    binding.custom_bindings["expiry_mapping"] = "sessionExpiry"
    prop = Property(
        property_id="PROP-EXP-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="before(block.timestamp, sessionExpiry[K])",
    )
    harness = backend._generate_harness(prop, binding, facts)
    assert harness is not None
    assert "bytes32 localDigest = keccak256(abi.encode(op.sender, op.nonce, keccak256(op.callData)));" in harness
    assert "vm.sign(sessionKeyPk, localDigest);" in harness
    assert "op.callData = abi.encodePacked(policyTarget);" in harness
    assert "function testFuzz_obligation_PROP_EXP_001(" in harness


def test_f1_dispatcher_propagates_unvalidatable(tmp_path):
    """BackendDispatcher must propagate Outcome.UNVALIDATABLE instead of collapsing to HELD."""
    dispatcher = BackendDispatcher()
    dispatcher.fuzz_backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    dispatcher.dispatch_map[PropertyType.SESSION] = [dispatcher.fuzz_backend]

    facts = _make_facts(admin_setups=[])
    binding = _make_session_binding(facts)
    prop = Property(
        property_id="PROP-DISP-UNVAL",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )
    res = dispatcher.validate_property(prop, binding, facts)
    assert res.outcome == Outcome.UNVALIDATABLE


def test_f1_evaluate_json_extracts_fuzz_obligation_id():
    """_evaluate_json_results extracts obligation ID from testFuzz_obligation_<id>."""
    backend = FoundryFuzzBackend(forge_path="dummy_forge")
    sample_json = {
        "contracts/test/generated/Test_PROP_SES_001.t.sol:Test_PROP_SES_001": {
            "test_results": {
                "testFuzz_obligation_PROP_SES_001(address)": {
                    "status": "Failure",
                    "reason": "VIOLATION [PROP-SES-001]: accepted unauthorized target",
                    "counterexample": {"unauthorizedTarget": "0x9999"},
                    "decoded_logs": [],
                }
            }
        }
    }
    res = backend._evaluate_json_results(sample_json, 1, "// code", "PROP-SES-001", "log.txt")
    assert res.outcome == Outcome.VIOLATED
    assert res.failing_obligation_id == "PROP_SES_001"


def test_f1_paymaster_uses_real_entrypoint_and_deposit(tmp_path):
    """Paper §6: Paymaster harness deploys real EntryPoint and funds paymaster deposit."""
    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    facts = _make_facts(
        contract_name="CouponPaymaster",
        source_path="contracts/src/worked_examples/CouponPaymaster.sol",
        protocol_version=ProtocolVersion.V0_7,
    )
    binding = PropertyBinding(
        validator_function="validatePaymasterUserOp",
        used_coupon_mapping="usedCoupon",
        sponsor_variable="sponsor",
        protocol_version=ProtocolVersion.V0_7,
        status=BindStatus.RESOLVED,
        acceptance_path=AcceptancePath(
            path_id="path_pm_0",
            function_name="validatePaymasterUserOp",
            signature_source="signature",
        ),
    )
    prop = Property(
        property_id="PROP-PAY-EP",
        template_type=PropertyType.PAYMASTER,
        target_role=Role.PAYMASTER,
        precondition="validCoupon(op)",
        required_condition="singleUse(coupon)",
    )
    harness = backend._generate_harness(prop, binding, facts)
    assert harness is not None
    assert "new EntryPoint()" in harness
    assert "entryPoint.depositTo" in harness
    assert "vm.prank(address(entryPoint))" in harness


def test_f1_session_emits_binding_adequacy_check(tmp_path):
    """Paper §5.3: Target-policy session harness emits binding adequacy check."""
    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    facts = _make_facts()
    binding = _make_session_binding(facts)
    prop = Property(
        property_id="PROP-ADEQ-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )
    harness = backend._generate_harness(prop, binding, facts)
    assert harness is not None
    assert "testAdequacy_targetBinding_PROP_ADEQ_001" in harness
    assert "Binding adequacy check failed" in harness


def test_f1_local_digest_preserves_eip191_wrap(tmp_path):
    """Local digest using toEthSignedMessageHash imports MessageHashUtils and preserves wrap."""
    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    facts = _make_facts()
    path = AcceptancePath(
        path_id="path_1_session",
        function_name="validateUserOp",
        digest_expression="keccak256(abi.encode(userOp.sender, userOp.nonce, keccak256(userOp.callData))).toEthSignedMessageHash()",
        is_local_digest=True,
        recovery_call_nodes=["localDigest.toEthSignedMessageHash().recover(userOp.signature)"],
    )
    binding = _make_session_binding(facts, path=path)
    prop = Property(
        property_id="PROP-EIP191-001",
        template_type=PropertyType.SESSION,
        target_role=Role.ACCOUNT,
        precondition="signedBy(op, K)",
        required_condition="permittedTarget(op, K)",
    )
    harness = backend._generate_harness(prop, binding, facts)
    assert harness is not None
    assert "MessageHashUtils.sol" in harness
    assert "MessageHashUtils.toEthSignedMessageHash(" in harness


def test_f1_binder_uses_real_paymaster_selector():
    """Paper §5.3: Paymaster binding records verified keccak256 selector 0x52b7512c."""
    from specguard.binding.binder import (
        NormalizerAndBinder,
        SELECTOR_VALIDATE_PAYMASTER_OP,
    )
    from specguard.models import StateVariableFact, MechanismTag

    assert SELECTOR_VALIDATE_PAYMASTER_OP == "0x52b7512c"
    facts = ContractFacts(
        contract_name="CouponPaymaster",
        source_path="contracts/src/worked_examples/CouponPaymaster.sol",
        roles=[Role.PAYMASTER],
        state_variables=[
            StateVariableFact(name="sponsor", type_str="address"),
            StateVariableFact(name="usedCoupon", type_str="mapping(bytes32 => bool)"),
        ],
        mechanism_tags=[
            MechanismTag(
                tag="consumed_set",
                evidence_nodes=["State variable 'usedCoupon' is mapping(bytes32 => bool) written true without reset"],
            )
        ],
    )
    prop = Property(
        property_id="PROP-PM-SEL",
        template_type=PropertyType.PAYMASTER,
        target_role=Role.PAYMASTER,
        precondition="validCoupon(op)",
        required_condition="singleUse(coupon)",
    )
    binding = NormalizerAndBinder().bind(prop, facts)
    assert binding is not None
    assert binding.symbol_bindings["validator"].evidence == ["selector:0x52b7512c"]


def test_f1_missing_coupon_mapping_emits_unvalidatable(tmp_path):
    """Task 1.3: Missing used_coupon_mapping or sponsor_variable returns UNVALIDATABLE (no silent fallback)."""
    backend = FoundryFuzzBackend(
        forge_path="forge",
        test_dir=str(tmp_path / "gen"),
        artifact_dir=str(tmp_path / "art"),
    )
    facts = _make_facts(
        contract_name="CouponPaymaster",
        source_path="contracts/src/worked_examples/CouponPaymaster.sol",
        protocol_version=ProtocolVersion.V0_7,
    )
    prop = Property(
        property_id="PROP-PM-MISSING-MAP",
        template_type=PropertyType.PAYMASTER,
        target_role=Role.PAYMASTER,
        precondition="validCoupon(op)",
        required_condition="singleUse(coupon)",
    )
    binding_no_coupon = PropertyBinding(
        validator_function="validatePaymasterUserOp",
        used_coupon_mapping=None,
        sponsor_variable="sponsor",
        status=BindStatus.RESOLVED,
    )
    assert backend._generate_harness(prop, binding_no_coupon, facts) is None
    res1 = backend.validate(prop, binding_no_coupon, facts)
    assert res1.outcome == Outcome.UNVALIDATABLE

    binding_no_sponsor = PropertyBinding(
        validator_function="validatePaymasterUserOp",
        used_coupon_mapping="usedCoupon",
        sponsor_variable=None,
        status=BindStatus.RESOLVED,
    )
    assert backend._generate_harness(prop, binding_no_sponsor, facts) is None
    res2 = backend.validate(prop, binding_no_sponsor, facts)
    assert res2.outcome == Outcome.UNVALIDATABLE
