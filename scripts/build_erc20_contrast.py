# SPDX-License-Identifier: MIT
"""
Build ERC-20 Contrast Inventory & Labels (Step D3 / Task 1.6).

Rebuilt under the same union-over-mechanisms rule used for AA (81/24 = 3.4 ob/contract)
and ERC-4626 (48/10 = 4.8 ob/contract).
Covers 28 obligations across the same 8 ERC-20 tokens (28/8 = 3.5 ob/contract):
  - Core transfer / allowance / supply semantics
  - EIP-2612 permit (domain separator, nonce, deadline, malleability, zero-addr, ERC-1271)
  - Pausability and blocklists / freezes
  - Fee-on-transfer
  - Rebasing supply
  - Upgradeable proxies & storage layout
  - Mint and burn authority
  - Snapshot and voting extensions (checkpoints, delegation)
  - Transfer hooks (ERC-1363 / ERC-777 reentrancy)
  - Decimals handling & downcast overflow (e.g. uint96)
  - Allowance race condition & infinite-allowance semantics
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
INV_PATH = ROOT_DIR / "corpus" / "phase_d" / "d3_erc20_inventory.json"
LBL_PATH = ROOT_DIR / "corpus" / "phase_d" / "d3_erc20_labels.json"

erc20_inventory = {
    "domain": "ERC-20",
    "note": (
        "Contrast inventory for D3 rebuilt under the union-over-mechanisms rule "
        "at construction parity with AA (28/8 = 3.5 vs AA 81/24 = 3.4 obligations per contract)."
    ),
    "obligations": [
        # Core transfer & return semantics (T-001 to T-004)
        {"id": "T-001", "family": "CORE", "statement": "transfer and transferFrom must return a boolean and callers must check it.", "triggers": ["transfer_fn"]},
        {"id": "T-002", "family": "CORE", "statement": "transfer of zero value must not revert.", "triggers": ["transfer_fn"]},
        {"id": "T-003", "family": "CORE", "statement": "transfer and transferFrom must reject or explicitly handle the zero address.", "triggers": ["transfer_fn"]},
        {"id": "T-004", "family": "CORE", "statement": "totalSupply must equal the sum of balances across every mint, burn, and transfer path.", "triggers": ["transfer_fn", "mint_fn", "burn_fn"]},

        # Allowance mechanics (T-005 to T-007)
        {"id": "T-005", "family": "ALLOW", "statement": "approve must be guarded against the allowance race, or increase/decrease helpers provided.", "triggers": ["approve_fn"]},
        {"id": "T-006", "family": "ALLOW", "statement": "transferFrom must revert or return false when the allowance is insufficient.", "triggers": ["approve_fn"]},
        {"id": "T-007", "family": "ALLOW", "statement": "infinite allowance sentinel (max uint) must not decrement silently or underflow.", "triggers": ["approve_fn"]},

        # Decimals & narrow balance arithmetic (T-008 to T-009)
        {"id": "T-008", "family": "DEC", "statement": "decimals must be honoured consistently by any internal or integrator arithmetic on amounts.", "triggers": ["decimals_nonstandard"]},
        {"id": "T-009", "family": "DEC", "statement": "narrow balance/allowance packing (e.g. uint96) must revert on overflow rather than silently truncating.", "triggers": ["narrow_uint_balance"]},

        # Fee-on-transfer (T-010 to T-011)
        {"id": "T-010", "family": "FOT", "statement": "transfer must not silently credit less than the nominal amount sent without accounting disclosure.", "triggers": ["fee_on_transfer"]},
        {"id": "T-011", "family": "FOT", "statement": "transfer fee rate must be bounded by a hard maximum cap.", "triggers": ["fee_on_transfer"]},

        # Rebasing supply (T-012 to T-013)
        {"id": "T-012", "family": "REB", "statement": "balances must reflect live share conversion and must not be assumed constant between reads.", "triggers": ["rebasing"]},
        {"id": "T-013", "family": "REB", "statement": "rounding in share-to-amount conversion must not allow zero-cost value extraction across repeated transfers.", "triggers": ["rebasing"]},

        # Mint & burn authority (T-014 to T-016)
        {"id": "T-014", "family": "SUPPLY", "statement": "public/external mint must be strictly access-controlled.", "triggers": ["mint_fn"]},
        {"id": "T-015", "family": "SUPPLY", "statement": "mint supply rate or cap must be enforced when minting is bounded by policy.", "triggers": ["mint_cap_or_timelock"]},
        {"id": "T-016", "family": "SUPPLY", "statement": "burn must not allow burning another holder's balance without sufficient allowance or authority.", "triggers": ["burn_fn"]},

        # Pausability & blocklists (T-017 to T-019)
        {"id": "T-017", "family": "PAUSE", "statement": "a pause mechanism must halt state-mutating transfers cleanly without permanently stranding funds.", "triggers": ["pausable"]},
        {"id": "T-018", "family": "PAUSE", "statement": "a blacklist/freeze mechanism must enforce consistent blocking on both sender and recipient paths.", "triggers": ["blacklist"]},
        {"id": "T-019", "family": "PAUSE", "statement": "blacklist fund destruction must be restricted and explicitly auditable.", "triggers": ["destroy_black_funds"]},

        # EIP-2612 Permit & Signature Verification (T-020 to T-023)
        {"id": "T-020", "family": "PERMIT", "statement": "permit must validate an EIP-712 domain separator binding chainId and verifyingContract (address(this)).", "triggers": ["permit_fn"]},
        {"id": "T-021", "family": "PERMIT", "statement": "permit must increment a per-owner nonce and enforce deadline expiration.", "triggers": ["permit_fn"]},
        {"id": "T-022", "family": "PERMIT", "statement": "permit must reject malleable high-s signatures and zero-address ecrecover results.", "triggers": ["permit_fn"]},
        {"id": "T-023", "family": "PERMIT", "statement": "permit supporting smart-contract signers must validate ERC-1271 magic value cleanly.", "triggers": ["erc1271_permit"]},

        # Governance / Checkpoints / Voting Extensions (T-024 to T-025)
        {"id": "T-024", "family": "GOV", "statement": "voting power checkpoints must update atomically on every mint, burn, and transfer when delegated.", "triggers": ["votes_checkpoints"]},
        {"id": "T-025", "family": "GOV", "statement": "delegateBySig must bind nonce, expiry, and domain separator to prevent replay.", "triggers": ["votes_checkpoints"]},

        # Transfer hooks (ERC-777 / ERC-1363) (T-026)
        {"id": "T-026", "family": "HOOK", "statement": "transfer callbacks/hooks must not enable reentrancy into token balances or integrators.", "triggers": ["transfer_hook"]},

        # Upgradeable proxies (T-027 to T-028)
        {"id": "T-027", "family": "UPG", "statement": "an upgradeable token must preserve storage layout across implementations.", "triggers": ["upgradeable"]},
        {"id": "T-028", "family": "UPG", "statement": "an upgradeable token implementation must disable direct initialization / protect reinitializers.", "triggers": ["upgradeable"]},
    ],
}

CORE = {"T-001", "T-002", "T-003", "T-004", "T-005", "T-006", "T-007"}

# Same 8 representative ERC-20 tokens, labeled across all 28 obligations.
# Explicit unclear cells preserved (never folded into not_applicable).
token_specs = [
    {
        "file": "OZ_ERC20.sol + ERC20Permit.sol",
        "enforced": CORE - {"T-005"} | {"T-020", "T-021", "T-022"},
        "absent": {"T-005"},  # OZ v5 removed increaseAllowance; plain approve
        "unclear": set(),
    },
    {
        "file": "OZ_ERC20.sol + ERC20Pausable.sol",
        "enforced": CORE - {"T-005"},
        "absent": {"T-005"},
        "unclear": {"T-017"},  # pause authority lives outside mixin
    },
    {
        "file": "USDT_TetherToken.sol",
        "enforced": {"T-003", "T-004", "T-006", "T-007", "T-008", "T-011", "T-014", "T-016"},
        "absent": {"T-001", "T-005", "T-010", "T-017", "T-018", "T-019", "T-027", "T-028"},
        "unclear": {"T-002"},  # onlyPayloadSize modifier edge case
    },
    {
        "file": "USDC_FiatTokenV2_2.sol",
        "enforced": (CORE - {"T-005"}) | {"T-008", "T-014", "T-016", "T-020", "T-021", "T-022", "T-023"},
        "absent": {"T-005", "T-018"},  # plain approve; blacklisting freezes funds by design
        "unclear": {"T-017", "T-027", "T-028"},  # proxy layout & reinitializer not verifiable from single file
    },
    {
        "file": "Lido_StETH.sol",
        "enforced": (CORE - {"T-005"}) | {"T-013"},
        "absent": {"T-005", "T-010", "T-012"},  # 1-wei rounding on transfer & rebasing balanceOf
        "unclear": {"T-014", "T-016", "T-017", "T-027", "T-028"},  # authority & proxy live in Lido.sol
    },
    {
        "file": "Maker_Dai.sol",
        "enforced": (CORE - {"T-005"}) | {"T-014", "T-016"},
        "absent": {"T-005", "T-020", "T-021", "T-022"},  # pre-EIP-2612 permit signature & bare ecrecover
        "unclear": set(),
    },
    {
        "file": "Uniswap_Uni.sol",
        "enforced": (CORE - {"T-005"}) | {"T-009", "T-014", "T-015", "T-020", "T-021", "T-024", "T-025"},
        "absent": {"T-005", "T-022"},  # bare ecrecover without low-s check
        "unclear": set(),
    },
    {
        "file": "Compound_Comp.sol",
        "enforced": (CORE - {"T-005"}) | {"T-009", "T-020", "T-021", "T-024", "T-025"},
        "absent": {"T-005", "T-022"},  # bare ecrecover without low-s check
        "unclear": set(),
    },
]

all_ids = [o["id"] for o in erc20_inventory["obligations"]]
contracts = []
for spec in token_specs:
    labels = {}
    for oid in all_ids:
        if oid in spec["enforced"]:
            lbl = "applicable_enforced"
        elif oid in spec["absent"]:
            lbl = "applicable_absent"
        elif oid in spec["unclear"]:
            lbl = "unclear"
        else:
            lbl = "not_applicable"
        labels[oid] = {"label": lbl, "reason": f"Union-over-mechanisms audit label for {oid}."}
    contracts.append(
        {
            "file": spec["file"],
            "labels": labels,
            "summary": {
                "applicable_enforced": len(spec["enforced"]),
                "applicable_absent": len(spec["absent"]),
                "unclear": len(spec["unclear"]),
                "not_applicable": len(all_ids) - len(spec["enforced"]) - len(spec["absent"]) - len(spec["unclear"]),
            },
        }
    )

erc20_labels = {
    "domain": "ERC-20",
    "annotator": "A (single-annotator contrast baseline)",
    "obligation_count": len(all_ids),
    "scoping_rule": "Union-over-mechanisms across 8 representative ERC-20 tokens at construction parity with AA and ERC-4626.",
    "contracts": contracts,
}

INV_PATH.write_text(json.dumps(erc20_inventory, indent=2), encoding="utf-8")
LBL_PATH.write_text(json.dumps(erc20_labels, indent=2), encoding="utf-8")

app_sets = {
    c["file"]: {
        oid for oid, ld in c["labels"].items()
        if ld["label"] in ("applicable_enforced", "applicable_absent")
    }
    for c in contracts
}
pairs = list(itertools.combinations(app_sets.keys(), 2))
delta = sum(
    1.0 - (len(app_sets[a] & app_sets[b]) / len(app_sets[a] | app_sets[b]))
    for a, b in pairs
) / len(pairs)
total_cells = len(contracts) * len(all_ids)
na_cells = sum(c["summary"]["not_applicable"] for c in contracts)
unclear_cells = sum(c["summary"]["unclear"] for c in contracts)
print(f"Saved {INV_PATH} ({len(all_ids)} obligations) and {LBL_PATH} ({len(contracts)} contracts)")
print(f"ERC-20 ratio: {len(all_ids)}/{len(contracts)} = {len(all_ids)/len(contracts):.1f} ob/contract")
print(f"Cells: total={total_cells}, NA={na_cells} ({na_cells/total_cells*100:.1f}%), unclear={unclear_cells} ({unclear_cells/total_cells*100:.1f}%)")
print(f"delta_ERC20 = {delta:.4f} over {len(pairs)} pairs")
