# Obligation Diversity Evaluation Results (Step D3)

> Generated automatically by `scripts/compute_all_diversity.py`.
> `unclear` cells are reported separately and NEVER folded into `not_applicable`.

## Metric & Construction Rule
Measures the average pairwise Jaccard distance over applicable obligation sets:
$$\text{distance}(A, B) = 1 - \frac{|App(A) \cap App(B)|}{|App(A) \cup App(B)|}$$

Where $App(c) = \text{applicable\_enforced}(c) \cup \text{applicable\_absent}(c)$.

All three domains are constructed under the same **union-over-mechanisms rule**:
the inventory is the union of obligations across mechanisms occurring in the domain population rather than mandatory interface methods alone.

## Summary Table

| Domain | Inventory / Contracts (Ratio) | Pairs | Mean Jaccard Distance ($\delta$) | Ratio vs AA | Not-Applicable (`not_applicable`) | Unclear (`unclear`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Account Abstraction (AA)** | **81 / 24 (3.4)** | **276** | **0.5874** | **1.00x (Baseline)** | **61.8%** (1202/1944) | **2.6%** (51/1944) |
| **ERC-4626 Vaults** | 48 / 10 (4.8) | 45 | **0.4292** | **1.37x lower** | **48.8%** (234/480) | **0.0%** (0/480) |
| **ERC-20 Tokens** | 28 / 8 (3.5) | 28 | **0.4565** | **1.29x lower** | **51.8%** (116/224) | **4.5%** (10/224) |

## Findings
1. **Account Abstraction ($\delta = 0.5874$, NA = 61.8%, unclear = 2.6%)**: Smart accounts, paymasters, and modular plugins combine heterogeneous mechanisms (session keys, passkeys, webauthn, oracle paymasters, social recovery, multi-owner validation). The 51 `unclear` cells represent the resolution boundary of source-level analysis and are excluded from both $App(c)$ and `not_applicable`.
2. **ERC-4626 Vaults ($\delta = 0.4292$, NA = 48.8%, unclear = 0.0%)**: Rebuilt under the union-over-mechanisms rule across 10 vault architectures (fees, emergency shutdown, async queues, oracle valuation, rebasing underlyings, FOT delta accounting, flash loans, maturity invariants).
3. **ERC-20 Tokens ($\delta = 0.4565$, NA = 51.8%, unclear = 4.5%)**: Rebuilt under the union-over-mechanisms rule at construction parity (3.5 vs AA's 3.4 obligations/contract) across 8 tokens, keeping all 10 `unclear` cells separate from `not_applicable`.

## Interpretation
Across all three domains, $\delta$ tracks the `not_applicable` fraction. Applicable sets vary enough between contracts that a single fixed checklist either over-reports or under-reports on most of them.
