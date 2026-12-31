# Phase D2 ground truth: provenance

This file documents `d2_ground_truth_verified.json`, the confirmed-defect ground truth
for SpecGuard-AA. Every figure below is printed by `scripts/build_d2_verified.py` or
`scripts/verify_d2_pairs.py`. Do not type a number into this file by hand.

## What this dataset is

Each entry records one confirmed defect in a production account-abstraction contract,
mapped to the ERC-4337 or ERC-7562 obligation it violates. A defect qualifies only when
somebody other than this project confirmed it: a contest judge, a named audit firm, or
the development team itself through a fix commit. Nothing here was found by SpecGuard-AA,
so the dataset is independent of the tool it evaluates.

## How it was built

Two passes.

The first pass collected judged Code4rena findings and audit-attributed fix commits,
producing 72 entries with 53 in scope. That file is kept as `d2_ground_truth.json`.

The second pass mined the git history of the four target repositories after the first
pass was wrongly judged to be exhausted. It found 24 further confirmed defects, all in
scope, from commits whose subjects name an audit finding or describe a security fix.
Those 24 are recorded in `scripts/build_d2_verified.py` as `AUDIT_BATCH`, with the
obligation mapping and rationale for each.

`build_d2_verified.py` merges the two, resolves every short hash to its full
40-character form, and attaches the real parent commit, drawing both from
`d2_commits.json`, the git-log mining output over the four repositories. Run it with:

```bash
python3 scripts/build_d2_verified.py \
  --base corpus/phase_d/d2_ground_truth.json \
  --commits corpus/phase_d/d2_commits.json \
  --out corpus/phase_d/d2_ground_truth_verified.json
```

It fails if any short hash cannot be resolved unambiguously within its repository, and
it fails if the in-scope count is not 77.

## Counts

| Quantity | Value |
|---|---|
| Total entries | 96 |
| In scope | 77 |
| In-scope tier 1, judged contest findings | 13 |
| In-scope tier 2, named audit findings with a fix commit | 27 |
| In-scope tier 3, self-reported fix commits | 37 |
| Distinct obligations covered | 33 of 81 |
| Entries whose contract was labelled in D1 | 67 |
| Entries with no identified fix commit | 20 |

### One entry is unaccounted for

The Phase D run recorded 97 total entries. This rebuild produces 96. Every in-scope
figure reconciles exactly: 77 in scope, tiers 13 / 27 / 37, 33 distinct obligations,
and the family distribution below. The missing entry is therefore out of scope, and it
takes no part in any experiment. Do not pad the count to 97. If the original 97-entry
file is recovered later, diff it against this one and record what the extra entry was.

## Evidence tiers

The tier records who confirmed the defect, and nothing about its severity.

**Tier 1, judged contest finding.** A Code4rena finding with a judge's ruling and a
public issue URL. Strongest evidence of a real defect, weakest as a reproducible pair:
the fix usually landed upstream after the contest ended, so the per-finding fix commit
is often unidentifiable. Twenty entries have no fix commit for this reason, and they
carry `pair_verified: "no_fix_commit_identified"`. They are defect records, not pairs.

**Tier 2, named audit finding with a fix commit.** The commit subject cites an audit
item, such as `[CL ALCHEMY-001]`, `[QS-01]`, `[spearbit-98]` or `TOB-KERNELV4-6`. Both
the defect and its fix are identified, and the firm is recorded in `audit_firm`.

**Tier 3, self-reported fix commit.** The team's own commit describes a security fix
with no external attribution, such as `fix: added nonce to prevent signature replay`.
Weaker evidence of severity, equally usable as a before/after pair.

A tier-3 entry is not a weaker defect than a tier-1 entry. It is a defect with a
different kind of witness. Report detection results broken down by tier so a reader can
see whether performance depends on the evidence source.

## Family distribution, in scope

| Family | Count |
|---|---|
| SES, session and delegated keys | 22 |
| MOD, module installation | 16 |
| SIG, signature handling | 13 |
| DIG, digest construction | 11 |
| PAY, paymaster | 10 |
| STO, storage scope | 2 |
| ORD, validation ordering | 2 |
| OP, banned opcodes | 1 |
| AUTH, COD, EREP, LIM, PRE, WEB | 0 |

### The six empty families are a finding, not a gap

Six obligation families have no confirmed finding anywhere in this dataset, while D1
records repeated violations of those same families in the same production contracts.
The contrast is the strongest asymmetry in the Phase D data: obligations that are
violated in deployed code are not the obligations that get reported.

Two readings compete, and the paper should give both. Either these obligations are
checked by bundler-side tooling before a finding would be filed, or they are checked by
nobody and the violations go unnoticed. The dataset cannot distinguish the two. Report
the asymmetry, offer both readings, and do not claim the stronger one.

Do not treat the empty families as a collection failure to be fixed by looking harder.
Two passes were made, the second after the first was wrongly judged complete, and the
second found 24 more findings without moving any of these six families off zero.

## Pair verification

`build_d2_verified.py` writes `pair_verified: "unverified_pending_repo_check"` for every
entry that needs a repository to classify. Filling those in needs the clones:

```bash
mkdir -p ~/d2_repos && cd ~/d2_repos
git clone https://github.com/zerodevapp/kernel.git kernel-v3
git clone https://github.com/alchemyplatform/modular-account.git
git clone -b develop https://github.com/SoulWallet/soul-wallet-contract.git
git clone https://github.com/pimlicolabs/erc20-paymaster.git

cd /path/to/SpecGuard-AA
python3 scripts/verify_d2_pairs.py \
  --gt corpus/phase_d/d2_ground_truth_verified.json \
  --repos ~/d2_repos --write
```

Clone with full history. Shallow clones will not contain the mined commits.

For each entry the script confirms the commit exists, records the real parent as the
vulnerable commit, lists the Solidity files the fix touched excluding tests and scripts,
and classifies the pair:

- **clean**, at most 3 source files changed
- **broad**, 4 to 8 source files
- **very_broad**, more than 8
- **no_source_change**, documentation or configuration only

It also records whether the fix touches one of the contracts labelled in D1, listed per
repository in the `d1_files_by_repo` field of the dataset.

**A pair is runnable when it is clean and touches a D1-labelled contract.** There are
19 such pairs, and they are the input to the end-to-end detection experiment. A broad
pair changes too much at once to attribute a detection to one obligation.

The script prints the 19 pairs and exits non-zero if the count differs. A different
count means a clone sits at a different revision or the thresholds have changed. Report
the number and the per-pair table rather than accepting it.

### The three Coinbase entries

Coinbase is the one tier-1 project whose fixed state is identified: commit `a4e83fd3`,
the same commit labelled in D1 for `Coinbase_SmartWallet.sol`. Those three entries carry
`pair_verified: "fixed_state_identified_repo_not_cloned"` rather than
`no_fix_commit_identified`, so the distinction stays visible. They become candidate pairs
by cloning `coinbase/smart-wallet` into the repos directory as `smart-wallet` and adding
it to `d1_files_by_repo` with `src/CoinbaseSmartWallet.sol`. Until then they are defect
records. Do not count them in the detection denominator.

### Recorded parents are checked, not trusted

Where a recorded `vulnerable_commit` disagrees with the commit's real parent, the script
writes the real parent, keeps the recorded value in `vulnerable_commit_recorded`, and
prints the disagreement. Check each one before using that pair. Two provenance errors
were already found and corrected during Phase D: `SoulWallet-HQ/SoulWallet-Contract`
does not exist and became `SoulWallet/soul-wallet-contract`, and
`ZeroDev_ECDSAValidator.sol` was a test mock rather than the real validator.

## Known limitations, for the threats-to-validity section

1. **Nineteen runnable pairs is a small sample.** State the number plainly. It is not a
   benchmark, it is a set of case studies with verified before and after states.
2. **Four repositories, not a census.** Kernel, Modular Account, SoulWallet and the
   Pimlico ERC-20 paymaster. Findings skew toward whichever of these publishes audit
   reports and writes descriptive commit messages.
3. **Tier 3 depends on commit-message quality.** A team that writes `fix` and nothing
   else contributes nothing to this dataset, however many defects it fixed. The
   distribution reflects commit hygiene as much as defect frequency.
4. **Obligation mapping was done by one annotator.** Each mapping carries a
   `mapping_rationale` so a reader can check the judgement. There is no inter-annotator
   agreement figure, and there must not be a fabricated one. Either a second person
   independently maps a sample without seeing the first mapping, or the paper states
   that mapping was done by one annotator with recorded rationales. The second is
   acceptable.
5. **Twenty entries cannot serve as pairs.** They remain valid defect records and
   should be counted in the dataset description, never in the detection denominator.
