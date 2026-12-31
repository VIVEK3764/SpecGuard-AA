# SpecGuard-AA: everything that remains

This is the final task list. The tool is built. What is missing is that almost none of it has ever been run, two artifacts never reached the repository, and the paper has no evaluation numbers beyond the retrieval pilot.

Work through the parts in order. Part 1 and Part 2 cost nothing and unblock everything else. Part 4 costs money, so it comes after the dry run in Part 3.5 tells us how much.

## Part 0: Ground rules

Read this part before starting. Three of the rules below change what the later parts cost.

**0.1 The synthesis cache is keyed on the retrieved evidence.** `_get_cache_key(facts, evidence_chunks, obligation_id, mode)` includes the chunks. Any configuration that changes retrieval changes the key, misses the cache, and pays for a fresh call. Configurations that change only binding, validation, reporting or the backends are free and can be re-run without limit. Plan every experiment around that split.

**0.2 The cache is currently thrown away.** `.gitignore` line for `.cache/` means the LLM synthesis cache is never committed. Every fresh clone pays again, and your cache and the supervisor's are separate. Remove `.cache/` from `.gitignore` and commit `.cache/llm_synthesis/` as soon as the first paid run finishes. This is the single highest-value change in this document: it converts a recurring cost into a one-time cost and it makes the paper's results reproducible by anyone without an API key.

**0.3 Run `--live` exactly once per configuration.** `is_live` bypasses the cache. After a configuration has been run live once and the cache is committed, never pass `--live` for it again.

**0.4 Batch everything in fives.** No command in this document should process more than five contracts. Run a batch, read the output, fix what broke, then run the next. A batch that takes an hour and dies at minute fifty-five has cost an hour.

**0.5 "Done" means a committed artifact, not a working script.** Every task below has a done-when line. A script that runs correctly on your machine and leaves nothing in the repository is not finished.

## Part 1: Blockers and small fixes, no LLM, about one day

### 1.1 The CI job passes without checking anything

**What is wrong.** `contracts/test/reproductions/` does not exist. `verify_reproductions.py` prints `[SKIP]` and returns 0 on an empty directory unless `--require-nonempty` is given, and the workflow does not give it. The job is green and certifies nothing.

**Do.** In `.github/workflows/verify_reproductions.yml`, change the run line to:

```yaml
run: python3 scripts/verify_reproductions.py --repro-dir contracts/test/reproductions --require-nonempty
```

**Done when.** The CI job is red, and stays red until task 4.2 commits reproductions. A red build that tells the truth is the correct state today.

### 1.2 The CI cannot compile anything even if reproductions existed

**What is wrong.** The workflow checks out with `submodules: recursive`, but there is no `.gitmodules` file and `lib/` is in `.gitignore`. On a clean checkout `forge-std`, `@account-abstraction` and `@openzeppelin` do not exist, so every reproduction fails to compile. That failure would look like a detection failure.

**Do.** Add the three dependencies as real git submodules, pinned to the exact versions you are developing against:

```bash
forge install foundry-rs/forge-std@<commit> --no-commit
forge install eth-infinitism/account-abstraction@<commit> --no-commit
forge install OpenZeppelin/openzeppelin-contracts@<commit> --no-commit
git add .gitmodules lib
```

Record the three commit hashes in the README. The account-abstraction pin matters most, since v0.6 and v0.7 have different structs and the harnesses are version-indexed.

**Done when.** `git clone --recursive` into an empty directory, followed by `forge build`, succeeds with no manual steps.

### 1.3 Two silent fallbacks in the harness generator

**What is wrong.** `specguard/backends/foundry_fuzz.py` lines 535 and 536:

```python
coupon_var = binding.used_coupon_mapping or "usedCoupon"
sponsor_var = binding.sponsor_variable or "sponsor"
```

These substitute the worked example's own variable names when the binding does not supply them. The status gate at line 251 keeps the blast radius small, since it only fires when the binding is `RESOLVED` but that one mapping is absent. It is still the same class of defect the rest of F1 removed.

**Do.** Return `None` from `_generate_harness` when either mapping is missing, so the property comes back `UNVALIDATABLE`. Leave line 381's `or "unresolved_key"` alone, since that produces a harness which will not compile, and a compile error is visible.

**Done when.** A test like `test_f1_missing_coupon_mapping_emits_unvalidatable` exists and passes, built the same way as `test_f1_missing_admin_setup_emits_unvalidatable`.

### 1.4 The AA not-applicable fraction is wrong

**What is wrong.** `benchmark/stage3_synthesis/DIVERSITY_EVAL_RESULTS.md` reports 64.5% (1253/1944). That figure folds the 51 `unclear` cells into `not_applicable`. The two are different: `unclear` marks the resolution boundary of source-level analysis, which the paper discusses as a finding in its own right.

`δ` itself is computed correctly, so only the table column is affected.

**Do.** Report 61.8% (1202/1944), and give the 51 unclear cells their own column or footnote. Apply the same treatment to the ERC-20 and ERC-4626 rows.

**Done when.** No domain's not-applicable fraction includes unclear cells, and the figure is printed by `scripts/compute_all_diversity.py` rather than typed.

### 1.5 The retrieval results document contradicts the corpus

**What is wrong.** `benchmark/stage2_retrieval/RETRIEVAL_EVAL_RESULTS.md` states 10 chunks scoped at 0.2% with 4,205 uncertain. The corpus holds 66 scoped and 4,212 uncertain. The improved `scope_versions.py` ran; the document was never regenerated.

**Do.** Regenerate the document from the corpus. Then apply the README's own provenance rule to every results document, not just the README: if a figure appears in a `.md`, a script in this repository prints it.

On the substance, 66 of 4,278 is 1.5%. That is not a filter. Write it up honestly as a soft prior rather than a hard environment filter, and say so in the paper. An honest negative result about one view is perfectly publishable. An unmet goal left quietly in place is not.

**Done when.** Every number in every results document is reproduced by running its generating script, verified by regenerating all of them and getting a clean `git diff`.

### 1.6 The ERC-20 inventory is not at construction parity

**What is wrong.** Obligations per contract: account abstraction 81/24 = 3.4, ERC-4626 48/10 = 4.8, ERC-20 15/8 = 1.9. ERC-20 is under-built against both, and it reports the lowest δ, which is the figure most favourable to the paper's position. Parity is missing exactly where completing it could hurt.

**Do.** Rebuild it by the union-over-mechanisms rule, the same rule `scripts/build_erc4626_contrast.py` applies. Mechanisms to cover: permit (EIP-2612) with its nonce and deadline handling, pausability, blocklists, fee-on-transfer, rebasing supply, upgradeable proxies, mint and burn authority, snapshot and voting extensions, transfer hooks (ERC-1363, ERC-777), decimals handling, and the allowance race condition. Target 25 to 30 obligations across the eight tokens.

Then re-label and re-measure. Report whatever δ comes out.

**Done when.** All three inventories are built by the same stated rule at a comparable ratio, the rule is written in the paper for all three domains, and the per-domain not-applicable fraction sits next to each δ.

### 1.7 Report the real test suite result

**What is wrong.** I can only run part of the suite. Slither will not install in my environment, so twelve test modules cannot even be collected, and Foundry is absent, so every backend returns `HARNESS_ERROR`. The 103 passes I see in under half a second prove the plumbing and nothing about behaviour.

**Do.** On a machine with both Foundry and Slither installed, run `pytest -q` and paste the full output, including collection errors and skips.

**Done when.** The supervisor has the output of a complete run.

## Part 2: Restore the ground truth that never reached the repository

### 2.1 The committed D2 file is the wrong version

**What is wrong.** `corpus/phase_d/d2_ground_truth.json` holds 72 entries, 53 in scope, and has no `usable_as_pair`, `touches_d1_contract` or `source_files_changed` fields. That is the intermediate version.

The final verified version, produced during Phase D, holds **97 findings, 77 in scope, three evidence tiers, and 19 runnable before/after pairs**. It exists at `~/Downloads/d2_ground_truth_verified.json` on the supervisor's machine. The 19 runnable pairs are the input to the main experiment in Part 4.3, so nothing in that part can start until this file is in the repository.

**Do.** Ask the supervisor for `d2_ground_truth_verified.json`. Commit it as `corpus/phase_d/d2_ground_truth_verified.json`, keeping the intermediate file so the provenance of the extra 24 findings stays visible. Write a short `corpus/phase_d/D2_PROVENANCE.md` recording how the three evidence tiers are defined, how many findings sit in each, and which 19 pairs are runnable and why the rest are not.

**Done when.** A script prints 97 / 77 / 19 from the committed file and those three numbers appear in the paper.

### 2.2 Split the Kernel batch commit

**What is wrong.** Kernel commit `3ec9fcd2` has the subject "fix: audit batch 1 - 3 HIGH / 1 MEDIUM / 3 LOW (kernel side)". It is one D2 entry covering seven distinct findings, so the counts understate the ground truth and the pair is too broad to use.

**Do.** Read the diff, attribute each of the seven findings to its own obligation ID, and split the entry into seven. Mark each as a clean or broad pair on the same criteria as the rest.

**Done when.** The entry count rises accordingly and no single D2 entry covers more than one finding.

### 2.3 Fix the broken worked example

**What is wrong.** `ExpirySessionAccount.sol`'s `decodeTarget` reads bytes 0 to 20 of the calldata as the target address. For `execute(address,uint256,bytes)` the selector occupies bytes 0 to 4, so the decoded address is wrong by four bytes. The fixture is wrong, and any result obtained from it is meaningless.

**Do.** Fix the offset, or route the decode through `CallDataDecoder` so the fixture uses the same code path the tool does. The second option is better, since it makes the fixture a test of E6 as well.

**Done when.** The decoded target equals the address actually passed, asserted in a test.

## Part 3: Make everything reachable, then measure the cost

### 3.1 `SIM` is unreachable, third round running

**What is wrong.** `specguard/synthesis/synthesizer.py` line 59:

```
1. You MUST select 'template_type' ONLY from: 'SESSION', 'PAYMASTER', 'AUTH', 'NONCE', 'SCOPE'.
```

`SIM` is absent, so `DifferentialSimBackend` cannot be invoked by the pipeline. That backend holds the only harness in the project which drives `EntryPoint.handleOps`, so the whole bundle-level obligation class is currently unreachable.

**Do.** Two parts, and the second is the one that matters.

First, add `SIM` to the permitted list.

Second, give the trigger map a route that actually produces `SIM` properties. The obligations that need bundle-level simulation are the single-use-resource ones (`PAY-002` and relatives) and the `ORD` family. Adding the word to the prompt does not create the route; the retrieval has to surface those obligations with evidence that leads the model to pick `SIM`.

**Done when.** A synthesis run over the 24 D1 contracts prints a `template_type` distribution with a non-zero `SIM` count, and the dispatcher log shows `DifferentialSimBackend` being invoked on at least one property. If `SIM` comes out zero after the prompt change, the route does not exist and the task is not done.

### 3.2 Write the batch driver

**What is wrong.** `specguard/cli.py` runs one contract. There is no way to run a set.

**Do.** Write `scripts/run_batch.py` taking a list of contract paths, a configuration name, and a batch size defaulting to 5. For each contract it runs the pipeline and writes one JSON transcript per contract under `runs/<config>/<contract>.json`, recording for every property: the property ID, the obligation ID, the `template_type`, the binding status, the backend dispatched, the outcome, the artifact path, and the wall-clock time. It must resume: a contract whose transcript already exists is skipped unless `--force` is passed.

Resumability is not a nicety here. It is what makes a laptop that is not on for six hours usable for this.

**Done when.** `python3 scripts/run_batch.py --contracts <5 paths> --config full --no-live` completes, writes five transcripts, and a second invocation skips all five.

### 3.3 Say which backend can reach which obligation family

**What is wrong.** `foundry_fuzz.py` has zero occurrences of `handleOps`. Its paymaster harness instantiates a real `EntryPoint` and deposits to it, then calls `validatePaymasterUserOp` directly under `vm.prank(address(entryPoint))`. For coupon replay that is defensible, since replay concerns the paymaster's own state and the EntryPoint is the real caller with real deposit accounting. It cannot reach the `OP`, `STO` and `EREP` families, which only manifest when an operation is bundled.

**Do.** Write a table mapping each of the eight obligation families to the backend that can validate it, and mark the families no backend can reach. Put it in the paper. A reviewer will work this out; it reads far better stated than discovered.

**Done when.** The table exists and the families with no backend are named as a limitation rather than left as a silence.

### 3.4 Smoke test on the worked examples

**Do.** With Foundry installed, run the pipeline on the handwritten worked examples, cache-only, no `--live`. Five at a time.

Expect failures. A table of twelve rows where eight read `HARNESS_ERROR` is a real and useful result. Every stage now refuses to emit output it cannot justify, so whatever comes back is informative, including the refusals.

Fix what the failures reveal, then re-run. Repeat until the violating and compliant fixtures separate correctly: `SessionAccount` and `CouponPaymaster` should give `VIOLATED`, and `CouponPaymaster_Compliant`, `ScopeAccountCompliant` and `ScopeAccountBalancesVar` should give `HELD`.

**Done when.** `benchmark/stage4_validation/VALIDATION_EVAL_RESULTS.md` exists, is generated by a script, and reports the outcome distribution across all worked examples with the violating and compliant fixtures separating correctly.

### 3.5 Measure the API cost before committing to it

**What is wrong.** Nobody knows what a full run costs. Guessing is how a budget gets spent twice.

**Do.** Add a `--dry-run` flag to the batch driver that performs retrieval and builds every prompt, then counts calls and input tokens without sending anything. Run it on two contracts, one small such as `EthInfinitism_SimpleAccount` and one large such as `Alchemy_ModularAccount6900_Base`. Report: calls per contract, input tokens per call, and the projected total for 24 contracts.

Then multiply by the number of configurations in Part 5 that change retrieval. Take the figure to the supervisor before spending anything.

**Done when.** The supervisor has a cost estimate per configuration and has approved the budget.

## Part 4: The runs

Everything in this part needs Foundry, Slither and a committed D2 file. Nothing here has ever been done.

### 4.1 Full run on the 24 D1 contracts

**Do.** Five contracts per batch, `--live` once, cache committed after each batch. After every batch, check the transcripts for the failure modes that matter: `UNVALIDATABLE` from unresolved bindings, `HARNESS_ERROR` from compile failures, and any property whose `template_type` does not match its obligation.

Commit `.cache/llm_synthesis/` after each batch, not at the end. A laptop that closes mid-batch should never cost the same money twice.

**Done when.** 24 transcripts exist under `runs/full/`, the cache is committed, and a summary table reports the outcome distribution by obligation family.

### 4.2 Commit the reproductions and turn the CI green honestly

**Do.** Every `VIOLATED` property from 4.1 produces a reproduction script. Commit them under `contracts/test/reproductions/` with their vendored sources.

Then run `scripts/verify_reproductions.py --require-nonempty` locally. Every script must fail with an assertion violation. Any that passes is a reporter defect, which is what G2 was built to catch; fix the reporter, not the script.

**Done when.** The CI job added in 1.1 is green for the right reason, and the number of committed reproductions matches the `VIOLATED` count from 4.1.

### 4.3 The main experiment: the 19 D2 before/after pairs

This is the experiment the paper rests on, and it has never been run.

**Do.** For each of the 19 runnable pairs: check out the vulnerable commit, run the pipeline, record whether the known obligation was reported `VIOLATED`. Then check out the fixed commit, run again, record whether it comes back `HELD`.

The result is a 2×2 for each pair. A pair that reports `VIOLATED` at the vulnerable commit and `HELD` at the fixed commit is a true detection with a verified witness. A pair that reports `VIOLATED` at both has a false positive at the fixed commit. A pair that reports `HELD` at both is a miss.

Five pairs per batch, which is ten pipeline runs. Record `UNVALIDATABLE` and `HARNESS_ERROR` as their own categories rather than folding them into misses. The distinction between "we could not check this" and "we checked and found nothing" is the whole point of the F2 outcome enum, and the paper needs to report it that way.

**Done when.** `benchmark/stage4_validation/D2_DETECTION_RESULTS.md` reports all 19 pairs with the five outcome categories, generated by a script.

### 4.4 Report the asymmetry that the ground truth shows

**What this is.** D1 shows repeated violations in production code for seven obligation families, while D2 has near-zero confirmed findings for `AUTH`, `COD`, `EREP`, `LIM`, `PRE` and `WEB`. That gap between what is violated and what gets reported is the strongest asymmetry in the whole dataset, and it is an argument for the paper's framing that does not depend on the tool working at all.

**Do.** Produce the table: per family, the D1 absent count against the D2 confirmed-finding count. Write the paragraph.

**Done when.** The table is generated by a script and the argument appears in the paper.

## Part 5: Baselines and ablations

A reviewer will ask what the tool is being compared against. Right now the answer is nothing.

Run these after 4.1, so the full configuration's cache exists. Configurations marked **paid** change retrieval and so pay for fresh synthesis. Configurations marked **free** change only downstream stages and replay from the committed cache.

### 5.1 Baselines

**B1, fixed checklist. Paid.** All 81 obligations applied to every contract, with no applicability filtering. This is the central baseline, since the paper's claim is that applicability selection matters. Report precision, recall, and the alert count a user would have to read. The expected result is comparable recall at a far worse alert count, and that is the finding.

**B2, closed book. Paid.** The model with no retrieval, given the contract and asked for violated obligations. This separates retrieval's contribution from the model's prior knowledge.

**B3, similarity-only retrieval. Paid.** The PRESENT view alone, which is Arm B of the pilot, carried end to end. The pilot measured this at the retrieval stage only. Carrying it through to detection is what shows whether the retrieval gap translates into a detection gap.

**B4, Slither. Free.** It does not know ERC-4337, so it will find almost none of the D2 findings. Run it anyway and report that. It establishes that a general-purpose static analyser does not address this problem, which is worth a row in a table and one sentence.

### 5.2 Ablations

**A1, no IMPLIED view. Paid.** Identical to B3; run once and report it under both headings.

**A2, no trigger map. Paid.** Embedding similarity alone, with no mechanism-to-topic routing. This isolates how much of the retrieval result comes from the hand-built trigger map rather than from the embedding.

**A3, no `unread_in_validation` fact. Paid, and necessary.** The extractor supplies a fact listing which mutable state variables are not read during validation. This is a legitimate structural observation, but it is also the exact signal the original hardcoded detector used before it was deleted. A reviewer who notices will ask whether the model was handed the answer. Run the pipeline with the fact withheld and report the difference in detection. If performance collapses without it, say so plainly and describe it as an extracted fact the system depends on. That is an honest and defensible position. Leaving it unmeasured is not.

**A4, no binding gate. Free.** Allow harness generation on `AMBIGUOUS` and `UNRESOLVED` bindings and count how many of the resulting witnesses fail G1 replay. This quantifies what E4's resolve-or-fail discipline buys, and it is free because it changes nothing upstream of synthesis.

**A5, no minimization. Free.** Report witness size with and without G3, and how many reductions were rejected by verification. The rejected count is the interesting number: it is the measure of how wrong blind truncation would have been.

**Done when.** `benchmark/stage4_validation/BASELINES_AND_ABLATIONS.md` reports all nine configurations in one table with the same metrics, generated by a script.

## Part 6: What the paper still needs

Each item names the task that produces it.

| Paper element | Source |
|---|---|
| Retrieval ablation, the P2 claim | pilot, done |
| Applicability diversity, the P1 claim | 1.4, 1.6 |
| Obligation inventory and D1 labelling protocol | done, needs the unclear-cell discussion written |
| D2 ground truth and evidence tiers | 2.1, 2.2 |
| End-to-end detection | 4.3 |
| Baselines | 5.1 |
| Ablations | 5.2 |
| Backend coverage by obligation family | 3.3 |
| The reported-versus-violated asymmetry | 4.4 |
| Reproducibility claim | 1.2, 4.2, plus the committed cache from 0.2 |
| Threats to validity | see below |

Four threats need writing, and all four are already known:

1. Twenty-four contracts and nineteen pairs is a small sample. State the number plainly rather than framing it as a benchmark.
2. Obligation-to-chunk links are assigned by keyword match, and the implied probes share that vocabulary. The near-zero enforced-slice gap in the pilot is the evidence that this does not drive the result. Make that argument before a reviewer makes it for you.
3. The 51 unclear cells are the resolution boundary of source-level analysis, not an annotation gap. Say which obligations they cluster in.
4. Single annotator for D1. There is no inter-annotator agreement figure and there must not be a fabricated one. Either a second person independently labels a sample, or the paper states that labelling was done by one annotator with a documented resolution protocol. The second option is acceptable. An invented kappa is not.

## Part 7: Definition of done

The work is finished when all of the following hold:

1. `git clone --recursive` plus `forge build` plus `pytest -q` succeeds from scratch, and the full test output has been sent to the supervisor.
2. The CI job is green, with committed reproductions, and `--require-nonempty` in the workflow.
3. `.cache/llm_synthesis/` is committed, and the whole evaluation re-runs with no API key.
4. Every number in every `.md` in the repository is printed by a script, verified by regenerating all of them and getting a clean `git diff`.
5. `benchmark/stage4_validation/` holds `VALIDATION_EVAL_RESULTS.md`, `D2_DETECTION_RESULTS.md` and `BASELINES_AND_ABLATIONS.md`, all script-generated.
6. `SIM` appears in a real `template_type` distribution.
7. No results table reports precision without recall, folds `unclear` into `not_applicable`, or counts `UNVALIDATABLE` and `HARNESS_ERROR` as `HELD`.

## Standing rules

1. Report the measurement, not a proxy for it. If the measurement is hard, say it is hard.
2. Every number in every document must be printed by a script in this repository.
3. When you replace something, delete it.
4. A claim is not supported until you have tried to break it.
5. A success criterion that a rename can satisfy is not a success criterion. Check behaviour.
6. A step with a stated dependency is not optional and not reorderable.
7. Code that has never been executed against real input is not finished, however well it is tested.
8. A test must fail when the thing it tests is wrong.
9. Never discard the result of an external call.
10. A check that passes on an empty input set is not a check.
11. A negative result, reported clearly, is a finding. An unmet goal left quietly in place is a defect.
