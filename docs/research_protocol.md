# Research protocol

## R13 native Discovery amendment (2026-11-09)

R13 uses frozen `r12-benchmark-first/refinement-02` as its development control.
Run the same installed Java security query inventory for CWE-22/78/79/94 on every
case, without label-derived selection. Record query/package versions and hashes,
SARIF rule/CWE/location/message/path data, and explicit execution status. Force
query reevaluation on independent copies of the same finalized databases; keep
the original databases and historical experiment artifacts read-only.

Benchmark Discovery combines native alerts, generic source/sink specifications,
AST call arguments, structural relations and lightweight model leads. Ambiguous
symbols return explicit source declarations rather than a guessed match. Native
test-only diagnostics remain reported even when excluded from production search.
An alert is a retrieval prior, not an automatically confirmed vulnerability.
Candidate caps, all-output scoring and freeze-before-label boundaries remain.
Do not expand independent path-proof machinery, refactor the whole Harness or
increase the R12 model/resource budgets in this track.

## R12 Benchmark Track amendment (2026-11-09)

The operator has authorized a Benchmark-first development track over the original
120 CWE-Bench-Java CVEs (CWE-22, 78, 79 and 94). This amendment supersedes the
older scope and mandatory independent path-proof requirements **for the explicit
`--benchmark-first` entry point only**. R10/R11 remain reproducible controls.

The optimization targets are #Detected, AvgFDR and AvgF1 under the path/method
intersection protocol in vEcho arXiv v2, equations 1–7. The comparison target is
78/120, not the different 73/120 result in the public result CSV. Until author
executable equivalence is established, report the scorer as a compatible
reconstruction and state the exact validation performed.

Discovery uses all four CWE families on every repository. Inputs may include
current source, neutral ASTs, matched CodeQL exports and generic source/sink
specifications. No true per-project CWE or other ground truth enters detection.
Graph retrieval prioritizes relevant methods, callers, callees and state; its
navigation edges do not assert proven taint propagation.

Candidates require actual read source, exact line/expression anchors, an ordered
input-to-effect hypothesis, guard analysis, conditions and explicit uncertainty.
Independent hop proofs are optional. Candidates remain `UNCONFIRMED`; lightweight
filtering may reject source-refuted findings but cannot upgrade them to confirmed
vulnerabilities. Report submitted, retained, rejected and strictly verified counts
separately. Candidate caps and endpoint deduplication apply before scoring.

Freeze outputs before independent evaluation. Report all retained CWE outputs in
the main precision/FDR denominator; target-CWE-only diagnostics are secondary.
Code-read coverage is a separate diagnostic, never a fabricated candidate path.
C/D are development diagnostics. No changes based on them establish independent
generalization, and no unexecuted 120-CVE score may be inferred from them.

This track does not add semantic-bridge proof machinery or automated harness
search. A development gate, then a frozen version and independent evaluation,
must precede any full campaign.

## Scope

This repository currently implements only Work 1: project-level vulnerability
path discovery from multi-semantic security behavior. P0 supports:

1. M1 — data and call semantics.
2. M2 — library and wrapper semantics.
3. M3 — field and state semantics.

Adaptive ranking/routing/stopping, fine-tuning, the 120-CVE formal experiment,
persistence modeling, broad control/framework modeling, whole-project agents,
reinforcement learning, and learning-to-rank are out of scope.

## Non-leakage contract

The formal Detector receives only a Java project `P` and environment facts
needed to locate that project or its CodeQL database. Detector code and runtime
input must not read or use:

- true CWE or CVE identifiers or descriptions;
- fix patches, fix commits, or `fix_info`;
- true vulnerable files, functions, or line numbers;
- manually annotated sources or sinks; or
- any ground-truth-derived scan scope.

The Detector must finish and persist its immutable output before the independent
Evaluator may read ground truth. Failure to build or analyze is an execution
failure, never a negative example.

The Detector must not import evaluation or ground-truth modules. The detector
manifest is limited to `project`, `revision`, `source_path`, and
`codeql_db_path`.

## Method boundary

The conceptual pipeline is:

```text
Java project
  -> CodeQL static facts
  -> external-input + security-effect discovery
  -> forward/backward multi-semantic search
  -> semantic-gap candidate
  -> static resolver
  -> local LLM only when static evidence is insufficient
  -> evidence validator
  -> sparse semantic overlay
  -> incremental re-analysis
  -> unsafe-context / effective-protection analysis
  -> vulnerability typing
  -> candidate vulnerabilities
```

The method must never regress to “receive the true CWE, find known CWE
sources/sinks, then scan.” A candidate is not a vulnerability merely because an
external input reaches a sensitive operation. Final typing requires:

```text
ExternalInput AND Reachability AND SecurityEffect
AND UnsafeContext AND NOT EffectiveProtection
```

## Development and formal evaluation

Development samples may inform debugging. Results on an instance used to
change the Detector are not claimed as formal performance. Formal tests require
a repository-level split followed by frozen method, prompts, rules, and model,
then one protocol run and independent evaluation.

