# Experiment protocol

## R13 development amendment (2026-11-09)

Use independent directories under `agentic-path-builder-20261109/r13-native-discovery`.
R12 `refinement-02` is the immutable control. Keep the source/data/database/model
and Benchmark Track scorer fixed; per case remains 28 physical requests,
300,000 tokens, 128 tool calls and 1,200 seconds with `gpt-6.1-sol`.

Before provider requests, complete forced native query execution and SARIF/AST
mapping, independent Java symbol/read-boundary regressions, multi-source merge
and ranking tests, and original-scorer frozen-output conformance. Run HTTP
controls before the existing C/D development diagnostics. Retain all failures,
cached-export preflights and rerun costs as separate records.

The gate remains both controls passing, both C/D targets detected, AvgF1 >= 0.5
and AvgFDR <= 0.5 on all retained CWE outputs. Only a passing version may receive
a release freeze and proceed to new independent repositories; no automatic
120-case launch. Detection outputs are sealed for scoring even when this gate
fails; that evidence seal is distinct from a release freeze.

## R12 development amendment (2026-11-09)

The authorized laboratory host is `dcj@10.12.152.159`, rooted at
`/home/dcj/java_vuln_work1/vecho-reproduction`. Local Windows remains the source
editing authority. R12 development uses independent directories under
`agentic-path-builder-20261109/r12-benchmark-first`; historical runs, source trees,
databases and caches remain read-only.

For this explicitly authorized, uncommitted development workspace, an exact
source archive plus per-file SHA-256 manifest is the revision identity. Record
the dirty Git state; do not commit unrelated existing changes to manufacture a
clean tree. This exception does not waive the formal-run clean-commit gate below.

Before real calls, verify historical r10/r11 freezes, reusable finalized database
bindings, source/query/export hashes, and no-model engineering regressions.
Execute HTTP positive/negative controls before C/D. C/D remain diagnostic only.
The predeclared development gate is both diagnostic targets detected, AvgF1 at
least 0.5 and AvgFDR at most 0.5, with positive and negative controls passing.
The initial r12 cap is 12 candidates/project and 4/CWE; per-case resource limits
are 28 physical requests, 300,000 tokens, 128 tool calls and 1,200 seconds.

Record actual provider usage, settled/unsettled requests, resource stop reasons,
source-method recall, all-output metrics and optional-filter/strict counts.
Zero output has precision/F1 zero, while AvgFDR excludes zero-path projects;
execution failures and unavailable labels remain separate from misses.

After this development gate, freeze code/prompts/configuration and select unseen
repositories independently before evaluation. Do not automatically launch 120
projects from the development supervisor. Any revision after evaluation creates
a new development version and must not overwrite the previous artifacts.

## Roles and write boundaries

- Local Windows is the only source-editing authority.
- CloudStudio executes committed code and may create ignored local path config,
  caches, logs, and raw outputs.
- Existing cloud datasets, CodeQL databases, Work1/IRIS assets, and past results
  are read-only unless a later explicit protocol says otherwise.
- Cloud commits may contain only `reports/runs/**`. Source defects are recorded,
  fixed locally, pushed, pulled into Cloud, and rerun.

Before an official run, `scripts/cloud_preflight.sh` must pass and the tracked
working tree must be clean. The run manifest records the exact commit, branch,
tool versions, dataset revision, configuration/rule/prompt hashes, model
settings (or `null`), project accounting, timestamps, duration, and status.

## MSA-P0-E0 completion gates

1. Local push and Cloud pull work.
2. Cloud preflight passes.
3. A runnable CodeQL database collection is found or established safely.
4. The frozen baseline runs on real projects.
5. Every run automatically generates a manifest.
6. Results identify one Git commit.
7. Raw data is excluded from GitHub.
8. The compact report can be committed and pulled back locally.

Detector execution stops after writing `baseline_output.jsonl`. Evaluation is a
separate process. Per-project failures retain stage, exit code, and error class;
they are never silently replaced or counted as clean findings.

## Report contract

Each `reports/runs/<RUN_ID>/report.md` records status, commit, cloud environment,
dataset and database inventory, runnable projects, baseline summary, failures,
scientific interpretation, and next action. Unmeasured fields are
`NOT_APPLICABLE`, not fabricated zeroes.

