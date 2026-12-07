"""Launch the bounded Investigator/Explorer review in a new lab directory."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from controlled_behavior_lab import STATIC_MANIFEST_SHA256, approved_project_checks
from java_vuln_research.work1_agent.codeql_evidence import CodeQLEvidenceProvider, sha, table_hash
from java_vuln_research.work1_agent.controlled_behavior import BehaviorChecks, Binding
from java_vuln_research.work1_agent.hecv_defensive import (
    EXPLORER_PROMPT, INVESTIGATOR_PROMPT, ReviewScope, run_defensive_review,
)
from java_vuln_research.work1_agent.run_harness import OPENLUX_ENDPOINT, OpenLuxChatPolicy


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("static_manifest", type=Path)
    parser.add_argument("maven_cache", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--project", action="append", help="Limit to a member of the approved four-case cohort.")
    parser.add_argument("--model", default="gpt-6.1-sol")
    args = parser.parse_args()
    checks = {check.project_id: check for check in approved_project_checks()}
    projects = tuple(dict.fromkeys(args.project or checks))
    if not set(projects) <= set(checks):
        parser.error("Unknown project ID.")
    if sha(args.static_manifest) != STATIC_MANIFEST_SHA256:
        parser.error("Unexpected static manifest SHA-256.")
    api_key = os.environ.get("WORK1_AGENT_API_KEY")
    if not api_key:
        parser.error("WORK1_AGENT_API_KEY is unset.")
    entries = json.loads(args.static_manifest.read_bytes())["projects"]
    cache = args.maven_cache.resolve(strict=True)
    cache_hash = table_hash(cache)
    args.output.mkdir()
    results = []
    for project_id in projects:
        item = entries[project_id]
        root = Path(item["source_root"]).resolve(strict=True)
        provider = CodeQLEvidenceProvider(args.static_manifest, STATIC_MANIFEST_SHA256, project_id, root)
        check = checks[project_id]
        output = args.output / project_id
        behavior = BehaviorChecks(
            {check.check_id: check},
            {project_id: Binding(root, item["source_tree_sha256"], cache, cache_hash)},
            output / "behavior-evidence",
        )
        scope = ReviewScope(check.check_id, check.goal, check.source_file,
                            check.start_line + 1, check.end_line, check.check_id)
        investigator = OpenLuxChatPolicy(OPENLUX_ENDPOINT, args.model, api_key,
                                         system_prompt=INVESTIGATOR_PROMPT, max_output_tokens=4096, json_mode=True)
        explorer = OpenLuxChatPolicy(OPENLUX_ENDPOINT, args.model, api_key,
                                     system_prompt=EXPLORER_PROMPT, max_output_tokens=4096, json_mode=True)
        result = run_defensive_review(
            project_id=project_id, root=root, expected_source_hash=item["source_tree_sha256"],
            scopes=(scope,), investigator=investigator, explorer=explorer,
            output=output, codeql=provider, behavior=behavior,
        )
        results.append({key: result[key] for key in ("project_id", "status", "requests", "charged_tokens")})
    receipt = args.output / "run-summary.json"
    receipt.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    paths = [receipt, *(args.output / item["project_id"] / "SHA256SUMS" for item in results)]
    (args.output / "SHA256SUMS").write_text("".join(
        f"{sha(path)}  {path.relative_to(args.output).as_posix()}\n" for path in paths
    ), encoding="ascii")
    print(json.dumps(results, indent=2))
    return 0 if all(item["status"] == "COMPLETE" for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
