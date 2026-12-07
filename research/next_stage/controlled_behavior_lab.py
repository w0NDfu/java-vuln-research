"""Operator entry point for the four-project offline behavior evaluation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from java_vuln_research.work1_agent.codeql_evidence import sha, source_hash, table_hash
from java_vuln_research.work1_agent.controlled_behavior import (
    ApprovedCheck, BehaviorChecks, Binding, Investigation, Status,
)


FIXTURE = """class GuardCheck {
    static boolean mayRead(boolean authenticated, boolean allowed) {
        return authenticated && allowed;
    }
    public static void main(String[] args) {
        if (mayRead(true, true) && !mayRead(true, false) && !mayRead(false, true)) {
            System.out.println("ACCESS_POLICY_OBSERVED");
        }
    }
}
"""


STATIC_MANIFEST_SHA256 = "9e0738f1934a20a10018a284a3e74ba733c2df0822d552a67923368849cf77f0"


def approved_project_checks() -> list[ApprovedCheck]:
    return [
        ApprovedCheck(
            "pool_0032", "curekit-inside-directory", "Observe containment for a file in the approved directory",
            "existing test with an ordinary local path", "maven",
            "FileSecurityUtilsTests#isFileInDir_inside_successfullyWithResult",
            "src/test/java/io/whitesource/cure/FileSecurityUtilsTests.java", 21, 28,
            ("Covers the existing inside-directory case only.",),
        ),
        ApprovedCheck(
            "pool_0062", "jenkins-repair-property", "Observe branch metadata restoration",
            "existing project fixture with normal local SCM metadata", "maven",
            "RepairBranchPropertyTest#removedProperty",
            "src/test/java/org/jenkinsci/plugins/workflow/multibranch/RepairBranchPropertyTest.java",
            73, 99, ("Integration test may need local services unavailable in the sandbox.",),
        ),
        ApprovedCheck(
            "pool_0077", "xxl-job-json-roundtrip", "Observe normal serialization of string fields",
            "existing test with ordinary string values", "maven",
            "JacksonUtilTest#shouldWriteValueAsString",
            "xxl-job-admin/src/test/java/com/xxl/job/admin/core/util/JacksonUtilTest.java",
            15, 26, ("Covers serialization only. It does not exercise HTML rendering.",),
            module="xxl-job-admin",
        ),
        ApprovedCheck(
            "pool_0114", "sqlite-resultset-reset", "Observe result-set cursor state during normal queries",
            "existing test using its local SQLite fixture", "maven",
            "ResultSetWithoutResultsTest#testQueryIsReset",
            "src/test/java/org/sqlite/ResultSetWithoutResultsTest.java", 20, 50,
            ("Covers result-set state only.",),
        ),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("static_manifest", type=Path)
    parser.add_argument("maven_cache", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    if sha(args.static_manifest) != STATIC_MANIFEST_SHA256:
        raise ValueError("Unexpected static manifest SHA-256.")
    projects = json.loads(args.static_manifest.read_bytes())["projects"]
    cache = args.maven_cache.resolve(strict=True)
    cache_sha = table_hash(cache)
    args.output.mkdir()
    fixture_root = args.output.resolve() / "fixture"
    fixture_root.mkdir()
    (fixture_root / "GuardCheck.java").write_text(FIXTURE, encoding="ascii")
    catalog = [
        *approved_project_checks(),
        ApprovedCheck(
            "fixture", "fixture-access-policy", "Observe allow and deny decisions for an in-memory access policy",
            "fixed Boolean flags", "java_fixture", "GuardCheck.java", "GuardCheck.java", 2, 8,
            ("Synthetic fixture. Does not exercise any benchmark project.",),
            expected_output="ACCESS_POLICY_OBSERVED",
        ),
        ApprovedCheck(
            "fixture", "fixture-unobserved-control", "Verify the absent observation is reported independently",
            "fixed Boolean flags", "java_fixture", "GuardCheck.java", "GuardCheck.java", 2, 8,
            ("Negative control for the observation collector.",),
            expected_output="UNOBSERVED_CONTROL_MARKER",
        ),
    ]
    bindings = {
        check.project_id: Binding(
            Path(projects[check.project_id]["source_root"]), projects[check.project_id]["source_tree_sha256"],
            cache if check.kind == "maven" else None, cache_sha if check.kind == "maven" else None,
        )
        for check in catalog if check.project_id != "fixture"
    }
    bindings["fixture"] = Binding(fixture_root, source_hash(fixture_root))
    runner = BehaviorChecks({check.check_id: check for check in catalog}, bindings, args.output / "evidence")
    results = []
    for check in catalog:
        request = Investigation(check.project_id, f"h-{check.check_id}", f"i-{check.check_id}", check.check_id)
        result = runner.run(request)
        results.append(result)
        print(check.check_id, result["status"], result["observation"], flush=True)

    controls_passed = [result["status"] for result in results[-2:]] == [
        Status.GUARD_EFFECTIVE.value, Status.GUARD_NOT_OBSERVED.value,
    ]
    summary = {
        "static_manifest_sha256": sha(args.static_manifest),
        "offline_cache_sha256": cache_sha,
        "controls_passed": controls_passed,
        "project_observations": results[:-2],
        "collector_controls": results[-2:],
        "new_model_requests": 0,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if not controls_passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
