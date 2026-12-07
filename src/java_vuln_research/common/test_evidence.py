"""Content binding for offline pytest runs over isolated source snapshots.

Receipts record reproducible content identity; they are not signed execution
attestations and make no claim about detector effectiveness.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_source(root: Path) -> dict[str, str]:
    """Hash a bounded, copied source tree. Keep test outputs outside this root."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("source snapshot must be a directory")
    files: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("symlink in source snapshot")
        relative = path.relative_to(root)
        if {"__pycache__", ".pytest_cache"} & set(relative.parts):
            continue
        if path.is_file():
            files[relative.as_posix()] = sha256_file(path)
    if not files:
        raise ValueError("empty source snapshot")
    return files


def create_test_receipt(
    source_root: Path,
    source_before: dict[str, str],
    junit: Path,
    exit_receipt: Path,
    *,
    pytest_args: list[str],
    runner: Path,
    runner_before_sha256: str,
) -> dict[str, Any]:
    """Create a receipt after pytest returns, retaining changed-source failures."""
    after = snapshot_source(source_root)
    runner_after = sha256_file(runner)
    return {
        "schema_version": 1,
        "kind": "PYTEST_CODE_BINDING",
        "status": "STABLE" if source_before == after and runner_before_sha256 == runner_after else "SOURCE_CHANGED",
        "source_before": dict(source_before),
        "source_after": after,
        "junit_sha256": sha256_file(junit),
        "exit_receipt_sha256": sha256_file(exit_receipt),
        "runner_before_sha256": runner_before_sha256,
        "runner_after_sha256": runner_after,
        "pytest_args": list(pytest_args),
        "python_version": sys.version,
        "python_executable": sys.executable,
    }


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def verify_test_receipt(
    source_root: Path,
    receipt: dict[str, Any],
    junit: Path,
    exit_receipt: Path,
    *,
    expected_source: dict[str, str],
    expected_runner_sha256: str | None = None,
) -> dict[str, Any]:
    """Reject stale results, incomplete manifests and changes during the run."""
    if type(receipt.get("schema_version")) is not int or receipt["schema_version"] != 1:
        raise ValueError("unsupported code binding receipt version")
    if receipt.get("kind") != "PYTEST_CODE_BINDING" or receipt.get("status") != "STABLE":
        raise ValueError("test source or runner changed, or binding receipt incomplete")
    before, after = receipt.get("source_before"), receipt.get("source_after")
    if not isinstance(before, dict) or not before or before != after:
        raise ValueError("test source changed during run")
    if before != expected_source or before != snapshot_source(source_root):
        raise ValueError("test code binding does not match current complete source manifest")
    if any(not _is_hash(value) for value in before.values()):
        raise ValueError("invalid source hash in test receipt")
    runner_hash = receipt.get("runner_before_sha256")
    if not _is_hash(runner_hash) or runner_hash != receipt.get("runner_after_sha256"):
        raise ValueError("test runner changed during run")
    if expected_runner_sha256 is not None:
        if not _is_hash(expected_runner_sha256) or runner_hash != expected_runner_sha256:
            raise ValueError("test runner does not match supplied runner artifact")
    if receipt.get("junit_sha256") != sha256_file(junit):
        raise ValueError("JUnit does not match code binding receipt")
    if receipt.get("exit_receipt_sha256") != sha256_file(exit_receipt):
        raise ValueError("exit result does not match code binding receipt")
    result = json.loads(exit_receipt.read_text(encoding="utf-8"))
    if not isinstance(result, dict) or type(result.get("exit_code")) is not int or result["exit_code"] != 0:
        raise ValueError("bound test run did not pass")
    args = receipt.get("pytest_args")
    if not isinstance(args, list) or not args or any(not isinstance(arg, str) or not arg for arg in args):
        raise ValueError("missing pytest invocation in code binding receipt")
    return {"status": "VERIFIED_CONTENT_BINDING" if expected_runner_sha256 is not None else "VERIFIED_SOURCE_RESULT_BINDING",
            "source_files": len(before), "reported_runner_sha256": runner_hash,
            "runner_binding": "VERIFIED" if expected_runner_sha256 is not None else "NOT_ESTABLISHED",
            "pytest_args": args,
            "execution_attestation": "NOT_SIGNED"}
