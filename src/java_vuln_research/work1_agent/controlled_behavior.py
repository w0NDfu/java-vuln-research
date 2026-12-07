"""Run operator-approved behavior checks and seal their observations."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import mkdtemp
from time import monotonic
from types import MappingProxyType
from typing import Mapping

from .codeql_evidence import sha, source_hash, table_hash
from .proposal.evidence import EvidenceRef


class Status(str, Enum):
    EXPECTED_BEHAVIOR = "EXPECTED_BEHAVIOR"
    UNEXPECTED_BEHAVIOR = "UNEXPECTED_BEHAVIOR"
    GUARD_EFFECTIVE = "GUARD_EFFECTIVE"
    GUARD_NOT_OBSERVED = "GUARD_NOT_OBSERVED"
    STATIC_RUNTIME_MISMATCH = "STATIC_RUNTIME_MISMATCH"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"


@dataclass(frozen=True)
class ApprovedCheck:
    project_id: str
    check_id: str
    goal: str
    input_class: str
    kind: str
    selector: str
    source_file: str
    start_line: int
    end_line: int
    limitations: tuple[str, ...]
    module: str | None = None
    timeout_seconds: int = 120
    expected_output: str | None = None
    missing_output_status: Status = Status.GUARD_NOT_OBSERVED


@dataclass(frozen=True)
class Binding:
    root: Path
    source_sha256: str
    dependencies: Path | None = None
    dependencies_sha256: str | None = None


@dataclass(frozen=True)
class Investigation:
    project_id: str
    hypothesis_id: str
    investigation_id: str
    check_id: str


_TEST_REPORT = re.compile(r"Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: (\d+)")
_TEST_SELECTOR = re.compile(r"[\w.]+(?:#[\w]+)?", re.ASCII)
_ID = re.compile(r"[a-zA-Z0-9_.-]{1,96}")
_SETUP = (
    'mkdir -p /tmp/project /tmp/check-home && '
    'cp -R --no-preserve=mode /frozen/. /tmp/project/ && '
    'cd /tmp/project && exec "$@"'
)


class BehaviorChecks:
    """Trust only the operator catalog and bindings. An investigation carries IDs only."""

    def __init__(
        self, catalog: Mapping[str, ApprovedCheck], bindings: Mapping[str, Binding], ledger: Path
    ) -> None:
        self.catalog = MappingProxyType(dict(catalog))
        self.bindings = MappingProxyType(dict(bindings))
        self.ledger = ledger.resolve()

    def run(self, request: Investigation) -> dict:
        if any(not _ID.fullmatch(value) for value in asdict(request).values()):
            raise ValueError("Invalid investigation identifier.")
        check = self.catalog.get(request.check_id)
        if check is None or check.project_id != request.project_id or check.check_id != request.check_id:
            raise ValueError("Check is not approved for the current project.")
        binding = self.bindings[request.project_id]
        self.ledger.mkdir(parents=True, exist_ok=True)
        directory = Path(mkdtemp(prefix=f"{check.check_id}-", dir=self.ledger))
        stdout, stderr = directory / "stdout.log", directory / "stderr.log"
        record = {
            "type": "CONTROLLED_BEHAVIOR_OBSERVATION",
            **asdict(request),
            "check": asdict(check),
            "environment": {"isolation": "bubblewrap", "network": "private namespace",
                            "source_mount": "read only", "runtime": sys.platform},
            "source_tree_sha256": binding.source_sha256,
            "dependency_tree_sha256": binding.dependencies_sha256,
            "execution": None,
            "semantic_confirmation": False,
        }
        try:
            command = self._command(check, binding, record)
            start = monotonic()
            record["execution"] = {"command": command, "returncode": None}
            with stdout.open("wb") as out, stderr.open("wb") as err:
                try:
                    process = subprocess.run(
                        command, stdin=subprocess.DEVNULL, stdout=out, stderr=err, env={},
                        timeout=check.timeout_seconds, check=False,
                    )
                    record["execution"]["returncode"] = process.returncode
                except subprocess.TimeoutExpired:
                    status, detail = Status.BLOCKED, "Deadline expired."
                else:
                    status, detail = self._observe(check, process.returncode, stdout)
                finally:
                    record["execution"]["elapsed_seconds"] = round(monotonic() - start, 3)
        except (OSError, ValueError) as exc:
            status, detail = Status.BLOCKED, str(exc)
        record["status"] = status.value
        record["observation"] = detail
        record["logs"] = {
            path.name: {"sha256": sha(path), "bytes": path.stat().st_size}
            for path in (stdout, stderr) if path.exists()
        }
        artifact = directory / "observation.json"
        artifact.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        digest = sha(artifact)
        (directory / "SHA256SUMS").write_text(
            f"{digest}  {artifact.name}\n" + "".join(
                f"{entry['sha256']}  {name}\n" for name, entry in record["logs"].items()
            ), encoding="ascii",
        )
        ref = EvidenceRef.create(
            source_kind="REPOSITORY_TOOL_RESULT", confidence="SUPPORTING",
            entity_ids=(request.hypothesis_id, request.investigation_id),
            provenance={"kind": record["type"], "status": status.value, "check_id": check.check_id},
            artifact_ref=artifact.relative_to(self.ledger).as_posix(),
            result_hash=digest,
        )
        # Share only structured observations. Program output stays in the sealed evidence directory.
        return {**asdict(request), "evidence": ref.to_dict(), "status": status.value,
                "observation": detail, "semantic_confirmation": False}

    @staticmethod
    def _command(check: ApprovedCheck, binding: Binding, record: dict) -> list[str]:
        if sys.platform != "linux" or not Path("/usr/bin/bwrap").is_file():
            raise ValueError("Linux bubblewrap is required.")
        if not 1 <= check.timeout_seconds <= 300:
            raise ValueError("Check timeout is outside the allowed range.")
        root = binding.root.resolve(strict=True)
        if source_hash(root) != binding.source_sha256:
            raise ValueError("Frozen source hash mismatch.")
        if check.kind == "unavailable":
            raise ValueError("No approved existing test was found for this project.")
        source = (root / check.source_file).resolve(strict=True)
        if not source.is_relative_to(root) or not source.is_file():
            raise ValueError("Source location is outside the project.")
        if not 1 <= check.start_line <= check.end_line <= len(source.read_bytes().splitlines()):
            raise ValueError("Invalid source line range.")
        record["source_location"] = {"file": check.source_file, "start_line": check.start_line,
                                     "end_line": check.end_line, "sha256": sha(source)}
        command = ["/usr/bin/bwrap", "--unshare-all", "--unshare-net", "--die-with-parent", "--new-session",
                   "--setenv", "HOME", "/tmp/check-home", "--setenv", "PATH",
                   "/usr/bin:/bin", "--setenv", "LC_ALL", "C", "--cap-drop", "ALL",
                   "--ro-bind", "/usr", "/usr",
                   "--ro-bind", str(root), "/frozen", "--proc", "/proc", "--dev", "/dev",
                   "--tmpfs", "/tmp"]
        for path in ("/bin", "/lib", "/lib64", "/etc/alternatives", "/etc/maven", "/etc/java-11-openjdk"):
            command.extend(("--ro-bind-try", path, path))
        if check.kind == "maven":
            if not _TEST_SELECTOR.fullmatch(check.selector) or binding.dependencies is None:
                raise ValueError("Maven requires an exact approved test and an offline cache.")
            dependencies = binding.dependencies.resolve(strict=True)
            if table_hash(dependencies) != binding.dependencies_sha256:
                raise ValueError("Offline dependency cache hash mismatch.")
            command.extend(("--ro-bind", str(dependencies), "/deps"))
            args = ["/usr/bin/mvn", "-B", "-o", "-nsu", "-Dmaven.repo.local=/deps",
                    "-DfailIfNoTests=true", "-Dsurefire.failIfNoSpecifiedTests=false",
                    f"-Dtest={check.selector}"]
            if check.module:
                if not _ID.fullmatch(check.module):
                    raise ValueError("Invalid approved Maven module.")
                args.extend(("-pl", check.module, "-am"))
            args.append("test")
        elif check.kind == "java_fixture":
            if check.selector != check.source_file or "/" in check.selector or not check.selector.endswith(".java"):
                raise ValueError("Java fixture must name a single approved source file.")
            args = ["/usr/bin/java", f"./{check.selector}"]
        else:
            raise ValueError("No executable check in the approved catalog for this project.")
        return [*command, "--", "/bin/sh", "-c", f'ulimit -f 16384; {_SETUP}', "check", *args]

    @staticmethod
    def _observe(check: ApprovedCheck, returncode: int, stdout: Path) -> tuple[Status, str]:
        output = stdout.read_text(encoding="utf-8", errors="replace")
        if check.kind == "java_fixture":
            if returncode != 0:
                return Status.BLOCKED, "Fixture exited unsuccessfully."
            return ((Status.GUARD_EFFECTIVE, "The fixture observed the expected guard branch.")
                    if check.expected_output in output.splitlines()
                    else (check.missing_output_status, "The expected guard marker was absent."))
        reports = [tuple(map(int, match)) for match in _TEST_REPORT.findall(output)]
        if any(failures or errors for _, failures, errors, _ in reports):
            return Status.UNEXPECTED_BEHAVIOR, "The selected test reported failures or errors."
        if returncode != 0:
            return Status.BLOCKED, "Offline build or test execution exited unsuccessfully."
        if any(total > skipped for total, _, _, skipped in reports):
            return Status.EXPECTED_BEHAVIOR, "The selected existing test ran and reported success."
        return Status.INCONCLUSIVE, "No executed tests were reported."
