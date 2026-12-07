"""Stage 4: Post-Hoc Open-Vocabulary CWE Classifier (strictly decoupled from discovery)."""
from __future__ import annotations

import re
from typing import Any

from .llm_client import BudgetExhausted, BudgetedLLMClient
from .models import CandidateFinding

CLASSIFY_SYSTEM_PROMPT = """You are Stage 4 (Post-Hoc Root-Cause & CWE Classifier).
You receive ONLY vulnerability findings that have already been discovered and retained by independent review.
Your job is to classify each finding's PRIMARY root cause into the MOST ACCURATE official CWE identifier (ANY valid CWE-xxx, e.g., CWE-22, CWE-78, CWE-79, CWE-89, CWE-94, CWE-295, CWE-327, CWE-502, CWE-611, CWE-862, CWE-863, CWE-918, etc.; use CWE-OTHER only if no standard CWE fits).

Guidelines:
- Base classification strictly on the primary security impact and vulnerability mechanism, NOT superficial keywords.
- Always choose the SPECIFIC vulnerability/impact class rather than overly generic meta-classes like `CWE-693` (Protection Mechanism Failure) or `CWE-20` (Improper Input Validation) whenever a concrete vulnerability class applies:
  * CWE-22 (Path Traversal / Zip Slip / directory containment bypass — even when caused by a flawed path check)
  * CWE-78 (OS Command Injection / shell metacharacter or argument injection into OS process)
  * CWE-79 (Cross-Site Scripting / unsanitized HTML, JS, or web markup rendering / XSS sanitizer or URL-filter bypass)
  * CWE-89 (SQL Injection)
  * CWE-94 (Code / Expression / Script / Template Injection, e.g. EL/SpEL/OGNL/Groovy/string interpolator; put `CWE-917` in `alternatives` if EL/SpEL-specific)
  * CWE-502 (Unsafe Deserialization / deserialization allowlist bypass), CWE-611 (XXE), CWE-918 (SSRF), CWE-862/863 (Missing/Incorrect Authorization), CWE-295 (Improper Certificate Validation)
- Provide 0-2 plausible `alternatives` when CWE boundaries are close.

Return ONLY one valid JSON object:
{
  "classifications": [
    {
      "candidate_id": "<exact candidate_id>",
      "cwe": "CWE-<number> or CWE-OTHER",
      "alternatives": ["CWE-<number>"],
      "root_cause_category": "<short open-vocabulary root cause category>",
      "rationale": "<1-2 sentence explanation>"
    }
  ]
}"""


def classify_retained(candidates: dict[str, CandidateFinding], client: BudgetedLLMClient, batch_size: int = 5) -> dict[str, dict[str, Any]]:
    retained = [c for c in candidates.values() if c.critic_verdict != "REJECT"]
    if not retained:
        return {}
    results: dict[str, dict[str, Any]] = {}
    for offset in range(0, len(retained), batch_size):
        batch = retained[offset : offset + batch_size]
        payload = {
            "task": "post_hoc_open_cwe_classification",
            "findings": [
                {
                    "candidate_id": c.candidate_id,
                    "title": c.title,
                    "mechanism_type": c.mechanism_type,
                    "security_property": c.security_property,
                    "input_reason": c.input_reason,
                    "effect_reason": c.effect_reason,
                    "guard_analysis": c.guard_analysis,
                    "steps_summary": [
                        {
                            "file": n["repository_relative_path"],
                            "line": n["start_line"],
                            "role": n["role"],
                            "expression": n["expression"][:160],
                        }
                        for n in c.ordered_nodes
                    ],
                }
                for c in batch
            ],
        }
        try:
            resp = client.call_json("classifier", CLASSIFY_SYSTEM_PROMPT, payload, max_output_tokens=6144)
        except BudgetExhausted:
            break
        if not resp.parsed:
            continue
        for row in resp.parsed.get("classifications") or []:
            if not isinstance(row, dict):
                continue
            cid = row.get("candidate_id")
            if cid not in candidates:
                continue
            raw_cwe = str(row.get("cwe", "CWE-OTHER")).strip().upper()
            if raw_cwe != "CWE-OTHER" and not re.fullmatch(r"CWE-[1-9][0-9]*", raw_cwe):
                raw_cwe = "CWE-OTHER"
            alts = [
                str(a).strip().upper()
                for a in (row.get("alternatives") or [])
                if isinstance(a, str) and re.fullmatch(r"CWE-[1-9][0-9]*", a.strip().upper())
            ][:3]
            c = candidates[cid]
            c.cwe = raw_cwe
            c.cwe_alternatives = alts
            c.root_cause_category = str(row.get("root_cause_category", ""))[:160]
            c.cwe_rationale = str(row.get("rationale", ""))[:400]
            results[cid] = {
                "cwe": c.cwe,
                "alternatives": c.cwe_alternatives,
                "root_cause_category": c.root_cause_category,
                "rationale": c.cwe_rationale,
            }
    return results
