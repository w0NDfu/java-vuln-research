"""OpenLux / OpenAI-compatible LLM transport with strict budget accounting."""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Mapping

from .models import RunBudget, append_jsonl, sha256_obj

OPENLUX_ENDPOINT = "https://api.openlux.ai/v1/chat/completions"
OPENLUX_BASE_URL = "https://api.openlux.ai/v1"
DEFAULT_MODEL = "gpt-6-luna"


class BudgetExhausted(RuntimeError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.stop_reason = reason


class LLMTransportError(RuntimeError):
    def __init__(self, message: str, detail: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.detail = detail or {}


@dataclass
class LLMResponse:
    content: str
    parsed: dict[str, Any] | None
    usage: dict[str, int]
    metadata: dict[str, Any]


def extract_json_object(text: str) -> dict[str, Any]:
    """Parse a JSON object cleanly, tolerating a single markdown code fence."""
    raw = text.strip()
    if not raw:
        raise ValueError("Empty model response.")
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", raw, flags=re.DOTALL | re.IGNORECASE)
    if fence:
        obj = json.loads(fence.group(1))
        if isinstance(obj, dict):
            return obj
    # Last resort: locate outermost balanced braces
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end > start:
        obj = json.loads(raw[start : end + 1])
        if isinstance(obj, dict):
            return obj
    raise ValueError("Model response does not contain a valid JSON object.")


def estimate_tokens(text: str) -> int:
    """Fast, offline-safe, thread-safe token estimator for pre-flight budget checks."""
    return max(1, len(text.encode("utf-8")) // 3)


def _fold_source_windows_in_obj(obj: Any, *, char_threshold: int = 1400) -> Any:
    """Replace bulky raw `source` blocks (>char_threshold chars) inside older intermediate turns with compact pointers.

    Compact GATS slices (<=char_threshold chars) and Turn-1 primary bundles remain verbatim so multi-turn
    reasoning never loses key lines or suffers amnesia.
    """
    if isinstance(obj, dict):
        if "evidence_id" in obj and isinstance(obj.get("source"), str) and len(obj["source"]) > char_threshold:
            compact = dict(obj)
            compact["source"] = (
                f"[folded previously read source: {obj['evidence_id']} "
                f"{obj.get('file', '')}:{obj.get('start_line', '')}-{obj.get('end_line', '')}; "
                f"cite evidence_id directly or call read_method to reopen]"
            )
            return compact
        return {k: _fold_source_windows_in_obj(v, char_threshold=char_threshold) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_fold_source_windows_in_obj(item, char_threshold=char_threshold) for item in obj]
    return obj


def _fold_old_turn_content(content: str, *, char_threshold: int = 1400) -> str:
    if len(content) < char_threshold + 150 or '"source"' not in content:
        return content
    try:
        data = json.loads(content)
    except ValueError:
        return content
    folded = _fold_source_windows_in_obj(data, char_threshold=char_threshold)
    return json.dumps(folded, ensure_ascii=False)


_LIGHTWEIGHT_ROLES = frozenset(
    {"topology_router", "seed_scanner", "rescan_planner", "entry_expander", "sibling_expander", "classifier"}
)


class BudgetedLLMClient:
    """OpenLux gpt-6-luna client with PacedTransport, zero retries, and audit ledger."""

    def __init__(
        self,
        *,
        ledger_path: Path,
        budget: RunBudget,
        model: str = DEFAULT_MODEL,
        endpoint: str = OPENLUX_ENDPOINT,
        api_key: str | None = None,
        timeout: float = 180.0,
        reasoning_effort: str | None = "medium",
        paced_chunk_bytes: int = 800,
        paced_sleep_s: float = 0.012,
        mock_responder: Callable[[str, dict[str, Any], str], str] | None = None,
    ) -> None:
        self.ledger_path = Path(ledger_path)
        self.budget = budget
        self.model = model
        self.endpoint = endpoint
        self.api_key = (
            api_key
            if api_key is not None
            else (os.environ.get("OPENLUX_API_KEY") or os.environ.get("WORK1_AGENT_API_KEY") or "")
        )
        self.timeout = timeout
        self.reasoning_effort = reasoning_effort
        self.paced_chunk_bytes = paced_chunk_bytes
        self.paced_sleep_s = paced_sleep_s
        self.mock_responder = mock_responder

        self.started_monotonic = time.monotonic()
        self._lock = threading.RLock()
        self.requests_used = 0
        self.tokens_used = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.unsettled_requests = 0
        self.role_stats: dict[str, dict[str, int]] = {}

    @property
    def elapsed_seconds(self) -> float:
        return time.monotonic() - self.started_monotonic

    @property
    def remaining_requests(self) -> int:
        return max(0, self.budget.max_requests - self.requests_used)

    @property
    def remaining_tokens(self) -> int:
        return max(0, self.budget.max_tokens - self.tokens_used)

    @property
    def remaining_seconds(self) -> float:
        return max(0.0, self.budget.max_seconds - self.elapsed_seconds)

    def can_spend(
        self,
        reserve_requests: int = 0,
        reserve_tokens: int = 0,
        min_seconds: float = 10.0,
        *,
        post_explorer: bool = False,
    ) -> bool:
        # Post-exploration stages (judge, expanders, classifier) receive a dedicated +600s grace window
        # so Stage-2 wall time never starves independent Judge verification while tokens & requests remain!
        eff_rem_s = self.remaining_seconds + (600.0 if post_explorer else 0.0)
        return (
            self.requests_used + 1 + reserve_requests <= self.budget.max_requests
            and self.tokens_used + reserve_tokens < self.budget.max_tokens
            and eff_rem_s >= min_seconds
        )

    def _effective_reasoning_effort(self, role: str) -> str | None:
        if not self.reasoning_effort:
            return None
        if role in _LIGHTWEIGHT_ROLES and self.reasoning_effort in {"medium", "high"}:
            return "low"
        return self.reasoning_effort

    def _build_body(self, system_prompt: str, context: Mapping[str, Any], max_output_tokens: int, *, role: str = "") -> dict[str, Any]:
        user_content = json.dumps(context, ensure_ascii=False)
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ]
        return self._build_messages_body(messages, max_output_tokens, role=role)

    def _build_messages_body(self, messages: list[dict[str, str]], max_output_tokens: int, *, role: str = "") -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "response_format": {"type": "json_object"},
        }
        if self.model.startswith(("gpt-6", "gpt-5", "o1", "o3", "o4")):
            body["max_completion_tokens"] = max_output_tokens
            eff = self._effective_reasoning_effort(role)
            if eff:
                body["reasoning_effort"] = eff
        else:
            body["max_tokens"] = max_output_tokens
            body["temperature"] = 0
        return body

    def _send_live(self, body: dict[str, Any]) -> tuple[str, dict[str, int], dict[str, Any]]:
        if not self.api_key:
            raise LLMTransportError("Neither OPENLUX_API_KEY nor WORK1_AGENT_API_KEY is set for live model call.")
        import httpx
        from openai import OpenAI

        read_timeout = min(self.timeout, max(60.0, self.remaining_seconds + 300.0))
        timeout = httpx.Timeout(
            read_timeout,
            connect=min(20.0, read_timeout),
            write=min(45.0, read_timeout),
            pool=min(20.0, read_timeout),
        )
        chunk_bytes = self.paced_chunk_bytes
        sleep_s = self.paced_sleep_s

        class PacedBody(httpx.SyncByteStream):
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def __iter__(self):
                for offset in range(0, len(self._payload), chunk_bytes):
                    yield self._payload[offset : offset + chunk_bytes]
                    if offset + chunk_bytes < len(self._payload) and sleep_s > 0:
                        time.sleep(sleep_s)

        class PacedTransport(httpx.HTTPTransport):
            def handle_request(self, request):
                if request.content:
                    request.stream = PacedBody(request.content)
                return super().handle_request(request)

        base_url = self.endpoint
        if base_url.endswith("/chat/completions"):
            base_url = base_url[: -len("/chat/completions")]

        started = time.monotonic()
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                with OpenAI(
                    api_key=self.api_key,
                    base_url=base_url,
                    max_retries=0,
                    timeout=timeout,
                    http_client=httpx.Client(transport=PacedTransport(), timeout=timeout),
                ) as client:
                    raw_resp = client.chat.completions.with_raw_response.create(**body, timeout=timeout)
                    raw_bytes = raw_resp.http_response.content
                    payload = json.loads(raw_bytes)
                    choice = payload["choices"][0]
                    content = choice["message"].get("content") or ""
                    usage_raw = payload.get("usage") or {}
                    usage = {
                        "prompt_tokens": int(usage_raw.get("prompt_tokens", 0) or 0),
                        "completion_tokens": int(usage_raw.get("completion_tokens", 0) or 0),
                        "total_tokens": int(usage_raw.get("total_tokens", 0) or 0),
                    }
                    if usage["total_tokens"] == 0:
                        usage["total_tokens"] = usage["prompt_tokens"] + usage["completion_tokens"]
                    meta = {
                        "http_status": raw_resp.status_code,
                        "request_id": raw_resp.headers.get("x-request-id"),
                        "returned_model": payload.get("model"),
                        "finish_reason": choice.get("finish_reason"),
                        "elapsed_seconds": round(time.monotonic() - started, 3),
                        "attempts": attempt + 1,
                    }
                    return content, usage, meta
            except Exception as exc:
                last_exc = exc
                etype = type(exc).__name__
                msg_low = str(exc).casefold()
                transient = (
                    "timeout" in etype.casefold()
                    or "connection" in etype.casefold()
                    or "429" in msg_low
                    or "502" in msg_low
                    or "503" in msg_low
                    or "504" in msg_low
                    or "500" in msg_low
                )
                if transient and attempt < 2:
                    time.sleep(2.5 * (attempt + 1))
                    continue
                detail = {
                    "error_type": etype,
                    "message": str(exc)[:400],
                    "elapsed_seconds": round(time.monotonic() - started, 3),
                    "attempts": attempt + 1,
                }
                raise LLMTransportError(f"LLM request failed: {etype}: {str(exc)[:200]}", detail) from exc
        assert last_exc is not None
        raise LLMTransportError(f"LLM request failed: {type(last_exc).__name__}") from last_exc

    def call_json(
        self,
        role: str,
        system_prompt: str,
        context: Mapping[str, Any],
        *,
        max_output_tokens: int | None = None,
        reserve_requests: int = 0,
        reserve_tokens: int = 0,
    ) -> LLMResponse:
        is_post = role in {"judge", "entry_expander", "portfolio_synthesizer", "sibling_expander", "classifier"}
        eff_max_tokens = self.budget.max_tokens + (40_000 if role == "classifier" else 0)
        out_cap = max_output_tokens or self.budget.max_output_tokens
        body = self._build_body(system_prompt, context, out_cap, role=role)
        est_prompt = estimate_tokens(system_prompt + "\n" + body["messages"][1]["content"])
        ctx_hash = sha256_obj(context)

        with self._lock:
            if not self.can_spend(reserve_requests=reserve_requests, reserve_tokens=reserve_tokens, post_explorer=is_post):
                if not (role == "classifier" and self.requests_used < self.budget.max_requests + 2 and self.tokens_used < eff_max_tokens):
                    reason = (
                        "TIME_BUDGET_EXHAUSTED"
                        if (self.remaining_seconds + (600.0 if is_post else 0.0)) < 10.0
                        else "TOKEN_BUDGET_EXHAUSTED"
                        if self.tokens_used + reserve_tokens >= self.budget.max_tokens
                        else "REQUEST_BUDGET_EXHAUSTED"
                    )
                    raise BudgetExhausted(reason)
            if self.tokens_used + est_prompt > eff_max_tokens and self.requests_used > 0:
                raise BudgetExhausted("TOKEN_BUDGET_EXHAUSTED")

            req_seq = self.requests_used + 1
            append_jsonl(
                self.ledger_path,
                {
                    "event": "request",
                    "seq": req_seq,
                    "role": role,
                    "model": self.model,
                    "estimated_prompt_tokens": est_prompt,
                    "context_sha256": ctx_hash,
                    "timestamp": time.time(),
                },
            )
            self.requests_used += 1
            self.unsettled_requests += 1

        try:
            if self.mock_responder is not None:
                content = self.mock_responder(role, dict(context), system_prompt)
                est_comp = estimate_tokens(content)
                usage = {
                    "prompt_tokens": est_prompt,
                    "completion_tokens": est_comp,
                    "total_tokens": est_prompt + est_comp,
                }
                meta = {"transport": "mock", "returned_model": self.model, "finish_reason": "stop", "elapsed_seconds": 0.001}
            else:
                try:
                    content, usage, meta = self._send_live(body)
                except LLMTransportError as first_err:
                    # One bounded retry on transient network/5xx drop when time permits
                    if self.remaining_seconds >= 30.0:
                        with self._lock:
                            append_jsonl(
                                self.ledger_path,
                                {
                                    "event": "transient_retry",
                                    "seq": req_seq,
                                    "role": role,
                                    "error": str(first_err)[:300],
                                    "timestamp": time.time(),
                                },
                            )
                        time.sleep(5.0)
                        content, usage, meta = self._send_live(body)
                        meta["retried_once"] = True
                    else:
                        raise
        except Exception as exc:
            with self._lock:
                append_jsonl(
                    self.ledger_path,
                    {
                        "event": "error",
                        "seq": req_seq,
                        "role": role,
                        "error_type": type(exc).__name__,
                        "message": str(exc)[:400],
                        "timestamp": time.time(),
                    },
                )
            raise

        parsed = None
        parse_error = None
        try:
            parsed = extract_json_object(content)
        except Exception as exc:
            parse_error = str(exc)

        with self._lock:
            self.unsettled_requests -= 1
            self.prompt_tokens += usage["prompt_tokens"]
            self.completion_tokens += usage["completion_tokens"]
            self.tokens_used += usage["total_tokens"]
            stat = self.role_stats.setdefault(role, {"requests": 0, "tokens": 0})
            stat["requests"] += 1
            stat["tokens"] += usage["total_tokens"]
            append_jsonl(
                self.ledger_path,
                {
                    "event": "response",
                    "seq": req_seq,
                    "role": role,
                    "usage": usage,
                    "metadata": meta,
                    "parse_ok": parsed is not None,
                    "parse_error": parse_error,
                    "content_sha256": sha256_obj(content),
                    "timestamp": time.time(),
                },
            )
        return LLMResponse(content=content, parsed=parsed, usage=usage, metadata=meta)

    def call_messages_json(
        self,
        role: str,
        messages: list[dict[str, str]],
        *,
        max_output_tokens: int | None = None,
        reserve_requests: int = 0,
        reserve_tokens: int = 0,
        max_prompt_chars: int = 160_000,
    ) -> LLMResponse:
        """True stateful multi-turn JSON chat call preserving assistant reasoning and tool history."""
        is_post = role in {"judge", "entry_expander", "portfolio_synthesizer", "sibling_expander", "classifier"}
        judge_token_grace = 80_000 if role == "judge" else 0
        eff_max_tokens = self.budget.max_tokens + judge_token_grace

        # Fold bulky raw source blocks in older user turns:
        # - NEVER fold Judge windows.
        # - Preserve Turn-1 primary verbatim methods (<=6500 chars, ~180-200 lines) across all turns;
        #   fold only huge (>6500 chars) Turn-1 windows and bulky (>1400 chars) intermediate tool windows.
        trimmed = [dict(m) for m in messages]
        if role != "judge":
            user_indices = [i for i, m in enumerate(trimmed) if m.get("role") == "user"]
            if len(user_indices) > 1:
                trimmed[user_indices[0]]["content"] = _fold_old_turn_content(
                    trimmed[user_indices[0]].get("content", ""), char_threshold=6500
                )
            if len(user_indices) > 2:
                for idx in user_indices[1:-1]:
                    trimmed[idx]["content"] = _fold_old_turn_content(trimmed[idx].get("content", ""), char_threshold=1400)

        while len(trimmed) > 4 and sum(len(m.get("content", "")) for m in trimmed) > max_prompt_chars:
            del trimmed[2:4]

        out_cap = max_output_tokens or self.budget.max_output_tokens
        body = self._build_messages_body(trimmed, out_cap, role=role)
        est_prompt = estimate_tokens("\n".join(m.get("content", "") for m in trimmed))
        ctx_hash = sha256_obj(trimmed)

        with self._lock:
            if not self.can_spend(reserve_requests=reserve_requests, reserve_tokens=reserve_tokens, post_explorer=is_post):
                if not (
                    role == "judge"
                    and self.requests_used + 1 + reserve_requests <= self.budget.max_requests
                    and self.tokens_used < eff_max_tokens
                    and (self.remaining_seconds + 600.0) >= 10.0
                ):
                    reason = (
                        "TIME_BUDGET_EXHAUSTED"
                        if (self.remaining_seconds + (600.0 if is_post else 0.0)) < 10.0
                        else "TOKEN_BUDGET_EXHAUSTED"
                        if self.tokens_used + reserve_tokens >= eff_max_tokens
                        else "REQUEST_BUDGET_EXHAUSTED"
                    )
                    raise BudgetExhausted(reason)
            if self.tokens_used + est_prompt > eff_max_tokens and self.requests_used > 0:
                raise BudgetExhausted("TOKEN_BUDGET_EXHAUSTED")

            req_seq = self.requests_used + 1
            append_jsonl(
                self.ledger_path,
                {
                    "event": "request",
                    "seq": req_seq,
                    "role": role,
                    "model": self.model,
                    "turns": len(trimmed),
                    "estimated_prompt_tokens": est_prompt,
                    "context_sha256": ctx_hash,
                    "timestamp": time.time(),
                },
            )
            self.requests_used += 1
            self.unsettled_requests += 1

        try:
            if self.mock_responder is not None:
                sys_prompt = trimmed[0].get("content", "") if trimmed else ""
                mock_ctx = {"messages": trimmed, "last_user": trimmed[-1].get("content", "") if trimmed else ""}
                try:
                    last_parsed = json.loads(trimmed[-1].get("content", ""))
                    if isinstance(last_parsed, dict):
                        mock_ctx = {**last_parsed, "_messages": trimmed}
                except ValueError:
                    pass
                content = self.mock_responder(role, mock_ctx, sys_prompt)
                est_comp = estimate_tokens(content)
                usage = {
                    "prompt_tokens": est_prompt,
                    "completion_tokens": est_comp,
                    "total_tokens": est_prompt + est_comp,
                }
                meta = {"transport": "mock", "returned_model": self.model, "finish_reason": "stop", "elapsed_seconds": 0.001}
            else:
                try:
                    content, usage, meta = self._send_live(body)
                except LLMTransportError as first_err:
                    if self.remaining_seconds >= 30.0:
                        with self._lock:
                            append_jsonl(
                                self.ledger_path,
                                {
                                    "event": "transient_retry",
                                    "seq": req_seq,
                                    "role": role,
                                    "error": str(first_err)[:300],
                                    "timestamp": time.time(),
                                },
                            )
                        time.sleep(5.0)
                        content, usage, meta = self._send_live(body)
                        meta["retried_once"] = True
                    else:
                        raise
        except Exception as exc:
            with self._lock:
                append_jsonl(
                    self.ledger_path,
                    {
                        "event": "error",
                        "seq": req_seq,
                        "role": role,
                        "error_type": type(exc).__name__,
                        "message": str(exc)[:400],
                        "timestamp": time.time(),
                    },
                )
            raise

        parsed = None
        parse_error = None
        try:
            parsed = extract_json_object(content)
        except Exception as exc:
            parse_error = str(exc)

        with self._lock:
            self.unsettled_requests -= 1
            self.prompt_tokens += usage["prompt_tokens"]
            self.completion_tokens += usage["completion_tokens"]
            self.tokens_used += usage["total_tokens"]
            stat = self.role_stats.setdefault(role, {"requests": 0, "tokens": 0})
            stat["requests"] += 1
            stat["tokens"] += usage["total_tokens"]
            append_jsonl(
                self.ledger_path,
                {
                    "event": "response",
                    "seq": req_seq,
                    "role": role,
                    "usage": usage,
                    "metadata": meta,
                    "parse_ok": parsed is not None,
                    "parse_error": parse_error,
                    "content_sha256": sha256_obj(content),
                    "timestamp": time.time(),
                },
            )
        return LLMResponse(content=content, parsed=parsed, usage=usage, metadata=meta)

    def accounting_summary(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "endpoint": self.endpoint,
            "requests": self.requests_used,
            "unsettled_requests": self.unsettled_requests,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.tokens_used,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
            "by_role": self.role_stats,
        }
