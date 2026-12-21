#!/usr/bin/env python3
"""
Zero-dependency, bounded-memory streaming LLM inference telemetry probe (stdlib-only).

Runs 100% locally inside a customer VPC. Uses Gear rolling-hash Content-Defined
Chunking (CDC), causal TTL-aware prefix matching, contiguous shifted-prefix
detection, cross-model switch detection, and ephemeral-salted HMAC-SHA256 to
measure payload reuse and cache breakage across OpenAI, Anthropic, LiteLLM,
AWS Bedrock, GCP Vertex AI, and Langfuse logs—without emitting raw prompts,
AWS/GCP account IDs, custom org names, or workflow names.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import heapq
import hmac
import io
import json
import math
import os
import random
import re
import secrets
import stat
import sys
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

MAX_RAW_SECTION_CHARS = 4_194_304  # 4 MB safety bound per section before blob folding
MAX_INSPECT_BYTES = 524_288        # 512 KB post-folding inspection budget per request (tail still counted in denominator)
MAX_RECORD_CHARS = 16_777_216      # 16 MB max single JSON element in streaming parser
STREAM_CHUNK_CHARS = 262_144
PROBE_VERSION = "3.2.1"
PRICING_VERSION = "built_in_illustrative_2026_q4"
MAX_WORKFLOWS = 500
MAX_GLOBAL_PREFIXES = 250_000      # Global LRU cap across ALL workflows
MAX_GLOBAL_CHUNKS = 400_000        # Global LRU cap across ALL workflows
MAX_MODELS_PER_PREFIX = 8          # Bounded per-prefix model map
MAX_MODELS_PER_WORKFLOW = 64       # Bounded per-workflow model set
DEFAULT_REORDER_BUFFER = 4096      # Bounded min-heap reorder window for reverse/slightly out-of-order logs
RESERVOIR_SIZE = 2048
KV_CACHE_TTL_SEC = 300.0           # Default assumed 5-minute prompt-cache TTL
MIN_SHIFTED_RUN_BYTES = 512        # Minimum contiguous shifted static block to count as broken-prefix candidate

CDC_MIN_BYTES = 96
CDC_MID_BYTES = 256
CDC_MAX_BYTES = 512
CDC_MASK_NORMAL = 0xFC00000000000000  # 6 bits (~1/64 => ~160B avg chunk)
CDC_MASK_WIDE = 0xF000000000000000    # 4 bits (~1/16 after 256B => tight max bound)

GEAR_TABLE: tuple[int, ...] = tuple(
    int.from_bytes(hashlib.sha256(f"gear_cdc_v3:{i}".encode("ascii")).digest()[:8], "big")
    for i in range(256)
)

_DATA_URI_RE = re.compile(r"data:[^;\s\"']+;base64,[A-Za-z0-9+/=]{128,}")
_RAW_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{512,}={0,2}(?![A-Za-z0-9+/=])")
_STATUS_ERR_RE = re.compile(r"(?<!no_)(?<!0\s)\b(error|err|failed|failure|timeout|rate_limit|throttl\w*|429|5\d\d)\b", re.I)
_ISO_FRAC_RE = re.compile(r"\.(\d+)(?=(?:[+-]\d\d:?\d\d|Z|z)?$)")
_OK_STATUS_STRINGS = frozenset({"ok", "completed", "complete", "incomplete", "success", "succeeded", "200", "201", ""})
_HTTP_2XX_PREFIX_RE = re.compile(r"^2\d\d(?:\s|$)")
_LINE_ORIENTED_EXTS = (".jsonl", ".jsonl.gz", ".ndjson", ".ndjson.gz", ".log", ".log.gz")
_WRAPPER_LIST_KEYS = ("data", "records", "events", "observations", "items", "logs", "entries")

# Strict canonical whitelist extractor (never captures org/deployment suffixes!)
_CANONICAL_FOUNDATION_RE = re.compile(
    r"(?<![a-z0-9])("
    r"claude[-_.]?(?:opus[-_.]?4[-_.]?[56]|4[-_.]?[56][-_.]?opus|opus[-_.]?4|4[-_.]?opus|3[-_.]?opus|opus|"
    r"sonnet[-_.]?4[-_.]?\d+|4[-_.]?\d+[-_.]?sonnet|3[-_.]?[57][-_.]?sonnet|sonnet[-_.]?4|sonnet|"
    r"haiku[-_.]?4[-_.]?\d+|4[-_.]?\d+[-_.]?haiku|3[-_.]?5[-_.]?haiku|3[-_.]?haiku|haiku[-_.]?4|haiku)"
    r"|(?:chat)?gpt[-_.]?(?:5(?:\.\d+)?(?:[-_.]?(?:mini|nano|pro))?|4\.1(?:[-_.]?(?:mini|nano))?|4o(?:[-_.]?(?:mini|latest))?|4(?:[-_.]?turbo)?|3\.5[-_.]?turbo)"
    r"|o[134](?:[-_.]?(?:mini|pro))?"
    r"|gemini[-_.]?\d+(?:\.\d+)?[-_.]?(?:pro|flash[-_.]?lite|flash)"
    r"|deepseek[-_.]?(?:r1|v3(?:\.\d+)?|reasoner|chat)?"
    r"|grok[-_.]?\d+(?:\.\d+)?(?:[-_.]?(?:mini|fast|beta))?"
    r"|command[-_.]?r(?:[-_.]?plus)?"
    r"|kimi[-_.]?k\d+(?:\.\d+)?(?:[-_.]?(?:instruct|thinking|preview))?"
    r"|glm[-_.]?\d+(?:\.\d+)?(?:[-_.]?(?:air|flash|plus))?"
    r"|nova[-_.]?(?:premier|pro|lite|micro)"
    r"|llama[-_.]?(?:v?\d+(?:[p._-]\d+)?)?(?:[-_.]?\d+b)?"
    r"|qwen[-_.]?(?:\d+(?:\.\d+)?)?(?:[-_.]?coder)?(?:[-_.]?\d+b)?"
    r"|mixtral[-_.]?\dx\d+b|mistral[-_.]?(?:large|medium|small|nemo)?"
    r")(?![a-z0-9])",
    re.I,
)

# Illustrative pricing anchors ($ per 1M tokens: input, cache_read, output, tier)
MODEL_PRICE_PATTERNS: tuple[tuple[re.Pattern[str], float, float, float, str], ...] = (
    (re.compile(r"claude[-_.]?(?:opus[-_.]?4[-_.]?[56]|4[-_.]?[56][-_.]?opus)", re.I), 5.00, 0.50, 25.00, "flagship_mid"),
    (re.compile(r"claude[-_.]?(?:opus[-_.]?4|4[-_.]?opus|3[-_.]?opus|opus)", re.I), 15.00, 1.50, 75.00, "flagship_mid"),
    (re.compile(r"claude[-_.]?(?:sonnet[-_.]?4|4[-_.]?\d+[-_.]?sonnet|3[-_.]?[57][-_.]?sonnet|sonnet)", re.I), 3.00, 0.30, 15.00, "flagship_mid"),
    (re.compile(r"claude[-_.]?(?:haiku[-_.]?4[-_.]?5|4[-_.]?5[-_.]?haiku)", re.I), 1.00, 0.10, 5.00, "economy"),
    (re.compile(r"claude[-_.]?(?:3[-_.]?5[-_.]?haiku|haiku[-_.]?4|haiku)", re.I), 0.80, 0.08, 4.00, "economy"),
    (re.compile(r"claude[-_.]?3[-_.]?haiku", re.I), 0.25, 0.03, 1.25, "economy"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?5(?:\.\d+)?[-_.]?(?:mini|nano)(?![a-z0-9])", re.I), 0.25, 0.025, 2.00, "economy"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?5(?:\.\d+)?[-_.]?pro(?![a-z0-9])", re.I), 15.00, 1.50, 120.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?5(?:\.\d+)?(?![-_.]?(?:mini|nano|pro)|[a-z0-9])", re.I), 1.25, 0.125, 10.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4\.1[-_.]?nano(?![a-z0-9])", re.I), 0.10, 0.025, 0.40, "economy"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4\.1[-_.]?mini(?![a-z0-9])", re.I), 0.40, 0.10, 1.60, "economy"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4\.1(?![-_.]?(?:mini|nano)|[a-z0-9])", re.I), 2.00, 0.50, 8.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4o[-_.]?mini(?![a-z0-9])", re.I), 0.15, 0.075, 0.60, "economy"),
    (re.compile(r"(?<![a-z0-9])(?:chat)?gpt[-_.]?4o(?:[-_.]?latest)?(?![-_.]?mini|[a-z0-9])", re.I), 2.50, 1.25, 10.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4[-_.]?turbo(?![a-z0-9])", re.I), 10.00, 10.00, 30.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4(?![-_.]?(?:o|turbo|\.1)|[a-z0-9])", re.I), 30.00, 30.00, 60.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?3\.5[-_.]?turbo(?![a-z0-9])", re.I), 0.50, 0.50, 1.50, "economy"),
    (re.compile(r"(?<![a-z0-9])o1[-_.]?pro(?![a-z0-9])", re.I), 150.00, 75.00, 600.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])o1(?![-_.]?(?:pro|mini)|[a-z0-9])", re.I), 15.00, 7.50, 60.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])o3[-_.]?pro(?![a-z0-9])", re.I), 20.00, 5.00, 80.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])o3(?![-_.]?(?:pro|mini)|[a-z0-9])", re.I), 2.00, 0.50, 8.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])o[134][-_.]?mini(?![a-z0-9])", re.I), 1.10, 0.275, 4.40, "economy"),
    (re.compile(r"gemini[-_.]?(?:2\.5|3(?:\.\d+)?)[-_.]?pro", re.I), 1.25, 0.31, 10.00, "flagship_mid"),
    (re.compile(r"gemini[-_.]?(?:2\.[05]|3(?:\.\d+)?)[-_.]?flash[-_.]?lite", re.I), 0.075, 0.018, 0.30, "economy"),
    (re.compile(r"gemini[-_.]?(?:2\.5|3(?:\.\d+)?)[-_.]?flash", re.I), 0.15, 0.0375, 0.60, "economy"),
    (re.compile(r"gemini[-_.]?2\.0[-_.]?flash", re.I), 0.10, 0.025, 0.40, "economy"),
    (re.compile(r"gemini[-_.]?1\.5[-_.]?pro", re.I), 1.25, 0.3125, 5.00, "flagship_mid"),
    (re.compile(r"gemini[-_.]?1\.5[-_.]?flash", re.I), 0.075, 0.01875, 0.30, "economy"),
    (re.compile(r"deepseek[-_.]?(?:r1|reasoner)", re.I), 0.55, 0.14, 2.19, "economy"),
    (re.compile(r"deepseek", re.I), 0.27, 0.07, 1.10, "economy"),
    (re.compile(r"grok[-_.]?\d+(?:\.\d+)?[-_.]?(?:mini|fast)", re.I), 0.30, 0.075, 0.50, "economy"),
    (re.compile(r"grok[-_.]?\d+", re.I), 3.00, 0.75, 15.00, "flagship_mid"),
    (re.compile(r"kimi[-_.]?k\d+", re.I), 0.60, 0.15, 2.50, "economy"),
    (re.compile(r"glm[-_.]?\d+", re.I), 0.50, 0.10, 2.00, "economy"),
    (re.compile(r"command[-_.]?r[-_.]?plus", re.I), 2.50, 2.50, 10.00, "flagship_mid"),
    (re.compile(r"command[-_.]?r", re.I), 0.15, 0.15, 0.60, "economy"),
    (re.compile(r"nova[-_.]?premier", re.I), 2.50, 0.625, 12.50, "flagship_mid"),
    (re.compile(r"nova[-_.]?pro", re.I), 0.80, 0.20, 3.20, "flagship_mid"),
    (re.compile(r"nova[-_.]?(?:lite|micro)", re.I), 0.06, 0.015, 0.24, "economy"),
    (re.compile(r"(?:llama|qwen|mistral|mixtral)", re.I), 0.20, 0.20, 0.60, "economy"),
)


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _fp8_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()[:8]


def _chain_fp8(rolling: bytes, ch: bytes) -> bytes:
    return hashlib.sha256(rolling + ch).digest()[:8]


def _hmac_id(salt: bytes, prefix: str, value: str) -> str:
    digest = hmac.new(salt, value.encode("utf-8", errors="replace"), hashlib.sha256).hexdigest()[:12]
    return f"{prefix}_{digest}"


def _int(val: Any) -> int:
    if isinstance(val, bool):
        return 0
    try:
        return max(0, int(val or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def _float(val: Any) -> float | None:
    if isinstance(val, bool):
        return None
    try:
        if val is None:
            return None
        f = float(val)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError, OverflowError):
        return None


def _maybe_json(val: Any) -> Any:
    if isinstance(val, str):
        s = val.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                return val
    return val


def _canonical(obj: Any) -> str:
    """Serialize preserving dict insertion order so key-order cache busting is detected."""
    if obj is None:
        return ""
    if isinstance(obj, str):
        return obj
    return json.dumps(obj, ensure_ascii=False, sort_keys=False, separators=(",", ":"))


def _fold_blobs(text: str) -> tuple[str, int, int]:
    """Fold base64 data URIs / raw base64 blobs BEFORE payload budget truncation.
    Returns (folded_text, folded_blob_count, omitted_raw_utf8_bytes).
    """
    if len(text) < 128:
        return text, 0, 0
    omitted_raw_bytes = 0
    if len(text) > MAX_RAW_SECTION_CHARS:
        omitted_raw_bytes = len(text[MAX_RAW_SECTION_CHARS:].encode("utf-8", errors="replace"))
        text = text[:MAX_RAW_SECTION_CHARS]
    folded = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal folded
        folded += 1
        raw = match.group(0)
        bkt = int(math.log2(max(1, len(raw))))
        h = hashlib.sha256(raw.encode("ascii", errors="replace")).hexdigest()[:12]
        return f"<BLOB:b{bkt}:{h}>"

    out = _DATA_URI_RE.sub(_repl, text)
    if len(out) >= 512:
        out = _RAW_B64_RE.sub(_repl, out)
    return out, folded, omitted_raw_bytes


def _cdc_chunk_pairs(data: bytes) -> list[tuple[bytes, int]]:
    """FastCDC-style Gear rolling-hash Content-Defined Chunking returning (fp8, utf8_byte_len)."""
    n = len(data)
    if n == 0:
        return []
    if n <= CDC_MIN_BYTES:
        return [(_fp8_bytes(data), n)]

    chunks: list[tuple[bytes, int]] = []
    gear = GEAR_TABLE
    start = 0
    # Gear shifts left by 1 bit per byte => strictly 64-byte sliding memory.
    # Bytes before (start + CDC_MIN_BYTES - 64) shift completely out of 64-bit fp
    # before clen reaches CDC_MIN_BYTES, so skipping them is bit-for-bit identical.
    skip_prefix = max(0, CDC_MIN_BYTES - 64)
    while start < n:
        rem = n - start
        if rem <= CDC_MIN_BYTES:
            chunks.append((_fp8_bytes(data[start:n]), rem))
            break
        fp = 0
        end_limit = min(n, start + CDC_MAX_BYTES)
        mid_idx = start + CDC_MID_BYTES - 1
        min_idx = start + CDC_MIN_BYTES - 1
        cut = end_limit
        for i in range(start + skip_prefix, end_limit):
            fp = ((fp << 1) + gear[data[i]]) & 0xFFFFFFFFFFFFFFFF
            if i >= min_idx:
                mask = CDC_MASK_NORMAL if i < mid_idx else CDC_MASK_WIDE
                if (fp & mask) == 0:
                    cut = i + 1
                    break
        chunks.append((_fp8_bytes(data[start:cut]), cut - start))
        start = cut
    return chunks


def sanitize_model(raw_model: str, salt: bytes) -> str:
    """Strict whitelist sanitizer: emits ONLY canonical known foundation names or HMAC IDs."""
    m = (raw_model or "").strip()
    if not m:
        return "unknown"
    ml = m.lower()

    provider = ""
    search_target = m
    if re.match(r"^arn:aws(?:-us-gov|-cn)?:bedrock:", ml):
        provider = "bedrock"
        search_target = m.split("/")[-1]
    elif "projects/" in ml and ("endpoints/" in ml or "models/" in ml):
        provider = "vertex"
        search_target = m.split("/models/")[-1].split(":")[0] if "/models/" in ml else m
    elif "ft:" in ml:
        provider = "ft"
        after_ft = m[ml.index("ft:") + 3 :]
        search_target = after_ft.split(":")[0]
    elif "accounts/" in ml and "/models/" in ml:
        provider = "hosted"
        search_target = m.split("/models/")[-1]

    matched = _CANONICAL_FOUNDATION_RE.search(search_target)
    if matched:
        canon = re.sub(r"_+", "-", matched.group(1).lower()).strip("-")
        return f"{provider}:{canon}" if provider else canon

    # Unknown custom model, deployment name, or opaque ARN: never emit raw string!
    prefix = f"{provider}:custom" if provider else "custom"
    return _hmac_id(salt, prefix, m)


def load_pricing_file(path: Path) -> tuple[tuple[re.Pattern[str], float, float, float, str], ...]:
    """Load local JSON pricing overrides: {pattern_or_exact: {input, cache_read, output, tier}}."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Pricing file root must be a JSON object")
    out: list[tuple[re.Pattern[str], float, float, float, str]] = []
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, dict):
            raise ValueError(f"Invalid pricing entry for {k!r}")
        r_in = _float(v.get("input"))
        r_cache = _float(v.get("cache_read"))
        r_out = _float(v.get("output"))
        if r_in is None or r_out is None:
            raise ValueError(f"Pricing entry {k!r} requires numeric 'input' and 'output'")
        if r_cache is None:
            r_cache = r_in
        tier = str(v.get("tier") or "custom")
        is_regex = bool(v.get("regex", False))
        pat = re.compile(k, re.I) if is_regex else re.compile(rf"^{re.escape(k)}$", re.I)
        out.append((pat, max(0.0, r_in), max(0.0, r_cache), max(0.0, r_out), tier))
    return tuple(out)


def lookup_pricing(
    sanitized_model: str,
    custom_pricing: tuple[tuple[re.Pattern[str], float, float, float, str], ...] = (),
    raw_model: str = "",
) -> tuple[float, float, float, str, str] | None:
    """Returns (r_in, r_cache, r_out, tier, source). Matches custom pricing on raw_model first (in-memory only)."""
    if raw_model:
        for pat, r_in, r_cache, r_out, tier in custom_pricing:
            if pat.search(raw_model):
                return (r_in, r_cache, r_out, tier, "local_pricing_file")
    for pat, r_in, r_cache, r_out, tier in custom_pricing:
        if pat.search(sanitized_model):
            return (r_in, r_cache, r_out, tier, "local_pricing_file")
    for pat, r_in, r_cache, r_out, tier in MODEL_PRICE_PATTERNS:
        if pat.search(sanitized_model):
            return (r_in, r_cache, r_out, tier, "built_in_illustrative")
    return None


def _epoch_to_sec(fv: float) -> float | None:
    if not math.isfinite(fv) or fv <= 0:
        return None
    if fv > 1e17:
        return fv / 1e9
    if fv > 1e14:
        return fv / 1e6
    if fv > 1e11:
        return fv / 1e3
    if 1e9 <= fv <= 1e10:
        return fv
    return None


def _parse_ts(rec: dict[str, Any]) -> float | None:
    for key in (
        "timestamp", "@timestamp", "created_at", "createdAt", "startTime", "start_time",
        "receiveTimestamp", "createTime", "time", "created", "ts",
    ):
        v = rec.get(key)
        if v is None or isinstance(v, bool):
            continue
        if isinstance(v, (int, float)):
            sec = _epoch_to_sec(float(v))
            if sec is not None:
                return sec
        elif isinstance(v, str):
            s = v.strip()
            if not s:
                continue
            # Numeric string (integer or float epoch in s/ms/us/ns)
            fv = _float(s)
            if fv is not None:
                sec = _epoch_to_sec(fv)
                if sec is not None:
                    return sec
            # ISO-8601 / RFC3339Nano (compatible with Python 3.9/3.10!)
            try:
                norm = s
                if norm.endswith(("Z", "z")):
                    norm = norm[:-1] + "+00:00"
                norm = _ISO_FRAC_RE.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), norm)
                dt = datetime.fromisoformat(norm)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except ValueError:
                continue
    return None


def _is_error_status(status_val: Any) -> bool:
    if status_val is None or isinstance(status_val, bool):
        return False
    if isinstance(status_val, (int, float)):
        return int(status_val) >= 400
    if isinstance(status_val, str):
        s = status_val.strip()
        if not s:
            return False
        if s.isdigit():
            return int(s) >= 400
        if _HTTP_2XX_PREFIX_RE.match(s):
            return False
        return s.lower() not in _OK_STATUS_STRINGS
    return False


def _pick_cost(rec: dict[str, Any], resp_d: dict[str, Any], usage: dict[str, Any]) -> float | None:
    for src, key in (
        (rec, "cost_usd"),
        (rec, "calculatedTotalCost"),
        (rec, "spend"),
        (rec, "response_cost"),
        (rec, "costUSD"),
        (rec, "total_cost"),
        (resp_d, "cost_usd"),
        (resp_d, "response_cost"),
        (usage, "cost"),
    ):
        val = _float(src.get(key))
        if val is not None:
            return max(0.0, val)
    return None


def _pick_explicit_workflow(rec: dict[str, Any], *dicts: dict[str, Any]) -> str | None:
    """Only accept low-cardinality workflow keys; do NOT promote high-cardinality session_id or generic Langfuse name."""
    keys = ("workflow", "workflow_id", "pipeline", "app_id", "user_api_key_alias")
    for k in keys:
        v = rec.get(k)
        if isinstance(v, (str, int)) and str(v).strip():
            return str(v).strip()
    for d in dicts:
        for k in keys:
            v = d.get(k)
            if isinstance(v, (str, int)) and str(v).strip():
                return str(v).strip()
    return None


def _sys_cluster_sig(sanitized_model: str, sys_text: str, tools_text: str) -> str:
    """Cluster unnamed workflows by sanitized model + stable interior CDC anchor."""
    combined = (sys_text + "\n" + tools_text).strip()
    if not combined:
        return f"auto:{sanitized_model}:unattributed_empty"
    folded, _, _ = _fold_blobs(combined[:65_536])
    chunks = [h.hex() for h, _ in _cdc_chunk_pairs(folded.encode("utf-8", errors="replace"))]
    if len(chunks) >= 2:
        anchor = min(chunks[1:])[:12]
    elif chunks:
        anchor = chunks[0][:12]
    else:
        anchor = "empty"
    len_bkt = int(math.log2(max(1, len(combined))))
    return f"auto:{sanitized_model}:b{len_bkt}:{anchor}"


def _detect_and_parse(rec: dict[str, Any], salt: bytes) -> dict[str, Any] | None:
    """Normalize 1 record across Bedrock, Vertex, Langfuse, OpenAI/Anthropic. Returns None for non-LLM spans."""
    ts = _parse_ts(rec)

    # Shallow-merge Cloud Logging jsonPayload while keeping outer labels/resource intact
    payload = _maybe_json(rec.get("jsonPayload"))
    if isinstance(payload, dict) and any(k in payload for k in ("request", "response", "usageMetadata", "modelId", "messages", "contents")):
        rec = {**rec, **payload}
        if ts is None:
            ts = _parse_ts(rec)

    # 1. AWS Bedrock ModelInvocationLog (InvokeModel, Converse, ConverseStream)
    in_raw = rec.get("input")
    is_bedrock = (
        rec.get("schemaType") == "ModelInvocationLog"
        or (isinstance(in_raw, dict) and ("inputBodyJson" in in_raw or "inputTokenCount" in in_raw))
        or ("modelId" in rec and (
            "operation" in rec or "accountId" in rec or "arn:aws" in str(rec.get("modelId", "")).lower()
        ))
    )
    if is_bedrock:
        in_wrap = _as_dict(in_raw)
        out_wrap = _as_dict(rec.get("output"))
        in_body = _as_dict(_maybe_json(in_wrap.get("inputBodyJson")))
        out_body_raw = _maybe_json(out_wrap.get("outputBodyJson"))
        out_body = _as_dict(out_body_raw)
        usage: dict[str, Any] = {}
        if isinstance(out_body_raw, list):
            # Real AWS Bedrock ConverseStream / InvokeModelWithResponseStream logs store a list of chunk events
            for elem in reversed(out_body_raw):
                if not isinstance(elem, dict):
                    continue
                cand = (
                    _as_dict(elem.get("usage"))
                    or _as_dict(_as_dict(elem.get("metadata")).get("usage"))
                    or _as_dict(elem.get("amazon-bedrock-invocationMetrics"))
                )
                if cand:
                    usage = cand
                    break
        if not usage:
            usage = (
                _as_dict(out_body.get("usage"))
                or _as_dict(_as_dict(out_body.get("metadata")).get("usage"))
                or _as_dict(out_body.get("amazon-bedrock-invocationMetrics"))
                or _as_dict(out_wrap.get("usage"))
                or _as_dict(rec.get("usage"))
            )

        def _pick_int(*pairs: tuple[dict[str, Any], str]) -> int:
            for d_obj, key in pairs:
                if key in d_obj and d_obj[key] is not None:
                    return _int(d_obj[key])
            return 0

        out_tok = _pick_int(
            (usage, "outputTokens"), (usage, "output_tokens"), (usage, "outputTokenCount"),
            (out_wrap, "outputTokenCount"),
        )
        cache_read_keys = ("cacheReadInputTokens", "cache_read_input_tokens", "cacheReadInputTokenCount")
        cache_write_keys = ("cacheWriteInputTokens", "cacheCreationInputTokens", "cache_creation_input_tokens", "cacheWriteInputTokenCount")
        cache_field_seen = any((k in usage and usage[k] is not None) for k in (*cache_read_keys, *cache_write_keys))
        cache_read = _pick_int(*((usage, k) for k in cache_read_keys))
        cache_write = _pick_int(*((usage, k) for k in cache_write_keys))
        has_usage_in = any(k in usage and usage[k] is not None for k in ("inputTokens", "input_tokens"))
        if has_usage_in:
            uncached_in = _pick_int((usage, "inputTokens"), (usage, "input_tokens"))
            total_in = uncached_in + cache_read + cache_write
        else:
            raw_in = _pick_int((usage, "inputTokenCount"), (in_wrap, "inputTokenCount"))
            total_in = max(raw_in, cache_read + cache_write)
            uncached_in = max(0, total_in - cache_read - cache_write)

        sys_txt = _canonical(in_body.get("system"))
        tools_txt = _canonical(in_body.get("toolConfig") or in_body.get("tools"))
        msgs_raw = in_body.get("messages")
        if isinstance(msgs_raw, list):
            msgs = [_canonical(m) for m in msgs_raw]
        elif in_body.get("prompt") is not None:
            msgs = [_canonical(in_body.get("prompt"))]
        elif in_body.get("inputText") is not None:
            msgs = [_canonical(in_body.get("inputText"))]
        else:
            msgs = []
        raw_m = str(rec.get("modelId") or rec.get("model") or "unknown")
        s_model = sanitize_model(raw_m, salt)
        meta = _as_dict(rec.get("metadata"))
        explicit_wf = _pick_explicit_workflow(rec, meta)
        wf_raw = explicit_wf if explicit_wf else _sys_cluster_sig(s_model, sys_txt, tools_txt)
        is_err = bool(rec.get("errorCode") or rec.get("error"))
        return {
            "fmt": "bedrock", "ts": ts, "wf_raw": wf_raw, "explicit_wf": bool(explicit_wf),
            "raw_model": raw_m, "model": s_model, "sys_text": sys_txt, "tools_text": tools_txt, "messages": msgs,
            "total_in": total_in, "uncached_in": uncached_in, "cache_read": cache_read,
            "cache_write": cache_write, "cache_field_seen": cache_field_seen,
            "out_tok": out_tok, "thoughts_tok": 0,
            "cost_usd": _pick_cost(rec, out_body, usage), "is_error": is_err,
        }

    req_sub = _maybe_json(rec.get("request"))
    resp_sub = _maybe_json(rec.get("response"))
    req_d = req_sub if isinstance(req_sub, dict) else rec
    resp_d = resp_sub if isinstance(resp_sub, dict) else rec
    if ts is None:
        ts = _parse_ts(resp_d) or _parse_ts(req_d)

    # 2. GCP Vertex AI / Gemini
    if "usageMetadata" in resp_d or "usageMetadata" in rec or "systemInstruction" in req_d or "contents" in req_d:
        um = _as_dict(resp_d.get("usageMetadata")) or _as_dict(rec.get("usageMetadata"))
        total_in = _int(um.get("promptTokenCount"))
        cache_field_seen = "cachedContentTokenCount" in um and um["cachedContentTokenCount"] is not None
        cache_read = _int(um.get("cachedContentTokenCount"))
        uncached_in = max(0, total_in - cache_read)
        thoughts_tok = _int(um.get("thoughtsTokenCount"))
        out_tok = _int(um.get("candidatesTokenCount")) + thoughts_tok
        sys_txt = _canonical(req_d.get("systemInstruction"))
        tools_txt = _canonical(req_d.get("tools"))
        contents = req_d.get("contents") if isinstance(req_d.get("contents"), list) else []
        res_labels = _as_dict(_as_dict(rec.get("resource")).get("labels"))
        raw_m = str(
            rec.get("model")
            or resp_d.get("modelVersion")
            or res_labels.get("model_id")
            or req_d.get("model")
            or rec.get("endpoint")
            or "gemini"
        )
        s_model = sanitize_model(raw_m, salt)
        labels = _as_dict(rec.get("labels"))
        explicit_wf = _pick_explicit_workflow(rec, labels, _as_dict(rec.get("metadata")))
        wf_raw = explicit_wf if explicit_wf else _sys_cluster_sig(s_model, sys_txt, tools_txt)
        is_err = bool(rec.get("error") or resp_d.get("error"))
        return {
            "fmt": "vertex", "ts": ts, "wf_raw": wf_raw, "explicit_wf": bool(explicit_wf),
            "raw_model": raw_m, "model": s_model, "sys_text": sys_txt, "tools_text": tools_txt,
            "messages": [_canonical(c) for c in contents],
            "total_in": total_in, "uncached_in": uncached_in, "cache_read": cache_read,
            "cache_write": 0, "cache_field_seen": cache_field_seen,
            "out_tok": out_tok, "thoughts_tok": thoughts_tok,
            "cost_usd": _pick_cost(rec, resp_d, um), "is_error": is_err,
        }

    # 3. Langfuse Export (strictly skip SPAN/EVENT/Trace summaries; do not hijack OTEL-tagged OpenAI Responses!)
    raw_usage_probe = _as_dict(resp_d.get("usage")) or _as_dict(rec.get("usage"))
    looks_like_openai_responses = (
        "observationType" not in rec
        and "usageDetails" not in rec
        and (
            "input_tokens_details" in raw_usage_probe
            or "prompt_tokens_details" in raw_usage_probe
            or "instructions" in req_d
            or "object" in resp_d
            or isinstance(rec.get("status"), str)
            or ("usage" in resp_d)
        )
    )
    is_langfuse = (
        not looks_like_openai_responses
        and (
            "usageDetails" in rec
            or "observationType" in rec
            or ("traceId" in rec and "input" in rec)
        )
    )
    if is_langfuse:
        obs_type = str(rec.get("observationType") or rec.get("type") or "").upper()
        if obs_type and obs_type != "GENERATION":
            return None
        if not obs_type and "usageDetails" not in rec and "usage" not in rec and "model" not in rec:
            return None

        ud = _as_dict(rec.get("usageDetails")) or _as_dict(rec.get("usage"))
        raw_m = str(rec.get("model") or "unknown")
        s_model = sanitize_model(raw_m, salt)
        raw_in_tok = _int(ud.get("input") or ud.get("promptTokens") or ud.get("input_tokens") or ud.get("prompt_tokens"))
        out_tok = _int(ud.get("output") or ud.get("completionTokens") or ud.get("output_tokens") or ud.get("completion_tokens"))
        lf_cache_read_keys = ("input_cache_read", "cache_read_input_tokens", "input_cached", "cachedTokens", "cached_input_tokens", "cache_read_tokens")
        lf_cache_write_keys = ("input_cache_creation", "cache_creation_input_tokens", "cache_write_tokens")
        cache_field_seen = any((k in ud and ud[k] is not None) for k in (*lf_cache_read_keys, *lf_cache_write_keys))
        cache_read = _int(
            ud.get("input_cache_read")
            or ud.get("cache_read_input_tokens")
            or ud.get("input_cached")
            or ud.get("cachedTokens")
            or ud.get("cached_input_tokens")
            or ud.get("cache_read_tokens")
        )
        cache_write = _int(
            ud.get("input_cache_creation")
            or ud.get("cache_creation_input_tokens")
            or ud.get("cache_write_tokens")
        )
        reported_total = _int(ud.get("total") or ud.get("totalTokens"))

        # Reconcile inclusive vs exclusive input semantics cleanly
        if "promptTokens" in ud or "prompt_tokens" in ud:
            total_in = raw_in_tok
            uncached_in = max(0, total_in - cache_read - cache_write)
        elif reported_total > 0 and reported_total >= raw_in_tok + out_tok + cache_read + cache_write:
            uncached_in = raw_in_tok
            total_in = uncached_in + cache_read + cache_write
        elif "claude" in raw_m.lower() and cache_read > raw_in_tok:
            uncached_in = raw_in_tok
            total_in = uncached_in + cache_read + cache_write
        else:
            total_in = raw_in_tok
            uncached_in = max(0, total_in - cache_read - cache_write)

        raw_in_val = _maybe_json(rec.get("input"))
        sys_txt, tools_txt, msgs_list = "", _canonical(rec.get("tools")), []
        if isinstance(raw_in_val, list):
            for item in raw_in_val:
                if isinstance(item, dict) and item.get("role") in ("system", "developer") and not msgs_list:
                    sys_txt = (sys_txt + "\n" + _canonical(item)).strip()
                else:
                    msgs_list.append(_canonical(item))
        elif isinstance(raw_in_val, dict):
            sys_txt = _canonical(raw_in_val.get("system"))
            tools_txt = tools_txt or _canonical(raw_in_val.get("tools"))
            m = raw_in_val.get("messages")
            msgs_list = [_canonical(x) for x in m] if isinstance(m, list) else [_canonical(raw_in_val)]
        elif raw_in_val is not None:
            msgs_list = [_canonical(raw_in_val)]
        # Do NOT promote generic Langfuse operation 'name' (e.g. 'chatCompletion') to explicit_wf!
        explicit_wf = _pick_explicit_workflow(rec, _as_dict(rec.get("metadata")))
        wf_raw = explicit_wf if explicit_wf else _sys_cluster_sig(s_model, sys_txt, tools_txt)
        lvl = str(rec.get("level") or "").upper()
        status_msg = str(rec.get("statusMessage") or "")
        is_err = lvl == "ERROR" or bool(rec.get("error")) or bool(_STATUS_ERR_RE.search(status_msg))
        return {
            "fmt": "langfuse", "ts": ts, "wf_raw": wf_raw, "explicit_wf": bool(explicit_wf),
            "raw_model": raw_m, "model": s_model, "sys_text": sys_txt, "tools_text": tools_txt, "messages": msgs_list,
            "total_in": total_in, "uncached_in": uncached_in, "cache_read": cache_read,
            "cache_write": cache_write, "cache_field_seen": cache_field_seen,
            "out_tok": out_tok, "thoughts_tok": 0,
            "cost_usd": _pick_cost(rec, resp_d, ud), "is_error": is_err,
        }

    # 4. OpenAI / Anthropic Direct / LiteLLM / Portkey (require generation payload or usage; NOT bare 'model'!)
    usage = _as_dict(resp_d.get("usage")) or _as_dict(rec.get("usage"))
    has_gen_signal = (
        bool(usage)
        or any(k in req_d for k in ("messages", "input", "prompt", "system", "instructions"))
        or any(k in resp_d for k in ("choices", "content", "output"))
    )
    if not has_gen_signal:
        return None

    in_details = _as_dict(usage.get("prompt_tokens_details")) or _as_dict(usage.get("input_tokens_details"))
    out_details = _as_dict(usage.get("completion_tokens_details")) or _as_dict(usage.get("output_tokens_details"))
    raw_m = str(rec.get("model") or resp_d.get("model") or req_d.get("model") or "unknown")
    s_model = sanitize_model(raw_m, salt)

    # Guard against BOTH LiteLLM+Claude double-counting AND OpenAI /v1/responses input_tokens
    is_anthropic_exclusive = (
        "input_tokens" in usage
        and "prompt_tokens" not in usage
        and "input_tokens_details" not in usage
        and (
            "claude" in raw_m.lower()
            or "cache_read_input_tokens" in usage
            or "cache_creation_input_tokens" in usage
        )
    )
    raw_in_tok = _int(usage.get("prompt_tokens") if "prompt_tokens" in usage else usage.get("input_tokens"))
    out_tok = _int(usage.get("completion_tokens") or usage.get("output_tokens"))
    thoughts_tok = _int(out_details.get("reasoning_tokens"))
    cache_field_seen = (
        ("cached_tokens" in in_details and in_details["cached_tokens"] is not None)
        or ("cache_read_input_tokens" in usage and usage["cache_read_input_tokens"] is not None)
        or ("cache_creation_input_tokens" in usage and usage["cache_creation_input_tokens"] is not None)
    )
    cache_read = _int(in_details.get("cached_tokens") or usage.get("cache_read_input_tokens"))
    cache_write = _int(usage.get("cache_creation_input_tokens"))

    if is_anthropic_exclusive:
        uncached_in = raw_in_tok
        total_in = uncached_in + cache_read + cache_write
    else:
        total_in = raw_in_tok
        uncached_in = max(0, total_in - cache_read - cache_write)

    sys_parts: list[str] = []
    if req_d.get("system") is not None:
        sys_parts.append(_canonical(req_d.get("system")))
    if req_d.get("instructions") is not None:
        sys_parts.append(_canonical(req_d.get("instructions")))

    msgs_raw = req_d.get("messages") if isinstance(req_d.get("messages"), list) else (
        req_d.get("input") if isinstance(req_d.get("input"), list) else []
    )
    rest_msgs: list[str] = []
    for m in msgs_raw:
        if isinstance(m, dict) and m.get("role") in ("system", "developer") and not rest_msgs:
            sys_parts.append(_canonical(m))
        else:
            rest_msgs.append(_canonical(m))
    if not msgs_raw and isinstance(req_d.get("input"), str):
        rest_msgs.append(req_d["input"])
    elif not msgs_raw and isinstance(req_d.get("prompt"), str):
        rest_msgs.append(req_d["prompt"])

    sys_txt = "\n".join(p for p in sys_parts if p)
    tools_txt = _canonical(req_d.get("tools"))
    meta = _as_dict(rec.get("metadata"))
    explicit_wf = _pick_explicit_workflow(rec, meta, _as_dict(rec.get("labels")))
    wf_raw = explicit_wf if explicit_wf else _sys_cluster_sig(s_model, sys_txt, tools_txt)
    status_val = rec.get("status_code")
    if status_val is None:
        status_val = rec.get("status")
    if status_val is None:
        status_val = resp_d.get("status_code")
    if status_val is None:
        status_val = resp_d.get("status")
    is_err = bool(rec.get("error") or resp_d.get("error")) or _is_error_status(status_val)
    return {
        "fmt": "openai_or_anthropic", "ts": ts, "wf_raw": wf_raw, "explicit_wf": bool(explicit_wf),
        "raw_model": raw_m, "model": s_model, "sys_text": sys_txt, "tools_text": tools_txt, "messages": rest_msgs,
        "total_in": total_in, "uncached_in": uncached_in, "cache_read": cache_read,
        "cache_write": cache_write, "cache_field_seen": cache_field_seen,
        "out_tok": out_tok, "thoughts_tok": thoughts_tok,
        "cost_usd": _pick_cost(rec, resp_d, usage), "is_error": is_err,
    }


class Reservoir:
    """Bounded deterministic reservoir with O(1) exact true_max tracking."""

    def __init__(self, cap: int = RESERVOIR_SIZE, seed: int = 20261211) -> None:
        self.cap = cap
        self.n = 0
        self.true_max = 0
        self.data: list[int] = []
        self._rng = random.Random(seed)

    def add(self, val: int) -> None:
        self.n += 1
        if val > self.true_max:
            self.true_max = val
        if len(self.data) < self.cap:
            self.data.append(val)
        else:
            j = self._rng.randint(0, self.n - 1)
            if j < self.cap:
                self.data[j] = val

    def pct(self, q: float) -> int:
        if not self.data:
            return 0
        s = sorted(self.data)
        return s[min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))]


class GlobalHashBudget:
    """Process-wide bounded LRU hash tables shared across all workflows (never freezes)."""

    def __init__(
        self,
        max_prefixes: int = MAX_GLOBAL_PREFIXES,
        max_chunks: int = MAX_GLOBAL_CHUNKS,
    ) -> None:
        self.max_prefixes = max(1, max_prefixes)
        self.max_chunks = max(1, max_chunks)
        # (wf_uid, payload_prefix_fp8) -> {model_name: last_seen_ts}
        self.prefixes: OrderedDict[tuple[int, bytes], dict[str, float | None]] = OrderedDict()
        # (wf_uid, chunk_or_bigram_key) -> last_seen_ts
        self.chunks: OrderedDict[tuple[int, bytes], float | None] = OrderedDict()
        self.prefixes_evicted = 0
        self.chunks_evicted = 0

    @property
    def prefixes_used(self) -> int:
        return len(self.prefixes)

    @property
    def chunks_used(self) -> int:
        return len(self.chunks)

    def get_prefix_models(self, wf_uid: int, p_hash: bytes) -> dict[str, float | None] | None:
        key = (wf_uid, p_hash)
        val = self.prefixes.get(key)
        if val is not None:
            self.prefixes.move_to_end(key)
        return val

    def put_prefix(self, wf_uid: int, p_hash: bytes, model: str, ts: float | None) -> bool:
        """Returns True if an LRU eviction occurred."""
        key = (wf_uid, p_hash)
        evicted = False
        entry = self.prefixes.get(key)
        if entry is not None:
            self.prefixes.move_to_end(key)
            if model in entry or len(entry) < MAX_MODELS_PER_PREFIX:
                if ts is not None or model not in entry:
                    entry[model] = ts
            return False
        if len(self.prefixes) >= self.max_prefixes:
            self.prefixes.popitem(last=False)
            self.prefixes_evicted += 1
            evicted = True
        self.prefixes[key] = {model: ts}
        return evicted

    def get_chunk_ts(self, wf_uid: int, c_key: bytes) -> tuple[bool, float | None]:
        key = (wf_uid, c_key)
        if key in self.chunks:
            self.chunks.move_to_end(key)
            return True, self.chunks[key]
        return False, None

    def put_chunk(self, wf_uid: int, c_key: bytes, ts: float | None) -> bool:
        """Returns True if an LRU eviction occurred."""
        key = (wf_uid, c_key)
        evicted = False
        if key in self.chunks:
            self.chunks.move_to_end(key)
            if ts is not None:
                self.chunks[key] = ts
            return False
        if len(self.chunks) >= self.max_chunks:
            self.chunks.popitem(last=False)
            self.chunks_evicted += 1
            evicted = True
        self.chunks[key] = ts
        return evicted


class WorkflowStats:
    """Globally bounded per-workflow streaming aggregator with model-isolated prefixes."""

    def __init__(
        self,
        wf_uid: int,
        budget: GlobalHashBudget | None = None,
        *,
        explicit_wf: bool = True,
        is_overflow_bucket: bool = False,
        include_error_payloads: bool = False,
        ttl_sec: float = KV_CACHE_TTL_SEC,
        max_inspect_bytes: int = MAX_INSPECT_BYTES,
        custom_pricing: tuple[tuple[re.Pattern[str], float, float, float, str], ...] = (),
    ) -> None:
        self.wf_uid = wf_uid
        self.budget = budget if budget is not None else GlobalHashBudget()
        self.explicit_wf = explicit_wf
        self.is_overflow_bucket = is_overflow_bucket
        self.include_error_payloads = include_error_payloads
        self.ttl_sec = ttl_sec
        self.max_inspect_bytes = max(1024, max_inspect_bytes)
        self.custom_pricing = custom_pricing

        self.requests = 0
        self.payload_requests_seen = 0
        self.warm_requests = 0
        self.models: set[str] = set()
        self.models_overflow = False
        self.in_res = Reservoir()
        self.out_res = Reservoir()
        self.sum_in = 0
        self.sum_cached = 0
        self.cache_field_seen = False
        self.sum_out = 0
        self.sum_thoughts = 0

        # Per-workflow causal ordering tracking (never nukes unrelated parallel files/workflows!)
        self.ordering_safe = True
        self.has_timestamped_records = False
        self.missing_ts_records = 0
        self.last_ingest_ts: float | None = None

        # Previous-request exact prefix set (same model) for consecutive-turn measurement
        self.prev_req_model: str | None = None
        self.prev_req_ts: float | None = None
        self.prev_req_prefixes: set[bytes] = set()

        # All byte counters use serialized UTF-8 bytes (including uninspected truncated tail!)
        self.warm_bytes = 0
        self.warm_ttl_eligible_bytes = 0
        self.warm_exact_prefix_bytes = 0
        self.warm_ttl_bytes = 0
        self.warm_prev_req_prefix_bytes = 0
        self.warm_cross_model_bust_bytes = 0
        self.warm_cross_model_bust_ttl_bytes = 0
        self.warm_shifted_prefix_bytes = 0
        self.warm_shifted_prefix_ttl_bytes = 0
        self.warm_unordered_chunk_bytes = 0
        self.warm_unordered_chunk_ttl_bytes = 0

        self.div_hist: Counter[str] = Counter()
        self.valid_requests = 0
        self.tiny_out_valid = 0
        self.high_in_low_out_flagship = 0
        self.zero_token_errors = 0
        self.billed_errors = 0
        self.unpriced_requests = 0
        self.unpriced_tokens = 0
        self.total_tokens = 0
        self.sample_spend_usd = 0.0
        self.est_shifted_opportunity_usd = 0.0
        self.est_switch_opportunity_usd = 0.0
        self.pricing_sources: set[str] = set()
        self.blob_folded_count = 0
        self.truncated_payload_reqs = 0
        self.hash_caps_hit = False

    def _causal_within_ttl(self, ts: float | None, prev_ts: float | None) -> bool:
        if ts is None or prev_ts is None:
            return False
        delta = ts - prev_ts
        return 0.0 <= delta <= self.ttl_sec

    @staticmethod
    def _min_cache_tokens_for_model(model: str) -> int:
        ml = model.lower()
        if any(tag in ml for tag in ("opus-4-5", "opus-4-6", "haiku-4-5", "4-5-opus", "4-6-opus", "4-5-haiku")):
            return 4096
        return 1024

    def ingest(self, item: dict[str, Any]) -> None:
        self.requests += 1
        model = item["model"]
        if model in self.models or len(self.models) < MAX_MODELS_PER_WORKFLOW:
            self.models.add(model)
        else:
            self.models_overflow = True

        total_in = item["total_in"]
        out_tok = item["out_tok"]
        self.sum_in += total_in
        if item.get("cache_field_seen"):
            self.cache_field_seen = True
        self.sum_cached += min(item["cache_read"], total_in)
        self.sum_out += out_tok
        self.sum_thoughts += item["thoughts_tok"]
        self.total_tokens += total_in + out_tok

        if item["is_error"]:
            if total_in == 0 and out_tok == 0:
                self.zero_token_errors += 1
            else:
                self.billed_errors += 1
        else:
            self.valid_requests += 1
            self.in_res.add(total_in)
            self.out_res.add(out_tok)
            if 0 < out_tok <= 80:
                self.tiny_out_valid += 1

        pricing = lookup_pricing(model, self.custom_pricing, raw_model=item.get("raw_model", ""))
        r_in_save_per_tok = 0.0
        if pricing is not None:
            r_in, r_cache, r_out, tier, p_src = pricing
            r_in_save_per_tok = max(0.0, r_in - r_cache) / 1_000_000.0
        else:
            r_in = r_cache = r_out = 0.0
            tier = ""
            p_src = ""

        if item["cost_usd"] is not None:
            self.sample_spend_usd += max(0.0, item["cost_usd"])
            self.pricing_sources.add("log_reported_cost")
            if pricing and tier == "flagship_mid" and not item["is_error"] and total_in >= 1500 and out_tok <= 150:
                self.high_in_low_out_flagship += 1
        elif pricing is not None:
            self.pricing_sources.add(p_src)
            self.sample_spend_usd += (
                item["uncached_in"] * r_in
                + item["cache_read"] * r_cache
                + item["cache_write"] * (r_in * 1.25)
                + out_tok * r_out
            ) / 1_000_000.0
            if tier == "flagship_mid" and not item["is_error"] and total_in >= 1500 and out_tok <= 150:
                self.high_in_low_out_flagship += 1
        else:
            self.unpriced_requests += 1
            self.unpriced_tokens += total_in + out_tok

        # Track per-workflow causal timestamp monotonicity
        ts = item["ts"]
        if ts is None:
            self.missing_ts_records += 1
            if self.has_timestamped_records:
                self.ordering_safe = False
        else:
            self.has_timestamped_records = True
            if self.missing_ts_records > 0:
                self.ordering_safe = False
            if self.last_ingest_ts is not None and ts < self.last_ingest_ts:
                self.ordering_safe = False
            if self.last_ingest_ts is None or ts > self.last_ingest_ts:
                self.last_ingest_ts = ts

        # Exclude error payloads from warm/prefix/TTL/opportunity calculations by default
        if item["is_error"] and not self.include_error_payloads:
            return

        # Claude / Bedrock KV-cache hashes tools BEFORE system BEFORE messages
        is_claude_cache_order = ("claude" in model) or (item["fmt"] == "bedrock")
        header_sections = (
            [item["tools_text"], item["sys_text"]]
            if is_claude_cache_order
            else [item["sys_text"], item["tools_text"]]
        )
        all_sections = [*header_sections, *item["messages"]]
        req_chunk_list: list[tuple[bytes, int]] = []
        header_chunk_count = 0
        byte_budget = self.max_inspect_bytes
        was_truncated = False
        uninspected_tail_bytes = 0

        for sec_idx, sec in enumerate(all_sections):
            if not sec:
                continue
            folded, n_blobs, omitted_raw_bytes = _fold_blobs(sec)
            self.blob_folded_count += n_blobs
            if omitted_raw_bytes > 0:
                was_truncated = True
                uninspected_tail_bytes += omitted_raw_bytes
            sec_bytes = folded.encode("utf-8", errors="replace")
            if byte_budget <= 0:
                was_truncated = True
                uninspected_tail_bytes += len(sec_bytes)
                continue
            if len(sec_bytes) > byte_budget:
                uninspected_tail_bytes += len(sec_bytes) - byte_budget
                sec_bytes = sec_bytes[:byte_budget]
                was_truncated = True
            byte_budget -= len(sec_bytes)
            sec_chunks = _cdc_chunk_pairs(sec_bytes)
            req_chunk_list.extend(sec_chunks)
            if sec_idx < 2:
                header_chunk_count += len(sec_chunks)
        if was_truncated:
            self.truncated_payload_reqs += 1

        self.payload_requests_seen += 1
        wf_uid = self.wf_uid
        model_tag = _fp8_bytes(model.encode("utf-8", errors="replace"))

        is_warm = self.payload_requests_seen >= 2
        curr_req_prefixes: set[bytes] = set()
        req_inspected_bytes = sum(clen for _, clen in req_chunk_list)
        req_total_bytes = req_inspected_bytes + uninspected_tail_bytes

        # Shifted-prefix divergence is eligible anywhere inside tools/system OR first 3 message chunks
        max_shifted_div_idx = max(2, header_chunk_count + 2)

        if is_warm and req_chunk_list:
            self.warm_requests += 1
            # Include all truncated/omitted tail bytes in denominator so truncation NEVER inflates reuse %!
            self.warm_bytes += req_total_bytes
            if ts is not None:
                self.warm_ttl_eligible_bytes += req_total_bytes

            rolling = b"ROOT\x00\x00\x00\x00"
            same_model_prefix_broken = False
            any_model_prefix_broken = False
            prev_req_prefix_broken = (self.prev_req_model != model)
            div_idx: int | None = None
            matched_same_model_chunks = 0
            hit_cross_model_switch = False

            # Track contiguous shifted static runs after prefix divergence in header/early messages
            req_shifted_bytes = 0
            req_shifted_ttl_bytes = 0
            req_switch_bytes = 0
            req_switch_ttl_bytes = 0

            run_bytes = 0
            run_ttl_bytes = 0
            run_chunks = 0
            prev_ch_hash: bytes | None = None

            def _flush_shifted_run() -> None:
                nonlocal req_shifted_bytes, req_shifted_ttl_bytes, run_bytes, run_ttl_bytes, run_chunks
                if div_idx is not None and div_idx <= max_shifted_div_idx and run_chunks >= 2:
                    if run_bytes >= MIN_SHIFTED_RUN_BYTES:
                        req_shifted_bytes += run_bytes
                    if run_ttl_bytes >= MIN_SHIFTED_RUN_BYTES:
                        req_shifted_ttl_bytes += run_ttl_bytes
                run_bytes = 0
                run_ttl_bytes = 0
                run_chunks = 0

            for idx, (ch_hash, clen) in enumerate(req_chunk_list):
                # 1. Unordered bag-of-chunks overlap (same workflow)
                ch_key = b"C" + ch_hash
                seen_ch, prev_ch_ts = self.budget.get_chunk_ts(wf_uid, ch_key)
                if seen_ch:
                    self.warm_unordered_chunk_bytes += clen
                    if self._causal_within_ttl(ts, prev_ch_ts):
                        self.warm_unordered_chunk_ttl_bytes += clen

                # 2. Prefix chain (payload-agnostic key -> per-model timestamp dict)
                rolling = _chain_fp8(rolling, ch_hash)
                curr_req_prefixes.add(rolling)
                prefix_models = self.budget.get_prefix_models(wf_uid, rolling)

                if not same_model_prefix_broken and prefix_models is not None and model in prefix_models:
                    self.warm_exact_prefix_bytes += clen
                    if self._causal_within_ttl(ts, prefix_models[model]):
                        self.warm_ttl_bytes += clen
                    if not prev_req_prefix_broken and rolling in self.prev_req_prefixes:
                        self.warm_prev_req_prefix_bytes += clen
                    else:
                        prev_req_prefix_broken = True
                    matched_same_model_chunks += 1
                else:
                    if not same_model_prefix_broken:
                        same_model_prefix_broken = True
                        prev_req_prefix_broken = True
                        div_idx = idx
                        if not any_model_prefix_broken and prefix_models is not None and len(prefix_models) > 0:
                            hit_cross_model_switch = True
                            self.div_hist["model_switch"] += 1
                        elif idx == 0:
                            self.div_hist["at_chunk_0"] += 1
                        elif idx <= 2:
                            self.div_hist["at_chunk_1_2"] += 1
                        else:
                            self.div_hist["at_chunk_3_plus"] += 1

                    # Track cross-model exact prefix bust (same payload prefix, different model!)
                    if not any_model_prefix_broken and prefix_models is not None and len(prefix_models) > 0:
                        req_switch_bytes += clen
                        if any(
                            self._causal_within_ttl(ts, other_ts)
                            for other_m, other_ts in prefix_models.items()
                            if other_m != model
                        ):
                            req_switch_ttl_bytes += clen
                    else:
                        any_model_prefix_broken = True

                    # Track contiguous shifted static block STRICTLY AFTER div_idx (idx > div_idx prevents double-counting chunk[div_idx - 1]!)
                    if (
                        not hit_cross_model_switch
                        and div_idx is not None
                        and div_idx <= max_shifted_div_idx
                        and idx > div_idx
                        and prev_ch_hash is not None
                    ):
                        bi_key = b"B" + _chain_fp8(model_tag, _chain_fp8(prev_ch_hash, ch_hash))
                        seen_bi, prev_bi_ts = self.budget.get_chunk_ts(wf_uid, bi_key)
                        if seen_bi:
                            if run_chunks == 0:
                                prev_len = req_chunk_list[idx - 1][1]
                                run_bytes = prev_len + clen
                                run_chunks = 2
                                if self._causal_within_ttl(ts, prev_bi_ts):
                                    run_ttl_bytes = prev_len + clen
                            else:
                                run_bytes += clen
                                run_chunks += 1
                                if self._causal_within_ttl(ts, prev_bi_ts):
                                    run_ttl_bytes += clen
                        else:
                            _flush_shifted_run()

                if self.budget.put_prefix(wf_uid, rolling, model, ts):
                    self.hash_caps_hit = True
                prev_ch_hash = ch_hash

            _flush_shifted_run()

            if not same_model_prefix_broken and matched_same_model_chunks == len(req_chunk_list):
                self.div_hist["full_match"] += 1

            self.warm_cross_model_bust_bytes += req_switch_bytes
            self.warm_cross_model_bust_ttl_bytes += req_switch_ttl_bytes
            self.warm_shifted_prefix_bytes += req_shifted_bytes
            self.warm_shifted_prefix_ttl_bytes += req_shifted_ttl_bytes

            # Illustrative structural opportunity upper bound (requires timestamp + provider min cache token threshold)
            min_cache_tok = self._min_cache_tokens_for_model(model)
            if (
                ts is not None
                and r_in_save_per_tok > 0.0
                and total_in >= min_cache_tok
                and item["uncached_in"] > 0
                and req_total_bytes > 0
            ):
                shifted_frac = min(1.0, req_shifted_ttl_bytes / req_total_bytes)
                switch_frac = min(1.0, req_switch_ttl_bytes / req_total_bytes)
                self.est_shifted_opportunity_usd += item["uncached_in"] * shifted_frac * r_in_save_per_tok
                self.est_switch_opportunity_usd += item["uncached_in"] * switch_frac * r_in_save_per_tok
        else:
            rolling = b"ROOT\x00\x00\x00\x00"
            for ch_hash, _ in req_chunk_list:
                rolling = _chain_fp8(rolling, ch_hash)
                curr_req_prefixes.add(rolling)
                if self.budget.put_prefix(wf_uid, rolling, model, ts):
                    self.hash_caps_hit = True

        # Update chunk & same-model bigram LRU tables AFTER evaluating current request
        prev_ch_hash = None
        for ch_hash, _ in req_chunk_list:
            if self.budget.put_chunk(wf_uid, b"C" + ch_hash, ts):
                self.hash_caps_hit = True
            if prev_ch_hash is not None:
                bi_key = b"B" + _chain_fp8(model_tag, _chain_fp8(prev_ch_hash, ch_hash))
                if self.budget.put_chunk(wf_uid, bi_key, ts):
                    self.hash_caps_hit = True
            prev_ch_hash = ch_hash

        self.prev_req_model = model
        self.prev_req_ts = ts
        self.prev_req_prefixes = curr_req_prefixes


def _expand_inputs(paths: list[Path]) -> list[Path]:
    exts = (".jsonl", ".jsonl.gz", ".ndjson", ".ndjson.gz", ".json", ".json.gz", ".log", ".log.gz")
    out: list[Path] = []
    for p in paths:
        if str(p) == "-":
            out.append(p)
            continue
        if not p.exists():
            raise FileNotFoundError(f"Input path does not exist: {p}")
        if p.is_dir():
            matched = [
                child for child in sorted(p.rglob("*"))
                if child.is_file() and any(child.name.endswith(ext) for ext in exts)
            ]
            if not matched:
                raise FileNotFoundError(f"No matching {exts} files found under directory: {p}")
            out.extend(matched)
        else:
            st_mode = p.stat().st_mode
            if stat.S_ISREG(st_mode) or stat.S_ISFIFO(st_mode):
                out.append(p)
            else:
                raise ValueError(f"Unsupported input file type: {p}")
    return out


def _unwrap_top_dict(obj: dict[str, Any]) -> Iterator[tuple[dict[str, Any] | None, bool]]:
    """Unwrap API wrapper objects like {'data': [...]} when top-level dict has no LLM fields."""
    llm_keys = ("messages", "input", "usage", "usageMetadata", "usageDetails", "model", "modelId", "jsonPayload", "contents", "request", "response")
    if not any(k in obj for k in llm_keys):
        for k in _WRAPPER_LIST_KEYS:
            val = obj.get(k)
            if isinstance(val, list):
                for elem in val:
                    if isinstance(elem, dict):
                        yield elem, False
                    else:
                        yield None, True
                return
        if len(obj) == 1:
            only_val = next(iter(obj.values()))
            if isinstance(only_val, list):
                for elem in only_val:
                    if isinstance(elem, dict):
                        yield elem, False
                    else:
                        yield None, True
                return
    yield obj, False


def _stream_json_array(fh: Any, initial_buf: str) -> Iterator[tuple[dict[str, Any] | None, bool]]:
    """Bounded-RAM streaming parser for top-level JSON arrays via raw_decode."""
    decoder = json.JSONDecoder()
    buf = initial_buf
    idx = buf.find("[") + 1
    eof = False

    while True:
        while True:
            while idx < len(buf) and buf[idx] in " \t\r\n,":
                idx += 1
            if idx < len(buf):
                break
            if eof:
                return
            chunk = fh.read(STREAM_CHUNK_CHARS)
            if not chunk:
                eof = True
                return
            buf = buf[idx:] + chunk
            idx = 0

        if buf[idx] == "]":
            return

        while True:
            try:
                obj, next_idx = decoder.raw_decode(buf, idx)
                if isinstance(obj, dict):
                    yield obj, False
                else:
                    yield None, True
                idx = next_idx
                if idx > STREAM_CHUNK_CHARS:
                    buf = buf[idx:]
                    idx = 0
                break
            except json.JSONDecodeError:
                if eof or (len(buf) - idx >= MAX_RECORD_CHARS):
                    yield None, True
                    return
                pending = len(buf) - idx
                read_n = min(max(1, MAX_RECORD_CHARS - pending), max(STREAM_CHUNK_CHARS, pending))
                chunk = fh.read(read_n)
                if not chunk:
                    eof = True
                else:
                    buf = buf[idx:] + chunk
                    idx = 0


def _stream_json_objects(fh: Any, initial_buf: str) -> Iterator[tuple[dict[str, Any] | None, bool]]:
    """Bounded-RAM streaming parser for single pretty-printed JSON objects, wrappers, or Firehose {...}{...}.
    Resynchronizes to the next newline-delimited object on corruption instead of dropping the rest of the file.
    """
    decoder = json.JSONDecoder()
    buf = initial_buf
    idx = 0
    eof = False

    while True:
        while True:
            while idx < len(buf) and buf[idx] in " \t\r\n":
                idx += 1
            if idx < len(buf):
                break
            if eof:
                return
            chunk = fh.read(STREAM_CHUNK_CHARS)
            if not chunk:
                eof = True
                return
            buf = buf[idx:] + chunk
            idx = 0

        while True:
            try:
                obj, next_idx = decoder.raw_decode(buf, idx)
                if isinstance(obj, dict):
                    yield from _unwrap_top_dict(obj)
                elif isinstance(obj, list):
                    for elem in obj:
                        yield (elem, False) if isinstance(elem, dict) else (None, True)
                else:
                    yield None, True
                idx = next_idx
                if idx > STREAM_CHUNK_CHARS:
                    buf = buf[idx:]
                    idx = 0
                break
            except json.JSONDecodeError:
                # If a corrupted JSONL line sits in buf before a fresh '\n{', skip only the bad line!
                next_nl = buf.find("\n{", idx + 1)
                if next_nl != -1 and (eof or len(buf) - idx >= STREAM_CHUNK_CHARS):
                    # Verify that the fragment before next_nl is truly invalid (not a pretty-printed multi-line object)
                    frag = buf[idx:next_nl].strip()
                    if frag.startswith("{") and not frag.endswith(",") and not frag.endswith(":"):
                        yield None, True
                        idx = next_nl + 1
                        if idx > STREAM_CHUNK_CHARS:
                            buf = buf[idx:]
                            idx = 0
                        break
                if eof or (len(buf) - idx >= MAX_RECORD_CHARS):
                    yield None, True
                    if eof:
                        return
                    # Skip corrupted chunk to next newline and continue streaming
                    nl = buf.find("\n", idx + 1)
                    if nl != -1:
                        buf = buf[nl + 1 :]
                        idx = 0
                        break
                    buf = ""
                    idx = 0
                    break
                pending = len(buf) - idx
                read_n = min(max(1, MAX_RECORD_CHARS - pending), max(STREAM_CHUNK_CHARS, pending))
                chunk = fh.read(read_n)
                if not chunk:
                    eof = True
                else:
                    buf = buf[idx:] + chunk
                    idx = 0


def _iter_jsonl_chunks(fh: Any, initial_buf: str) -> Iterator[tuple[dict[str, Any] | None, bool]]:
    """Bounded-RAM chunked JSONL reader with MAX_RECORD_CHARS line guard."""
    buf = initial_buf
    discarding = False
    while True:
        while True:
            nl = buf.find("\n")
            if nl < 0:
                break
            line = buf[:nl].strip()
            buf = buf[nl + 1 :]
            if discarding:
                discarding = False
                yield None, True
                continue
            if not line:
                continue
            try:
                obj = json.loads(line)
                yield (obj, False) if isinstance(obj, dict) else (None, True)
            except json.JSONDecodeError:
                yield None, True

        if len(buf) > MAX_RECORD_CHARS:
            buf = ""
            discarding = True
        chunk = fh.read(STREAM_CHUNK_CHARS)
        if not chunk:
            if discarding:
                yield None, True
            else:
                tail = buf.strip()
                if tail:
                    try:
                        obj = json.loads(tail)
                        yield (obj, False) if isinstance(obj, dict) else (None, True)
                    except json.JSONDecodeError:
                        yield None, True
            return
        buf += chunk


def _sniff_and_stream(fh: Any, *, line_oriented_hint: bool = False) -> Iterator[tuple[dict[str, Any] | None, bool]]:
    sniff = ""
    while True:
        chunk = fh.read(STREAM_CHUNK_CHARS)
        if not chunk:
            break
        sniff += chunk
        stripped = sniff.lstrip()
        if stripped:
            if stripped.startswith("["):
                yield from _stream_json_array(fh, sniff)
            elif line_oriented_hint:
                # .jsonl / .ndjson / .log: always use line-tolerant JSONL parser (even if line 1 > 256KB or truncated!)
                yield from _iter_jsonl_chunks(fh, sniff)
            elif stripped.startswith("{"):
                # Fast path: valid single-line JSONL object followed by newline
                nl = stripped.find("\n")
                use_jsonl = False
                if nl > 0:
                    first_line = stripped[:nl].strip()
                    if first_line.endswith("}"):
                        try:
                            first_obj = json.loads(first_line)
                            if isinstance(first_obj, dict):
                                has_llm = any(
                                    k in first_obj
                                    for k in ("messages", "input", "usage", "usageMetadata", "usageDetails", "model", "modelId", "jsonPayload", "contents", "request", "response")
                                )
                                is_wrapper = (not has_llm) and any(isinstance(first_obj.get(k), list) for k in _WRAPPER_LIST_KEYS)
                                use_jsonl = not is_wrapper
                        except json.JSONDecodeError:
                            # If line 1 is corrupted but subsequent lines start with '{', treat as JSONL!
                            use_jsonl = ("\n{" in stripped[nl:])
                    elif "\n{" in stripped[nl:]:
                        use_jsonl = True
                if use_jsonl:
                    yield from _iter_jsonl_chunks(fh, sniff)
                else:
                    yield from _stream_json_objects(fh, sniff)
            else:
                yield from _iter_jsonl_chunks(fh, sniff)
            break
        if len(sniff) > MAX_RECORD_CHARS:
            yield None, True
            break


def _open_auto_text_stream(raw_bin: Any) -> io.TextIOWrapper:
    """Detect gzip magic bytes (\x1f\x8b) and strip optional UTF-8 BOM on any file, FIFO, or stdin stream."""
    buf = io.BufferedReader(raw_bin) if not isinstance(raw_bin, io.BufferedReader) else raw_bin
    magic = buf.peek(2)[:2]
    if magic == b"\x1f\x8b":
        gz = gzip.GzipFile(fileobj=buf, mode="rb")
        return io.TextIOWrapper(gz, encoding="utf-8-sig", errors="replace")
    return io.TextIOWrapper(buf, encoding="utf-8-sig", errors="replace")


def iter_records(paths: list[Path]) -> Iterator[tuple[dict[str, Any] | None, bool]]:
    """Bounded-RAM streaming reader supporting files, directories, FIFOs, and gzipped/plain stdin ('-')."""
    for p in _expand_inputs(paths):
        if str(p) == "-":
            text_fh = _open_auto_text_stream(sys.stdin.buffer)
            try:
                yield from _sniff_and_stream(text_fh)
            finally:
                text_fh.detach()
            continue
        is_line_hint = any(p.name.lower().endswith(ext) for ext in _LINE_ORIENTED_EXTS)
        with open(p, "rb") as raw_fh:
            text_fh = _open_auto_text_stream(raw_fh)
            try:
                yield from _sniff_and_stream(text_fh, line_oriented_hint=is_line_hint)
            finally:
                try:
                    text_fh.close()
                except OSError:
                    pass


def analyze_stream(
    record_iter: Iterator[tuple[dict[str, Any] | None, bool]],
    *,
    sample_days_override: float | None = None,
    unsafe_plaintext_workflows: bool = False,
    allow_heuristic_ttl: bool = False,
    include_error_payloads: bool = False,
    ttl_seconds: float = KV_CACHE_TTL_SEC,
    max_inspect_bytes: int = MAX_INSPECT_BYTES,
    reorder_buffer_size: int = DEFAULT_REORDER_BUFFER,
    max_workflows: int = MAX_WORKFLOWS,
    max_global_prefixes: int = MAX_GLOBAL_PREFIXES,
    max_global_chunks: int = MAX_GLOBAL_CHUNKS,
    custom_pricing: tuple[tuple[re.Pattern[str], float, float, float, str], ...] = (),
    pricing_file_label: str | None = None,
    legend_out: dict[str, str] | None = None,
    progress_cb: Any = None,
) -> dict[str, Any]:
    if sample_days_override is not None and (not math.isfinite(sample_days_override) or sample_days_override <= 0.0):
        raise ValueError("--sample-days must be a positive finite number")
    salt = secrets.token_bytes(16)
    hash_budget = GlobalHashBudget(max_prefixes=max_global_prefixes, max_chunks=max_global_chunks)
    fmt_counts: Counter[str] = Counter()
    malformed_reasons: Counter[str] = Counter()
    stats_by_wf: dict[str, WorkflowStats] = {}
    overflow_wf_key = "__other_high_cardinality__"
    overflow_merged = 0
    next_wf_uid = 1

    parsed_count = 0
    malformed_skipped = 0
    non_gen_skipped = 0
    records_without_ts = 0
    min_ts: float | None = None
    max_ts: float | None = None

    raw_prev_ts: float | None = None
    raw_asc_pairs = 0
    raw_desc_pairs = 0

    ingest_prev_ts: float | None = None
    ingest_asc_pairs = 0
    ingest_desc_pairs = 0

    def _consume_item(item: dict[str, Any]) -> None:
        nonlocal overflow_merged, next_wf_uid, ingest_prev_ts, ingest_asc_pairs, ingest_desc_pairs
        ts_val = item["ts"]
        if ts_val is not None:
            if ingest_prev_ts is not None:
                if ts_val > ingest_prev_ts:
                    ingest_asc_pairs += 1
                elif ts_val < ingest_prev_ts:
                    ingest_desc_pairs += 1
            ingest_prev_ts = ts_val

        wf_raw = item["wf_raw"]
        st = stats_by_wf.get(wf_raw)
        if st is None:
            if len(stats_by_wf) >= max_workflows:
                overflow_merged += 1
                st = stats_by_wf.get(overflow_wf_key)
                if st is None:
                    st = WorkflowStats(
                        next_wf_uid,
                        hash_budget,
                        explicit_wf=False,
                        is_overflow_bucket=True,
                        include_error_payloads=include_error_payloads,
                        ttl_sec=ttl_seconds,
                        max_inspect_bytes=max_inspect_bytes,
                        custom_pricing=custom_pricing,
                    )
                    next_wf_uid += 1
                    stats_by_wf[overflow_wf_key] = st
            else:
                st = WorkflowStats(
                    next_wf_uid,
                    hash_budget,
                    explicit_wf=item["explicit_wf"],
                    include_error_payloads=include_error_payloads,
                    ttl_sec=ttl_seconds,
                    max_inspect_bytes=max_inspect_bytes,
                    custom_pricing=custom_pricing,
                )
                next_wf_uid += 1
                stats_by_wf[wf_raw] = st
        elif item["explicit_wf"]:
            st.explicit_wf = True
        st.ingest(item)

    # Bounded min-heap reorder window restores ascending causal order for reverse/slightly unordered streams
    heap: list[tuple[float, int, dict[str, Any]]] = []
    seq = 0
    buf_cap = max(0, reorder_buffer_size)

    for rec, is_malformed in record_iter:
        if is_malformed or rec is None:
            malformed_skipped += 1
            malformed_reasons["json_parse_or_type"] += 1
            continue
        try:
            item = _detect_and_parse(rec, salt)
        except (AttributeError, TypeError, ValueError, OverflowError) as exc:
            malformed_skipped += 1
            malformed_reasons[f"record_error:{type(exc).__name__}"] += 1
            continue
        if item is None:
            non_gen_skipped += 1
            continue
        parsed_count += 1
        fmt_counts[item["fmt"]] += 1
        if progress_cb is not None and parsed_count % 25_000 == 0:
            progress_cb(parsed_count)

        ts_val = item["ts"]
        if ts_val is not None:
            min_ts = ts_val if min_ts is None else min(min_ts, ts_val)
            max_ts = ts_val if max_ts is None else max(max_ts, ts_val)
            if raw_prev_ts is not None:
                if ts_val > raw_prev_ts:
                    raw_asc_pairs += 1
                elif ts_val < raw_prev_ts:
                    raw_desc_pairs += 1
            raw_prev_ts = ts_val

            if buf_cap > 0:
                heapq.heappush(heap, (ts_val, seq, item))
                seq += 1
                if len(heap) > buf_cap:
                    _, _, oldest = heapq.heappop(heap)
                    _consume_item(oldest)
            else:
                _consume_item(item)
        else:
            records_without_ts += 1
            _consume_item(item)

    while heap:
        _, _, oldest = heapq.heappop(heap)
        _consume_item(oldest)

    raw_total_pairs = raw_asc_pairs + raw_desc_pairs
    if raw_total_pairs == 0:
        ts_ordering = "none"
        out_of_order_pct = 0.0
    elif raw_desc_pairs == 0:
        ts_ordering = "ascending"
        out_of_order_pct = 0.0
    elif raw_asc_pairs == 0:
        ts_ordering = "descending"
        out_of_order_pct = 100.0
    else:
        ts_ordering = "mixed_out_of_order"
        out_of_order_pct = round(raw_desc_pairs / raw_total_pairs * 100.0, 1)

    # Per-workflow ordering safety prevents unrelated parallel files from nuking healthy workflows!
    out_of_order_workflows = sum(1 for st in stats_by_wf.values() if not st.ordering_safe)
    all_workflows_ordering_safe = (out_of_order_workflows == 0)
    reordered_into_causal_order = (raw_desc_pairs > 0 and all_workflows_ordering_safe)

    observed_days: float | None = None
    if min_ts is not None and max_ts is not None and max_ts > min_ts:
        observed_days = (max_ts - min_ts) / 86400.0

    if sample_days_override is not None:
        window_days: float | None = sample_days_override
        window_source = "cli_override"
        extrap_conf = "cli_override"
        scale_to_month: float | None = 30.0 / window_days
    elif observed_days is not None and observed_days >= 1.0:
        window_days = observed_days
        window_source = "timestamps"
        extrap_conf = "high_ge_7d" if observed_days >= 7.0 else "medium_1d_to_7d"
        scale_to_month = 30.0 / window_days
    elif observed_days is not None:
        window_days = observed_days
        window_source = "suppressed_lt_24h"
        extrap_conf = "suppressed_lt_24h"
        scale_to_month = None
    else:
        window_days = None
        window_source = "no_timestamps"
        extrap_conf = "none"
        scale_to_month = None

    # Sort output by spend/requests descending (never plaintext lexical order!)
    ranked_items: list[tuple[str, WorkflowStats]] = []
    for wf_raw, st in stats_by_wf.items():
        if wf_raw == overflow_wf_key:
            wf_key = "wf_other_high_cardinality"
        elif unsafe_plaintext_workflows:
            wf_key = wf_raw
        else:
            wf_key = _hmac_id(salt, "wf", wf_raw)
            if legend_out is not None:
                legend_out[wf_key] = wf_raw
        ranked_items.append((wf_key, st))
    ranked_items.sort(key=lambda kv: (-kv[1].sample_spend_usd, -kv[1].requests, kv[0]))

    workflows_out: dict[str, Any] = {}
    total_sample_spend = 0.0
    total_shifted_opp_usd = 0.0
    total_switch_opp_usd = 0.0
    any_opp_eligible = False
    grand_tokens = 0
    grand_unpriced_tokens = 0

    for wf_key, st in ranked_items:
        reported_cache_pct: float | None = (
            round(min(100.0, (st.sum_cached / st.sum_in * 100.0)), 1)
            if (st.cache_field_seen and st.sum_in > 0)
            else None
        )
        wf_conf = (
            "overflow_bucket"
            if st.is_overflow_bucket
            else ("explicit_id" if st.explicit_wf else "low_heuristic_cluster")
        )
        wf_ord_safe = st.ordering_safe
        ttl_allowed = wf_ord_safe and (not st.is_overflow_bucket) and (st.explicit_wf or allow_heuristic_ttl)
        ttl_suppressed_reason: str | None = None
        if st.is_overflow_bucket:
            ttl_suppressed_reason = "workflow_cap_overflow_increase_max_workflows"
        elif not wf_ord_safe:
            ttl_suppressed_reason = (
                "mixed_missing_timestamps"
                if (st.has_timestamped_records and st.missing_ts_records > 0)
                else "workflow_exceeded_reorder_buffer_out_of_order"
            )
        elif not st.explicit_wf and not allow_heuristic_ttl:
            ttl_suppressed_reason = "no_explicit_workflow_id"

        wb = st.warm_bytes
        wtb = st.warm_ttl_eligible_bytes
        has_warm = (st.warm_requests > 0 and wb > 0)

        warm_exact_pct = round(st.warm_exact_prefix_bytes / wb * 100.0, 1) if (wf_ord_safe and has_warm) else None
        warm_prev_req_pct = round(st.warm_prev_req_prefix_bytes / wb * 100.0, 1) if (wf_ord_safe and has_warm) else None
        warm_ttl_pct = round(st.warm_ttl_bytes / wtb * 100.0, 1) if (ttl_allowed and wtb > 0) else None

        warm_switch_pct = round(st.warm_cross_model_bust_bytes / wb * 100.0, 1) if (wf_ord_safe and has_warm) else None
        warm_switch_ttl_pct = round(st.warm_cross_model_bust_ttl_bytes / wtb * 100.0, 1) if (ttl_allowed and wtb > 0) else None

        warm_shifted_pct = round(st.warm_shifted_prefix_bytes / wb * 100.0, 1) if (wf_ord_safe and has_warm) else None
        warm_shifted_ttl_pct = round(st.warm_shifted_prefix_ttl_bytes / wtb * 100.0, 1) if (ttl_allowed and wtb > 0) else None

        warm_unordered_pct = round(st.warm_unordered_chunk_bytes / wb * 100.0, 1) if has_warm else None
        warm_unordered_ttl_pct = round(st.warm_unordered_chunk_ttl_bytes / wtb * 100.0, 1) if (ttl_allowed and wtb > 0) else None

        est_mo = round(st.sample_spend_usd * scale_to_month, 2) if scale_to_month is not None else None
        opp_eligible = ttl_allowed and wtb > 0
        opp_shift = round(st.est_shifted_opportunity_usd, 4) if opp_eligible else None
        opp_switch = round(st.est_switch_opportunity_usd, 4) if opp_eligible else None

        total_sample_spend += st.sample_spend_usd
        grand_tokens += st.total_tokens
        grand_unpriced_tokens += st.unpriced_tokens
        if opp_eligible:
            any_opp_eligible = True
            total_shifted_opp_usd += st.est_shifted_opportunity_usd
            total_switch_opp_usd += st.est_switch_opportunity_usd

        workflows_out[wf_key] = {
            "workflow_confidence": wf_conf,
            "ordering_safe": wf_ord_safe,
            "metrics_confidence": "lower_bound_after_lru_eviction" if st.hash_caps_hit else "exact_within_budget",
            "ttl_suppressed_reason": ttl_suppressed_reason,
            "requests_total": st.requests,
            "requests_valid": st.valid_requests,
            "warm_requests": st.warm_requests,
            "models_seen": sorted(st.models),
            "models_overflow": st.models_overflow,
            "input_tokens_p50_p90_max": [st.in_res.pct(0.5), st.in_res.pct(0.9), st.in_res.true_max],
            "output_tokens_p50_p90_max": [st.out_res.pct(0.5), st.out_res.pct(0.9), st.out_res.true_max],
            "reported_cache_hit_pct": reported_cache_pct,
            "provider_cache_field_seen": st.cache_field_seen,
            "warm_exact_prefix_bytes_pct": warm_exact_pct,
            "warm_prev_req_prefix_bytes_pct": warm_prev_req_pct,
            "warm_exact_prefix_ttl_bytes_pct": warm_ttl_pct,
            "warm_cross_model_prefix_bust_bytes_pct": warm_switch_pct,
            "warm_cross_model_prefix_bust_ttl_bytes_pct": warm_switch_ttl_pct,
            "warm_shifted_prefix_gap_bytes_pct": warm_shifted_pct,
            "warm_shifted_prefix_ttl_gap_bytes_pct": warm_shifted_ttl_pct,
            "warm_unordered_chunk_overlap_bytes_pct": warm_unordered_pct,
            "warm_unordered_chunk_overlap_ttl_bytes_pct": warm_unordered_ttl_pct,
            "prefix_divergence_hist": dict(sorted(st.div_hist.items())),
            "thoughts_tokens_share_pct": round((st.sum_thoughts / st.sum_out * 100.0) if st.sum_out > 0 else 0.0, 1),
            "tiny_output_valid_share_pct": round((st.tiny_out_valid / st.valid_requests * 100.0) if st.valid_requests > 0 else 0.0, 1),
            "high_in_low_out_flagship_requests": st.high_in_low_out_flagship,
            "high_in_low_out_flagship_pct": round((st.high_in_low_out_flagship / st.valid_requests * 100.0) if st.valid_requests > 0 else 0.0, 1),
            "zero_token_errors": st.zero_token_errors,
            "billed_errors": st.billed_errors,
            "unpriced_requests": st.unpriced_requests,
            "unpriced_tokens_pct": round((st.unpriced_tokens / st.total_tokens * 100.0) if st.total_tokens > 0 else 0.0, 1),
            "pricing_sources": sorted(st.pricing_sources),
            "blob_folded_count": st.blob_folded_count,
            "truncated_payload_reqs": st.truncated_payload_reqs,
            "hash_lru_evicted": st.hash_caps_hit,
            "sample_spend_usd": round(st.sample_spend_usd, 4),
            "est_shifted_prefix_opportunity_usd_upper_bound": opp_shift,
            "est_model_switch_opportunity_usd_upper_bound": opp_switch,
            "est_monthly_spend_usd": est_mo,
        }

    total_est_monthly = round(total_sample_spend * scale_to_month, 2) if scale_to_month is not None else None

    return {
        "schema": "inference_waste_probe.v3.2",
        "version": PROBE_VERSION,
        "privacy_guarantee": (
            "UNSAFE_PLAINTEXT_WORKFLOWS_LOCAL_DEBUG_ONLY"
            if unsafe_plaintext_workflows
            else "zero_raw_prompts_ephemeral_hmac_workflows_aggregate_telemetry_only"
        ),
        "measurement_methodology": {
            "reuse_unit": "serialized_utf8_bytes",
            "byte_ratio_used_for_opportunity_upper_bound": True,
            "cache_hit_observed_from_payload_matching": False,
            "provider_reported_cache_field": "reported_cache_hit_pct",
            "ttl_window_seconds": ttl_seconds,
            "ttl_source": "cli_override" if ttl_seconds != KV_CACHE_TTL_SEC else "default_5m_user_assumption",
            "max_inspect_bytes": max_inspect_bytes,
            "truncated_tail_included_in_denominator": True,
            "min_shifted_prefix_run_bytes": MIN_SHIFTED_RUN_BYTES,
            "min_cache_tokens_gate": "1024_default_4096_opus45_haiku45",
            "opportunity_upper_bound_caveat": "Gross cache-read rate delta upper bound using serialized UTF-8 byte overlap; excludes initial cache-write premium, BPE tokenizer variance, and stateful server-side cache APIs.",
            "high_in_low_out_denominator": "requests_valid",
            "pricing_source": pricing_file_label if pricing_file_label else PRICING_VERSION,
            "pricing_caveat": "Built-in anchors are illustrative USD estimates and do not model regional Bedrock/Vertex/Azure tiers or enterprise discounts.",
        },
        "disclosure_manifest": {
            "redacted": [
                "raw_prompts_and_completions",
                "base64_blobs_and_images",
                "aws_gcp_account_and_project_ids",
                "custom_model_and_finetune_org_names",
                "plaintext_workflow_names_unless_unsafe_flag_set",
            ],
            "included_aggregates": [
                "whitelisted_foundation_model_names",
                "per_workflow_request_and_error_counts",
                "token_quantiles_payload_byte_reuse_and_illustrative_usd",
            ],
        },
        "workflow_naming": "unsafe_plaintext" if unsafe_plaintext_workflows else "ephemeral_hmac_sha256",
        "records_parsed": parsed_count,
        "records_without_timestamp": records_without_ts,
        "malformed_lines_skipped": malformed_skipped,
        "malformed_reasons": dict(sorted(malformed_reasons.items())),
        "non_generation_skipped": non_gen_skipped,
        "workflow_overflow_merged": overflow_merged,
        "global_hash_caps": {
            "eviction_policy": "lru",
            "prefixes_used": hash_budget.prefixes_used,
            "prefixes_max": hash_budget.max_prefixes,
            "prefixes_evicted": hash_budget.prefixes_evicted,
            "chunks_used": hash_budget.chunks_used,
            "chunks_max": hash_budget.max_chunks,
            "chunks_evicted": hash_budget.chunks_evicted,
        },
        "formats_detected": dict(sorted(fmt_counts.items())),
        "timestamp_ordering": ts_ordering,
        "out_of_order_ratio_pct": out_of_order_pct,
        "reorder_buffer_size": buf_cap,
        "reordered_into_causal_order": reordered_into_causal_order,
        "ordering_safe": all_workflows_ordering_safe,
        "out_of_order_workflows": out_of_order_workflows,
        "window_source": window_source,
        "monthly_extrapolation_confidence": extrap_conf,
        "observed_window_days": round(observed_days, 3) if observed_days is not None else None,
        "sample_window_days": round(window_days, 3) if window_days is not None else None,
        "total_unpriced_tokens_pct": round((grand_unpriced_tokens / grand_tokens * 100.0) if grand_tokens > 0 else 0.0, 1),
        "sample_total_spend_usd": round(total_sample_spend, 4),
        "est_shifted_prefix_opportunity_usd_upper_bound": round(total_shifted_opp_usd, 4) if any_opp_eligible else None,
        "est_model_switch_opportunity_usd_upper_bound": round(total_switch_opp_usd, 4) if any_opp_eligible else None,
        "est_total_monthly_spend_usd": total_est_monthly,
        "workflows": workflows_out,
    }


def _atomic_write_text(path: Path, text: str, mode: int | None = None) -> None:
    """Atomically write text via same-directory temp file; refuses symlink targets."""
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink output path: {path}")
    parent = path.parent if str(path.parent) else Path(".")
    parent.mkdir(parents=True, exist_ok=True)
    tmp_path = parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    file_mode = 0o644 if mode is None else mode
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp_path), flags, file_mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
        if mode is not None:
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def format_stderr_summary(report: dict[str, Any], *, unsafe_plaintext: bool, has_legend: bool) -> str:
    """Render a compact human-readable FinOps diagnostic summary for stderr."""
    lines: list[str] = []
    lines.append(
        f"[inference-waste-probe v{report['version']}] "
        f"parsed={report['records_parsed']} non_gen_skipped={report['non_generation_skipped']} "
        f"malformed={report['malformed_lines_skipped']} "
        f"ordering={report['timestamp_ordering']} (all_wf_causal_safe={report['ordering_safe']})"
    )
    caps = report["global_hash_caps"]
    if caps["prefixes_evicted"] > 0 or caps["chunks_evicted"] > 0:
        lines.append(
            f"  LRU evictions: prefixes={caps['prefixes_evicted']} chunks={caps['chunks_evicted']} "
            f"(affected workflows report lower-bound metrics; raise --max-prefixes / --max-chunks)"
        )
    if report.get("out_of_order_workflows", 0) > 0:
        lines.append(
            f"  WARNING: {report['out_of_order_workflows']} workflow(s) remained out-of-order after bounded reorder buffer; "
            f"only those workflow(s) had prefix/TTL metrics suppressed to null."
        )
    win = f"{report['observed_window_days']}d" if report["observed_window_days"] is not None else "no_ts"
    mo = f"${report['est_total_monthly_spend_usd']:.2f}/mo" if report["est_total_monthly_spend_usd"] is not None else "suppressed (<24h)"
    lines.append(
        f"  Window={win} | Illustrative Spend=${report['sample_total_spend_usd']:.4f} (est {mo}) | "
        f"Unpriced tokens={report['total_unpriced_tokens_pct']}%"
    )
    rec_sh = report.get("est_shifted_prefix_opportunity_usd_upper_bound")
    rec_sw = report.get("est_model_switch_opportunity_usd_upper_bound")
    if rec_sh is not None and rec_sw is not None and (rec_sh > 0 or rec_sw > 0):
        lines.append(
            f"  Illustrative Structural Opportunity Upper Bound (gross cache-read delta, excludes cache-write premium): "
            f"shifted_prefix=${rec_sh:.4f} | model_switch=${rec_sw:.4f}"
        )

    wfs = list(report["workflows"].items())[:5]
    if wfs:
        lines.append("  Top workflows (payload reuse unit = serialized UTF-8 bytes; cache_hit_observed=false):")
        for wf_key, w in wfs:
            rep_c = w["reported_cache_hit_pct"]
            exact = w["warm_exact_prefix_ttl_bytes_pct"]
            shifted = w["warm_shifted_prefix_ttl_gap_bytes_pct"]
            sw = w["warm_cross_model_prefix_bust_ttl_bytes_pct"]
            rep_s = f"{rep_c:.1f}%" if rep_c is not None else "n/a"
            exact_s = f"{exact:.1f}%" if exact is not None else "n/a"
            shift_s = f"{shifted:.1f}%" if shifted is not None else "n/a"
            sw_s = f"{sw:.1f}%" if sw is not None else "n/a"
            lines.append(
                f"    - {wf_key} [{w['workflow_confidence']}]: req={w['requests_total']} "
                f"spend=${w['sample_spend_usd']:.4f} rep_cache={rep_s} "
                f"ttl_exact={exact_s} shifted_gap={shift_s} switch_bust={sw_s}"
            )
            if shifted is not None and shifted >= 20.0:
                lines.append("      [FIX] Volatile fields break prefix early -> move request_id/timestamps after static system+tools.")
            elif sw is not None and sw >= 15.0:
                lines.append("      [FIX] Same payload prefix busts KV cache across models -> pin model per session or route before large context.")
            elif (
                w["warm_exact_prefix_bytes_pct"] is not None
                and exact is not None
                and w["warm_exact_prefix_bytes_pct"] - exact >= 25.0
            ):
                lines.append("      [FIX] Prefix repeats after TTL expiry -> batch concurrency or enable longer provider cache TTL.")
            elif w["ttl_suppressed_reason"]:
                lines.append(f"      [NOTE] TTL metrics suppressed ({w['ttl_suppressed_reason']}).")
    if not unsafe_plaintext and not has_legend:
        lines.append(
            "  Tip: workflow IDs are HMAC-hashed for safe sharing. "
            "Pass --local-legend-out legend.json (0600) or --unsafe-plaintext-workflows for local debugging."
        )
    return "\n".join(lines)


def run_self_test() -> int:
    import tempfile

    sentinel = "SECRET_CUSTOMER_PII_DO_NOT_LEAK_99182"
    static_block = "\n".join(
        f"Policy Rule #{k}: Enforce deterministic schema validation for enterprise field_{k}_attr "
        f"with fallback code E{100 + k} and strict PII redaction guard {sentinel}."
        for k in range(24)
    )
    recs: list[dict[str, Any]] = []
    base_ts = int(datetime(2026, 12, 10, 0, 0, 0, tzinfo=timezone.utc).timestamp())

    # 1. Variable-length broken prefix + LiteLLM+Claude (prompt_tokens coexists with cache_creation_input_tokens!)
    for i, idx in enumerate([1, 10, 100, 1000, 10000, 100000]):
        recs.append({
            "timestamp": base_ts + i * 86400,
            "model": "claude-3-5-sonnet-20241022",
            "metadata": {"workflow": "wf_varlen_litellm_claude"},
            "messages": [
                {"role": "system", "content": f"req_id={idx} tenant=acme_{idx} | " + static_block},
                {"role": "user", "content": f"item {idx} {sentinel}"},
            ],
            "usage": {
                "prompt_tokens": 10500,
                "completion_tokens": 180,
                "cache_read_input_tokens": 10000,
                "cache_creation_input_tokens": 0,
            },
        })

    # 2. TTL-5m vs TTL-20m + reasoning_tokens + Opus 4.5 ($5/$25) + o1-pro ($150/$600)
    for i in range(2):
        recs.append({
            "timestamp": base_ts + i * 60,  # 60s gap => within 5m TTL
            "model": "claude-opus-4-5-20251101",
            "metadata": {"workflow": "wf_ttl_hit_5m"},
            "messages": [{"role": "system", "content": static_block[:800]}, {"role": "user", "content": "same"}],
            "usage": {"input_tokens": 1000, "output_tokens": 100},
        })
    for i in range(2):
        recs.append({
            "timestamp": base_ts + i * 1200,  # 20m gap => misses 5m TTL!
            "model": "o1-pro",
            "metadata": {"workflow": "wf_ttl_miss_20m"},
            "messages": [{"role": "system", "content": static_block[:800]}, {"role": "user", "content": "same"}],
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 200,
                "completion_tokens_details": {"reasoning_tokens": 150},
            },
        })

    # 3. Fold BEFORE truncate: two 90KB Base64 images with identical first 70KB, different tail
    img_head = "data:image/png;base64," + ("A" * 70_000)
    for i in range(2):
        img = img_head + (("B" if i == 0 else "C") * 20_000)
        recs.append({
            "timestamp": base_ts + i * 60,
            "model": "gpt-4o",
            "metadata": {"workflow": "wf_multimodal_fold"},
            "messages": [
                {"role": "user", "content": img},
                {"role": "user", "content": "Follow-up instruction after large screenshot " + static_block[:600]},
            ],
            "usage": {"prompt_tokens": 2000, "completion_tokens": 80},
        })

    # 4. Bedrock GovCloud ARN + ConverseStream + unattributed cluster (no explicit workflow => TTL suppressed!)
    for i in range(4):
        unique_pdf = f"CONTRACT_{i}_{sentinel}_ " + " ".join(
            f"Section {j}: counterparty_{hashlib.sha256(f'u:{i}:{j}'.encode()).hexdigest()[:12]} "
            f"commits amount ${1000 + i * 100 + j} under clause {i}.{j}."
            for j in range(30)
        )
        recs.append({
            "timestamp": base_ts + i * 7200,
            "operation": "ConverseStream",
            "modelId": "arn:aws-us-gov:bedrock:us-gov-west-1:123456789012:application-inference-profile/xyz999",
            "input": {
                "inputTokenCount": 2400,
                "inputBodyJson": {"system": [{"text": "Extract party names cleanly."}], "messages": [{"role": "user", "content": [{"text": unique_pdf}]}]},
            },
            "output": {"outputTokenCount": 260, "outputBodyJson": {"usage": {"cacheCreationInputTokens": 400}}},
        })

    # 5. GCP Cloud Logging jsonPayload with 9-digit RFC3339Nano timestamp (Python 3.9/3.10 regression!)
    recs.append({
        "receiveTimestamp": "2026-12-10T00:00:00.123456789Z",
        "labels": {"workflow": "wf_vertex_outer_label"},
        "resource": {"labels": {"model_id": "gemini-2.0-flash"}},
        "jsonPayload": {
            "request": {
                "model": "projects/my-secret-corp-prod/locations/us-central1/endpoints/98765",
                "systemInstruction": {"parts": [{"text": f"Classify PASS/FAIL {sentinel}"}]},
                "contents": [{"role": "user", "parts": [{"text": "payload " + ("x" * 600)}]}],
            },
            "response": {"usageMetadata": {"promptTokenCount": 2200, "candidatesTokenCount": 12, "thoughtsTokenCount": 40}},
        },
    })

    # 6. Langfuse Trace record (skip) + Langfuse v3 input_cache_read + no_error + whitelist checks
    recs.append({"traceId": "trace_only", "name": "chat_acme_john", "input": sentinel})
    recs.append({
        "observationType": "GENERATION",
        "name": "chatCompletion",
        "metadata": {"workflow": "wf_langfuse_clean"},
        "model": "openai/ft:gpt-4o:acme-secret-org:custom:123",
        "traceId": "t1",
        "input": [{"role": "user", "content": "x"}],
        "usageDetails": {"input": 500, "input_cache_read": 400, "output": 50},
        "statusMessage": "no_error",
    })
    recs.append({
        "timestamp": str(base_ts + 100.5),  # string float epoch regression!
        "model": "accounts/acme-corp-prod/models/llama-3.3-70b-instruct",
        "metadata": {"workflow": "wf_fireworks"},
        "messages": [{"role": "user", "content": "hi"}],
        "usage": {"prompt_tokens": 500, "completion_tokens": 50},
    })
    recs.append({
        "timestamp": base_ts + 200,
        "model": "acme-hipaa-fraud-prod",
        "metadata": {"workflow": "wf_azure_custom"},
        "messages": [{"role": "user", "content": "hi"}],
        "usage": {"prompt_tokens": 500, "completion_tokens": 50},
    })

    # 7. OpenAI /v1/responses API with OTEL traceId (both completed AND failed MUST NOT be hijacked by Langfuse!)
    recs.append({
        "timestamp": base_ts + 300,
        "traceId": "otel_trace_99",
        "model": "gpt-5.1-mini",
        "metadata": {"workflow": "wf_openai_responses"},
        "instructions": "Classify response.",
        "input": [{"role": "user", "content": "hello"}],
        "usage": {"input_tokens": 10500, "output_tokens": 100, "input_tokens_details": {"cached_tokens": 10000}},
        "status": "completed",
    })
    recs.append({
        "timestamp": base_ts + 305,
        "traceId": "otel_trace_100",
        "model": "gpt-5.1-mini",
        "metadata": {"workflow": "wf_openai_responses"},
        "input": [{"role": "user", "content": "broken"}],
        "usage": {"input_tokens": 0, "output_tokens": 0},
        "status": "failed",
    })

    # 8. Bedrock 100% cache hit (real streaming outputBodyJson list!) + gpt-5-pro + non-LLM healthchecks (must skip!) + malformed usage
    recs.append({
        "timestamp": base_ts + 400,
        "operation": "ConverseStream",
        "workflow": "wf_bedrock_zero_uncached",
        "modelId": "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0",
        "input": {"inputTokenCount": 5000, "inputBodyJson": {"system": [{"text": "sys"}], "messages": [{"role": "user", "content": [{"text": "u"}]}]}},
        "output": {
            "outputTokenCount": 50,
            "outputBodyJson": [
                {"contentBlockDelta": {"delta": {"text": "ok"}}},
                {"metadata": {"usage": {"inputTokens": 0, "outputTokens": 50, "cacheReadInputTokens": 5000}}},
            ],
        },
    })
    recs.append({
        "timestamp": base_ts + 500,
        "model": "gpt-5-pro",
        "metadata": {"workflow": "wf_gpt5_pro"},
        "messages": [{"role": "user", "content": "x"}],
        "usage": {"prompt_tokens": 1000, "completion_tokens": 1000},
    })
    # Non-LLM ordinary logs (including one with bare 'model' field -> MUST skip!)
    recs.append({"timestamp": base_ts + 510, "service": "billing-api", "level": "INFO", "msg": "healthcheck ok"})
    recs.append({"timestamp": base_ts + 515, "model": "gpt-4o", "route": "primary", "status": "healthy"})
    # Malformed usage type (list instead of dict: must NOT crash with AttributeError!)
    recs.append({
        "timestamp": base_ts + 520,
        "model": "gpt-4o",
        "metadata": {"workflow": "wf_dirty_usage"},
        "messages": [{"role": "user", "content": "hello"}],
        "usage": ["not", "a", "dict"],
    })

    # Stream as MINIFIED SINGLE-LINE .json.gz array (ZERO newlines!)
    with tempfile.NamedTemporaryFile(suffix=".json.gz", delete=False) as tf:
        gz_path = Path(tf.name)
    try:
        with gzip.open(gz_path, "wt", encoding="utf-8") as gz:
            gz.write(json.dumps(recs, separators=(",", ":")))

        rep_priv = analyze_stream(iter_records([gz_path]))
        priv_txt = json.dumps(rep_priv)
        for forbidden in (
            sentinel, "123456789012", "my-secret-corp-prod", "acme-secret-org",
            "acme-corp-prod", "acme-hipaa-fraud-prod", "chat_acme_john",
            "ConverseStream", "wf_varlen_litellm_claude", "wf_vertex_outer_label", "xyz999",
        ):
            assert forbidden not in priv_txt, f"Privacy leak detected: {forbidden}"

        rep = analyze_stream(iter_records([gz_path]), unsafe_plaintext_workflows=True)
        assert rep["privacy_guarantee"] == "UNSAFE_PLAINTEXT_WORKFLOWS_LOCAL_DEBUG_ONLY"
        assert rep["non_generation_skipped"] == 3, f"Expected 3 skipped (trace + 2 business logs), got {rep['non_generation_skipped']}"
        assert rep["observed_window_days"] == 5.0
        assert rep["total_unpriced_tokens_pct"] > 0.0
        assert rep["measurement_methodology"]["reuse_unit"] == "serialized_utf8_bytes"
        assert rep["measurement_methodology"]["cache_hit_observed_from_payload_matching"] is False

        # OpenAI /v1/responses check + failed OTEL traceId request MUST NOT pollute warm_requests!
        oar = rep["workflows"]["wf_openai_responses"]
        assert oar["reported_cache_hit_pct"] == 95.2, f"OpenAI Responses double-counted or hijacked! {oar}"
        assert oar["zero_token_errors"] == 1 and oar["requests_valid"] == 1 and oar["warm_requests"] == 0, f"Error polluted warm stats! {oar}"
        assert oar["high_in_low_out_flagship_pct"] == 0.0
        assert oar["sample_spend_usd"] == 0.0006

        # Bedrock 100% cache hit from streaming outputBodyJson list + gpt-5-pro (no cache field => reported_cache_hit_pct is None!)
        bz = rep["workflows"]["wf_bedrock_zero_uncached"]
        assert bz["reported_cache_hit_pct"] == 100.0 and bz["provider_cache_field_seen"] is True
        g5p = rep["workflows"]["wf_gpt5_pro"]
        assert abs(g5p["sample_spend_usd"] - 0.135) < 1e-4
        assert g5p["reported_cache_hit_pct"] is None and g5p["provider_cache_field_seen"] is False
        assert rep["workflows"]["wf_dirty_usage"]["requests_total"] == 1

        # LiteLLM+Claude MUST NOT double-count!
        vp = rep["workflows"]["wf_varlen_litellm_claude"]
        assert vp["reported_cache_hit_pct"] == 95.2, vp
        assert abs(vp["sample_spend_usd"] - 0.0432) < 1e-4
        assert vp["warm_exact_prefix_bytes_pct"] < 15.0 and vp["warm_shifted_prefix_gap_bytes_pct"] > 75.0
        assert vp["warm_shifted_prefix_ttl_gap_bytes_pct"] == 0.0  # 1-day gap misses 5m TTL

        # TTL-5m vs TTL-20m + Opus 4.5 ($5/$25) + o1-pro ($150/$600)
        t5 = rep["workflows"]["wf_ttl_hit_5m"]
        assert t5["warm_exact_prefix_bytes_pct"] == 100.0 and t5["warm_exact_prefix_ttl_bytes_pct"] == 100.0
        assert abs(t5["sample_spend_usd"] - 0.015) < 1e-4
        t20 = rep["workflows"]["wf_ttl_miss_20m"]
        assert t20["warm_exact_prefix_bytes_pct"] == 100.0 and t20["warm_exact_prefix_ttl_bytes_pct"] == 0.0
        assert t20["thoughts_tokens_share_pct"] == 75.0
        assert abs(t20["sample_spend_usd"] - 0.54) < 1e-4

        # Multimodal fold BEFORE truncate
        mf = rep["workflows"]["wf_multimodal_fold"]
        assert mf["blob_folded_count"] == 2 and mf["truncated_payload_reqs"] == 0
        assert mf["warm_exact_prefix_bytes_pct"] == 0.0

        # Vertex RFC3339Nano timestamp parsed cleanly on Python 3.9+
        vx = rep["workflows"]["wf_vertex_outer_label"]
        assert vx["models_seen"] == ["gemini-2.0-flash"] and vx["thoughts_tokens_share_pct"] > 70.0
        assert _parse_ts({"receiveTimestamp": "2026-12-10T00:00:00.123456789Z"}) is not None
        assert _parse_ts({"timestamp": "1765500000.5"}) == 1765500000.5

        # Langfuse v3 input_cache_read + no_error + whitelist model sanitization
        lf = rep["workflows"]["wf_langfuse_clean"]
        assert lf["zero_token_errors"] == 0 and lf["models_seen"] == ["ft:gpt-4o"]
        assert lf["reported_cache_hit_pct"] == 80.0, f"Langfuse v3 input_cache_read missed! {lf}"
        assert rep["workflows"]["wf_fireworks"]["models_seen"] == ["hosted:llama-3.3-70b"]
        assert rep["workflows"]["wf_azure_custom"]["models_seen"][0].startswith("custom_")

        # Unattributed Bedrock workflow MUST suppress TTL by default
        bedrock_auto_wfs = [w for k, w in rep["workflows"].items() if k.startswith("auto:bedrock:")]
        assert bedrock_auto_wfs and bedrock_auto_wfs[0]["workflow_confidence"] == "low_heuristic_cluster"
        assert bedrock_auto_wfs[0]["warm_exact_prefix_ttl_bytes_pct"] is None

        # Overflow cap test
        rep_cap = analyze_stream(iter_records([gz_path]), max_workflows=3)
        assert rep_cap["workflow_overflow_merged"] > 0 and "wf_other_high_cardinality" in rep_cap["workflows"]

        # 9. v3.2.0 Critical Regressions:
        # (a) Reverse-chronological multi-turn conversation MUST NOT let Turn 3 cache Turn 2/1!
        # (b) Cross-model switch inside same workflow MUST bust exact prefix & register switch bust!
        # (c) LRU budget eviction MUST keep late workflows working (never freeze at 0%)!
        # (d) Truncated tail MUST remain in warm_bytes denominator!
        # (e) Pretty-printed single JSON object + {"data": [...]} wrapper + Firehose {...}{...} MUST parse!
        v32_recs: list[dict[str, Any]] = []
        turn_body = " ".join(f"turn_detail_{k} verified_token_payload" for k in range(32))
        # Multi-turn agent in reverse chronological order (Turn 3 -> Turn 2 -> Turn 1)
        v32_recs.append({
            "timestamp": base_ts + 120,
            "model": "gpt-4o",
            "metadata": {"workflow": "wf_desc_multiturn"},
            "messages": [{"role": "system", "content": static_block[:800]}, {"role": "user", "content": "t1 " + turn_body}, {"role": "user", "content": "t2 " + turn_body}, {"role": "user", "content": "t3 " + turn_body}],
            "usage": {"prompt_tokens": 3000, "completion_tokens": 50},
        })
        v32_recs.append({
            "timestamp": base_ts + 60,
            "model": "gpt-4o",
            "metadata": {"workflow": "wf_desc_multiturn"},
            "messages": [{"role": "system", "content": static_block[:800]}, {"role": "user", "content": "t1 " + turn_body}, {"role": "user", "content": "t2 " + turn_body}],
            "usage": {"prompt_tokens": 2000, "completion_tokens": 50},
        })
        v32_recs.append({
            "timestamp": base_ts + 0,
            "model": "gpt-4o",
            "metadata": {"workflow": "wf_desc_multiturn"},
            "messages": [{"role": "system", "content": static_block[:800]}, {"role": "user", "content": "t1 " + turn_body}],
            "usage": {"prompt_tokens": 1000, "completion_tokens": 50},
        })

        # Cross-model switch inside same workflow (Sonnet -> Opus 4.5 with >=4096 tokens so Opus min-cache gate passes!)
        v32_recs.append({
            "timestamp": base_ts + 300,
            "model": "claude-3-5-sonnet-20241022",
            "metadata": {"workflow": "wf_model_switch"},
            "messages": [{"role": "system", "content": static_block}, {"role": "user", "content": "same prompt"}],
            "usage": {"input_tokens": 5000, "output_tokens": 100},
        })
        v32_recs.append({
            "timestamp": base_ts + 330,
            "model": "claude-opus-4-5-20251101",
            "metadata": {"workflow": "wf_model_switch"},
            "messages": [{"role": "system", "content": static_block}, {"role": "user", "content": "same prompt"}],
            "usage": {"input_tokens": 5000, "output_tokens": 100},
        })

        # Claude tools-first order: long tools (>2KB) + volatile timestamp in system + static system body MUST trigger shifted_prefix!
        big_tools = [{"name": f"tool_{k}", "description": f"Deterministic enterprise tool schema #{k}: " + " ".join(f"param_{k}_{m}" for m in range(28))} for k in range(8)]
        for i in range(2):
            v32_recs.append({
                "timestamp": base_ts + 2000 + i * 30,
                "model": "claude-3-5-sonnet-20241022",
                "metadata": {"workflow": "wf_claude_tools_first"},
                "tools": big_tools,
                "messages": [{"role": "system", "content": f"now={base_ts + i} | " + static_block}, {"role": "user", "content": f"q{i}"}],
                "usage": {"input_tokens": 6000, "output_tokens": 50},
            })
        for i, idx in enumerate([1, 10, 100, 1000]):
            v32_recs.append({
                "timestamp": base_ts + 500 + i * 30,
                "model": "claude-3-5-sonnet-20241022",
                "metadata": {"workflow": "wf_varlen_5m_ttl"},
                "messages": [{"role": "system", "content": f"req={idx} | " + static_block}, {"role": "user", "content": "x"}],
                "usage": {"input_tokens": 5000, "output_tokens": 50},
            })

        # Sort descending to test reorder buffer restoration + out_of_order_ratio_pct == 100.0
        v32_recs.sort(key=lambda r: -r["timestamp"])
        legend: dict[str, str] = {}
        rep_v32_priv = analyze_stream(((r, False) for r in v32_recs), legend_out=legend)
        assert rep_v32_priv["timestamp_ordering"] == "descending"
        assert rep_v32_priv["out_of_order_ratio_pct"] == 100.0
        assert rep_v32_priv["reordered_into_causal_order"] is True
        assert rep_v32_priv["ordering_safe"] is True
        assert rep_v32_priv["est_total_monthly_spend_usd"] is None

        rep_v32 = analyze_stream(((r, False) for r in v32_recs), unsafe_plaintext_workflows=True)
        # Reordered multi-turn: Turn 2 reuses Turn 1 (~60-70%), NOT 100% future-caches-past!
        dm = rep_v32["workflows"]["wf_desc_multiturn"]
        assert 40.0 < dm["warm_exact_prefix_ttl_bytes_pct"] < 85.0, f"Multi-turn causal bug! {dm}"
        # Fail-closed when reorder buffer is disabled on descending input!
        rep_v32_nobuf = analyze_stream(((r, False) for r in v32_recs), unsafe_plaintext_workflows=True, reorder_buffer_size=0)
        assert rep_v32_nobuf["ordering_safe"] is False
        assert rep_v32_nobuf["workflows"]["wf_desc_multiturn"]["warm_exact_prefix_ttl_bytes_pct"] is None

        # Cross-model switch MUST NOT count as exact prefix hit, MUST count as switch bust!
        ms = rep_v32["workflows"]["wf_model_switch"]
        assert ms["warm_exact_prefix_bytes_pct"] == 0.0, f"Cross-model shared prefix root bug! {ms}"
        assert ms["warm_cross_model_prefix_bust_ttl_bytes_pct"] == 100.0, f"Cross-model switch bust missed! {ms}"
        assert ms["prefix_divergence_hist"].get("model_switch") == 1
        assert ms["est_model_switch_opportunity_usd_upper_bound"] > 0.0

        # Shifted prefix within 5m TTL
        v5m = rep_v32["workflows"]["wf_varlen_5m_ttl"]
        assert v5m["warm_shifted_prefix_ttl_gap_bytes_pct"] > 70.0
        assert v5m["est_shifted_prefix_opportunity_usd_upper_bound"] > 0.0

        # Claude tools-first WITH volatile system header: tools hit exact prefix AND system static tail triggers shifted_gap (exact + shifted <= 100.0!)
        ctf = rep_v32["workflows"]["wf_claude_tools_first"]
        assert ctf["warm_exact_prefix_bytes_pct"] > 30.0
        assert ctf["warm_shifted_prefix_ttl_gap_bytes_pct"] > 20.0, f"Long-tools Claude system shift missed! {ctf}"
        assert (ctf["warm_exact_prefix_bytes_pct"] + ctf["warm_shifted_prefix_gap_bytes_pct"]) <= 100.0, f"Double-count bug! {ctf}"

        # v3.2.1 Regressions:
        # (1) Per-workflow ordering isolation: WF-A ascending + WF-B descending (reorder_buffer=0) => WF-A stays healthy!
        iso_recs = [
            {"timestamp": base_ts + 0, "model": "gpt-4o", "metadata": {"workflow": "wf_healthy"}, "messages": [{"role": "system", "content": static_block[:800]}], "usage": {"prompt_tokens": 2000, "completion_tokens": 50}},
            {"timestamp": base_ts + 30, "model": "gpt-4o", "metadata": {"workflow": "wf_healthy"}, "messages": [{"role": "system", "content": static_block[:800]}], "usage": {"prompt_tokens": 2000, "completion_tokens": 50}},
            {"timestamp": base_ts + 60, "model": "gpt-4o", "metadata": {"workflow": "wf_bad_order"}, "messages": [{"role": "system", "content": static_block[:800]}], "usage": {"prompt_tokens": 2000, "completion_tokens": 50}},
            {"timestamp": base_ts + 10, "model": "gpt-4o", "metadata": {"workflow": "wf_bad_order"}, "messages": [{"role": "system", "content": static_block[:800]}], "usage": {"prompt_tokens": 2000, "completion_tokens": 50}},
        ]
        rep_iso = analyze_stream(((r, False) for r in iso_recs), unsafe_plaintext_workflows=True, reorder_buffer_size=0)
        assert rep_iso["out_of_order_workflows"] == 1
        assert rep_iso["workflows"]["wf_healthy"]["ordering_safe"] is True
        assert rep_iso["workflows"]["wf_healthy"]["warm_exact_prefix_ttl_bytes_pct"] == 100.0
        assert rep_iso["workflows"]["wf_bad_order"]["ordering_safe"] is False
        assert rep_iso["workflows"]["wf_bad_order"]["warm_exact_prefix_ttl_bytes_pct"] is None

        # (2) --pricing-file matches custom deployment raw_model BEFORE random-salt HMAC, while emitting ZERO raw string!
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as pf:
            pf.write(json.dumps({"acme-hipaa-fraud-prod": {"input": 4.0, "cache_read": 0.4, "output": 16.0, "tier": "flagship_mid"}}))
            pf_path = Path(pf.name)
        try:
            cp = load_pricing_file(pf_path)
            rep_cp = analyze_stream(
                ((r, False) for r in [{"timestamp": base_ts, "model": "acme-hipaa-fraud-prod", "metadata": {"workflow": "wf_c"}, "messages": [{"role": "user", "content": "x"}], "usage": {"prompt_tokens": 1000, "completion_tokens": 100}}]),
                custom_pricing=cp,
                pricing_file_label="local_pricing_file",
            )
            assert "acme-hipaa-fraud-prod" not in json.dumps(rep_cp), "Custom model leaked!"
            cw = next(iter(rep_cp["workflows"].values()))
            assert cw["unpriced_requests"] == 0 and abs(cw["sample_spend_usd"] - 0.0056) < 1e-6, cw
        finally:
            pf_path.unlink(missing_ok=True)

        # (3) Corrupted first line of .jsonl MUST NOT drop remaining valid lines + UTF-8 BOM JSON array works!
        corrupt_jsonl = '{"timestamp": 1765500000, "bad\n' + json.dumps({"timestamp": base_ts, "model": "gpt-4o", "metadata": {"workflow": "wf_ok"}, "messages": [{"role": "user", "content": "ok"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}) + "\n"
        corrupt_items = list(_sniff_and_stream(io.StringIO(corrupt_jsonl), line_oriented_hint=True))
        assert sum(1 for r, bad in corrupt_items if r and not bad) == 1 and sum(1 for _, bad in corrupt_items if bad) == 1
        bom_bytes = b"\xef\xbb\xbf" + json.dumps([{"timestamp": base_ts, "model": "gpt-4o", "messages": [{"role": "user", "content": "bom"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}]).encode("utf-8")
        bom_fh = _open_auto_text_stream(io.BytesIO(bom_bytes))
        assert sum(1 for r, bad in _sniff_and_stream(bom_fh) if r and not bad) == 1

        # (4) High-cardinality session_id does NOT explode workflow cap or falsely become explicit_id!
        sess_recs = [
            {"timestamp": base_ts + i * 10, "session_id": f"sess_{i}", "model": "gpt-4o", "messages": [{"role": "system", "content": static_block[:800]}, {"role": "user", "content": f"q{i}"}], "usage": {"prompt_tokens": 1000, "completion_tokens": 50}}
            for i in range(10)
        ]
        rep_sess = analyze_stream(((r, False) for r in sess_recs), unsafe_plaintext_workflows=True, max_workflows=5)
        assert len(rep_sess["workflows"]) == 1 and rep_sess["workflow_overflow_merged"] == 0

        # LRU eviction test: tiny cap=20, first workflow fills cap, LATE workflow MUST STILL get 100% prefix hit!
        lru_recs = [
            {"timestamp": base_ts + i, "model": "gpt-4o", "metadata": {"workflow": "wf_early"}, "messages": [{"role": "system", "content": f"early_{i} " + " ".join(f"w{i}_{k}" for k in range(200))}], "usage": {"prompt_tokens": 500, "completion_tokens": 10}}
            for i in range(6)
        ] + [
            {"timestamp": base_ts + 100 + i * 10, "model": "gpt-4o", "metadata": {"workflow": "wf_late"}, "messages": [{"role": "system", "content": "LATE_STATIC " + " ".join(f"late_clause_{k}" for k in range(50))}], "usage": {"prompt_tokens": 500, "completion_tokens": 10}}
            for i in range(2)
        ]
        rep_lru = analyze_stream(((r, False) for r in lru_recs), unsafe_plaintext_workflows=True, max_global_prefixes=20, max_global_chunks=20)
        assert rep_lru["global_hash_caps"]["prefixes_evicted"] > 0
        assert rep_lru["workflows"]["wf_late"]["warm_exact_prefix_ttl_bytes_pct"] == 100.0, f"LRU starved late workflow! {rep_lru['workflows']['wf_late']}"
        assert rep_lru["workflows"]["wf_late"]["metrics_confidence"] == "lower_bound_after_lru_eviction"

        # Truncation denominator test: ~1.5KB identical prefix + ~4KB unique tail with max_inspect_bytes=2048 => reuse < 50% (NOT 100%!)
        trunc_sys = " ".join(f"static_policy_clause_{k}" for k in range(70))
        trunc_recs = [
            {"timestamp": base_ts + i * 10, "model": "gpt-4o", "metadata": {"workflow": "wf_trunc"}, "messages": [{"role": "system", "content": trunc_sys}, {"role": "user", "content": " ".join(f"unique_tail_{i}_{k}_payload" for k in range(180))}], "usage": {"prompt_tokens": 1500, "completion_tokens": 10}}
            for i in range(2)
        ]
        rep_trunc = analyze_stream(((r, False) for r in trunc_recs), unsafe_plaintext_workflows=True, max_inspect_bytes=2048)
        wt = rep_trunc["workflows"]["wf_trunc"]
        assert wt["truncated_payload_reqs"] == 2
        assert wt["warm_exact_prefix_bytes_pct"] < 50.0, f"Truncated tail excluded from denominator! {wt}"

        # Pretty-printed single JSON object + {"data": [...]} wrapper + Firehose {...}{...}
        single_pretty = json.dumps({"timestamp": base_ts, "model": "gpt-4o", "metadata": {"workflow": "wf_single"}, "messages": [{"role": "user", "content": "hi"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}, indent=2)
        wrapped_api = json.dumps({"data": [{"timestamp": base_ts, "model": "gpt-4o", "metadata": {"workflow": "wf_wrap"}, "messages": [{"role": "user", "content": "a"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}]}, indent=2)
        firehose = json.dumps({"timestamp": base_ts, "model": "gpt-4o", "metadata": {"workflow": "wf_fh"}, "messages": [{"role": "user", "content": "1"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}) + json.dumps({"timestamp": base_ts + 1, "model": "gpt-4o", "metadata": {"workflow": "wf_fh"}, "messages": [{"role": "user", "content": "2"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}})
        assert sum(1 for r, bad in _sniff_and_stream(io.StringIO(single_pretty)) if r and not bad) == 1
        assert sum(1 for r, bad in _sniff_and_stream(io.StringIO(wrapped_api)) if r and not bad) == 1
        assert sum(1 for r, bad in _sniff_and_stream(io.StringIO(firehose)) if r and not bad) == 2

        print("SELF-TEST PASS:", json.dumps({
            "version": PROBE_VERSION,
            "records_parsed": rep_priv["records_parsed"],
            "non_gen_skipped": rep_priv["non_generation_skipped"],
            "varlen_shifted_gap_pct": vp["warm_shifted_prefix_gap_bytes_pct"],
            "varlen_5m_ttl_gap_pct": v5m["warm_shifted_prefix_ttl_gap_bytes_pct"],
            "ttl_5m_hit_pct": t5["warm_exact_prefix_ttl_bytes_pct"],
            "ttl_20m_hit_pct": t20["warm_exact_prefix_ttl_bytes_pct"],
            "desc_multiturn_reordered_pct": dm["warm_exact_prefix_ttl_bytes_pct"],
            "model_switch_bust_pct": ms["warm_cross_model_prefix_bust_ttl_bytes_pct"],
            "claude_long_tools_sys_shift_pct": ctf["warm_shifted_prefix_ttl_gap_bytes_pct"],
            "per_wf_iso_healthy_pct": rep_iso["workflows"]["wf_healthy"]["warm_exact_prefix_ttl_bytes_pct"],
            "lru_late_wf_pct": rep_lru["workflows"]["wf_late"]["warm_exact_prefix_ttl_bytes_pct"],
            "trunc_denom_pct": wt["warm_exact_prefix_bytes_pct"],
            "multimodal_folded": mf["blob_folded_count"],
            "unpriced_tokens_pct": rep_priv["total_unpriced_tokens_pct"],
            "overflow_merged": rep_cap["workflow_overflow_merged"],
            "sentinel_privacy_leaks": 0,
        }))
        return 0
    finally:
        gz_path.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Zero-plaintext bounded-RAM streaming CDC inference telemetry probe (stdlib-only)."
    )
    ap.add_argument("inputs", nargs="*", type=Path, help="Local log files (.jsonl/.gz/.json/.log), directories, FIFOs, or '-' for stdin")
    ap.add_argument("--sample-days", type=float, default=None, help="Explicit window days (optional; auto-detected from timestamps)")
    ap.add_argument("--ttl-seconds", type=float, default=KV_CACHE_TTL_SEC, help="Assumed prompt-cache TTL window in seconds (default: 300)")
    ap.add_argument("--max-inspect-bytes", type=int, default=MAX_INSPECT_BYTES, help="Post-folding UTF-8 byte inspection cap per request (default: 524288)")
    ap.add_argument("--max-workflows", type=int, default=MAX_WORKFLOWS, help="Max distinct workflows tracked before overflow merge (default: 500)")
    ap.add_argument("--max-prefixes", type=int, default=MAX_GLOBAL_PREFIXES, help="Global LRU prefix hash table cap (default: 250000)")
    ap.add_argument("--max-chunks", type=int, default=MAX_GLOBAL_CHUNKS, help="Global LRU chunk/bigram hash table cap (default: 400000)")
    ap.add_argument("--reorder-buffer", type=int, default=DEFAULT_REORDER_BUFFER, help="Bounded min-heap reorder window size for reverse/out-of-order logs (default: 4096; 0 disables)")
    ap.add_argument("--allow-heuristic-ttl", action="store_true", help="Compute TTL metrics even on auto-clustered workflows lacking explicit workflow IDs")
    ap.add_argument("--include-error-payloads", action="store_true", help="Include failed/error request payloads in warm/prefix/TTL calculations (excluded by default)")
    ap.add_argument("--pricing-file", type=Path, default=None, help="Optional local JSON pricing override file (matched against raw & sanitized model names in memory)")
    ap.add_argument("--unsafe-plaintext-workflows", action="store_true", help="Do NOT HMAC-hash workflow names (local debug only)")
    ap.add_argument("--local-legend-out", type=Path, default=None, help="Keep locally inside VPC: write wf_<hmac> -> raw workflow mapping JSON (atomic 0600)")
    ap.add_argument("--out", type=Path, default=None, help="Output JSON path (default: stdout; '-' also writes stdout; files created with mode 0600 unless --public-output)")
    ap.add_argument("--public-output", action="store_true", help="Write --out file with mode 0644 instead of 0600")
    ap.add_argument("--quiet", action="store_true", help="Suppress human-readable progress and FinOps diagnostic summary on stderr")
    ap.add_argument("--self-test", action="store_true", help="Run built-in streaming/CDC/TTL/LRU/privacy self-test suite")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.inputs:
        ap.error("Provide at least one log path/directory, '-', or --self-test")

    custom_pricing: tuple[tuple[re.Pattern[str], float, float, float, str], ...] = ()
    pricing_label: str | None = None
    if args.pricing_file:
        try:
            custom_pricing = load_pricing_file(args.pricing_file)
            pricing_label = "local_pricing_file"
        except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
            print(f"ERROR loading --pricing-file: {exc}", file=sys.stderr)
            return 2

    def _progress(n: int) -> None:
        if not args.quiet:
            print(f"[inference-waste-probe] processed {n:,} records...", file=sys.stderr, flush=True)

    legend: dict[str, str] | None = {} if args.local_legend_out else None
    try:
        report = analyze_stream(
            iter_records(args.inputs),
            sample_days_override=args.sample_days,
            unsafe_plaintext_workflows=args.unsafe_plaintext_workflows,
            allow_heuristic_ttl=args.allow_heuristic_ttl,
            include_error_payloads=args.include_error_payloads,
            ttl_seconds=max(1.0, args.ttl_seconds),
            max_inspect_bytes=max(1024, args.max_inspect_bytes),
            reorder_buffer_size=max(0, args.reorder_buffer),
            max_workflows=max(1, args.max_workflows),
            max_global_prefixes=max(100, args.max_prefixes),
            max_global_chunks=max(100, args.max_chunks),
            custom_pricing=custom_pricing,
            pricing_file_label=pricing_label,
            legend_out=legend,
            progress_cb=_progress,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    out_is_file = (args.out is not None and str(args.out) != "-")
    try:
        if out_is_file and args.out is not None:
            _atomic_write_text(args.out, rendered, mode=0o644 if args.public_output else 0o600)
        else:
            print(rendered, end="")
        if args.local_legend_out and legend is not None:
            _atomic_write_text(
                args.local_legend_out,
                json.dumps(legend, ensure_ascii=False, indent=2) + "\n",
                mode=0o600,
            )
    except (ValueError, OSError) as exc:
        print(f"ERROR writing output: {exc}", file=sys.stderr)
        return 2

    if not args.quiet and (out_is_file or sys.stderr.isatty()):
        print(
            format_stderr_summary(
                report,
                unsafe_plaintext=args.unsafe_plaintext_workflows,
                has_legend=args.local_legend_out is not None,
            ),
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
