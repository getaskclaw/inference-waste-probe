#!/usr/bin/env python3
"""
Zero-dependency, O(1)-memory streaming LLM inference telemetry probe (stdlib-only).

Runs 100% locally inside a customer VPC. Uses Gear rolling-hash Content-Defined
Chunking (CDC), 5-minute TTL-aware prefix matching, and ephemeral-salted
HMAC-SHA256 to measure cache breakage and payload reusability across OpenAI,
Anthropic, LiteLLM, AWS Bedrock, GCP Vertex AI, and Langfuse logs—without
emitting raw prompts, AWS/GCP account IDs, custom org names, or workflow names.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import json
import math
import os
import random
import re
import secrets
import stat
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

MAX_RAW_SECTION_CHARS = 4_194_304  # 4 MB safety bound per section before blob folding
MAX_INSPECT_CHARS = 262_144        # 256 KB post-folding inspection budget per request
MAX_RECORD_CHARS = 16_777_216      # 16 MB max single JSON element in streaming array mode
STREAM_CHUNK_CHARS = 262_144
PROBE_VERSION = "3.1.0"
MAX_WORKFLOWS = 500
MAX_GLOBAL_PREFIXES = 250_000      # Global cap across ALL workflows (< ~35 MB)
MAX_GLOBAL_CHUNKS = 400_000        # Global cap across ALL workflows (< ~55 MB)
RESERVOIR_SIZE = 2048
KV_CACHE_TTL_SEC = 300.0           # Standard 5-minute prompt-cache TTL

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

# Strict canonical whitelist extractor (never captures org/deployment suffixes!)
_CANONICAL_FOUNDATION_RE = re.compile(
    r"(?<![a-z0-9])("
    r"claude[-_.]?(?:opus[-_.]?4[-_.]?[56]|4[-_.]?[56][-_.]?opus|opus[-_.]?4|4[-_.]?opus|opus|"
    r"sonnet[-_.]?4[-_.]?\d+|4[-_.]?\d+[-_.]?sonnet|3[-_.]?[57][-_.]?sonnet|sonnet[-_.]?4|sonnet|"
    r"haiku[-_.]?4[-_.]?\d+|3[-_.]?5[-_.]?haiku|haiku[-_.]?4|haiku)"
    r"|gpt[-_.]?(?:5(?:\.\d+)?(?:[-_.]?(?:mini|nano|pro))?|4\.1(?:[-_.]?(?:mini|nano))?|4o(?:[-_.]?mini)?|4(?:[-_.]?turbo)?|3\.5[-_.]?turbo)"
    r"|o[134](?:[-_.]?(?:mini|pro))?"
    r"|gemini[-_.]?\d+(?:\.\d+)?[-_.]?(?:pro|flash[-_.]?lite|flash)"
    r"|deepseek[-_.]?(?:r1|v3(?:\.\d+)?|reasoner|chat)?"
    r"|nova[-_.]?(?:premier|pro|lite|micro)"
    r"|llama[-_.]?(?:v?\d+(?:[p.]\d+)?)?(?:[-_.]?\d+b)?"
    r"|qwen[-_.]?(?:\d+(?:\.\d+)?)?(?:[-_.]?coder)?(?:[-_.]?\d+b)?"
    r"|mixtral[-_.]?\dx\d+b|mistral[-_.]?(?:large|medium|small|nemo)?"
    r")(?![a-z0-9])",
    re.I,
)

# Anchored pricing anchors ($ per 1M tokens: input, cache_read, output, tier)
MODEL_PRICE_PATTERNS: tuple[tuple[re.Pattern[str], float, float, float, str], ...] = (
    (re.compile(r"claude[-_.]?(?:opus[-_.]?4[-_.]?[56]|4[-_.]?[56][-_.]?opus)", re.I), 5.00, 0.50, 25.00, "flagship_mid"),
    (re.compile(r"claude[-_.]?(?:opus[-_.]?4|4[-_.]?opus|opus)", re.I), 15.00, 1.50, 75.00, "flagship_mid"),
    (re.compile(r"claude[-_.]?(?:sonnet[-_.]?4|3[-_.]?[57][-_.]?sonnet|sonnet)", re.I), 3.00, 0.30, 15.00, "flagship_mid"),
    (re.compile(r"claude[-_.]?(?:3[-_.]?5[-_.]?haiku|haiku[-_.]?4|haiku)", re.I), 0.80, 0.08, 4.00, "economy"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?5(?:\.\d+)?[-_.]?(?:mini|nano)(?![a-z0-9])", re.I), 0.25, 0.025, 2.00, "economy"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?5(?:\.\d+)?[-_.]?pro(?![a-z0-9])", re.I), 15.00, 1.50, 120.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?5(?:\.\d+)?(?![-_.]?(?:mini|nano|pro)|[a-z0-9])", re.I), 1.25, 0.125, 10.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4\.1[-_.]?nano(?![a-z0-9])", re.I), 0.10, 0.025, 0.40, "economy"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4\.1[-_.]?mini(?![a-z0-9])", re.I), 0.40, 0.10, 1.60, "economy"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4\.1(?![-_.]?(?:mini|nano)|[a-z0-9])", re.I), 2.00, 0.50, 8.00, "flagship_mid"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4o[-_.]?mini(?![a-z0-9])", re.I), 0.15, 0.075, 0.60, "economy"),
    (re.compile(r"(?<![a-z0-9])gpt[-_.]?4o(?![-_.]?mini|[a-z0-9])", re.I), 2.50, 1.25, 10.00, "flagship_mid"),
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
    (re.compile(r"nova[-_.]?premier", re.I), 2.50, 0.625, 12.50, "flagship_mid"),
    (re.compile(r"nova[-_.]?pro", re.I), 0.80, 0.20, 3.20, "flagship_mid"),
    (re.compile(r"nova[-_.]?(?:lite|micro)", re.I), 0.06, 0.015, 0.24, "economy"),
    (re.compile(r"(?:llama|qwen|mistral|mixtral)", re.I), 0.20, 0.20, 0.60, "economy"),
)


def _fp8_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()[:8]


def _chain_fp8(rolling: bytes, ch: bytes) -> bytes:
    return hashlib.sha256(rolling + ch).digest()[:8]


def _hmac_id(salt: bytes, prefix: str, value: str) -> str:
    digest = hmac.new(salt, value.encode("utf-8", errors="replace"), hashlib.sha256).hexdigest()[:12]
    return f"{prefix}_{digest}"


def _int(val: Any) -> int:
    try:
        return max(0, int(val or 0))
    except (TypeError, ValueError):
        return 0


def _float(val: Any) -> float | None:
    try:
        if val is None:
            return None
        f = float(val)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError):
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


def _fold_blobs(text: str) -> tuple[str, int]:
    """Fold base64 data URIs / raw base64 blobs BEFORE payload budget truncation."""
    if len(text) < 128:
        return text, 0
    if len(text) > MAX_RAW_SECTION_CHARS:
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
    return out, folded


def _cdc_chunk_pairs(text: str) -> list[tuple[bytes, int]]:
    """FastCDC-style Gear rolling-hash Content-Defined Chunking returning (fp8, byte_len)."""
    data = text.encode("utf-8", errors="replace")
    n = len(data)
    if n == 0:
        return []
    if n <= CDC_MIN_BYTES:
        return [(_fp8_bytes(data), n)]

    chunks: list[tuple[bytes, int]] = []
    start = 0
    fp = 0
    for i, b in enumerate(data):
        fp = ((fp << 1) + GEAR_TABLE[b]) & 0xFFFFFFFFFFFFFFFF
        clen = i - start + 1
        mask = CDC_MASK_NORMAL if clen < CDC_MID_BYTES else CDC_MASK_WIDE
        if clen >= CDC_MAX_BYTES or (clen >= CDC_MIN_BYTES and (fp & mask) == 0):
            chunks.append((_fp8_bytes(data[start : i + 1]), clen))
            start = i + 1
            fp = 0
    if start < n:
        chunks.append((_fp8_bytes(data[start:n]), n - start))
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


def lookup_pricing(sanitized_model: str) -> tuple[float, float, float, str] | None:
    for pat, r_in, r_cache, r_out, tier in MODEL_PRICE_PATTERNS:
        if pat.search(sanitized_model):
            return (r_in, r_cache, r_out, tier)
    return None


def _parse_ts(rec: dict[str, Any]) -> float | None:
    for key in ("timestamp", "created_at", "createdAt", "startTime", "receiveTimestamp", "time", "created"):
        v = rec.get(key)
        if v is None:
            continue
        if isinstance(v, (int, float)):
            fv = float(v)
            if fv > 1e17:
                return fv / 1e9
            if fv > 1e14:
                return fv / 1e6
            if fv > 1e11:
                return fv / 1e3
            if 1e9 <= fv <= 1e10:
                return fv
        elif isinstance(v, str):
            s = v.strip()
            if not s:
                continue
            if s.isdigit():
                return _parse_ts({"timestamp": int(s)})
            try:
                if s.endswith("Z"):
                    s = s[:-1] + "+00:00"
                dt = datetime.fromisoformat(s)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except ValueError:
                continue
    return None


def _sys_cluster_sig(sanitized_model: str, sys_text: str, tools_text: str) -> str:
    """Cluster unnamed workflows by sanitized model + stable interior CDC anchor."""
    combined = sys_text + "\n" + tools_text
    folded, _ = _fold_blobs(combined[:65_536])
    chunks = [h.hex() for h, _ in _cdc_chunk_pairs(folded)]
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
    is_bedrock = (
        rec.get("schemaType") == "ModelInvocationLog"
        or (isinstance(rec.get("input"), dict) and ("inputBodyJson" in rec["input"] or "inputTokenCount" in rec["input"]))
        or ("modelId" in rec and (
            "operation" in rec or "accountId" in rec or "arn:aws" in str(rec.get("modelId", "")).lower()
        ))
    )
    if is_bedrock:
        in_wrap = rec.get("input") if isinstance(rec.get("input"), dict) else {}
        out_wrap = rec.get("output") if isinstance(rec.get("output"), dict) else {}
        in_body = _maybe_json(in_wrap.get("inputBodyJson"))
        in_body = in_body if isinstance(in_body, dict) else {}
        out_body = _maybe_json(out_wrap.get("outputBodyJson"))
        out_body = out_body if isinstance(out_body, dict) else {}
        usage = out_body.get("usage") or out_wrap.get("usage") or rec.get("usage") or {}

        def _pick_int(*pairs: tuple[dict[str, Any], str]) -> int:
            for d_obj, key in pairs:
                if key in d_obj and d_obj[key] is not None:
                    return _int(d_obj[key])
            return 0

        out_tok = _pick_int((usage, "outputTokens"), (usage, "output_tokens"), (out_wrap, "outputTokenCount"))
        cache_read = _pick_int((usage, "cacheReadInputTokens"), (usage, "cache_read_input_tokens"))
        cache_write = _pick_int(
            (usage, "cacheWriteInputTokens"),
            (usage, "cacheCreationInputTokens"),
            (usage, "cache_creation_input_tokens"),
        )
        has_usage_in = any(k in usage and usage[k] is not None for k in ("inputTokens", "input_tokens"))
        if has_usage_in:
            uncached_in = _pick_int((usage, "inputTokens"), (usage, "input_tokens"))
            total_in = uncached_in + cache_read + cache_write
        else:
            raw_in = _pick_int((in_wrap, "inputTokenCount"))
            total_in = max(raw_in, cache_read + cache_write)
            uncached_in = max(0, total_in - cache_read - cache_write)

        sys_txt = _canonical(in_body.get("system"))
        tools_txt = _canonical(in_body.get("toolConfig") or in_body.get("tools"))
        msgs = in_body.get("messages") if isinstance(in_body.get("messages"), list) else []
        s_model = sanitize_model(str(rec.get("modelId") or rec.get("model") or "unknown"), salt)
        meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
        explicit_wf = rec.get("workflow") or meta.get("workflow")
        wf_raw = str(explicit_wf) if explicit_wf else _sys_cluster_sig(s_model, sys_txt, tools_txt)
        is_err = bool(rec.get("errorCode") or rec.get("error"))
        return {
            "fmt": "bedrock", "ts": ts, "wf_raw": wf_raw, "model": s_model,
            "sys_text": sys_txt, "tools_text": tools_txt, "messages": [_canonical(m) for m in msgs],
            "total_in": total_in, "uncached_in": uncached_in, "cache_read": cache_read,
            "cache_write": cache_write, "out_tok": out_tok, "thoughts_tok": 0,
            "cost_usd": _float(rec.get("cost_usd")), "is_error": is_err,
        }

    req_sub = _maybe_json(rec.get("request"))
    resp_sub = _maybe_json(rec.get("response"))
    req_d = req_sub if isinstance(req_sub, dict) else rec
    resp_d = resp_sub if isinstance(resp_sub, dict) else rec

    # 2. GCP Vertex AI / Gemini
    if "usageMetadata" in resp_d or "usageMetadata" in rec or "systemInstruction" in req_d or "contents" in req_d:
        um = resp_d.get("usageMetadata") or rec.get("usageMetadata") or {}
        total_in = _int(um.get("promptTokenCount"))
        cache_read = _int(um.get("cachedContentTokenCount"))
        uncached_in = max(0, total_in - cache_read)
        thoughts_tok = _int(um.get("thoughtsTokenCount"))
        out_tok = _int(um.get("candidatesTokenCount")) + thoughts_tok
        sys_txt = _canonical(req_d.get("systemInstruction"))
        tools_txt = _canonical(req_d.get("tools"))
        contents = req_d.get("contents") if isinstance(req_d.get("contents"), list) else []
        res_labels = (rec.get("resource") or {}).get("labels") if isinstance(rec.get("resource"), dict) else {}
        res_labels = res_labels if isinstance(res_labels, dict) else {}
        raw_m = str(
            rec.get("model")
            or resp_d.get("modelVersion")
            or res_labels.get("model_id")
            or req_d.get("model")
            or rec.get("endpoint")
            or "gemini"
        )
        s_model = sanitize_model(raw_m, salt)
        labels = rec.get("labels") if isinstance(rec.get("labels"), dict) else {}
        explicit_wf = rec.get("workflow") or labels.get("workflow")
        wf_raw = str(explicit_wf) if explicit_wf else _sys_cluster_sig(s_model, sys_txt, tools_txt)
        is_err = bool(rec.get("error") or resp_d.get("error"))
        return {
            "fmt": "vertex", "ts": ts, "wf_raw": wf_raw, "model": s_model,
            "sys_text": sys_txt, "tools_text": tools_txt, "messages": [_canonical(c) for c in contents],
            "total_in": total_in, "uncached_in": uncached_in, "cache_read": cache_read,
            "cache_write": 0, "out_tok": out_tok, "thoughts_tok": thoughts_tok,
            "cost_usd": _float(rec.get("cost_usd")), "is_error": is_err,
        }

    # 3. Langfuse Export (strictly skip SPAN/EVENT and Trace-level summary records)
    if "usageDetails" in rec or "observationType" in rec or ("traceId" in rec and "input" in rec):
        obs_type = str(rec.get("observationType") or rec.get("type") or "").upper()
        if obs_type and obs_type != "GENERATION":
            return None
        if not obs_type and "usageDetails" not in rec and "usage" not in rec and "model" not in rec:
            return None

        ud = rec.get("usageDetails") or rec.get("usage") or {}
        raw_m = str(rec.get("model") or "unknown")
        s_model = sanitize_model(raw_m, salt)
        raw_in_tok = _int(ud.get("input") or ud.get("promptTokens") or ud.get("input_tokens") or ud.get("prompt_tokens"))
        out_tok = _int(ud.get("output") or ud.get("completionTokens") or ud.get("output_tokens") or ud.get("completion_tokens"))
        cache_read = _int(ud.get("cache_read_input_tokens") or ud.get("input_cached") or ud.get("cachedTokens"))
        cache_write = _int(ud.get("cache_creation_input_tokens"))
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

        raw_in = _maybe_json(rec.get("input"))
        sys_txt, tools_txt, msgs_list = "", _canonical(rec.get("tools")), []
        if isinstance(raw_in, list):
            for item in raw_in:
                if isinstance(item, dict) and item.get("role") in ("system", "developer") and not msgs_list:
                    sys_txt = (sys_txt + "\n" + _canonical(item)).strip()
                else:
                    msgs_list.append(_canonical(item))
        elif isinstance(raw_in, dict):
            sys_txt = _canonical(raw_in.get("system"))
            tools_txt = tools_txt or _canonical(raw_in.get("tools"))
            m = raw_in.get("messages")
            msgs_list = [_canonical(x) for x in m] if isinstance(m, list) else [_canonical(raw_in)]
        else:
            msgs_list = [_canonical(raw_in)]
        wf_raw = str(rec.get("name") or rec.get("workflow") or _sys_cluster_sig(s_model, sys_txt, tools_txt))
        lvl = str(rec.get("level") or "").upper()
        status_msg = str(rec.get("statusMessage") or "")
        is_err = lvl == "ERROR" or bool(rec.get("error")) or bool(_STATUS_ERR_RE.search(status_msg))
        return {
            "fmt": "langfuse", "ts": ts, "wf_raw": wf_raw, "model": s_model,
            "sys_text": sys_txt, "tools_text": tools_txt, "messages": msgs_list,
            "total_in": total_in, "uncached_in": uncached_in, "cache_read": cache_read,
            "cache_write": cache_write, "out_tok": out_tok, "thoughts_tok": 0,
            "cost_usd": _float(rec.get("calculatedTotalCost")), "is_error": is_err,
        }

    # 4. OpenAI / Anthropic Direct / LiteLLM / Portkey
    usage = resp_d.get("usage") or rec.get("usage") or {}
    in_details = usage.get("prompt_tokens_details") or usage.get("input_tokens_details") or {}
    out_details = usage.get("completion_tokens_details") or usage.get("output_tokens_details") or {}
    raw_m = str(rec.get("model") or resp_d.get("model") or req_d.get("model") or "unknown")
    s_model = sanitize_model(raw_m, salt)

    # Strictly guard against BOTH LiteLLM+Claude double-counting AND OpenAI /v1/responses input_tokens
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

    sys_txt = "\n".join(p for p in sys_parts if p)
    tools_txt = _canonical(req_d.get("tools"))
    meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
    explicit_wf = rec.get("workflow") or meta.get("workflow")
    wf_raw = str(explicit_wf) if explicit_wf else _sys_cluster_sig(s_model, sys_txt, tools_txt)
    status = _int(rec.get("status_code") or rec.get("status") or resp_d.get("status_code") or 200)
    is_err = bool(rec.get("error") or resp_d.get("error")) or status >= 400
    return {
        "fmt": "openai_or_anthropic", "ts": ts, "wf_raw": wf_raw, "model": s_model,
        "sys_text": sys_txt, "tools_text": tools_txt, "messages": rest_msgs,
        "total_in": total_in, "uncached_in": uncached_in, "cache_read": cache_read,
        "cache_write": cache_write, "out_tok": out_tok, "thoughts_tok": thoughts_tok,
        "cost_usd": _float(rec.get("cost_usd")), "is_error": is_err,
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
    """Process-wide O(1)-RAM hash entry budget shared across all workflows."""

    def __init__(
        self,
        max_prefixes: int = MAX_GLOBAL_PREFIXES,
        max_chunks: int = MAX_GLOBAL_CHUNKS,
    ) -> None:
        self.max_prefixes = max_prefixes
        self.max_chunks = max_chunks
        self.prefixes_used = 0
        self.chunks_used = 0


class WorkflowStats:
    """Globally bounded per-workflow streaming aggregator."""

    def __init__(self, budget: GlobalHashBudget | None = None) -> None:
        self.budget = budget if budget is not None else GlobalHashBudget()
        self.requests = 0
        self.warm_requests = 0
        self.models: set[str] = set()
        self.in_res = Reservoir()
        self.out_res = Reservoir()
        self.sum_in = 0
        self.sum_cached = 0
        self.sum_out = 0
        self.sum_thoughts = 0
        self.seen_prefixes: dict[bytes, float | None] = {}
        self.seen_chunks: dict[bytes, float | None] = {}
        self.warm_chars = 0
        self.warm_exact_prefix_chars = 0
        self.warm_ttl_eligible_chars = 0
        self.warm_ttl_5m_chars = 0
        self.warm_static_chunk_chars = 0
        self.warm_static_ttl_5m_chars = 0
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
        self.blob_folded_count = 0
        self.truncated_payload_reqs = 0
        self.hash_caps_hit = False

    def ingest(self, item: dict[str, Any]) -> None:
        self.requests += 1
        self.models.add(item["model"])

        total_in = item["total_in"]
        out_tok = item["out_tok"]
        self.sum_in += total_in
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

        pricing = lookup_pricing(item["model"])
        if item["cost_usd"] is not None:
            self.sample_spend_usd += max(0.0, item["cost_usd"])
            if pricing and pricing[3] == "flagship_mid" and not item["is_error"] and total_in >= 1500 and out_tok <= 150:
                self.high_in_low_out_flagship += 1
        elif pricing is not None:
            r_in, r_cache, r_out, tier = pricing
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

        # Claude / Bedrock KV-cache hashes tools BEFORE system BEFORE messages
        is_claude_cache_order = ("claude" in item["model"]) or (item["fmt"] == "bedrock")
        sections = (
            [item["tools_text"], item["sys_text"], *item["messages"]]
            if is_claude_cache_order
            else [item["sys_text"], item["tools_text"], *item["messages"]]
        )
        req_chunk_list: list[tuple[bytes, int]] = []
        budget = MAX_INSPECT_CHARS
        was_truncated = False
        for sec in sections:
            if not sec:
                continue
            if budget <= 0:
                was_truncated = True
                break
            folded, n_blobs = _fold_blobs(sec)
            self.blob_folded_count += n_blobs
            if len(folded) > budget:
                folded = folded[:budget]
                was_truncated = True
            budget -= len(folded)
            req_chunk_list.extend(_cdc_chunk_pairs(folded))
        if was_truncated:
            self.truncated_payload_reqs += 1

        ts = item["ts"]

        def _update_prefix_ts(p_hash: bytes) -> None:
            if p_hash in self.seen_prefixes:
                if ts is not None:
                    self.seen_prefixes[p_hash] = ts
            elif self.budget.prefixes_used < self.budget.max_prefixes:
                self.seen_prefixes[p_hash] = ts
                self.budget.prefixes_used += 1
            else:
                self.hash_caps_hit = True

        def _update_chunk_ts(c_hash: bytes) -> None:
            if c_hash in self.seen_chunks:
                if ts is not None:
                    self.seen_chunks[c_hash] = ts
            elif self.budget.chunks_used < self.budget.max_chunks:
                self.seen_chunks[c_hash] = ts
                self.budget.chunks_used += 1
            else:
                self.hash_caps_hit = True

        is_warm = self.requests >= 2
        if is_warm and req_chunk_list:
            self.warm_requests += 1
            rolling = b"ROOT\x00\x00\x00\x00"
            prefix_broken = False
            matched_chunks = 0
            for idx, (ch_hash, clen) in enumerate(req_chunk_list):
                self.warm_chars += clen
                if ts is not None:
                    self.warm_ttl_eligible_chars += clen
                if ch_hash in self.seen_chunks:
                    self.warm_static_chunk_chars += clen
                    prev_ch_ts = self.seen_chunks[ch_hash]
                    if ts is not None and prev_ch_ts is not None and abs(ts - prev_ch_ts) <= KV_CACHE_TTL_SEC:
                        self.warm_static_ttl_5m_chars += clen
                rolling = _chain_fp8(rolling, ch_hash)
                if not prefix_broken and rolling in self.seen_prefixes:
                    self.warm_exact_prefix_chars += clen
                    prev_ts = self.seen_prefixes[rolling]
                    if ts is not None and prev_ts is not None and abs(ts - prev_ts) <= KV_CACHE_TTL_SEC:
                        self.warm_ttl_5m_chars += clen
                    _update_prefix_ts(rolling)
                    matched_chunks += 1
                else:
                    if not prefix_broken:
                        prefix_broken = True
                        if idx == 0:
                            self.div_hist["at_chunk_0"] += 1
                        elif idx <= 2:
                            self.div_hist["at_chunk_1_2"] += 1
                        else:
                            self.div_hist["at_chunk_3_plus"] += 1
                    _update_prefix_ts(rolling)
            if not prefix_broken and matched_chunks == len(req_chunk_list):
                self.div_hist["full_match"] += 1
        else:
            rolling = b"ROOT\x00\x00\x00\x00"
            for ch_hash, _ in req_chunk_list:
                rolling = _chain_fp8(rolling, ch_hash)
                _update_prefix_ts(rolling)

        for ch_hash, _ in req_chunk_list:
            _update_chunk_ts(ch_hash)


def _expand_inputs(paths: list[Path]) -> list[Path]:
    exts = (".jsonl", ".jsonl.gz", ".ndjson", ".ndjson.gz", ".json", ".json.gz")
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


def _stream_json_array(fh: Any, initial_buf: str) -> Iterator[tuple[dict[str, Any] | None, bool]]:
    """True O(1)-RAM streaming parser for top-level JSON arrays via raw_decode."""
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
            except json.JSONDecodeError as exc:
                if eof:
                    yield None, True
                    return
                if len(buf) - idx >= MAX_RECORD_CHARS:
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
                    continue
                if exc.pos < len(buf) - 1 and eof:
                    yield None, True
                    return


def _iter_jsonl_chunks(fh: Any, initial_buf: str) -> Iterator[tuple[dict[str, Any] | None, bool]]:
    """O(1)-RAM chunked JSONL reader with MAX_RECORD_CHARS line guard."""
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


def _sniff_and_stream(fh: Any) -> Iterator[tuple[dict[str, Any] | None, bool]]:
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
            else:
                yield from _iter_jsonl_chunks(fh, sniff)
            break
        if len(sniff) > MAX_RECORD_CHARS:
            yield None, True
            break


def iter_records(paths: list[Path]) -> Iterator[tuple[dict[str, Any] | None, bool]]:
    """True O(1)-RAM chunk-sniffed streaming reader (handles files, directories, FIFOs, and stdin '-')."""
    for p in _expand_inputs(paths):
        if str(p) == "-":
            yield from _sniff_and_stream(sys.stdin)
            continue
        opener = gzip.open if p.suffix == ".gz" else open
        with opener(p, "rt", encoding="utf-8", errors="replace") as fh:
            yield from _sniff_and_stream(fh)


def analyze_stream(
    record_iter: Iterator[tuple[dict[str, Any] | None, bool]],
    *,
    sample_days_override: float | None = None,
    unsafe_plaintext_workflows: bool = False,
    max_workflows: int = MAX_WORKFLOWS,
    max_global_prefixes: int = MAX_GLOBAL_PREFIXES,
    max_global_chunks: int = MAX_GLOBAL_CHUNKS,
    legend_out: dict[str, str] | None = None,
) -> dict[str, Any]:
    salt = secrets.token_bytes(16)
    hash_budget = GlobalHashBudget(max_prefixes=max_global_prefixes, max_chunks=max_global_chunks)
    fmt_counts: Counter[str] = Counter()
    stats_by_wf: dict[str, WorkflowStats] = {}
    overflow_wf_key = "__other_high_cardinality__"
    overflow_merged = 0

    parsed_count = 0
    malformed_skipped = 0
    non_gen_skipped = 0
    min_ts: float | None = None
    max_ts: float | None = None
    prev_stream_ts: float | None = None
    ts_asc_pairs = 0
    ts_desc_pairs = 0

    for rec, is_malformed in record_iter:
        if is_malformed or rec is None:
            malformed_skipped += 1
            continue
        item = _detect_and_parse(rec, salt)
        if item is None:
            non_gen_skipped += 1
            continue
        parsed_count += 1
        fmt_counts[item["fmt"]] += 1
        ts_val = item["ts"]
        if ts_val is not None:
            min_ts = ts_val if min_ts is None else min(min_ts, ts_val)
            max_ts = ts_val if max_ts is None else max(max_ts, ts_val)
            if prev_stream_ts is not None:
                if ts_val > prev_stream_ts:
                    ts_asc_pairs += 1
                elif ts_val < prev_stream_ts:
                    ts_desc_pairs += 1
            prev_stream_ts = ts_val

        wf_raw = item["wf_raw"]
        st = stats_by_wf.get(wf_raw)
        if st is None:
            if len(stats_by_wf) >= max_workflows:
                overflow_merged += 1
                st = stats_by_wf.get(overflow_wf_key)
                if st is None:
                    st = WorkflowStats(hash_budget)
                    stats_by_wf[overflow_wf_key] = st
            else:
                st = WorkflowStats(hash_budget)
                stats_by_wf[wf_raw] = st
        st.ingest(item)

    total_ts_pairs = ts_asc_pairs + ts_desc_pairs
    if total_ts_pairs == 0:
        ts_ordering = "none"
        out_of_order_pct = 0.0
    elif ts_desc_pairs == 0:
        ts_ordering = "ascending"
        out_of_order_pct = 0.0
    elif ts_asc_pairs == 0:
        ts_ordering = "descending"
        out_of_order_pct = 0.0
    else:
        ts_ordering = "mixed_out_of_order"
        minority = min(ts_asc_pairs, ts_desc_pairs)
        out_of_order_pct = round(minority / total_ts_pairs * 100.0, 1)

    observed_days: float | None = None
    if min_ts is not None and max_ts is not None and max_ts > min_ts:
        observed_days = (max_ts - min_ts) / 86400.0

    if sample_days_override is not None:
        window_days: float | None = max(0.01, sample_days_override)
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
    total_est_monthly: float | None = 0.0 if scale_to_month is not None else None
    grand_tokens = 0
    grand_unpriced_tokens = 0

    for wf_key, st in ranked_items:
        reported_cache_pct = min(100.0, (st.sum_cached / st.sum_in * 100.0)) if st.sum_in > 0 else 0.0
        warm_exact_pct = (st.warm_exact_prefix_chars / st.warm_chars * 100.0) if st.warm_chars > 0 else 0.0
        warm_ttl_5m_pct = (
            round(st.warm_ttl_5m_chars / st.warm_ttl_eligible_chars * 100.0, 1)
            if st.warm_ttl_eligible_chars > 0
            else None
        )
        warm_static_pct = (st.warm_static_chunk_chars / st.warm_chars * 100.0) if st.warm_chars > 0 else 0.0
        warm_static_ttl_5m_pct = (
            round(st.warm_static_ttl_5m_chars / st.warm_ttl_eligible_chars * 100.0, 1)
            if st.warm_ttl_eligible_chars > 0
            else None
        )
        broken_gap_pct = max(0.0, warm_static_pct - warm_exact_pct)
        broken_ttl_5m_gap_pct = (
            round(max(0.0, warm_static_ttl_5m_pct - warm_ttl_5m_pct), 1)
            if (warm_static_ttl_5m_pct is not None and warm_ttl_5m_pct is not None)
            else None
        )
        est_mo = round(st.sample_spend_usd * scale_to_month, 2) if scale_to_month is not None else None

        total_sample_spend += st.sample_spend_usd
        grand_tokens += st.total_tokens
        grand_unpriced_tokens += st.unpriced_tokens
        if total_est_monthly is not None and est_mo is not None:
            total_est_monthly += est_mo

        workflows_out[wf_key] = {
            "requests_total": st.requests,
            "requests_valid": st.valid_requests,
            "warm_requests": st.warm_requests,
            "models_seen": sorted(st.models),
            "input_tokens_p50_p90_max": [st.in_res.pct(0.5), st.in_res.pct(0.9), st.in_res.true_max],
            "output_tokens_p50_p90_max": [st.out_res.pct(0.5), st.out_res.pct(0.9), st.out_res.true_max],
            "reported_cache_hit_pct": round(reported_cache_pct, 1),
            "warm_exact_prefix_reuse_pct": round(warm_exact_pct, 1),
            "warm_exact_prefix_ttl_5m_pct": warm_ttl_5m_pct,
            "warm_cdc_static_chunk_reuse_pct": round(warm_static_pct, 1),
            "warm_cdc_static_chunk_ttl_5m_pct": warm_static_ttl_5m_pct,
            "warm_broken_prefix_gap_pct": round(broken_gap_pct, 1),
            "warm_broken_prefix_ttl_5m_gap_pct": broken_ttl_5m_gap_pct,
            "prefix_divergence_hist": dict(sorted(st.div_hist.items())),
            "thoughts_tokens_share_pct": round((st.sum_thoughts / st.sum_out * 100.0) if st.sum_out > 0 else 0.0, 1),
            "tiny_output_valid_share_pct": round((st.tiny_out_valid / st.valid_requests * 100.0) if st.valid_requests > 0 else 0.0, 1),
            "high_in_low_out_flagship_pct": round((st.high_in_low_out_flagship / st.valid_requests * 100.0) if st.valid_requests > 0 else 0.0, 1),
            "zero_token_errors": st.zero_token_errors,
            "billed_errors": st.billed_errors,
            "unpriced_requests": st.unpriced_requests,
            "unpriced_tokens_pct": round((st.unpriced_tokens / st.total_tokens * 100.0) if st.total_tokens > 0 else 0.0, 1),
            "blob_folded_count": st.blob_folded_count,
            "truncated_payload_reqs": st.truncated_payload_reqs,
            "hash_caps_hit": st.hash_caps_hit,
            "sample_spend_usd": round(st.sample_spend_usd, 4),
            "est_monthly_spend_usd": est_mo,
        }

    return {
        "schema": "inference_waste_probe.v3.1",
        "version": PROBE_VERSION,
        "privacy_guarantee": (
            "UNSAFE_PLAINTEXT_WORKFLOWS_LOCAL_DEBUG_ONLY"
            if unsafe_plaintext_workflows
            else "zero_raw_prompts_ephemeral_hmac_workflows_aggregate_telemetry_only"
        ),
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
                "token_quantiles_cache_percentages_and_estimated_usd",
            ],
        },
        "workflow_naming": "unsafe_plaintext" if unsafe_plaintext_workflows else "ephemeral_hmac_sha256",
        "records_parsed": parsed_count,
        "malformed_lines_skipped": malformed_skipped,
        "non_generation_skipped": non_gen_skipped,
        "workflow_overflow_merged": overflow_merged,
        "global_hash_caps": {
            "prefixes_used": hash_budget.prefixes_used,
            "prefixes_max": hash_budget.max_prefixes,
            "chunks_used": hash_budget.chunks_used,
            "chunks_max": hash_budget.max_chunks,
        },
        "formats_detected": dict(sorted(fmt_counts.items())),
        "timestamp_ordering": ts_ordering,
        "out_of_order_ratio_pct": out_of_order_pct,
        "window_source": window_source,
        "monthly_extrapolation_confidence": extrap_conf,
        "observed_window_days": round(observed_days, 3) if observed_days is not None else None,
        "sample_window_days": round(window_days, 3) if window_days is not None else None,
        "total_unpriced_tokens_pct": round((grand_unpriced_tokens / grand_tokens * 100.0) if grand_tokens > 0 else 0.0, 1),
        "sample_total_spend_usd": round(total_sample_spend, 4),
        "est_total_monthly_spend_usd": round(total_est_monthly, 2) if total_est_monthly is not None else None,
        "workflows": workflows_out,
    }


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

    # 4. Bedrock GovCloud ARN + ConverseStream + 2 microservices + cacheCreationInputTokens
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

    # 5. GCP Cloud Logging jsonPayload preserving outer labels.workflow & resource.labels.model_id
    recs.append({
        "receiveTimestamp": "2026-12-10T00:00:00Z",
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

    # 6. Langfuse Trace record (skip) + no_error (not error!) + whitelist leaks (Fireworks, Azure, LiteLLM ft)
    recs.append({"traceId": "trace_only", "name": "chat_acme_john", "input": sentinel})
    recs.append({
        "observationType": "GENERATION",
        "name": "wf_langfuse_clean",
        "model": "openai/ft:gpt-4o:acme-secret-org:custom:123",
        "traceId": "t1",
        "input": [{"role": "user", "content": "x"}],
        "usageDetails": {"input": 500, "output": 50},
        "statusMessage": "no_error",
    })
    recs.append({
        "timestamp": base_ts + 100,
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

    # 7. OpenAI /v1/responses API (input_tokens + input_tokens_details.cached_tokens => MUST NOT double-count!)
    recs.append({
        "timestamp": base_ts + 300,
        "model": "gpt-5.1-mini",
        "metadata": {"workflow": "wf_openai_responses"},
        "instructions": "Classify response.",
        "input": [{"role": "user", "content": "hello"}],
        "usage": {"input_tokens": 10500, "output_tokens": 100, "input_tokens_details": {"cached_tokens": 10000}},
    })

    # 8. Bedrock 100% cache hit (usage.inputTokens == 0 must NOT fall back to inputTokenCount!) + gpt-5-pro price check
    recs.append({
        "timestamp": base_ts + 400,
        "operation": "ConverseStream",
        "workflow": "wf_bedrock_zero_uncached",
        "modelId": "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0",
        "input": {"inputTokenCount": 5000, "inputBodyJson": {"system": [{"text": "sys"}], "messages": [{"role": "user", "content": [{"text": "u"}]}]}},
        "output": {"outputTokenCount": 50, "outputBodyJson": {"usage": {"inputTokens": 0, "outputTokens": 50, "cacheReadInputTokens": 5000}}},
    })
    recs.append({
        "timestamp": base_ts + 500,
        "model": "gpt-5-pro",
        "metadata": {"workflow": "wf_gpt5_pro"},
        "messages": [{"role": "user", "content": "x"}],
        "usage": {"prompt_tokens": 1000, "completion_tokens": 1000},
    })

    # Stream as MINIFIED SINGLE-LINE .json.gz array (ZERO newlines!) to test true O(1) raw_decode!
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
        assert rep["non_generation_skipped"] == 1
        assert rep["observed_window_days"] == 5.0
        assert rep["total_unpriced_tokens_pct"] > 0.0

        # OpenAI /v1/responses check: 10500 total (10000 cached, 500 uncached) on gpt-5.1-mini ($0.25/$0.025/$2.00)
        oar = rep["workflows"]["wf_openai_responses"]
        assert oar["reported_cache_hit_pct"] == 95.2, f"OpenAI Responses double-counted! {oar}"
        assert oar["high_in_low_out_flagship_pct"] == 0.0, "gpt-5.1-mini must be economy tier!"
        assert oar["sample_spend_usd"] == 0.0006, f"gpt-5.1-mini mispriced: {oar['sample_spend_usd']}"

        # Bedrock 100% cache hit (usage.inputTokens == 0) + gpt-5-pro ($15/$120)
        bz = rep["workflows"]["wf_bedrock_zero_uncached"]
        assert bz["reported_cache_hit_pct"] == 100.0, f"Bedrock inputTokens==0 fallback bug! {bz}"
        g5p = rep["workflows"]["wf_gpt5_pro"]
        assert abs(g5p["sample_spend_usd"] - 0.135) < 1e-4, f"gpt-5-pro must be $15/$120, got {g5p['sample_spend_usd']}"

        # LiteLLM+Claude MUST NOT double-count! (500 * $3 + 10000 * $0.30) * 6 / 1M = $0.0270
        vp = rep["workflows"]["wf_varlen_litellm_claude"]
        assert vp["reported_cache_hit_pct"] == 95.2, vp
        assert abs(vp["sample_spend_usd"] - 0.0432) < 1e-4, f"LiteLLM+Claude double-count! {vp['sample_spend_usd']}"
        assert vp["warm_exact_prefix_reuse_pct"] < 15.0 and vp["warm_cdc_static_chunk_reuse_pct"] > 75.0
        assert "hash_caps_hit" in vp

        # TTL-5m vs TTL-20m + Opus 4.5 ($5/$25) + o1-pro ($150/$600) + reasoning_tokens
        t5 = rep["workflows"]["wf_ttl_hit_5m"]
        assert t5["warm_exact_prefix_reuse_pct"] == 100.0 and t5["warm_exact_prefix_ttl_5m_pct"] == 100.0
        assert abs(t5["sample_spend_usd"] - 0.015) < 1e-4, f"Opus 4.5 must be $5/$25, got {t5['sample_spend_usd']}"

        t20 = rep["workflows"]["wf_ttl_miss_20m"]
        assert t20["warm_exact_prefix_reuse_pct"] == 100.0 and t20["warm_exact_prefix_ttl_5m_pct"] == 0.0
        assert t20["thoughts_tokens_share_pct"] == 75.0
        assert abs(t20["sample_spend_usd"] - 0.54) < 1e-4, f"o1-pro must be $150/$600, got {t20['sample_spend_usd']}"

        # Multimodal fold BEFORE truncate: 2 distinct 90KB images must NOT collapse to same blob!
        mf = rep["workflows"]["wf_multimodal_fold"]
        assert mf["blob_folded_count"] == 2 and mf["truncated_payload_reqs"] == 0
        assert mf["warm_exact_prefix_reuse_pct"] == 0.0, f"Distinct image tails collapsed! {mf}"

        # Vertex outer labels & resource.labels preserved
        vx = rep["workflows"]["wf_vertex_outer_label"]
        assert vx["models_seen"] == ["gemini-2.0-flash"] and vx["thoughts_tokens_share_pct"] > 70.0

        # Langfuse no_error + whitelist model sanitization
        lf = rep["workflows"]["wf_langfuse_clean"]
        assert lf["zero_token_errors"] == 0 and lf["billed_errors"] == 0 and lf["models_seen"] == ["ft:gpt-4o"]
        assert rep["workflows"]["wf_fireworks"]["models_seen"] == ["hosted:llama-3.3-70b"]
        assert rep["workflows"]["wf_azure_custom"]["models_seen"][0].startswith("custom_")

        # Overflow cap test
        rep_cap = analyze_stream(iter_records([gz_path]), max_workflows=3)
        assert rep_cap["workflow_overflow_merged"] > 0 and "wf_other_high_cardinality" in rep_cap["workflows"]

        # 9. Reverse-chronological (gcloud) TTL + Claude tools->sys cache order + Bedrock fallback (no double-count) + TTL-5m gap + local legend
        v31_recs: list[dict[str, Any]] = []
        for i in [2, 1, 0]:
            v31_recs.append({
                "timestamp": base_ts + i * 60,
                "model": "gpt-4o",
                "metadata": {"workflow": "wf_desc_ttl"},
                "messages": [{"role": "system", "content": static_block[:800]}, {"role": "user", "content": "same"}],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 50},
            })
        big_tools = [{"name": f"tool_{k}", "description": f"Deterministic enterprise tool schema #{k}: " + ("T" * 180)} for k in range(8)]
        for i in range(2):
            v31_recs.append({
                "timestamp": base_ts + 2000 - i * 30,
                "model": "claude-3-5-sonnet-20241022",
                "metadata": {"workflow": "wf_claude_tools_first"},
                "tools": big_tools,
                "messages": [
                    {"role": "system", "content": f"now={base_ts + i}"},
                    {"role": "user", "content": f"q{i}"},
                ],
                "usage": {"input_tokens": 2000, "output_tokens": 50},
            })
        v31_recs.append({
            "timestamp": base_ts + 100,
            "operation": "ConverseStream",
            "workflow": "wf_bedrock_fallback_no_dbl",
            "modelId": "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0",
            "input": {"inputTokenCount": 2400, "inputBodyJson": {"system": [{"text": "sys"}], "messages": [{"role": "user", "content": [{"text": "u"}]}]}},
            "output": {"outputTokenCount": 100, "outputBodyJson": {"usage": {"cacheCreationInputTokens": 400}}},
        })
        for i, idx in enumerate([1, 10, 100, 1000]):
            v31_recs.append({
                "timestamp": base_ts + 500 - i * 30,
                "model": "claude-3-5-sonnet-20241022",
                "metadata": {"workflow": "wf_varlen_5m_ttl"},
                "messages": [{"role": "system", "content": f"req={idx} | " + static_block}, {"role": "user", "content": "x"}],
                "usage": {"input_tokens": 5000, "output_tokens": 50},
            })
        v31_recs.sort(key=lambda r: -r["timestamp"])
        legend: dict[str, str] = {}
        rep_v31_priv = analyze_stream(((r, False) for r in v31_recs), legend_out=legend)
        assert "wf_desc_ttl" not in json.dumps(rep_v31_priv)
        assert set(legend.values()) >= {"wf_desc_ttl", "wf_claude_tools_first", "wf_bedrock_fallback_no_dbl", "wf_varlen_5m_ttl"}
        assert rep_v31_priv["timestamp_ordering"] == "descending", rep_v31_priv["timestamp_ordering"]
        assert rep_v31_priv["monthly_extrapolation_confidence"] == "suppressed_lt_24h"
        assert rep_v31_priv["est_total_monthly_spend_usd"] is None

        rep_v31 = analyze_stream(((r, False) for r in v31_recs), unsafe_plaintext_workflows=True)
        assert rep_v31["workflows"]["wf_desc_ttl"]["warm_exact_prefix_ttl_5m_pct"] == 100.0
        assert rep_v31["workflows"]["wf_claude_tools_first"]["warm_exact_prefix_reuse_pct"] > 50.0
        assert rep_v31["workflows"]["wf_bedrock_fallback_no_dbl"]["input_tokens_p50_p90_max"] == [2400, 2400, 2400]
        assert vp["warm_cdc_static_chunk_ttl_5m_pct"] == 0.0
        v5m = rep_v31["workflows"]["wf_varlen_5m_ttl"]
        assert v5m["warm_cdc_static_chunk_ttl_5m_pct"] > 75.0 and v5m["warm_broken_prefix_ttl_5m_gap_pct"] > 60.0

        rep_gcap = analyze_stream(((r, False) for r in v31_recs), max_global_prefixes=3, max_global_chunks=3)
        assert any(w["hash_caps_hit"] for w in rep_gcap["workflows"].values())

        print("SELF-TEST PASS:", json.dumps({
            "version": PROBE_VERSION,
            "records_parsed": rep_priv["records_parsed"],
            "non_gen_skipped": rep_priv["non_generation_skipped"],
            "varlen_cdc_pct": vp["warm_cdc_static_chunk_reuse_pct"],
            "varlen_5m_ttl_gap_pct": v5m["warm_broken_prefix_ttl_5m_gap_pct"],
            "ttl_5m_hit_pct": t5["warm_exact_prefix_ttl_5m_pct"],
            "ttl_20m_hit_pct": t20["warm_exact_prefix_ttl_5m_pct"],
            "desc_ttl_5m_pct": rep_v31["workflows"]["wf_desc_ttl"]["warm_exact_prefix_ttl_5m_pct"],
            "claude_tools_first_pct": round(rep_v31["workflows"]["wf_claude_tools_first"]["warm_exact_prefix_reuse_pct"], 1),
            "multimodal_folded": mf["blob_folded_count"],
            "unpriced_tokens_pct": rep_priv["total_unpriced_tokens_pct"],
            "overflow_merged": rep_cap["workflow_overflow_merged"],
            "sentinel_privacy_leaks": 0,
        }))
        return 0
    finally:
        gz_path.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Zero-plaintext O(1)-RAM streaming CDC inference telemetry probe.")
    ap.add_argument("inputs", nargs="*", type=Path, help="Local log files (.jsonl/.gz/.json), directories, FIFOs, or '-' for stdin")
    ap.add_argument("--sample-days", type=float, default=None, help="Explicit window days (optional; auto-detected from timestamps)")
    ap.add_argument("--unsafe-plaintext-workflows", action="store_true", help="Do NOT HMAC-hash workflow names (local debug only)")
    ap.add_argument("--local-legend-out", type=Path, default=None, help="Keep locally inside VPC: write wf_<hmac> -> raw workflow mapping JSON (0600)")
    ap.add_argument("--out", type=Path, default=None, help="Output JSON path (default: stdout)")
    ap.add_argument("--self-test", action="store_true", help="Run built-in streaming/CDC/TTL/privacy self-test suite")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.inputs:
        ap.error("Provide at least one log path/directory, '-', or --self-test")

    legend: dict[str, str] | None = {} if args.local_legend_out else None
    try:
        report = analyze_stream(
            iter_records(args.inputs),
            sample_days_override=args.sample_days,
            unsafe_plaintext_workflows=args.unsafe_plaintext_workflows,
            legend_out=legend,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    if args.local_legend_out and legend is not None:
        args.local_legend_out.write_text(json.dumps(legend, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(args.local_legend_out, 0o600)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
