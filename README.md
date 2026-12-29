# inference-waste-probe

Single-file Python 3.9+ stdlib script for measuring prompt-cache breakage, cross-model prefix busts, TTL decay, and reusable static payload structure on exported LLM logs.

Runs 100% offline inside your own VPC or laptop. Zero third-party packages, zero network calls, bounded LRU memory.

Background writeup (386 CLI sessions, 3.05B input tokens over 8 days; 24h two-model slice of 794.6M input / 104.79M uncached tokens):
https://askclaw.dev/en/notes/prompt-cache-misses/

## What It Measures

All payload-matching reuse percentages are measured in **serialized UTF-8 bytes** (`measurement_methodology.reuse_unit = "serialized_utf8_bytes"`), separated clearly from provider-reported cached token ratios (`reported_cache_hit_pct`, emitted as `null` whenever logs omit provider cache fields):

- **Per-workflow causal TTL exact-prefix reuse** (`warm_exact_prefix_ttl_bytes_pct` & `warm_prev_req_prefix_bytes_pct`): checks whether warm non-error requests in the same workflow and same model preserve an exact prefix inside an assumed TTL window (default `300s`, configurable via `--ttl-seconds`). Uses a bounded min-heap reorder window (`--reorder-buffer`, default `4096`) to restore causal order on reverse-chronological exports (such as `gcloud logging read`), and isolates out-of-order failures per workflow (never nuking unrelated parallel files).
- **Cross-model prefix busts** (`warm_cross_model_prefix_bust_ttl_bytes_pct`): detects when an identical payload prefix arrives inside the TTL window on the same workflow, but switches to a different model and busts the KV cache.
- **Contiguous shifted-prefix gap** (`warm_shifted_prefix_ttl_gap_bytes_pct`): detects divergence inside `tools` / `system` (or early messages) followed by a contiguous same-order static block (`>= 512B`, same model) via ordered chunk bigrams—distinguishing volatile leading headers (`request_id`, timestamps) from unordered RAG chunk overlap (`warm_unordered_chunk_overlap_bytes_pct`).
- **Illustrative structural opportunity upper bound & diagnostics**: summarizes token distributions (`p50`, `p90`, `max`), prints a compact human-readable diagnostic summary with actionable `[FIX]` hints on `stderr`, gates USD upper-bound opportunity figures behind provider minimum cache token thresholds (`1,024` default / `4,096` Opus 4.5 & Haiku 4.5), and supports custom local pricing via `--pricing-file` (matched in memory against both raw deployment names and sanitized model names without ever emitting raw names).

## Supported Log Formats

Streams `.jsonl`, `.jsonl.gz`, `.ndjson`, `.json` (arrays, pretty-printed single objects, `{"data": [...]}` wrappers, or concatenated Firehose `{...}{...}` objects), `.log`/`.log.gz`, directories, FIFOs, or plain/gzipped stdin (`-`) with automatic UTF-8 BOM stripping, exported from:

- OpenAI / Azure OpenAI (Chat Completions & `/v1/responses`)
- Anthropic (handles `tools -> system -> messages` cache ordering)
- AWS Bedrock (`InvokeModel`, `Converse`, `ConverseStream` including streaming `outputBodyJson` event lists)
- GCP Vertex AI / Cloud Logging (`receiveTimestamp` including 9-digit RFC3339Nano on Python 3.9+)
- LiteLLM / gateway proxies (reads `spend`, `response_cost`, `costUSD`, `usage.cost`, `start_time`, `@timestamp`)
- Langfuse exports (including v3 `input_cache_read`; skips `SPAN`/`EVENT`/trace summaries and non-LLM log records)

## Quickstart

Verify integrity and run the built-in self-test suite:

```bash
sha256sum inference_waste_probe.py
# Expected (v3.2.1): 9d1e4973cf6199cb2086d5e04558057ddfc69d7bf6f22073481518a5d0349219

python3 inference_waste_probe.py --self-test
```

Run on the included synthetic sample logs (prints a diagnostic summary to `stderr` and writes JSON to `--out` with mode `0600`):

```bash
python3 inference_waste_probe.py examples/sample_logs.jsonl \
  --unsafe-plaintext-workflows \
  --out telemetry_summary.json
```

Run on your own exported production logs (keep `--local-legend-out` inside your VPC; written atomically with mode `0600` to map anonymized `wf_<hmac>` IDs back to internal workflow names):

```bash
python3 inference_waste_probe.py /path/to/logs.jsonl.gz \
  --local-legend-out local_workflow_legend.json \
  --out telemetry_summary.json
```

Optional overrides for larger working sets, custom TTL windows, or contract pricing:

```bash
python3 inference_waste_probe.py /path/to/logs.jsonl.gz \
  --ttl-seconds 3600 \
  --max-workflows 1000 \
  --max-prefixes 500000 \
  --max-chunks 800000 \
  --pricing-file my_contract_prices.json \
  --out telemetry_summary.json
```

## Worked Example Report (Synthetic Logs)

- Input fixture (11 synthetic records across 5 workflows): [`examples/worked_example_logs.jsonl`](./examples/worked_example_logs.jsonl)
- Share-safe HMAC JSON output: [`examples/sample_report.json`](./examples/sample_report.json)
- Human-readable breakdown (prefix shift vs. TTL expiry vs. cross-model switch + limits): [`examples/sample_report.md`](./examples/sample_report.md)

## Privacy & Safety Guarantees

- **Zero network calls**: stdlib only (`argparse`, `gzip`, `hashlib`, `heapq`, `hmac`, `io`, `json`, `re`, `secrets`). Read the single file before running it.
- **Zero raw prompts emitted**: output JSON contains aggregate counts, byte-reuse percentages, token quantiles, and illustrative USD estimates only.
- **Ephemeral-salted HMAC-SHA256**: workflow names are hashed with a per-run random salt by default (`wf_<hash>`). Output is ranked by spend/requests (never plaintext lexical order).
- **Atomic `0600` file writes & symlink refusal**: `--out` (unless `--public-output` is set) and `--local-legend-out` refuse symlink targets and write atomically via same-directory temp files created with mode `0600`.
- **Account/ARN stripping**: strict foundation-model whitelist strips AWS/GCP account IDs and custom deployment suffixes. Custom `--pricing-file` labels are never emitted with local filenames.
- **Bounded LRU memory**: global LRU prefix/chunk tables (`250,000` prefixes, `400,000` chunks by default, with eviction rather than freezing and explicit `metrics_confidence: "lower_bound_after_lru_eviction"` flagging) and reservoir sampling (`2,048`) keep memory bounded on multi-gigabyte log dumps.

## Known Limits

- **Payload byte reuse is a structural heuristic, not a tokenizer or provider billing proof**: CDC operates on serialized UTF-8 bytes, not provider-specific BPE tokens, and cannot observe hidden server-side cache eviction, explicit `cache_control` breakpoints, or stateful server-side context APIs (such as OpenAI `previous_response_id` or Gemini `cachedContent` where requests only carry the new turn). Opportunity USD numbers are gross cache-read rate upper bounds and exclude initial cache-write premiums.
- **Auto-clustered workflows suppress TTL metrics by default**: raw logs that omit an explicit low-cardinality workflow ID (such as `workflow` / `workflow_id`; high-cardinality `session_id` and generic Langfuse `name` values are intentionally not treated as explicit workflows) are marked `workflow_confidence: "low_heuristic_cluster"` and suppress TTL metrics to `null` unless `--allow-heuristic-ttl` is explicitly passed.
- **Per-workflow causal ordering fail-closed**: if a workflow's timestamps remain non-monotonic after `--reorder-buffer` (or mix missing and present timestamps), that workflow's prefix and TTL metrics are set to `null` (`ordering_safe: false`) without affecting healthy parallel workflows.
- **Short windows suppress monthly spend estimates**: logs spanning less than 24 hours automatically set `est_total_monthly_spend_usd` to `null` (`suppressed_lt_24h`).
- **Built-in pricing anchors are illustrative**: built-in USD rates (`built_in_illustrative_2026_q4`) do not model regional Bedrock/Vertex/Azure tiers, long-context surcharges, or enterprise discounts. Pass `--pricing-file` for contract rates.

## License

MIT. See [LICENSE](./LICENSE).
