# Worked Example: Prefix Drift vs. TTL Expiry vs. Model-Switch Busts (`inference-waste-probe v3.2.1`)

> **Synthetic data only**: Generated 100% offline from [`worked_example_logs.jsonl`](./worked_example_logs.jsonl) (11 synthetic records across 5 workflows) using stdlib-only Python 3.9+. No live prompts, no API keys, no network calls.

## 1. Exact Reproducible Command

```bash
# Default share-safe mode (HMAC-hashes workflow names, strips all raw text):
python3 inference_waste_probe.py --public-output examples/worked_example_logs.jsonl > examples/sample_report.json

# Local VPC debug mode (keeps plaintext workflow labels for internal reading):
python3 inference_waste_probe.py --unsafe-plaintext-workflows examples/worked_example_logs.jsonl
```

## 2. How the Five Failure Modes Separate

| Synthetic Workflow | Reqs (Warm) | Exact Prefix (All Time) | Exact Prefix (Inside 5m TTL) | Shifted-Prefix Gap (5m TTL) | Cross-Model Bust (5m TTL) | High-In / Low-Out Flagship | Illustrative Sample Spend | What It Signals |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `pr_reviewer_warm` (45s apart) | 3 (2) | **91.9%** | **91.9%** | 0.0% | 0.0% | 0.0% | `$0.0459` | **Healthy baseline**: static prefix stays intact inside the 300s TTL window. |
| `support_bot_broken_prefix` (40s apart) | 3 (2) | **0.0%** | **0.0%** | **67.1%** | 0.0% | 100.0% | `$0.0515` | **Prefix shift**: dynamic fields (`request_id`, timestamps) appear before static system+tools; moving them after static blocks restores prefix reuse. |
| `legal_intake_ttl_expired` (720s / 12m apart) | 2 (1) | **98.2%** | **0.0%** | 0.0% | 0.0% | 0.0% | `$0.0200` | **TTL timeout**: prompt prefix is 98.2% identical, so prompt order is NOT broken—traffic cadence simply exceeds the 300s TTL window. |
| `coding_agent_model_switch` (30s apart) | 2 (1) | **0.0%** | **0.0%** | 0.0% | **100.0%** | 0.0% | `$0.1071` | **Cross-model cache bust**: identical payload prefix sent to Sonnet then Opus within 30s busts provider-side prefix caching. |
| `bedrock_converse_demo` (2.6K in / 95 out) | 1 (0) | n/a | n/a | n/a | n/a | **100.0%** | `$0.0092` | **Flagship routing candidate**: single-turn high-input / tiny-output flagship call (`reported_cache_hit_pct = 0.0%`). |

## 3. Exact Aggregate Output (`examples/sample_report.json`)

- `schema`: `inference_waste_probe.v3.2` (`version: 3.2.1`)
- `records_parsed`: `11` (`malformed_lines_skipped: 0`, `ordering_safe: true`)
- `formats_detected`: `{"bedrock": 1, "openai_or_anthropic": 10}`
- `window_source`: `suppressed_lt_24h` (`observed_window_days: 0.02`, monthly extrapolation intentionally suppressed below 24h)
- `sample_total_spend_usd`: `$0.2337` (illustrative built-in rates)
- `est_shifted_prefix_opportunity_usd_upper_bound`: `$0.0185`
- `est_model_switch_opportunity_usd_upper_bound`: `$0.0540`
- `privacy_guarantee`: `zero_raw_prompts_ephemeral_hmac_workflows_aggregate_telemetry_only`

## 4. Explicit Limitations (What This Probe Does NOT Prove Alone)

1. **Byte-overlap is not a billed cache hit**: `reuse_unit = "serialized_utf8_bytes"` and `cache_hit_observed_from_payload_matching = false`. Actual billed cache-read vs. cache-write rates require either provider usage fields in logs (`reported_cache_hit_pct`) or your SKU-level monthly billing CSV.
2. **Gross upper bound excludes cache-write premium**: `est_*_opportunity_usd_upper_bound` models gross cache-read delta and does not subtract initial cache-write fees or model tokenizer edge variance.
3. **Default TTL is an assumption**: `--ttl-seconds` defaults to `300` (5 minutes) and should be adjusted to match your provider/tier TTL (e.g., 5m vs. 1h extended cache).
4. **Illustrative pricing only**: Built-in pricing anchors do not reflect private enterprise Bedrock/Vertex/Anthropic discounts; pass `--pricing-file` or pair with a SKU-level monthly billing CSV for exact dollar sizing.
