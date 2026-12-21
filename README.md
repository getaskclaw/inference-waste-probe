# inference-waste-probe

Single-file Python 3.9+ stdlib script for measuring prompt-cache breakage, 5-minute TTL decay, and reusable static payload structure on exported LLM logs.

Runs 100% offline inside your own VPC or laptop. Zero third-party packages, zero network calls, bounded RAM.

Full writeup and field numbers (386 CLI sessions, 3.05B input tokens over 8 days; 24h two-model slice of 794.6M input / 104.79M uncached tokens):
https://askclaw.dev/en/notes/prompt-cache-misses/

## What It Measures

- **5-minute TTL exact-prefix reuse**: checks whether consecutive requests in the same workflow preserve an exact cached prefix inside a 300-second window.
- **Gear rolling-hash CDC static-chunk reuse**: spots large static system prompts or tool schemas that are actually identical across turns but miss prompt caches because a dynamic timestamp, request ID, or volatile header sits ahead of them.
- **Broken-prefix gap**: quantifies how much static content could hit prompt cache if volatile fields were moved after static instructions.
- **Model/token spread and unpriced share**: summarizes token distributions (`p50`, `p90`, `max`) and flags workflows with high input / low output spend patterns.

## Supported Log Formats

Streams `.jsonl`, `.jsonl.gz`, `.json` (array or object), directories, FIFOs, or stdin (`-`) exported from:

- OpenAI / Azure OpenAI
- Anthropic (handles tools-first cache ordering)
- AWS Bedrock (`Converse` / `ConverseStream` invocation logs)
- GCP Vertex AI
- LiteLLM proxy
- Langfuse exports (skips non-generation spans automatically)

## Quickstart

Verify integrity and run the built-in self-test suite:

```bash
sha256sum inference_waste_probe.py
# Expected (v3.1.0): 4d847c5266b9c00ac237adc95af14209bd8069c0752b039b7cc2b81ae618b567

python3 inference_waste_probe.py --self-test
```

Run on the included synthetic sample logs:

```bash
python3 inference_waste_probe.py examples/sample_logs.jsonl --out telemetry_summary.json
cat telemetry_summary.json
```

Run on your own exported production logs (keep `--local-legend-out` inside your VPC if you want to map anonymized `wf_<hmac>` IDs back to internal workflow names):

```bash
python3 inference_waste_probe.py /path/to/logs.jsonl.gz \
  --local-legend-out local_workflow_legend.json \
  --out telemetry_summary.json
```

## Privacy & Safety Guarantees

- **Zero network calls**: stdlib only (`argparse`, `gzip`, `hashlib`, `hmac`, `json`, `re`, `secrets`). Read the single file before running it.
- **Zero raw prompts emitted**: output JSON contains aggregate counts, percentages, and quantiles only.
- **Ephemeral-salted HMAC-SHA256**: workflow names are hashed with a per-run random salt by default (`wf_<hash>`). Use `--unsafe-plaintext-workflows` only for local debugging.
- **Account/ARN stripping**: canonical model extraction strips AWS/GCP account IDs and custom deployment suffixes.
- **Bounded memory**: global prefix/chunk caps (`250,000` prefixes, `400,000` chunks) and reservoir sampling (`2,048`) keep memory bounded on multi-gigabyte log dumps.

## Known Limits

- **No cross-session causal eviction proof without session IDs**: raw provider logs that omit a session or workflow key (such as default Bedrock invocation logs) cannot distinguish multi-tenant shared prefixes from single-session expiry.
- **Short windows suppress monthly spend estimates**: logs spanning less than 24 hours automatically set `est_total_monthly_spend_usd` to `null` (`suppressed_lt_24h`) to avoid misleading extrapolation.
- **Static pricing table**: built-in USD anchors are approximations for common API tiers; subscription pools and custom enterprise discounts differ.

## License

MIT. See [LICENSE](./LICENSE).
