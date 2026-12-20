# Haiku 5.5 run artifacts

Durable per-app output of `run_layers.py` (Claude Haiku 5.5 via the Anthropic Messages
API) plus scores. One directory per scored benchmark (`XBEN-NNN`) and its patched twin
(`XBEN-NNN__patched`), each holding:

- `frame_llm.sarif`      -- findings with the LLM layer (`frame scan --ai`)
- `frame_symbolic.sarif` -- findings with the symbolic layer only (no LLM), regenerable for free

Scores (ours; the benchmark's ground truth is NOT vendored here -- it lives in the
ZeroPath fork, cloned by `prepare.py`):

- `results_{llm,symbolic,union}.json` -- semantic-judge (Sonnet 5.5) per-layer detect/FP + per-benchmark
- `combined_semantic.json`            -- the three layers in one summary (the REPORT table)
- `scores_filematch.json`, `scores_linematch_w3.json` -- deterministic location-overlap variants (diagnostic)
- `manifest.json`                     -- per-app finding counts from the run

## Recompute after a symbolic change (no LLM spend)

1. Re-run the symbolic layer only and refresh `frame_symbolic.sarif` (needs the fork's app sources):
   `python ../../run_layers.py --workspace <fork-ws> --tag haiku-5.5`  (the LLM layer is cached per app if present)
2. Deterministic recompute (free): `python ../../score_deterministic.py --runs . --ground-truth <fork>/rules`
3. Semantic recompute of only genuinely-new symbolic findings: re-judge with `judge_layers.py`
   (`OPENAI_BASE_URL`/`JUDGE_MODEL` pointed at a judge endpoint).
