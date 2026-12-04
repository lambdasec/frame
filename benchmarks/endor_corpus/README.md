# Endor Labs Corpus Benchmark

An independent harness that runs Frame over the public repositories Endor Labs
named as their AI-SAST benchmark corpus, from the article
[*"AI SAST Benchmark: 2x More Real Vulnerabilities"*](https://www.endorlabs.com/learn/ai-sast-benchmark-2x-more-real-vulnerabilities).

This is not a reproduction of Endor's benchmark. Endor published the corpus list
but not the commit SHAs, ground-truth labels, tool configurations, prompts, or
run-aggregation logic. This harness scores Frame and Semgrep OSS on the same public
repositories using its own pooled, model-judged ground truth. Its numbers are a
different quantity from Endor's published recall/F1. The article is used for the
corpus list and for the published numbers quoted at the end as context.

## Scope

Endor's corpus is 8 repositories. This benchmark scores the 5 real-world
applications and excludes 3:

| Excluded | Why |
| --- | --- |
| OWASP BenchmarkJava | Synthetic, and already scored in Frame's [main benchmarks](../README.md) (`owasp_java`). |
| doublestar | Go, which Frame does not support. |
| XBOW Validation Benchmarks | Mostly PHP, which Frame does not support. |

The five apps: `anonymous-github`, `demo-netflicks`, `juice-shop`, `webgoat`,
`shopizer`. The machine-readable manifest is [`corpus.yaml`](corpus.yaml).

## Results

Frame pairs a sound symbolic core (taint + separation logic) with an optional LLM
layer for detection, an authorization hunt, and triage. Numbers are on the pooled
ground truth: 191 judge-confirmed vulnerabilities in scope across the 5 apps.
Updated 2026-12-04 after [discussion #10](https://github.com/lambdasec/frame/discussions/10);
the [report](report/frame-ai-sast.md#9-changes-since-the-first-version) lists what changed.

| Scanner | Recall | Precision | F1 |
| --- | :---: | :---: | :---: |
| Frame, symbolic core only | 0.53 | 0.59 | 0.56 |
| Frame, core + LLM layer (Claude Haiku 5.5) | 0.62 | 0.83 | 0.71 |
| Semgrep OSS (`p/default`) | 0.53 | 0.47 | 0.49 |
| Endor AI SAST (published, different GT) | 0.44 | 0.50¹ | 0.47 |

¹ Derived from Endor's published recall (0.435) and F1 (0.465). Endor's numbers use
their own larger, manually-reviewed ground truth. They are quoted for context and
are not comparable to this harness.

Every finding of every tool is judged; findings the judge marks `uncertain` are left
out of precision for every tool alike.
Without juice-shop's 16 `data/static/codefixes/` entries (`--exclude-paths`), recall
is 0.67 for Frame with its LLM layer, 0.58 for the core and 0.55 for Semgrep.

The symbolic core alone is ahead of Semgrep on recall (102 entries against 101),
precision and F1. With the LLM layer, Frame leads on webgoat (54 of 73 against 44),
shopizer (17 of 29 against 14) and demo-netflicks (6 of 6 against 0), is level on
anonymous-github (7 of 11 each) and close on juice-shop (34 of 72 against 36). The LLM
tiers add 19 entries the symbolic findings miss, 17 of which Semgrep misses too.
Triage keeps 144 of the core's 147 true positives and drops 76 of its 104 false
positives.

The full run cost about $3.2 in Haiku 5.5 tokens (81.3M input, 70.3M of it from the
prompt cache, 2.8M output) and took about six hours on one machine. It is one run.

LLM findings stay separate from the proven ones. Symbolic findings are "proven."
LLM findings carry an `llm_detect` or `llm_verified` tier, the latter meaning the
claimed sink is confirmed in Frame's own sink model, cross-file included.

### Caveats

Read these before quoting the numbers.

- The pool was built in July from the findings of two tools, Frame and Semgrep, so it
  favours what those two look for and misses what both missed. About 65 of its 193
  entries came from Frame's July LLM run, which Semgrep as shipped has no way to
  find. The pool is kept fixed so results stay comparable across versions.
- Labels are model-adjudicated. The July Sonnet 5 judge agreed with BenchmarkJava's
  real labels about 89% of the time; the Haiku 5.5 judge that judged the new findings
  agrees with Sonnet on 92% (Frame) and 94% (Semgrep) of the findings both judged.

## The pooled ground truth

Real apps ship no vulnerability labels. So the harness builds a pooled ground truth.
It runs Frame (symbolic and its LLM detection layer) and Semgrep OSS, adjudicates
every finding with an LLM judge (Claude Sonnet 5, via `claude -p`), and keeps the
union of confirmed true positives in [`ground_truth.pooled.json`](ground_truth.pooled.json)
(193 vulnerabilities). It grew from an initial 106 as the LLM detection layer found
vulns neither tool's traditional engine did.

This is a lower bound, not complete ground truth. It holds only vulns that some
engine found and the judge confirmed. Vulnerabilities all engines missed are absent,
so the real count is at least 193. A finding absent from the set is not necessarily
a false positive.

## Running it

```bash
pip install -e ".[scan]"
pip install pyyaml semgrep       # semgrep is optional
```

Clone and pin the repos (the commits are in [`corpus.lock.json`](corpus.lock.json)),
then scan:

```bash
python -m benchmarks.endor_corpus.run_endor_corpus \
  --workspace /tmp/endor-corpus --output /tmp/frame-endor-results --lock
```

Score Frame against the pooled ground truth (recall by file+CWE, precision from
cached judge verdicts):

```bash
python -m benchmarks.endor_corpus.measure_frame --workspace /tmp/endor-corpus \
  --findings-out /tmp/scan_core.json
```

Each application is scanned as a project, as `frame scan` does (`--per-file` scans
file by file, the July method). Add the LLM layer and the authorization hunt (needs
an endpoint, see below):

```bash
python -m benchmarks.endor_corpus.measure_frame --workspace /tmp/endor-corpus \
  --llm-detect --llm-triage --hunt authz --findings-out /tmp/scan_full.json
```

The output names the unjudged and uncertain findings beside each precision figure.
A saved scan is rescored with `--findings FILE`; `--exclude-paths` leaves out the
paths `corpus.yaml` lists (juice-shop's `codefixes/`); `--json` writes the scores
with the run's provenance (commit, clean tree, scan mode, model, triage threshold,
tool-step budget, hunt classes, tokens used).

Findings no verdict covers are judged with [`rejudge.py`](rejudge.py), Claude Haiku
5.5 through the Anthropic Messages API (`ANTHROPIC_API_KEY`), with the July judge's
prompt and code window; `merge` adds the verdicts to `judged_findings.haiku.json`:

```bash
python -m benchmarks.endor_corpus.rejudge prompts --workspace /tmp/endor-corpus \
  --scan /tmp/scan_full.json -o /tmp/prompts.jsonl
python -m benchmarks.endor_corpus.rejudge run /tmp/prompts.jsonl -o /tmp/verdicts.jsonl
python -m benchmarks.endor_corpus.rejudge merge /tmp/prompts.jsonl /tmp/verdicts.jsonl
```

## Using the LLM layer

Frame's detection and triage talk to any OpenAI-compatible `/v1/chat/completions`
endpoint. You can point them at a frontier hosted model or a local one. A stronger
model generally does better, so a hosted frontier model is a reasonable choice if
privacy and cost are not constraints.

The current numbers use Claude Haiku 5.5 through the Anthropic Messages API, which
Frame speaks natively (prompt caching included):

```bash
export FRAME_LLM_BASE_URL=https://api.anthropic.com/v1
export FRAME_LLM_MODEL=claude-haiku-5-5
export FRAME_LLM_API_KEY=...
```

A local model works too. For the first version of these numbers, on Apple Silicon we served
[`mlx-community/Qwen3.6-35B-A3B-OptiQ-4bit`](https://huggingface.co/mlx-community/Qwen3.6-35B-A3B-OptiQ-4bit)
with [mlx-optiq](https://mlx-optiq.com), which supports tool-calling and context
past 16k tokens (both needed for agentic cross-file detection):

```bash
pip install mlx-optiq
# one-time: build the mixed-precision KV-cache config for the model
optiq kv-cache mlx-community/Qwen3.6-35B-A3B-OptiQ-4bit --target-bits 5.0 -o ./kv
# serve OpenAI-compatible, with MTP (multi-token prediction) for ~1.4x faster decode
optiq serve --model mlx-community/Qwen3.6-35B-A3B-OptiQ-4bit \
  --kv-config ./kv/kv_config.json --port 47317 --mtp
```

Then point Frame at the endpoint:

```bash
export FRAME_LLM_BASE_URL=http://localhost:47317/v1
export FRAME_LLM_API_KEY=                                   # empty for local servers
export FRAME_LLM_MODEL=mlx-community/Qwen3.6-35B-A3B-OptiQ-4bit
```

A directory scan gives the agentic `read_file`/`grep` tools the scanned directory as their root
(`--root` names another).

For a hosted model, set `FRAME_LLM_BASE_URL` to the provider's OpenAI-compatible
base, `FRAME_LLM_API_KEY` to your key, and `FRAME_LLM_MODEL` to the model id.

| Env var | Meaning |
| --- | --- |
| `FRAME_LLM_BASE_URL` | OpenAI-compatible base URL |
| `FRAME_LLM_MODEL` | model id |
| `FRAME_LLM_API_KEY` | API key; empty for local servers |

The agent budgets are config-file keys ([usage.md](../../docs/usage.md#configuration)):
`llm.max_tool_steps` (tool-call rounds before a verdict, default 30) and `llm.drop_threshold`
(triage confidence needed to drop a finding, default 0.75).

Both layers are off by default. In code they are `FrameScanner(llm_detect=True,
llm_triage=True)`.

## Files

```
ground_truth.pooled.json          # 193 pooled, judge-confirmed vulns (191 in scope)
ground_truth.<repo>.json          # per-repo Frame verdicts
ground_truth.<repo>.semgrep.json  # per-repo Semgrep detections
judged_findings.json              # July Sonnet 5 verdicts
judged_findings.haiku.json        # every verdict used now: July's plus Haiku 5.5's (the precision cache)
rejudge.py                        # judge new findings with Haiku 5.5
corpus.yaml                       # corpus manifest
```

## The LLM judge

Labels come from [`judge_ground_truth.py`](judge_ground_truth.py), which uses Claude
Code headless (`claude -p`) with Sonnet 5 to adjudicate one finding at a time. It
reads a code window around each finding and returns `true_positive`,
`false_positive`, or `uncertain`. On a BenchmarkJava sample the judge agreed with the
real labels about 89% of the time. Treat it as a fast, imperfect stand-in for manual
review. Labels carry a `claude_code:*` source so they stay distinct from any
hand-validated set. It only sees the tools' findings, so it yields precision, not
recall.

## Endor's published numbers (context only)

Quoted from the article. Not computed here, and not comparable to the results above.

- Endor AI SAST: 192 real vulnerabilities found, 63 unique to it, recall 0.435,
  F1 0.465.
- vs Semgrep OSS: "2x more real vulnerabilities" and "about 60% fewer false
  positives."
- vs Claude (Opus 4.7): precision 0.718 with near-bottom recall.
- vs Codex (GPT-5.5): precision 0.859 with near-bottom recall.

Endor built ground truth by pooling every tool's true positives, de-duplicating by
hand, adding manual-review findings, and verifying each one, across Java, Python,
JavaScript, TypeScript, C#, and Go. Frame's numbers here cannot be compared to
Endor's without the same commits, labels, configurations, prompts, and denominators,
which the article does not publish.

## BenchmarkJava

BenchmarkJava is excluded here. It is synthetic and already scored in Frame's
[main benchmarks](../README.md), which also carry a same-benchmark Frame-vs-Semgrep
comparison via [`compare_benchmarkjava.py`](compare_benchmarkjava.py).
