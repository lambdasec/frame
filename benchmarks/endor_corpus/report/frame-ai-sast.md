---
layout: post
title: "Frame: Grounding LLM Vulnerability Detection with a Sound Separation-Logic Core"
date: 2026-07-02
last_modified_at: 2026-12-05
description: "A neuro-symbolic SAST that pairs a sound symbolic core with a verified, tiered LLM layer. On the Endor Labs real-world corpus, Frame with its LLM layer (Claude Haiku 5.5) reaches 0.71 recall at 0.85 precision against Semgrep's 0.55/0.47; the symbolic core alone reaches 0.55/0.59."
---

> **Updated 2026-12-05.** The benchmark was redone after the feedback in
> [discussion #10](https://github.com/lambdasec/frame/discussions/10), with Frame 1.4.0. What changed in the method and why is in
> [Section 9](#9-changes-since-the-first-version). Every number below is from the new run;
> the July numbers are not mixed in.

## Abstract

Static application security testing lives with a tension between recall and precision. Sound symbolic analyzers are precise but miss vulnerabilities that depend on context, unknown frameworks, or flows that span files. Pattern scanners cast a wider net and pay for it in false positives. Pure-LLM scanners are broad but ungrounded and non-deterministic. Frame is a neuro-symbolic SAST built around one idea: keep a sound symbolic engine as the backbone, add an LLM for breadth, and have the symbolic engine ground and verify what the LLM proposes. The symbolic core does taint analysis and separation-logic verification with Z3. An optional LLM layer detects vulnerabilities the core misses, including cross-file flows, via an agentic loop that reads and greps the repository, and hunts for broken access control handler by handler. It checks each proposal against the core's own sink model and tiers findings so LLM output is never confused with proven results. A final pass triages away false positives. On the Endor Labs real-world corpus (five production applications, 187 model-judged pooled vulnerabilities in scope), Frame with its LLM layer reaches 0.71 recall at 0.85 precision (F1 0.77) against Semgrep OSS's 0.55 / 0.47 / 0.50. The symbolic core alone reaches 0.55 recall at 0.59 precision (F1 0.57), ahead of Semgrep on all three. The LLM layer uses Claude Haiku 5.5 and cost about $3 for the whole corpus. We report the limitations of the evaluation candidly, including that the pooled ground truth was built from the findings of Frame and Semgrep only.

## 1. Introduction

A security scanner that a developer trusts has to be both precise and thorough. In practice tools sit at one end of that trade-off. Sound symbolic analysis proves properties and stays precise, but it only finds what its models can express: a taint spec it lacks, a framework it does not know, or a flow that crosses a file boundary the analysis did not follow. Pattern-based scanners match syntactic signatures across everything, so they surface more but bury the real findings in noise. A third option, prompting a large language model to find bugs, is broad and context-aware but ungrounded: it hallucinates flows, it is non-deterministic, and it offers no proof.

Frame takes a neuro-symbolic position. The symbolic engine is the sound backbone and stays the default. An LLM is added for what it is good at, breadth and context, and the symbolic engine is used to ground it. Concretely:

- The LLM detects vulnerabilities the symbolic core misses. For flows that span files it runs as an agent with `read_file` and `grep` tools over the repository.
- An authorization hunt audits the request handlers the engine maps, a few at a time, for missing or broken access checks.
- Every LLM finding is checked against Frame's own sink model. A finding whose claimed sink is one the symbolic engine recognizes is promoted to a higher-confidence tier. LLM output and proven symbolic output are never merged into one undifferentiated list.
- A triage pass drops confident false positives, recovering precision.

This report describes the architecture, the implementation, and an evaluation on real-world code. Contributions:

1. A neuro-symbolic SAST design where the symbolic engine grounds and tiers LLM findings rather than the LLM overriding the symbolic result.
2. An agentic, cross-file detection loop that runs against any OpenAI-compatible endpoint or the Anthropic Messages API.
3. Symbolic sink-verification of LLM claims, including the cross-file case.
4. A real-world evaluation with an explicit, honest account of its limitations, and a harness that records enough provenance to reproduce it.

The headline is one table. Everything after it is how we got there and why the numbers should be read with care.

| Scanner | Recall | Precision | F1 |
|---|:---:|:---:|:---:|
| Frame, symbolic core only | 0.55 | 0.59 | 0.57 |
| Frame, core + LLM layer (Claude Haiku 5.5) | 0.71 | 0.85 | 0.77 |
| Semgrep OSS (`p/default`) | 0.55 | 0.47 | 0.50 |
| Endor AI SAST (published, different ground truth) | 0.44 | 0.50 | 0.47 |

## 2. Motivating examples

**Precision: a finding that is real-looking but not real.** A taint engine reports a flow when request data reaches a sink. Whether that flow matters depends on more than the flow. The symbolic core's most common false positive on this corpus is NoSQL injection: request data reaches a MongoDB query, but as a string (`opt.owner + "/" + opt.repo`, or an id Mongoose casts to an ObjectId), and a string cannot carry an operator such as `{$ne: null}`. A tool that reports them is not wrong about the data flow; it is wrong about the consequence. Triage exists to remove them.

**Recall: a vulnerability the symbolic engine cannot express.** Consider this handler from the C# application in the corpus ([`DotNetFlicks.Web/Controllers/MovieController.cs`](https://github.com/Contrast-Security-OSS/demo-netflicks/blob/2c3dd095c3f9e18d44940678fe68e9ff60f7a740/DotNetFlicks.Web/Controllers/MovieController.cs#L82)):

```csharp
/*Sprinkle on some CSRF
 *[ValidateAntiForgeryToken]
*/
[HttpPost]
public ActionResult Edit(EditMovieViewModel vm)
{
    ...
}
```

This is a state-changing POST action whose anti-forgery-token attribute has been commented out. It is a cross-site request forgery vulnerability (`CWE-352`). No taint reaches a sink here; the bug is the absence of a control, expressed as a comment. A symbolic engine has nothing to prove. A reader who understands ASP.NET sees it at once. This is the kind of finding the LLM layer is meant to add, and in this run it does.

**Why not just prompt an LLM.** Endor Labs' own published comparison puts a strong general model (Claude Opus 4.7) at 0.718 precision with near-bottom recall on this corpus. Broad prompting alone is neither complete nor grounded. The design question is not "LLM or symbolic" but "how does the symbolic engine keep the LLM honest."

## 3. Architecture

<p align="center"><img src="assets/fig1_architecture.svg" alt="Frame architecture" width="720"></p>

Source code is parsed by a per-language frontend into SIL, Frame's intermediate representation. From SIL the two layers proceed.

**Symbolic core (always on).** Taint analysis tracks untrusted data from sources to sinks; separation logic reasons about the heap; Z3 discharges the resulting queries. A directory scan analyses the project as a whole, following taint across imports. What survives is a set of proven findings. This layer reports a taint-to-sink vulnerability only when it can construct the flow. It is the default, and it is unchanged by anything the LLM layer does.

**LLM detection (optional).** On security-relevant files the model is asked, with the file in context, to report genuine vulnerabilities as structured JSON. The model runs as an agent: it may call `read_file` and `grep` to inspect other files (helpers, callers, configuration, sinks defined elsewhere) before deciding. This is how cross-file flows are found.

**Authorization hunt (optional).** Broken access control turns on intent, which taint analysis cannot see. The hunt groups the request handlers the engine maps into small units and gives each unit a fresh agent, with the engine itself as a tool (handler facts, callers, guards on a path). A finding must state the invariant it breaks and a request that violates it.

**Symbolic verification and tiering.** Each LLM finding is checked against Frame's own sink model. Frame collects the sinks its symbolic layer recognizes, in the reported file and in every file the agent read, and asks whether a sink of the finding's vulnerability class sits at the claimed location. If so, the finding is promoted to the `llm_verified` tier: the LLM supplied a flow the symbolic engine could not complete, but the dangerous operation at the end of that flow is one Frame independently recognizes. Findings that do not ground stay in the lower `llm_detect` tier. Proven symbolic findings are never relabeled.

**Triage (optional).** A final pass asks the model whether each finding is a true positive and drops the ones it rejects with high confidence. When detection and triage are both enabled, detection runs first so that triage also filters the noisier detection output.

The invariant across the layers: the LLM proposes, the symbolic engine verifies, and no LLM output is presented as proven. A user can act on the symbolic findings with the same confidence as before and treat the LLM tiers as leads of graded strength.

## 4. Implementation

The LLM layers speak to any OpenAI-compatible `/v1/chat/completions` endpoint, or to the Anthropic Messages API directly (which caches prompts). The results in this report use Claude Haiku 5.5 through the Messages API:

```bash
export FRAME_LLM_BASE_URL=https://api.anthropic.com/v1
export FRAME_LLM_MODEL=claude-haiku-5-5
export FRAME_LLM_API_KEY=...
python -m benchmarks.endor_corpus.measure_frame --workspace /tmp/endor-corpus \
  --llm-detect --llm-triage --hunt authz
```

A local model works the same way; the first version of this report used `mlx-community/Qwen3.6-35B-A3B-OptiQ-4bit` served with [mlx-optiq](https://mlx-optiq.com). We moved to a hosted model for this run because its numbers are cheaper for others to reproduce exactly.

**Cost.** The full run over the five applications sent 77.8M input tokens, 66.5M of them served from the prompt cache, and received 2.9M output tokens: about $3.2 at Haiku 5.5's prices. Judging the findings no earlier run had produced cost under $0.10. The run took about seven hours on one machine, with model calls made one at a time.

Detection uses structured JSON output and fails safe: any transport or parse error yields no findings rather than a guess. A candidate filter keeps a scan tractable by sending the model only files whose translated program has a source or a sink, or a call whose receiver Frame cannot type but whose method a framework pack makes a sink. The layers are off by default and are enabled with `frame scan --ai` or `FrameScanner(llm_detect=True, llm_triage=True)`.

## 5. Evaluation methodology

**Corpus.** We use the five real-world applications Endor Labs named in their public AI-SAST benchmark: `anonymous-github`, `demo-netflicks`, `juice-shop`, `webgoat`, and `shopizer`, pinned to the commits in [`corpus.lock.json`](../corpus.lock.json). We exclude the three non-application entries in their list: OWASP BenchmarkJava (synthetic, and already covered by Frame's main benchmarks), `doublestar` (Go, unsupported), and the XBOW set (mostly PHP, unsupported).

**Scope.** One rule decides what counts, applied alike to Frame's findings, Semgrep's findings and the ground truth: application code only, so no tests, no generated or minified files, and no vendored directories (`node_modules`, `vendor`, `dist`, ...). Two ground-truth entries fall outside it.

**Pooled ground truth.** Real applications ship no labels. In July we built a pooled ground truth: run Frame (symbolic and its LLM detection layer) and Semgrep OSS, adjudicate every finding with an LLM judge (Claude Sonnet 5, one finding at a time, reading a window around each), and keep the union of confirmed true positives. The result is 193 vulnerabilities. This is a lower bound. It contains only vulnerabilities some engine found and the judge confirmed; anything all engines missed is absent, so a finding outside the set is not necessarily a false positive. In this update four juice-shop NoSQL entries were removed after a code review showed the value cannot carry an operator (each is kept in the file with `"status": "removed_on_review"` and the evidence), which leaves 189 confirmed entries, 187 in scope.

| Repository | Language(s) | Pooled vulns in scope |
|---|---|:---:|
| [webgoat](https://github.com/WebGoat/WebGoat) | Java, JS/TS | 73 |
| [juice-shop](https://github.com/juice-shop/juice-shop) | JS/TS | 68 |
| [shopizer](https://github.com/shopizer-ecommerce/shopizer) | Java, JS/TS | 29 |
| [anonymous-github](https://github.com/tdurieux/anonymous_github) | JS/TS | 11 |
| [demo-netflicks](https://github.com/Contrast-Security-OSS/demo-netflicks) | C#, JS | 6 |
| **Total** | | **187** |

**Judging precision.** Every finding every tool reports is judged; none is left out of precision for lack of a verdict. New findings are judged by Claude Haiku 5.5 with the same prompt and code window as the July Sonnet 5 judge. On the findings both judged, Haiku agrees with Sonnet on 92% of Frame's and 94% of Semgrep's. Findings the judge marks `uncertain` are left out of precision, for every tool alike.

**Matching.** A finding matches a ground-truth entry on the same file and the same CWE. We match on file and CWE rather than exact line because two tools routinely report the same vulnerability at different lines (the query is built on one line and executed several lines later). Closely equivalent CWE families are normalized (for example `CWE-73` and `CWE-22`, `CWE-639` and `CWE-862` as access control, or `CWE-89`, `CWE-943` and `CWE-94` as query injection) so no tool is penalized for a labeling choice; `--exact-cwe` scores the CWE as written instead. Recall is matched entries over 187; precision is true positives over judged findings.

**One run.** The LLM layer is non-deterministic and this is a single run. We report it as such rather than picking the best of several.

## 6. Results

**Main comparison.** Figure 2 shows recall, precision, and F1 for each configuration.

<p align="center"><img src="assets/fig2_scoreboard.png" alt="Scoreboard" width="720"></p>

Frame beats Semgrep OSS on all three axes, with the symbolic core alone (103 entries found against Semgrep's 102, precision 0.59 against 0.47) and clearly with its LLM layer (132 entries, precision 0.85). Matching the CWE as written rather than by family, recall is 0.63 for Frame with its LLM layer and 0.51 for Semgrep. Endor's published numbers are shown for context only and are hatched, because they are computed on Endor's own larger, many-tool, manually-reviewed ground truth, a different denominator that is not comparable to this harness.

**Where the LLM layer helps.** Figure 5 breaks recall down by repository. Inside the full run, the symbolic findings match 99 entries and the LLM tiers add 33 more; 29 of those 33 are vulnerabilities Semgrep also misses. The gap between each bar and the ground-truth marker is what Frame did not find. Across the corpus, 37 of the 187 entries are matched by neither Frame nor Semgrep in this run. All 37 were found by Frame in July, by its symbolic core or its LLM run then; an LLM layer on a different model does not rediscover the same findings one for one.

<p align="center"><img src="assets/fig5_per_repo.png" alt="Per-repository coverage" width="700"></p>

Frame leads on every application: webgoat (57 against Semgrep's 44 of 73), juice-shop (45 against 37 of 68), shopizer (15 against 14 of 29), anonymous-github (9 against 7 of 11) and demo-netflicks (6 against 0 of 6). Without juice-shop's `codefixes/` snippets, recall is 0.71 for Frame with its LLM layer, 0.60 for the core and 0.57 for Semgrep.

**Compared with the setup in discussion #10.** In the discussion another tool was scored on this pool with all 193 entries and only the five CWE folds of July. Scored the same way, Frame with its LLM layer reaches 0.64 recall at 0.84 precision (F1 0.73), against that tool's 0.61 / 0.71 / 0.66 with its file-by-file pass, for about $3.2 of model tokens against about $67. Per application, Frame finds 51, 43, 14, 9 and 6 entries (webgoat, juice-shop, shopizer, anonymous-github, demo-netflicks) against its 53, 40, 11, 9 and 5. Its precision was judged by Sonnet 5, Frame's by Haiku 5.5.

**Triage.** Figure 4 shows what triage did to the symbolic core's own findings, matched one for one between the core-only run and the full run. Of 147 true positives it kept 143; of 104 false positives it dropped 78. The core's precision moves from 0.59 to 0.85.

<p align="center"><img src="assets/fig4_triage.png" alt="Triage effect" width="720"></p>

**Verification.** Figure 6 shows precision by LLM tier. The sink-verified tier is 26 true positives against 4 false positives (0.87); the unverified tier is 239 against 43 (0.85). After triage the gap between the tiers is small, so on this corpus verification mostly tells the user which LLM findings end in a sink Frame knows, rather than separating good findings from bad. The unverified tier is kept because many real findings are in classes Frame has no sink model for, such as missing authorization.

<p align="center"><img src="assets/fig6_verification.png" alt="Sink-verification" width="520"></p>

## 7. Case studies

**7.1 Triage removes a context false positive.** The symbolic core's largest false-positive class is NoSQL injection: 49 of its findings in anonymous-github and juice-shop are queries whose tainted value is always a string, built by concatenation or cast to an ObjectId, so it cannot carry an operator. Triage, reading the surrounding code, rejects most of them. This is the mechanism behind the 78 dropped false positives in Figure 4.

**7.2 An LLM finding the engine now proves.** From webgoat ([`SqlInjectionLesson5.java`](https://github.com/WebGoat/WebGoat/blob/0fec33936a472330718f3e2eb000694f31633b4d/src/main/java/org/owasp/webgoat/lessons/sqlinjection/introduction/SqlInjectionLesson5.java#L55)):

```java
public AttackResult completed(String query) {   // request-derived parameter
    createUser();
    return injectableQuery(query);
}
protected AttackResult injectableQuery(String query) {
    try (Connection connection = dataSource.getConnection()) {
        try (Statement statement = connection.createStatement(...)) {
            statement.executeQuery(query);        // sink
            ...
```

In the first version only the LLM layer reported this: the symbolic engine did not know what `dataSource.getConnection()` returns, because `dataSource` is a project class (`LessonDataSource`) declared in another file. A directory scan now reads every Java class's declared return types and supertypes first, so the call is typed as a `java.sql.Connection` and the symbolic core proves the flow on its own. This is the loop the design is meant to support: what the LLM finds and the judge confirms becomes a precise model in the engine.

**7.3 Agentic detection follows a flow across files.** Detection was run on a handler that delegates to a helper in another file:

```javascript
// route.js
const helper = require('./dbHelper');
app.get('/products', (req, res) => {
  const term = req.query.q;          // attacker-controlled
  helper.searchProducts(term, res);  // delegated to another file
});
```

```javascript
// dbHelper.js
exports.searchProducts = (term, res) => {
  const sql = "SELECT * FROM products WHERE name LIKE '%" + term + "%'";  // sink
  db.query(sql, (e, rows) => res.json(rows));
};
```

The recorded tool-call trace, verbatim:

```
read_file  { "path": "dbHelper.js" }
    -> const db = require('./db');
       exports.searchProducts = (term, res) => {
         const sql = "SELECT * FROM products WHERE name LIKE '%" + term + "%'";
         db.query(sql, ...);
grep       { "pattern": "db\\.query" }
    -> dbHelper.js:4: db.query(sql, (e, rows) => res.json(rows));

finding: CWE-89 at route.js:4  (tier: llm_detect)
  "User-controlled input req.query.q is directly concatenated into a SQL
   string without parameterization, enabling SQL injection via the
   searchProducts function in dbHelper.js."
```

The source and the sink are in different files. The agent read the helper, confirmed the sink with a grep, and reported the flow, three model calls end to end.

**7.4 C#: the engine and the LLM together.** demo-netflicks is an ASP.NET application whose logic is in C#. Semgrep reports no true positives on it. Frame's symbolic C# analysis now finds four of its six entries: a command injection and a path traversal in the sign-in manager, a path traversal in the account manager, and an XXE in the person manager. The LLM layer adds the other two, the commented-out anti-forgery token from Section 2 (`CWE-352`) and this SQL injection ([`DotNetFlicks.Accessors/Accessors/MovieAccessor.cs`](https://github.com/Contrast-Security-OSS/demo-netflicks/blob/2c3dd095c3f9e18d44940678fe68e9ff60f7a740/DotNetFlicks.Accessors/Accessors/MovieAccessor.cs#L56)), which sink verification promoted to `llm_verified`:

```csharp
_db.Database.ExecuteSqlRaw(
    "INSERT INTO UserSearches ([UserId],[SearchTerm]) Values ('"
    + request.UserId + "','" + request.Search + "')");
```

## 8. Threats to validity

**A pool built from two tools.** The ground truth is the judge-confirmed union of what Frame and Semgrep found in July. It favours the kinds of vulnerability those two tools look for, it misses everything both missed, and about 65 of its 193 entries came from Frame's July LLM run, which Semgrep as shipped has no way to find. Semgrep's recall is measured against a denominator Frame helped grow. We kept the pool fixed apart from the four entries a code review removed, so the update is comparable with the first version; a pool from many tools, as Endor built, would be a fairer denominator.

**Model-adjudicated labels.** Ground truth and precision are judged by LLMs, not by hand. The Sonnet 5 judge agreed with BenchmarkJava's real labels about 89% of the time; the Haiku 5.5 judge agrees with Sonnet on 92 to 94% of the findings both judged. That second figure is agreement between two models, not accuracy against people. Treat every number as resting on both.

**Non-determinism.** The LLM layers are non-deterministic and this is one run. The symbolic core is deterministic; the LLM tiers are not, which is one reason they are opt-in and clearly separated.

**Generalization.** Five applications in three languages are a start, not a population. The C# result in particular rests on one application with six entries.

## 9. Changes since the first version

The first version of this report (July 2026) was questioned in [discussion #10](https://github.com/lambdasec/frame/discussions/10). We redid the benchmark with Frame 1.4.0. What changed:

- **Every finding is judged.** In July, findings with no cached verdict were left out of precision. Now none is: the new findings were judged with Haiku 5.5, and the harness prints the count of unjudged findings beside every precision figure.
- **One scope for everyone.** Tests, generated and minified files and vendored directories are out of scope for Frame, Semgrep and the ground truth alike. July's Semgrep precision (0.40) counted Semgrep findings in vendored code that Frame's were not; with the same scope it is 0.47.
- **`codefixes/`.** juice-shop ships 16 ground-truth entries in `data/static/codefixes/`, the vulnerable snippets of its coding challenges. They are real vulnerable code in the repository, so they stay in by default; `--exclude-paths` scores without them. Without them, recall is 0.71 for Frame with its LLM layer, 0.60 for the core and 0.57 for Semgrep.
- **Four entries removed on review.** Four juice-shop NoSQL entries (`routes/wallet.ts`, `address.ts`, `captcha.ts`, `resetPassword.ts`) pass a value that cannot carry an operator. They stay in the pool file marked `removed_on_review`, with the evidence, and are not scored.
- **CWE families.** Scoring treats a MITRE parent and child as one family (CWE-338 and CWE-330, CWE-614 and CWE-319, CWE-328 and CWE-327, CWE-1004 and CWE-732), access control as one (CWE-284, 285, 639, 862, 863), and query injection as one (CWE-89, 90, 643, 652, 943, 94, 95), the same for every tool, because the same flaw is labelled either way. `--exact-cwe` scores the CWE as written: recall is then 0.63 for Frame with its LLM layer and 0.51 for Semgrep.
- **Project scans.** The harness scans each application as a project, as `frame scan` does, so taint follows imports across files. `--per-file` reproduces the July method. Run with the July commit and the July judge, the harness reproduces the July core numbers (0.38 recall, 0.45 precision).
- **Provenance and cost.** Each run records the Frame commit, whether the tree was clean, the scan mode, the model, the triage threshold, the tool-step budget, the hunt classes and the tokens used. The cost of this run is in Section 4.
- **Semgrep.** The baseline is `p/default`, a registry ruleset that changes over time. Semgrep's July detections are reused unchanged; the harness now records the Semgrep version and keeps the SARIF.
- **Engine improvements** (each with tests, none specific to this corpus): Sequelize instances bound through factories and typed setters; MarsDB queries and `serve-index` directory listings as sinks; a call written inside a Java array index is analysed (`SECRETS[new Random().nextInt(n)]`); Java calls on project classes typed by their declared return types; Java and C# `catch` blocks lowered correctly when the `try` body always returns; exception text reaching a response reported as CWE-209; stack traces printed by debugging code reported as CWE-489, whatever the caught type; Spring Security's `csrf().disable()` reported by default; Java field initializers that make a call analysed like code; cipher names read through `final` String fields, and CBC with padding treated as a weak mode; a reflected `Access-Control-Allow-Origin` reported as CWE-942; request data under MongoDB's `$where`, `$function` or `$accumulator` reported as code injection (CWE-94), since the server runs it as JavaScript; a regex that pins a value to one literal treated as an equality guard; name-based secret checks skipped in bundled third-party JavaScript; the LLM layer also reads files with a call whose method a framework pack makes a sink when Frame cannot type its receiver.

## 10. Related work

SMT-based separation logic reduces heap reasoning to first-order queries (the heap-as-array encoding), which is the basis of Frame's symbolic core. Symbolic and abstract-interpretation analyzers such as Infer and Grasshopper prove memory and shape properties. Pattern-based scanners such as Semgrep and CodeQL match syntactic and dataflow signatures at scale. A growing line of work prompts LLMs to find vulnerabilities directly; Endor Labs' AI-SAST benchmark reports both an LLM-driven detector and traditional baselines on real-world code. Frame differs from the pure-LLM line by keeping a sound symbolic engine as the backbone and using it to verify and tier LLM output. It differs from the symbolic line by using an LLM to reach findings the symbolic models cannot express.

## 11. Conclusion

Sound symbolic analysis and LLMs are complementary. Kept apart, each has a known failure mode: the symbolic engine misses what its models cannot express, and the LLM invents what it cannot prove. Frame puts them together with the symbolic engine in charge of the truth: it detects with the LLM, verifies with the symbolic sink model, tiers so nothing is confused with a proof, and triages away the noise. On real-world code the symbolic core alone now edges past a mature pattern scanner's recall at higher precision, and with the LLM layer the result is much higher recall and precision, for about $3 of a small hosted model, with every finding either proven or clearly labeled. The pool it is measured on was built from two tools; we would rather state that than hide it.

Artifacts, the pooled ground truth, every judge verdict, and the harness are in the [Frame repository](https://github.com/lambdasec/frame).
