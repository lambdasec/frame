# Examples

Each folder is a small project that shows one part of Frame at work. Its README has the commands to run and what they print. Every example runs offline from data recorded beside it, except where noted below.

```bash
pip install "frame-security[scan]"
cd examples/sca-express        # pick one; its README takes it from there
```

`tests/test_examples.py` reruns each README's commands on every change and fails if the output no longer matches, so what you read is what you get.

## The examples

### [sca-express](sca-express/README.md): dependencies, start to finish

An Express app with a vulnerable lodash and an old Express. It shows the dependency graph, the 37 known vulnerabilities, and that the code calls the vulnerable `lodash.template`. The source scan then proves request data reaches it. Planned one package at a time, the fix needs overrides; solved together with Z3, it needs none. Also: licences, an SBOM and VEX.
*Runs offline.*

### [java-mitigation](java-mitigation/README.md): settings that stop a vulnerability

A Maven service using fastjson and Log4j. Frame finds the Log4j mitigation already set in the Dockerfile, and says why it is only partial. It notices fastjson's complete mitigation is missing, and `--mitigate` writes it and confirms it took effect.
*Runs offline.*

### [pentest_sessions](pentest_sessions/README.md): isolated HTTP test accounts

Two accounts log in through form and JSON requests, read a protected object, and
observe a deliberately vulnerable route. A second walkthrough uses real Chromium
for a CSRF-protected two-step TOTP login, cookie transfer and fresh tokens on writes.
Expired sessions stop before the action.
*Runs locally with no model or external service; the browser walkthrough needs the optional pentest extra and Chromium.*

### [adapt-werkzeug](adapt-werkzeug/README.md): an upgrade that breaks your code

A Flask-style helper on Werkzeug 2. The fix is Werkzeug 3, which removed two functions the code uses. `--verify` runs the tests and rolls the upgrade back; `--adapt` lets a model rewrite the code, and the result is kept only because the tests pass and a re-scan finds nothing new.
*The plan runs offline; the rollback needs pip, and `--adapt` needs a model (`FRAME_LLM_*`).*

### [iac](iac/README.md): Kubernetes manifests, Dockerfiles, Terraform and CloudFormation

A shop's Deployments, a log-collecting DaemonSet, a break-glass debug pod, a Helm chart, the Dockerfiles of its images, its AWS Terraform and a CloudFormation template, checked against the Pod Security Standards as Kubernetes' admission controller checks them, the Docker rules (root user, unverified downloads, floating base images) and the AWS rules (SSH open to the internet through a tfvars value, a public database), plus an organisation's own policy in one TOML file. Shows where each finding points, what is undecided and what it depends on, suppressions, and what Helm templates need.
*Runs offline.*

### [container-image](container-image/README.md): what is inside a Docker image

The package lists of the official `debian:12.0`, `alpine:3.18.0`, `rockylinux:9.4`, `ubi9/ubi:9.4`, `ubi10/ubi:10.0`, Azure Linux 3, openSUSE Leap 15.6 and Chainguard (Wolfi) images, and an application image with pip packages, an npm tree, a jar, and Go and Rust binaries. It shows their known vulnerabilities (OS packages: the same ones OSV's API reports), why Debian's own Python packages are left to Debian's advisories, the fix for each, a CI gate, and an SBOM.
*Runs offline; `--image` on a real image needs Docker.*

### [upgrade-nuget-go](upgrade-nuget-go/README.md): .NET and Go upgrades

A .NET app whose vulnerable MSAL comes through Azure.Identity, and a Go module with old `x/crypto`. NuGet picks the lowest version a range admits, so re-locking fixes nothing; solved with `--registry`, one raised `PackageReference` does it. For Go, the plan names when a fix needs a newer Go than the module declares, and the newest fix the module's own Go can build.
*Runs offline; `--relock` needs the .NET SDK or Go.*

### [vendored-c](vendored-c/README.md): C libraries copied into a repository

A C program with zlib and cJSON copied into `third_party/`, no manifest anywhere. Frame identifies each by the version its own header declares (only when the library's sources are beside it), and a second zlib copy in `vendor/zlib-src/` with no header at all by its files' git blob ids, then matches the 19 known vulnerabilities by release tag.
*Runs offline.*

### [secrets](secrets/README.md): hardcoded credentials

A script writes a small app with credentials where people really leave them: passed to a client, in a request header, as a keyword argument. Frame finds each by its provider's format (GitHub, AWS, Stripe, OpenAI...), and ignores documented example keys and comments. A fixture password in a pytest file is tagged as test code (known from its imports, not its name) and reported as low. The demo also builds a git repo, so `frame history` finds a credential that was deleted from the code but is still in the history.
*Runs offline.*

### [java-allocation](java-allocation/README.md): sizes a peer chose

Three Apache Kafka methods (CVE-2026-114349, CVE-2026-111551), reduced from the commits before and after their fixes: a length or count read off the wire sizes a buffer or a list with nothing bounding it, so a tiny message makes the JVM allocate gigabytes. Frame finds all three before the fixes and nothing after; the record reader's size comes from Kafka's own `ByteUtils`, which the `kafka-protocol` pack teaches.
*Runs offline.*

### [npm-backport](npm-backport/README.md): a fix you cannot upgrade to

minimist 1.2.5 with its critical prototype pollution: `--backport` applies the advisory's own fix commit to the installed version as a patch-package patch (of the four commits the advisory links, only the one for the 1.x line applies). The advisory's proof of concept pollutes before and not after.
*Runs offline (the OSV record and commits are recorded); the proof needs npm.*

### [c-memory-pack](c-memory-pack/README.md): a C project's own allocator

A C file that allocates from the project's own pool, logs through its own helper and stops through its own `fatal`. A four-line pack (`[[function]]` facts) lets the memory analysis follow them as it follows `malloc`, `free` and `exit`: the use after free appears, and a false uninitialised-read report on the path `fatal` never returns from goes away.
*Runs offline.*

### [ai-apps](ai-apps/README.md): LLM apps and MCP servers

Apps using OpenAI, Anthropic, LangChain and MCP, in Python and TypeScript, each beside a safe twin. Shows untrusted input reaching a model's system prompt (prompt injection), model output run as a shell command or code, and MCP tool arguments reaching a shell or SQL.
*Runs offline.*

### [iac-multicloud](iac-multicloud/README.md): Azure and Google Cloud Terraform

Network security groups and VPC firewall rules decided in each cloud's own rule order, plus storage and database settings, on an Azure and a Google Cloud configuration.
*Runs offline.*

### [malicious-packages](malicious-packages/README.md): advisories with no fix to take

A malicious PyPI release, an unmaintained crate, and the Python start-up hooks inside an image. Shows the advice changing with the advisory's kind (remove or pin away, and rotate credentials) and every `.pth` line and `sitecustomize` that runs at interpreter start, with the package that installed it.
*Runs offline.*

### [container-runtimes](container-runtimes/README.md): the JDK an image installs from a tarball

JDK `release` files from three official images, which no package database lists. The two HotSpot builds are matched against OpenJDK's own advisories; the OpenJ9 one is reported, not matched, since those advisories describe HotSpot.
*Runs offline.*

### [business-logic](business-logic/README.md): is the number the caller sends bounded?

A Flask shop where a quantity is stored as sent, a second route checks it, and a third guard lets NaN through. The engine decides each bound with Z3 and names the value that gets through, then an `[[invariant]]` entry keeps the rule checked on every scan, with no model.
*Runs offline.*

### [engine-query](engine-query/README.md): asking the engine with `frame query`

The questions an agent asks while reviewing a three-route app (who calls a function, where its data comes from, a handler's siblings, whether an admin check guards a line), answered by the engine with no model, plus `--serve` to keep the index warm between edits.
*Runs offline.*

### [configs](configs/README.md): configuration files

A minimal config, an AI one, a dependencies one and an unattended authorization hunt, with what a scan does under each: the precedence order, a misspelt key named as an error, and a retired variable warned about.
*Runs offline.*

## More

- One vulnerable app and its safe twin for every supported framework: [benchmarks/exemplars/frameworks](../benchmarks/exemplars/frameworks). These measure Frame (every finding is labelled) rather than walk you through a feature.
- The quickstart's three-file Flask app, where the vulnerability spans files: [benchmarks/exemplars/quickstart](../benchmarks/exemplars/quickstart).
- Every command and option: [docs/usage.md](../docs/usage.md); dependencies in depth: [docs/dependencies.md](../docs/dependencies.md).

To add an example: make the folder with its README, record its offline data with `python examples/record_offline.py examples/<name>` (after `frame kb pull --advisories`), and add a test to `tests/test_examples.py`.
