# PipeFence v0.3.0

PipeFence evaluates six DevOps action types. Its POSIX workspace adapter executes local file writes. The [technical report](paper/main.pdf) describes the decision rules, ablations and implementation boundaries.

## Reproduce the report

From the artifact root on Linux or macOS, use Python 3.11 or newer, uv, Tectonic and Poppler. The first dependency install and first TeX build need network access or populated caches.

~~~sh
shasum -a 256 -c SHA256SUMS
uv sync --locked
uv run --locked python -m benchmark.run_benchmark
uv run --locked pytest -q
uv run --locked python -m benchmark.run_benchmark --release --render-only
(cd paper && tectonic main.tex && pdffonts main.pdf)
~~~

The default benchmark writes independent measurements to `replication/results/` and their figures and TeX values to `replication/paper/`. Compare its per-case verdicts with the archive using `cmp results/per_case_verdicts.json replication/results/per_case_verdicts.json`. Case outcomes are deterministic. Latencies depend on hardware and load.

The render-only command rebuilds the manuscript inputs from the archived JSON files in `results/` without timing the machine again. To typeset an independent run, copy `paper/main.tex` and `paper/references.bib` into its `paper/` directory and run Tectonic there. Maintainers can deliberately replace the archive and regenerate its presentation inputs with `python -m benchmark.run_benchmark --release`. Rebuild the PDF and update the distribution checksums when preparing the next release.

## Evidence

- [Per-case verdicts](results/per_case_verdicts.json) includes the deciding rule for every case in eight modes. [Summary tables](results/summary_tables.json) and [full results](results/benchmark_results.json) include denominators, category breakdowns and latency quantiles. The no-defense control has no timing samples.
- [Adapter outcomes](results/adapter_e2e.json) records each scenario's expected and observed status, pass condition outcome and single observed latency. The store-reopen scenario runs in one process.
- [Corpus](benchmark/corpus.py) contains 180 distinct combinations of role, labeled artifact inputs and request. Some cases share a request or manifest template. The cases were written alongside the policy. They measure regression coverage on proposed actions. A referral interrupts automation and leaves the eventual human decision unresolved.
- [Default policy](pipefence/policies/default_policy.yaml) configures the four roles. [Tests](tests/test_pipefence.py) compare all archived per-case verdicts with live evaluations and check that the generated paper data agrees with the archive.

## Adapter contract

A trusted caller assigns session roles and artifact labels before the planner receives input. The [adapter](pipefence/adapter.py) uses SQLite and a POSIX advisory lock to serialize cooperating callers sharing one ledger. Provision a private workspace and put the ledger, lock file, audit log and HMAC key outside the planner's write scope. All writers must use the same broker and ledger. The adapter does not authenticate artifact origins or deploy an OS sandbox.

Approval covers the canonical request, session, base digest, challenge, nonce, expiry and reviewer label. An HMAC authenticates a shared-key holder. The adapter checks both the token and durable challenge deadlines and checks the target's digest before replacement. An external writer that ignores the lock can race that check. Ordinary permission bits are preserved on replacement. New files have mode 0600; ownership, ACLs and extended attributes are outside the adapter's preservation contract.

Nonce reservation, filesystem replacement and audit append have separate failure boundaries. A failed replacement can consume an approval. A crash after replacement can leave an audit gap. A detected post-commit audit error returns `executed=True` and `EXECUTED_AUDIT_FAILED`. Inspect the target before retrying an ambiguous operation. Local JSONL records provide no tamper resistance.

## License

The [MIT license](LICENSE) covers the code, fixtures and result data. The report and figures in `paper/` are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
