# Operation BlackEcho

**Stage the breach. Prove the defense.**

BlackEcho is not a ninth security tool. It is the integration and validation
layer for the eight-tool REV3R5ED defensive cybersecurity ecosystem: a
reproducible, end-to-end incident investigation lab.

One synthetic breach — phishing email → user execution → PowerShell →
persistence → network activity — is investigated by every specialist tool,
then reconstructed into a single defensible incident narrative with
ground-truth scoring.

## The eight tools

| Stage | Tool | What it contributes |
|-------|------|---------------------|
| 1 | [PhishScope](https://github.com/REV3R5ED/PhishScope) | Email headers, auth, URLs, attachments, impersonation |
| 2 | [MetaTrace](https://github.com/REV3R5ED/MetaTrace) | Image EXIF/metadata, anomaly review |
| 3 | [HuntForge](https://github.com/REV3R5ED/HuntForge) | Process lineage, PowerShell, persistence, timeline, ATT&CK |
| 4 | [LogLens](https://github.com/REV3R5ED/LogLens) | Log parsing, anomaly scoring, event summaries |
| 5 | [NetScope](https://github.com/REV3R5ED/NetScope) | DNS/TLS/address/path context |
| 6 | [SentinelKit](https://github.com/REV3R5ED/SentinelKit) | IOC extraction, enrichment, STIX export |
| 7 | [AegisForge](https://github.com/REV3R5ED/AegisForge) | Case evidence, PCAP context, correlation, reporting |
| 8 | [AutoOPS](https://github.com/REV3R5ED/AutoOPS) | Environment health, operational validation |

Pinned tool commits: [`manifests/tool-versions.json`](manifests/tool-versions.json)

## The report

Every run produces a Markdown and HTML analyst report
(`reports/blackecho-report.md`).

## How it works

```
evidence/  →  runners/  →  normalized/  →  correlation/  →  reports/
(synthetic)   (8 tools)    (common JSON)    (timeline+links)   (analyst report)
                  ↑
            ground-truth/ (never read by tools)
                  ↓
               scoring/ (coverage, false positives, misses)
```

1. **Evidence factory** generates deterministic, benign synthetic evidence
   with SHA-256 manifests.
2. **Runners** execute each tool at its pinned commit, capturing stdout,
   stderr, exit codes, and native JSON.
3. **Normalization** converts native output into the common entity contract
   (`schemas/`: Finding, IOC, Artifact, Event, Host, User, Evidence).
4. **Correlation** links email → attachment → endpoint → logs → network →
   IOCs → case into one timeline.
5. **Scoring** compares recovered findings against ground truth: coverage,
   false positives, misses. A tool reporting "not observable" for
   out-of-scope evidence is scored separately from a miss.
6. **Report** reads like an analyst case report, generated from actual run data.

## Safety

All evidence is synthetic or safely generated. No live malware, no real
credentials, no exploit deployment, no harmful infrastructure. See
[SCENARIO.md](SCENARIO.md).

## How to run a scenario

### Prerequisites

- Python 3.10+.
- The eight tools installed at their pinned commits — see
  `manifests/tool-versions.json` for the exact SHAs. Runners look for the
  CLIs on `PATH` (plus a venv `bin` directory, see `runners/base.py`).
- A terminal in the repository root: every stage uses paths relative to
  the repo root, so run all commands from here.

### Full run (one command)

```bash
# 1. Generate evidence, run all 8 tools, normalize, correlate, score, report
python3 run_blackecho.py
# 2. Read the report
open reports/blackecho-report.md
#    (scoring summary: scoring/results.json)
```

`run_blackecho.py` runs six stages in order — `evidence`, `runners`,
`normalize`, `correlate`, `score`, `report` — and stops at the first
stage that fails (non-zero exit).

### Re-running parts

```bash
# Reuse existing evidence, re-run everything after it
python3 run_blackecho.py --skip-evidence
# Start again from one stage (evidence| runners | normalize | correlate | score | report)
python3 run_blackecho.py --from-stage normalize
```

### Running a single stage by hand

```bash
python3 evidence_factory.py            # regenerates evidence/ + manifest.json
python3 normalize.py                   # runners/output/*-native.json -> normalized/<tool>.json
python3 correlate.py                   # -> correlation/timeline.json, relationships.json
python3 score.py                       # -> scoring/results.json (prints coverage)
python3 report.py                      # -> reports/blackecho-report.md (+ .html)
```

### What a run produces

| Output | Contents |
|---|---|
| `evidence/` | Synthetic evidence + `manifest.json` (SHA-256 per file) |
| `runners/output/<tool>/` | Per-tool `*-argv.json`, `*-stdout.txt`, `*-stderr.txt`, `*-meta.json`, `*-native.json` |
| `normalized/<tool>.json` | Envelope records in the common contract |
| `correlation/timeline.json`, `correlation/relationships.json` | Cross-tool timeline and links |
| `scoring/results.json` | Coverage %, false positives, misses, tools reporting |
| `reports/blackecho-report.md` (+ `.html`) | Analyst-style final report |

### The scenario under test

The incident is the Northstar Meridian breach in
[`SCENARIO.md`](SCENARIO.md): a vendor-invoice phishing email, a
`WINWORD.EXE → powershell.exe` chain, a Registry Run key
(`T1547.001`), DNS/TLS to `invoice-portal-updates.example` /
`203.0.113.44`, and a benign-looking payload placeholder. The evidence
deliberately mixes signal with noise (legitimate vendor mail, an admin
PowerShell session, update checks) — a lab where everything is
malicious tests nothing. Ground truth lives in
`ground-truth/incident.json` and is **for scoring only: tools must
never read it during analysis** (enforced by a test).

### Scoring thresholds

`tests/test_blackecho.py` requires the last full run to show
coverage ≥ 75%, at most 2 false positives, and all 8 tools reporting.
Those checks need a completed pipeline run: on a fresh checkout they
skip with a clear message until `run_blackecho.py` has produced the
outputs.

## Tests

```bash
python3 -m pip install pytest
pytest -q
```

- `tests/test_blackecho.py` — pipeline checks (need a full run; skipped
  on a fresh checkout, see above).
- `tests/test_normalize.py` — unit tests for the normalizer: deterministic
  IDs, envelope contract, empty-runner-output behaviour.
- `tests/test_manifest_groundtruth.py` — pinned-manifest and ground-truth
  structure: 8 tools, 40-hex SHAs, expected ATT&CK IDs.
- `tests/test_scoring.py` — scoring logic on synthetic normalized
  records: full coverage, false-positive counting.

## Repository layout

```
README.md  SCENARIO.md  architecture/
manifests/tool-versions.json   # Phase 0: pinned tool SHAs
evidence/      # Synthetic evidence by type (email, endpoint, logs, ...)
ground-truth/  # Authoritative incident.json — tools never read this
expected-findings/  # Per-tool expected outputs
runners/       # 8 tool adapters (capture native output)
normalized/    # Common-contract JSON entities
correlation/   # Timeline + cross-tool relationships
reports/       # Analyst-style final report
tests/         # pipeline checks + normalizer/manifest/scoring unit tests
```

## Status

| Phase | Deliverable | State |
|-------|-------------|-------|
| 0 | Portfolio gate (8 repos green, SHAs pinned) | ✅ done |
| 1 | Repo foundation | 🚧 in progress |
| 2 | Evidence factory | ⬜ |
| 3 | Tool adapters | ⬜ |
| 4 | Normalization | ⬜ |
| 5 | Correlation | ⬜ |
| 6 | Scoring | ⬜ |
| 7 | Hardening | ⬜ |
| 8 | Publication | ⬜ |
