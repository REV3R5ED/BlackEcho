# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.x (current `main`) | Yes |

## Reporting a vulnerability

BlackEcho is a DFIR lab: it runs the eight defensive tools over
synthetic evidence via subprocess. If you find a security issue, please
report it privately rather than opening a public issue:

- Use GitHub's private vulnerability reporting on this repository
  (Security tab → Report a vulnerability), or email the author directly
  (see GitHub profile REV3R5ED) with a description, reproduction steps,
  and the version affected.
- Allow a reasonable time for a fix before any public disclosure.

## Scope

In scope: the pipeline orchestrator (`run_blackecho.py`), the tool
runners (`runners/`), normalization / correlation / scoring
(`normalize.py`, `correlate.py`, `score.py`), and report rendering
(`report.py`).

Out of scope: vulnerabilities in the eight engines themselves — report
those in the engine's own repository.

## Security-relevant design

- **Synthetic evidence only**: all evidence is generated or safely
  synthetic. No live malware, no real credentials, no exploit
  deployment, no harmful infrastructure (see `SCENARIO.md`).
- **Ground-truth isolation**: tools must never read
  `ground-truth/` during analysis; scoring compares against it only
  after the run. A test enforces this.
- **Pinned tools**: runners execute the eight tools only at the commits
  pinned in `manifests/tool-versions.json`.
- **Subprocess, no shell**: tool CLIs are invoked as `argv` lists with
  captured output; untrusted evidence never reaches a shell.
