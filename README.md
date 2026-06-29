# Backend Security Review

A [Claude Code](https://docs.claude.com/en/docs/claude-code) skill that statically reviews
**NestJS + TypeScript** backends (MongoDB/Mongoose, web3) in CI and reports real, confirmed
security issues with low noise.

## What it does

- Scans changed TS source + config on each PR (or the whole repo on demand).
- Reads the code to confirm each issue is real and reachable, so few false positives.
- Checks **42 backend items** (OWASP ASVS 5.0 + API Security Top 10 based): authorization, authentication, injection, crypto, web3/key handling, config, logging, files, tokens.
- Scores each finding with **CVSS v4.0** and gives the location, impact, and a one-line fix.
- Covers every item (no silent skips); resumes across runs until complete.
- Out of scope: running the app, DAST, a live DB, or infra/TLS/deployment checks.

## Setup (GitHub Actions)

1. Copy this folder into your repo at `.claude/skills/backend-security-review/`.
2. Copy `ci/github-workflow.yml` to `.github/workflows/backend-security.yml`.
3. Add the repo secret `ANTHROPIC_API_KEY` (Settings → Secrets and variables → Actions).

It starts in **shadow mode** (comments on PRs, never blocks). To block later, set `ENFORCE_GATE: "true"` in the workflow.

## Run it

- **Automatic:** runs on every PR and push; you get a PR check, a PR comment, and a report artifact.
- **On demand:** the "Run workflow" button on the Actions tab.
- **Locally:**
  ```bash
  npm install -g @anthropic-ai/claude-code
  export ANTHROPIC_API_KEY=sk-ant-...
  DIFF_BASE=origin/main bash .claude/skills/backend-security-review/ci/backend-sec-scan.sh   # omit DIFF_BASE for full repo
  cat backend-sec-report.md
  ```

## Settings (in the workflow)

| Setting | Default | Meaning |
|---|---|---|
| `ENFORCE_GATE` | `false` | `false` = report only; `true` = block merges |
| `GATE_SEVERITY` | `high` | `high` = block on Critical + High; `medium` = also block on Medium |
| `MODEL` | `sonnet` | `sonnet` = faster/cheaper; `opus` = deeper review |
| `MAX_RUNS` | `4` | retries so large scans always finish |

## Files

| File | Purpose |
|---|---|
| `SKILL.md` | The review method (used by the agent) |
| `backend-checklist.csv` / `.md` | The 42-item rule catalog with CVSS scores |
| `ci/backend-sec-scan.sh` | CI runner + pass/fail gate |
| `ci/github-workflow.yml` | GitHub Actions workflow |
| `ci/claude-settings.example.json` | Optional allowlist for prompt-free local interactive runs |
