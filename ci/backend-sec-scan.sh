#!/usr/bin/env bash
# Resumable backend static-security scan gate (CI).
# Runs the `backend-security-review` Claude skill on the changed files, loops until the coverage
# ledger is complete (bounded by MAX_RUNS, with a no-progress guard), then decides pass/fail from
# backend-sec-report.json. Exit 0 = pass, 1 = gate fail, 2 = error.
set -uo pipefail

SKILL_NAME="backend-security-review"
GATE_SEVERITY="${GATE_SEVERITY:-high}"        # high | medium
MAX_RUNS="${MAX_RUNS:-4}"
MAX_TURNS="${MAX_TURNS:-100}"
MODEL="${MODEL:-sonnet}"                        # sonnet (cheaper) | opus (deeper)
DIFF_BASE="${DIFF_BASE:-}"
FAIL_ON_INCOMPLETE="${FAIL_ON_INCOMPLETE:-true}"
REPORT_JSON="backend-sec-report.json"
REPORT_MD="backend-sec-report.md"
STATE="backend-sec-state.json"

command -v claude >/dev/null || { echo "ERROR: claude CLI not found"; exit 2; }
command -v jq >/dev/null     || { echo "ERROR: jq not found"; exit 2; }

rm -f "$REPORT_JSON" "$REPORT_MD" "$STATE"

PATHS=( '*.ts' 'package.json' 'package-lock.json' 'yarn.lock' 'pnpm-lock.yaml' '.env*'
        'nest-cli.json' 'tsconfig*.json' 'Dockerfile' 'docker-compose.yml' '*.config.ts' )
if [ -n "$DIFF_BASE" ] && git rev-parse --verify -q "$DIFF_BASE^{commit}" >/dev/null 2>&1; then
  CHANGED="$(git diff --name-only "$DIFF_BASE"...HEAD -- "${PATHS[@]}" 2>/dev/null | grep -vE '\.(spec|test)\.ts$')"
  MODE="diff (base: $DIFF_BASE)"
  if [ -z "$CHANGED" ]; then
    echo "No relevant files changed vs $DIFF_BASE — nothing to scan."
    echo '{"gate":"pass","threshold":"'"$GATE_SEVERITY"'","counts":{"Critical":0,"High":0,"Medium":0,"Low":0,"None":0,"needs_review":0},"coverage":{"total":0,"verdicted":0},"findings":[]}' > "$REPORT_JSON"
    echo "GATE: PASS (no relevant changes)"; exit 0
  fi
else
  CHANGED=""; MODE="full scan"
fi

PROMPT="Use the ${SKILL_NAME} skill to perform a STATIC security review of this NestJS backend.
Mode: ${MODE}.
$( [ -n "$CHANGED" ] && printf 'Review only these changed files (diff-scoped):\n%s\n' "$CHANGED" || printf 'No diff base — review the whole repo.\n' )
If ${STATE} exists, LOAD it, reuse its recon, and continue the PENDING items; else start fresh.
ALWAYS also inspect (even if unchanged): src/main.ts, *.module.ts, .env*, package.json + lockfile,
nest-cli.json, tsconfig*.json, Dockerfile, docker-compose.yml.
Follow the skill exactly: recon & map, classify domains, prioritize, check item-by-item, coverage gate.
Honor GATE_SEVERITY=${GATE_SEVERITY}. Checkpoint to ${STATE} before running low on context.
Write ${STATE}, ${REPORT_JSON} and ${REPORT_MD} to the repo root. Keep the report concise."

run=0; prev_pending=-1
while [ "$run" -lt "$MAX_RUNS" ]; do
  run=$((run+1))
  echo "::group::backend-sec scan pass ${run}/${MAX_RUNS}"
  claude -p "$PROMPT" --model "$MODEL" --max-turns "$MAX_TURNS" --dangerously-skip-permissions || true
  echo "::endgroup::"
  complete="$(jq -r '.complete // false' "$STATE" 2>/dev/null || echo false)"
  pending="$(jq '[.ledger[]? | select(.status=="PENDING")] | length' "$STATE" 2>/dev/null || echo 0)"
  echo "pass ${run}: complete=${complete} pending=${pending}"
  [ "$complete" = "true" ] && break
  if [ "$pending" = "$prev_pending" ]; then echo "no progress this pass — stopping."; break; fi
  prev_pending="$pending"
done

[ -f "$REPORT_JSON" ] || { echo "ERROR: no report produced"; exit 2; }

complete="$(jq -r '.complete // false' "$STATE" 2>/dev/null || echo false)"
crit="$(jq -r '.counts.Critical // 0' "$REPORT_JSON")"
high="$(jq -r '.counts.High // 0' "$REPORT_JSON")"
med="$(jq -r '.counts.Medium // 0' "$REPORT_JSON")"
total="$(jq -r '.coverage.total // 0' "$REPORT_JSON")"
verdicted="$(jq -r '.coverage.verdicted // 0' "$REPORT_JSON")"
case "$GATE_SEVERITY" in
  medium) blocking=$((crit+high+med)); label="Critical+High+Medium";;
  *)      blocking=$((crit+high));     label="Critical+High";;
esac

echo "==================== Backend Security Review ===================="
echo "Coverage: ${verdicted}/${total}   Complete: ${complete}"
echo "Findings — Critical: ${crit}  High: ${high}  Medium: ${med}   Blocking (${label}): ${blocking}"
echo "================================================================"

if [ "$complete" != "true" ] && [ "$FAIL_ON_INCOMPLETE" = "true" ]; then
  echo "GATE: FAIL — scan did not complete in ${MAX_RUNS} passes (raise MAX_RUNS or narrow the diff)."; exit 1
fi
if [ "${blocking:-0}" -gt 0 ]; then
  echo "GATE: FAIL — ${blocking} blocking finding(s) at ${label}."; exit 1
fi
echo "GATE: PASS"; exit 0
