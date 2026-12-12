# Agent runbook: build the offline PyPI mirror

You operate this repo for a vendor engineer (the **operator**) on behalf of the **requester**, who owns `bandersnatch/allow_list.in` and decides every risk question.
The job: turn the requester's allowlist into a scanned mirror in `nginx/data/pypi/` plus the delivery files.
The security scan is the **gate**: nothing is downloaded until it passes, and only the requester can waive it.
Work from the repo root; every step below names its command and its done condition.

## Steps

1. **Preflight.** `make check-env`.
   Done when it prints `Environment OK`; for each `MISSING:` or `UNREACHABLE:` line, hand the operator the matching install step or network rule from README section 0, then rerun.
2. **Resolve.** `make build-dependencies PYTHON_VERSION=<lowest Python the mirror's users run>`; get that version from the operator, it is required and has no default.
   It resolves with `uv pip compile --universal --python-version`, so the result is the same on any machine and covers every platform.
   Done when it exits 0, `bandersnatch/dependencies.txt` is rewritten, and every allowlisted package resolved to a recent version: compare each one with its latest on PyPI and report any that fell years behind, because a wrong `PYTHON_VERSION` makes the resolver silently pick ancient releases.
   It resolves wheels only (`--only-binary :all:`), so a package may silently land on an old release or a pre-release (`rc`, `b`, `a`, `dev`): report every allowlisted package that did.
On a version conflict, report the conflicting packages to the operator; loosen a constraint only one the requester confirms.
A package with no wheel at all for `PYTHON_VERSION` fails resolution: move its line from `allow_list.in` to `bandersnatch/mirror_only.in` (mirrored and scanned, dependencies not resolved) and record it for the requester.
3. **Scan.** `make report`, then branch on its result (make turns every recipe failure into exit 2, so read the output):
   - exit 0: go to step 4.
   - non-zero and stderr contains `MALICIOUS PACKAGES FOUND`: a malicious package (`MAL-*`). Stop and escalate with `bandersnatch/vuln-report.md`.
   - any other non-zero: scan error. Rerun once; if it fails again, escalate with the error output.
   Also collect every `warning: ... has no mirrorable files` line for the delivery notes.
4. **Triage.** In `bandersnatch/vuln-report.md`, take every CRITICAL and HIGH row of the Vulnerabilities (Trivy) table (its Fixed column holds the fixed version), every row of the Vulnerabilities (osv.dev) table whose ID and Aliases appear nowhere in the Trivy table (Trivy's database lags osv.dev; a blank Severity counts as HIGH), and every `forbidden` or `restricted` row of the Licenses table.
   Apply the triage table to every row, then rerun steps 2 and 3.
   Done when every row is either fixed or recorded for the requester; after three rounds, record what is left and move on.
5. **Download.** `make download PYTHONS="<users' Python versions>" PLATFORM=<users' uv platform> > download.log 2>&1`, in the background: a large allowlist means tens of GB and hours.
   Get `PYTHONS` and `PLATFORM` from the operator (both required, no defaults; README section 4 lists common platforms).
   It scans, then writes `bandersnatch/wheel-report.md` (releases users must build from source on some target Python; report only), then downloads.
   It reruns the scan first and resumes where it stopped, so a failed or interrupted run is simply rerun.
   Done when it exits 0.
6. **Verify and deliver.** Run README section 5's `pip download` check against the local mirror, then write `bandersnatch/delivery-notes.md` (template below).
   Done when the check downloads a file and the notes are written; hand the operator the deliverables README section 5 lists, plus the notes.

## Triage table

| Finding | Action |
|---|---|
| CRITICAL or HIGH with a fixed version | Add `pkg>=<fixed>` to `allow_list.in` (for a transitive package too: it becomes a constraint) |
| CRITICAL or HIGH without a fixed version, or the fix will not resolve | Record for the requester; keep the package |
| License `forbidden` or `restricted` | Record for the requester; keep the package |
| MEDIUM, LOW, other licenses | Leave as is; the report already lists them |

Every `allow_list.in` change is a version floor; each package the requester listed stays in the file.

## Guardrails

- The scan runs on every download: use plain `make download`, never `SKIP_SCAN=1`, unless the requester waives the gate in writing.
- Change only `bandersnatch/allow_list.in` and `bandersnatch/mirror_only.in`; the scan, its config and the Makefile stay as delivered, even when a step fails.
- Deleting mirror files (`make prune CONFIRM=1`, `make clean-packages`) is the operator's call; propose it, never run it.

## Escalate

Stop and hand the operator a short summary when: the scan finds a malicious package, the scan errors twice, resolution conflicts, the resolving machine does not match the target platform, or a guardrail would have to bend to continue.

## Delivery notes template

```markdown
# Delivery notes
- Date, resolving machine (OS, arch, Python version):
- Scan: releases scanned / malicious found (from the vuln-report.md header):
- allow_list.in and mirror_only.in changes (diff) and the finding behind each:
- Open items for the requester (unfixed CRITICAL/HIGH, forbidden/restricted licenses, every mirror_only.in package (dependencies not resolved), pre-release or years-old pins, "no mirrorable files" warnings, every row of wheel-report.md):
- pip download check: command and result:
```

## Maintainers

Changing `scan.py`'s release selection, `bandersnatch.conf` plugins, or the bandersnatch version: read [docs/maintaining.md](docs/maintaining.md) first.
