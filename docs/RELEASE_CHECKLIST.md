# Release checklist

This is the gate for the claim **production-ready for authorized, local-first
engagements on Windows 11 and Ubuntu 24.04**. It is not a Burp parity claim and
it is not a promise that every feature has been exercised on every target.

Launch is deferred until `feat/burp-style` (PR #13) is merged into `dev-web`,
the follow-up branch is merged there, the integrated `dev` build passes this
checklist, and `dev` is merged to `main`. Do not tag a release before that.

## 1. Code and CI

- [ ] Working tree clean; every change committed and pushed.
- [ ] CI on the integration commit is green (backend, frontend, Windows DB/API,
      Electron E2E, demo tour, packaging dry run).
- [ ] `CHANGELOG.md` has a dated version section; version agrees in
      `desktop/package.json`, `frontend/package.json` and the backend.
- [ ] No new skipped test without a platform reason and an issue.

## 2. Packaging

- [ ] Windows NSIS and MSI built from the release commit.
- [ ] Ubuntu 24.04 AppImage and `.deb` built from the same commit.
- [ ] `npm run packaging:check` passes on both operating systems.
- [ ] `SHA256SUMS-Windows.txt` and `SHA256SUMS-Linux.txt` generated and
      verified on the clean machines.
- [ ] Windows clean-VM checklist in [PACKAGING.md](PACKAGING.md) completed,
      including UAC, SmartScreen, reinstall, uninstall and data retention.
- [ ] Ubuntu clean-VM checklist completed, including `linux-setup.sh` and live
      capture.
- [ ] Unsigned-build warning and SHA256 verification are in the release notes.

## 3. Soak

```bash
cd desktop
NYX_SOAK_MINUTES=4320 npm run soak
```

- [ ] 72-hour run on a dedicated Windows machine; report archived.
- [ ] No crash, no error boundary, `/health` stays `ok`.
- [ ] RSS at hour 72 is below 1.25× the hour-1 baseline; investigate any larger
      growth before shipping.
- [ ] No unbounded database growth; retention and WAL size recorded.
- [ ] A second 72-hour run on Ubuntu after the clean install.

A 15-minute hosted soak is only a smoke test; it is not this gate.

## 4. UX

- [ ] Four moderated sessions, five tasks from [UX_AUDIT.md](UX_AUDIT.md).
- [ ] Task success, time and blockers recorded; P0/P1 issues fixed.
- [ ] No external testers were available for the first pass, so the current
      evidence is heuristic only. Do not mark this box without sessions.

## 5. Security

- [ ] `pip-audit` and `npm audit --omit=dev` are clean at the release commit.
- [ ] Threat model and scope/RoE enforcement reviewed against the release diff.
- [ ] No secrets, local databases, installers or benchmark outputs committed.
- [ ] External security review is scheduled or explicitly listed as a known
      gap; "no known vulnerabilities" is not "secure".

## 6. Benchmark evidence

- [ ] Juice Shop harness runs from a clean Docker target and records its JSON.
- [ ] ZAP baseline runs against the same target; the report states that ZAP
      baseline is passive and not directly comparable.
- [ ] OWASP Benchmark has a case-to-request adapter and a scorer, or the release
      notes say it is not scored. A generic crawl is not a score.
- [ ] No detection rate is published without the target, commit, command and
      false-positive definition.

## 7. Documentation and rollback

- [ ] README quickstart works from a clean clone with no undocumented steps.
- [ ] Installation, limitations, unsigned warnings and Linux capabilities are
      documented.
- [ ] Previous installer and data directory are available for rollback.
- [ ] Uninstall leaves user data intact; reinstall reads it.
- [ ] Release notes list the exact artifacts and checksums.

## Go / no-go

| Gate | Current state | Release requirement |
|---|---|---|
| CI | Green on PRs #13/#14 at the time of writing | Green on the integrated `dev` commit |
| Windows clean VM | Not run in this repository | Pass the checklist |
| Ubuntu clean VM | Not run in this repository | Pass the checklist |
| 72h soak | Harness exists; only a 1-minute smoke run | 72h report |
| UX testers | None available; heuristic audit done | Four sessions |
| Juice Shop | SQLi detected after the SQLite signature fix | Repeat on the release commit |
| OWASP Benchmark | Maven build succeeds; full app startup and scored adapter not verified | Adapter + score, or explicit non-claim |
| Signing | Unsigned by decision | Documented warning |

## What not to claim

- "Burp alternative" without the qualifier **evidence-first, local-first
  workbench**. Feature parity is not there.
- "Production-ready" before the clean-VM, 72h and tester gates pass.
- "Signed" or "notarized"; the builds are unsigned.
- A benchmark score from a smoke run.
