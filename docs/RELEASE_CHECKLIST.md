# Release checklist

This is the gate for the claim **production-ready for authorized, local-first
engagements on Windows 11 and Ubuntu 24.04**. It is not a Burp parity claim and
it is not a promise that every feature has been exercised on every target.

Launch is deferred until `feat/burp-style` (PR #13) is merged into `dev-web`,
the follow-up branch (PR #14) is merged there, the integrated `dev` build
passes this checklist, and `dev` is merged to `main`. Do not tag a release
before that. `dev-network` is owned by another contributor and is **not** part
of this release; do not merge it from this branch. Its integration remains a
separate risk recorded in the audit.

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
- [ ] Fresh-runner install jobs in `.github/workflows/packaging.yml` pass for
      Windows and Ubuntu, including UAC/install, installed-renderer CDP smoke,
      uninstall and data retention.
- [ ] Ubuntu job sets `cap_net_raw,cap_net_admin,cap_sys_ptrace+eip`, extracts
      the AppImage, installs the capture helper and verifies `getcap`.
      `cap_sys_ptrace` is required by PyInstaller's onefile parent validation
      when file capabilities are present.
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

- [x] No external testers by explicit project decision. The automated
      Playwright E2E, route walkthrough and live self-test on the real Electron
      shell are the evidence instead.
- [x] Every route has a description; the palette, sidebar filter and eight
      configurable shortcuts have regression tests (74 frontend tests).
- [x] No critical or high accessibility/blocker finding is open in the current
      audit; see [UX_AUDIT.md](UX_AUDIT.md).

## 5. Security

- [x] DNS collaborator malformed-packet panic fixed and covered by a Go test.
- [x] WebSocket intercept/live endpoints require Origin and the per-boot token.
- [x] Collaborator HTTP body cap, read timeouts and per-source rate limit active.
- [x] Clickbandit escapes all interpolated values and opens the POC without an
      opener; saved target URLs are revalidated.
- [x] Startup rejects example secrets; API and proxy bind loopback by default.
- [x] `backend/startup.err` removed from the index.
- [ ] `pip-audit` and `npm audit --omit=dev` are clean at the release commit.
- [ ] Threat model and scope/RoE enforcement reviewed against the release diff.
- [ ] No secrets, local databases, installers or benchmark outputs committed.
- [x] No external security review by explicit project decision; the local
      audit, dependency scans and threat model are the evidence. "No known
      vulnerabilities" is not "secure".

## 6. Benchmark evidence

- [ ] Juice Shop harness runs from a clean Docker target and records its JSON.
- [ ] ZAP baseline runs against the same target; the report states that ZAP
      baseline is passive and not directly comparable.
- [x] OWASP Benchmark has a case-to-request adapter and a scorer. Unsupported
      categories are counted as false negatives; the report is not a generic
      crawl.
- [x] The 10 Dec 2026 full run records commit `8d3b98d`, target, command,
      confusion matrix and false-positive definition: score 20.92%, TP 296,
      FN 1,119, FP 0, TN 1,325. The previous `f3c29be` run scored 14.77%.
      This must be repeated on the final release commit.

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
| Windows clean VM | Fresh-runner job added; not yet run on GitHub | Pass the job |
| Ubuntu clean VM | Fresh-runner job added; not yet run on GitHub | Pass the job |
| 72h soak | Harness exists; release run not yet archived | 72h report |
| UX testers | Not used by explicit decision; automated E2E and route walkthrough | Green E2E + documented live self-test |
| Juice Shop | SQLi detected; XSS positive and negative controls in the harness | Repeat on the release commit |
| OWASP Benchmark | Full run on 8d3b98d: 20.92%, FP 0; packaging/test fixes through fc4b631 do not change scanner code | Published TPR/FPR/score with limitations |
| Signing | Unsigned by decision | Documented warning |

## What not to claim

- "Burp alternative" without the qualifier **evidence-first, local-first
  workbench**. Feature parity is not there.
- "Production-ready" before the automated clean-install, benchmark and 72h
  release gates pass.
- "Signed" or "notarized"; the builds are unsigned.
- A benchmark score from a smoke run.
