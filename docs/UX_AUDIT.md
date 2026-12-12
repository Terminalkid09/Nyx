# UX audit

Date: 2026-12-09
Scope: the 37 sidebar entries and the 48 registered routes, with five core
tasks. Method: heuristic evaluation and a cognitive walkthrough of the real
Electron shell (screenshots under `docs/assets/demo/tour/`), not moderated user
testing.

## Why there are no participant results

The release plan originally called for four moderated testers. No participants
were available for this pass. This document therefore records **expert findings
and walkthrough evidence**, not task-success rates. Do not present it as user
research. The release checklist keeps the tester gate open until real sessions
exist.

## Five tasks used for the walkthrough

1. Define scope and sign the Rules of Engagement.
2. Capture a request in the proxied browser and find it in History.
3. Send a captured request to Repeater and read the response.
4. Find a finding, verify it, and open its evidence.
5. Generate a report for the engagement.

## Findings and status

| # | Severity | Finding | Evidence | Status |
|---|---|---|---|---|
| 1 | High | 37 sidebar entries had no way to filter; a new user had to scan five groups. | 1440×900 dashboard screenshot | Fixed: live filter, match count, empty state, matching groups expanded. |
| 2 | High | Reports existed at `/reporter` but had no sidebar entry. | Sidebar inventory vs `App.tsx` routes | Fixed: Reports is in the new **Reporting** group. |
| 3 | High | The command palette exposed only 14 commands, so most screens were keyboard-invisible. | `Layout/CommandPalette.tsx` | Fixed: commands are derived from the navigation map, plus tools not in the sidebar (New scan, Scope, Crawler, Decoder, API inspector, Sequencer, Clickbandit, Custom checks). |
| 4 | High | An empty dashboard showed charts but no "what now" path. | Dashboard screenshot | Resolved by removing the in-app tutorial. The dashboard keeps the action bar and links to the documentation, which is the single onboarding source; no checklist is duplicated in the product. |
| 5 | Medium | The search input used `type=search` and rendered both the native clear button and the custom one. | Filter screenshot before/after | Fixed: `type=text`, one explicit clear button, `role=search`. |
| 6 | Medium | The command palette had no visible shortcut hint. | Sidebar footer | Fixed: the footer shows the configured palette chord. |
| 7 | Medium | The first-run state did not say "authorized testing only" on the main screen. | Dashboard | Accepted: the warning lives in README, the user guide and the RoE flow. The product no longer adds a first-run panel. |
| 8 | Medium | The sidebar is still long; 37 entries is a lot even with a filter. | Sidebar screenshot | Open: consider a primary/advanced split or a "More" group after real sessions. Do not hide features silently. |
| 9 | Medium | Some pages use different header/empty-state patterns. | Route walkthrough | Open: standardise the page header, empty state and retry control. This is a cross-cutting refactor; do it after the tester sessions. |
| 10 | Low | Icon-only controls rely on `title` in several places. | Route walkthrough | Open: add accessible names and tooltips consistently. |
| 11 | Low | There is no automated accessibility scan. | CI | Open: add an axe pass when the dependency is approved; do not claim WCAG conformance before then. |
| 12 | Low | The sidebar filter is not reachable with a keyboard shortcut. | Sidebar | Fixed: **Focus navigation** is a configurable global shortcut (default `Alt+N`). |

## What changed in this pass

- `frontend/src/components/Layout/navigation.ts` is the single navigation
  source; the sidebar and command palette both consume it.
- `frontend/src/components/Layout/Sidebar.tsx` has the filter, match count,
  empty state, group search expansion and the shortcut hint.
- `frontend/src/components/Layout/CommandPalette.tsx` derives every sidebar
  entry and adds the eight tool routes that were missing.
- `frontend/src/components/Layout/navigation.ts` now carries a one-line
  description for every route; the palette shows it instead of the group name.
- `frontend/src/components/Layout/shortcuts.ts` owns eight configurable global
  actions; Settings edits them, rejects conflicts and resets defaults.
- `frontend/src/components/Dashboard.tsx` no longer embeds a tutorial. The
  action bar and documentation are the only entry points.
- Unit coverage: `navigation.test.ts`, `CommandPalette.test.tsx`,
  `Dashboard.test.tsx`, `shortcuts.test.ts`. The real-shell route smoke covers
  all 41 routes in the E2E map.

## Verification and limits

- `npx tsc --noEmit`: pass.
- `npm test -- --run`: 74 tests pass (17 files).
- Production build: pass.
- Real Electron screenshots reviewed for the Clickbandit palette result and
  the Settings shortcut panel.
- Not verified with participants, screen readers, 200% zoom, non-English
  locales or a fresh machine. Those are release-checklist items, not claims in
  this document.
