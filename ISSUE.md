# Writing an issue

An issue is for one reproducible defect, one missing behavior, or one scoped
improvement. A good issue lets someone who did not see the bug reproduce it,
understand the impact, and know when the fix is complete.

## Before opening

- Search open and closed issues first. If the report is the same, add the new
  evidence to the existing issue instead of opening a duplicate.
- Reproduce on the latest branch. If the problem only exists on a feature
  branch, say that and include the branch and commit SHA.
- Keep one problem per issue. Split unrelated UI, backend and data problems.
- Never paste live tokens, cookies, API keys or customer data. Replace them
  with `[REDACTED]`.

## Title

Use the same Conventional Commits style as the repository:

```text
type(scope): short imperative summary
```

Examples:

```text
fix(import): parse raw ZAP message exports
fix(evidence): redact cookies from the replay command
feat(network): add IPv6 capture coverage
```

Use `fix` for incorrect behavior, `feat` for missing behavior, and `chore` for
tooling or merge coordination. Keep the title specific enough to identify the
broken path without opening the issue.

## Body

```markdown
### What happens

One or two sentences. Include the exact error or the behavior the user sees.

### Expected

What should happen instead.

### Steps to reproduce

1. Branch/commit:
2. Command or UI path:
3. Input (use a minimal sample):
4. Observed result:

### Evidence

Relevant traceback, log lines, request/response, screenshot, or test name.
Redact credentials and local user paths when they are not needed.

### Impact

Who is affected and how often. Say if this is a false positive, data loss,
crash, security issue or only a cosmetic defect.

### Acceptance criteria

- [ ] A test fails before the fix and passes after it.
- [ ] The documented command succeeds on Windows and Linux.
- [ ] No unrelated routes, migrations or UI flows change.
```

## Labels

- `bug` — wrong behavior, crash, regression or false result.
- `enhancement` — new capability or a deliberate improvement.

Add a priority in the issue body rather than inventing a second label. If the
report is a security vulnerability that could expose credentials or allow
unintended traffic, describe the impact without publishing a working exploit,
and ask the maintainer for a private channel before attaching sensitive data.

## Closing

Close the issue with the commit or pull request that fixes it. If the fix has a
known limitation, leave that limitation in the closing comment rather than
silently dropping it.
