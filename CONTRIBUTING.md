# Contributing to Nyx

Thanks for helping improve Nyx. The project is a local-first web security
testing suite with an Electron desktop shell, a FastAPI backend and mitmproxy.

## Workflow

1. Fork the repository and create a branch from `main`.
2. Keep changes small and focused.
3. Update the relevant docs (`README.md`, `docs/DEMO.md`, `docs/FEATURES.md`)
   when behavior, commands or known limitations change.
4. Open a pull request with a short description of the user-visible change.

## Checks to run

- Frontend: `cd frontend && npx tsc --noEmit && npm test -- --run && npm run build`
- Backend: `cd backend && python -m pytest -q`
- Real E2E: `cd desktop && node e2e/run.mjs`
- Tours: `cd desktop && node demo/tour.mjs --quick` and
  `cd desktop && node demo/tour.mjs`

## Commit style

Use Conventional Commits:

```text
<type>(<scope>): <short imperative summary>
```

Allowed types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`,
`chore`, `revert`.

## Questions

Open an issue if you are unsure whether a change belongs in the project.
Follow [ISSUE.md](ISSUE.md) for the title, reproduction steps and acceptance
criteria.
