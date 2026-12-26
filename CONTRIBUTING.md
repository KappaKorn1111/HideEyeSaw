# Contributing to HideEyeSaw

Thanks for helping build a defensive-only platform. By contributing, you agree to follow the Product Charter, SECURITY.md, and Fortress gates.

## Branching

- Branch from `main`.
- Use descriptive names, e.g. `cursor/short-topic-d060` or `feature/evidence-export-audit`.
- Keep PRs focused; separate unrelated refactors.

## Commits

- Write imperative, descriptive commit messages (what + why).
- Do not commit secrets, private keys, or live malware samples.
- Include tests for behavior changes.

## Pull Request Requirements

PRs must:

1. Pass CI (all 9 jobs)
2. Preserve defensive boundaries (no prohibited functionality)
3. Update docs when behavior/contracts change
4. Include dependency review notes when adding/upgrading dependencies
5. Avoid placeholders, fake tests, and silent fallbacks

## Required Tests

Before requesting review, run:

```bash
make setup   # first time
make check
make test
make build
make ci
```

At minimum, relevant subsets must pass:

- Rust: `cargo fmt --check`, `clippy -D warnings`, `test`, `build --release`
- TypeScript: `pnpm lint`, `format:check`, `typecheck`, `test`, `build`
- Schemas / firmware / virtual / security make targets

## Security Review

- Security-sensitive changes (policy, update validation, sandbox, auth, crypto) need explicit security review.
- Run `make security-check` locally; pre-commit hook uses the same gate.
- Never weaken Fortress rejection rules without an ADR and maintainer approval.

## Documentation Requirements

Update the relevant docs under `docs/` and root `README.md` / `ARCHITECTURE.md` / `SECURITY.md` when changing:

- Operating loop behavior
- Scoring formula
- Schema contracts
- Firmware/update validation rules
- Security boundaries

## Dependency Review Rules

Evaluate every new dependency against all 7 criteria in `docs/architecture/risk-and-dependency-register.md`:

license compatibility, security history, maintenance status, reproducibility, required privileges, data-handling behavior, offline compatibility.

## Vulnerability Reporting

Follow `SECURITY.md`. Do not publish exploit details or attach live samples to public issues.
