# Contributing

## Workflow (feature branching, protected `main`)
1. Pick an issue, assign yourself, move it to "In progress".
2. Branch from an up-to-date `main`: `git switch main && git pull && git switch -c feature/<member>-<topic>`
   - prefixes: `feature/`, `fix/`, `docs/`, `ci/`; example: `feature/m3-kms-rotation-check`
3. Commit small and often using Conventional Commits (below).
4. Push and open a Pull Request using the template. Keep PRs under about 300 changed lines.
5. CI must be green and one teammate must approve. Reviewers answer within 24 hours.
6. Squash-and-merge, then delete the branch. Nobody pushes directly to `main`.

## Commit messages
`<type>(<scope>): <summary in imperative mood, max 72 chars>`

| Type | Use for | Example |
|---|---|---|
| feat | new check or feature | `feat(kms): add key rotation check` |
| fix | bug fix | `fix(runner): record ClientError per check` |
| test | tests only | `test(s3): cover policy with Condition` |
| docs | documentation | `docs(readme): add troubleshooting section` |
| refactor | no behaviour change | `refactor(core): extract finding builder` |
| ci / chore | pipeline, tooling | `ci: run tests on Python 3.13` |

## Code standards
- Python 3.12+, formatted and linted with Ruff (`ruff format .` then `ruff check .`), line length 110.
- Names: `snake_case` functions and variables, `PascalCase` classes, `UPPER_SNAKE_CASE` constants and check ids.
- Every module, class and public function has a docstring; comments explain *why*, not *what*.
- Type hints on public functions.

## Adding a check
See the README section "Adding a new check". Every new check needs: one class, one registry entry,
one mapping entry (controls verified), one PASS test and one FAIL test.

## Security rules
- Read-only AWS calls only (Get / List / Describe). Never call Put / Delete / Update.
- Never commit credentials, findings from real accounts, or `.env` files.
- Validate input at the edge (CLI arguments, file contents) and handle AWS errors per check.
