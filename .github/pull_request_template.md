## What does this PR do?
<!-- One or two sentences. Link the task: Closes #<issue> -->

## Type
- [ ] feat (new check / feature)  - [ ] fix  - [ ] test  - [ ] docs  - [ ] refactor  - [ ] ci / chore

## How was it tested?
- [ ] `ruff check . && ruff format --check .` passes
- [ ] `python -m pytest` passes (new code has a PASS test and a FAIL test)
- [ ] Ran `python run_audit.py --demo` and checked the dashboard (if output changed)

## Security checklist
- [ ] Only read-only AWS calls (Get / List / Describe)
- [ ] No keys, secrets or real data committed
- [ ] New IAM actions (if any) added to `iam-policy.json`

## Compliance mapping (new checks only)
- [ ] Check id added to `mappings/compliance.yaml` and controls verified against the official text

## Screenshots / evidence
<!-- Dashboard screenshot or console output, if relevant -->
