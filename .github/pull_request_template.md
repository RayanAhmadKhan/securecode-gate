## What and why
<!-- What does this PR change, and why? -->

## FR / test covered
<!-- e.g. FR-1 upload, FR-5 suppression, T4 size limits -->

## How to test
<!-- Commands and steps a reviewer can run, e.g. `pytest -q tests/test_upload.py` -->

## Shared files touched
<!-- main.py, config.py, errors.py, requirements.txt, docs/contracts.md ... or "none". Explain why. -->

## Checklist
- [ ] Only my area changed (or shared-file changes are explained above)
- [ ] `pytest -q` passes locally
- [ ] New behavior has tests
- [ ] Authorization enforced on the server (`require_role`), not only in the UI
- [ ] SQL uses `?` placeholders only
- [ ] Errors use stable codes; no stack traces, secrets, or tokens in responses or logs
- [ ] Audit events written for security-relevant actions
- [ ] No `innerHTML` with data, no `eval`, no `shell=True`, no `pickle`
- [ ] `docs/contracts.md` updated if a contract changed
