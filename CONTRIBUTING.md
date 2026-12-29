# Team agreement

## Ownership

| Folder | Owner |
|---|---|
| `surface/` | Jyoti |
| `authz/` | Akhand |
| `supply/` | Rajasi |
| `tools/`, `docs/FINDINGS_FORMAT.md`, `labs/README.md`, top-level files | shared, changes need Jyoti, Akhand and Rajasi to agree |

Edit only your own folder. If you need a change in someone else's, ask them or open a pull request for them to review.

## Git workflow

1. Never push straight to `main`.
2. Work on a branch named `<module>/<what>`, for example `supply/obfuscation-fix`.
3. Open a pull request. One teammate looks at it before it is merged.
4. Pull `main` before starting work each day.
5. Commit messages say what changed, in plain words ("Fix package count in summary").

## Output and tests

- Write findings exactly as in `docs/FINDINGS_FORMAT.md`.
- Every module has tests in `tests/` named `test_<module>.py`. Run `python -m pytest -q` before opening a pull request.
- Use a virtual environment (`python -m venv .venv`).

## Safety rules (everyone)

1. Test only lab applications and files we control.
2. Tools must refuse addresses that are not localhost or a private network.
3. Never commit passwords, tokens, cookies, keys or real personal data. Redact them in evidence and screenshots.
4. Probe politely: small delays, no flooding.
5. Anything that changes data runs only on test data, and only when asked to with a flag.

## Meetings

Weekly. Each person shows something that runs and names one blocker.
