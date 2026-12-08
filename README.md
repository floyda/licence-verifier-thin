# licence-verifier

The program on the device that verifies a licence file offline, using public keys it already holds, before it reads anything inside it.
The contract it meets is the licence specification, kept in the `licence-spec` repository and not here.
The code is written by airlock workers from tickets, each reviewed and merged by a person.
`PROJECT-CONTRACT.md` says what this project provides for airlock to build and test it.

## `licence-verify`

```
licence-verify --file <licence> --keys <keys.json> --device-id <id> [--now <time>] --state <state.json>
```

Prints one JSON result line; exit 0 when valid, 1 when rejected, 2 on a usage error (see `SPEC.md` 8.2).
Source is in `src/licence_verify/`; the only runtime dependency is `cryptography`, locked in `uv.lock`.

## Commands

Run from the top folder; needs `uv` and the image's Python (set `UV_PYTHON_DOWNLOADS=never`).

| Task | Command |
|---|---|
| Build into `out/` (`out/bin/licence-verify`) | `sh build.sh` |
| Test | `uv run pytest` |
| Lint | `uv run ruff check .` |
| Format (check) | `uv run ruff format --check .` |
| Type check | `uv run mypy` |
