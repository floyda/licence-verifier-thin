# licence-verifier

The program on the device that verifies a licence file offline, using public keys it already holds, before it reads anything inside it.
The contract it meets is the licence specification, kept in the `licence-spec` repository and not here.
The code is written by airlock workers from tickets, each reviewed and merged by a person.
`PROJECT-CONTRACT.md` says what this project provides for airlock to build and test it.

## Usage

```
licence-verify --file <licence> --keys <keys.json> --device-id <id> [--now <time>] --state <state.json>
```

Prints one JSON line; exit status 0 (valid), 1 (rejected) or 2 (usage error).

## Commands

The project uses [uv](https://docs.astral.sh/uv/); dependencies are pinned in `uv.lock`.

| Task | Command |
|---|---|
| Install dev tools | `uv sync` |
| Build into `out/` | `sh build.sh` (program: `out/bin/licence-verify`) |
| Test | `uv run pytest` |
| Lint | `uv run ruff check .` |
| Format | `uv run ruff format .` (check only: `uv run ruff format --check .`) |
| Check types | `uv run mypy` |
