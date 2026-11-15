# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

IDA Pro plugin (IDA 8.3 and 9.x) that adds a dockable Unknown Cyber MAGIC panel: it uploads the file, IDB or disassembly export, browses the procedures MAGIC extracted, handles notes and tags, and shows similar files and procedures. `README.md` covers installation, credential storage, environment overrides and the Docker image. Read it before changing any of those.

## Commands

```sh
pip install -r requirements-dev.txt   # installs runtime deps too, plus PySide6, PyQt5, ruff, pytest, vermin
just lint                             # ruff check + ruff format --check on plugins/ and tests/
just test                             # smoke tests twice: PySide6, then UNKNOWNCYBER_QT_BINDING=PyQt5
just dist                             # release zip/tgz + checksum (uses VERSION from the Justfile)
just docker-build [TAG]               # needs idasetup/ida.run and $IDA_PASSWORD (BuildKit secret)
```

- Run a single test: `QT_QPA_PLATFORM=offscreen python3 -m pytest -q tests/test_ui_smoke.py::test_panel_flow`. Add `UNKNOWNCYBER_QT_BINDING=PyQt5` to run it under the IDA 8.3/9.0/9.1 binding.
- CI (`.github/workflows/gha_create_release.yml`) also runs `vermin -q --no-tips -t=3.8- --violations plugins`, because IDA 8.3 ships Python 3.8. Keep plugin code 3.8-compatible (no `match`, no `X | Y` types at runtime, and so on). Run vermin locally when you use newer syntax or stdlib APIs.
- A release is a manual `workflow_dispatch` with an `x.y.z` version. CI triggers on pushes to `main`, but this repo's default branch is `master`.
- `bitbucket-pipelines.yml`, `setup.cfg`, `install-ida.sh`, `.env.example` and `pip.pyz` are leftovers from the old `idamagic` plugin. The 1.0.0 rewrite replaced them, so don't use them as references. The version currently appears in `pyproject.toml`, `plugins/unknowncyber/__init__.py` (`__version__`), `CHANGELOG.md` and the Justfile's `VERSION`. Keep them in sync.

## Architecture

`plugins/` is the directory you ship. Its contents get copied into IDA's plugins directory. `unknowncyber_plugin.py` only defines `PLUGIN_ENTRY()`, and everything else lives in the `unknowncyber` package. Importing the package must not require IDA: `plugin_t` is built lazily in `__init__.py`, and `ida_*` modules are imported inside functions.

Layering and the rules each layer follows:

- **`qt.py`** is the only place that knows the Qt binding: PySide6 on IDA 9.2+, PyQt5 on 8.3 through 9.1. Always import Qt from it (`from ..qt import QtCore, QtWidgets, Signal`). Use `exec_dialog()` and `form_to_widget()`, not the binding-specific APIs. Use fully qualified enums (`Qt.AlignmentFlag.AlignLeft`), which both bindings accept.
- **`client.py`** (`MagicClient`) is the only code that talks to the `cythereal_magic` SDK. It imports no Qt or IDA modules. It builds its own `Configuration` per settings snapshot (never the SDK's global default), sends the key only in the `X-API-KEY` header, validates every hash, RVA or id before it goes into a URL (`require_hash`/`require_rva`/`require_id`), puts a timeout on every call, and translates SDK errors into `ApiError` with a message that is safe to show the user. It returns dataclasses from `models.py`, never SDK objects.
- **`workers.py`**: network calls run off the UI thread through `TaskGroup.run(fn, on_success, on_error)`. Results come back through Qt signals, and `invalidate()` drops stale results when a newer request replaces an older one. Worker threads must not touch the IDB or any widget. IDB reads go through `on_main_thread()` (`execute_sync`).
- **`idb.py`** holds read-only database helpers and the cursor hook. IDA 8.x/9.x API differences (`inf_*` getters with `get_inf_structure()` fallbacks) are confined to here and `exporter/prolog.py`.
- **`exporter/`** is the only code that changes the database (rebase to 0, operand normalisation, prologue function creation, done with `sark`). All of it runs inside the `_UndoPoint` context in `disassembly.py`, which reverts the changes on exit, and it works in a private temp dir. Keep any new database change inside that context.
- **`config.py`** holds settings (`<IDA user dir>/unknowncyber.json`) and key storage (env var → `keyring` → owner-only file). `UNKNOWNCYBER_CONFIG_DIR` redirects the directory, and the tests use it.
- **`ui/`**: `main_widget.py` is the panel and owns the `MagicClient` instance. `header.py`, `procedures.py` and `inspector.py` (with `annotations.py` and `similar.py`) are its parts, and the dialogs live in `dialogs.py`, `settings.py` and `compare.py`. `brand.py` holds the "1b Cards" look: design tokens, a stylesheet scoped to `#ucPanel` so IDA's own widgets are unaffected, and custom delegates. Code must also work with the brand off ("plain" mode, `UNKNOWNCYBER_BRAND=0`), and `test_panel_builds_without_brand` checks that.

## Tests

`tests/test_ui_smoke.py` runs the whole panel headlessly:
- `tests/stubs/` contains fake `ida_*`/`idc`/`idautils` modules that the test module puts on `sys.path`. When plugin code starts calling a new IDA API, add it to the matching stub.
- The tests swap in an in-memory `FakeClient` by replacing `main_widget.MagicClient`. When you add a method to `MagicClient` that the UI calls, add it to `FakeClient` too.
- `conftest.py` is intentionally empty. The test module sets the env vars itself (offscreen platform, brand on, fake key and host, temp config dir), so it can also run as `python tests/test_ui_smoke.py`.

## Project management (`pm/`)

Work to do, audits, remediation checklists and in-flight plans for this repo live in `pm/`: `backlog.md`, `audits/`, `remediation/` and `plans/` (see `pm/README.md` for what goes where). Read the relevant parts before starting work in an area so you don't redo or undo a known decision. Update them when you open or close an item, and run `handbook-sync` afterwards so the handbook backlog follows. Work that spans repos goes in the workspace-level `pm/` instead.
