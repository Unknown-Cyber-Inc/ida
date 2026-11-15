# pm/: IDA plugin

Project-management docs for this repo: work to do, audits, remediation checklists, backlogs and in-flight plans. Code, runbooks and customer-facing docs don't go here; they stay where they are (`README.md`, `docs/`, `CLAUDE.md`).

## Layout

| Path | What goes there |
|---|---|
| `backlog.md` | Open work not yet started: one short entry per item with what, why, and who it needs. Delete or mark an item done when its fix merges. |
| `audits/` | Point-in-time reviews (security, code, docs, image scans). Treat as dated records: don't rewrite findings; add a dated correction or status column instead. Finding IDs (`SEC-05`, `H-4`, `B-8`, …) come from here, so other files can cite them. Name new ones `YYYY-MM-DD-<topic>.md`. |
| `remediation/` | Checklists working through audit findings, citing the audit's IDs. Tick items off as fixes merge, and say where each fix landed (commit, PR or regression check). |
| `plans/` | Designs, proposals, migration and change plans that are still in flight. Put the status at the top (draft / accepted / in progress / done). |

## Current contents

- [`backlog.md`](backlog.md)
- `audits/`: _empty_
- `remediation/`: _empty_
- `plans/`: _empty_

## Rules

- Keep this layout. Agents and the workspace status report look for `pm/backlog.md`, `pm/audits/`, `pm/remediation/` and `pm/plans/` in every repo.
- Describe security findings by class of problem. Never paste secrets, tokens, credentials or working exploits.
- After you add, close or materially change an item, run the `handbook-sync` agent so the handbook's `data/backlog.ts` follows. Then update the index above.
- Docs written before 2026-11-15 may cite their old locations (`docs/todo/`, `docs/audits/`, `docs/TODO.md`, repo-root files). Those references are historical; the files now live here.
