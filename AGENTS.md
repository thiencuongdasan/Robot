# AGENTS.md

Guidance for AI agents working in the **Robot** repository.

## Project overview

**Robot** is an automation study project ([thiencuongdasan/Robot](https://github.com/thiencuongdasan/Robot)). As of the initial commit, the repository contains only `README.md` — there is no application source code, dependency manifests, tests, or service definitions yet.

## Repository layout

```
/
├── README.md    # Project title only ("# Robot")
└── AGENTS.md    # This file
```

## Development commands

| Task | Status |
|------|--------|
| Install dependencies | Not applicable — no package manager or lockfile |
| Lint | Not defined |
| Test | Not defined |
| Build | Not defined |
| Run (dev) | Not defined — no runnable application |

When application code is added, update this section with the actual commands (e.g. `npm install`, `npm run dev`, `pytest`, etc.).

## Cursor Cloud specific instructions

### Current state

This is a **greenfield stub repository**. There are no services to start, no Docker Compose stack, and no environment variables or secrets required. The VM development environment (shell, Git, network) is sufficient for editing documentation or adding the first application code.

### Update script

The VM startup update script is a no-op (`true`) because there are no dependencies to refresh. Once a package manager is introduced (e.g. `package.json`, `requirements.txt`, `pyproject.toml`), replace the update script with the appropriate install/sync command.

### When code is added

Future agents should:

1. Identify the tech stack from new manifests (README, `package.json`, etc.).
2. Document lint, test, build, and dev-run commands in this file.
3. List any required services (databases, queues, etc.) in a services table here.
4. Update the VM update script to run the project's dependency install command only — not service startup, migrations, or build steps.

### Git hooks

Only default Git sample hooks exist under `.git/hooks/`; no pre-commit or husky configuration is present.
