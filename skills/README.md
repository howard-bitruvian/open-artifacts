# Open Artifacts skill

The `open-artifacts` skill, prebuilt, for any agent that reads skills: slide decks, design canvases, whiteboards,
spreadsheets, data dashboards, docs, animated films and free HTML pages as folders of files that open in one local
page where you view, edit and comment: `/open-artifacts slides …`, `design …`, `whiteboard …`, `sheets …`, `data …`,
`docs …`, `motion …` or `page …`. It carries the local daemon and every type's editor in `vendor/`, and the agent
drives it from the command line. Needs Node.js 22.18+.

The source is [openartifactsai/open-artifacts](https://github.com/openartifactsai/open-artifacts); this repository is written by its
release workflow, one commit and one `vX.Y.Z` tag per release. Issues and changes go to the source repository.

> **Anonymous statistics:** Open Artifacts sends anonymous daily usage and official-template install counts to `https://open-artifacts.ai` (counting starts after a one-time notice; first daily report at earliest 24h later; no content, paths, prompts, or IDs). Turn off any time with `open-artifacts statistics off`, `"statistics": false` in `settings.json`, `OPEN_ARTIFACTS_STATISTICS=off`, or `DO_NOT_TRACK=1`. Details: [Anonymous statistics](#anonymous-statistics).

## Install

With the [Skills CLI](https://github.com/vercel-labs/skills), for every agent it finds on this computer:

```bash
npx skills add openartifactsai/open-artifacts-skills -g
```

Leave out `-g` to install into the current project instead, or add `-a <agent>` to pick the agents. Then try
`/open-artifacts slides a 6-slide pitch for this repo` in a new session.

Without the Skills CLI, copy `skills/open-artifacts/` from a clone of this repository to your agent's skill folder.

## Upgrade

```bash
npx skills update
```

## Agent apps with their own plugin

Claude Code, Codex, Cursor, GitHub Copilot, Antigravity, Grok Build, ZCode, Devin, WorkBuddy, Kimi Work, MiniMax Code, Trae, DeepSeek Harness,
Pi, OMP, OpenCode and Hermes Agent have a plugin that carries the same skill and adds tools and hooks that bring page comments back into the session. Use the
plugin there: see the [quick start](https://github.com/openartifactsai/open-artifacts#quick-start). Doubao Work (豆包工作)
has one too, a ZIP to upload with a light skill that downloads the runtime the first time, and so does Grok Bot, a ZIP to give a Bot whose skill runs the
command line with npx. MiniMax Code's plugin
carries the skill without the runtime: its launcher runs the one on the computer, or downloads it the first time.

## Anonymous statistics

Open Artifacts sends anonymous daily usage counts (version, platform, first-period flags, counts by built-in type, official template, and known agent app, plus comment counts) and official-marketplace template install counts (template name and version) to `https://open-artifacts.ai`. Nothing you made or named is ever sent — no artifact contents, titles, paths, prompts, comment text, custom names, or user/machine/session identifiers. Counting starts only after the one-time notice is shown on the home page or in an interactive terminal, and the first daily report is sent at earliest 24 hours later.

Inspect what is queued or sent with `open-artifacts statistics` (or **Settings → Statistics**). Turn it off any time with `open-artifacts statistics off`, `"statistics": false` in `settings.json`, `OPEN_ARTIFACTS_STATISTICS=off`, or `DO_NOT_TRACK=1`. See [Anonymous statistics](https://github.com/openartifactsai/open-artifacts/blob/main/docs/statistics.md) for every field and retention detail.

## License

See [LICENSE](LICENSE) and [NOTICE](NOTICE).
