![Universal Agent Plugins](assets/hero.png)

# Universal Agent Plugins Registry

The community directory for [Agent Plugins 1.0](https://agent-plugins.org/specification).
Browse portable packages, review their source and compatibility notes, then
install one with the Universal Agent Plugins CLI. This repository holds the
catalog and publishes the signed feeds that the CLI and the website read.

## Browse and install

[Open the directory](https://universal-agent-plugins.com/plugins/)
to search reviewed packages and the public Discovery index. The former registry
GitHub Pages address is retired; use the product Directory for installation.

```bash
npx universal-agent-plugins search docs
npx universal-agent-plugins add context7 --target codex,cursor
npx universal-agent-plugins add context7 --target codex,cursor,kiro
npx universal-agent-plugins update context7 --target codex,cursor
npx universal-agent-plugins repair context7 --target codex,cursor
npx universal-agent-plugins switch context7 --to 777genius/context7
npx universal-agent-plugins remove context7 --target codex,cursor
npx universal-agent-plugins add cloudflare-docs --target codex,cursor,kiro
npx universal-agent-plugins switch cloudflare-docs --to 777genius/cloudflare-docs
```

The CLI is the product that installs, updates, repairs, and removes packages
across supported agents. It downloads a package once, validates it, and prepares
the format each selected client understands. Targets are explicit: one command
can name several agents, but it never changes every detected client silently.

[Universal Agent Plugins CLI](https://github.com/777genius/universal-agent-plugins)

The CLI repository is the product home and npm facade source. Its facade
installs the `agentplugins` binary; `plugin-kit-ai` remains the shared Go
implementation engine, and the engine is not duplicated in this registry.

`universal-agent-plugins` is the npm package; `agentplugins` is the installed
command. The CLI's `upstream`, `community bridge`, `community`, and `direct source`
labels describe where a package came from. A catalog entry is not official vendor
software or an official vendor package. A materialized or installed package does
not by itself prove that its service, OAuth flow, or runtime tool call works.

## Supported clients

|  |  |  |
| --- | --- | --- |
| <img src="assets/client-icons/claude.svg" width="20" height="20" alt=""> Claude Code | <img src="assets/client-icons/openai.svg" width="20" height="20" alt=""> Codex CLI | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/client-icons/opencode-dark.svg"><img src="assets/client-icons/opencode.svg" width="20" height="20" alt=""></picture> OpenCode |
| <img src="assets/client-icons/cursor.svg" width="20" height="20" alt=""> Cursor | <img src="assets/client-icons/github-copilot.svg" width="20" height="20" alt=""> GitHub Copilot CLI | <img src="assets/client-icons/gemini.svg" width="20" height="20" alt=""> Gemini CLI |
| <img src="assets/client-icons/qoder.svg" width="20" height="20" alt=""> Qoder | <img src="assets/client-icons/pi.svg" width="20" height="20" alt=""> Pi | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/client-icons/windsurf-dark.svg"><img src="assets/client-icons/windsurf.svg" width="20" height="20" alt=""></picture> Windsurf / Devin |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/client-icons/kimi-dark.svg"><img src="assets/client-icons/kimi.svg" width="20" height="20" alt=""></picture> Kimi Code | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/client-icons/cline-dark.svg"><img src="assets/client-icons/cline.svg" width="20" height="20" alt=""></picture> Cline | <img src="assets/client-icons/kiro.svg" width="20" height="20" alt=""> Kiro |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/client-icons/grok-dark.svg"><img src="assets/client-icons/grok.svg" width="20" height="20" alt=""></picture> Grok Build | <img src="assets/client-icons/hermes.webp" width="20" height="20" alt=""> Hermes Agent | <img src="assets/client-icons/antigravity.svg" width="20" height="20" alt=""> Google Antigravity |
| <img src="assets/client-icons/openai.svg" width="20" height="20" alt=""> ChatGPT | <img src="assets/client-icons/qwen.svg" width="20" height="20" alt=""> Qwen Code | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/client-icons/goose-dark.svg"><img src="assets/client-icons/goose.svg" width="20" height="20" alt=""></picture> Goose |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/client-icons/continue-dark.svg"><img src="assets/client-icons/continue.svg" width="20" height="20" alt=""></picture> Continue | <img src="assets/client-icons/amp.svg" width="20" height="20" alt=""> Amp | <img src="assets/client-icons/openclaw.svg" width="20" height="20" alt=""> OpenClaw |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/client-icons/zed-dark.svg"><img src="assets/client-icons/zed.svg" width="20" height="20" alt=""></picture> Zed |  |  |

These are CLI targets, not a promise that every package works in every client.
Compatibility is package-specific and any remaining activation or OAuth step is
shown by the CLI. Scopes and setup steps per client are in the
[CLI support matrix](https://github.com/777genius/universal-agent-plugins#supported-clients).

## What is in this directory?

- **Reviewed packages** are maintained entries with visible source, components,
  permissions, and compatibility status.
- **Discovery** contains automatically indexed public GitHub package paths. They
  are useful to explore, but are not endorsements or runtime guarantees.
- **Upstream** packages are maintained by the originating project itself.
- **Community bridges** package a pinned upstream commit while an upstream
  contribution is being reviewed.
- **Community** packages are contributed by their publishers or other authors.

Every reviewed entry is pinned to an exact source commit and file digest, and its
source label is always shown. A pin does not cover anything a package downloads
or calls at run time.

The live catalog reports its current counts from signed Directory and Discovery
snapshots; those counts change as feeds are published. A schema pass does not
prove activation, OAuth, or a successful tool call in every agent.

The [2026-09-05 verification record](docs/VERIFICATION.md) documents historical
schema checks for 28 root `plugin.json` manifests. Earlier evidence also includes
15/15 runtime checks for five starter packages across Codex, Cursor, and Kiro.
These are dated, source-bound observations, not a current catalog count or an
assurance about newly published packages. Installation coverage is broader than
runtime coverage; see the test matrix and verification report for exact boundaries.

Evidence is intentionally separated: runtime-tested, OAuth-tested, read-only,
and not-proven are different claims. Figma OAuth was tested separately in Codex
only. ChatGPT and Copilot claims are narrower and follow the client-specific
activation steps shown in the matrix.

The CLI is not limited to this Directory. External packages do not need to be copied into it. Use a local package or a pinned GitHub source:

```bash
npx universal-agent-plugins add ./my-plugin --target cursor
SOURCE=owner/repository@0123456789abcdef0123456789abcdef01234567//path/to/plugin
npx universal-agent-plugins add "$SOURCE" --target cursor
```

## Submit a package

Contributors can propose an Agent Plugins 1.0 package through a fork and pull
request. Start with [CONTRIBUTING.md](CONTRIBUTING.md). The checks validate
`plugin.json`, package contents, source pins, permissions, and the registry
policy before a maintainer reviews the change.

Submissions are ordinary GitHub pull requests. No account credentials or
service tokens belong in a package. Never put OAuth secrets in `plugin.json`,
`mcp.json`, or committed headers.

## Trust and compatibility

Read the package's components and permissions before enabling it. Directory
status, schema validation, installation preparation, runtime evidence, and OAuth
evidence are separate signals. See the [test matrix](docs/TEST_MATRIX.md),
[verification report](docs/VERIFICATION.md), and
[compatibility guide](docs/COMPATIBILITY.md) for exact boundaries.

This registry is an independent community project. It is not affiliated with
OpenAI, Agent Plugins, or the vendors shown in the catalog.

## License

Registry code and first-party catalog metadata are Apache 2.0. Third-party
packages, logos, and notices keep their original licenses; see each package's
`NOTICE` and source link.
