# omp-secrets-guard

English | [简体中文](README.zh-CN.md)

Blocks OMP's tools from reading credential files. The block needs no approval and no confirmation. It works in every approval mode, `yolo` included.

This is why the plugin exists. OMP has two built-in ways to hold tools off secrets:

| Built-in | Limits |
| --- | --- |
| `tools.restrictedFolders` | Takes folders only. A file pattern such as `**/.env` has no folder to name. It asks for approval. It does not refuse. |
| `tools.approval.read: deny` | Denies the whole `read` tool. It cannot name a path. |

This plugin adds path rules with refuse semantics. One match = one refused call.

## Install

```bash
omp plugin install github:ModyQyW/omp-secrets-guard
```

Or add the marketplace first:

```bash
omp plugin marketplace add ModyQyW/omp-secrets-guard
omp plugin install secrets-guard@omp-secrets-guard
```

You must start a new OMP session after install.

## Default rules

The file `rules.json` holds the rules. A rule without `*` is a folder: the folder and all files below it. A rule with `*` is a path glob. `**/` means any depth.

```json
[
  "~/.aws",
  "~/.ssh",
  "~/.gnupg",
  "~/.config/gh",
  "**/.env",
  "**/.env.local",
  "**/.env.prod",
  "**/.env.production",
  "**/.env.staging",
  "**/secrets/**",
  "**/*.pem",
  "**/*.key",
  "**/*.crt",
  "**/credentials*"
]
```

Edit `rules.json` in the installed package to change the rules. OMP reloads the file when it changes.

`omp plugin upgrade` replaces the installed package, and your edit with it. To keep your rules across upgrades, write them to your own file and set `OMP_SECRETS_GUARD_RULES` to its path. The variable replaces the bundled list completely.

## What is checked

The plugin checks the arguments of `read`, `write`, `edit`, `grep`, `glob`, `find`, `ast_edit`, `lsp`, `bash` and `eval`.

For the first eight tools, it checks the path arguments. For `bash` and `eval`, it scans the command text for tokens that look like paths. This scan is a heuristic. It can refuse a command that only mentions a path. It cannot promise to find every path a program builds at run time.

A match gives this error:

```
Blocked ~/.ssh/id_ed25519: matches deny rule "~/.ssh".
Secrets guard refuses in every approval mode; edit rules.json to change it.
```

## Limits

- Paths are compared after `~` expansion and `..` normalization. Symlinks are not resolved. A symlink outside a denied folder can point into it.
- `bash` and `eval` are checked by scanning text. A path assembled at run time is not seen.
- The plugin checks tool calls from the main agent and from subagents.
- A user who edits `rules.json` or removes the plugin can lift the block. This protects against model mistakes, not against the operator.

## Development

```bash
bun test
```

The test file `test/index.test.ts` shows each rule and each allowed case.

## License

MIT

## Release

`release-it` bumps the version, writes `CHANGELOG.md`, commits, tags and pushes. The pushed `v*` tag starts the release workflow, which publishes to npm with provenance and creates the GitHub release.

```bash
bun run release
```

The workflow needs the repository secret `NPM_TOKEN` (an npm granular access token with publish rights).
