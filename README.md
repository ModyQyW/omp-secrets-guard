# omp-secrets-guard

English | [简体中文](README.zh-CN.md)

This plugin stops OMP tools from reading credential files. A match refuses the call. No approval mode can override the refusal, and `yolo` is no exception.

OMP has two built-in protections against secrets. Each one has a limit:

| Built-in | Limit |
| --- | --- |
| `tools.restrictedFolders` | Accepts folders only. A file pattern such as `**/.env` has no folder to name. It asks for approval and does not refuse. |
| `tools.approval.read: deny` | Denies the complete `read` tool. It cannot name a path. |

This plugin adds path rules that refuse. One match refuses one call.

## Install

Install the npm package:

```bash
omp plugin install omp-secrets-guard
```

To stay on one version, name it:

```bash
omp plugin install omp-secrets-guard@0.1.3
```

You can install from GitHub instead:

```bash
omp plugin install github:ModyQyW/omp-secrets-guard
```

You can also add the marketplace first:

```bash
omp plugin marketplace add ModyQyW/omp-secrets-guard
omp plugin install secrets-guard@omp-secrets-guard
```

Start a new OMP session after the install.

`omp plugin upgrade` installs the newest version.

## Default rules

`rules.json` holds the rules. A rule without `*` is a folder. The rule covers the folder and all files below it. A rule with `*` is a path glob. `**/` means any depth.

```json
[
  "~/.aws",
  "~/.ssh",
  "~/.gnupg",
  "~/.config/gh",
  "~/.config/gcloud",
  "~/.kube",
  "~/.docker",
  "**/.npmrc",
  "**/.netrc",
  "**/.pypirc",
  "**/.git-credentials",
  "**/.pgpass",
  "**/.env",
  "**/.env.local",
  "**/.env.prod",
  "**/.env.prod.local",
  "**/.env.production",
  "**/.env.production.local",
  "**/.env.staging",
  "**/.env.staging.local",
  "**/.env.development",
  "**/.env.development.local",
  "**/.env.vault",
  "**/.env.bak",
  "**/.env.old",
  "**/.envrc",
  "**/secrets",
  "**/secrets/**",
  "**/credentials*",
  "**/credentials/**",
  "**/*.pem",
  "**/*.key",
  "**/*.crt",
  "**/*.pfx",
  "**/*.p12",
  "**/*.jks",
  "**/*.keystore"
]
```

You can edit `rules.json` in the installed package. OMP reloads the file when it changes.

`omp plugin upgrade` replaces the installed package. It also replaces your edit. To keep your rules across upgrades, write your rules to your own file and set `OMP_SECRETS_GUARD_RULES` to its path. The variable replaces the bundled list completely.

## What is checked

The plugin checks these tools: `read`, `write`, `edit`, `grep`, `glob`, `find`, `ast_grep`, `ast_edit`, `lsp`, `bash` and `eval`.

For the filesystem tools, the plugin checks each path argument. A path argument can be one string or a list of strings. `read` also accepts a `file:` URL, and the plugin unwraps that URL first.

For `bash` and `eval`, the plugin splits the command or code into words. A word is suspect when it contains a separator or names a credential file. The plugin then checks each suspect word as a path. This step is a heuristic. If a program builds a path at run time, the plugin does not see the path.

The plugin does not check text that a tool writes but never reads. Examples are `content`, `old_string`, `new_string` and a `grep` pattern. A document can name `.env` without a refusal. A `glob` pattern is the exception: that pattern selects files, so the plugin checks it.

The plugin expands `~`, `$HOME`, `${HOME}` and `$PWD` before the comparison. It also resolves `..` and accepts `\` as a separator.

A match gives this error:

```
Blocked ~/.ssh/id_ed25519: matches deny rule "~/.ssh".
Secrets guard refuses in every approval mode; edit rules.json to change it.
```

## Limits

- The plugin does not resolve symlinks. A symlink outside a denied folder can point into the folder.
- The plugin does not see a path that a program builds at run time.
- On macOS and Windows, the filesystem ignores letter case. There, the plugin compares folder names without letter case, so `~/.SSH` matches `~/.ssh`.
- The plugin checks tool calls from the main agent and from subagents.
- The plugin does not check MCP tools or custom tools. Such a tool can read a credential file.
- A user can lift the block. To lift the block, the user edits `rules.json` or removes the plugin. The plugin protects against model mistakes, not against the operator.

## Development

```bash
bun test
```

`test/index.test.ts` shows each rule and each allowed case.

## License

MIT

## Release

`release-it` does these steps: it increments the version, writes `CHANGELOG.md`, commits, tags and pushes. The pushed `v*` tag starts the release workflow. The workflow publishes the package to npm and creates the GitHub release.

```bash
bun run release
```

The workflow needs the repository secret `NPM_TOKEN`. Use an npm granular access token with publish rights.
