# omp-secrets-guard

[English](README.md) | 简体中文

本插件阻止 OMP 的工具读取凭据文件。命中一次，拒绝一次。任何审批模式都不能覆盖拒绝，`yolo` 也不例外。

OMP 自带两种保护方式，各有缺口：

| 自带方式 | 缺口 |
| --- | --- |
| `tools.restrictedFolders` | 只接受目录。`**/.env` 这类文件模式没有目录可写。它只请求审批，不拒绝。 |
| `tools.approval.read: deny` | 拒绝整个 `read` 工具。不能指定路径。 |

本插件增加会拒绝的路径规则。一次匹配，拒绝一次调用。

## 安装

安装 npm 包：

```bash
omp plugin install omp-secrets-guard
```

要固定版本，请写明版本号：

```bash
omp plugin install omp-secrets-guard@0.1.3
```

也可以从 GitHub 安装：

```bash
omp plugin install github:ModyQyW/omp-secrets-guard
```

也可以先添加市场：

```bash
omp plugin marketplace add ModyQyW/omp-secrets-guard
omp plugin install secrets-guard@omp-secrets-guard
```

安装后必须新开一个 OMP 会话。

`omp plugin upgrade` 安装最新版本。

## 默认规则

规则文件是 `rules.json`。不含 `*` 的规则是目录。该规则覆盖目录及其下所有文件。含 `*` 的规则是路径通配。`**/` 表示任意深度。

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

你可以修改已安装包内的 `rules.json`。文件变化后 OMP 重新加载。

`omp plugin upgrade` 会替换已安装的包，你的修改也一并丢失。要让规则跨升级保留，把规则写进你自己的文件，再把 `OMP_SECRETS_GUARD_RULES` 设成该文件路径。该变量完全替换内置列表。

## 检查范围

插件检查这些工具：`read`、`write`、`edit`、`grep`、`glob`、`find`、`ast_grep`、`ast_edit`、`lsp`、`bash`、`eval`。

对文件工具，插件检查每个路径参数。路径参数可以是一个字符串，也可以是字符串列表。`read` 还接受 `file:` URL，插件会先解包该 URL。

对 `bash` 和 `eval`，插件把命令或代码拆成词。含分隔符的词，或名字是凭据文件的词，都会被当作路径检查。这一步是启发式的。如果程序在运行时拼出路径，插件看不到该路径。

插件不检查工具只写不读的文本。例如 `content`、`old_string`、`new_string` 和 `grep` 的 `pattern`。文档里出现 `.env` 不会触发拒绝。`glob` 的 `pattern` 是例外：该参数用于挑选文件，插件会检查它。

插件在比较前展开 `~`、`$HOME`、`${HOME}` 和 `$PWD`。它也会规范化 `..`，并把 `\` 当作分隔符。

命中时返回以下错误：

```
Blocked ~/.ssh/id_ed25519: matches deny rule "~/.ssh".
Secrets guard refuses in every approval mode; edit rules.json to change it.
```

## 限制

- 插件不解析符号链接。指向受保护目录的符号链接可以绕过检查。
- 插件看不到程序在运行时拼出的路径。
- 在 macOS 和 Windows 上，文件系统忽略字母大小写。此时插件比较目录名时也不区分大小写，因此 `~/.SSH` 会命中 `~/.ssh`。
- 插件检查主 Agent 和子 Agent 的工具调用。
- 插件不检查 MCP 工具和自定义工具。这类工具可以读取凭据文件。
- 操作者可以解除阻止。修改 `rules.json` 或删除插件即可。本插件防模型误操作，不防操作者。

## 开发

```bash
bun test
```

测试文件 `test/index.test.ts` 列出每条规则和每个允许的用例。

## 许可证

MIT

## 发布

`release-it` 执行以下步骤：提升版本号、写 `CHANGELOG.md`、提交、打标签并推送。推送的 `v*` 标签启动发布流程。流程向 npm 发布，然后创建 GitHub Release。

```bash
bun run release
```

发布流程需要仓库 secret `NPM_TOKEN`。请使用有发布权限的 npm granular access token。
