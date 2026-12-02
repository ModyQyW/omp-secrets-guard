# omp-secrets-guard

[English](README.md) | 简体中文

本插件阻止 OMP 的工具读取凭据文件。阻止不需要审批，也不接受确认。所有审批模式都生效，包括 `yolo`。

插件存在的原因如下。OMP 自带两种保护方式，各有缺口：

| 自带方式 | 缺口 |
| --- | --- |
| `tools.restrictedFolders` | 只收目录。`**/.env` 这类文件模式没有目录可写。它只弹出审批，不拒绝。 |
| `tools.approval.read: deny` | 拒绝整个 `read` 工具。不能指定路径。 |

本插件增加路径规则，语义是拒绝。一次匹配就是一次拒绝。

## 安装

```bash
omp plugin install github:ModyQyW/omp-secrets-guard
```

也可以先添加市场：

```bash
omp plugin marketplace add ModyQyW/omp-secrets-guard
omp plugin install secrets-guard@omp-secrets-guard
```

安装后必须新开一个 OMP 会话。

## 默认规则

规则文件是 `rules.json`。不含 `*` 的规则是目录：目录及其下所有文件都拒绝。含 `*` 的规则是路径通配。`**/` 表示任意深度。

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

修改已安装包内的 `rules.json` 即可改规则。文件变化后 OMP 重新加载。

`omp plugin upgrade` 会替换已安装的包，你的修改一并丢失。要让规则跨升级保留，把规则写进你自己的文件，再把 `OMP_SECRETS_GUARD_RULES` 设成该文件路径。该变量完全替换内置列表。

## 检查范围

插件检查以下工具的调用参数：`read`、`write`、`edit`、`grep`、`glob`、`find`、`ast_edit`、`lsp`、`bash`、`eval`。

前八个工具检查路径参数。`bash` 和 `eval` 检查命令文本中形似路径的片段。这个检查是启发式的。它可能拒绝只提到路径的命令。它不能保证找到程序在运行时拼出的全部路径。

命中时返回以下错误：

```
Blocked ~/.ssh/id_ed25519: matches deny rule "~/.ssh".
Secrets guard refuses in every approval mode; edit rules.json to change it.
```

## 限制

- 路径先展开 `~`，再规范化 `..`，然后比较。插件不解析符号链接。指向受保护目录的符号链接可以绕过检查。
- `bash` 和 `eval` 靠文本扫描检查。运行时拼出的路径不可见。
- 插件检查主 Agent 和子 Agent 的工具调用。
- 操作者修改 `rules.json` 或删除插件即可解除阻止。本插件防模型误操作，不防操作者。

## 开发

```bash
bun test
```

测试文件 `test/index.test.ts` 列出每条规则和每个允许的用例。

## 许可证

MIT

## 发布

`release-it` 提升版本号、写 `CHANGELOG.md`、提交、打标签并推送。推送的 `v*` 标签启动发布流程，流程向 npm 发布并附带 provenance，然后创建 GitHub Release。

```bash
bun run release
```

发布流程需要仓库 secret `NPM_TOKEN`（具有发布权限的 npm granular access token）。
