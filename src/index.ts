/**
 * Deny rules for credential paths, blocking outright what `tools.restrictedFolders`
 * cannot express.
 *
 * `tools.restrictedFolders` (config.yml) restricts folders only, and it raises a
 * prompt rather than refusing. That leaves two gaps this extension closes:
 *
 *   - file patterns such as `**\/.env` or `**\/*.pem` have no folder to name;
 *   - a prompt is only as good as the person clicking it, and a `yolo` approval
 *     mode removes the click.
 *
 * Every match returns `{ block: true }`, which no approval mode overrides.
 *
 * Matching follows Claude Code's deny-rule shape: a rule is a folder prefix
 * (`~/.aws`) or a `**`-style glob over the whole path (`**\/.env.production`).
 * Paths are compared after `~`/`$HOME` expansion and `..` normalization, so
 * `~/.ssh/../.ssh/id` and `/Users/x/.ssh/id` both match `~/.ssh`. `read` accepts
 * a `file:` URL, so the URL is unwrapped before the comparison.
 *
 * The filesystem tools pass a path argument. `bash` and `eval` do not, so a
 * command's path-like words are scanned instead: a `grep -r ~/.aws` or a
 * `curl -d @/Users/x/.env` must not slip past a read-only check. Scanning
 * strings is a heuristic, and it is deliberately biased toward over-matching:
 * a refused command costs a retry, a leaked key does not. Text a tool writes
 * but never reads (`content`, `old_string`, `new_string`) is not scanned.
 */
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

/** A deny rule as read from `rules.json`: a `~`/absolute folder prefix, or a glob with `*`. */
type DenyRule = string;

interface RulesFile {
	deny: DenyRule[];
}

/** Tool arguments that name a filesystem location; a value may also be a list of locations. */
const TOOL_ARG_KEYS = ["path", "paths", "file", "file_path", "filePath", "dir", "cwd", "root", "target"] as const;

/** Text fields that hold prose, a pattern or replacement text; a path in them is written, not read. */
const TEXT_ARG_KEYS = new Set(["content", "old_string", "new_string", "pattern", "query"]);

/** Tools whose arguments name a filesystem location, directly or inside a string. */
const PATH_TOOLS: Record<string, true> = {
	read: true,
	write: true,
	edit: true,
	grep: true,
	glob: true,
	find: true,
	ast_grep: true,
	ast_edit: true,
	lsp: true,
	bash: true,
	eval: true,
};

/**
 * One word of a shell command or code string. A quoted run is one word, so
 * `-m 'read .env'` stays prose while `cat .env` is a path. `$` and `=` stay
 * inside a word (`$HOME`, `--out=/x`).
 */
const TOKEN = /"[^"]*"|'[^']*'|`[^`]*`|[^\s'"`;|&()<>]+/g;

/** Names that are credential files even without a separator: `.env`, `.env.local`, `deploy.key`. */
const SENSITIVE_NAME =
	/(?:^|[\\/=])\.env(?!\.(?:example|sample|template|dist|test)$)(?:\.[\w.-]+)?$|\.(?:pem|key|crt|pfx|p12|jks|keystore)$/i;

/** The fallback list; it must equal `rules.json`, and a test holds the two together. */
const DEFAULT_RULES: DenyRule[] = [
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
	"**/*.keystore",
];

/** Expand `~`, `$HOME` and `$PWD`, unwrap a `file:` URL, resolve `..`, and use `/` everywhere. */
function normalize(raw: string, cwd: string): string {
	let text = raw;
	if (text.startsWith("file:")) {
		try {
			text = fileURLToPath(text);
		} catch {
			// Not a file URL: normalize it as a path.
		}
	}
	text = text.replace(/^\$\{?(?:HOME|USERPROFILE)\}?/i, os.homedir()).replace(/^\$\{?PWD\}?/i, cwd);
	const expanded = text === "~" ? os.homedir() : text.startsWith("~/") ? path.join(os.homedir(), text.slice(2)) : text;
	return path.resolve(cwd, expanded).replace(/\\/g, "/").replace(/(.)\/+$/, "$1");
}

/** Expand a leading `~` in a glob rule without touching its `*` characters. */
function expandHome(text: string): string {
	if (text === "~") return os.homedir().replace(/\\/g, "/");
	if (text.startsWith("~/")) return path.join(os.homedir(), text.slice(2)).replace(/\\/g, "/");
	return text;
}

/**
 * Compile a Claude-style `*`/`**` glob into one anchored regex.
 * `**\/` means "any depth, including none", so `**\/.env` matches `/.env` too.
 * `**` matches across separators; a lone `*` does not.
 */
function globToRegExp(glob: string): RegExp {
	const escaped = glob
		.split("")
		.map(char => (/[\\^$+.()|[\]{}?]/.test(char) ? `\\${char}` : char))
		.join("");
	const source = escaped
		.replace(/\*\*\//g, "\u0000")
		.replace(/\*\*/g, "\u0001")
		.replace(/\*/g, "\u0002")
		.replace(/\u0000/g, "(?:.*/)?")
		.replace(/\u0001/g, ".*")
		.replace(/\u0002/g, "[^/]*");
	return new RegExp(`^${source}$`, "i");
}

/** macOS and Windows fold case in the filesystem, so there `~/.SSH` opens `~/.ssh`. */
const FOLD_CASE = process.platform === "darwin" || process.platform === "win32";

/**
 * On a case-insensitive filesystem, compare lowercase so one folder has one
 * spelling. Elsewhere the names are distinct folders and stay distinct.
 */
function isUnder(candidate: string, root: string): boolean {
	const [left, right] = FOLD_CASE ? [candidate.toLowerCase(), root.toLowerCase()] : [candidate, root];
	return left === right || left.startsWith(`${right}/`);
}

interface CompiledRule {
	name: string;
	matches: (candidate: string) => boolean;
}

/**
 * A rule without `*` is a folder: the folder and everything below it.
 * A rule with `*` is a Claude-style glob over the whole path.
 */
function compile(rules: DenyRule[], cwd: string): CompiledRule[] {
	const out: CompiledRule[] = [];
	for (const rule of rules) {
		if (typeof rule !== "string" || rule.trim().length === 0) continue;
		const text = rule.trim();
		if (!text.includes("*")) {
			const root = normalize(text, cwd);
			out.push({ name: text, matches: candidate => isUnder(candidate, root) });
			continue;
		}
		const expression = globToRegExp(expandHome(text));
		out.push({ name: text, matches: candidate => expression.test(candidate) });
	}
	return out;
}

/**
 * The rules file: `$OMP_SECRETS_GUARD_RULES` when set, else `rules.json` beside
 * this module. An installed package is replaced on upgrade, so a user who edits
 * its `rules.json` loses the edit; point the variable at a file you own instead.
 */
function rulesFile(): string {
	const override = process.env.OMP_SECRETS_GUARD_RULES;
	return override !== undefined && override.trim().length > 0
		? path.resolve(override.trim())
		: fileURLToPath(new URL("../rules.json", import.meta.url));
}

let warned = false;

function loadRules(file: string): DenyRule[] {
	try {
		const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as Partial<RulesFile>;
		if (Array.isArray(parsed.deny) && parsed.deny.length > 0) return parsed.deny;
		if (!warned) {
			warned = true;
			console.warn(`secrets-guard: ${file} has no "deny" list; using the built-in rules`);
		}
	} catch (error) {
		// Missing or malformed: the built-in list still guards the common paths.
		if (!warned) {
			warned = true;
			console.warn(`secrets-guard: cannot read ${file}; using the built-in rules (${(error as Error).message})`);
		}
	}
	return DEFAULT_RULES;
}

/**
 * Words of a command or code string that can name a path: one with a
 * separator, or a credential file name. `--out=.env` names a path after `=`.
 */
function pathTokens(text: string): string[] {
	const out: string[] = [];
	for (const match of text.match(TOKEN) ?? []) {
		// A quoted word keeps its text, minus the quotes.
		const quote = match[0];
		const word = quote === '"' || quote === "'" || quote === "`" ? match.slice(1, -1) : match;
		const equal = word.lastIndexOf("=");
		for (const part of equal > 0 ? [word, word.slice(equal + 1)] : [word]) {
			if (part.includes("/") || part.includes("\\") || SENSITIVE_NAME.test(part)) out.push(part);
		}
	}
	return out;
}

function candidatePaths(toolName: string, input: Record<string, unknown>): string[] {
	const out: string[] = [];
	for (const key of TOOL_ARG_KEYS) {
		const value = input[key];
		if (typeof value === "string" && value.length > 0) out.push(value);
		else if (Array.isArray(value)) {
			for (const item of value) if (typeof item === "string" && item.length > 0) out.push(item);
		}
	}
	// `glob` matches a path glob, unlike every other tool's `pattern`, which is a regex.
	if (toolName === "glob" && typeof input.pattern === "string" && input.pattern.length > 0) out.push(input.pattern);
	// Commands and code carry the path inside a longer string.
	for (const [key, value] of Object.entries(input)) {
		if (TEXT_ARG_KEYS.has(key) || typeof value !== "string") continue;
		out.push(...pathTokens(value));
	}
	return out;
}

export default function (pi: ExtensionAPI) {
	let cached: { file: string; cwd: string; mtimeMs: number; rules: CompiledRule[] } | undefined;

	const rulesFor = (cwd: string): CompiledRule[] => {
		const file = rulesFile();
		const mtimeMs = (() => {
			try {
				return fs.statSync(file).mtimeMs;
			} catch {
				return 0;
			}
		})();
		if (cached?.file === file && cached.cwd === cwd && cached.mtimeMs === mtimeMs) return cached.rules;
		const rules = compile(loadRules(file), cwd);
		cached = { file, cwd, mtimeMs, rules };
		return rules;
	};

	pi.on("tool_call", (event, ctx) => {
		if (PATH_TOOLS[event.toolName] !== true) return undefined;
		const input = (event.input ?? {}) as Record<string, unknown>;
		if (Object.keys(input).length === 0) return undefined;
		const rules = rulesFor(ctx.cwd);
		for (const candidate of candidatePaths(event.toolName, input)) {
			let absolute: string;
			try {
				absolute = normalize(candidate, ctx.cwd);
			} catch {
				continue;
			}
			for (const rule of rules) {
				if (!rule.matches(absolute)) continue;
				return {
					block: true,
					reason: `Blocked ${candidate}: matches deny rule "${rule.name}". Secrets guard refuses in every approval mode; edit rules.json to change it.`,
				};
			}
		}
		return undefined;
	});
}
