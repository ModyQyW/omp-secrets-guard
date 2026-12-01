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
 * Paths are compared after `~` expansion and `..` normalization, so `~/.ssh/../.ssh/id`
 * and `/Users/x/.ssh/id` both match `~/.ssh`.
 *
 * The filesystem tools pass a path argument. `bash` and `eval` do not, so a
 * command's path-like tokens are scanned instead: a `grep -r ~/.aws` or a
 * `curl -d @/Users/x/.env` must not slip past a read-only check. Scanning
 * strings is a heuristic, and it is deliberately biased toward over-matching:
 * a refused command costs a retry, a leaked key does not.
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

const TOOL_ARG_KEYS = ["path", "file_path", "filePath", "pattern", "dir", "cwd", "root", "target"] as const;

/** Tools whose arguments name a filesystem location, directly or inside a string. */
const PATH_TOOLS: Record<string, true> = {
	read: true,
	write: true,
	edit: true,
	grep: true,
	glob: true,
	find: true,
	ast_edit: true,
	lsp: true,
	bash: true,
	eval: true,
};

/** A shell or code token that looks like a path: `~/…`, `/…`, `./…`, `../…`, `C:\…`, or a sensitive file name. */
const PATH_TOKEN =
	/(?:[A-Za-z]:[\\/]|~[\\/]|\.{1,2}[\\/]|\/)[^\s'"`;|&()<>]+|\b\.env(?:\.[\w.-]+)?\b|\b[^\s'"`;|&()<>,]+\.(?:pem|key|crt|pfx|p12|jks|keystore)\b/gi;

const DEFAULT_RULES: DenyRule[] = [
	"~/.aws",
	"~/.ssh",
	"~/.gnupg",
	"~/.config/gh",
	"**/.env",
	"**/.env.local",
	"**/.env.prod",
	"**/.env.prod.local",
	"**/.env.production",
	"**/.env.production.local",
	"**/.env.staging",
	"**/.env.staging.local",
	"**/secrets/**",
	"**/*.pem",
	"**/*.key",
	"**/*.crt",
	"**/credentials*",
];

/**
 * Expand `~`, resolve `..`, drop a trailing separator, and use `/` as the
 * separator everywhere: rules are written with `/`, Windows paths are not.
 */
function normalize(raw: string, cwd: string): string {
	const expanded = raw === "~" ? os.homedir() : raw.startsWith("~/") ? path.join(os.homedir(), raw.slice(2)) : raw;
	return path.resolve(cwd, expanded).replace(/\\/g, "/").replace(/(.)\/+$/, "$1");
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

function isUnder(candidate: string, root: string): boolean {
	return candidate === root || candidate.startsWith(`${root}/`);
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
		const expression = globToRegExp(text);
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

function loadRules(file: string): DenyRule[] {
	try {
		const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as Partial<RulesFile>;
		if (Array.isArray(parsed.deny) && parsed.deny.length > 0) return parsed.deny;
	} catch {
		// Missing or malformed: the built-in list still guards the common paths.
	}
	return DEFAULT_RULES;
}

function candidatePaths(input: Record<string, unknown>): string[] {
	const out: string[] = [];
	for (const key of TOOL_ARG_KEYS) {
		const value = input[key];
		if (typeof value === "string" && value.length > 0) out.push(value);
	}
	// Commands and code carry the path inside a longer string.
	for (const value of Object.values(input)) {
		if (typeof value !== "string") continue;
		for (const token of value.match(PATH_TOKEN) ?? []) out.push(token);
	}
	return out;
}

export default function (pi: ExtensionAPI) {
	let cached: { file: string; mtimeMs: number; rules: CompiledRule[] } | undefined;

	const rulesFor = (cwd: string): CompiledRule[] => {
		const file = rulesFile();
		const mtimeMs = (() => {
			try {
				return fs.statSync(file).mtimeMs;
			} catch {
				return 0;
			}
		})();
		if (cached?.file === file && cached.mtimeMs === mtimeMs) return cached.rules;
		const rules = compile(loadRules(file), cwd);
		cached = { file, mtimeMs, rules };
		return rules;
	};

	pi.on("tool_call", (event, ctx) => {
		if (PATH_TOOLS[event.toolName] !== true) return undefined;
		const input = (event.input ?? {}) as Record<string, unknown>;
		if (Object.keys(input).length === 0) return undefined;
		const rules = rulesFor(ctx.cwd);
		for (const candidate of candidatePaths(input)) {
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
