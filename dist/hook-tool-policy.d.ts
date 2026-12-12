import { isOfficialMarrowMcpEvent, isOfficialMarrowMcpTool } from './own-tool';
export { isOfficialMarrowMcpEvent, isOfficialMarrowMcpTool };
/**
 * Marks the Bash twin of a PowerShell call (toolPolicyReading): its text is PowerShell, not Bash. A symbol,
 * so no field of a host event or of a tool input (JSON has no symbols) can set or clear it.
 */
export declare const SHELL_DIALECT: unique symbol;
export type ToolPolicyEvent = {
    tool_name?: string;
    tool_input?: unknown;
    input_truncated?: boolean;
    [SHELL_DIALECT]?: ShellDialect;
};
/** The shell a command text is written in, when it is not Bash's own. */
export type ShellDialect = 'powershell';
export declare function normalizeHookToolName(value: unknown): string;
/** An MCP tool in any host form, including Codex's `functions.` namespace (repeated or padded). */
export declare function isMcpHookTool(value: unknown): boolean;
export declare function isProtectedShellMutation(command: string): boolean;
/**
 * The command an argument vector runs (Codex may send `command: ["bash", "-lc", "<command>"]`), or null for anything that
 * is not a non-empty list of strings. `sh -c TEXT` (any of sh, bash, zsh, dash, ksh, by any path, with -c last in its
 * option word) is TEXT; any other vector runs without a shell, so every word is literal and any word holding a character
 * the shell reads is single-quoted. The normalized action reads a vector the same way.
 */
export declare function argvCommandText(value: unknown): string | null;
export declare function hookToolCommand(event: ToolPolicyEvent): string;
export type ShellSegment = {
    words: string[];
    outputs: string[];
    inputs: string[];
    expansions: string[];
};
/** `listing` (CLIENT-MISS3 FX-3): a credential-store listing: not read-only (the server answers), no local secret hold, labels as `read`. */
export type ShellSegmentVerdict = 'read' | 'secret' | 'other' | 'listing';
/**
 * Splits a shell command into simple commands at |, ||, &&, ;, & and newlines,
 * honoring quotes. Returns null for syntax whose effect cannot be judged from
 * the words alone (command or process substitution, subshells, heredocs,
 * complex parameter expansion); callers then fall back to whole-command rules.
 */
export declare function parseShellSegments(command: string, dialect?: ShellDialect): ShellSegment[] | null;
/** Resolves ~, $HOME, ., .. and repeated slashes against the directory the command runs in. */
export declare function normalizedToolPath(value: string, base?: string): string;
/**
 * A SECRET_PATTERNS glob (src/secret-paths.ts) as a regex, the way the vendored classifier's globToRegex reads
 * it (the table holds only `**`/`*` globs, home-agnostic `**`/ prefixes and absolute paths).
 */
export declare function secretPatternRegex(pattern: string): RegExp;
/** True for a path that holds secret or credential material. */
export declare function isSecretPath(value: string, base?: string): boolean;
/** True for a secret file or Marrow's own local control state. */
export declare function isProtectedWriteTarget(value: string, base?: string): boolean;
/** True for an environment variable name that conventionally holds a secret. */
export declare function isSecretVariableName(value: string): boolean;
export type EnvironmentPrintCheck = (command: string) => boolean;
export declare function withMasterListing<T>(read: () => T): T;
/**
 * Classifies one simple command: a read-only inspection, a secret access, or anything else.
 * In the PowerShell dialect no command is a read-only inspection and no program is exempt from
 * the content-read check (Bash's allowlists name Bash programs; `type` and `cat` read files in
 * PowerShell, and `ls env:` and `echo $env:X` print the environment): every word is judged as a
 * file a command may read.
 */
export declare function shellSegmentVerdict(segment: ShellSegment, cwd?: string | null, dialect?: ShellDialect, text?: string): ShellSegmentVerdict;
export type ProtectedProgramClass = 'security' | 'publish' | 'deploy';
declare function ownerListText(path: string): string | null;
export declare function protectedProgramClasses(command: string, cwd?: string | null, io?: {
    read: typeof ownerListText;
    now: () => number;
}): ProtectedProgramClass[];
/**
 * True when the policy's own reading is the whole answer for a shell command: it parses, every simple command in it is a recognised read-only
 * program (a `cat`, `grep`, `ls`, `jq`, `ps`, never a wrapper such as `bash -c`, `eval`, `sudo`, `ssh`, `xargs` or a program that writes), and no word
 * holds a glob, a brace or a variable (those can spell a name the text does not hold). Such a command names its files in the words the policy already
 * judges, so a second reading of it by the mapper could only add the mapper's own over-stops (the pattern or filter operand of `grep .env README.md`).
 */
export declare function policyReadsAllWords(command: string): boolean;
/** Files a file-reading or file-editing tool targets, including apply_patch file headers. */
export declare function toolTargetPaths(event: ToolPolicyEvent): string[];
/**
 * True when a tool reads secret or credential material, or writes a secret file
 * or Marrow's local control state. Unparseable shell falls back to a token scan.
 * A Monitor command, and any shell text another tool carries, is read as Bash
 * reads its command; a PowerShell command in the PowerShell dialect, which
 * reads every word as a file the command may read (toolPolicyReading).
 */
export declare function isSecretMaterialAccess(event: ToolPolicyEvent, printsEnvironment?: EnvironmentPrintCheck): boolean;
/** isSecretMaterialAccess for the call's own tool name only (every tool before the built-ins were hooked). */
export declare function isSecretMaterialAccessAsNamed(event: ToolPolicyEvent, printsEnvironment?: EnvironmentPrintCheck): boolean;
/**
 * True only for Antigravity's built-in strictly read-only research subagent
 * (`invoke_subagent` with exact `TypeName: "research"` and no shell text fields).
 * That subagent has no write, shell, or network tools, so prompt prose mentioning
 * words like `.env` or `deploy` is non-acting delegation. Write-capable subagents
 * (`self`, custom agents, or missing/unknown `TypeName`) stay fully protected.
 */
export declare function isReadOnlyResearchSubagent(event: ToolPolicyEvent): boolean;
/**
 * True only for Antigravity's built-in strictly read-only UI and coordination
 * tools (`update_steps` with exact `{ steps: unknown[] }`, `ask_question` with
 * exact `{ questions: unknown[] }`, `manage_subagents` with exact
 * `{ Action: "list" }`, and `manage_task` with exact `{ Action: "list" }` or
 * `{ Action: "status", TaskId?: string }`) carrying no shell text fields and
 * no adapter truncation/trimming (`input_truncated`). Mutating actions (`kill`,
 * `kill_all`, `send_input`), extra keys, MCP/case/padding spoofs, or injected
 * `command`/`script` fields stay governed.
 */
export declare function isReadOnlyAntigravityCoordinationTool(event: ToolPolicyEvent): boolean;
/**
 * True only for Antigravity's built-in auditable non-acting coordination calls:
 * `send_message` with exact `{ Recipient: string, Message: string }`, and
 * `manage_subagents` termination (`{ Action: "kill", ConversationIds: string[] }`
 * or `{ Action: "kill_all" }`), with no adapter truncation or extra fields.
 * Reported to Marrow (`readOnly: false`), never elevated by prose keywords.
 * `manage_task` `send_input`/`kill` is intentionally excluded so shell input
 * delivered to a background task stays subject to full keyword/shell classification.
 */
export declare function isNonActingAntigravityCoordinationTool(event: ToolPolicyEvent): boolean;
/**
 * The text whose words decide a tool's action type, surfaces and keyword
 * protection. Read-only shell segments, task bookkeeping and the content an
 * editing tool writes are excluded: naming a word is not performing it.
 */
export declare function toolClassificationText(event: ToolPolicyEvent): string;
/**
 * Whether a tool runs its text as a shell command: Bash and the other terminal tools (Codex exec, Cursor Shell, ...),
 * Monitor and PowerShell. Every other tool whose text is read as shell words (ToolSearch, a prompt, a path, an unknown
 * tool's `command`) only borrows the parser, so no word of it is known to be a program.
 */
export declare function isShellTextTool(event: ToolPolicyEvent): boolean;
/** Editing and task tools are judged by their target, not by shell-like text in their input. */
export declare function isShellGovernedTool(event: ToolPolicyEvent): boolean;
/**
 * Whether a call only reads. A shell reading (Monitor, a native git
 * equivalent) is read-only exactly when Bash running its text is; a PowerShell
 * call never is (Bash's read-only commands are Bash's); any other
 * call carrying shell text is read-only only when both its own reading and
 * Bash running the text are (never more than before).
 */
export declare function isReadOnlyToolEvent(event: ToolPolicyEvent): boolean;
/** isReadOnlyToolEvent for the call's own tool name only (every tool before the built-ins were hooked). */
export declare function isReadOnlyToolEventAsNamed(event: ToolPolicyEvent, printsEnvironment?: EnvironmentPrintCheck): boolean;
export type ToolPolicyReading = {
    /** How the call's own name is read: as named (every tool before the built-ins were hooked), as Read, or as a call whose words are not actions. */
    base: 'named' | 'read' | 'non_acting';
    /** Bash calls the call amounts to: its command or script text, or a native tool's fixed git command. */
    shell: BashTwin[];
    /** Read exactly as Bash running `shell` (its own reading ignored); otherwise the stricter of both. */
    exact: boolean;
    /** An exact reading that is a shell tool (Monitor): classified under Bash's own label. */
    bashLabel: boolean;
    /** Set when `shell` is not Bash's text: the dialect its twins are read in (PowerShell: never read-only, no allowlist). */
    dialect?: ShellDialect;
};
type BashTwin = {
    tool_name: string;
    tool_input: {
        command: string;
    };
    [SHELL_DIALECT]?: ShellDialect;
};
export declare function toolPolicyReading(event: ToolPolicyEvent): ToolPolicyReading;
/** The Read call a Read-equivalent tool is read as (same input). */
export declare function readEquivalent(event: ToolPolicyEvent): ToolPolicyEvent;
/**
 * The shell text of a plain Monitor or PowerShell call (one command or script string, no field
 * that changes what runs besides it), else null. Only such a call is keyed as shell text.
 */
export declare function shellCommandToolText(event: ToolPolicyEvent): string | null;
/**
 * The run options (`timeout`, `timeout_ms`, `run_in_background`) a Monitor or PowerShell call carries, in a
 * fixed order and as sent, or null for any other call or when it carries none. They are part of the key
 * of the call (normalized-action, hook-contract exactHookTarget); `description` is not.
 */
export declare function shellCommandToolRunOptions(event: ToolPolicyEvent): Record<string, unknown> | null;
/** A Claude Code built-in keyed by its whole input (a native git equivalent, Skill, or a call whose words are not actions). */
export declare function isWholeInputNativeTool(event: ToolPolicyEvent): boolean;
