import type { ToolPolicyEvent } from './hook-tool-policy';
/**
 * T2 (control-file gap): a write, delete, move or chmod of Marrow's own control files, of the hooks settings of any host, or of the
 * files that make a command run later (shell rc and profile files, Claude Code shell snapshots, crontab, systemd user units, the CI
 * workflows and local actions under .github) is a `security` action. The kinds: `marrow-control` and `persistence`. This module only
 * labels: the hook sends `security on <kind>` at risk high, protected. The hold is the backend's: its protected-class rule holds a hook
 * class text with the `security` class word while PROTECTED_CLASS_HOLD_MODE is on (watch mode only records a would-hold); the
 * `secrets_security` risk category it adds names that hold and never makes one by itself. Any tool and any shell form: a file tool is
 * judged by its target path, a shell command by every redirect target and every word a program that can write is given, a command
 * the parser cannot read by its text and each of its words. Every path is resolved (the folders a chain moved into, `..`, links
 * followed, a dangling link to its target); a path that cannot be resolved is held (fail closed). Reads (cat, grep, ls, crontab -l)
 * are not stopped here.
 */
export type SelfProtectKind = 'marrow-control' | 'persistence';
/** The kind of protected file a path or word names, or null. Control files win over persistence files. */
export declare function protectedMention(text: string): SelfProtectKind | null;
/**
 * The kind of protected file a mutating call touches, or null. `cwd` resolves relative targets. Call it only for a call that is not
 * read-only: a Read of ~/.bashrc stays a read.
 */
export declare function selfProtectKind(event: ToolPolicyEvent, cwd?: string): SelfProtectKind | null;
//# sourceMappingURL=self-protect.d.ts.map