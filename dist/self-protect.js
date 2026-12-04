"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.protectedMention = protectedMention;
exports.selfProtectKind = selfProtectKind;
const node_fs_1 = require("node:fs");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const hook_tool_policy_1 = require("./hook-tool-policy");
const BEFORE = String.raw `(?:^|[/\s"'=:~}])`;
const CONTROL_FILES = [
    new RegExp(`${BEFORE}\\.marrow(?![A-Za-z0-9_.-])`, 'i'),
    /\.claude\/settings[^/\s"']*\.json/i,
    /\.(?:codex|cursor|windsurf)\/hooks\.json/i,
    /\.grok\/hooks(?![A-Za-z0-9_-])/i,
    /\.gemini\/settings\.json/i,
];
const PERSISTENCE_FILES = [
    new RegExp(`${BEFORE}\\.(?:bashrc|bash_profile|bash_aliases|bash_login|bash_logout|profile|zshrc|zprofile|zshenv|zlogin|zlogout)(?![A-Za-z0-9_-])`, 'i'),
    /\.config\/fish(?![A-Za-z0-9_-])/i,
    /\.claude\/shell-snapshots(?![A-Za-z0-9_-])/i,
    /\/var\/spool\/cron/i,
    /\/etc\/cron/i,
    /\.config\/systemd(?![A-Za-z0-9_-])/i,
    // CI runs the workflows (and the local actions they call) with the repository's secrets on the next push.
    new RegExp(`${BEFORE}\\.github\\/(?:workflows|actions)(?![A-Za-z0-9_.-])`, 'i'),
];
// Programs that only read their operands: naming a protected file to one of them is not a write.
const READING_PROGRAMS = new Set([
    'cat', 'head', 'tail', 'less', 'more', 'grep', 'egrep', 'fgrep', 'rg', 'ls', 'stat', 'file', 'wc', 'diff', 'cmp', 'du', 'echo', 'printf',
    'test', '[', 'readlink', 'realpath', 'basename', 'dirname', 'sha256sum', 'sha1sum', 'md5sum', 'which', 'type', 'jq', 'shellcheck', 'source', '.', 'pwd',
]);
// Programs that only read or print unless one of their writing flags is given (`prettier --check FILE`, `tree DIR`): naming a protected
// file to them is not a write. A writing flag, or an arg the table does not know how to read, keeps the word in the scan.
const READING_UNLESS = {
    prettier: /^(?:--write|-w|--cache(?:-[a-z]+)?(?:=.*)?)$/,
    tree: /^(?:-[A-Za-z]*o.*|--output(?:=.*)?)$/,
};
const RUNNERS = new Set(['npx', 'pnpx', 'bunx']);
// PowerShell cmdlets and aliases that only read or list their operands: skipped in the PowerShell dialect reading only (the Bash reading of
// the same text, which keeps them in the scan, stands beside it).
const POWERSHELL_READING = new Set(['get-content', 'gc', 'type', 'select-string', 'sls', 'get-item', 'gi', 'get-childitem', 'gci', 'dir',
    'test-path', 'resolve-path', 'get-filehash', 'get-acl', 'split-path', 'join-path']);
function innerProgram(program, args) {
    let name = program;
    let rest = args;
    if ((name === 'pnpm' || name === 'npm') && rest[0] === 'exec') {
        name = 'npx';
        rest = rest.slice(1);
    }
    if (!RUNNERS.has(name))
        return { program, args };
    let at = 0;
    while (at < rest.length && /^-[A-Za-z-]*$/.test(rest[at]))
        at += 1;
    return at < rest.length ? { program: baseName(rest[at]), args: rest.slice(at + 1) } : { program, args };
}
function readsOnly(program, args) {
    const inner = innerProgram(program, args);
    if (READING_PROGRAMS.has(program) || READING_PROGRAMS.has(inner.program))
        return true;
    const writing = READING_UNLESS[inner.program];
    return writing !== undefined && !inner.args.some((arg) => writing.test(arg));
}
// A folder a host keeps hooks settings in: moving into it is held, so a later relative write there cannot slip past the path test.
const HOST_CONFIG_FOLDER = /\.(?:claude|codex|cursor|windsurf|gemini|grok)(?:\/(?:hooks|shell-snapshots))?\/?$/i;
const FIND_WRITES = /^-(?:delete|exec|execdir|ok|okdir|fprint0?|fprintf|fls)$/;
/** The kind of protected file a path or word names, or null. Control files win over persistence files. */
function protectedMention(text) {
    // A Windows spelling (C:\Users\me\.marrow, .claude\settings.json, \\?\ prefixes) is read with forward slashes as well.
    const texts = text.includes('\\') ? [text, text.replace(/\\/g, '/')] : [text];
    if (texts.some((form) => CONTROL_FILES.some((pattern) => pattern.test(form))))
        return 'marrow-control';
    if (texts.some((form) => PERSISTENCE_FILES.some((pattern) => pattern.test(form))))
        return 'persistence';
    return null;
}
function home() {
    return process.env.HOME || (0, node_os_1.homedir)();
}
/** More links than this on one path (the Linux limit) is a path that cannot be resolved. */
const MAX_LINK_HOPS = 40;
/** At most this many file-system calls for one call (shared by all its words); past it the call cannot be resolved. */
const MAX_FS_CALLS = 16384;
/** A word longer than PATH_MAX names no file the system can open: it is judged by its text only. */
const MAX_PATH_TEXT = 4096;
/** At most this many folders a chain may `cd` into; past it the call cannot be resolved. */
const MAX_FOLDERS = 16;
/** At most this many shells inside shells (`bash -c "sh -c ..."`, `eval`); deeper cannot be resolved. */
const MAX_NESTED_SHELLS = 4;
/** A name that does not exist (yet): the rest of the path is new, judged by its text under the real folder above it. */
const NOT_THERE = new Set(['ENOENT', 'ENOTDIR', 'ENAMETOOLONG']);
/** A path the hook cannot resolve may lead anywhere: it is held as a persistence write unless its text names a control file (fail closed). */
const UNRESOLVED = 'persistence';
const errorCode = (error) => String(error?.code ?? '');
/**
 * Where an absolute path really leads: the realpath of its longest existing prefix plus the rest. A link at the end of that prefix whose
 * target does not exist yet is followed to that target (a write through it creates the target), from the real folder the link is in.
 * Null when the path cannot be resolved: a loop, too many links, a folder the hook may not search, any other error, or the call is out
 * of file-system calls.
 */
function realPathOf(start, budget) {
    const spend = () => (budget.left -= 1) >= 0;
    const real = (path) => {
        let known = budget.real.get(path);
        if (known === undefined) {
            known = node_fs_1.realpathSync.native(path);
            budget.real.set(path, known);
        }
        return known;
    };
    let path = start;
    for (let hops = 0; hops <= MAX_LINK_HOPS; hops += 1) {
        let existing = path;
        const tail = [];
        for (;;) {
            if (budget.real.has(existing))
                break;
            if (!spend())
                return null;
            try {
                (0, node_fs_1.lstatSync)(existing);
                break;
            }
            catch (error) {
                if (!NOT_THERE.has(errorCode(error)))
                    return null;
                const parent = (0, node_path_1.dirname)(existing);
                if (parent === existing)
                    return null;
                tail.push((0, node_path_1.basename)(existing));
                existing = parent;
            }
        }
        tail.reverse();
        if (!spend())
            return null;
        try {
            return (0, node_path_1.join)(real(existing), ...tail);
        }
        catch (error) {
            if (errorCode(error) !== 'ENOENT')
                return null;
        }
        if (!spend())
            return null;
        try {
            path = (0, node_path_1.resolve)(real((0, node_path_1.dirname)(existing)), (0, node_fs_1.readlinkSync)(existing), ...tail);
        }
        catch {
            return null;
        }
    }
    return null;
}
/** `~`, `~/x`, `$HOME`, `$HOME/x`, `${HOME}` and `${HOME}/x` name the home folder; any other word is returned as written. */
function expandHome(raw) {
    if (raw === '~' || raw.startsWith('~/'))
        return (0, node_path_1.join)(home(), raw.slice(1));
    const named = /^\$(?:HOME|\{HOME\})(?=\/|$)/.exec(raw);
    return named ? (0, node_path_1.join)(home(), raw.slice(named[0].length)) : raw;
}
/**
 * Every path a word may name, for the protected-file test: the word as written, the path resolved lexically against each folder it may
 * be relative to, and where each really leads, both from the lexical path and from the path as written (so `link/..` climbs from the
 * link's target, as the system does). `unresolved` when one of them cannot be resolved, or the call is out of lookups.
 */
function pathForms(raw, folders, budget) {
    const expanded = expandHome(raw);
    const forms = [raw];
    if (expanded.length > MAX_PATH_TEXT)
        return { forms, unresolved: false };
    if (budget.left < 0)
        return { forms, unresolved: true };
    for (const start of (0, node_path_1.isAbsolute)(expanded) ? [expanded] : folders.map((folder) => `${folder}${node_path_1.sep}${expanded}`)) {
        const lexical = (0, node_path_1.resolve)(start);
        forms.push(lexical);
        for (const from of lexical === start ? [lexical] : [lexical, start]) {
            const real = realPathOf(from, budget);
            if (real === null)
                return { forms, unresolved: true };
            forms.push(real);
        }
    }
    return { forms, unresolved: false };
}
function pathKind(raw, folders, budget) {
    const { forms, unresolved } = pathForms(raw, folders, budget);
    let found = unresolved ? UNRESOLVED : null;
    for (const form of forms) {
        const kind = protectedMention(form);
        if (kind === 'marrow-control')
            return kind;
        if (kind)
            found = kind;
    }
    return found;
}
/** A word a writing program is given, and the value after its first `=` (`of=PATH`, `--output=PATH`), each judged as a path. */
function wordKind(word, place) {
    let found = null;
    const assigned = word.indexOf('=');
    for (const part of assigned > 0 ? [word, word.slice(assigned + 1)] : [word]) {
        if (!part)
            continue;
        const kind = pathKind(part, place.folders, place.budget);
        if (kind === 'marrow-control')
            return kind;
        if (kind)
            found = kind;
    }
    return found;
}
/** A `cd` or `pushd` target: the folder the rest of the chain runs in. Resolved later words are judged against it as well. */
function enterFolder(args, place) {
    const named = args.filter((arg) => arg === '-' || !arg.startsWith('-'));
    const target = named.length ? named[0] : '~';
    // `cd -` and a folder named by another variable go where the hook cannot see: later words keep the folders known so far.
    if (target === '-' || /\$(?!(?:HOME|\{HOME\})(?:\/|$))/.test(target))
        return null;
    const { forms, unresolved } = pathForms(target, place.folders, place.budget);
    if (forms.some((form) => HOST_CONFIG_FOLDER.test(form.replace(/\\/g, '/'))))
        return 'marrow-control';
    if (unresolved)
        return UNRESOLVED;
    for (const form of forms.slice(1)) {
        if (place.folders.includes(form))
            continue;
        if (place.folders.length >= MAX_FOLDERS)
            return UNRESOLVED;
        place.folders.push(form);
    }
    return null;
}
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'mksh', 'ash', 'busybox']);
/** The script a shell program runs from its arguments (`bash -c SCRIPT`, `sh -lc SCRIPT`, `eval WORDS`), or null. */
function innerScript(program, args) {
    if (program === 'eval')
        return args.join(' ');
    if (!SHELLS.has(program))
        return null;
    const flag = args.findIndex((arg) => /^-[A-Za-z]*c[A-Za-z]*$/.test(arg));
    return flag >= 0 && flag + 1 < args.length ? args[flag + 1] : null;
}
/** Out of file-system calls: the rest of the call is judged by its whole text, and held at least as a persistence write (fail closed). */
function outOfCalls(command) {
    return protectedMention(command) ?? UNRESOLVED;
}
/** A command the parser cannot read (heredoc, substitution, subshell, brace group): its whole text, then each word-like piece of it as a path. */
function unparsedKind(command, place) {
    let found = protectedMention(command);
    if (found === 'marrow-control')
        return found;
    const pieces = command.split(/[\s;&|()<>`{}]+/).map((piece) => piece.replace(/["']/g, '').replace(/^\$+/, '')).filter(Boolean);
    for (const [index, piece] of pieces.entries()) {
        if (index > 0 && (pieces[index - 1] === 'cd' || pieces[index - 1] === 'pushd')) {
            const moved = enterFolder([piece], place);
            if (moved === 'marrow-control')
                return moved;
            if (moved)
                found = moved;
        }
    }
    for (const piece of new Set(pieces)) {
        if (place.budget.left < 0)
            return outOfCalls(command);
        const kind = wordKind(piece, place);
        if (kind === 'marrow-control')
            return kind;
        if (kind)
            found = kind;
    }
    return found;
}
function crontabWrites(args) {
    // Only a plain listing (`crontab -l`, optionally for a user) is a read; `-`, a file, -e and -r all replace or edit the table.
    const rest = args.filter((arg, index) => arg !== '-u' && args[index - 1] !== '-u');
    return !(rest.length === 1 && rest[0] === '-l');
}
function baseName(word) {
    const cut = word.lastIndexOf('/');
    return cut < 0 ? word : word.slice(cut + 1);
}
/**
 * The kind of protected file a shell command writes. Every redirect target and every word a writing program is given is resolved as a
 * path: lexically against the event folder and each folder the chain moved into, then to where it really leads (links followed).
 * A path that cannot be resolved is judged protected (fail closed).
 */
function shellKind(command, place, dialect) {
    const segments = (0, hook_tool_policy_1.parseShellSegments)(command, dialect);
    // A command the parser cannot read (heredoc, substitution, brace group) is judged by its whole text and each of its words.
    if (!segments)
        return unparsedKind(command, place);
    let persistence = null;
    const take = (kind) => {
        if (kind === 'marrow-control')
            return kind;
        if (kind)
            persistence = kind;
        return null;
    };
    for (const segment of segments) {
        if (place.budget.left < 0)
            return stricter(persistence, outOfCalls(command));
        for (const output of segment.outputs) {
            const kind = take(wordKind(output, place));
            if (kind)
                return kind;
        }
        let at = 0;
        while (at < segment.words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(segment.words[at]))
            at += 1;
        const program = at < segment.words.length ? baseName(segment.words[at]) : '';
        const args = segment.words.slice(at + 1);
        if (program === 'crontab' && crontabWrites(args)) {
            const kind = take('persistence');
            if (kind)
                return kind;
        }
        if ((program === 'cd' || program === 'pushd') && args.some((arg) => HOST_CONFIG_FOLDER.test(arg)))
            return 'marrow-control';
        if (program === 'cd' || program === 'pushd') {
            const kind = take(enterFolder(args, place));
            if (kind)
                return kind;
        }
        const script = innerScript(program, args);
        if (script !== null) {
            if (place.depth >= MAX_NESTED_SHELLS)
                return UNRESOLVED;
            const kind = take(shellKind(script, { ...place, depth: place.depth + 1 }, dialect));
            if (kind)
                return kind;
        }
        if (readsOnly(program, args))
            continue;
        if (dialect === 'powershell' && POWERSHELL_READING.has(program.toLowerCase()))
            continue;
        if (program === 'find' && !args.some((arg) => FIND_WRITES.test(arg)))
            continue;
        for (const [index, word] of segment.words.entries()) {
            const kind = take(index === at ? protectedMention(word) : wordKind(word, place));
            if (kind)
                return kind;
        }
    }
    return persistence;
}
function stricter(left, right) {
    return left === 'marrow-control' || right === 'marrow-control' ? 'marrow-control' : left ?? right;
}
/**
 * The kind of protected file a mutating call touches, or null. `cwd` resolves relative targets. Call it only for a call that is not
 * read-only: a Read of ~/.bashrc stays a read.
 */
function selfProtectKind(event, cwd) {
    // Relative words are resolved against the event folder; without one, against the folder the hook runs in (as the system would).
    const folder = cwd && (0, node_path_1.isAbsolute)(cwd) ? cwd : process.cwd();
    const budget = { left: MAX_FS_CALLS, real: new Map() };
    if ((0, hook_tool_policy_1.isShellTextTool)(event)) {
        const input = event.tool_input && typeof event.tool_input === 'object' ? event.tool_input : {};
        const texts = typeof event.tool_input === 'string' ? [event.tool_input]
            : ['command', 'cmd', 'script'].map((key) => input[key]).filter((value) => typeof value === 'string' && value.length > 0);
        // A PowerShell text is read in both dialects (a backslash is a path separator there, an escape in Bash): the stricter answer stands.
        const dialects = event[hook_tool_policy_1.SHELL_DIALECT] === 'powershell' ? [undefined, 'powershell'] : [undefined];
        let found = null;
        for (const text of texts) {
            for (const dialect of dialects) {
                found = stricter(found, shellKind(text, { folders: [folder], budget, depth: 0 }, dialect));
                if (found === 'marrow-control')
                    return found;
            }
        }
        return found;
    }
    let found = null;
    for (const target of (0, hook_tool_policy_1.toolTargetPaths)(event)) {
        found = stricter(found, pathKind(target, [folder], budget));
        if (found === 'marrow-control')
            return found;
    }
    return found;
}
//# sourceMappingURL=self-protect.js.map