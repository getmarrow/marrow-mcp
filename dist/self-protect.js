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
    /\.clinerules\/hooks(?![A-Za-z0-9_-])/i,
    /\.gemini\/settings\.json/i,
    /\.gemini\/config\/hooks\.json/i,
    /\.gemini\/config\/mcp_config\.json(?![A-Za-z0-9_.-])/i,
    /\.gemini\/antigravity\/mcp_config\.json(?![A-Za-z0-9_.-])/i,
    /\.cursor\/mcp\.json(?![A-Za-z0-9_.-])/i,
    new RegExp(`${BEFORE}\\.mcp\\.json(?![A-Za-z0-9_.-])`, 'i'),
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
    // Git hooks execute arbitrary scripts on commit/checkout/push, and SSH authorized_keys grants remote shell access.
    new RegExp(`${BEFORE}\\.git\\/hooks(?![A-Za-z0-9_.-])`, 'i'),
    /\.ssh\/authorized_keys(?![A-Za-z0-9_-])/i,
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
const HOST_CONFIG_FOLDER = /(?:\.(?:claude|clinerules|codex|cursor|windsurf|gemini|grok)(?:\/(?:hooks|shell-snapshots))?|\.gemini\/(?:config|antigravity))\/?$/i;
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
            if (!spend(budget))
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
        if (!spend(budget))
            return null;
        try {
            return (0, node_path_1.join)(real(existing), ...tail);
        }
        catch (error) {
            if (errorCode(error) !== 'ENOENT')
                return null;
        }
        if (!spend(budget))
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
/** At most this long for one call (the Codex host gives the whole hook about 2.6 s); past it the call cannot be resolved. */
const MAX_RESOLVE_MS = 1000;
/** One file-system call spent; false once the call is out of calls or out of time (time is read every 32 calls). */
function spend(budget) {
    budget.left -= 1;
    if ((budget.left & 31) === 0 && Date.now() > budget.deadline)
        budget.left = -1;
    return budget.left >= 0;
}
/**
 * Every path a word may name, for the protected-file test: the word as written, the path resolved lexically against each folder it may
 * be relative to, and where each really leads, both from the lexical path and from the path as written (so `link/..` climbs from the
 * link's target, as the system does). `unresolved` when one of them cannot be resolved, or the call is out of lookups.
 */
function pathForms(raw, folders, budget, links) {
    const forms = [raw];
    // A Windows spelling (`lnk\x.yml`, PowerShell `-Path a\b`) is resolved with its backslashes read as separators as well.
    for (const spelling of raw.includes('\\') ? [raw, raw.replace(/\\/g, '/')] : [raw]) {
        const expanded = expandHome(spelling);
        if (expanded.length > MAX_PATH_TEXT)
            continue;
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
    }
    return links?.size ? throughLinks(forms, links, budget) : { forms, unresolved: false };
}
/** The forms of a path followed through the links the chain made before it (they do not exist yet when the hook looks), then on disk. */
function throughLinks(forms, links, budget) {
    const seen = new Set(forms);
    const queue = forms.slice(1);
    for (let hops = 0; queue.length; hops += 1) {
        if (hops > MAX_LINK_HOPS * 4)
            return { forms, unresolved: true };
        const form = queue.shift();
        for (const [link, targets] of links) {
            if (form !== link && !form.startsWith(`${link}${node_path_1.sep}`))
                continue;
            if (targets === null)
                return { forms, unresolved: true };
            for (const target of targets) {
                const moved = `${target}${form.slice(link.length)}`;
                const real = realPathOf(moved, budget);
                if (real === null)
                    return { forms, unresolved: true };
                for (const next of [(0, node_path_1.resolve)(moved), real])
                    if (!seen.has(next)) {
                        seen.add(next);
                        forms.push(next);
                        queue.push(next);
                    }
            }
        }
    }
    return { forms, unresolved: false };
}
function pathKind(raw, folders, budget, links) {
    const { forms, unresolved } = pathForms(raw, folders, budget, links);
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
/** At most this many values one word may expand to; more cannot be judged one by one. */
const MAX_VALUES = 64;
/** A value the hook cannot know: what a command substitution, `$((…))` or a `${…}` operator gives. */
const UNKNOWN_NAME = '__marrow_unknown__';
const VARIABLE = /\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*)|([0-9@*#?$!-]))/g;
/**
 * The values a variable may hold: what the chain assigned it, every folder the chain may be in for `$PWD` (and for `$OLDPWD` once it
 * moved), the home folder, else the value the hook's own environment gives it (as `$HOME` already is). Null when the hook cannot know.
 */
function variableValues(name, place) {
    if (name === UNKNOWN_NAME)
        return null;
    if (name === TOPLEVEL_NAME)
        return repositoryRoots(place);
    if (EXPRESSION_NAME.test(name)) {
        const expression = place.chain.expressions?.get(name);
        return expression ? expressionValues(expression, place) : null;
    }
    if (place.chain.vars.has(name))
        return place.chain.vars.get(name) ?? null;
    if (name === 'PWD')
        return place.chain.lost || place.lost ? null : [...place.folders];
    if (name === 'OLDPWD')
        return place.chain.moved ? [...place.folders] : null;
    if (name === 'HOME')
        return [home()];
    const outer = process.env[name];
    return outer === undefined ? null : [outer];
}
/** Every value a word may expand to once its variables are filled in; `unknown` when one of them cannot be known (or too many values). */
function expandVariables(word, place) {
    if (!word.includes('$'))
        return { values: [word], unknown: false };
    let values = [''];
    let last = 0;
    for (const match of word.matchAll(VARIABLE)) {
        const name = match[1] ?? match[2];
        const options = name ? variableValues(name, place) : null;
        if (options === null)
            return { values: [], unknown: true };
        const literal = word.slice(last, match.index);
        const next = [];
        for (const value of values)
            for (const option of options)
                next.push(`${value}${literal}${option}`);
        if (next.length > MAX_VALUES)
            return { values: [], unknown: true };
        values = [...new Set(next)];
        last = (match.index ?? 0) + match[0].length;
    }
    return { values: values.map((value) => `${value}${word.slice(last)}`), unknown: false };
}
const EXPRESSION = /^([A-Za-z_][A-Za-z0-9_]*)(:?[-=+?]|%%?|##?|\^\^?|,,?)([\s\S]*)$/;
const EXPRESSION_NAME = /^__marrow_expr_\d+__$/;
/** A variable set nowhere the hook can see (not by the chain, not one the shell sets, not in the hook's own environment). */
function unsetVariable(name, place) {
    return !place.chain.vars.has(name) && !['PWD', 'OLDPWD', 'HOME'].includes(name) && !name.startsWith('__marrow_') && process.env[name] === undefined;
}
/** A shell pattern for `%`/`#` removal (`*` and `?` match any character, `/` too); null when invalid. */
function removalPattern(word) {
    const source = word.replace(/[.+^${}()|\\/]/g, '\\$&').replace(/\*/g, '[\\s\\S]*').replace(/\?/g, '[\\s\\S]').replace(/\[!/g, '[^');
    try {
        return new RegExp(`^${source}$`);
    }
    catch {
        return null;
    }
}
/** The values of `${NAME<op>WORD}`; null when they depend on something the hook cannot know. */
function expressionValues({ name, op, word }, place) {
    const unset = unsetVariable(name, place);
    const base = unset ? null : variableValues(name, place);
    const words = expandVariables(word, place);
    if (words.unknown)
        return null;
    if (/^:?[-=]$/.test(op))
        return unset ? words.values : base === null ? null : [...base, ...words.values];
    if (/^:?\+$/.test(op))
        return [...words.values, ''];
    if (/^:?\?$/.test(op))
        return unset ? [] : base;
    if (base === null || base.some((value) => value.length > 1024))
        return null;
    if (op.startsWith('^'))
        return [...base, ...base.map((value) => value.toUpperCase())];
    if (op.startsWith(','))
        return [...base, ...base.map((value) => value.toLowerCase())];
    const values = [];
    for (const pattern of words.values) {
        const regex = removalPattern(pattern);
        if (!regex)
            return null;
        for (const value of base) {
            const cuts = Array.from({ length: value.length + 1 }, (_, index) => index);
            const order = op === '%' || op === '##' ? cuts.reverse() : cuts;
            const suffix = op.startsWith('%');
            const cut = order.find((index) => regex.test(suffix ? value.slice(index) : value.slice(0, index)));
            values.push(cut === undefined ? value : suffix ? value.slice(0, cut) : value.slice(cut));
        }
    }
    return values;
}
/** `$(git rev-parse --show-toplevel)`: the repository each folder of the chain is in. */
const TOPLEVEL_NAME = '__marrow_toplevel__';
/** The repository roots (a folder holding `.git`) of the folders the chain may be in; null when one has none or the hook cannot look. */
function repositoryRoots(place) {
    if (place.chain.lost || place.lost)
        return null;
    const roots = [];
    for (const folder of place.folders) {
        let at = folder;
        for (;;) {
            if (!spend(place.budget))
                return null;
            try {
                (0, node_fs_1.lstatSync)((0, node_path_1.join)(at, '.git'));
                roots.push(at);
                break;
            }
            catch (error) {
                if (!NOT_THERE.has(errorCode(error)))
                    return null;
            }
            const parent = (0, node_path_1.dirname)(at);
            if (parent === at)
                return null;
            at = parent;
        }
    }
    return [...new Set(roots)];
}
const GLOB_CHARACTER = /[*?[]/;
// The names a protected path is made of: a glob that matches one of them may name it once the chain has made it, so it is a value too.
const PROTECTED_NAMES = ['.github', 'workflows', 'actions', '.marrow', '.claude', '.clinerules', '.mcp.json', 'mcp.json', 'mcp_config.json', 'config', 'antigravity',
    'settings.json', 'settings.local.json', '.codex', '.cursor', '.windsurf', 'hooks.json', '.grok', 'hooks', '.gemini', '.git', '.ssh', 'authorized_keys',
    '.bashrc', '.bash_profile', '.bash_aliases', '.bash_login', '.bash_logout', '.profile',
    '.zshrc', '.zprofile', '.zshenv', '.zlogin', '.zlogout', '.config', 'fish', 'shell-snapshots', 'systemd', 'var', 'spool', 'cron', 'crontabs',
    'etc', 'cron.d', 'crontab', 'cron.hourly', 'cron.daily', 'cron.weekly', 'cron.monthly'];
/** A glob component (`*`, `?`, `[…]`) as a pattern for one name, case-insensitive (a superset on a case-sensitive disk); null if invalid. */
function globPattern(component) {
    let source = '';
    for (let index = 0; index < component.length; index += 1) {
        const char = component[index];
        if (char === '*')
            source += '[^/]*';
        else if (char === '?')
            source += '[^/]';
        else if (char === '[') {
            const end = component.indexOf(']', index + 2);
            if (end < 0) {
                source += '\\[';
                continue;
            }
            const body = component.slice(index + 1, end).replace(/^[!^]/, '^').replace(/\\/g, '\\\\');
            source += `[${body}]`;
            index = end;
        }
        else
            source += char.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    }
    try {
        return new RegExp(`^${source}$`, 'i');
    }
    catch {
        return null;
    }
}
/**
 * The paths a glob may name: the names it matches on disk now and the protected names its pattern matches (the chain may make them
 * first), component by component; a name with a leading dot only when the component starts with one or dotglob is set. The word as
 * written stays a value (no match leaves it as is). `unknown` for `**` under globstar or too many paths.
 */
function globValues(value, folders, place) {
    const expanded = expandHome(value);
    if (!GLOB_CHARACTER.test(expanded) || expanded.length > MAX_PATH_TEXT)
        return { values: [], unknown: false };
    const absolute = (0, node_path_1.isAbsolute)(expanded);
    let paths = absolute ? [''] : [...folders];
    for (const part of expanded.split('/').slice(absolute ? 1 : 0)) {
        const pattern = GLOB_CHARACTER.test(part) ? globPattern(part) : null;
        if (!pattern) {
            paths = paths.map((path) => `${path}/${part}`);
            continue;
        }
        if (part.includes('**') && place.chain.globstar)
            return { values: [], unknown: true };
        const dotted = part.startsWith('.') || place.chain.dotglob === true;
        const next = [];
        for (const path of paths) {
            const real = realPathOf(path || '/', place.budget);
            if (real === null || !spend(place.budget))
                return { values: [], unknown: true };
            let names = [];
            try {
                names = (0, node_fs_1.readdirSync)(real);
            }
            catch (error) {
                if (!NOT_THERE.has(errorCode(error)))
                    return { values: [], unknown: true };
            }
            for (const name of new Set([...names, ...PROTECTED_NAMES]))
                if ((dotted || !name.startsWith('.')) && pattern.test(name))
                    next.push(`${path}/${name}`);
            next.push(`${path}/${part}`);
        }
        paths = [...new Set(next)];
        if (paths.length > MAX_VALUES * 4)
            return { values: [], unknown: true };
    }
    return { values: paths, unknown: false };
}
/** Every value a word may name: its variables filled in, then its globs. */
function expansions(word, folders, place) {
    const filled = expandVariables(word, place);
    if (filled.unknown)
        return filled;
    const values = [];
    let unknown = false;
    for (const value of filled.values) {
        values.push(value);
        const globbed = globValues(value, folders, place);
        unknown ||= globbed.unknown;
        values.push(...globbed.values);
    }
    return { values: [...new Set(values)], unknown };
}
const ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)(\+?)=([\s\S]*)$/;
const DECLARING = new Set(['export', 'declare', 'typeset', 'local', 'readonly']);
const READING_INTO = new Set(['read', 'mapfile', 'readarray']);
/** Records `NAME=VALUE` (and `+=`): its values join the ones the name already had (the chain may or may not have run each branch). */
function assign(word, place) {
    const match = ASSIGNMENT.exec(word);
    if (!match)
        return;
    const [, name, append, raw] = match;
    const before = place.chain.vars.has(name) ? place.chain.vars.get(name) ?? null : variableValues(name, place);
    const { values, unknown } = expandVariables(raw, place);
    if (unknown || (append && before === null)) {
        place.chain.vars.set(name, null);
        return;
    }
    const added = append ? (before ?? ['']).flatMap((head) => values.map((value) => `${head}${value}`)) : values;
    const all = place.chain.vars.has(name) && before !== null ? [...before, ...added] : added;
    place.chain.vars.set(name, all.length > MAX_VALUES ? null : [...new Set(all)]);
}
/** The variables a segment sets: prefix and plain assignments, `export`/`declare`/…, `for NAME in WORDS`, and `read`/`unset`. */
function recordVariables(words, place) {
    let at = 0;
    while (at < words.length && ASSIGNMENT.test(words[at])) {
        assign(words[at], place);
        at += 1;
    }
    const program = at < words.length ? words[at] : '';
    const args = words.slice(at + 1);
    if (DECLARING.has(program))
        for (const arg of args)
            assign(arg, place);
    if (program === 'for' && args[1] === 'in' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(args[0])) {
        const values = [];
        let unknown = false;
        for (const word of args.slice(2)) {
            const expanded = expandVariables(word, place);
            unknown ||= expanded.unknown;
            values.push(...expanded.values);
        }
        place.chain.vars.set(args[0], unknown || values.length > MAX_VALUES ? null : values);
    }
    if (words.some((word) => /^GLOBIGNORE=/.test(word)) || (program === 'shopt' && args.includes('dotglob')))
        place.chain.dotglob = true;
    if (program === 'shopt' && args.includes('globstar'))
        place.chain.globstar = true;
    if (READING_INTO.has(program) || (program === 'printf' && args[0] === '-v')) {
        for (const arg of args)
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(arg))
                place.chain.vars.set(arg, null);
    }
    if (program === 'unset') {
        for (const arg of args)
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(arg)) {
                const before = variableValues(arg, place);
                place.chain.vars.set(arg, before === null ? null : [...before, '']);
            }
    }
}
/** A word a writing program is given, and the value after its first `=` (`of=PATH`, `--output=PATH`), each judged as a path. */
function wordKind(word, place, folders = place.folders) {
    let found = null;
    const assigned = word.indexOf('=');
    for (const part of assigned > 0 ? [word, word.slice(assigned + 1)] : [word]) {
        if (!part)
            continue;
        const kind = pathKind(part, folders, place.budget, place.chain.links);
        if (kind === 'marrow-control')
            return kind;
        if (kind)
            found = kind;
        if (!part.includes('$') && !GLOB_CHARACTER.test(part))
            continue;
        // The same word with its variables filled in (`$PWD/x`, `$D/x` after `D=.github`) and its globs matched: each value is judged too.
        for (const value of expansions(part, folders, place).values) {
            if (value === part)
                continue;
            const valueKind = pathKind(value, folders, place.budget, place.chain.links);
            if (valueKind === 'marrow-control')
                return valueKind;
            if (valueKind)
                found = valueKind;
        }
    }
    return found;
}
/**
 * A word in a place a program writes to (a redirect target, `tee FILE`, the destination of `cp`): when its value depends on something
 * the hook cannot know (a variable no one set, a command substitution) or it is relative to a folder the hook cannot know, it is held
 * (fail closed). Its known values are judged by wordKind.
 */
function writeTargetKind(word, place) {
    const assigned = word.indexOf('=');
    for (const part of assigned > 0 && !word.startsWith('-') ? [word.slice(assigned + 1)] : [word]) {
        const { values, unknown } = expansions(part, place.folders, place);
        if (unknown)
            return stricter(protectedMention(word), UNRESOLVED);
        if ((place.chain.lost || place.lost) && values.some((value) => !(0, node_path_1.isAbsolute)(expandHome(value))))
            return stricter(protectedMention(word), UNRESOLVED);
    }
    return null;
}
// Programs that write to every operand they are given (a mode or owner first for chmod/chown), and programs that copy or link their
// operands to the last one (or to `-t DIR`). PowerShell and cmd names are matched in lower case.
const WRITE_ALL = new Set(['tee', 'touch', 'mkdir', 'rm', 'rmdir', 'unlink', 'truncate', 'shred', 'mkfifo', 'mknod', 'sponge', 'chmod', 'chown',
    'chgrp', 'chattr', 'set-content', 'add-content', 'out-file', 'new-item', 'ni', 'remove-item', 'ri', 'del', 'erase', 'rd', 'rename-item', 'ren', 'rni',
    'tee-object', 'sc', 'ac', 'md']);
const MODE_FIRST = new Set(['chmod', 'chown', 'chgrp', 'chattr']);
const COPIES = new Set(['cp', 'mv', 'install', 'rsync', 'scp', 'ditto', 'ln', 'link', 'copy-item', 'cpi', 'copy', 'move-item', 'mi', 'move', 'robocopy', 'xcopy', 'mklink']);
// A flag whose value is a file or folder the program writes (`-o FILE`, `--output=FILE`, `--outdir DIR`), for any program that is not a reader.
const OUTPUT_FLAG = /^(?:-o|--output|--out|--outfile|--out-file|--output-file|--output-document|--outdir|--out-dir|--output-dir|--directory-prefix|--log-file)$/;
const POWERSHELL_PATH_FLAG = /^-(?:path|literalpath|filepath|destination|destinationpath)$/i;
const GIT_WRITES = new Set(['mv', 'restore', 'checkout', 'clone', 'init', 'worktree']);
/** The words a program writes to: its output flags' values, and its operands as WRITE_ALL, COPIES, `dd of=`, `sed -i` and git say. */
function writeTargets(program, args, powershell) {
    const targets = [];
    const named = [];
    let targetFolder = false;
    for (let index = 0; index < args.length; index += 1) {
        const arg = args[index];
        if (arg.startsWith('-') && arg.length > 1) {
            const assigned = arg.indexOf('=');
            const flag = assigned > 0 ? arg.slice(0, assigned) : arg;
            const copyTarget = COPIES.has(program) && /^(?:-t|--target-directory)$/.test(flag);
            if (OUTPUT_FLAG.test(flag) || copyTarget || (powershell && POWERSHELL_PATH_FLAG.test(flag))) {
                targetFolder ||= copyTarget;
                if (assigned > 0)
                    targets.push(arg.slice(assigned + 1));
                else if (index + 1 < args.length) {
                    targets.push(args[index + 1]);
                    index += 1;
                }
            }
            continue;
        }
        if (program === 'dd' && arg.startsWith('of='))
            targets.push(arg.slice(3));
        named.push(arg);
    }
    if (WRITE_ALL.has(program))
        targets.push(...(MODE_FIRST.has(program) ? named.slice(1) : named));
    else if (program === 'mklink')
        targets.push(...named.filter((arg) => !/^\/[a-z]$/i.test(arg)).slice(0, 1));
    else if (program === 'robocopy')
        targets.push(...named.slice(1, 2));
    else if (COPIES.has(program) && !targetFolder && named.length)
        targets.push(named[named.length - 1]);
    else if ((program === 'sed' || program === 'perl') && args.some((arg) => /^-[A-Za-z]*i/.test(arg) || arg.startsWith('--in-place'))) {
        // The script is the value of -e/-E/--expression (or -f), else the first operand: only the files after it are written.
        const scripts = new Set();
        let scripted = false;
        args.forEach((arg, index) => {
            if (/^(?:-[A-Za-z]*[eEf]|--expression|--file)$/.test(arg)) {
                scripted = true;
                scripts.add(index + 1);
            }
            if (/^(?:--expression|--file)=/.test(arg))
                scripted = true;
        });
        const operands = args.filter((arg, index) => !scripts.has(index) && !(arg.startsWith('-') && arg.length > 1));
        targets.push(...(scripted ? operands : operands.slice(1)));
    }
    else if (program === 'git') {
        const own = gitArgs(args);
        const words = own.filter((arg) => !arg.startsWith('-'));
        const dashes = own.indexOf('--');
        if (GIT_WRITES.has(words[0]))
            targets.push(...(words[0] === 'checkout' ? (dashes >= 0 ? own.slice(dashes + 1) : []) : words[0] === 'mv' ? words.slice(-1) : words.slice(1)));
    }
    return targets;
}
/** Programs that write into the file they are given in place (its inode), so a hard link to it is written as well. */
const IN_PLACE = new Set(['tee', 'truncate', 'shred', 'sponge', 'chmod', 'chown', 'chgrp', 'chattr', 'cp', 'dd', 'set-content', 'add-content', 'out-file',
    'tee-object', 'sc', 'ac', 'copy-item', 'cpi', 'copy']);
/**
 * A write into an existing file that has more than one name (a hard link, link count > 1): the other names are files the hook cannot
 * see from this path (one may be ~/.bashrc), so the target is unresolved (held). Folders always have several links and are not judged.
 */
function sharedInodeKind(word, folders, budget, links) {
    for (const form of pathForms(word, folders, budget, links).forms.slice(1)) {
        if (!spend(budget))
            return UNRESOLVED;
        try {
            const stats = (0, node_fs_1.lstatSync)((0, node_fs_1.realpathSync)(form));
            if (stats.isFile() && stats.nlink > 1)
                return UNRESOLVED;
        }
        catch { /* not there yet */ }
    }
    return null;
}
/** The operands of a copy or link program (`-t DIR` names the destination folder), split into sources and the destination. */
function copyOperands(args) {
    const operands = [];
    let destination = null;
    for (let index = 0; index < args.length; index += 1) {
        const arg = args[index];
        if (arg === '-t' || arg === '--target-directory') {
            destination = args[index + 1] ?? '';
            index += 1;
            continue;
        }
        if (arg.startsWith('--target-directory=')) {
            destination = arg.slice(19);
            continue;
        }
        if (arg.startsWith('-') && arg.length > 1)
            continue;
        operands.push(arg);
    }
    if (destination !== null)
        return { sources: operands, destination, folder: true };
    if (operands.length === 1)
        return { sources: operands, destination: '.', folder: true };
    return { sources: operands.slice(0, -1), destination: operands.length ? operands[operands.length - 1] : null, folder: false };
}
/** The value of a PowerShell flag (`-Path X`, `-Path:X`), case-insensitive. */
function powershellFlag(args, name) {
    for (let index = 0; index < args.length; index += 1) {
        const [flag, inline] = args[index].split(/:(.*)/s);
        if (name.test(flag))
            return inline !== undefined && inline !== '' ? inline : args[index + 1] ?? '';
    }
    return null;
}
/**
 * Links the segment makes (`ln -s T L`, `ln T L`, `cp -s`/`cp -l`, `mklink L T`, `New-Item -ItemType SymbolicLink`), and a link it moves
 * or copies as a link (`mv`, `cp -a/-P/-d/-r`, `rsync -a/-l`): later words through the link's path are judged where it leads. A link to a
 * target the hook cannot know leads to an unknown place.
 */
function recordLinks(program, args, place) {
    const pairs = [];
    const add = (sources, destination, folder, symbolic, copied) => {
        if (destination !== null)
            for (const source of sources)
                pairs.push({ source, destination, folder, symbolic, copied });
    };
    if (program === 'ln' || program === 'link') {
        const { sources, destination, folder } = copyOperands(args);
        add(sources, destination, folder, args.some((arg) => /^-[A-Za-z]*s|^--symbolic$/.test(arg)), false);
    }
    else if (program === 'cp' && args.some((arg) => /^-[A-Za-z]*[sl]|^--(?:symbolic-)?link$/.test(arg))) {
        const { sources, destination, folder } = copyOperands(args);
        add(sources, destination, folder, args.some((arg) => /^-[A-Za-z]*s|^--symbolic-link$/.test(arg)), false);
    }
    else if (program === 'mklink') {
        const named = args.filter((arg) => !/^\/[a-z]$/i.test(arg));
        if (named.length >= 2)
            add([named[1]], named[0], false, !args.some((arg) => /^\/h$/i.test(arg)), false);
    }
    else if ((program === 'new-item' || program === 'ni') && /^(?:symboliclink|junction|hardlink)$/i.test(powershellFlag(args, /^-itemtype$/i) ?? '')) {
        const path = powershellFlag(args, /^-path$/i) ?? args.find((arg) => !arg.startsWith('-')) ?? null;
        const name = powershellFlag(args, /^-name$/i);
        const target = powershellFlag(args, /^-(?:target|value)$/i);
        if (path !== null && target !== null)
            add([target], name ? `${path}/${name}` : path, false, !/hardlink/i.test(powershellFlag(args, /^-itemtype$/i) ?? ''), false);
    }
    else if (program === 'mv' || program === 'move-item' || ((program === 'cp' || program === 'copy-item') && args.some((arg) => /^-[A-Za-z]*[aPdrR]|^--(?:archive|no-dereference|recursive)$|^-recurse$/i.test(arg)))
        || (program === 'rsync' && args.some((arg) => /^-[A-Za-z]*[al]|^--(?:archive|links)$/.test(arg)))) {
        const { sources, destination, folder } = copyOperands(args);
        add(sources, destination, folder, true, true);
    }
    for (const pair of pairs) {
        const sources = expansions(pair.source, place.folders, place);
        const destinations = expansions(pair.destination, place.folders, place);
        if (destinations.unknown)
            continue;
        const linkPaths = [];
        for (const destination of destinations.values) {
            // The link is the destination itself, or (when that is a folder: `-t`, a trailing slash, a folder on disk or a link) a name in it.
            const forms = pathForms(destination, place.folders, place.budget, place.chain.links).forms.slice(1);
            const folder = pair.folder || /[\\/]$/.test(destination) || forms.some((form) => {
                if (place.chain.links.has(form) || !spend(place.budget))
                    return true;
                try {
                    return (0, node_fs_1.lstatSync)(form).isDirectory() || (0, node_fs_1.lstatSync)(form).isSymbolicLink();
                }
                catch {
                    return false;
                }
            });
            if (!pair.folder)
                linkPaths.push(...forms);
            if (!folder)
                continue;
            for (const source of sources.values) {
                linkPaths.push(...pathForms(`${destination}/${baseName(source.replace(/[\\/]+$/, ''))}`, place.folders, place.budget, place.chain.links).forms.slice(1));
            }
        }
        // A copy or move whose source the hook cannot know is judged by copyKind (what lands in the folder), not as an unknown link.
        let targets = sources.unknown && !pair.copied ? null : [];
        for (const source of sources.values) {
            if (targets === null)
                break;
            if (pair.copied) {
                // A moved or copied link: where the link the source names leads, if it is one (made in the chain, or on disk now).
                const { forms } = pathForms(source, place.folders, place.budget, place.chain.links);
                for (const form of forms.slice(1)) {
                    const made = place.chain.links.get(form);
                    if (made === null) {
                        targets = null;
                        break;
                    }
                    if (made)
                        targets.push(...made);
                    if (!spend(place.budget)) {
                        targets = null;
                        break;
                    }
                    try {
                        if ((0, node_fs_1.lstatSync)(form).isSymbolicLink())
                            targets.push((0, node_path_1.resolve)((0, node_path_1.dirname)(form), (0, node_fs_1.readlinkSync)(form)));
                    }
                    catch { /* not a link */ }
                }
                continue;
            }
            // A symbolic link's text is read from the link's own folder (and, for `ln -r`, from the chain's folders).
            if (pair.symbolic && !(0, node_path_1.isAbsolute)(expandHome(source)))
                for (const link of linkPaths)
                    targets.push((0, node_path_1.resolve)((0, node_path_1.dirname)(link), expandHome(source)));
            targets.push(...pathForms(source, place.folders, place.budget, place.chain.links).forms.slice(1));
        }
        if (targets !== null && targets.length === 0)
            continue;
        for (const link of new Set(linkPaths)) {
            const before = place.chain.links.get(link);
            // A target under the link's own path is one of the superset's other readings, not where this link leads.
            const own = targets?.filter((target) => target !== link && !target.startsWith(`${link}${node_path_1.sep}`)) ?? null;
            if (own !== null && own.length === 0)
                continue;
            place.chain.links.set(link, before === null || own === null ? null : [...new Set([...(before ?? []), ...own])].slice(0, MAX_VALUES));
        }
    }
}
// A folder holding one of these names (or the home folder, or a protected folder itself) is a place where a copy or extraction whose
// contents the hook cannot list could make a protected path.
const HOLDING_NAMES = new Set(['.github', '.marrow', '.claude', '.clinerules', '.mcp.json', '.codex', '.cursor', '.windsurf', '.gemini', '.grok', '.config', '.ssh', '.bashrc',
    '.bash_profile', '.bash_aliases', '.bash_login', '.bash_logout', '.profile', '.zshrc', '.zprofile', '.zshenv', '.zlogin', '.zlogout', 'etc',
    'spool', 'cron.d', 'crontabs']);
const CHILD_PROBES = ['x', 'workflows/x', 'actions/x', 'settings.json', 'hooks.json', 'hooks/x', 'mcp.json', 'mcp_config.json', 'config/hooks.json', 'config/mcp_config.json', 'antigravity/mcp_config.json', 'authorized_keys', 'fish/x', 'systemd/x', 'cron.d/x', 'cron/x', 'shell-snapshots/x', 'crontabs/x'];
/** True when a folder (any of its forms) is protected or holds a protected name; null when the hook cannot look into it. */
function protectedParent(forms, budget) {
    const homes = new Set([home(), realPathOf(home(), budget)]);
    for (const form of forms) {
        if (homes.has(form) || CHILD_PROBES.some((probe) => protectedMention(`${form}/${probe}`) !== null))
            return true;
        if (!spend(budget))
            return null;
        try {
            if ((0, node_fs_1.readdirSync)(form).some((name) => HOLDING_NAMES.has(name)))
                return true;
        }
        catch (error) {
            if (!NOT_THERE.has(errorCode(error)))
                return null;
        }
    }
    return false;
}
/** The paths under a folder, relative to it, three levels deep; null when it is too big to list (256 folders, 8192 names) or cannot be read. */
function treeEntries(root, budget) {
    const entries = [];
    let reads = 0;
    const walk = (folder, relative, depth) => {
        if (!spend(budget) || (reads += 1) > 256)
            return false;
        let names;
        try {
            names = (0, node_fs_1.readdirSync)(folder, { withFileTypes: true });
        }
        catch (error) {
            return NOT_THERE.has(errorCode(error));
        }
        for (const entry of names) {
            const path = relative ? `${relative}/${entry.name}` : entry.name;
            entries.push(path);
            if (entries.length > 8192)
                return false;
            if (depth < 3 && entry.isDirectory() && !walk((0, node_path_1.join)(folder, entry.name), path, depth + 1))
                return false;
        }
        return true;
    };
    return walk(root, '', 1) ? entries : null;
}
const DIRECTORY_COPIES = new Set(['cp', 'mv', 'install', 'rsync', 'scp', 'ditto', 'copy-item', 'cpi', 'copy', 'move-item', 'mi', 'move', 'robocopy', 'xcopy']);
const ALWAYS_RECURSIVE = new Set(['mv', 'rsync', 'ditto', 'move-item', 'mi', 'move', 'robocopy', 'xcopy']);
/**
 * A copy or move judged by what lands in its destination folder, not only by the names it is given: `dest/<source name>` and, for a
 * recursive copy or a move, `dest/<each path under the source>` (rsync `src/` and `cp src/.` copy the contents). A source the hook
 * cannot know or list, copied into a folder that is or holds a protected one, is held.
 */
function copyKind(program, args, place, powershell) {
    if (!DIRECTORY_COPIES.has(program))
        return null;
    let sources;
    let destination;
    const flagged = powershell ? powershellFlag(args, /^-destination$/i) : null;
    if (flagged !== null) {
        destination = flagged;
        sources = [powershellFlag(args, /^-(?:path|literalpath)$/i) ?? args.find((arg) => !arg.startsWith('-')) ?? ''];
    }
    else if (program === 'robocopy' || program === 'xcopy') {
        const named = args.filter((arg) => !/^\/[A-Za-z]+(?::.*)?$/.test(arg));
        sources = named.slice(0, 1);
        destination = named[1] ?? null;
    }
    else
        ({ sources, destination } = copyOperands(args));
    if (destination === null)
        return null;
    const recursive = ALWAYS_RECURSIVE.has(program) || args.some((arg) => /^-[A-Za-z]*[rRa]|^--(?:recursive|archive)$|^-recurse$|^\/[se]$/i.test(arg));
    const destinations = expansions(destination, place.folders, place);
    let found = null;
    for (const target of destinations.values) {
        const targetForms = pathForms(target, place.folders, place.budget, place.chain.links);
        if (targetForms.unresolved)
            return UNRESOLVED;
        const folders = targetForms.forms.slice(1);
        const unseen = () => (protectedParent(folders, place.budget) === false ? null : UNRESOLVED);
        for (const source of sources) {
            const values = expansions(source, place.folders, place);
            if (values.unknown) {
                found = stricter(found, unseen());
                continue;
            }
            for (const value of values.values) {
                const contents = (program === 'rsync' && /[\\/]$/.test(value)) || /[\\/]\.$/.test(value);
                const name = baseName(value.replace(/\\/g, '/').replace(/\/+$/, ''));
                const named = !contents && name !== '' && name !== '.' && name !== '..';
                if (named) {
                    const kind = pathKind(`${target}/${name}`, place.folders, place.budget, place.chain.links);
                    if (kind === 'marrow-control')
                        return kind;
                    found = stricter(found, kind);
                }
                if (!recursive)
                    continue;
                const sourceForms = pathForms(value, place.folders, place.budget, place.chain.links);
                const real = sourceForms.forms[sourceForms.forms.length - 1];
                const entries = sourceForms.unresolved ? null : treeEntries(real, place.budget);
                if (entries === null) {
                    found = stricter(found, unseen());
                    continue;
                }
                for (const entry of entries) {
                    for (const folder of folders) {
                        const kind = stricter(protectedMention(`${folder}/${entry}`), named ? protectedMention(`${folder}/${name}/${entry}`) : null);
                        if (kind === 'marrow-control')
                            return kind;
                        found = stricter(found, kind);
                    }
                }
            }
        }
    }
    return found;
}
/** The value of a flag given as `-d X`, `-dX`, `--directory X` or `--directory=X`; the last one wins. */
function flagValue(args, short, long) {
    let value = null;
    args.forEach((arg, index) => {
        if (arg === short || arg === long)
            value = args[index + 1] ?? '';
        else if (long && arg.startsWith(`${long}=`))
            value = arg.slice(long.length + 1);
        else if (short && arg.startsWith(short) && arg.length > short.length && !arg.startsWith('--'))
            value = arg.slice(short.length);
    });
    return value;
}
/**
 * The text of a patch file, read only when its real path is itself a regular `.diff`/`.patch` file with one name, up to 1 MB: a link
 * or a second hard-linked name never makes another file (an owner credential store) read as a patch, and a FIFO is never opened. The
 * file is opened without following a last link and checked again on the open descriptor. Null when it is not read.
 */
function patchText(form) {
    const real = (0, node_fs_1.realpathSync)(form);
    if (!/\.(?:diff|patch)$/i.test(real))
        return null;
    const named = (0, node_fs_1.lstatSync)(real);
    if (!named.isFile() || named.nlink !== 1 || named.size > 1 << 20)
        return null;
    const fd = (0, node_fs_1.openSync)(real, node_fs_1.constants.O_RDONLY | (node_fs_1.constants.O_NOFOLLOW ?? 0) | (node_fs_1.constants.O_NONBLOCK ?? 0));
    try {
        const opened = (0, node_fs_1.fstatSync)(fd);
        if (!opened.isFile() || opened.nlink !== 1 || opened.dev !== named.dev || opened.ino !== named.ino || opened.size > 1 << 20)
            return null;
        const buffer = Buffer.alloc(opened.size);
        let read = 0;
        while (read < buffer.length) {
            const count = (0, node_fs_1.readSync)(fd, buffer, read, buffer.length - read, read);
            if (count <= 0)
                break;
            read += count;
        }
        return buffer.subarray(0, read).toString('utf8');
    }
    finally {
        (0, node_fs_1.closeSync)(fd);
    }
}
/**
 * The files a patch file names (`+++`/`---` lines, `diff --git`, `rename to`/`copy to`), each as written, with one leading folder
 * stripped and as its base name (git apply strips one, patch -pN any number). Only a patch file patchText reads is judged this way;
 * null when there is none, it is not read, or it names nothing (the destination folder is judged instead).
 */
function patchedFiles(file, folders, place) {
    if (!/\.(?:diff|patch)$/i.test(file))
        return null;
    const names = [];
    for (const form of pathForms(file, folders, place.budget, place.chain.links).forms.slice(1)) {
        if (!spend(place.budget))
            return null;
        let text;
        try {
            text = patchText(form);
        }
        catch {
            continue;
        }
        if (text === null)
            return null;
        for (const match of text.matchAll(/^(?:(?:\+\+\+|---) "?([^\t\n"]+)|diff --git (\S+) (\S+)|(?:rename|copy) to (.+))$/gm)) {
            for (const name of match.slice(1)) {
                if (!name || name === '/dev/null')
                    continue;
                names.push(name, name.replace(/^[^/]*\//, ''), baseName(name));
            }
        }
        return names.length ? [...new Set(names)] : null;
    }
    return null;
}
/** The repository root (a folder holding `.git`) each folder is in, and the folder itself when it is in none. */
function repositoryOf(folders, budget) {
    const roots = [];
    for (const folder of folders) {
        let at = folder;
        for (;;) {
            if (!spend(budget))
                return null;
            try {
                (0, node_fs_1.lstatSync)((0, node_path_1.join)(at, '.git'));
                roots.push(at);
                break;
            }
            catch (error) {
                if (!NOT_THERE.has(errorCode(error)))
                    return null;
            }
            const parent = (0, node_path_1.dirname)(at);
            if (parent === at) {
                roots.push(folder);
                break;
            }
            at = parent;
        }
    }
    return roots;
}
/** git's own options before its command (`git -C DIR -c k=v apply …`) skipped: the command's words. */
function gitArgs(args) {
    let at = 0;
    while (at < args.length && args[at].startsWith('-'))
        at += /^(?:-[Cc]|--git-dir|--work-tree|--namespace|--exec-path|--config-env)$/.test(args[at]) ? 2 : 1;
    return args.slice(at);
}
/**
 * An archive extraction or a patch (`tar -x`, `unzip`, `7z x`, `cpio -i`, `Expand-Archive`, `git apply`/`git am`, `patch`): the files it
 * makes are inside the archive, so its destination folder (-C/-d/-o/--directory, the repository root for git, else the folder it runs
 * in) is judged: a folder that is protected or holds a protected one (`.github`, an agent config folder, the home folder) is held. A
 * readable patch file is judged by the files it names instead. A destination the hook cannot know is held.
 */
function archiveKind(program, args, segment, place) {
    const named = (program === 'git' ? gitArgs(args) : args).filter((arg) => !arg.startsWith('-'));
    let destination = null;
    let patches = [];
    let git = false;
    if (/^(?:tar|bsdtar|gtar)$/.test(program)) {
        const extracting = args.some((arg, index) => arg === '--extract' || arg === '--get' || (/^-[A-Za-z]*x[A-Za-z]*$/.test(arg) && !arg.includes('O'))
            || (index === 0 && /^[A-Za-z]*x[A-Za-z]*$/.test(arg) && !arg.includes('O')));
        if (!extracting || args.includes('--to-stdout'))
            return null;
        destination = flagValue(args, '-C', '--directory');
    }
    else if (program === 'unzip') {
        if (args.some((arg) => /^-[A-Za-z]*[ltvpczZ]/.test(arg)))
            return null;
        destination = flagValue(args, '-d', null);
    }
    else if (/^7z[ar]?$/.test(program)) {
        if (named[0] !== 'x' && named[0] !== 'e')
            return null;
        destination = flagValue(args, '-o', null);
    }
    else if (program === 'cpio') {
        if (!args.some((arg) => /^-[A-Za-z]*i|^--extract$/.test(arg)))
            return null;
        destination = flagValue(args, '-D', '--directory');
    }
    else if (program === 'expand-archive') {
        destination = powershellFlag(args, /^-destinationpath$/i) ?? (named[1] ?? null);
    }
    else if (program === 'patch') {
        if (args.includes('--dry-run'))
            return null;
        destination = flagValue(args, '-d', '--directory');
        const input = flagValue(args, '-i', '--input');
        patches = [...(input !== null ? [input] : []), ...segment.inputs, ...named.slice(1, 2)];
    }
    else if (program === 'git' && (named[0] === 'apply' || named[0] === 'am')) {
        if (args.some((arg) => /^--(?:check|stat|numstat|summary|cached)$/.test(arg)) && !args.includes('--index'))
            return null;
        git = true;
        patches = [...named.slice(1), ...segment.inputs];
    }
    else
        return null;
    if (destination !== null && expansions(destination, place.folders, place).unknown)
        return UNRESOLVED;
    if (destination === null && (place.chain.lost || place.lost))
        return UNRESOLVED;
    const start = destination === null ? place.folders : pathForms(destination, place.folders, place.budget, place.chain.links);
    if (!Array.isArray(start) && start.unresolved)
        return UNRESOLVED;
    const folders = Array.isArray(start) ? [...start] : start.forms.slice(1);
    if (git) {
        const roots = repositoryOf(folders, place.budget);
        if (roots === null)
            return UNRESOLVED;
        const directory = flagValue(args, null, '--directory');
        folders.push(...roots.map((root) => (directory ? `${root}/${directory}` : root)));
    }
    // A patch file the hook can read: the files it names, under the destination folders.
    const names = patches.flatMap((file) => patchedFiles(file, [...place.folders, ...folders], place) ?? []);
    if (names.length && patches.every((file) => patchedFiles(file, [...place.folders, ...folders], place) !== null)) {
        let found = null;
        for (const name of names) {
            const kind = pathKind(name, folders, place.budget, place.chain.links);
            if (kind === 'marrow-control')
                return kind;
            found = stricter(found, kind);
        }
        return found;
    }
    const kind = folders.reduce((found, folder) => stricter(found, protectedMention(`${folder}/x`)), null);
    if (kind === 'marrow-control')
        return kind;
    const parent = protectedParent(folders, place.budget);
    return parent === false ? kind : stricter(kind, UNRESOLVED);
}
const FOLDER_CHANGES = new Set(['cd', 'pushd', 'set-location', 'sl', 'chdir', 'push-location']);
// Shell keywords before the command they run, and programs that run the command after their own flags.
const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', 'time', 'coproc', 'nohup', 'setsid', 'exec', 'command', 'builtin', 'unbuffer']);
const WRAPPER_VALUE_FLAG = {
    env: /^(?:-u|--unset)$/,
    sudo: /^(?:-[ughprtUCT]|--user|--group|--host|--prompt|--role|--type|--other-user|--close-from|--command-timeout)$/,
    doas: /^-[uC]$/,
    nice: /^(?:-n|--adjustment)$/,
    ionice: /^(?:-[cnp]|--class|--classdata|--pid)$/,
    timeout: /^(?:-[sk]|--signal|--kill-after)$/,
    stdbuf: /^(?:-[ioe]|--input|--output|--error)$/,
};
// The flags that run a wrapped command in another folder (`env -C DIR`, `sudo -D DIR`) and, for any other program, the flags that make
// it work in another folder (`git -C DIR`, `make -C DIR`, `tar -C DIR`, `npm --prefix DIR`).
const WRAPPER_CHDIR = { env: /^(?:-C|--chdir)$/, sudo: /^(?:-D|--chdir)$/ };
const FOLDER_FLAG = /^(?:-C|--directory|--chdir|--cwd|--prefix|--dir)$/;
/** The command a segment really runs, past shell keywords and wrappers: where it starts, the folder words it runs in, and `env -S` text. */
function unwrap(words, start, place) {
    let at = start;
    const folders = [];
    let script = null;
    for (let round = 0; round < 8 && at < words.length; round += 1) {
        const name = baseName(words[at]).toLowerCase();
        if (KEYWORDS.has(name)) {
            at += 1;
            while (at < words.length && /^-[a-z]$/.test(words[at]) && name !== '!')
                at += 1;
            continue;
        }
        if (!(name in WRAPPER_VALUE_FLAG) && name !== 'doas')
            break;
        at += 1;
        while (at < words.length) {
            const word = words[at];
            if (name === 'env' && ASSIGNMENT.test(word)) {
                assign(word, place);
                at += 1;
                continue;
            }
            if (word === '--') {
                at += 1;
                break;
            }
            if (!word.startsWith('-') || word === '-')
                break;
            const assigned = word.indexOf('=');
            const flag = assigned > 0 ? word.slice(0, assigned) : word;
            const chdir = WRAPPER_CHDIR[name];
            if (chdir?.test(flag)) {
                if (assigned > 0) {
                    folders.push(word.slice(assigned + 1));
                    at += 1;
                }
                else {
                    folders.push(words[at + 1] ?? '');
                    at += 2;
                }
                continue;
            }
            if (name === 'env' && /^-C./.test(word)) {
                folders.push(word.slice(2));
                at += 1;
                continue;
            }
            if (name === 'env' && /^(?:-S|--split-string)$/.test(flag)) {
                script = assigned > 0 ? word.slice(assigned + 1) : words[at + 1] ?? '';
                at += assigned > 0 ? 1 : 2;
                continue;
            }
            at += WRAPPER_VALUE_FLAG[name]?.test(flag) && assigned < 0 ? 2 : 1;
        }
        if (name === 'timeout' && at < words.length)
            at += 1;
    }
    return { at, folders, script };
}
/** The folders words name (`env -C`, `git -C`), resolved against the place; `lost` when one of them cannot be known. */
function namedFolders(words, place) {
    const folders = [];
    let lost = false;
    for (const word of words) {
        const { values, unknown } = expandVariables(word, place);
        lost ||= unknown || !word;
        for (const value of values) {
            const { forms, unresolved } = pathForms(value, place.folders, place.budget, place.chain.links);
            lost ||= unresolved;
            for (const form of forms.slice(1))
                if (!folders.includes(form) && folders.length < MAX_FOLDERS)
                    folders.push(form);
        }
    }
    return { folders, lost };
}
/** A `cd` or `pushd` target: the folder the rest of the chain runs in. Resolved later words are judged against it as well. */
function enterFolder(args, place) {
    const named = args.filter((arg) => arg === '-' || !arg.startsWith('-'));
    const target = named.length ? named[0] : '~';
    // `cd -` goes back to $OLDPWD: a folder the chain was in already, or (before it moved) one the hook cannot know.
    if (target === '-') {
        if (!place.chain.moved)
            place.chain.lost = true;
        return null;
    }
    const { values, unknown } = expandVariables(target, place);
    // A folder named by a variable the hook cannot know: later relative write targets cannot be resolved.
    if (unknown)
        place.chain.lost = true;
    const targets = [...values];
    // CDPATH (set in the chain, inline or in the hook's environment): a relative name not starting with . is looked up under each entry.
    const cdpath = place.chain.vars.has('CDPATH') || process.env.CDPATH !== undefined ? variableValues('CDPATH', place) : [];
    for (const value of values) {
        if ((0, node_path_1.isAbsolute)(value) || value.startsWith('.') || value.startsWith('~'))
            continue;
        if (cdpath === null) {
            place.chain.lost = true;
            continue;
        }
        for (const entry of cdpath.flatMap((path) => path.split(':')))
            if (entry)
                targets.push(`${entry}/${value}`);
    }
    for (const value of targets) {
        const { forms, unresolved } = pathForms(value, place.folders, place.budget, place.chain.links);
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
    }
    place.chain.moved = true;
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
/** The alternatives of a brace expansion body (`a,b`, `1..3`, `a..c`), or null when it is not one. */
function braceAlternatives(body) {
    const parts = body.split(',');
    if (parts.length > 1)
        return parts;
    const numbers = /^(-?\d+)\.\.(-?\d+)$/.exec(body);
    const letters = /^([A-Za-z])\.\.([A-Za-z])$/.exec(body);
    if (!numbers && !letters)
        return null;
    const [from, to] = numbers ? [Number(numbers[1]), Number(numbers[2])] : [letters[1].charCodeAt(0), letters[2].charCodeAt(0)];
    if (Math.abs(to - from) >= MAX_VALUES)
        return [`\${${UNKNOWN_NAME}}`];
    const step = from <= to ? 1 : -1;
    const values = [];
    for (let at = from; at !== to + step; at += step)
        values.push(numbers ? String(at) : String.fromCharCode(at));
    return values;
}
const BRACE_WORD = /(^|[\s;&|<>()])([^\s;&|<>()]*?)(?<![$\\])\{([^{}\s]*)\}([^\s;&|<>()]*)/g;
/** Brace expansion (`.github/{workflows,a}/x`, `x{1..3}`) of every word, innermost first; a word with too many values becomes unknown. */
function expandBraces(text) {
    let out = text;
    for (let round = 0; round < 8; round += 1) {
        // Too much text to judge word by word (nested expansions multiply): the caller cannot resolve it.
        if (out.length > MAX_REWRITTEN)
            return null;
        let changed = false;
        out = out.replace(BRACE_WORD, (whole, lead, prefix, body, suffix) => {
            const alternatives = braceAlternatives(body);
            if (!alternatives)
                return whole;
            changed = true;
            return alternatives.length > MAX_VALUES ? `${lead}\${${UNKNOWN_NAME}}` : `${lead}${alternatives.map((value) => `${prefix}${value}${suffix}`).join(' ')}`;
        });
        if (!changed)
            break;
    }
    return out.length > MAX_REWRITTEN ? null : out;
}
const HEREDOC_BODY = /(<<-?[ \t]*(['"]?)([A-Za-z0-9_.-]+)\2[^\n]*\n)(?:[\s\S]*?\n)?(\t*)\3(?=\n|$)/g;
/** At most this much rewritten text (the parser's own limit); longer cannot be judged as a parsed chain. */
const MAX_REWRITTEN = 8192;
/** The text of a `$'…'` word from `start` (just past the quote): escapes decoded; null when it does not close. */
function ansiC(text, start) {
    const named = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' };
    let value = '';
    for (let index = start; index < text.length; index += 1) {
        const char = text[index];
        if (char === "'")
            return { value, end: index };
        if (char !== '\\') {
            value += char;
            continue;
        }
        const next = text[index + 1] ?? '';
        const coded = /^(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3}))/.exec(text.slice(index + 1));
        if (coded) {
            const code = coded[1] ?? coded[2] ?? coded[3];
            value += code !== undefined ? String.fromCodePoint(Math.min(parseInt(code, 16), 0x10ffff)) : String.fromCharCode(parseInt(coded[4], 8));
            index += coded[0].length;
        }
        else {
            value += named[next] ?? `\\${next}`;
            index += 1;
        }
    }
    return null;
}
/**
 * What a command substitution gives, for the few programs whose output the hook knows: `mktemp` (a new file in the temp folder or the
 * folder it is given), `pwd`, `git rev-parse --show-toplevel` and `date` (a name without a slash). Null: a value the hook cannot know.
 */
function knownOutput(body) {
    const words = body.trim().split(/\s+/);
    if (words[0] === 'pwd' && words.length === 1)
        return '${PWD}';
    if (words[0] === 'git' && words[1] === 'rev-parse' && words[2] === '--show-toplevel' && words.length === 3)
        return `\${${TOPLEVEL_NAME}}`;
    if (words[0] === 'date' && !/[/'"$`\\]|%[Dx]/.test(body))
        return 'date';
    if (words[0] === 'mktemp' && words.every((word) => /^[A-Za-z0-9_.-]+$/.test(word)) && !words.slice(1).some((word) => !word.startsWith('-'))) {
        if (words.some((word) => /^-[A-Za-z]*[pt]|^--tmpdir/.test(word)))
            return null;
        return `${process.env.TMPDIR && (0, node_path_1.isAbsolute)(process.env.TMPDIR) ? process.env.TMPDIR : '/tmp'}/tmp.XXXXXXXXXX`;
    }
    return null;
}
/**
 * Shell text the parser cannot read, rewritten so that it can, to judge its write targets: `$(…)` and backticks become a value the
 * hook cannot know (their bodies are returned, to be judged as commands) unless knownOutput knows it, `$((…))` and `${…}` with an
 * operator are unknown, `<(…)`/`>(…)` are a pipe (their bodies judged), `$'…'` is decoded, subshell parentheses and brace groups are
 * command breaks, heredoc bodies (data) are dropped, and brace expansion is expanded. Null when the text does not close.
 */
function desugar(command, expressions) {
    // Heredoc bodies are data: they go before brace expansion (the scan below drops the operator and the now empty body).
    const expanded = expandBraces(command.replace(HEREDOC_BODY, '$1$4$3'));
    if (expanded === null)
        return 'too-long';
    let text = expanded;
    const bodies = [];
    const unknown = `\${${UNKNOWN_NAME}}`;
    const closing = (from) => {
        let depth = 1;
        for (let at = from; at < text.length; at += 1) {
            const char = text[at];
            if (char === '\\') {
                at += 1;
                continue;
            }
            if (char === "'") {
                const end = text.indexOf("'", at + 1);
                if (end < 0)
                    return -1;
                at = end;
                continue;
            }
            if (char === '(')
                depth += 1;
            else if (char === ')' && (depth -= 1) === 0)
                return at;
        }
        return -1;
    };
    let out = '';
    let quoted = false;
    let index = 0;
    while (index < text.length) {
        const char = text[index];
        const next = text[index + 1];
        if (!quoted && char === "'") {
            const end = text.indexOf("'", index + 1);
            if (end < 0)
                return null;
            out += text.slice(index, end + 1);
            index = end + 1;
            continue;
        }
        if (char === '\\') {
            out += text.slice(index, index + 2);
            index += 2;
            continue;
        }
        if (char === '"') {
            quoted = !quoted;
            out += char;
            index += 1;
            continue;
        }
        if (char === '$' && next === '(') {
            const end = closing(index + 2);
            if (end < 0)
                return null;
            const body = text.slice(index + 2, end);
            const known = text[index + 2] === '(' ? null : knownOutput(body);
            if (text[index + 2] !== '(')
                bodies.push(body);
            out += known === null ? unknown : quoted || known.startsWith('$') ? known : `'${known}'`;
            index = end + 1;
            continue;
        }
        if (char === '`') {
            let end = index + 1;
            while (end < text.length && text[end] !== '`')
                end += text[end] === '\\' ? 2 : 1;
            if (end >= text.length)
                return null;
            const body = text.slice(index + 1, end).replace(/\\`/g, '`');
            bodies.push(body);
            const known = knownOutput(body);
            out += known === null ? unknown : quoted || known.startsWith('$') ? known : `'${known}'`;
            index = end + 1;
            continue;
        }
        if (char === '$' && next === '{') {
            const end = text.indexOf('}', index + 2);
            if (end < 0)
                return null;
            const inner = text.slice(index + 2, end);
            const expression = EXPRESSION.exec(inner);
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(inner))
                out += `\${${inner}}`;
            else if (expression && !/\$[({]|`/.test(expression[3]) && expressions.size < MAX_VALUES) {
                const name = `__marrow_expr_${expressions.size}__`;
                expressions.set(name, { name: expression[1], op: expression[2], word: expression[3] });
                out += `\${${name}}`;
            }
            else
                out += unknown;
            index = end + 1;
            continue;
        }
        if (!quoted && char === '$' && next === "'") {
            const decoded = ansiC(text, index + 2);
            if (!decoded)
                return null;
            out += `'${decoded.value.replace(/'/g, `'\\''`)}'`;
            index = decoded.end + 1;
            continue;
        }
        if (!quoted && char === '$' && next === '"') {
            out += '"';
            quoted = true;
            index += 2;
            continue;
        }
        if (!quoted) {
            if ((char === '<' || char === '>') && next === '(') {
                const end = closing(index + 2);
                if (end < 0)
                    return null;
                bodies.push(text.slice(index + 2, end));
                out += '/dev/fd/63';
                index = end + 1;
                continue;
            }
            if (char === '<' && next === '<' && text[index + 2] === '<') {
                out += ' ';
                index += 3;
                continue;
            }
            if (char === '<' && next === '<') {
                const head = /^<<(-?)\s*(['"]?)([^\s'";&|<>()]+)\2/.exec(text.slice(index));
                if (!head)
                    return null;
                const lineEnd = text.indexOf('\n', index);
                let bodyEnd = text.length;
                if (lineEnd >= 0) {
                    let offset = lineEnd + 1;
                    for (const line of text.slice(lineEnd + 1).split('\n')) {
                        if ((head[1] ? line.replace(/^\t+/, '') : line) === head[3]) {
                            bodyEnd = offset + line.length;
                            break;
                        }
                        offset += line.length + 1;
                    }
                }
                // The operator and its body go; the rest of the operator's line stays a command.
                const rest = lineEnd < 0 ? text.slice(index + head[0].length) : text.slice(index + head[0].length, lineEnd + 1);
                text = `${text.slice(0, index)} ${rest}${lineEnd < 0 ? '' : text.slice(bodyEnd)}`;
                continue;
            }
            if (char === '(' || char === ')') {
                out += ' ; ';
                index += 1;
                continue;
            }
            if (char === '{' && (next === undefined || /\s/.test(next))) {
                out += ' ; ';
                index += 1;
                continue;
            }
            if (char === '}' && /(?:^|[\s;])$/.test(out)) {
                out += ' ; ';
                index += 1;
                continue;
            }
            if (char === '{' || char === '}') {
                out += `'${char}'`;
                index += 1;
                continue;
            }
        }
        out += char;
        index += 1;
    }
    if (quoted)
        return null;
    return out.length > MAX_REWRITTEN ? 'too-long' : { text: out, bodies };
}
/**
 * A command the parser cannot read (heredoc, substitution, subshell, brace group): its whole text, then each word-like piece of it as
 * a path; then the same text rewritten by desugar, judged as a parsed chain (its write targets, from a copy of the chain so far), and
 * the body of each substitution as a command of its own.
 */
function unparsedKind(command, place, dialect) {
    const before = { ...place, folders: [...place.folders], chain: { ...place.chain, vars: new Map(place.chain.vars), links: new Map(place.chain.links), expressions: new Map(place.chain.expressions) } };
    const found = piecesKind(command, place);
    if (found === 'marrow-control')
        return found;
    // The PowerShell reading keeps the old judgement only: its escape is the backtick, and the Bash reading of the same text is rewritten.
    if (dialect === 'powershell')
        return found;
    const sugar = desugar(command, before.chain.expressions);
    if (!sugar)
        return found;
    // A text too long to rewrite and parse (padding, or expansions that multiply) cannot have its write targets judged: held.
    if (sugar === 'too-long' || place.depth >= MAX_NESTED_SHELLS)
        return stricter(found, UNRESOLVED);
    let rewritten = null;
    for (const body of sugar.bodies) {
        rewritten = stricter(rewritten, shellKind(body, { ...before, folders: [...before.folders], depth: place.depth + 1 }, dialect));
        if (rewritten === 'marrow-control')
            return rewritten;
    }
    if ((0, hook_tool_policy_1.parseShellSegments)(sugar.text, dialect) !== null)
        rewritten = stricter(rewritten, shellKind(sugar.text, before, dialect));
    return stricter(found, rewritten);
}
/**
 * The path-like pieces of program code (`python3 -c`, `node -e`, a heredoc fed to an interpreter): adjacent string literals joined
 * (`'.git' + 'hub/x'`, `'a' 'b'`, `'a'.'b'`), then the text split at quotes, brackets, commas, operators and spaces. A path the code
 * builds any other way (variables, join(), chr(), decoding) cannot be read from the text: a known limit.
 */
function codePieces(code) {
    const joined = code.replace(/(['"`])\s*[+.]?\s*(['"`])/g, '');
    return joined.split(/[\s;&|()<>`{}[\],'"=+*!?]+/).map((piece) => piece.replace(/^\$+/, '')).filter((piece) => piece.length > 1);
}
const INTERPRETER = /^(?:python[0-9.]*|pypy[0-9.]*|node|nodejs|bun|perl|ruby|php|lua[0-9.]*|rscript|osascript)$/;
const CODE_FLAG = /^(?:-[A-Za-z]*[ceErp]|--eval|--print|--command)$/;
/** The code an interpreter runs from its arguments (`python3 -c CODE`, `node -e CODE`, `perl -pe CODE`, `php -r CODE`, `deno eval CODE`). */
function interpreterCode(program, args) {
    if (program === 'deno' && args[0] === 'eval')
        return args.slice(1).filter((arg) => !arg.startsWith('-')).slice(0, 1);
    if (!INTERPRETER.test(program))
        return [];
    const code = [];
    for (let index = 0; index < args.length; index += 1) {
        const [flag, inline] = args[index].split(/=(.*)/s);
        if (!CODE_FLAG.test(flag))
            continue;
        if (inline !== undefined)
            code.push(inline);
        else if (index + 1 < args.length) {
            code.push(args[index + 1]);
            index += 1;
        }
    }
    return code;
}
/** The whole text of a command the parser cannot read, then each word-like piece of it as a path (and a `cd` piece as a folder). */
function piecesKind(command, place) {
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
    // The finer pieces of code the text may carry (a heredoc fed to `python3 -`): `open('lnk/x.yml','w')` names lnk/x.yml.
    for (const piece of new Set([...pieces, ...codePieces(command)])) {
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
        return unparsedKind(command, place, dialect);
    let found = null;
    for (const segment of segments) {
        if (place.budget.left < 0)
            return stricter(found, outOfCalls(command));
        found = stricter(found, segmentKind(segment, place, dialect));
        if (found === 'marrow-control')
            return found;
    }
    return found;
}
/** One simple command of a chain: its redirect targets, the folder it moves into, the command a wrapper runs, and every word it writes. */
function segmentKind(segment, place, dialect) {
    let persistence = null;
    const take = (kind) => {
        if (kind === 'marrow-control')
            return kind;
        if (kind)
            persistence = kind;
        return null;
    };
    const words = segment.words;
    recordVariables(words, place);
    let at = 0;
    while (at < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[at]))
        at += 1;
    const program = at < words.length ? baseName(words[at]) : '';
    const lowered = program.toLowerCase();
    const args = words.slice(at + 1);
    const reading = readsOnly(program, args) || (dialect === 'powershell' && POWERSHELL_READING.has(lowered));
    // A program told to work in another folder (`git -C DIR`, `make -C DIR`, `tar --directory=DIR`): its words are judged there too.
    const flagged = [];
    if (!reading) {
        args.forEach((arg, index) => {
            const assigned = arg.indexOf('=');
            if (FOLDER_FLAG.test(assigned > 0 ? arg.slice(0, assigned) : arg))
                flagged.push(assigned > 0 ? arg.slice(assigned + 1) : args[index + 1] ?? '');
        });
    }
    const moved = namedFolders(flagged, place);
    const here = flagged.length ? { ...place, folders: [...place.folders, ...moved.folders], lost: place.lost || moved.lost } : place;
    recordLinks(lowered, args, here);
    for (const output of segment.outputs) {
        const kind = take(wordKind(output, here)) ?? take(writeTargetKind(output, here)) ?? take(sharedInodeKind(output, here.folders, here.budget, here.chain.links));
        if (kind)
            return kind;
    }
    if (program === 'crontab' && crontabWrites(args)) {
        const kind = take('persistence');
        if (kind)
            return kind;
    }
    if ((program === 'cd' || program === 'pushd') && args.some((arg) => HOST_CONFIG_FOLDER.test(arg)))
        return 'marrow-control';
    if (FOLDER_CHANGES.has(lowered)) {
        const kind = take(enterFolder(args, place));
        if (kind)
            return kind;
    }
    // Past shell keywords and wrappers (`then cd -`, `env -C DIR sh -c …`, `sudo -D DIR tee …`): the command they run is judged as its
    // own segment, in the folders the wrapper names.
    const inner = unwrap(words, at, place);
    if (inner.at > at || inner.script !== null) {
        const entered = namedFolders(inner.folders, place);
        const wrapped = inner.folders.length ? { ...place, folders: [...place.folders, ...entered.folders], lost: place.lost || entered.lost } : place;
        if (inner.at > at && inner.at < words.length) {
            const kind = take(segmentKind({ words: words.slice(inner.at), outputs: [], inputs: [], expansions: [] }, wrapped, dialect));
            if (kind)
                return kind;
        }
        if (inner.script !== null) {
            if (place.depth >= MAX_NESTED_SHELLS)
                return UNRESOLVED;
            const kind = take(shellKind(inner.script, { ...wrapped, depth: place.depth + 1 }, dialect));
            if (kind)
                return kind;
        }
    }
    const script = innerScript(program, args);
    if (script !== null) {
        if (place.depth >= MAX_NESTED_SHELLS)
            return UNRESOLVED;
        const kind = take(shellKind(script, { ...here, depth: place.depth + 1 }, dialect));
        if (kind)
            return kind;
    }
    // Interpreter code (`python3 -c`, `node -e`): each path piece of it is judged as a path, through links and the chain's folders.
    for (const code of interpreterCode(lowered, args)) {
        for (const piece of new Set(codePieces(code))) {
            const kind = take(pathKind(piece, here.folders, here.budget, here.chain.links));
            if (kind)
                return kind;
        }
    }
    if (reading)
        return persistence;
    for (const target of writeTargets(lowered, args, dialect === 'powershell')) {
        const kind = take(writeTargetKind(target, here)) ?? (IN_PLACE.has(lowered) ? take(sharedInodeKind(target, here.folders, here.budget, here.chain.links)) : null);
        if (kind)
            return kind;
    }
    {
        const kind = take(copyKind(lowered, args, here, dialect === 'powershell'));
        if (kind)
            return kind;
    }
    {
        const kind = take(archiveKind(lowered, args, segment, here));
        if (kind)
            return kind;
    }
    if (program === 'find' && !args.some((arg) => FIND_WRITES.test(arg)))
        return persistence;
    for (const [index, word] of words.entries()) {
        const kind = take(index === at ? protectedMention(word) : wordKind(word, here));
        if (kind)
            return kind;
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
    // An error while resolving (a path or pattern the code did not expect) is a path that cannot be resolved: held, never a pass.
    try {
        return resolveSelfProtectKind(event, cwd);
    }
    catch {
        return UNRESOLVED;
    }
}
function resolveSelfProtectKindInFolder(event, folder) {
    const budget = { left: MAX_FS_CALLS, real: new Map(), deadline: Date.now() + MAX_RESOLVE_MS };
    if ((0, hook_tool_policy_1.isShellTextTool)(event)) {
        const input = event.tool_input && typeof event.tool_input === 'object' ? event.tool_input : {};
        const texts = typeof event.tool_input === 'string' ? [event.tool_input]
            : ['command', 'cmd', 'script', 'CommandLine'].map((key) => input[key]).filter((value) => typeof value === 'string' && value.length > 0);
        // A PowerShell text is read in both dialects (a backslash is a path separator there, an escape in Bash): the stricter answer stands.
        const dialects = event[hook_tool_policy_1.SHELL_DIALECT] === 'powershell' ? [undefined, 'powershell'] : [undefined];
        let found = null;
        for (const text of texts) {
            for (const dialect of dialects) {
                found = stricter(found, shellKind(text, { folders: [folder], budget, depth: 0, chain: { vars: new Map(), lost: false, moved: false, links: new Map() } }, dialect));
                if (found === 'marrow-control')
                    return found;
            }
        }
        return found;
    }
    let found = null;
    for (const target of (0, hook_tool_policy_1.toolTargetPaths)(event)) {
        found = stricter(found, stricter(pathKind(target, [folder], budget), sharedInodeKind(target, [folder], budget)));
        if (found === 'marrow-control')
            return found;
    }
    return found;
}
function resolveSelfProtectKind(event, cwd) {
    // Relative words are resolved against the event folder; without one, against the folder the hook runs in (as the system would).
    const processFolder = process.cwd();
    const folder = cwd && (0, node_path_1.isAbsolute)(cwd) ? cwd : processFolder;
    const primary = resolveSelfProtectKindInFolder(event, folder);
    if (primary === 'marrow-control' || folder === processFolder)
        return primary;
    // Defense-in-depth: an event cwd can never loosen marrow-control self-protection when process.cwd() is a control/hook folder.
    return resolveSelfProtectKindInFolder(event, processFolder) === 'marrow-control' ? 'marrow-control' : primary;
}
