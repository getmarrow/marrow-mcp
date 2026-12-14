"use strict";
/**
 * The shared redactor for text that leaves the process. Every pattern starts
 * at a boundary and bounds or delimits its repeats, so a scan is linear in
 * the text: an adversarial input (a long run of a secret word, unterminated
 * quotes, repeated `?`) cannot make it quadratic. Only the secret is
 * replaced (by a fixed marker); the text after it is kept, so two texts that
 * differ after a secret stay different.
 *
 * A replaced value that may also hide command text or a field separator (a
 * quoted value with blanks, quotes or shell operators; an unquoted one with
 * `& ; | < > ( ) # , ?`, a backtick or a `$` expansion; a URL password with
 * `@`) becomes `[REDACTED_AMBIGUOUS]`, the backend's marker for a value that
 * never binds an approval (backend src/utils/redaction.ts hide()): two actions
 * that differ only inside such a span must never share one.
 *
 * A hidden Stripe-style key (`sk_`, `rk_`, `pk_`) keeps its class in the marker (`[REDACTED_LIVE]` / `[REDACTED_TEST]`,
 * `[REDACTED_TOKEN_LIVE]` / `[REDACTED_TOKEN_TEST]`, `[redacted_live]` / `[redacted_test]`; unknown, malformed and
 * look-alike prefixes are live, see key-class.ts): redacted text with a test key never equals the same text with a
 * live key.
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.AMBIGUOUS_REDACTION_MARKER = void 0;
exports.normalizeHomePathsInAction = normalizeHomePathsInAction;
exports.redactSensitiveText = redactSensitiveText;
exports.redactSensitiveValue = redactSensitiveValue;
exports.redactSensitiveStrings = redactSensitiveStrings;
const node_os_1 = require("node:os");
const key_class_1 = require("./key-class");
exports.AMBIGUOUS_REDACTION_MARKER = '[REDACTED_AMBIGUOUS]';
const COMMAND_STRUCTURE = /[\s'"`;&|<>()#,?]|\$\(/;
const UNQUOTED_STRUCTURE = /[&;|<>()`#,?]|\$[({A-Za-z_]/;
/**
 * The marker of a hidden Stripe-style key keeps its class (live or test), so an approval keyed on the redacted text of
 * an action with a test key never covers the same action with a live key. A closed set of constants, never built from
 * input; a value with no such key keeps its plain marker. See key-class.ts for the fail-closed class rules.
 */
const CLASSED_MARKERS = {
    '[REDACTED]': { live: '[REDACTED_LIVE]', test: '[REDACTED_TEST]' },
    '[redacted]': { live: '[redacted_live]', test: '[redacted_test]' },
    '[REDACTED_TOKEN]': { live: '[REDACTED_TOKEN_LIVE]', test: '[REDACTED_TOKEN_TEST]' },
};
/** A class marker for a value this long or longer is read on its first characters only, and a test class becomes live. */
const CLASS_SCAN_LIMIT = 65_536;
/** The text a hidden structured field is read as for its class: a string as it is, anything else as JSON. */
function fieldText(item) {
    if (typeof item === 'string')
        return item;
    try {
        return JSON.stringify(item) ?? '';
    }
    catch {
        return '';
    }
}
/** A class marker an earlier rule already put on a value: a later rule that hides a span holding it keeps the class. */
const CLASSED_MARKER = /\[(?:REDACTED(?:_TOKEN)?|redacted)_(LIVE|TEST|live|test)\]/g;
/** The class of a value about to be hidden: its own Stripe-style key(s) and any class marker already in it; live wins. */
function hiddenClass(value) {
    const head = value.length > CLASS_SCAN_LIMIT ? value.slice(0, CLASS_SCAN_LIMIT) : value;
    let found = (0, key_class_1.keyClassOf)(head);
    if (found !== 'live') {
        for (const marker of head.matchAll(CLASSED_MARKER)) {
            if (marker[1].toLowerCase() === 'live') {
                found = 'live';
                break;
            }
            found = 'test';
        }
    }
    return found === 'test' && value.length > CLASS_SCAN_LIMIT ? 'live' : found;
}
function classed(plain, value) {
    const keyClass = hiddenClass(value);
    return keyClass === null ? plain : CLASSED_MARKERS[plain][keyClass];
}
/** The marker for one hidden value: ambiguous when the value may also hide command text. */
function hide(value, plain = '[REDACTED]', quoted = false) {
    return (quoted ? COMMAND_STRUCTURE : UNQUOTED_STRUCTURE).test(value) ? exports.AMBIGUOUS_REDACTION_MARKER : classed(plain, value);
}
/** A quoted (`"…"` / `'…'`) or bare value: the marker for its content; an unterminated quote is ambiguous. */
function hideMaybeQuoted(value, plain = '[REDACTED]') {
    if (value.startsWith('\\"')) {
        if (value.length < 4 || !value.endsWith('\\"'))
            return exports.AMBIGUOUS_REDACTION_MARKER;
        return hide(value.slice(2, -2), plain, true);
    }
    const quote = value[0];
    if (quote === '"' || quote === "'") {
        if (value.length < 2 || value[value.length - 1] !== quote)
            return exports.AMBIGUOUS_REDACTION_MARKER;
        return hide(value.slice(1, -1), plain, true);
    }
    return hide(value, plain);
}
/** A credential-like name (as in `NAME=value`, `NAME: value`, `"name": "value"`). */
const SECRET_NAME = /SECRET|TOKEN|API[_-]?KEY|CREDENTIAL|PASSWORD|PRIVATE[_-]?KEY/i;
/** The same names, plus `passwd` and `authorization`, as a quoted key (`"api_key": …`). */
const SECRET_KEY_NAME = /SECRET|TOKEN|API[_-]?KEY|CREDENTIAL|PASSWORD|PASSWD|PRIVATE[_-]?KEY|AUTHORIZATION/i;
/** A query parameter name that carries a secret. */
const SECRET_QUERY_NAME = /code|token|secret|signature|sig|credential|password|session|auth|api[_-]?key|apikey|client[_-]?secret|(?:^|[-_])key|key(?:[-_]|$)/i;
/** `"name": "value"` / `'name': 'value'` / `"name": value` (JSON, Python, YAML flow), also with the quotes escaped inside a shell string (`\"name\":\"value\"`). */
const QUOTED_NAME_VALUE = /(\\?["'])([A-Za-z0-9_.-]{1,128})\1([ \t]{0,8}:[ \t]{0,8})(\\"(?:[^"\\\n]|\\[^"\n]){0,8192}(?:\\")?|"(?:[^"\\\n]|\\.){0,8192}"?|'(?:[^'\\\n]|\\.){0,8192}'?|[^\s"',;}\]\\]{1,8192})/g;
/**
 * `scheme://user:password@host`: the password is replaced, scheme, user and host stay. A hidden span that
 * holds `@`, `#` or `?` may also hold the real host (`https://deploy:443#@api.example.test` goes to host
 * `deploy`; libpq and mysql take the whole span as the password): it gets the ambiguous marker (M2-R1).
 */
const URL_USERINFO = /(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31}:\/\/)([^\s/@:'"`]{0,256}):([^\s/'"`]{1,1024})@/g;
/** `Authorization: <scheme> <value>` / `Proxy-Authorization: <value>`: the value is replaced, the scheme word stays. */
const AUTH_HEADER = /\b((?:Proxy-)?Authorization)([ \t]{0,8}[:=][ \t]{0,8})(?:(Basic|Bearer|Digest|Token|Negotiate|NTLM|ApiKey|Bot|HOBA|Mutual|AWS4-HMAC-SHA256)[ \t]{1,8})?([^\s"'`,;]{1,8192})/gi;
/** Digest parameters derived from the password. */
const DIGEST_PARAM = /\b(response|cnonce|nonce)=("[^"\n]{0,1024}(?:"|$)|[^\s,;"]{1,1024})/gi;
/** A value an earlier rule already replaced by a marker: it stays as it is (an ambiguous marker is never made plain). */
const OWN_MARKER_AHEAD = /^['"]?\[(?:REDACTED(?:_[A-Z_]{1,20})?|redacted(?:_(?:live|test))?)\]/;
function nameValueRedactor(text) {
    // `NAME=value` / `NAME: value`: the name is a whole run of name characters (`-` included, as in
    // `API-KEY`), so a match starts only where a run starts and each run is scanned once. Names and
    // blanks are unbounded, as in 3.9.102: never fewer names redacted than before.
    const pattern = /(?<![A-Za-z0-9_-])([A-Za-z0-9_-]+)(\s*[:=]\s*)/g;
    const quoted = /(["'])([^"'\n]{0,4096})\1/y;
    const value = /['"]?[^'"\s,;]{6,}/y;
    let out = '';
    let copied = 0;
    for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
        const end = match.index + match[0].length;
        if (!SECRET_NAME.test(match[1])) {
            pattern.lastIndex = end;
            continue;
        }
        const marker = OWN_MARKER_AHEAD.exec(text.slice(end, end + 24));
        if (marker) {
            // Already replaced: it stays as it is, unless text is glued to it (an earlier rule stopped at a
            // quote that opened the next value). Then the glued text is hidden too, as 3.9.102 did; an
            // ambiguous marker is never made plain.
            const after = end + marker[0].length;
            value.lastIndex = end;
            const glued = /^[^'"\s,;]/.test(text.slice(after, after + 1)) ? value.exec(text) : null;
            if (!glued) {
                pattern.lastIndex = after;
                continue;
            }
            out += text.slice(copied, match.index) + `${match[1]}=${glued[0].includes(exports.AMBIGUOUS_REDACTION_MARKER) ? exports.AMBIGUOUS_REDACTION_MARKER : hide(glued[0].replace(/^['"]/, ''))}`;
            copied = value.lastIndex;
            pattern.lastIndex = copied;
            continue;
        }
        quoted.lastIndex = end;
        const whole = quoted.exec(text);
        // A quote counts as closing only before a delimiter; otherwise it may open the next value, and
        // the 3.9.102 rule (up to the next quote or blank) applies.
        if (whole && whole[2].length >= 6 && /^(?:[\s,;)}\]&|<>]|$)/.test(text.slice(quoted.lastIndex, quoted.lastIndex + 1))) {
            // A quoted value is hidden up to its closing quote, blanks included.
            out += text.slice(copied, match.index) + `${match[1]}=${hide(whole[2], '[REDACTED]', true)}`;
            copied = quoted.lastIndex;
            pattern.lastIndex = copied;
            continue;
        }
        value.lastIndex = end;
        const found = value.exec(text);
        if (!found) {
            pattern.lastIndex = end;
            continue;
        }
        out += text.slice(copied, match.index) + `${match[1]}=${hide(found[0].replace(/^['"]/, ''))}`;
        copied = value.lastIndex;
        pattern.lastIndex = copied;
    }
    return out + text.slice(copied);
}
function queryRedactor(text) {
    // `?name=value` / `&name=value`: the name stops at the next `?`, so every start scans its own run only.
    const pattern = /([?&])([^=&#?\s]*)=/g;
    const value = /[^&#\s]*/y;
    let out = '';
    let copied = 0;
    for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
        const end = match.index + match[0].length;
        if (!SECRET_QUERY_NAME.test(match[2])) {
            pattern.lastIndex = end;
            continue;
        }
        value.lastIndex = end;
        const found = value.exec(text);
        // An ambiguous marker an earlier rule put here stays ambiguous (it never binds); hiding it again would make it a plain, bindable one.
        const hidden = found ? found[0] : '';
        out += text.slice(copied, end) + (hidden === exports.AMBIGUOUS_REDACTION_MARKER ? hidden : hide(hidden, '[redacted]'));
        copied = value.lastIndex;
        pattern.lastIndex = copied > end ? copied : end;
    }
    return out + text.slice(copied);
}
function digestRedactor(text) {
    if (!/\bDigest[ \t]/i.test(text))
        return text;
    return text.replace(/\bDigest[ \t]{1,8}[^\n]{0,4096}/gi, (span) => span.replace(DIGEST_PARAM, (_m, name, v) => `${name}=${hideMaybeQuoted(v)}`));
}
/**
 * fu:bd99cdd2: `curl -u USER:PASSWORD` (and `-U`, `-uUSER:PW`, `--user`, `--proxy-user`, with `=` or a blank, quoted or bare)
 * in a curl-family command's own segment: the password is hidden, the user and every other word stay (the normalized action
 * hides the same span, normalized-action.ts exactUser). A value with no `:` names a user only and stays. Boolean short flags
 * may come first in the same word (`-sSu`). Linear: each segment is scanned once, from its program word to its end.
 */
const CURL_PROGRAM = /(?:^|[\s;&|(`'"$=])(?:[^\s;&|()`'"<>]{0,512}\/)?(?:curl|wget|xh|https?)(?:\.exe)?(?=[ \t])/gi;
// The value is one shell word: bare runs, closed quotes and escapes in any mix; an unclosed quote runs to the end of the line.
const CURL_USER_FLAG = /(?<=[ \t])(--(?:proxy-)?user(?:=|[ \t]+)|-[sSvfLkiIqnN#]{0,8}[uU](?:[ \t]+)?)((?:[^\s'"\\;&|]{1,4096}|'[^'\n]{0,4096}'|"(?:[^"\\\n]|\\.){0,4096}"|\\.|['"][^\n]{0,4096}){1,64})/g;
/** Where a command segment ends: the first `;`, `&`, `|` or newline outside quotes (an unclosed quote runs to the end of the line). */
function segmentEnd(text, from) {
    let quote = '';
    for (let i = from; i < text.length; i += 1) {
        const c = text[i];
        if (c === '\n')
            return i;
        if (quote) {
            if (c === '\\' && quote === '"')
                i += 1;
            else if (c === quote)
                quote = '';
            continue;
        }
        if (c === "'" || c === '"')
            quote = c;
        else if (c === '\\')
            i += 1;
        else if (c === ';' || c === '&' || c === '|')
            return i;
    }
    return text.length;
}
function curlUserRedactor(text) {
    if (!/(?:curl|wget|xh|https?)/i.test(text))
        return text;
    let out = '';
    let copied = 0;
    CURL_PROGRAM.lastIndex = 0;
    for (let program = CURL_PROGRAM.exec(text); program; program = CURL_PROGRAM.exec(text)) {
        const start = program.index + program[0].length;
        const end = segmentEnd(text, start);
        const segment = text.slice(start, end);
        const hidden = segment.replace(CURL_USER_FLAG, (match, flag, value) => {
            const closed = value.length >= 2 && (/^'[^']*'$/.test(value) || /^"(?:[^"\\]|\\.)*"$/.test(value));
            if (!closed && /['"\\]/.test(value)) {
                // Mixed or unclosed quoting: the user cannot be told from the password with certainty, so all after the first `:` is hidden.
                const colon = value.indexOf(':');
                return colon < 0 || colon === value.length - 1 ? match : `${flag}${value.slice(0, colon)}:${exports.AMBIGUOUS_REDACTION_MARKER}`;
            }
            const quote = closed ? value[0] : '';
            const inner = quote ? value.slice(1, -1) : value;
            const colon = inner.indexOf(':');
            if (colon < 0)
                return match;
            const password = inner.slice(colon + 1);
            if (password === '' || OWN_MARKER_AHEAD.test(password))
                return match;
            return `${flag}${quote}${inner.slice(0, colon)}:${hide(password, '[REDACTED]', quote !== '')}${quote}`;
        });
        if (hidden !== segment) {
            out += text.slice(copied, start) + hidden;
            copied = end;
        }
        CURL_PROGRAM.lastIndex = end > CURL_PROGRAM.lastIndex ? end : CURL_PROGRAM.lastIndex;
    }
    return out + text.slice(copied);
}
function normalizeHomePathsInAction(value, homeDir) {
    if (!value)
        return value;
    const rawHome = (homeDir ?? process.env.HOME ?? (0, node_os_1.homedir)() ?? '').trim();
    if (!rawHome)
        return value;
    let out = value;
    const posixHome = rawHome.replace(/\/+$/, '');
    if (posixHome.length > 1 && posixHome.startsWith('/')) {
        const escaped = posixHome.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const re = new RegExp(`(^|[\\s=:'"(,])${escaped}(?=/|[\\s'";&|),]|$)`, 'g');
        out = out.replace(re, '$1~');
    }
    const winHome = rawHome.replace(/[\\/]+$/, '');
    if (/^[A-Za-z]:\\/.test(winHome) && winHome.length > 3) {
        const escaped = winHome.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const re = new RegExp(`(^|[\\s=:'"(,])${escaped}(?=\\\\|/|[\\s'";&|),]|$)`, 'gi');
        out = out.replace(re, '$1~');
    }
    return out;
}
function redactSensitiveText(value) {
    // The 3.9.102 rules first, in their 3.9.102 order (with linear scans and context-aware markers), so
    // no text 3.9.102 hid is ever left; then the shapes 3.9.102 missed.
    let out = value
        .replace(/(\B--(?:password|pass|secret|api-key|apikey|token|auth|access-token|client-secret|private-key|key)=)([^\s"'`]+|"[^"]*(?:"|$)|'[^']*(?:'|$))/gi, (_m, flag, v) => `${flag}${hideMaybeQuoted(v)}`)
        .replace(/(\B--(?:password|pass|secret|api-key|apikey|token|auth|access-token|client-secret|private-key|key)\s+)([^\s"'`]+|"[^"]*(?:"|$)|'[^']*(?:'|$))/gi, (_m, flag, v) => `${flag}${hideMaybeQuoted(v)}`)
        .replace(/\b(Bearer|Token|ApiKey|API_KEY|MARROW_API_KEY|MARROW_KEY)(\s+)([\w.\-+/=]{12,})\b/gi, (_m, name, _space, v) => `${name} ${classed('[REDACTED]', v)}`);
    out = nameValueRedactor(out)
        .replace(/\b(mrw_[A-Za-z0-9_\-]{8,})\b/g, '[REDACTED_MARROW_KEY]')
        .replace(/\bmrw_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_[A-Fa-f0-9]{16,}\b/gi, '[REDACTED_MARROW_KEY]')
        .replace(/\b(?:sk|pk|rk|ghp|github_pat|npm|cfut)_[A-Za-z0-9_\-]{12,}\b/g, (key) => classed('[REDACTED_TOKEN]', key));
    out = queryRedactor(out)
        .replace(/([?&](?:token|key|secret|password|auth|signature|sig|session)=)([^&#\s]*)/gi, (match, name, v) => (/^\[(?:redacted(?:_(?:live|test))?|REDACTED_AMBIGUOUS)\]$/.test(v) ? match : `${name}${hide(v, '[redacted]')}`));
    out = out
        .replace(QUOTED_NAME_VALUE, (match, quote, name, sep, v) => (SECRET_KEY_NAME.test(name) ? `${quote}${name}${quote}${sep}${quote.length > 1 ? '\\"' : '"'}${hideMaybeQuoted(v)}${quote.length > 1 ? '\\"' : '"'}` : match))
        .replace(URL_USERINFO, (_m, scheme, user, password) => (`${scheme}${user}:${/[@#?]/.test(password) ? exports.AMBIGUOUS_REDACTION_MARKER : hide(password)}@`));
    out = digestRedactor(out)
        .replace(AUTH_HEADER, (_match, header, sep, scheme, v) => (`${header}${sep}${scheme ? `${scheme} ` : ''}${hide(v)}`))
        // `Basic <base64>` outside a header: base64 of `user:password` (a digit, `+`, `/`, `=` or an inner capital), not a plain word.
        .replace(/\bBasic([ \t]{1,8})([A-Za-z0-9+/]{8,8192}={0,2})(?![A-Za-z0-9+/=])/g, (match, space, token) => (/[0-9+/=]|.[A-Z]/.test(token) ? `Basic${space}${classed('[REDACTED]', token)}` : match));
    return curlUserRedactor(out);
}
function redactSensitiveValue(value, depth = 0) {
    if (depth > 4)
        return '[redacted-depth]';
    if (typeof value === 'string')
        return redactSensitiveText(value);
    if (typeof value === 'number' || typeof value === 'boolean' || value == null)
        return value;
    if (Array.isArray(value))
        return value.slice(0, 20).map((item) => redactSensitiveValue(item, depth + 1));
    if (typeof value === 'object') {
        const out = {};
        for (const [key, item] of Object.entries(value).slice(0, 40)) {
            out[key] = /(?:secret|token|api[_-]?key|password|credential|authorization|private[_-]?key)/i.test(key)
                ? classed('[redacted]', fieldText(item))
                : redactSensitiveValue(item, depth + 1);
        }
        return out;
    }
    return String(value);
}
const SECRET_FIELD = /(?:secret|token|api[_-]?key|password|credential|authorization|private[_-]?key)/i;
/**
 * Redacts every string in a value that is sent as data (workflow fields,
 * context, inputs): the structure, array lengths and every other value are
 * kept, so nothing is dropped or reshaped; a text field under a credential
 * name is replaced whole. Past depth 32 a value is withheld.
 */
function redactSensitiveStrings(value, depth = 0) {
    if (depth > 32)
        return '[redacted-depth]';
    if (typeof value === 'string')
        return redactSensitiveText(value);
    if (Array.isArray(value))
        return value.map((item) => redactSensitiveStrings(item, depth + 1));
    if (value && typeof value === 'object') {
        const out = {};
        for (const [key, item] of Object.entries(value)) {
            out[key] = SECRET_FIELD.test(key) && item !== null && (typeof item === 'string' || typeof item === 'object')
                ? classed('[redacted]', fieldText(item))
                : redactSensitiveStrings(item, depth + 1);
        }
        return out;
    }
    return value;
}
