import { createHash, createHmac, randomBytes } from 'node:crypto';
import { homedir } from 'node:os';
import { posix } from 'node:path';
import {
  argvCommandText,
  hasShadowedShellFields,
  hookToolCommand,
  isAntigravityCoordinationTool,
  isMcpHookTool,
  isShellGovernedTool,
  isShellTextTool,
  isWholeInputNativeTool,
  normalizeHookToolName,
  shellCommandToolRunOptions,
  shellCommandToolText,
  toolTargetPaths,
} from './hook-tool-policy';
import { keyClassOf } from './key-class';
import { redactSensitiveText } from './redact';

/**
 * The exact action a hook-classified tool call performs, in the service's
 * normalized_action shape (marrow.gate.v1 `action`), so Marrow binds a gate,
 * a hold and an approval to that exact command or tool call, not to the
 * coarse classification ("deploy on production") the hook also sends.
 *
 * What leaves the machine: the tool kind, the host's tool name, the program
 * names of a shell command, the file paths of an edit (the home directory as
 * `~`, another user's home as `/home/[user]`), a SHA-256 of the
 * command or tool input, and `truncated: true` when that hash could not cover
 * everything that decides what the action does. The tool input is never sent.
 * The command text is never sent, with one exception: a shell command that is
 * word for word one of the deploy grammars (deployCommandText: one clause of
 * plain ASCII words, an optional launcher, the deploy tool and subcommand, at
 * most one environment flag with a DEPLOY_ENV_VALUE value, nothing else, and
 * no secret replaced) is also sent as `tool_input.command`, exactly as typed
 * (for example `sst deploy --stage production`), so the service can judge the
 * deploy target. For one kind of command the text is also sent (sourceControlCommandText): a plain `git push` or
 * `gh pr create` that the hook already treats as a review on GitHub, checked on this machine first: a single command
 * of plain ASCII, at most 1024 bytes, with no chaining, pipes, variables or substitutions, and no credential found in
 * it. Only the hook's runtime call carries it, with the plain hash, so the source-control quiet of the learned pattern
 * engine can read the branch and flags. `MARROW_HOOK_COMMAND_TEXT=off` keeps every command hash-only. Every other
 * command sends only its hash.
 *
 * Before hashing, a normalized form is built (whitespace and quoting
 * normalized) in which:
 * - A credential is replaced by `[secret]` where it stood (only the
 *   credential differs between two such commands), and the action is marked
 *   `truncated: true`: Marrow cannot see a replacement inside the hash, and
 *   an approval is never reused for an action that carried a secret (it asks
 *   each time). The verdict, the hold and the prompt do not depend on it.
 *   A Stripe-style key (`sk_`, `rk_`, `pk_`) keeps its class in the marker it is replaced by: `[secret-live]` or
 *   `[secret-test]` (key-class.ts decides; an unknown, malformed or look-alike prefix is live), so an approval or hold
 *   made for an action with a test key never covers the same action with a live key. Any other credential stays
 *   `[secret]`. The class markers are three constants; the paths sent for an edit stay `[secret]`.
 *   Credentials are:
 *   values of environment assignments, flags, `NAME=value` arguments and
 *   inline `name: value` / `"name": "value"` literals whose name is a
 *   credential name (password, passwd, passphrase, pwd, secret, token, OTP,
 *   API key, access key, private key, client secret, bearer, cookie,
 *   credential); the password in any `scheme://user:password@` URL;
 *   `Bearer`/`Basic`/`Token` header values; an OAuth `code` in a URL; known
 *   key formats (AWS, GitHub, Stripe, Slack, Google, GitLab, npm, JWT, PEM,
 *   Marrow); the password flags of known programs (`mysql -p<pw>`, `sshpass
 *   -p`, `docker|podman|helm|az|oc|cf login -p`, `mongo* -p`, `twine -p`,
 *   `useradd -p`, `sqlcmd|bcp|osql|isql -P`, `redis-cli -a`, `curl -u/-U`,
 *   auth headers, `openssl -pass*` and `pass:`, `keytool -storepass`,
 *   `java -D…password=`, `gh secret set -b`, `kubectl --from-literal`);
 *   `aws configure set <secret name> <value>`,
 *   `npm|yarn|pnpm config set <secret name> <value>`; the values a secrets
 *   command sets (`gh|doppler|fly|wrangler … secret(s) set NAME VALUE`, `vault
 *   … password=…`, `vault login TOKEN`, `htpasswd -b`, `rabbitmqctl add_user`,
 *   `mysqladmin password`, `redis AUTH` and `requirepass`).
 * - Data a command reads (text echoed or printed into a pipe or a file,
 *   heredoc bodies, here-strings) and the values of other environment
 *   assignments and env-store settings (`env:set`, `config:set`, `variables
 *   set`) are replaced by a SHA-256 of the data when the data does not feed
 *   a secrets command or a secrets file: different data gives a different
 *   hash, the same data the same hash. Data that carries something
 *   secret-shaped is hashed with each secret replaced by `[secret]`
 *   (`[secret-data:…]`, truncated), so data that differs outside a secret
 *   still gives a different hash.
 * - Anything else that may be a secret is replaced by `[secret]` and the
 *   action is marked `truncated: true`, so Marrow never binds an approval to
 *   it and always asks: data that feeds a secrets command (`… secret put`,
 *   `docker login --password-stdin`, `aws configure`, `vault`, `passwd` …)
 *   or file (`.env*`, keys, `.npmrc`, `.pgpass` …) or looks secret; values
 *   under ambiguous names (`key`, `auth`, `session`, `signature`, `pin`);
 *   random-looking values (long hex, mixed-case strings of 20 or more
 *   characters), which may also be an id or a commit; the arguments of a
 *   program named for a secret (`set-password.sh`); and inputs cut for size.
 *
 * Size and time: a word, data text or input string over 16 KB is not
 * scanned (withheld, truncated); a command over 256 KB or 4,096 words, more
 * than 512 KB scanned in all, or work past the caller's deadline gives a
 * truncated placeholder (kind and tool name only). An event whose input a
 * host adapter cut or dropped (`input_truncated`) is truncated too. Every scan
 * is linear in its input: patterns start at boundaries and bound their repeats.
 *
 * Commands run through `bash -c`, `ssh HOST …`, `eval` and `su -c` are
 * normalized the same way. Everything else stays in the normalized form, which
 * is only hashed; a password typed as a plain argument of an unknown program
 * (`./deploy.sh hunter2`) cannot be recognized and is covered only by the
 * hash. The same command gives the same hash on every machine and on every
 * retry. A program name or path that looks like a key is dropped or
 * replaced.
 */
export type NormalizedHookAction = {
  tool_kind: 'shell' | 'edit' | 'mcp' | 'other';
  tool_name: string;
  programs?: string[];
  paths?: string[];
  tool_input: { command_sha256: string; exact_hmac?: string } | { input_sha256: string; exact_hmac?: string } | { exact_hmac: string } | Record<string, never>;
  /** The hash could not cover everything that decides the action: Marrow never binds an approval to it. */
  truncated?: true;
};

const SECRET = '[secret]';
/** The marker of a replaced Stripe-style key keeps its class (a closed set: never built from input). */
const SECRET_LIVE = '[secret-live]';
const SECRET_TEST = '[secret-test]';
const SECRET_MARKER = /\[secret(?:-(?:live|test))?\]/;
const SECRET_MARKER_ALL = /\[secret-(?:live|test)\]/g;
const HASH_VERSION = 'marrow-normalized-action-v3';
const EDIT_TOOLS = /^(?:edit|write|multiedit|apply_patch|notebookedit|replace|write_file|edit_file|delete_file|search_replace|delete|create_file)$/i;
const MAX_DEPTH = 3;
/** A word, data text or input string longer than this is not scanned: it is withheld and the action marked truncated. */
export const MAX_SCAN_CHARS = 16_384;
/** A command longer than this, or more text scanned in total, gives up on exactness (truncated placeholder). */
const MAX_COMMAND_CHARS = 262_144;
const MAX_TOTAL_SCAN_CHARS = 524_288;
/** Words and operators in one command; more gives up on exactness (truncated placeholder). */
const MAX_TOKENS = 4_096;
/** Credential-literal matches scanned in one text before it is withheld as truncated. */
const MAX_ASSIGNMENTS = 2_048;
/** Wall-clock time normalization may take when the caller gives no deadline. */
const DEFAULT_NORMALIZE_MS = 1_000;

type ToolEvent = { tool_name?: unknown; tool_input?: unknown };

/** The scan budget one normalization shares: total characters scanned and a wall-clock deadline. */
type ScanBudget = { scanned: number; deadline: number };
/**
 * `truncated`: set when a value that may change what the action does had to be withheld.
 * `exact`: the exact pass (exact_hmac, never sent): only a certain credential is replaced; every value
 * withheld only because it MAY be a secret is kept as it is.
 * `freeText`: the text is a field of a tool that does not run shell text (a prompt, a query, a path), read as shell
 * words only for classification: a program word is then listed only when it is a known program (UNLISTED_PROGRAM).
 */
// CLIENT-MISS3: idOk (FX-1): no credential word in the text, so a bare commit id may stay in pass 1; cutVisible (FX-1): an id was
// kept: the body stays cut, the text may be sent. Env and wrapper words are read as 3.9.114 reads them (main ruling R2).
type Exactness = { truncated: boolean; budget: ScanBudget; exact: boolean; sigs: string[]; freeText: boolean; idOk?: boolean; cutVisible?: boolean;
  deletes?: DeleteTargets };

/** Thrown when normalization runs out of its budget: the caller sends a truncated placeholder instead. */
class NormalizationLimit extends Error {}

function newExactness(deadline: number = Date.now() + DEFAULT_NORMALIZE_MS, exact = false): Exactness {
  return { truncated: false, budget: { scanned: 0, deadline }, exact, sigs: [], freeText: false };
}

/**
 * A value withheld only because it MAY be a secret (it may also be an id, a commit or a name that decides the
 * action): replaced and the action marked truncated; the exact pass keeps it as it is.
 */
function withheld(state: Exactness, original: string, replacement?: string): string {
  state.truncated = true; // exact: kept
  return state.exact ? original : (replacement ?? secretFor(original));
}

/**
 * The marker for a replaced span: `[secret-live]` / `[secret-test]` when the span holds a Stripe-style key of that class
 * (key-class.ts: unknown, malformed and look-alike prefixes are live), else `[secret]`. A span past the scan limit is
 * not read (it is withheld, truncated, and the exact pass keeps it as it is).
 */
function secretFor(span: string): string {
  if (span.length > MAX_SCAN_CHARS) return SECRET;
  const keyClass = keyClassOf(span);
  return keyClass === 'live' ? SECRET_LIVE : keyClass === 'test' ? SECRET_TEST : SECRET;
}

/** The marker for a replaced value of any type (a tool input field): an object or array is read as bounded JSON. */
function secretOfValue(value: unknown): string {
  if (typeof value === 'string') return secretFor(value);
  try {
    return secretFor((JSON.stringify(value) ?? '').slice(0, MAX_SCAN_CHARS));
  } catch {
    return SECRET;
  }
}

/** Whether a text holds a replaced-secret marker (any class). */
function hasSecretMarker(text: string): boolean {
  return SECRET_MARKER.test(text);
}

/** Counts text about to be scanned against the shared budget; past it, normalization stops. */
function spend(state: Exactness, chars: number): void {
  state.budget.scanned += chars;
  if (state.budget.scanned > MAX_TOTAL_SCAN_CHARS || Date.now() > state.budget.deadline) throw new NormalizationLimit();
}

function sha256(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

// ---------------------------------------------------------------------------
// Key-shaped values
// ---------------------------------------------------------------------------

export const KNOWN_KEY_PREFIX = /^(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{12,}$|^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$|^github_pat_[A-Za-z0-9_]{20,}$|^(?:sk|pk|rk)[-_](?:live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{12,}$|^xox[abprs]-[A-Za-z0-9-]{10,}$|^AIza[0-9A-Za-z_-]{30,}$|^glpat-[A-Za-z0-9_-]{16,}$|^npm_[A-Za-z0-9]{20,}$|^mrw_[A-Za-z0-9_-]{8,}$|^cfut_[A-Za-z0-9_-]{12,}$|^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/;
/**
 * KNOWN_KEY_PREFIX as spans inside a longer text (an edit path): the same alternatives with their anchors cut off, so
 * the two cannot drift apart, plus a hex run of 32 or more characters. A span starts at the start of the text or after
 * any character that is not a letter or digit (`/`, `\`, `.`, `-`, `=`), and its greedy token class ends it at the first
 * character the class does not hold (the `.` before an extension, `/`, `\`, `?`, `#`, the end).
 */
const PATH_KEY_SPAN = new RegExp(`(?<![A-Za-z0-9])(?:${KNOWN_KEY_PREFIX.source.split('|^').map((alt) => alt.replace(/^\^/, '').replace(/\$$/, '')).join('|')}|[0-9A-Fa-f]{32,})`, 'g');
/** An edit path is scanned for spans on its first characters only, twice the 512 that are sent: the work stays bounded. */
const PATH_SCAN_CHARS = 1024;

const PEM = /-----BEGIN [A-Z ]*(?:PRIVATE KEY|CERTIFICATE)-----/;
/** Known formats that only name a key or are public (AWS key, user, group and role ids; publishable keys): the exact pass keeps them. */
const PUBLIC_KNOWN_KEY = /^(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{12,}$|^pk[-_]/;

/** A value shaped like a key, token or password hash (mixed-case random text, long hex, known prefixes). */
export function looksLikeKey(value: string): boolean {
  const text = value.trim();
  if (!text) return false;
  if (KNOWN_KEY_PREFIX.test(text)) return true;
  if (PEM.test(text)) return true;
  // A content digest (sha256:...) names content; it is not a secret.
  if (/^(?:sha(?:1|256|384|512)):[0-9a-f]+$/i.test(text)) return false;
  if (/^[0-9a-f]{32,}$/i.test(text)) return true;
  if (text.length >= 20 && /^[A-Za-z0-9+/=_-]+$/.test(text) && /[a-z]/.test(text) && /[A-Z]/.test(text) && /[0-9]/.test(text)) return true;
  return false;
}

const KEY_SPLIT = /([\s=:,;@/?&'"`()[\]{}<>|!*$])/;

/**
 * Replaces key-shaped values in a text. A known key format is a credential;
 * any other random-looking value may be an id or a commit, so it marks the
 * action truncated.
 */
function redactKeyShapes(text: string, state: Exactness): string {
  const whole = text.trim();
  if (whole && !/\s/.test(whole) && looksLikeKey(whole)) {
    if (!KNOWN_KEY_PREFIX.test(whole) && !PEM.test(whole)) return withheld(state, text);
    return state.exact && PUBLIC_KNOWN_KEY.test(whole) ? text : secretFor(whole);
  }
  if (PEM.test(text)) {
    // The exact pass replaces only a private key block; a certificate or a public key block is kept.
    return text.replace(/-----BEGIN ([A-Z ]*)-----[\s\S]*?(?:-----END [A-Z ]*-----|$)/g, (block: string, label: string) => (state.exact && !/PRIVATE/.test(label) ? block : SECRET));
  }
  return text.split(KEY_SPLIT).map((part) => {
    if (!looksLikeKey(part)) return part;
    if (!KNOWN_KEY_PREFIX.test(part)) return withheld(state, part);
    return state.exact && PUBLIC_KNOWN_KEY.test(part) ? part : secretFor(part);
  }).join('');
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

function nameParts(name: string): string[] {
  return name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

const CREDENTIAL_STEM = /password|passwd|passphrase|passcode|secret|token|apikey|accesskey|privatekey|signingkey|masterkey|encryptionkey|accountkey|credential|creds|bearer|cookie|authorization|requirepass|masterauth|storepass|keypass|newpass|oldpass|pwd/;
const CREDENTIAL_WORDS = new Set(['pass', 'pw', 'otp', 'totp', 'pat', 'jwt']);
/** A name part that contains `pass` names a password (DBPASS, ADMINPASS), except these ordinary words. */
const PASS_WORDS_NOT_SECRET = /bypass|compass|passage|passive|passeng|passport|passthr|surpass|overpass|underpass|trespass|passover|passable|passing|passed|passes/;
const holdsPass = (part: string) => part.includes('pass') && !PASS_WORDS_NOT_SECRET.test(part);
const CREDENTIAL_PAIRS = ['api_key', 'access_key', 'private_key', 'secret_key', 'signing_key', 'master_key', 'encryption_key', 'account_key', 'auth_key'];
const AMBIGUOUS_WORDS = new Set(['auth', 'oauth', 'key', 'keys', 'session', 'sessionid', 'sid', 'signature', 'sig', 'pin', 'cred', 'hmac', 'sk']);
const REFERENCE_LAST = new Set([
  'file', 'files', 'path', 'paths', 'dir', 'name', 'names', 'id', 'ids', 'arn', 'ref', 'uri', 'url', 'type', 'mode',
  'ttl', 'length', 'size', 'scope', 'scopes', 'expiry', 'expires', 'version', 'alias', 'env', 'region', 'policy',
  'count', 'limit', 'fd', 'stdin', 'prompt', 'rotation', 'format', 'algorithm', 'alg', 'method', 'provider', 'store',
  'helper', 'command', 'cmd', 'prefix', 'field', 'var', 'location', 'endpoint', 'host', 'port', 'user', 'username', 'email',
]);

type NameClass = 'credential' | 'ambiguous' | 'reference' | 'plain';

/**
 * What a value under this name is: a credential (replaced; the action stays
 * exact), ambiguous (replaced; the action is marked truncated), a reference
 * to a secret such as its file, name or id (kept), or plain (kept).
 */
export function classifySecretName(name: string): NameClass {
  const parts = nameParts(name);
  if (!parts.length) return 'plain';
  const joined = parts.join('_');
  const credential = parts.some((part) => CREDENTIAL_STEM.test(part) || CREDENTIAL_WORDS.has(part) || holdsPass(part))
    || CREDENTIAL_PAIRS.some((pair) => joined === pair || joined.startsWith(`${pair}_`) || joined.endsWith(`_${pair}`) || joined.includes(`_${pair}_`));
  const ambiguous = !credential && parts.some((part) => AMBIGUOUS_WORDS.has(part));
  if (!credential && !ambiguous) return 'plain';
  const last = parts[parts.length - 1];
  if (REFERENCE_LAST.has(last)) return 'reference';
  return credential ? 'credential' : 'ambiguous';
}

function holdsSecret(name: string): boolean {
  const kind = classifySecretName(name);
  return kind === 'credential' || kind === 'ambiguous';
}

/** A name part that ends in a credential word (DB_PASSWORD, PGPASSWORD, GITHUB_TOKEN, ADMINPASS), not one that only starts with it. */
const CERTAIN_END = /(?:password|passwd|passphrase|passcode|secret|token|apikey|accesskey|privatekey|signingkey|masterkey|encryptionkey|accountkey|credential|creds|bearer|cookie|authorization|requirepass|masterauth|storepass|keypass|newpass|oldpass|pwd)$/;

/**
 * classifySecretName, except that the exact pass (exact_hmac, never sent) reads a credential name as certain only
 * when a part ends in a credential word, is one (otp, pat, jwt), or the name holds a pair (api_key): a value under
 * `passwordless`, `SECRETNAME`, `TOKENID`, `max_tokens` or `credentials` may name or count something that decides
 * the action, so the exact pass keeps it (as an ambiguous value). Pass 1 is unchanged.
 */
function nameClass(name: string, state: Exactness): NameClass {
  const kind = classifySecretName(name);
  if (!state.exact || kind !== 'credential') return kind;
  const parts = nameParts(name);
  const joined = parts.join('_');
  const pair = CREDENTIAL_PAIRS.some((item) => joined === item || joined.startsWith(`${item}_`) || joined.endsWith(`_${item}`) || joined.includes(`_${item}_`));
  const certain = pair || parts.some((part) => CREDENTIAL_WORDS.has(part) || CERTAIN_END.test(part) || (holdsPass(part) && part.endsWith('pass')));
  return certain ? 'credential' : 'ambiguous';
}

// ---------------------------------------------------------------------------
// Secrets inside a text
// ---------------------------------------------------------------------------

// Every pattern starts at a boundary (lookbehind) and bounds its repeats, so
// a scan is linear in the text: no start inside a run, no unbounded backtracking.
const URL_CREDENTIALS = /(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}:\/\/)([^\s/@:'"]{0,256}):([^\s/@'"]{1,1024})@/gi;
/** An auth scheme (any case for Bearer and Basic) followed by a token-shaped value; the value is read by hand. */
const AUTH_SCHEME = /\b([Bb][Ee][Aa][Rr][Ee][Rr]|[Bb][Aa][Ss][Ii][Cc]|BEARER|BASIC|Token|Bot)([ \t]{1,8})(?=[A-Za-z0-9._~+/=-]{8})/g;
const URL_CODE = /([?&])((?:auth(?:orization)?_)?code)=/gi;
/** A name and its separator (`name=`, `name: `, `"name": `); the value is read by hand after it. */
const NAME_SEPARATOR = /(["']?)(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]{0,127})\1([ \t]{0,8}[:=][ \t]{0,8})/g;
/** After a separator: an identifier-like field name and its own separator (`env=`, `env:`, `"env":`). */
const FIELD_AHEAD = /[ \t]{0,8}(["']?)[A-Za-z_][A-Za-z0-9_.-]{0,127}\1[ \t]{0,8}[=:]/y;
function fieldAhead(text: string, at: number): boolean {
  FIELD_AHEAD.lastIndex = at;
  return FIELD_AHEAD.test(text);
}

/**
 * Where an unquoted credential value ends (one rule for every path): at
 * whitespace or a quote; at `&`, `;` or `|` only when an identifier-like
 * `name=`/`name:` field or a shell operator boundary (whitespace) follows; at
 * `#` or `,` only when a `name=`/`name:` field follows. Anything else
 * (`ab#cd`, `ab,cd`, `ab&cd`, `ab)cd`) is part of the value, so no part of a
 * password stays in the normalized text. `wordOnly`: the value is one shell
 * word, so whitespace and quotes inside it are part of it.
 */
function credentialValueEnd(text: string, start: number, wordOnly = false): number {
  let i = start;
  while (i < text.length) {
    const c = text[i];
    if (!wordOnly && (c === '"' || c === '\'' || /\s/.test(c))) return i;
    if (c === '&' || c === ';' || c === '|') {
      let j = i + 1;
      while (j < text.length && (text[j] === '&' || text[j] === ';' || text[j] === '|')) j += 1;
      if ((!wordOnly && j < text.length && /\s/.test(text[j])) || fieldAhead(text, j)) return i;
      i = j;
      continue;
    }
    if ((c === '#' || c === ',') && fieldAhead(text, i + 1)) return i;
    i += 1;
  }
  return i;
}

/**
 * A credential value that itself holds `name=value` (beyond base64 `=`
 * padding) may have carried more than the credential: withholding it could
 * merge different actions, so the action is marked truncated.
 */
function holdsMoreThanCredential(value: string): boolean {
  return /=(?!=*$)/.test(value);
}

/**
 * A credential value followed by another field (`S,env=prod`, `S&env=prod`)
 * is cut at that separator: the rest stays in the hashed form, so actions
 * that differ after it stay different, and the action is marked truncated
 * (never bound), since the separator may have been part of the credential.
 * Without a following `name=` field the whole value is the credential.
 */
function cutCredential(value: string, state: Exactness): string {
  const at = credentialValueEnd(value, 0, true);
  if (at >= value.length) {
    if (holdsMoreThanCredential(value)) return withheld(state, value);
    return secretFor(value);
  }
  state.truncated = true; // exact: certain (the credential before the field; the rest is scanned in the same pass)
  return secretFor(value.slice(0, at)) + redactText(value.slice(at), state);
}

/** One-value auth header (`Authorization: Bearer X`, `X-Api-Key: K`): the whole value is the credential. */
const SINGLE_VALUE_HEADER = /^[^:\s]{1,128}:[ \t]*(?:(?:Bearer|Basic|Token|Bot)[ \t]+)?[^\s;,&]+[ \t]*$/i;

/**
 * Replaces the secrets inside one word or text: URL passwords, auth header
 * values, OAuth codes, credential-named literals (credentials; ambiguous
 * names mark the action truncated) and key-shaped values.
 */
function redactText(text: string, state: Exactness): string {
  // Not scanned (the exact pass keeps it as it is).
  if (text.length > MAX_SCAN_CHARS) return withheld(state, text);
  spend(state, text.length);
  // A short word without a separator cannot hold any of these (keys need 12 or more characters).
  if (text.length < 12 && !/[:=?&@\s]/.test(text)) return text;
  // M2-R1: a `#` or `?` in the password ends the URL authority for URL parsers (`https://deploy:443#@host`
  // goes to host `deploy`), while libpq, mysql and redis clients take the whole span as the password. It is
  // hidden either way, but it is not a certain credential: the action is marked truncated and the exact pass
  // keeps the span, so it never shares a key with `https://deploy:<pw>@host`.
  let out = text.replace(URL_CREDENTIALS, (_match, scheme: string, user: string, password: string) => (
    `${scheme}${user}:${/[#?]/.test(password) ? withheld(state, password) : secretFor(password)}@`));
  // The exact pass keeps a `Token`/`Bot` value that is not key-shaped (`git commit -m "Token rotation"`).
  out = replaceValuesAfter(out, AUTH_SCHEME, state.exact ? (scheme, value) => /^(?:Token|Bot)$/.test(scheme) && !looksLikeKey(value) : null);
  // The exact pass keeps a URL `code` value: it may be an OAuth code, but it may as well be a country or product code.
  out = replaceValuesAfter(out, URL_CODE, state.exact ? () => true : null);
  return redactKeyShapes(redactAssignments(out, state), state);
}

/**
 * Replaces the value after each match of `pattern` (an auth scheme, an OAuth code), ended by the shared rule.
 * `keep` (exact pass only): a value it returns true for stays as it is.
 */
function replaceValuesAfter(text: string, pattern: RegExp, keep: ((scheme: string, value: string) => boolean) | null): string {
  pattern.lastIndex = 0;
  let out = '';
  let copied = 0;
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    const start = match.index + match[0].length;
    const end = credentialValueEnd(text, start);
    if (end <= start) {
      pattern.lastIndex = start + 1;
      continue;
    }
    if (keep && keep(match[1], text.slice(start, end))) {
      pattern.lastIndex = end;
      continue;
    }
    out += text.slice(copied, start) + secretFor(text.slice(start, end));
    copied = end;
    pattern.lastIndex = end;
  }
  return out + text.slice(copied);
}

/**
 * Credential-named literals (`name=value`, `name: value`, `"name": "value"`),
 * also nested in a plain value (a URL query): one pass, no recursion. After a
 * plain name the scan continues inside its value; after a credential name the
 * value is replaced and skipped. Too many names in one text: it is withheld.
 */
function redactAssignments(text: string, state: Exactness): string {
  const pattern = NAME_SEPARATOR;
  pattern.lastIndex = 0;
  let out = '';
  let copied = 0;
  let matches = 0;
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    matches += 1;
    // Too many names to scan: withheld (the exact pass keeps the text as it is).
    if (matches > MAX_ASSIGNMENTS) return withheld(state, text);
    const kind = nameClass(match[2], state);
    if (kind !== 'credential' && kind !== 'ambiguous') continue;
    let start = match.index + match[0].length;
    let end = start;
    const quote = text[start] === '"' || text[start] === '\'' ? text[start] : '';
    if (quote) {
      start += 1;
      const close = text.indexOf(quote, start);
      end = close;
    }
    if (!quote || end < 0) end = credentialValueEnd(text, start);
    if (end <= start) continue;
    const value = text.slice(start, end);
    if (!value.startsWith('[secret') && !value.startsWith('[data:')) {
      const replacement = kind === 'ambiguous' || holdsMoreThanCredential(value) ? withheld(state, value) : secretFor(value);
      out += text.slice(copied, start) + replacement;
      copied = end;
    }
    pattern.lastIndex = end;
  }
  return out + text.slice(copied);
}

/**
 * Data a command reads: its SHA-256 in the hashed form; `[secret]` and
 * truncated when it feeds a secrets command or file (all of it is the
 * secret); the SHA-256 of its redacted form and truncated when it looks secret.
 */
function dataMarker(text: string, feedsSecrets: boolean, state: Exactness, words: string[] | null = null): string {
  if (state.exact) {
    // The exact pass: only the certain credentials inside the data are replaced and the rest is hashed, also for
    // data a secrets command or file reads (a vault policy, an authorized_keys line, a kubeconfig differ outside
    // any secret), so data that differs outside a certain credential never shares exact material.
    const probe: Exactness = { truncated: false, budget: state.budget, exact: true, sigs: [], freeText: false };
    return `[data:${sha256(`${HASH_VERSION}\nexact-data\n${redactText(text, probe)}`)}]`;
  }
  if (feedsSecrets) {
    state.truncated = true; // exact: kept (hashed above, certain credentials replaced)
    return secretFor(text);
  }
  // Secret-shaped data (`'{"api_key":"S","env":"production"}'`): the secrets are
  // replaced and the rest is hashed, so data that differs outside a secret gives
  // a different key, data that differs only in a secret the same one. Withheld:
  // the action is truncated and never binds an approval.
  const probe: Exactness = { truncated: false, budget: state.budget, exact: false, sigs: [], freeText: false };
  const redacted = redactText(text, probe);
  if (redacted !== text) {
    state.truncated = true; // exact: kept (hashed above, certain credentials replaced)
    return `[secret-data:${sha256(`${HASH_VERSION}\nsecret-data\n${redacted}`)}]`;
  }
  // Printed words (`words`): hashed as their list, so word boundaries count.
  return words === null ? `[data:${sha256(`${HASH_VERSION}\ndata\n${text}`)}]` : `[data:${sha256(`${HASH_VERSION}\nwords\n${JSON.stringify(words)}`)}]`;
}

/**
 * Text echoed or printed into a pipe or a file: probed for secrets as the shell joins it (one space), as
 * before; hashed as the list of printed words, so word boundaries and flags count (`echo -n X` is not
 * `echo "-n X"`, `printf '%s\n' a b` is not `printf '%s\n' 'a b'`). The exact pass replaces the certain
 * credentials word by word and keeps the boundaries too.
 */
function printedData(words: string[], feedsSecrets: boolean, state: Exactness): string {
  if (state.exact) {
    const probe: Exactness = { truncated: false, budget: state.budget, exact: true, sigs: [], freeText: false };
    return `[data:${sha256(`${HASH_VERSION}\nexact-words\n${JSON.stringify(words.map((word) => redactText(word, probe)))}`)}]`;
  }
  return dataMarker(words.join(' '), feedsSecrets, state, words);
}

// ---------------------------------------------------------------------------
// Shell words
// ---------------------------------------------------------------------------

type Token = { value: string; op: boolean };

const OPERATORS = ['<<<', '&&', '||', '|&', '>>', '<<', ';;', '|', '&', ';', '<', '>', '(', ')', '\n'];

/**
 * Splits a command into words and operators, honoring quotes and escapes (an approximation of the shell).
 * `crIsWord` (the exact pass): a CR is a word character, as it is to the shell.
 */
function tokenize(command: string, crIsWord = false): Token[] {
  const tokens: Token[] = [];
  let current = '';
  let started = false;
  const push = () => {
    if (started) tokens.push({ value: current, op: false });
    current = '';
    started = false;
  };
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    if (ch === '\\' && i + 1 < command.length) {
      current += command[i + 1];
      started = true;
      i += 1;
      continue;
    }
    if (ch === '\'' || ch === '"') {
      const end = command.indexOf(ch, i + 1);
      const body = end < 0 ? command.slice(i + 1) : command.slice(i + 1, end);
      current += ch === '"' ? body.replace(/\\(["\\$`])/g, '$1') : body;
      started = true;
      i = end < 0 ? command.length : end;
      continue;
    }
    if (ch === ' ' || ch === '\t' || (ch === '\r' && !crIsWord)) {
      push();
      continue;
    }
    const op = OPERATORS.find((candidate) => command.startsWith(candidate, i));
    if (op) {
      push();
      tokens.push({ value: op === '\n' ? ';' : op, op: true });
      i += op.length - 1;
      continue;
    }
    current += ch;
    started = true;
  }
  push();
  return tokens;
}

/** A placeholder word for a heredoc body or here-string, resolved per command. */
function slotWord(slot: number): string {
  return `\u0000${slot}\u0000`;
}
const SLOT = /^\u0000(\d+)\u0000$/;

/**
 * Heredoc bodies are input to the command, never part of it: each is moved
 * to `data` and its place marked, before tokenizing.
 */
function extractHeredocs(command: string, data: string[]): string {
  const lines = command.split('\n');
  const out: string[] = [];
  const pending: { tag: string; dash: boolean; slot: number }[] = [];
  for (let n = 0; n < lines.length; n += 1) {
    if (pending.length) {
      const doc = pending.shift()!;
      const body: string[] = [];
      let closed = false;
      for (; n < lines.length; n += 1) {
        if (lines[n].replace(/^[ \t]+|[ \t]+$/g, '') === doc.tag) { closed = true; break; }
        body.push(doc.dash ? lines[n].replace(/^\t+/, '') : lines[n]);
      }
      data[doc.slot] = body.join('\n');
      if (!closed) break;
      continue;
    }
    out.push(lines[n].replace(/(?<!<)<<(-?)[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/g, (_match, dash: string, _quote: string, tag: string) => {
      data.push('');
      const slot = data.length - 1;
      pending.push({ tag, dash: dash === '-', slot });
      return `<<${tag} ${slotWord(slot)} `;
    }));
  }
  return out.join('\n');
}

const WRAPPERS = new Set(['sudo', 'doas', 'env', 'time', 'nohup', 'exec', 'command', 'nice', 'ionice', 'stdbuf', 'timeout', 'xargs', 'npx', 'bunx', 'pnpx']);
const SHELLS = /^(?:ba|z|da|k|fi|tc|c)?sh$/;
const MYSQL_FAMILY = new Set(['mysql', 'mariadb', 'mysqldump', 'mysqladmin', 'mysqlimport', 'mysqlshow', 'mysqlcheck', 'mysqlsh']);
const MONGO_FAMILY = new Set(['mongo', 'mongosh', 'mongodump', 'mongorestore', 'mongoexport', 'mongoimport', 'mongostat', 'mongotop', 'mongofiles']);
/** `-p` is always the password. */
const ALWAYS_P = new Set(['sshpass', 'twine', 'useradd', 'usermod', ...MONGO_FAMILY]);
/** `-p` is the password in a `login` subcommand. */
const LOGIN_P = new Set(['docker', 'podman', 'nerdctl', 'buildah', 'helm', 'oras', 'crane', 'skopeo', 'regctl', 'az', 'oc', 'cf']);
/** `-P` is the password. */
const UPPER_P = new Set(['sqlcmd', 'bcp', 'osql', 'isql']);
const REDIS_FAMILY = new Set(['redis-cli', 'keydb-cli', 'valkey-cli']);
const CURL_FAMILY = new Set(['curl', 'wget', 'http', 'https', 'xh']);
const OPENSSL_PASS_FLAGS = new Set(['-pass', '-passin', '-passout', '-k', '-kfile', '-password']);
const AUTH_HEADER = /authorization|token|key|secret|cookie|bearer|basic/i;
/** Flags of secrets commands whose value is a target, never the secret (`gh secret set N --repo org/app`). */
const SECRET_COMMAND_VALUE_FLAGS = new Set([
  'repo', 'repos', 'env', 'environment', 'org', 'app', 'application', 'namespace', 'context', 'cluster', 'project',
  'config', 'mount', 'visibility', 'type', 'scope', 'region', 'profile', 'account', 'team', 'target', 'stage',
  'service', 'site', 'path', 'name', 'vault',
]);
const SECRET_COMMAND_SHORT_VALUE_FLAGS: Record<string, Set<string>> = {
  gh: new Set(['-R', '-e', '-o', '-a', '-v']),
  kubectl: new Set(['-n']),
  oc: new Set(['-n']),
  doppler: new Set(['-p', '-c']),
};
function secretCommandValueFlag(program: string, flag: string): boolean {
  if (flag.startsWith('--')) return SECRET_COMMAND_VALUE_FLAGS.has(flag.slice(2).toLowerCase());
  return SECRET_COMMAND_SHORT_VALUE_FLAGS[program]?.has(flag) ?? false;
}
const SSH_VALUE_FLAGS = new Set(['-b', '-c', '-D', '-E', '-e', '-F', '-I', '-i', '-J', '-L', '-l', '-m', '-O', '-o', '-p', '-Q', '-R', '-S', '-W', '-w']);
/** Programs that take secrets on their input. */
const SECRET_PROGRAMS = new Set([
  'vault', 'op', 'pass', 'gopass', 'sops', 'age', 'kubeseal', 'ssh-add', 'sshpass', 'chpasswd', 'passwd', 'htpasswd',
  'keytool', 'security', 'gpg', 'gpg2', 'systemd-creds', 'bw', 'lpass', 'doppler', 'infisical', 'dotenvx', 'secret-tool',
]);
const SECRET_FILE = /(?:^|\/)\.env(?:[.\w-]*)$|\.(?:pem|key|p12|pfx|jks|keystore|kdbx|gpg|asc|ppk)$|(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$|(?:^|\/)\.(?:npmrc|netrc|pgpass|git-credentials|pypirc|dockercfg|htpasswd|my\.cnf)$|(?:^|\/)\.docker\/config\.json$|(?:^|\/)\.kube\/config$|kubeconfig|authorized_keys|credential|secret|token|passw|(?:^|[/._-])pass(?:$|[/._-])|(?:^|\/)shadow$/i;
const REDIRECTS = new Set(['>', '>>', '<', '<<', '<<<']);

function basename(word: string): string {
  return word.replace(/^.*\//, '');
}

const ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s;
/** FX-1: a bare commit id and the credential words that keep any id withheld. */
const COMMIT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const ID_CREDENTIAL_WORD = /key|token|secret|passw|pwd|auth|bearer|login|cred|sign|cookie|session|hmac|private/;

type Parsed = {
  /** Index of the program word (after leading assignments and wrappers). */
  index: number;
  program: string | null;
  /** Indices of the program's own arguments (not redirections, their targets, or input slots). */
  plain: number[];
  /** Files written by `>` or `>>`. */
  targets: string[];
};

/** The program list and env and wrapper words as 3.9.114 reads them (main ruling R2: the env option table is the control route's only). */
function parseSegment(words: string[]): Parsed {
  let index = 0;
  while (index < words.length && ASSIGNMENT.test(words[index])) index += 1;
  while (index < words.length && WRAPPERS.has(basename(words[index]))) {
    index += 1;
    while (index < words.length && (words[index].startsWith('-') || ASSIGNMENT.test(words[index]) || /^\d+[smhd]?$/.test(words[index]))) index += 1;
  }
  const program = index < words.length ? basename(words[index]).toLowerCase() : null;
  const plain: number[] = [];
  const targets: string[] = [];
  for (let i = index + 1; i < words.length; i += 1) {
    const word = words[i];
    if (REDIRECTS.has(word)) {
      if ((word === '>' || word === '>>') && i + 1 < words.length) targets.push(words[i + 1]);
      // Skip the file, the heredoc tag (and its body slot) or the here-string slot.
      i += 1;
      if (word === '<<' && i + 1 < words.length && SLOT.test(words[i + 1])) i += 1;
      continue;
    }
    if (SLOT.test(word)) continue;
    plain.push(i);
  }
  return { index, program, plain, targets };
}

function isSecretFile(path: string): boolean {
  return SECRET_FILE.test(path);
}

function programStem(program: string): string {
  return program.replace(/\.(?:sh|bash|py|js|mjs|ts|rb|pl|ps1|exe)$/i, '');
}

/** env stores: values set there may be secrets (`netlify env:set`, `heroku config:set`, `railway variables set`). */
function storeContext(positionals: string[]): boolean {
  return positionals.some((word, i) => /^(?:env|config|variables?|vars?|secrets?):(?:set|add|push|import|create|update|put)$/.test(word)
    || (/^(?:env|variables?|vars?)$/.test(word) && /^(?:set|add|push|import|put|create|update)$/.test(positionals[i + 1] ?? '')));
}

/** Whether a command takes secrets on its input (data fed to it is withheld). */
function takesSecrets(words: string[], parsed: Parsed): boolean {
  const { program } = parsed;
  if (!program) return false;
  if (SECRET_PROGRAMS.has(programStem(program)) || classifySecretName(programStem(program)) === 'credential') return true;
  const args = parsed.plain.map((i) => words[i]);
  const positionals = args.filter((word) => !word.startsWith('-')).slice(0, 4).map((word) => word.toLowerCase());
  if (positionals.some((word) => /secret|credential|passw|token|login|keychain|keyring|keyvault/.test(word) || /^o?auth$/.test(word) || /:auth$/.test(word))) return true;
  if (program === 'aws' && positionals[0] === 'configure') return true;
  if (storeContext(positionals)) return true;
  if (args.some((word) => /^--?with-token(?:=|$)/.test(word) || (/^--?[a-z-]+-(?:stdin|fd)(?:=|$)/i.test(word) && holdsSecret(word.replace(/^-+/, '').replace(/-(?:stdin|fd)(?:=.*)?$/i, ''))))) return true;
  if (program === 'tee' && positionals.some(isSecretFile)) return true;
  return parsed.targets.some(isSecretFile);
}

function assignedValue(name: string, value: string, state: Exactness): string {
  const kind = nameClass(name, state);
  if (kind === 'credential' || kind === 'ambiguous') {
    if (kind === 'ambiguous' || holdsMoreThanCredential(value)) return `${name}=${withheld(state, state.exact ? dataMarker(value, false, state) : value)}`;
    return `${name}=${secretFor(value)}`;
  }
  return value ? `${name}=${dataMarker(value, false, state)}` : `${name}=`;
}

type SegmentContext = {
  pipedOut: boolean;
  /** Whether a command this one pipes into (directly or further down the pipeline) takes secrets. */
  downstreamTakes: boolean;
  data: string[];
  state: Exactness;
  depth: number;
};

/** Normalizes one simple command (a segment between operators); returns its words and program name. */
function redactSegment(words: string[], ctx: SegmentContext): { words: string[]; program: string | null } {
  const { state } = ctx;
  const out = [...words];
  const handled = new Set<number>();
  const removed = new Set<number>();
  const parsed = parseSegment(out);
  const { index, program, targets } = parsed;
  // FX-1: a bare commit id in argument position (not after an option, not a redirect) stays in pass 1; the body stays cut (cutVisible).
  const plainSet = new Set(parsed.plain);
  // X1/X2 (round 3): the id word may carry one backtick at either end; a bare `--` keeps it only after the program or an operand.
  const optionWord = (j: number): boolean => words[j].replace(/^`/, '').startsWith('-');
  const afterOption = (i: number): boolean => (words[i - 1].replace(/^`/, '') === '--' ? i - 2 < index || (i - 2 > index && optionWord(i - 2)) : optionWord(i - 1));
  const keptId = (i: number): boolean => state.idOk === true && !state.exact && program !== null && i > index && plainSet.has(i)
    && COMMIT_ID.test(out[i].replace(/^`|`$/g, '')) && !afterOption(i);

  // Environment assignments before the program (and a wrapper's own, as in `env X=1 cmd`).
  for (let i = 0; i < index; i += 1) {
    const match = ASSIGNMENT.exec(out[i]);
    if (match) {
      out[i] = assignedValue(match[1], match[2], state);
      handled.add(i);
    }
  }

  // Input data: heredoc bodies and here-strings go to this command and on through a pipe.
  const downstreamTakes = ctx.pipedOut && ctx.downstreamTakes;
  const secretTarget = targets.some(isSecretFile);
  const feedsHere = takesSecrets(out, parsed) || downstreamTakes || secretTarget;
  for (let i = 0; i < out.length; i += 1) {
    const slot = SLOT.exec(out[i]);
    if (!slot) continue;
    out[i] = dataMarker(ctx.data[Number(slot[1])] ?? '', feedsHere, state);
    handled.add(i);
  }

  const finish = () => {
    const result: string[] = [];
    out.forEach((word, i) => {
      if (removed.has(i)) return;
      if (!handled.has(i) && keptId(i)) { spend(state, word.length); state.cutVisible = true; result.push(word); return; }
      result.push(handled.has(i) ? word : redactText(word, state));
    });
    return { words: result, program };
  };
  if (!program) return finish();

  // Text echoed or printed into a pipe or a file is data.
  if ((program === 'echo' || program === 'printf') && (ctx.pipedOut || targets.length)) {
    const printed = parsed.plain;
    if (printed.length) {
      out[printed[0]] = printedData(printed.map((i) => out[i]), downstreamTakes || secretTarget, state);
      handled.add(printed[0]);
      for (const i of printed.slice(1)) removed.add(i);
    }
    return finish();
  }

  // export / declare NAME=value: like a leading assignment.
  if (['export', 'declare', 'typeset', 'local', 'readonly', 'set'].includes(program)) {
    for (const i of parsed.plain) {
      const match = ASSIGNMENT.exec(out[i]);
      if (match) {
        out[i] = assignedValue(match[1], match[2], state);
        handled.add(i);
      }
    }
    return finish();
  }

  // Commands inside the command: `bash -c CMD`, `ssh HOST CMD …`, `eval …`, `su -c CMD`.
  const embed = (at: number, text: string, also: number[] = []) => {
    if (ctx.depth >= MAX_DEPTH) {
      out[at] = withheld(state, text);
    } else {
      out[at] = normalizeInner(text, state, ctx.depth + 1).text;
    }
    handled.add(at);
    for (const i of also) removed.add(i);
  };
  const plainWords = parsed.plain;
  if (program === 'eval' && plainWords.length) {
    embed(plainWords[0], plainWords.map((i) => out[i]).join(' '), plainWords.slice(1));
  } else if (program === 'ssh' || program === 'autossh') {
    let k = 0;
    while (k < plainWords.length && out[plainWords[k]].startsWith('-')) {
      k += SSH_VALUE_FLAGS.has(out[plainWords[k]]) ? 2 : 1;
    }
    const remote = plainWords.slice(k + 1);
    if (remote.length) embed(remote[0], remote.map((i) => out[i]).join(' '), remote.slice(1));
  } else if (program === 'su') {
    for (let k = 0; k < plainWords.length; k += 1) {
      const word = out[plainWords[k]];
      if ((word === '-c' || word === '--command') && k + 1 < plainWords.length) { embed(plainWords[k + 1], out[plainWords[k + 1]]); break; }
      if (word.startsWith('--command=')) { const text = word.slice('--command='.length); embed(plainWords[k], text); out[plainWords[k]] = `--command=${out[plainWords[k]]}`; break; }
    }
  }
  const shellAt = [index, ...plainWords];
  for (let k = 0; k + 2 < shellAt.length; k += 1) {
    if (handled.has(shellAt[k + 2]) || removed.has(shellAt[k + 2])) continue;
    if (SHELLS.test(basename(out[shellAt[k]]).toLowerCase()) && /^-[a-zA-Z]*c$/.test(out[shellAt[k + 1]])) {
      embed(shellAt[k + 2], out[shellAt[k + 2]]);
    }
  }

  const args = plainWords.filter((i) => !handled.has(i) && !removed.has(i));
  const positionals = args.filter((i) => !out[i].startsWith('-'));
  const positionOf = new Map(positionals.map((i, position) => [i, position]));
  const lastArg = args[args.length - 1];
  const htpasswdBatch = program === 'htpasswd' && args.some((value) => /^-[a-zA-Z]*b/.test(out[value]));
  const subcommands = positionals.slice(0, 3).map((i) => out[i].toLowerCase());
  const lowered = positionals.map((i) => out[i].toLowerCase());
  // A secrets command is named by a bare subcommand word (`gh secret set`, `vault kv put secret/app`),
  // never by a field inside a form body, query or JSON (`client_secret=K&path=/a`).
  const secretContext = subcommands.some((word) => /secret/.test(word) && /^[a-z0-9][a-z0-9_.:\/-]*$/.test(word));
  const loginContext = subcommands.includes('login');
  const envStore = storeContext(lowered.slice(0, 4));
  const stem = programStem(program);
  const redactAt = (i: number, ambiguous = false) => {
    out[i] = ambiguous || holdsMoreThanCredential(out[i]) ? withheld(state, out[i]) : secretFor(out[i]);
    handled.add(i);
  };
  // An auth header: a one-value header is the credential; any other (`Cookie: a=1; env=prod`)
  // keeps its other fields, with the credentials inside replaced.
  const redactHeaderValue = (header: string): string => {
    if (SINGLE_VALUE_HEADER.test(header)) {
      const colon = header.indexOf(':');
      const value = header.slice(colon + 1);
      if (holdsMoreThanCredential(value)) return withheld(state, header);
      if (!state.exact) return secretFor(value);
      // The exact pass: the value of a credential header (or a Bearer/Basic value) is certain; any other
      // one-value header (`X-Idempotency-Key: k`) and the header name are kept.
      const name = header.slice(0, colon);
      if (nameClass(name, state) !== 'credential' && !/^[ \t]*(?:Bearer|Basic)[ \t]/i.test(value)) return header;
      // Basic USER:PASSWORD names who acts, as `curl -u` does: only the password is certain.
      const basic = /^[ \t]*Basic[ \t]+([A-Za-z0-9+/]+={0,2})[ \t]*$/i.exec(value);
      const decoded = basic ? Buffer.from(basic[1], 'base64').toString('latin1') : '';
      return /^[\x20-\x7e]*:/.test(decoded) ? `${name}:Basic ${JSON.stringify(decoded.slice(0, decoded.indexOf(':')))}:${secretFor(decoded.slice(decoded.indexOf(':') + 1))}` : `${name}:${secretFor(value)}`;
    }
    const redacted = redactText(header, state);
    return redacted === header ? withheld(state, header) : redacted;
  };
  // curl -b/--cookie NAME=VALUE[; …] is a Cookie header (without `=` it names a cookie file).
  const redactCookieValue = (value: string): string => {
    if (!value.includes('=')) return value;
    const redacted = redactHeaderValue(`Cookie: ${value}`);
    return redacted.startsWith('Cookie: ') ? redacted.slice('Cookie: '.length) : redacted;
  };
  // A credential `NAME=value` argument: a form body (`api_key=K&sql=DROP`) keeps its other fields.
  const credentialArgument = (name: string, value: string): string => {
    if (/[&#]/.test(value)) return redactText(`${name}=${value}`, state);
    return `${name}=${cutCredential(value, state)}`;
  };
  // The exact pass: `curl -u USER:PASSWORD` names who acts; only the password is certain.
  const exactUser = (value: string): string => (value.includes(':') ? `${value.slice(0, value.indexOf(':'))}:${secretFor(value.slice(value.indexOf(':') + 1))}` : value);
  // The exact pass: openssl `pass:X` and a bare value are the password; `env:`, `file:`, `fd:` name where it is.
  const exactOpensslPass = (value: string): string => (/^(?:env|file|fd):/.test(value) ? value : /^pass:/.test(value) ? `pass:${secretFor(value.slice(5))}` : secretFor(value));

  // A program named for a secret (set-password.sh): its arguments cannot be told apart (the exact pass keeps them).
  if (!SECRET_PROGRAMS.has(stem) && classifySecretName(stem) === 'credential') {
    for (const i of positionals) redactAt(i, true);
  }

  let afterSecretWord = -1;
  for (let k = 0; k < args.length; k += 1) {
    const i = args[k];
    if (handled.has(i)) continue;
    const arg = out[i];
    const valueAt = (): number | null => {
      const j = args[k + 1];
      return j !== undefined && !handled.has(j) && !out[j].startsWith('-') ? j : null;
    };
    // `exactForm` (exact pass only): the certain part of a value that also names something (a user, a file).
    const next = (ambiguous = false, exactForm: ((value: string) => string) | null = null) => {
      const j = valueAt();
      if (j !== null) {
        if (ambiguous) out[j] = state.exact ? withheld(state, out[j]) : withheld(state, out[j], cutCredential(out[j], state));
        else out[j] = state.exact && exactForm ? exactForm(out[j]) : cutCredential(out[j], state);
        handled.add(j);
        k += 1;
      }
    };
    const attachedOrNext = (prefix: string) => {
      if (arg.length > prefix.length) {
        out[i] = `${prefix}${secretFor(arg.slice(prefix.length))}`;
        handled.add(i);
      } else {
        next();
      }
    };
    const byName = (name: string) => {
      const kind = nameClass(name, state);
      if (kind === 'credential') next();
      else if (kind === 'ambiguous') next(true);
    };
    // --flag=value (or -flag=value)
    const long = /^(--?[A-Za-z0-9][A-Za-z0-9_.-]*)=(.*)$/s.exec(arg);
    if (long) {
      const name = long[1].replace(/^-+/, '');
      if (name === 'from-literal' || name === 'from-env-literal') {
        const replaced = `${long[1]}=${long[2].replace(/^([^=]*)=(.*)$/s, (_m, literal: string, secret: string) => `${literal}=${secretFor(secret)}`)}`;
        out[i] = holdsMoreThanCredential(long[2].replace(/^[^=]*=/, '')) ? withheld(state, arg, replaced) : replaced;
        handled.add(i);
      } else if (CURL_FAMILY.has(program) && /^(?:u|user|proxy-user)$/.test(name)) {
        out[i] = `${long[1]}=${state.exact ? exactUser(long[2]) : secretFor(long[2])}`;
        handled.add(i);
      } else if (CURL_FAMILY.has(program) && name === 'header' && AUTH_HEADER.test(long[2])) {
        out[i] = `${long[1]}=${redactHeaderValue(long[2])}`;
        handled.add(i);
      } else if (CURL_FAMILY.has(program) && name === 'cookie') {
        out[i] = `${long[1]}=${redactCookieValue(long[2])}`;
        handled.add(i);
      } else if (holdsSecret(name)) {
        const kind = nameClass(name, state);
        if (kind === 'ambiguous') out[i] = withheld(state, arg, `${long[1]}=${cutCredential(long[2], state)}`);
        else if (kind === 'credential') out[i] = `${long[1]}=${cutCredential(long[2], state)}`;
        handled.add(i);
      }
      continue;
    }
    // --flag value
    if (/^--[A-Za-z0-9]/.test(arg)) {
      const name = arg.slice(2);
      if (CURL_FAMILY.has(program) && /^(?:user|proxy-user)$/.test(name)) next(false, exactUser);
      else if (CURL_FAMILY.has(program) && name === 'header') {
        const j = valueAt();
        if (j !== null && AUTH_HEADER.test(out[j])) { out[j] = redactHeaderValue(out[j]); handled.add(j); k += 1; }
      } else if (CURL_FAMILY.has(program) && name === 'cookie') {
        const j = valueAt();
        if (j !== null) { out[j] = redactCookieValue(out[j]); handled.add(j); k += 1; }
      } else if (program === 'gh' && secretContext && name === 'body') next();
      else byName(name);
      continue;
    }
    // Short flags by program; single-dash long names (-password, -token) by name.
    if (/^-[A-Za-z]/.test(arg)) {
      if (MYSQL_FAMILY.has(program) && /^-p.+/.test(arg)) { out[i] = `-p${secretFor(arg.slice(2))}`; handled.add(i); }
      else if (ALWAYS_P.has(program) && /^-p/.test(arg)) attachedOrNext('-p');
      else if (LOGIN_P.has(program) && loginContext && /^-p/.test(arg)) attachedOrNext('-p');
      else if (UPPER_P.has(program) && /^-P/.test(arg)) attachedOrNext('-P');
      else if (REDIS_FAMILY.has(program) && /^-a/.test(arg)) attachedOrNext('-a');
      else if (CURL_FAMILY.has(program) && (arg === '-u' || arg === '-U')) next(false, exactUser);
      else if (CURL_FAMILY.has(program) && arg === '-H') {
        const j = valueAt();
        if (j !== null && AUTH_HEADER.test(out[j])) { out[j] = redactHeaderValue(out[j]); handled.add(j); k += 1; }
      } else if (CURL_FAMILY.has(program) && arg === '-b') {
        const j = valueAt();
        if (j !== null) { out[j] = redactCookieValue(out[j]); handled.add(j); k += 1; }
      } else if (program === 'openssl' && OPENSSL_PASS_FLAGS.has(arg)) next(false, arg === '-kfile' ? (value) => value : exactOpensslPass);
      else if (program === 'gh' && secretContext && arg === '-b') next();
      else if (/^-[A-Za-z][A-Za-z0-9_-]{2,}$/.test(arg)) byName(arg.slice(1));
      continue;
    }
    // NAME=value arguments: a credential name, any value in a secrets command, env-store values.
    const assignment = ASSIGNMENT.exec(arg);
    if (assignment) {
      const [, name, value] = assignment;
      if (secretContext) {
        // In a secrets command every value is a secret: withheld whole, and truncated if it held more fields.
        out[i] = /[&#]/.test(value) || holdsMoreThanCredential(value) ? withheld(state, arg, `${name}=${secretFor(value)}`) : `${name}=${secretFor(value)}`;
        handled.add(i);
      } else if (holdsSecret(name)) {
        const kind = nameClass(name, state);
        if (kind === 'ambiguous') out[i] = withheld(state, arg, credentialArgument(name, value));
        else if (kind === 'credential') out[i] = credentialArgument(name, value);
        else out[i] = redactText(arg, state);
        handled.add(i);
      } else if (envStore) {
        out[i] = assignedValue(name, value, state);
        handled.add(i);
      }
      continue;
    }
    if (program === 'openssl' && /^(?:pass|env|file|fd):/.test(arg)) {
      out[i] = state.exact ? exactOpensslPass(arg) : arg.replace(/:(.*)$/s, (_m, rest: string) => `:${secretFor(rest)}`);
      handled.add(i);
      continue;
    }
    const position = positionOf.get(i) ?? -1;
    const previous = position > 0 ? out[positionals[position - 1]].toLowerCase() : '';
    const beforePrevious = position > 1 ? out[positionals[position - 2]].toLowerCase() : '';
    // aws configure set <name> <value>; npm|yarn|pnpm config set <name> <value>
    if ((program === 'aws' && subcommands[0] === 'configure' && previous === 'set')
      || (['npm', 'yarn', 'pnpm'].includes(program) && beforePrevious === 'config' && previous === 'set')) {
      byName(arg);
      continue;
    }
    // env stores: `netlify env:set NAME VALUE`, `railway variables set NAME VALUE`
    if (envStore && position > 0 && /^(?:env|config|variables?|vars?):(?:set|add|push|import|create|update|put)$|^(?:set|add|put|push|import|create|update)$/.test(previous)) {
      const j = valueAt();
      if (j !== null) {
        const kind = nameClass(arg, state);
        if (kind === 'credential') redactAt(j);
        else if (kind === 'ambiguous') redactAt(j, true);
        else { out[j] = dataMarker(out[j], false, state); handled.add(j); }
        k += 1;
      }
      continue;
    }
    // Known positional passwords.
    if ((/^(?:password|passwd)$/i.test(arg) && program !== 'gh')
      || (REDIS_FAMILY.has(program) && /^(?:auth|requirepass|masterauth)$/i.test(arg))
      || (program === 'vault' && subcommands[0] === 'login' && arg.toLowerCase() === 'login')) {
      next();
      continue;
    }
    if (program === 'rabbitmqctl' && ['add_user', 'change_password'].includes(subcommands[0] ?? '') && i === positionals[positionals.length - 1] && positionals.length >= 3) {
      redactAt(i);
      continue;
    }
    // In a secrets command (gh secret set NAME, doppler secrets set NAME VALUE ...),
    // the name stays; later positionals are values.
    if (secretContext) {
      const before = k > 0 ? out[args[k - 1]] : '';
      // The value of a known non-secret flag (`--repo org/app`, `-n staging`) is part of the action, kept as is.
      if (afterSecretWord >= 0 && secretCommandValueFlag(program, before)) continue;
      if (afterSecretWord >= 0) {
        afterSecretWord += 1;
        // After an unknown flag the word may be that flag's value, not the secret: withheld, and the action never binds.
        if (afterSecretWord > 2) redactAt(i, /^-/.test(before) && !before.includes('='));
      } else if (/secret/i.test(arg)) {
        afterSecretWord = 0;
      }
    }
    // htpasswd -b FILE USER PASSWORD: the last positional.
    if (htpasswdBatch && i === lastArg) redactAt(i);
  }
  return finish();
}

function quoteWord(word: string): string {
  return /[\s'"\\|&;<>()$`*?]/.test(word) ? `'${word.replace(/'/g, `'\\''`)}'` : word;
}

const SIG_SPECIAL = '$`*?[{~';
const HEREDOC_OPEN = /(?<!<)<<(-?)[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/g;

/**
 * What quoting does to the characters the shell expands (`$`, backquote, `*`, `?`, `[`, `{`, `~`), in order: `A`
 * when the shell acts on it, `L` when it is literal (single quotes, a backslash, double quotes for all but `$` and
 * backquote, a quoted heredoc). The words the normalizer reads are unquoted, so `rm -rf '*'` and `rm -rf *`,
 * `'$HOME'` and `$HOME`, `<<'EOF'` and `<<EOF` read alike; this signature keeps them apart. `'*'`, `"*"` and `\*`
 * mean the same and sign the same.
 */
function quoteSignature(command: string): string {
  const parts: string[] = [];
  const lines = command.split('\n');
  const pending: { tag: string; quoted: boolean }[] = [];
  let quote = '';
  for (let n = 0; n < lines.length; n += 1) {
    if (pending.length && !quote) {
      const doc = pending.shift()!;
      for (; n < lines.length; n += 1) {
        const line = lines[n];
        if (line.replace(/^[ \t]+|[ \t]+$/g, '') === doc.tag) break;
        for (let i = 0; i < line.length; i += 1) {
          const c = line[i];
          if (!doc.quoted && c === '\\' && i + 1 < line.length && '$`\\'.includes(line[i + 1])) {
            if (SIG_SPECIAL.includes(line[i + 1])) parts.push(`L${line[i + 1]}`);
            i += 1;
          } else if (SIG_SPECIAL.includes(c)) parts.push(`${!doc.quoted && (c === '$' || c === '`') ? 'A' : 'L'}${c}`);
        }
      }
      parts.push('|');
      continue;
    }
    const line = lines[n];
    if (!quote) for (const match of line.matchAll(HEREDOC_OPEN)) pending.push({ tag: match[3], quoted: match[2] !== '' });
    for (let i = 0; i < line.length; i += 1) {
      const c = line[i];
      if (quote === "'") {
        if (c === "'") quote = '';
        else if (SIG_SPECIAL.includes(c)) parts.push(`L${c}`);
        continue;
      }
      if (c === '\\' && i + 1 < line.length) {
        const next = line[i + 1];
        if (SIG_SPECIAL.includes(next)) parts.push(`L${next}`);
        i += 1;
        continue;
      }
      if (quote === '"') {
        if (c === '"') quote = '';
        else if (SIG_SPECIAL.includes(c)) parts.push(`${c === '$' || c === '`' ? 'A' : 'L'}${c}`);
        continue;
      }
      if (c === "'" || c === '"') {
        quote = c;
        continue;
      }
      if (SIG_SPECIAL.includes(c)) parts.push(`A${c}`);
    }
    if (quote) parts.push('/');
  }
  return parts.join('');
}

/**
 * The program names a stage that feeds a password program may keep in `programs[]`: the seatbelt's compiled-in
 * KNOWN_COMMANDS and INERT_PROGRAMS (a copy: this module may not import the seatbelt, see test/seatbelt-vendor.test.js;
 * test/n5-redact-keyed.test.js fails when the tables gain a name this set lacks) and a few secret-store and
 * PowerShell feeders. Any other first word of such a stage may be the secret itself (`"pw" | smbpasswd -s`).
 */
const KNOWN_FEEDER_PROGRAMS: ReadonlySet<string> = new Set([
  '.', '[', '[[', 'ack', 'ag', 'alias', 'anaconda', 'apply_patch', 'applypatch', 'ash', 'awk', 'aws', 'az', 'b2sum',
  'base64', 'basename', 'bash', 'bat', 'bc', 'break', 'bsdtar', 'builtin', 'bun', 'bunx', 'busybox', 'bw', 'bzcat',
  'bzip2', 'cabal', 'caffeinate', 'cal', 'cargo', 'cat', 'cd', 'cdk', 'changeset', 'changesets', 'chgrp', 'chmod',
  'chown', 'chrt', 'cksum', 'claude', 'clear', 'cmd', 'cmp', 'colordiff', 'column', 'comm', 'command',
  'concurrently', 'conda', 'continue', 'convertto-securestring', 'corepack', 'cp', 'cpio', 'csh', 'curl', 'cut',
  'dart', 'dash', 'date', 'dc', 'dd', 'declare', 'deno', 'df', 'diff', 'diff3', 'dig', 'dirname', 'doas', 'docker',
  'dotnet', 'du', 'eb', 'echo', 'egrep', 'env', 'eslint', 'eval', 'exa', 'exec', 'exit', 'export', 'expr', 'eza',
  'false', 'fd', 'fgrep', 'file', 'find', 'firebase', 'fish', 'flit', 'flock', 'flutter', 'fly', 'flyctl', 'fmt',
  'fold', 'free', 'gawk', 'gcloud', 'gem', 'get-content', 'get-secret', 'getconf', 'getopts', 'gh', 'git', 'git-lfs',
  'gmake', 'gopass', 'goreleaser', 'gpg', 'gpg2', 'gradle', 'gradlew', 'grep', 'gsed', 'gtar', 'gunzip', 'gzip',
  'hash', 'hatch', 'head', 'helm', 'help', 'heroku', 'hexdump', 'history', 'host', 'hostname', 'htop', 'http',
  'https', 'id', 'ifconfig', 'install', 'invoke', 'ionice', 'ip', 'ipython', 'irb', 'jest', 'jobs', 'join', 'jq',
  'jsr', 'just', 'kill', 'ksh', 'kubectl', 'lein', 'lerna', 'less', 'let', 'ln', 'local', 'locale', 'logger',
  'lpass', 'ls', 'lsof', 'lua', 'mage', 'make', 'mamba', 'man', 'mapfile', 'marrow', 'marrow-install', 'maturin',
  'mawk', 'md5sum', 'mix', 'mkdir', 'mksh', 'mktemp', 'mocha', 'more', 'mv', 'mvn', 'mvnw', 'nawk', 'netlify',
  'netstat', 'nice', 'nl', 'node', 'nodejs', 'nohup', 'notify-send', 'np', 'npm', 'npm-run-all', 'npm-run-all2',
  'nproc', 'npx', 'nslookup', 'ntl', 'nuget', 'nx', 'od', 'op', 'opam', 'openssl', 'osascript', 'ovsx', 'parallel',
  'pass', 'paste', 'patch', 'pax', 'pbcopy', 'pbpaste', 'pdm', 'perl', 'pgrep', 'php', 'ping', 'pkexec', 'pnpm',
  'pod', 'podman', 'poetry', 'popd', 'powershell', 'prettier', 'print', 'printenv', 'printf', 'ps', 'pulumi',
  'pushd', 'pwd', 'pwgen', 'pwsh', 'python', 'python2', 'python3', 'railway', 'rake', 'rbash', 'read', 'read-host',
  'readarray', 'readlink', 'readonly', 'realpath', 'rebar3', 'release-it', 'retry', 'return', 'rev', 'rg', 'rimraf',
  'rm', 'rmdir', 'rsync', 'ruby', 'run-p', 'run-s', 'runas', 'say', 'sbt', 'script', 'secret-tool', 'security',
  'sed', 'semantic-release', 'seq', 'serverless', 'set', 'setsid', 'sh', 'sha1sum', 'sha256sum', 'sha512sum',
  'shasum', 'shift', 'shred', 'sleep', 'sls', 'sort', 'source', 'ss', 'ssh', 'ssh-add', 'ssh-keygen', 'ssh-keyscan',
  'sst', 'stack', 'stat', 'stdbuf', 'strings', 'stty', 'su', 'sudo', 'sync', 'tac', 'tail', 'tar', 'task', 'taskset',
  'tclsh', 'tcsh', 'tee', 'terraform', 'terragrunt', 'test', 'time', 'timeout', 'tofu', 'top', 'touch', 'toybox',
  'tput', 'tr', 'trap', 'tree', 'true', 'truncate', 'tsc', 'turbo', 'twine', 'type', 'typeset', 'ulimit', 'umask',
  'uname', 'unbuffer', 'uniq', 'unlink', 'unset', 'unzip', 'uptime', 'uv', 'vault', 'vercel', 'vitest', 'vsce',
  'wait', 'watch', 'wc', 'wget', 'whereis', 'which', 'whoami', 'wl-copy', 'wrangler', 'write-host', 'write-output',
  'xargs', 'xclip', 'xxd', 'xz', 'xzcat', 'yarn', 'yash', 'yes', 'yq', 'zcat', 'zip', 'zsh', 'zstd',
]);
/**
 * Program names the vendored classifier's policy table knows and the set above lacks (psql, mysql, crontab, iptables,
 * systemctl, ...): a name the classifier judges stays a name in `programs[]`, so withholding unknown words never drops one
 * (test/n5-full-scope.test.js fails when the table gains a name neither set has).
 */
const CLASSIFIER_PROGRAMS: ReadonlySet<string> = new Set([
  '7z', 'actionlint', 'ansible', 'ansible-playbook', 'astro', 'base32', 'biome', 'black', 'chpasswd', 'clang-format',
  'clang_format', 'clickhouse-client', 'cloc', 'code', 'cqlsh', 'createdb', 'crontab', 'dir', 'doctl', 'dropdb',
  'eksctl', 'emacs', 'enable', 'esbuild', 'fdisk', 'flake8', 'gatsby', 'go', 'gofmt', 'golangci-lint',
  'golangci_lint', 'hadolint', 'halt', 'husky', 'init', 'iptables', 'isort', 'killall', 'launchctl', 'll',
  'marrow-agentd', 'marrow-mcp', 'mkfs', 'mkfs.ext4', 'mkfs.xfs', 'mongo', 'mongosh', 'mosh', 'mount', 'mypy',
  'mysql', 'nano', 'nc', 'ncat', 'next', 'nft', 'nox', 'nuxi', 'nuxt', 'nvim', 'open', 'parcel', 'parted', 'passwd',
  'pg_dump', 'pg_restore', 'pip', 'pip3', 'pkill', 'pnpx', 'poweroff', 'psql', 'pylint', 'pytest', 'reboot',
  'redis-cli', 'remix', 'rollup', 'ruff', 'rustfmt', 'scp', 'service', 'sftp', 'shellcheck', 'shopt', 'shutdown',
  'socat', 'sqlite3', 'storybook', 'stripe', 'supabase', 'swapoff', 'systemctl', 'telnet', 'tokei', 'tox', 'tsup',
  'ufw', 'umount', 'unxz', 'useradd', 'userdel', 'usermod', 'vim', 'visudo', 'vite', 'webpack', 'webpack-cli',
  'wipefs', 'xdg-open', 'xh', 'yamllint',
]);
/** A lone word (no argument, no redirection) is a program only when it is one of the stdin producers; a lone password is a lone word. */
const LONE_FEEDER_PROGRAMS: ReadonlySet<string> = new Set(['cat', 'yes', 'pbpaste']);
/** Stands in `programs[]` for a withheld first word: constant, derived from nothing about the word. */
const WITHHELD_FEEDER = 'unlisted-feeder';

/** Stands in `programs[]` for a program word of a tool that does not run shell text, when it is not a known program. */
const UNLISTED_PROGRAM = 'unlisted-program';

/** Whether a program word names a known program (`git.exe`, `npm.cmd` and `wrangler.ps1` are the program they name). */
function isKnownProgram(program: string): boolean {
  const stem = programStem(program).replace(/\.(?:cmd|bat|com)$/, '');
  return KNOWN_FEEDER_PROGRAMS.has(stem) || CLASSIFIER_PROGRAMS.has(stem);
}

/**
 * Whether a word of a tool that does not run shell text may stay in `programs[]`: a known program, or one of the programs
 * that take credentials (the table `takesSecrets` reads, and the password program of the SEC1 cases). A name the seatbelt or
 * the classifier reasons about is never replaced by the marker; the feeder rule below stays on the narrower known set.
 */
function isListableProgram(program: string): boolean {
  if (isKnownProgram(program)) return true;
  const stem = programStem(program).replace(/\.(?:cmd|bat|com)$/, '');
  return SECRET_PROGRAMS.has(stem) || stem === 'smbpasswd';
}

/** Whether the program of a stage that feeds a password program is a program name rather than possibly a value. */
function feederNameKept(program: string, stage: string[]): boolean {
  if (!isKnownProgram(program)) return false;
  if (stage.length !== 1) return true;
  // Alone, only the exact lower-case name of a stdin producer: no path, no other case (`"Cat" | smbpasswd` is a value).
  return LONE_FEEDER_PROGRAMS.has(program) && stage[0] === program;
}

/** The service delete floor's programs (delete-floor DELETES): their targets are sent in `paths[]`, as `find … -delete`'s. */
const DELETE_PROGRAMS = new Set(['rm', 'rmdir', 'unlink', 'shred', 'srm', 'wipe', 'trash', 'trash-put', 'rimraf']);
const UNRESOLVED_PATH = '$unresolved'; // a target the hook cannot make literal (the floor holds it)
// cwds: the folders a relative target may be in ([]: unknown); paths: at most 64 distinct; overflow: a 65th distinct target was seen.
type DeleteTargets = { paths: string[]; names: string[]; cwds: string[]; overflow?: boolean };
const deleteName = (word: string) => basename(word).normalize('NFKC').toLowerCase();
const tryRead = <T>(read: () => T): T | null => { try { return read(); } catch { return null; } };
const homeFolder = () => { const home = tryRead(homedir); return home && home.startsWith('/') && home !== '/' ? posix.resolve(home) : null; };
const otherUser = (path: string) => path.replace(/^(\/(?:home|Users))\/[^/]+(?=\/|$)/, '$1/[user]');
/** A target's folders on this machine: lexical, joined to each possible cwd; one the hook cannot make literal is unresolved. */
function resolveTarget(word: string, cwds: string[]): string[] {
  const homeDir = homeFolder();
  if (/[$`{}]/.test(word) || /^~[^/]/.test(word) || /^[A-Za-z]:/.test(word) || (word.startsWith('~') && !homeDir)) return [UNRESOLVED_PATH];
  const path = word.startsWith('~') ? `${homeDir}${word.slice(1)}` : word;
  if (!path.startsWith('/') && (!cwds.length || posix.normalize(path).split('/')[0] === '..')) return [UNRESOLVED_PATH];
  return (path.startsWith('/') ? ['/'] : cwds).map((cwd) => posix.resolve(cwd, path)).map((resolved) => (/[*?[]/.test(posix.dirname(resolved))
    || (/[*?[]/.test(posix.basename(resolved)) && ['/', '/home', '/Users', homeDir].includes(posix.dirname(resolved))) ? UNRESOLVED_PATH : resolved));
}
/** A resolved target as sent: the home folder as /home/[user] (its parents as /home or /), another user's as [user]. */
function sentDeletePath(resolved: string): string {
  const homeDir = homeFolder();
  if (!homeDir || resolved === UNRESOLVED_PATH) return otherUser(resolved);
  if (resolved === homeDir || resolved.startsWith(`${homeDir}/`)) return `/home/[user]${resolved.slice(homeDir.length)}`;
  const up = homeDir.split('/').length - (resolved === '/' ? 1 : resolved.split('/').length);
  return homeDir.startsWith(resolved === '/' ? '/' : `${resolved}/`) ? posix.resolve('/home/[user]', '../'.repeat(up)) : otherUser(resolved);
}
/** Records the delete targets of one simple command (and a `cd`'s folder for the commands after it). */
function collectDeleteTargets(words: string[], into: DeleteTargets): void {
  const parsed = parseSegment(words);
  let at = parsed.index + (['busybox', 'toybox'].includes(deleteName(words[parsed.index] ?? '')) ? 1 : 0);
  // A wrapper option's value read as the program (`sudo -u x rm`): the delete program after the option values.
  for (let j = at; j < words.length && at > 0 && !DELETE_PROGRAMS.has(deleteName(words[at])); j += 1) {
    if (DELETE_PROGRAMS.has(deleteName(words[j]))) at = j; else if (!(WRAPPERS.has(basename(words[j])) || /^-|^\d+[smhd]?$/.test(words[j]) || ASSIGNMENT.test(words[j]) || /^-[^=]*$/.test(words[j - 1]))) break;
  }
  // fu:d599addb: `builtin cd` (also `builtin -- cd`) is cd: the builtin word only names the shell builtin that runs.
  while (at + 1 < words.length && deleteName(words[at] ?? '') === 'builtin') at += words[at + 1] === '--' && at + 2 < words.length ? 2 : 1;
  const name = deleteName(words[at] ?? '');
  const cwds = words.slice(0, at).some((word) => /^(?:-[CD]|--chdir(?:=|$))/.test(word)) ? [] : into.cwds;
  const operands = parsed.plain.filter((i) => i > at).map((i) => words[i]);
  if (name === 'cd' || name === 'pushd' || name === 'popd') {
    // A cd may fail or end in a subshell: a later relative target may be in any folder seen so far (at most 8).
    // `--` ends cd's options and is never the folder (fu:584baf6b): the folder is the first non-option word before it, else the
    // word after it (none: the home folder).
    const ended = operands.indexOf('--');
    const folder = name === 'cd'
      ? operands.slice(0, ended < 0 ? undefined : ended).find((word) => !/^-[LPe@]+$/.test(word)) ?? (ended < 0 ? undefined : operands[ended + 1]) ?? '~'
      : '-';
    const seen = folder === '-' ? [] : [...new Set([...into.cwds, ...resolveTarget(folder, into.cwds)])];
    into.cwds = into.cwds.length && seen.length <= 8 && !seen.includes(UNRESOLVED_PATH) ? seen : [];
  }
  const execs = name !== 'find' ? [] : operands.filter((word, k) => /^-(?:exec|execdir|ok|okdir)$/.test(operands[k - 1] ?? '') && DELETE_PROGRAMS.has(deleteName(word)));
  let targets: string[] = [];
  if (name === 'find' && (operands.includes('-delete') || execs.length)) {
    const first = operands.findIndex((word) => /^[(!]|^-(?![HLPD]$|O\d*$)/.test(word));
    targets = operands.slice(0, first < 0 ? undefined : first).filter((word) => !word.startsWith('-'));
    if (!targets.length) targets.push('.');
  } else if (DELETE_PROGRAMS.has(name)) {
    const ended = operands.indexOf('--');
    targets = operands.filter((word, k) => (ended >= 0 && k > ended) || (!(word.startsWith('-') && word !== '-') && (ended < 0 || k < ended)));
    if (words.slice(0, at).some((word) => basename(word) === 'xargs')) targets.push(UNRESOLVED_PATH);
  }
  // A lone word (no target) deletes nothing and may be a value fed to a password program: never named.
  if (targets.length) into.names.push(name === 'find' ? deleteName(execs[0] ?? 'find') : name);
  // fu:5ad84e67: duplicates are dropped BEFORE the 64-target cap, so repeats cannot use it up and hide a later target; a 65th
  // distinct target marks the list cut (the action is then truncated: held, never bound or reused).
  for (const target of targets) {
    for (const path of resolveTarget(target, cwds).map(sentDeletePath)) {
      if (into.paths.includes(path)) continue;
      if (into.paths.length >= 64) { into.overflow = true; return; }
      into.paths.push(path);
    }
  }
}

function normalizeInner(command: string, state: Exactness, depth: number): { text: string; programs: string[] } {
  if (command.length > MAX_COMMAND_CHARS) throw new NormalizationLimit();
  spend(state, 0);
  // Quoting of the characters the shell expands (kept apart from the unquoted words, see quoteSignature).
  const signature = quoteSignature(command);
  if (signature) state.sigs.push(`${depth}:${signature}`);
  // A lone CR (not before LF) is a word character to the shell; read as a line end here, so the action is
  // truncated and the exact pass keeps it (`main<CR>` is not `main`, `build<CR>dist` is not `build ; dist`).
  if (/\r(?!\n)/.test(command)) state.truncated = true; // exact: kept (crIsWord)
  const data: string[] = [];
  const lines = state.exact ? command.replace(/\r\n/g, '\n') : command.replace(/\r\n?/g, '\n');
  const tokens = tokenize(extractHeredocs(lines, data), state.exact);
  if (tokens.length > MAX_TOKENS) throw new NormalizationLimit();
  const segments: { words: string[]; op: string | null }[] = [];
  let current: string[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (!token.op) {
      current.push(token.value);
      continue;
    }
    if (token.value === '<<<') {
      // A here-string is the command's input.
      current.push('<<<');
      if (i + 1 < tokens.length && !tokens[i + 1].op) {
        data.push(tokens[i + 1].value);
        current.push(slotWord(data.length - 1));
        i += 1;
      }
      continue;
    }
    if (['>', '>>', '<', '<<'].includes(token.value)) {
      // A redirection (and a heredoc tag) belongs to the current command.
      current.push(token.value);
      continue;
    }
    segments.push({ words: current, op: token.value });
    current = [];
  }
  segments.push({ words: current, op: null });

  const words: string[] = [];
  const programs: string[] = [];
  // Whether anything later in each segment's pipeline takes secrets: one pass from the end.
  const piped = (k: number) => segments[k].op === '|' || segments[k].op === '|&';
  const sinkAfter: boolean[] = new Array(segments.length).fill(false);
  for (let k = segments.length - 2; k >= 0; k -= 1) {
    if (!piped(k)) continue;
    const next = segments[k + 1].words;
    sinkAfter[k] = (next.length > 0 && takesSecrets(next, parseSegment(next))) || sinkAfter[k + 1];
  }
  segments.forEach((segment, k) => {
    if (segment.words.length) {
      if (state.deletes) collectDeleteTargets(segment.words, state.deletes);
      const result = redactSegment(segment.words, {
        pipedOut: piped(k),
        downstreamTakes: sinkAfter[k],
        data,
        state,
        depth,
      });
      words.push(...result.words.map(quoteWord));
      let program = result.program;
      // The first word of a stage that feeds a password program may itself be the secret (PowerShell's
      // `"pw" | smbpasswd -s` idiom, which the redactor reads as a program name). It is named only when it is a
      // known program (and, when it stands alone, one of the stdin producers); any other word is withheld as a
      // fixed marker and the action is never bound. The word stays in the hashed text (keyed for a truncated
      // action), so two different feeders never share a key.
      if (program && sinkAfter[k] && !feederNameKept(program, segment.words)) {
        program = WITHHELD_FEEDER;
        state.truncated = true; // exact: n/a (programs are not exact material; the hashed text keeps the word)
      }
      const listed = !!program && /^[a-z0-9][a-z0-9._+-]{0,63}$/.test(program) && !looksLikeKey(program);
      // A tool that does not run shell text (ToolSearch's query, a prompt, a path, an unknown tool's `command`) is read
      // as shell words only for classification: its first word is a value, not a program, unless it names a known one.
      // Not marked truncated: the text hash is keyed, so binding stays safe (see keyTextHash).
      if (listed && state.freeText && program !== WITHHELD_FEEDER && !isListableProgram(program!)) program = UNLISTED_PROGRAM;
      if (listed && !programs.includes(program!)) programs.push(program!);
    }
    const op = segment.op;
    if (op && (op !== ';' || (words.length && words[words.length - 1] !== ';'))) words.push(op);
  });
  while (words.length && words[words.length - 1] === ';') words.pop();
  return { text: words.join(' '), programs: programs.slice(0, 16) };
}

/**
 * The normalized form of a shell command (see the module comment): hashed,
 * never sent. `truncated` is true when something that may change what the
 * command does had to be withheld. Exported for tests.
 */
export function normalizeShellCommand(command: string, deadline?: number, exact = false): { text: string; programs: string[]; truncated: boolean } {
  const state = newExactness(deadline, exact);
  try {
    const result = normalizeInner(command, state, 0);
    // The exact pass: the form exact_hmac keys (the words, the shell references and the quoting).
    if (exact) return { ...result, text: exactShellForm(result.text, command, state), truncated: state.truncated };
    return { ...result, truncated: state.truncated };
  } catch (error) {
    if (error instanceof NormalizationLimit) return { text: '', programs: [], truncated: true };
    throw error;
  }
}

function sortedValue(value: unknown, depth = 0): unknown {
  if (depth > 6 || !value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => sortedValue(item, depth + 1));
  return Object.fromEntries(Object.keys(value as Record<string, unknown>).sort()
    .map((key) => [key, sortedValue((value as Record<string, unknown>)[key], depth + 1)]));
}

/** A tool input with credentials and key-shaped values replaced; hashed, never sent. */
function redactedInput(value: unknown, state: Exactness, depth = 0): unknown {
  // Past the depth or entry bounds the exact pass stops; exact_hmac then keys the raw canonical input.
  if (depth > 6) {
    if (state.exact) throw new NormalizationLimit();
    state.truncated = true; // exact: raw (canonical input)
    return secretOfValue(value);
  }
  if (typeof value === 'string') return redactText(value, state);
  if (Array.isArray(value)) {
    if (value.length > 64 && state.exact) throw new NormalizationLimit();
    if (value.length > 64) state.truncated = true; // exact: raw (canonical input)
    return value.slice(0, 64).map((item) => redactedInput(item, state, depth + 1));
  }
  if (value && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length > 64 && state.exact) throw new NormalizationLimit();
    if (entries.length > 64) state.truncated = true; // exact: raw (canonical input)
    const out: Record<string, unknown> = {};
    for (const [key, item] of entries.slice(0, 64)) {
      const kind = nameClass(key, state);
      if (kind === 'credential' || kind === 'ambiguous') {
        // The exact pass keeps an ambiguous value, and looks inside an object or array under a credential
        // name (`credentials: {user, role, password}`): only a value itself is certain.
        if (kind === 'ambiguous') state.truncated = true; // exact: kept (below)
        out[key] = state.exact && (kind === 'ambiguous' || (item !== null && typeof item === 'object')) ? redactedInput(item, state, depth + 1) : secretOfValue(item);
      } else {
        out[key] = redactedInput(item, state, depth + 1);
      }
    }
    return out;
  }
  return value;
}

/**
 * The host's own shell text when trimming changed what bash runs, else null. The command is read trimmed, but a
 * lone CR, a vertical tab, a form feed or a non-ASCII space at either end is part of a word in bash (`main<CR>` is
 * another ref than `main`). ASCII spaces, tabs, newlines and CRLF line ends at the ends change nothing.
 */
function untrimmedShellText(event: ToolEvent, trimmed: string): string | null {
  const input = event.tool_input && typeof event.tool_input === 'object' && !Array.isArray(event.tool_input)
    ? event.tool_input as Record<string, unknown> : null;
  const host = shellCommandToolText(event as Parameters<typeof shellCommandToolText>[0])
    ?? (typeof event.tool_input === 'string' ? event.tool_input
    : typeof input?.command === 'string' && input.command.trim() ? input.command
    : typeof input?.cmd === 'string' && input.cmd.trim() ? input.cmd
    : typeof input?.CommandLine === 'string' && input.CommandLine.trim() ? input.CommandLine : null);
  if (host === null || host === trimmed) return null;
  const at = host.indexOf(trimmed);
  if (at < 0) return null;
  const edges = `${host.slice(0, at)}${host.slice(at + trimmed.length)}`.replace(/\r\n/g, '\n');
  return /[^ \t\n]/.test(edges) ? host : null;
}

/**
 * The command a shell tool runs. Codex may send an argument vector
 * (["bash", "-lc", "<command>"]): its command is the same text a string form
 * would carry, so both give the same normalized action.
 */
function shellCommand(event: ToolEvent): string {
  // A plain Monitor or PowerShell call: its one command or script text, read as Bash's command.
  const toolText = shellCommandToolText(event as Parameters<typeof shellCommandToolText>[0]);
  if (toolText !== null) return toolText.trim();
  const input = event.tool_input && typeof event.tool_input === 'object' && !Array.isArray(event.tool_input)
    ? event.tool_input as Record<string, unknown> : null;
  const argv = Array.isArray(input?.command) ? input!.command
    : Array.isArray(input?.cmd) ? input!.cmd
    : Array.isArray(input?.CommandLine) ? input!.CommandLine : null;
  // An argument vector runs without a shell: every word is literal, so any character the shell reads is quoted.
  if (argv && argv.every((item) => typeof item === 'string')) return argvCommandText(argv) ?? '';
  return hookToolCommand(event as Parameters<typeof hookToolCommand>[0]);
}

/**
 * An edit path as sent: the person's home directory as `~`, and another
 * user's home as `/home/[user]` (marked truncated, since it no longer names
 * one path), so no user name leaves the machine.
 */
function withoutUserName(path: string, state: Exactness): string {
  const home = homedir();
  if (home && home !== '/' && (path === home || path.startsWith(`${home}/`))) return `~${path.slice(home.length)}`;
  const other = /^(\/(?:home|Users))\/[^/]+(?=\/|$)/.exec(path);
  if (!other) return path;
  state.truncated = true; // exact: n/a (paths are not exact material; the whole input is)
  return `${other[1]}/[user]${path.slice(other[0].length)}`;
}

/**
 * An edit path with each known-format secret span (PATH_KEY_SPAN) replaced by `[secret]`: only the span, so the
 * extension, `.env.`, `backup-`, the directories and the Windows, `file://` and `~/` forms stay readable for the
 * service's path classifier. The caller marks the action truncated when a span was replaced or the path is longer than
 * the scan window (it never binds). Only the first 512 characters of a path are sent: a path longer than the window is
 * scanned on the window without its last run of token characters (a token that began there and was cut).
 */
function redactPathSpans(path: string): string {
  if (path.length <= PATH_SCAN_CHARS) return path.replace(PATH_KEY_SPAN, SECRET);
  return path.slice(0, PATH_SCAN_CHARS).replace(/[A-Za-z0-9_.-]+$/, '').replace(PATH_KEY_SPAN, SECRET);
}

// ---------------------------------------------------------------------------
// Deploy command text (the only command text ever sent)
// ---------------------------------------------------------------------------

/** A launcher that may stand directly before the tool: one word, or two. */
const DEPLOY_LAUNCHERS: ReadonlyArray<readonly string[]> = [['npx'], ['bunx']];
/** An environment value the service may read: lower-case letters, digits and dashes. */
const DEPLOY_ENV_VALUE = /^[a-z0-9-]{1,32}$/;

/**
 * The deploy tools whose non-production target can never fall back to
 * production, word for word (mirrors the service's allow-list exactly): the
 * tool and its subcommand, the one environment flag it must carry, and the
 * flags it may also carry once. Only SST: wrangler (`--env staging` deploys
 * production when that environment is missing), vercel, netlify (a draft
 * still runs the build and functions with production settings), serverless
 * and railway are not here.
 */
const DEPLOY_GRAMMARS: ReadonlyArray<{
  tools: readonly string[];
  subcommands: ReadonlyArray<readonly string[]>;
  envFlag: string | null;
  optionalFlags: readonly string[];
}> = [
  { tools: ['sst'], subcommands: [['deploy']], envFlag: '--stage', optionalFlags: ['--verbose'] },
];

/**
 * The command text, only when the whole command is one of the deploy
 * grammars word for word: a single clause of plain ASCII words separated by
 * spaces or tabs (no operator, newline, quote, escape, variable, substitution,
 * subshell or wrapper such as bash -c, eval or xargs), an optional single
 * launcher, the tool and subcommand, exactly one environment flag with a
 * value matching DEPLOY_ENV_VALUE (or none, where the grammar has none), and
 * no other word. Anything else sends no text, only the hash, so no free-text
 * word ever leaves the machine.
 */
export function deployCommandText(command: string): string | null {
  if (typeof command !== 'string' || command.length > 512) return null;
  const trimmed = command.replace(/^[ \t]+|[ \t]+$/g, '');
  if (!trimmed || !/^[A-Za-z0-9 \t._=/:@-]+$/.test(trimmed)) return null;
  let words = trimmed.split(/[ \t]+/);
  for (const launcher of DEPLOY_LAUNCHERS) {
    if (launcher.every((word, index) => words[index] === word)) {
      words = words.slice(launcher.length);
      break;
    }
  }
  const tool = words[0];
  const grammar = DEPLOY_GRAMMARS.find((entry) => entry.tools.includes(tool));
  if (!grammar) return null;
  const rest = words.slice(1);
  // The longest subcommand that matches.
  const subcommand = [...grammar.subcommands].sort((a, b) => b.length - a.length)
    .find((sub) => sub.every((word, index) => rest[index] === word));
  if (!subcommand) return null;
  const flags = rest.slice(subcommand.length);
  let value: string | null = null;
  let envFlags = 0;
  const seenOptional = new Set<string>();
  for (let k = 0; k < flags.length; k += 1) {
    const flag = flags[k];
    if (grammar.optionalFlags.includes(flag)) {
      if (seenOptional.has(flag)) return null;
      seenOptional.add(flag);
    } else if (grammar.envFlag !== null && flag === grammar.envFlag && k + 1 < flags.length) {
      envFlags += 1;
      value = flags[k + 1];
      k += 1;
    } else if (grammar.envFlag !== null && flag.startsWith(`${grammar.envFlag}=`)) {
      envFlags += 1;
      value = flag.slice(grammar.envFlag.length + 1);
    } else {
      return null;
    }
  }
  if (grammar.envFlag === null ? envFlags !== 0 : envFlags !== 1 || value === null || !DEPLOY_ENV_VALUE.test(value)) return null;
  return normalizedWords(words, trimmed);
}

/** The two heads whose normalized text may be sent: a plain push and a plain pull request. */
const SOURCE_CONTROL_HEADS = ['git push ', 'gh pr create '];
/** Characters that chain, substitute, expand, redirect, escape, comment or assign: any one of them sends no text. */
const SOURCE_CONTROL_FORBIDDEN = ';&|`$()<>\\{}[]*?~!#=^';

/** 1 to 1024 characters, each printable ASCII (0x20-0x7E, so one byte each) and none of SOURCE_CONTROL_FORBIDDEN. */
function plainSourceControlBytes(text: string): boolean {
  if (text.length < 1 || text.length > 1024) return false;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code > 0x7e || SOURCE_CONTROL_FORBIDDEN.includes(text[i])) return false;
  }
  return true;
}

/**
 * The normalized text of a plain `git push` or `gh pr create`, for the source-control quiet of the learned pattern
 * engine, or null. Only for the host's Bash tool with one string command (no `cmd`, no argument vector, no Monitor or
 * PowerShell call, no cut input); the host's raw text and the normalized text are both printable ASCII without a
 * forbidden character (so no chain, quote trick, variable, glob or look-alike); normalizing replaced nothing (no secret
 * marker, not truncated, no quoting signature) and found one program, git or gh; and the text starts with one of the
 * two heads. The hook's own class (`review on github`) is checked by the one caller that sends the text.
 */
export function sourceControlCommandText(
  event: { tool_name?: unknown; tool_input?: unknown },
  text: string,
  state: { truncated: boolean; sigs: readonly string[] },
  programs: readonly string[],
): string | null {
  const input = event.tool_input && typeof event.tool_input === 'object' && !Array.isArray(event.tool_input) ? event.tool_input as Record<string, unknown> : null;
  if (event.tool_name !== 'Bash' || input === null || typeof input.command !== 'string' || 'cmd' in input || 'CommandLine' in input) return null;
  if ((event as { input_truncated?: unknown }).input_truncated !== undefined) return null;
  if (shellCommandToolText(event as Parameters<typeof shellCommandToolText>[0]) !== null) return null;
  if (!plainSourceControlBytes(input.command) || !plainSourceControlBytes(text)) return null;
  if (state.truncated || state.sigs.length > 0) return null;
  const head = SOURCE_CONTROL_HEADS.find((words) => text.startsWith(words));
  return head !== undefined && programs.length === 1 && programs[0] === head.split(' ')[0] ? text : null;
}

/** The words as the normalized form writes them (single spaces), launcher included. */
function normalizedWords(_toolWords: string[], trimmed: string): string {
  return trimmed.split(/[ \t]+/).join(' ');
}

/** What `input_sha256` hashes (null: no input). Sets `truncated` when a credential was replaced. */
function inputPreimage(input: unknown, state: Exactness): string | null {
  if (input === undefined || input === null) return null;
  const text = JSON.stringify(sortedValue(redactedInput(input, state)));
  if (hasSecretMarker(text)) state.truncated = true; // exact: n/a (pass 1 only; exactMaterial is the exact form)
  return `${HASH_VERSION}\ninput\n${text}`;
}

function inputHash(input: unknown, state: Exactness): { input_sha256: string } | Record<string, never> {
  const preimage = inputPreimage(input, state);
  return preimage === null ? {} : { input_sha256: sha256(preimage) };
}

/** Whether every run option of a Monitor or PowerShell call is a number or a boolean (none: yes). */
function runOptionsScalar(event: ToolEvent): boolean {
  const options = shellCommandToolRunOptions(event as Parameters<typeof shellCommandToolRunOptions>[0]);
  return options === null || Object.values(options).every((value) => typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value)));
}

/**
 * The run options of a Monitor or PowerShell call (timeout, timeout_ms, run_in_background) as key material:
 * the hash of their canonical JSON with credentials replaced, as any tool input is hashed (so a replaced
 * credential marks the action truncated here too), or null when the call sets none (and for any other tool).
 * They decide how long and where the command runs, so an approval of one set is not an approval of another;
 * `description` is not key material.
 */
function runOptionsKey(event: ToolEvent, state: Exactness): string | null {
  const options = shellCommandToolRunOptions(event as Parameters<typeof shellCommandToolRunOptions>[0]);
  if (options === null) return null;
  return (inputHash(options, state) as { input_sha256: string }).input_sha256;
}

/** runOptionsKey as a standalone identity (no deadline), for the exact target of a call (hook-contract exactHookTarget). */
export function shellToolRunOptionsKey(event: ToolEvent): string | null {
  return runOptionsKey(event, newExactness(Number.POSITIVE_INFINITY));
}

/** The exact form of the run options (only certain credentials replaced), for the exact material of a truncated action. */
function exactRunOptions(event: ToolEvent, state: Exactness): string | null {
  const options = shellCommandToolRunOptions(event as Parameters<typeof shellCommandToolRunOptions>[0]);
  return options === null ? null : JSON.stringify(sortedValue(redactedInput(options, state)));
}

function withExactness(action: NormalizedHookAction, state: Exactness): NormalizedHookAction {
  return state.truncated ? { ...action, truncated: true } : action;
}

// ---------------------------------------------------------------------------
// Exact material for a truncated action (exact_hmac; M2)
// ---------------------------------------------------------------------------

/** The version tag is part of every MAC input: a value made under another version can never equal one made under this. */
const EXACT_DOMAIN = 'marrow-exact-action-v2';
const TEXT_KEY_LABEL = 'marrow-text-hmac-key-v2';
const TEXT_MAC_DOMAIN = 'marrow-text-hmac-v2';
const TARGET_MAC_DOMAIN = 'marrow-hook-target-v2';
/** Raw canonical input past this is never keyed: a nonce instead (it matches nothing). */
const MAX_RAW_EXACT_CHARS = 1_048_576;
const EXACT_SALT_NOTE = 'Marrow: neither the private device key nor the local approval state for exact action matching is usable on this machine, so a held action is asked again instead of resumed on retry. Owner: run the Marrow installer doctor command in a terminal.';

/** Canonical JSON (keys sorted at every depth), or null past 1 MB, past 64 levels, or when it cannot be serialized. */
function canonicalJson(value: unknown): string | null {
  const parts: string[] = [];
  let size = 0;
  const push = (text: string): void => {
    size += text.length;
    if (size > MAX_RAW_EXACT_CHARS) throw new NormalizationLimit();
    parts.push(text);
  };
  const walk = (item: unknown, depth: number): void => {
    if (depth > 64) throw new NormalizationLimit();
    if (Array.isArray(item)) {
      if (item.length > MAX_RAW_EXACT_CHARS / 2) throw new NormalizationLimit();
      push('[');
      item.forEach((entry, index) => { if (index) push(','); walk(entry, depth + 1); });
      push(']');
    } else if (item !== null && typeof item === 'object') {
      const keys = Object.keys(item as Record<string, unknown>);
      if (keys.length > MAX_RAW_EXACT_CHARS / 4) throw new NormalizationLimit();
      push('{');
      keys.sort().forEach((key, index) => {
        if (index) push(',');
        push(`${JSON.stringify(key)}:`);
        walk((item as Record<string, unknown>)[key], depth + 1);
      });
      push('}');
    } else {
      push(JSON.stringify(item) ?? 'null');
    }
  };
  try {
    walk(value, 0);
    return parts.join('');
  } catch {
    return null;
  }
}

/**
 * Every shell reference in a command, in order: `$NAME`, `${...}`, `$(...)` (balanced) and backquoted text,
 * quotes ignored (so a quoted literal `$` counts as well: stricter). A reference is never a credential value
 * itself: `API_KEY=$READONLY_KEY` and `API_KEY=$ADMIN_KEY`, or `mysql -p"$(cat ro.pw)"` and `"$(cat admin.pw)"`,
 * name different credentials. The exact pass replaces a credential position whole, so the references are
 * added to the exact material; two commands that differ only in a literal credential still match.
 */
function shellReferences(command: string): string[] {
  const refs: string[] = [];
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    if (ch === '`') {
      const end = command.indexOf('`', i + 1);
      const stop = end < 0 ? command.length : end + 1;
      refs.push(command.slice(i, stop));
      i = stop - 1;
    } else if (ch === '$' && (command[i + 1] === '(' || command[i + 1] === '{')) {
      const open = command[i + 1];
      const close = open === '(' ? ')' : '}';
      let depth = 0;
      let j = i + 1;
      for (; j < command.length; j += 1) {
        if (command[j] === open) depth += 1;
        else if (command[j] === close) { depth -= 1; if (depth === 0) break; }
      }
      refs.push(command.slice(i, Math.min(j + 1, command.length)));
      i = Math.min(j, command.length);
    } else if (ch === '$') {
      const name = /^\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])/.exec(command.slice(i, i + 256));
      if (name) { refs.push(name[0]); i += name[0].length - 1; }
    }
  }
  return refs;
}

/** The exact form of a command: its words (only certain credentials replaced), its shell references and its quoting. */
function exactShellForm(text: string, command: string, state: Exactness): string {
  return `${text}\n${JSON.stringify(shellReferences(command))}\n${JSON.stringify(state.sigs)}`;
}

/** The raw shell text as material; a plain Monitor or PowerShell call also carries its run options (raw). */
function rawShellMaterial(event: ToolEvent, command: string): string | null {
  const options = shellCommandToolText(event as Parameters<typeof shellCommandToolText>[0]) === null
    ? null : shellCommandToolRunOptions(event as Parameters<typeof shellCommandToolRunOptions>[0]);
  if (options === null) return `raw-shell\n${command}`;
  const json = canonicalJson(options);
  return json === null ? null : `raw-shell+run\n${json}\n${command}`;
}

/** The raw input as material (a placeholder, or an exact pass that hit a limit): the command, or the canonical input. */
function rawExactMaterial(event: ToolEvent, kind: NormalizedHookAction['tool_kind']): string | null {
  if (kind === 'shell' && !hasShadowedShellFields(event as Parameters<typeof hasShadowedShellFields>[0])) {
    try {
      const trimmed = shellCommand(event);
      const command = untrimmedShellText(event, trimmed) ?? trimmed;
      return typeof command === 'string' && command.length <= MAX_RAW_EXACT_CHARS ? rawShellMaterial(event, command) : null;
    } catch {
      return null;
    }
  }
  const json = canonicalJson(event.tool_input ?? null);
  return json === null ? null : `raw-input\n${json}`;
}

/**
 * The exact material of an action: the same normalization with `exact` set (only a certain credential replaced,
 * every other value kept), or the raw input when that pass hits a limit. null: no material (a nonce instead).
 */
function exactMaterial(event: ToolEvent, kind: NormalizedHookAction['tool_kind'], deadline: number): string | null {
  const state = newExactness(deadline, true);
  // Over 1 MB of material: a nonce (asked again), as for raw material.
  const bounded = (material: string): string | null => (material.length <= MAX_RAW_EXACT_CHARS + 16 ? material : null);
  try {
    if (kind === 'shell' && !hasShadowedShellFields(event as Parameters<typeof hasShadowedShellFields>[0])) {
      const trimmed = shellCommand(event);
      const host = untrimmedShellText(event, trimmed);
      if (host !== null) {
        const raw = rawShellMaterial(event, host);
        return raw === null ? null : bounded(raw);
      }
      const { text } = normalizeInner(trimmed, state, 0);
      const runOptions = shellCommandToolText(event as Parameters<typeof shellCommandToolText>[0]) !== null
        ? exactRunOptions(event, newExactness(deadline, true)) : null;
      return bounded(`exact-shell${runOptions === null ? '' : `+run\n${runOptions}`}\n${exactShellForm(text, trimmed, state)}`);
    }
    const input = event.tool_input;
    const text = input === undefined || input === null ? 'null' : JSON.stringify(sortedValue(redactedInput(input, state)));
    return bounded(`exact-input\n${text}`);
  } catch (error) {
    return error instanceof NormalizationLimit ? rawExactMaterial(event, kind) : null;
  }
}

let saltNoted = false;

/**
 * The device salt (the same checks as the receipts store). Without one, the fallback key of the host-approval state
 * (nokeyFallbackKey: where a hold can be made, the same hashes stay stable, so an approved action is still reported and
 * committed). null, with one stderr line per process (no path, no value), only when neither key is usable.
 */
function exactSalt(): Buffer | null {
  let salt: Buffer | null = null;
  try {
    salt = (require('./seatbelt/record') as typeof import('./seatbelt/record')).deviceSalt();
  } catch {
    salt = null;
  }
  if (!salt) {
    try {
      salt = (require('./host-approval-state') as typeof import('./host-approval-state')).nokeyFallbackKey();
    } catch {
      salt = null;
    }
  }
  if (!salt && !saltNoted) {
    saltNoted = true;
    try { process.stderr.write(`${EXACT_SALT_NOTE}\n`); } catch { /* best effort */ }
  }
  return salt;
}

/**
 * exact_hmac: HMAC-SHA256(device salt, domain, kind, the host's full tool name, material), 128 bits. Without a
 * salt or material it is a fresh random nonce, which matches nothing: never unsalted, never the merged form.
 */
function exactHmac(salt: Buffer | null, kind: NormalizedHookAction['tool_kind'], toolName: string, material: string | null): string {
  if (!salt || salt.length < 16 || material === null) return randomBytes(16).toString('hex');
  return createHmac('sha256', salt).update(`${EXACT_DOMAIN}\n${kind}\n${JSON.stringify(toolName)}\n`).update(material).digest('hex').slice(0, 32);
}

/**
 * The hash of the text of an action (`command_sha256`, `input_sha256`; every action but a deploy sent in clear):
 * HMAC-SHA256 under a sub-key of the device salt, 64 hex (the plain hash had the same shape). The text may hold a
 * value the redactor did not recognise, so a plain hash of it could be brute-forced offline; the key never leaves
 * this machine. The kind and the host's tool
 * name are in the input, as for exact_hmac. Without a usable salt it is a random value that matches nothing (the
 * action is asked again): never the plain hash, never a fixed value.
 */
function keyTextHash(salt: Buffer | null, kind: NormalizedHookAction['tool_kind'], toolName: string, preimage: string): string {
  if (!salt || salt.length < 16) return randomBytes(32).toString('hex');
  const key = createHmac('sha256', salt).update(TEXT_KEY_LABEL).digest();
  return createHmac('sha256', key).update(`${TEXT_MAC_DOMAIN}\n${kind}\n${JSON.stringify(toolName)}\n`).update(preimage).digest('hex');
}

/**
 * The keyed hash of a hold's exact target (hook-contract exactHookTarget): the same sub-key as keyTextHash, its own
 * domain. null without a usable device key (the caller then makes a target nothing can match).
 */
export function keyedTargetHash(parts: unknown): string | null {
  const salt = exactSalt();
  if (!salt || salt.length < 16) return null;
  const key = createHmac('sha256', salt).update(TEXT_KEY_LABEL).digest();
  return createHmac('sha256', key).update(`${TARGET_MAC_DOMAIN}\n`).update(JSON.stringify(parts)).digest('hex');
}

/**
 * The normalized action of a hook event. `deadlineAt` bounds the time it may
 * take (default one second from now): past it, or past the size limits, the
 * action is a truncated placeholder (kind and tool name only), which the
 * service never binds, so the hook still answers within its host's budget.
 * An event whose input a host adapter cut or dropped (`input_truncated`) is
 * marked truncated as well.
 *
 * A truncated action also carries `tool_input.exact_hmac`: a keyed hash (the
 * device salt never leaves the machine) of the action with only certain
 * credentials replaced, so two actions that differ anywhere else never share a
 * correlation, hold or key, and a retry that differs only in a certain
 * credential (an OTP) still does. A placeholder keys the raw input (up to
 * 1 MB). Input a host adapter cut or dropped, input over 1 MB and a machine with neither a
 * device salt nor a usable host-approval state (exactSalt) give a random nonce: the action matches
 * nothing (it is asked again). `salt` is a test seam (undefined: the device salt).
 * A plain push or pull request (sourceControlCommandText) keeps the plain hash at every call site; only a caller that
 * passes `sendCommandText` (the hook's runtime call, for a review on GitHub) also gets its text as `command`.
 * `MARROW_HOOK_COMMAND_TEXT=off` in the hook's environment gives the keyed hash and no text, as before, and so does
 * `claudeCodeBash: false` (the hook's runtime call for any host event other than a raw Claude Code Bash call).
 */
export function normalizedHookAction(event: ToolEvent, options: { deadlineAt?: number; salt?: Buffer | null; sendCommandText?: boolean; claudeCodeBash?: boolean; hostTextHashOnly?: boolean } = {}): NormalizedHookAction {
  const deadline = options.deadlineAt ?? Date.now() + DEFAULT_NORMALIZE_MS;
  const state = newExactness(deadline);
  const toolName = normalizeHookToolName(event.tool_name) || 'tool';
  // The host's own tool name, exactly as sent (stable across retries); the policy name decides the kind.
  // Not trimmed, so `X ` and `X` get different actions; a name past 128 characters is never bound.
  const rawToolName = typeof event.tool_name === 'string' && event.tool_name ? event.tool_name : toolName;
  const hostToolName = rawToolName.slice(0, 128);
  if (rawToolName.length > 128) state.truncated = true; // exact: kept (the full name is in exact_hmac)
  // Claude Code built-ins first hooked in 3.9.105 that are not plain shell calls (a native git
  // equivalent, Skill, a call whose words are not actions, an irregular Monitor or PowerShell call)
  // are keyed by their whole input, never by one field of it.
  const kind: NormalizedHookAction['tool_kind'] = isMcpHookTool(event.tool_name) || /^MCP:/i.test(hostToolName) ? 'mcp'
    : isWholeInputNativeTool(event as Parameters<typeof isWholeInputNativeTool>[0]) || isAntigravityCoordinationTool(event as Parameters<typeof isAntigravityCoordinationTool>[0]) ? 'other'
    : isShellGovernedTool(event as Parameters<typeof isShellGovernedTool>[0]) ? 'shell'
    : EDIT_TOOLS.test(toolName) ? 'edit'
    : 'other';
  const inputCut = (event as { input_truncated?: unknown }).input_truncated === true;
  if (inputCut) state.truncated = true; // exact: nonce (the cut or dropped input is all that is left)
  let action: NormalizedHookAction;
  let preimage: string | null = null;
  let hashField: BuiltAction['hashField'] = 'input_sha256';
  let plain = false;
  let cutPlain: boolean | undefined = false;
  let placeholder = false;
  try {
    // A caller that knows the call is not a verified native Bash/run_command call (claudeCodeBash false) gets the 3.9.111 action, and
    // so does, without that fact, a hook process run as any entrypoint but a Claude Code one (another host's or generic).
    // PostToolUse for a verified non-Claude native shell host (e.g. Antigravity run_command) passes hostTextHashOnly: true so it
    // computes the matching plain command_sha256 without ever sending command text.
    const entrypoint = String(process.argv[2] ?? '');
    const claudeCodeBash = options.claudeCodeBash ?? (options.hostTextHashOnly === true ? true : !(entrypoint.endsWith('hook') && !entrypoint.startsWith('claude-')));
    const commandText = process.env.MARROW_HOOK_COMMAND_TEXT === 'off' || !claudeCodeBash ? 'off'
      : options.sendCommandText === true && options.hostTextHashOnly !== true ? 'send' : 'hash';
    // CL-5 (3A): the host's own text of a verified raw Claude Code Bash or Antigravity run_command call, sent by the one caller
    // that verifies the raw event (the hook's runtime call), the plain hash alone at every other call site.
    const hostText = commandText === 'off' ? 'off'
      : options.hostTextHashOnly === true ? 'hash'
      : options.claudeCodeBash === true ? 'send'
      : /^claude-[a-z-]*hook$/.test(entrypoint) ? 'hash' : 'off';
    ({ action, preimage, hashField, plain, cutPlain } = normalizedOfKind(event, kind, hostToolName, state, commandText, hostText));
  } catch (error) {
    if (!(error instanceof NormalizationLimit)) throw error;
    action = { tool_kind: kind, tool_name: hostToolName, tool_input: {}, truncated: true };
    placeholder = true;
  }
  const cut = action.truncated === true;
  // Nothing to key: the deploy text sent in clear (plain hash, see BuiltAction), or an action with no text hash.
  if (!cut && (plain || preimage === null)) return action;
  const material = !cut || inputCut ? null : placeholder ? rawExactMaterial(event, kind) : exactMaterial(event, kind, deadline);
  const salt = options.salt !== undefined ? options.salt : cut && material === null && preimage === null ? null : exactSalt();
  // EVERY text hash is keyed, bound or not: the text of any tool field may hold a value the redactor did not see
  // (a prompt, a message, a plan, a query, a filter, an id, an unknown tool's `command`), and a plain hash of it could be
  // guessed offline. The key is per install and stable, so the same call on the same install still binds and resumes.
  if (cutPlain === true) {
    const tool_input = { ...action.tool_input, exact_hmac: exactHmac(salt, kind, rawToolName, material) };
    if (SENT_HOST_TEXT.has(action.tool_input)) SENT_HOST_TEXT.add(tool_input);
    return { ...action, tool_input } as NormalizedHookAction;
  }
  const keyed = preimage === null ? {} : { [hashField]: keyTextHash(salt, kind, rawToolName, preimage) };
  if (!cut) return { ...action, tool_input: { ...action.tool_input, ...keyed } } as NormalizedHookAction;
  return { ...action, tool_input: { ...action.tool_input, ...keyed, exact_hmac: exactHmac(salt, kind, rawToolName, material) } } as NormalizedHookAction;
}

/** A normalized action with the text its one hash field was computed over (see keyTextHash). */
type BuiltAction = {
  action: NormalizedHookAction;
  hashField: 'command_sha256' | 'input_sha256';
  preimage: string | null;
  /** The hash stays the plain hash: the text it covers is itself sent in clear (the deploy `command`). */
  plain: boolean;
  cutPlain?: boolean; // FX-1: a sent text whose body stays cut: exact_hmac added, the plain hash never re-keyed
};

/** An action whose tool input is hashed whole (mcp, edit, other). */
function inputAction(base: Omit<NormalizedHookAction, 'tool_input'>, input: unknown, state: Exactness): BuiltAction {
  const preimage = inputPreimage(input, state);
  const action = { ...base, tool_input: preimage === null ? {} : { input_sha256: sha256(preimage) } } as NormalizedHookAction;
  return { action: withExactness(action, state), hashField: 'input_sha256', preimage, plain: false };
}

/** The tool inputs whose `command` is the 3A text sent on the runtime call only (the hold strips it: withoutSentText). */
const SENT_HOST_TEXT = new WeakSet<object>();

/** The action without the 3A text the runtime call carries (hold, report): the same hash, no text. */
export function withoutSentText(action: NormalizedHookAction): NormalizedHookAction {
  if (!SENT_HOST_TEXT.has(action.tool_input)) return action;
  const { command: _text, ...input } = action.tool_input as Record<string, unknown>;
  return { ...action, tool_input: input } as NormalizedHookAction;
}

/**
 * CL-5 (3A): the host's command text T unchanged, only when ALL hold: a raw Bash call (one string `command`, no `cmd`, no cut
 * input); the normalization replaced or withheld nothing (not truncated, no secret marker); the shared redactor changes nothing;
 * no word looks like a key (hex words of at most 12, exactly 40 or 64 characters excepted); no word of 20 or more characters
 * that is not a path mixes lower case, upper case and digits; printable ASCII plus newline and tab; at most 8192 bytes. Any error: null.
 */
/**
 * CX-A3-JOINED (ruling R3): a word split on - _ . : = @ , ; ' " + (and on / ? & # when it holds ://) into 2 or more pieces,
 * one of them a hex run over 12 characters that is not exactly 40 or 64 long: a key shape hidden by one separator.
 */
function joinedHexWord(word: string): boolean {
  const pieces = word.split(word.includes('://') ? /[-_.:=@,;'"+/?&#]/ : /[-_.:=@,;'"+]/);
  return pieces.length > 1 && pieces.some((piece) => /^[0-9a-f]{13,}$/i.test(piece) && piece.length !== 40 && piece.length !== 64);
}

function eligibleHostText(event: ToolEvent, state: Exactness, visible = false): string | null {
  try {
    const input = event.tool_input && typeof event.tool_input === 'object' && !Array.isArray(event.tool_input) ? event.tool_input as Record<string, unknown> : null;
    if (event.tool_name !== 'Bash' || input === null || typeof input.command !== 'string' || 'cmd' in input || 'CommandLine' in input) return null;
    if ((event as { input_truncated?: unknown }).input_truncated !== undefined || (state.truncated && !visible)) return null; // a secret marker or withheld word
    const host = input.command;
    if (!host || host.length > 8192 || !/^[\x20-\x7e\n\t]+$/.test(host) || redactSensitiveText(host) !== host) return null;
    // R6 (F3): a letter or digit run of 20 or more, any case, is withheld; only exactly 40 or 64 lowercase hex (R3 BOUNDARY) stays.
    if ((host.match(/[A-Za-z0-9]{20,}/g) ?? []).some((run) => !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(run))) return null;
    // CX-A3-JOINED (R3, R2: EITHER word basis, whitespace or shell characters); a thrown error: null
    if (host.split(/\s+/).some(joinedHexWord) || host.split(/[\s`()[\]{}<>|!*$]+/).some(joinedHexWord)) return null;
    for (const word of host.split(/[\s=:,;@/?&'"`()[\]{}<>|!*$]+/)) {
      if (/^[0-9a-f]+$/i.test(word) && (word.length <= 12 || word.length === 40 || word.length === 64)) continue;
      if (looksLikeKey(word) || (/^[A-Za-z0-9]{20,}$/.test(word) && /[A-Za-z]/.test(word) && /[0-9]/.test(word))) return null; // and random-looking ids
    }
    return host.split(/\s+/).some((word) => word.length >= 20 && !word.includes('/') && /[a-z]/.test(word) && /[A-Z]/.test(word) && /[0-9]/.test(word)) ? null : host;
  } catch {
    return null;
  }
}

/** Paths as sent (an edit's targets, a shell delete's): at most 64, secret spans as `[secret]`, each cut at 512 characters. */
function sentPaths(targets: string[], state: Exactness, named: (path: string) => string): string[] {
  if (targets.length > 64) state.truncated = true; // exact: n/a (paths are not exact material; the whole input is)
  return targets.slice(0, 64).map((path) => {
    // The paths go to the service's path classifier as they did before the key class: class-free (the class is in the hashes).
    const redacted = redactPathSpans(redactText(named(path), state)).replace(SECRET_MARKER_ALL, SECRET);
    if (redacted.length > 512 || redacted.includes(SECRET) || path.length > PATH_SCAN_CHARS) state.truncated = true; // exact: n/a (as above)
    return redacted.slice(0, 512);
  });
}

function normalizedOfKind(event: ToolEvent, kind: NormalizedHookAction['tool_kind'], hostToolName: string, state: Exactness, commandText: 'off' | 'hash' | 'send', hostText: 'off' | 'hash' | 'send' = 'off'): BuiltAction {
  if (kind === 'mcp') {
    return inputAction({ tool_kind: 'mcp', tool_name: hostToolName }, event.tool_input, state);
  }
  if (kind === 'shell') {
    const raw = shellCommand(event);
    if (untrimmedShellText(event, raw) !== null) state.truncated = true; // exact: raw (the host's untrimmed text)
    if (hasShadowedShellFields(event as Parameters<typeof hasShadowedShellFields>[0])) state.truncated = true; // exact: raw (anti-shadowing: multi-key shell payload keys full redacted input)
    state.freeText = !isShellTextTool(event as Parameters<typeof isShellTextTool>[0]);
    // FX-1: any credential word anywhere in the text (letters only, any case, quotes and other characters removed) keeps every id withheld.
    state.idOk = raw.length <= MAX_COMMAND_CHARS && !ID_CREDENTIAL_WORD.test(raw.toLowerCase().replace(/[^a-z\s]/g, ''));
    // Delete targets (pass 1, shell text tools) go out as edit paths do (one redacted whole: unresolved); the delete floor reads them.
    const deletes: DeleteTargets = { paths: [], names: [], cwds: [tryRead(() => process.cwd()) ?? ''].filter((cwd) => cwd.startsWith('/')) };
    if (!state.freeText) state.deletes = deletes;
    const { text, programs } = normalizeInner(raw, state, 0);
    delete state.deletes;
    // A secret was replaced: the action is never bound or reused (it asks each time).
    const marked = hasSecretMarker(text);
    const visible = state.cutVisible === true && !state.truncated && !marked; // FX-1: cut for that alone
    if (marked || state.cutVisible) state.truncated = true; // exact: n/a (pass 1 only; the exact pass decides each value)
    // The command text itself only for a deploy the service can judge word for word (see deployCommandText).
    // Judged on the host's exact text (a trimmed non-ASCII space must not slip through).
    const input = event.tool_input && typeof event.tool_input === 'object' && !Array.isArray(event.tool_input) ? event.tool_input as Record<string, unknown> : null;
    const exact = typeof input?.command === 'string' && input.command.trim() ? input.command
      : typeof input?.cmd === 'string' && input.cmd.trim() ? input.cmd
      : typeof input?.CommandLine === 'string' && input.CommandLine.trim() ? input.CommandLine : raw;
    const deployText = state.truncated ? null : deployCommandText(exact);
    // A Monitor or PowerShell command carries its host tool name, so it never shares a hash with the
    // same Bash command (or another tool's): the line after the version is `shell` only for every
    // other shell call, whose hash is unchanged.
    // Its run options (timeout, timeout_ms, run_in_background), when it sets any, are in the hash too: a
    // different line after `shell-tool+run`, so no command text can stand for them.
    const plainShellTool = shellCommandToolText(event as Parameters<typeof shellCommandToolText>[0]) !== null;
    const runOptions = plainShellTool ? runOptionsKey(event, state) : null;
    const domain = !plainShellTool ? 'shell'
      : runOptions === null ? `shell-tool\n${JSON.stringify(hostToolName)}`
      : `shell-tool+run\n${JSON.stringify(hostToolName)}\n${runOptions}`;
    // An exact action also hashes its quoting (never for a truncated one: a secret's characters stay out of it).
    const preimage = `${HASH_VERSION}\n${domain}\n${state.truncated || !state.sigs.length ? text : `${text}\n${JSON.stringify(state.sigs)}`}`;
    // A plain push or pull request: the plain hash wherever it is computed; the text only for a caller that sends it.
    const sourceControlText = commandText === 'off' ? null : sourceControlCommandText(event, text, state, programs);
    if (deletes.overflow) state.truncated = true; // exact: n/a (paths are not exact material; the whole input is)
    const paths = sentPaths([...new Set(deletes.paths)], state, (path) => path).map((path) => (path.startsWith('/') ? path : UNRESOLVED_PATH));
    // PR 62: the delete programs and targets go out on every shell body, the 3A plain-hash one included (the delete floor reads them).
    const allPrograms = [...programs, ...new Set(deletes.names.filter((name) => !programs.includes(name)))];
    // 3A: a deploy, push or pull request whose host text is its grammar text word for word keeps the 3.9.113 body; any other eligible text
    // gets the plain hash of the host text everywhere, and the text itself on the runtime call only.
    const kept = exact === text && (deployText === text || (sourceControlText !== null && sourceControlText === text));
    const host = hostText === 'off' || plainShellTool || kept ? null : eligibleHostText(event, state, visible);
    if (host !== null) {
      const tool_input = { command_sha256: sha256(`${HASH_VERSION}\nshell\n${host}`), ...(hostText === 'send' ? { command: host } : {}) };
      if (hostText === 'send') SENT_HOST_TEXT.add(tool_input);
      return { action: { tool_kind: 'shell', tool_name: hostToolName, programs: allPrograms, ...(paths.length ? { paths } : {}), tool_input, ...(visible ? { truncated: true } : {}) }, hashField: 'command_sha256', preimage, plain: true, cutPlain: visible };
    }
    return {
      action: withExactness({
        tool_kind: 'shell',
        tool_name: hostToolName,
        programs: allPrograms,
        ...(paths.length ? { paths } : {}),
        tool_input: {
          command_sha256: sha256(preimage),
          ...(deployText !== null && deployText === text ? { command: deployText } : {}),
          ...(sourceControlText !== null && commandText === 'send' ? { command: sourceControlText } : {}),
        },
      }, state),
      hashField: 'command_sha256',
      preimage,
      // Only the grammar-bound deploy text and a plain push or pull request are sent in clear, so only their hash may
      // stay plain (the service binds them word for word). The run options in the preimage must be numbers or booleans:
      // any other value takes the keyed form.
      plain: (deployText !== null && deployText === text && !state.truncated && runOptionsScalar(event)) || sourceControlText !== null,
    };
  }
  if (kind === 'edit') {
    const paths = sentPaths(toolTargetPaths(event as Parameters<typeof toolTargetPaths>[0]), state, (path) => withoutUserName(path, state));
    return inputAction({ tool_kind: 'edit', tool_name: hostToolName, paths }, event.tool_input, state);
  }
  return inputAction({ tool_kind: 'other', tool_name: hostToolName }, event.tool_input, state);
}
