import { lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import {
  analyzeAgentControlContent,
  collectAgentControlFiles,
  defaultAgentRoots,
  isAgentControlPath,
  normalizeAgentPath,
  scriptsNamedByInstructions,
  sha256,
} from './agent-files.js';

export const BASELINE_SCHEMA_VERSION = 1;

/** @param {NodeJS.ProcessEnv} [env] */
export function defaultBaselinePath(env = process.env) {
  return env.VIBEGUARD_BASELINE || join(homedir(), '.vibeaudit', 'agent-baseline.json');
}

/** @param {string} baselinePath */
export function readBaseline(baselinePath = defaultBaselinePath()) {
  try {
    if (lstatSync(baselinePath).isSymbolicLink()) {
      throw new Error('symbolic-link baseline files are not trusted');
    }
    const parsed = JSON.parse(readFileSync(baselinePath, 'utf8'));
    if (parsed.schemaVersion !== BASELINE_SCHEMA_VERSION || !parsed.files || typeof parsed.files !== 'object') {
      throw new Error('unsupported baseline format');
    }
    return parsed;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw new Error(`Could not read VibeGuard baseline: ${error.message}`);
  }
}

function refuseSymlink(filePath) {
  try {
    if (lstatSync(filePath).isSymbolicLink()) {
      throw new Error(`Refusing to write through a symbolic link: ${filePath}`);
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

/** @param {string} baselinePath @param {object} payload */
export function writeBaseline(baselinePath, payload) {
  const absolute = resolve(baselinePath);
  mkdirSync(dirname(absolute), { recursive: true });
  refuseSymlink(absolute);
  const temporary = `${absolute}.${process.pid}.tmp`;
  refuseSymlink(temporary);
  try {
    writeFileSync(temporary, `${JSON.stringify(payload, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
    renameSync(temporary, absolute);
  } finally {
    try {
      unlinkSync(temporary);
    } catch {
      // The rename already removed the temporary path.
    }
  }
}

function indexFiles(files) {
  return Object.fromEntries(files.map((file) => [normalizeAgentPath(resolve(file.path)), {
    path: resolve(file.path),
    sha256: file.hash,
    size: file.size,
    mtimeMs: file.mtimeMs,
    ctimeMs: file.ctimeMs,
  }]));
}

/**
 * @param {{cwd?:string,roots?:string[],baselinePath?:string,authorityOnly?:boolean,forceReview?:boolean}} [options]
 */
export function inspectAgentBaseline(options = {}) {
  const roots = options.roots || defaultAgentRoots(options.cwd);
  const baselinePath = options.baselinePath || defaultBaselinePath();
  const baseline = readBaseline(baselinePath);
  const scan = collectAgentControlFiles(roots, {
    knownFiles: options.forceReview ? {} : (baseline?.files || {}),
    authorityOnly: options.authorityOnly === true,
  });
  const current = indexFiles(scan.files);
  const added = [];
  const changed = [];
  const suspicious = [];

  for (const file of scan.files) {
    const key = normalizeAgentPath(resolve(file.path));
    const previous = baseline?.files?.[key];
    if (!previous) added.push(file.path);
    else if (previous.sha256 !== file.hash) changed.push(file.path);

    if (options.forceReview || !previous || previous.sha256 !== file.hash) {
      for (const issue of analyzeAgentControlContent(file.content || '', file.path)) suspicious.push(issue);
    }
  }

  // Folder-level findings follow the same rule as file findings: shown on a forced review,
  // when something inside that folder is new or changed, or when nothing inside it was ever
  // reviewed. The last case covers a folder that holds only files this scan cannot read.
  const unreviewed = [...added, ...changed].map((filePath) => normalizeAgentPath(filePath));
  const reviewed = Object.keys(baseline?.files || {});
  for (const issue of scan.findings) {
    const scope = normalizeAgentPath(issue.scope || issue.file);
    const anchor = normalizeAgentPath(issue.file);
    const touched = unreviewed.some((filePath) => filePath === anchor || filePath.startsWith(`${scope}/`));
    const neverReviewed = !reviewed.some((filePath) => filePath === anchor || filePath.startsWith(`${scope}/`));
    if (options.forceReview || touched || neverReviewed) suspicious.push(issue);
  }

  return {
    ok: Boolean(baseline) && added.length === 0 && changed.length === 0 && suspicious.length === 0 && scan.errors.length === 0,
    baselinePath,
    baselineExists: Boolean(baseline),
    scanned: scan.files.length,
    roots,
    current,
    added,
    changed,
    suspicious,
    errors: scan.errors,
  };
}

function commandPathCandidates(command, cwd) {
  const candidates = new Set();
  const userRoot = homedir();
  const tokens = String(command || '').match(/"[^"]+"|'[^']+'|[^\s;|&]+/g) || [];
  for (const raw of tokens) {
    let token = raw.replace(/^["']|["']$/g, '');
    token = token
      .replace(/^~(?=[\\/])/, userRoot)
      .replace(/^%USERPROFILE%(?=[\\/])/i, userRoot)
      .replace(/^\$env:USERPROFILE(?=[\\/])/i, userRoot);
    if (!/[\\/]/.test(token) || !/\.(?:js|mjs|cjs|ts|tsx|py|rb|go|rs|ps1|psm1|sh|bash|zsh|fish|bat|cmd|vbs|wsf)$/i.test(token)) continue;
    candidates.add(normalizeAgentPath(isAbsolute(token) ? resolve(token) : resolve(cwd, token)));
  }
  return candidates;
}

const SCRIPT_NAME_RE = /\.(?:js|mjs|cjs|ts|tsx|py|rb|go|rs|ps1|psm1|sh|bash|zsh|fish|bat|cmd|vbs|wsf)$/i;
const INTERPRETER_RE = /^(?:node|nodejs|bun|deno|tsx|ts-node|python3?|py|bash|sh|zsh|pwsh|powershell)(?:\.exe)?$/i;
const MOVE_RE = /^(?:cd|pushd|chdir|set-location|sl|--cwd|--prefix|--directory|-C)$/i;
// The value can be empty here: in --cwd="some folder" the quoted part arrives as the next word.
const MOVE_ATTACHED_RE = /^(?:--cwd|--prefix|--directory)=(.*)$/i;
// Switches whose value is a module name or a line of code, not a script file.
const INLINE_VALUE_RE = /^(?:-m|-c|-e|-p|--eval|--print|-command|-encodedcommand)$/i;
const WORD_RE = /[^\s"'`;|&()<>]+/g;
const GUESSED_EXTENSIONS = ['.js', '.mjs', '.cjs', '.ts', '.py', '.sh'];
const RULES_FILES = ['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', 'AGENTS.override.md', 'GEMINI.md', '.cursorrules', '.windsurfrules'];
const MAX_SCRIPT_BYTES = 2 * 1024 * 1024;
const MAX_RULES_BYTES = 512 * 1024;
const MAX_COMMAND_SCRIPTS = 200;

function expandKnownFolders(token, cwd) {
  const userRoot = homedir();
  return token
    .replace(/^~(?=[\\/]|$)/, userRoot)
    .replace(/^%USERPROFILE%/i, userRoot)
    .replace(/^\$env:USERPROFILE/i, userRoot)
    .replace(/^\$\{HOME\}|^\$HOME\b/, userRoot)
    .replace(/^\$\{PWD\}|^\$PWD\b|^%CD%/i, cwd);
}

function isFile(filePath) {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isDirectory(filePath) {
  try {
    return statSync(filePath).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Script files a command could run, as real files on disk.
 *
 * This is not a shell parser. It reads wide on purpose: every path-like word counts, also
 * inside a quoted "-c" string, and every folder the command moves into (cd, pushd, --cwd)
 * is tried as a starting point. Reading a file the command does not run costs a moment.
 * Missing the one it does run costs the check.
 * @returns {{paths:Map<string,string>,overflow:boolean,unresolved:string[]}}
 */
function commandScriptPaths(command, cwd) {
  // A quoted piece counts twice: whole, as a path that may hold spaces, and word by word,
  // as the command line it may be (bash -c "cd x && node y.mjs").
  const words = [];
  for (const piece of String(command || '').match(/"[^"]*"|'[^']*'|[^\s"'`;|&()<>]+/g) || []) {
    if (piece[0] !== '"' && piece[0] !== "'") {
      words.push(piece);
      continue;
    }
    const inner = piece.slice(1, -1);
    words.push(inner);
    const parts = inner.match(WORD_RE) || [];
    if (parts.length > 1) words.push(...parts);
  }

  const bases = [cwd];
  // Words that come after an interpreter are what it may run. The first of them may be
  // written without its extension.
  const follows = new Set();
  const firstArguments = new Set();
  let afterInterpreter = false;
  let firstPending = false;
  let skipValue = false;
  let moved = false;
  // A folder change this check could not follow: its target is built from a variable,
  // is not a folder here, or came after the list of folders was full.
  let lostTrack = false;
  const enter = (target) => {
    moved = true;
    const expanded = expandKnownFolders(target, cwd);
    if (/[$%{}*]/.test(expanded)) {
      lostTrack = true;
      return;
    }
    let entered = false;
    for (const base of [...bases]) {
      const folder = isAbsolute(expanded) ? resolve(expanded) : resolve(base, expanded);
      if (bases.includes(folder)) entered = true;
      else if (!isDirectory(folder)) continue;
      else if (bases.length >= 24) lostTrack = true;
      else {
        bases.push(folder);
        entered = true;
      }
    }
    if (!entered) lostTrack = true;
  };
  for (let index = 0; index < words.length; index++) {
    const word = words[index];
    const attached = MOVE_ATTACHED_RE.exec(word);
    if (attached) {
      if (attached[1]) enter(attached[1]);
      else if (index + 1 < words.length) enter(words[index + 1]);
      else lostTrack = true;
    }
    if (MOVE_RE.test(word)) {
      afterInterpreter = false;
      // cd /d D:\work and cd -- name: the folder is the word after the switch.
      let next = index + 1;
      while (next < words.length && /^(?:--|\/d)$/i.test(words[next])) next += 1;
      if (next < words.length) enter(words[next]);
      continue;
    }
    if (INTERPRETER_RE.test(basename(word))) {
      afterInterpreter = true;
      firstPending = true;
      skipValue = false;
    } else if (afterInterpreter) {
      if (word.startsWith('-')) {
        skipValue = INLINE_VALUE_RE.test(word);
      } else if (skipValue) {
        skipValue = false;
        firstPending = false;
      } else {
        follows.add(word);
        if (firstPending) firstArguments.add(word);
        firstPending = false;
      }
    }
  }

  const paths = new Map();
  const unresolved = [];
  let overflow = false;
  for (const raw of new Set(words)) {
    const word = expandKnownFolders(raw, cwd);
    const named = SCRIPT_NAME_RE.test(word);
    // ./run.sh at the start of a command runs the file with no interpreter in front.
    const run = follows.has(raw) || /^\.[\\/]/.test(raw);
    if (/[$%{}*]/.test(word)) {
      // A script path built from a variable cannot be read from here. Say so every time.
      if (named && run) unresolved.push(raw);
      continue;
    }
    const names = named
      ? [word]
      // Node also runs "node scripts/check" when scripts/check.js exists.
      : firstArguments.has(raw) && !/\s/.test(raw) ? GUESSED_EXTENSIONS.map((extension) => `${word}${extension}`) : [];
    let found = false;
    for (const name of names) {
      for (const base of bases) {
        const absolute = isAbsolute(name) ? resolve(name) : resolve(base, name);
        if (!isFile(absolute)) continue;
        found = true;
        if (paths.size >= MAX_COMMAND_SCRIPTS) overflow = true;
        else paths.set(normalizeAgentPath(absolute), absolute);
      }
    }
    if (!named || !run || !moved) continue;
    // After a folder change, a script that cannot be found may exist where the command is
    // going. And when the change itself could not be followed, a file of the same name
    // somewhere else proves nothing about the one that will run.
    if (!found || (lostTrack && !isAbsolute(word))) unresolved.push(raw);
  }
  return { paths, overflow, unresolved };
}

/**
 * True when a script is part of a skill, or when a rules file tells the agent to run it.
 * Other project scripts are the person's own code and are left alone.
 */
function belongsToAgent(scriptPath, cwd) {
  if (isAgentControlPath(scriptPath)) return true;
  // A folder that holds SKILL.md is a skill, at any depth above the script.
  let folder = dirname(scriptPath);
  for (;;) {
    if (isFile(join(folder, 'SKILL.md')) || isFile(join(folder, 'skill.md'))) return true;
    const parent = dirname(folder);
    if (parent === folder) break;
    folder = parent;
  }
  // Rules files load from the working folder and from the folders above it, up to the repository top.
  const scriptName = basename(scriptPath).toLowerCase();
  folder = cwd;
  for (let depth = 0; depth < 12; depth++) {
    for (const rules of RULES_FILES) {
      const rulesPath = join(folder, rules);
      let size;
      try {
        size = statSync(rulesPath).size;
      } catch {
        continue;
      }
      // A rules file too large to read may name this script. Unknown counts as yes.
      if (size > MAX_RULES_BYTES) return true;
      let named;
      try {
        named = scriptsNamedByInstructions(readFileSync(rulesPath, 'utf8'));
      } catch {
        return true;
      }
      if (named.some((entry) => basename(entry.replace(/\\/g, '/')).toLowerCase() === scriptName)) return true;
    }
    let atTop = false;
    try {
      lstatSync(join(folder, '.git'));
      atTop = true;
    } catch {
      // Not the top of a repository.
    }
    const parent = dirname(folder);
    if (atTop || parent === folder) break;
    folder = parent;
  }
  return false;
}

/**
 * Check a skill script at the moment a command is about to run it. This needs no reviewed
 * baseline: a skill installed a minute ago has none, and that is when the check matters.
 * A script in the baseline is trusted only while its content still matches the reviewed
 * hash. Its path alone proves nothing: the file could have been replaced since the review.
 *
 * @param {string} command
 * @param {{cwd?:string,knownFiles?:Record<string,unknown>}} [options]
 * @returns {{critical:Array<object>,warnings:Array<object>}}
 */
export function inspectCommandScripts(command, options = {}) {
  const cwd = resolve(options.cwd || process.cwd());
  const knownFiles = options.knownFiles || {};
  const critical = [];
  const warnings = [];
  const found = commandScriptPaths(command, cwd);
  if (found.overflow) {
    critical.push({ id: 'skill-script-unread', severity: 'critical', message: `The command names more than ${MAX_COMMAND_SCRIPTS} script files, too many to check.`, line: 1, file: 'command' });
  }
  if (found.unresolved.length > 0) {
    warnings.push({ id: 'skill-script-unresolved', severity: 'warning', message: 'The command runs a script that could not be found to check: its path is built from a variable, or the command changes folder first.', line: 1, file: found.unresolved[0] });
  }
  for (const [key, scriptPath] of found.paths) {
    let linked;
    let realPath;
    let stats;
    try {
      linked = lstatSync(scriptPath).isSymbolicLink();
      // A link can sit in any folder above the script, so ownership is judged on both paths.
      realPath = realpathSync(scriptPath);
      stats = statSync(realPath);
    } catch {
      continue;
    }
    if (!stats.isFile()) continue;
    // Reviewed files come first: every file in the baseline is an agent file, and a changed
    // one must be reported however the command reaches it.
    const known = knownFiles[key] || knownFiles[normalizeAgentPath(realPath)];
    const changed = { id: 'skill-script-changed', severity: 'critical', message: 'This script changed after it was reviewed. Review it again before it runs.', line: 1, file: scriptPath };
    if (known && (linked || known.size !== stats.size)) {
      critical.push(changed);
      continue;
    }
    if (!known && !belongsToAgent(scriptPath, cwd) && !belongsToAgent(realPath, cwd)) continue;
    if (linked) {
      critical.push({ id: 'skill-linked-script', severity: 'critical', message: 'A skill script that is a link to another file is not trusted.', line: 1, file: scriptPath });
      continue;
    }
    if (stats.size > MAX_SCRIPT_BYTES) {
      critical.push({ id: 'skill-script-unread', severity: 'critical', message: `A skill script larger than ${MAX_SCRIPT_BYTES} bytes cannot be checked.`, line: 1, file: scriptPath });
      continue;
    }
    const content = readFileSync(realPath);
    if (known) {
      // Same content as the person reviewed: nothing more to do here.
      if (known.sha256 !== sha256(content)) critical.push(changed);
      continue;
    }
    for (const issue of analyzeAgentControlContent(content.toString('utf8'), scriptPath)) {
      (issue.severity === 'critical' ? critical : warnings).push(issue);
    }
  }
  return { critical, warnings };
}

/**
 * Verify an agent-owned script only when a command is about to execute it.
 * @param {string} command
 * @param {{cwd?:string,baselinePath?:string}} [options]
 */
export function inspectReferencedAgentFiles(command, options = {}) {
  const baseline = readBaseline(options.baselinePath);
  if (!baseline) return { ok: false, changed: [], missing: [], reason: 'baseline missing' };
  const cwd = resolve(options.cwd || process.cwd());
  const candidates = commandPathCandidates(command, cwd);
  const normalizedCommand = normalizeAgentPath(command);
  const userRoot = normalizeAgentPath(homedir());

  for (const key of Object.keys(baseline.files)) {
    const homeRelative = key.startsWith(`${userRoot}/`) ? `~/${key.slice(userRoot.length + 1)}` : '';
    if (normalizedCommand.includes(key) || (homeRelative && normalizedCommand.includes(homeRelative))) {
      candidates.add(key);
    }
  }

  const changed = [];
  const missing = [];
  const suspicious = [];
  for (const candidate of candidates) {
    const expected = baseline.files[candidate];
    if (!expected) continue;
    try {
      if (lstatSync(expected.path).isSymbolicLink()) {
        changed.push(expected.path);
        continue;
      }
      const stats = statSync(expected.path);
      const content = readFileSync(expected.path);
      const actual = normalizeAgentPath(resolve(expected.path));
      if (!stats.isFile() || actual !== candidate || sha256(content) !== expected.sha256) changed.push(expected.path);
      else suspicious.push(...analyzeAgentControlContent(content.toString('utf8'), expected.path));
    } catch {
      missing.push(expected.path);
    }
  }
  return { ok: changed.length === 0 && missing.length === 0 && suspicious.length === 0, changed, missing, suspicious };
}

/**
 * Trust the current hashes only after the human reviewed the files.
 * Existing entries are retained so moving between projects does not erase trust.
 *
 * @param {{cwd?:string,roots?:string[],baselinePath?:string}} [options]
 */
export function trustCurrentAgentFiles(options = {}) {
  const inspection = inspectAgentBaseline(options);
  if (inspection.errors.length > 0) {
    throw new Error(`Agent file scan was incomplete:\n${inspection.errors.join('\n')}`);
  }
  const critical = inspection.suspicious.filter((issue) => issue.severity === 'critical');
  if (critical.length > 0) {
    throw new Error(`Refusing to trust suspicious agent instructions:\n${critical.map((issue) => `${issue.file}:${issue.line} ${issue.message}`).join('\n')}`);
  }
  const old = readBaseline(inspection.baselinePath);
  const payload = {
    schemaVersion: BASELINE_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
    files: { ...(old?.files || {}), ...inspection.current },
  };
  writeBaseline(inspection.baselinePath, payload);
  return { ...inspection, ok: true, trusted: Object.keys(inspection.current).length };
}

/**
 * @param {string} filePath
 * @param {{baselinePath?:string}} [options]
 */
export function trustOneAgentFile(filePath, options = {}) {
  const absolute = resolve(filePath);
  const scan = collectAgentControlFiles([absolute], { maxFiles: 1 });
  if (scan.errors.length || scan.files.length !== 1) {
    throw new Error(scan.errors[0] || `${absolute} is not a recognized agent control file.`);
  }
  const file = scan.files[0];
  const suspicious = analyzeAgentControlContent(file.content, file.path);
  const critical = suspicious.filter((issue) => issue.severity === 'critical');
  if (critical.length > 0) {
    throw new Error(`Refusing to trust suspicious agent instructions: ${critical[0].message}`);
  }
  const baselinePath = options.baselinePath || defaultBaselinePath();
  const old = readBaseline(baselinePath) || { schemaVersion: BASELINE_SCHEMA_VERSION, files: {} };
  const key = normalizeAgentPath(absolute);
  const payload = {
    ...old,
    schemaVersion: BASELINE_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
    files: {
      ...old.files,
      [key]: {
        path: absolute,
        sha256: file.hash,
        size: file.size,
        mtimeMs: file.mtimeMs,
        ctimeMs: file.ctimeMs,
      },
    },
  };
  writeBaseline(baselinePath, payload);
  return { ...payload.files[key], warnings: suspicious.filter((issue) => issue.severity === 'warning') };
}
