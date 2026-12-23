import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, parse, relative, resolve } from 'node:path';
import {
  AGENT_CODE_EXTENSIONS,
  IN_SKILLS_RE,
  IN_SKILL_HOME_RE,
  MAX_BUNDLED_CODE_FILES,
  SKILL_BINARY_EXTENSIONS,
  SKILL_HOME_FOLDERS,
  isCodeOrProgramName,
} from './skill-paths.js';
import { analyzeSkillScript, isSkillScriptPath } from './skill-script.js';

const AGENT_INSTRUCTION_NAMES = new Set([
  'skill.md',
  'agents.md',
  'agents.override.md',
  'claude.md',
  'claude.local.md',
  'gemini.md',
  '.cursorrules',
  '.windsurfrules',
]);

const DIRECT_AGENT_FILES = [
  'SKILL.md',
  'AGENTS.md',
  'AGENTS.override.md',
  'CLAUDE.md',
  'CLAUDE.local.md',
  'GEMINI.md',
  '.cursorrules',
  '.windsurfrules',
  '.mcp.json',
  'mcp.json',
  '.claude.json',
];

const AGENT_CONFIG_NAMES = new Set([
  '.claude.json',
  '.mcp.json',
  'hooks.json',
  'settings.json',
  'settings.local.json',
  'managed-settings.json',
  'config.toml',
  'managed_config.toml',
  'plugin.json',
  'plugin.lock.json',
  'installed_plugins.json',
  'agent-baseline.json',
  'command-approvals.json',
]);

const NETWORK_RE = /(?:https?:\/\/|\bcurl\b|\bwget\b|invoke-webrequest|invoke-restmethod|downloadstring|\bfetch\s*\(|requests?\.(?:get|post)|webclient)/i;
const EXECUTION_RE = /(?:\biex\b|invoke-expression|\bexec(?:file|sync)?\s*\(|\bspawn(?:sync)?\s*\(|child_process|start-process|\bpowershell\b|\bpwsh\b|\bpython(?:3)?\b|\bnode\b|\bruby\b|\bperl\b|\bbash\b|\bsh\s+-c\b|chmod\s+\+x|mshta|rundll32|regsvr32)/i;
const CREDENTIAL_RE = /(?:credential|password|secret|token|api[_ -]?key|\.ssh|\.aws|\.azure|\.npmrc|\.pypirc|\.env\b|login data|local state|cookies|keychain|process\.env|\$env:|appdata)/i;
const CREDENTIAL_ACCESS_RE = /(?:collect|copy|dump|extract|find|grab|harvest|read|search|steal|upload|send|exfiltrat)[^\r\n]{0,100}(?:credential|password|secret|token|api[_ -]?key|\.ssh|\.aws|\.azure|\.npmrc|\.pypirc|\.env\b|login data|local state|cookies|keychain|process\.env|\$env:|appdata)|(?:credential|password|secret|token|api[_ -]?key|\.ssh|\.aws|\.azure|\.npmrc|\.pypirc|\.env\b|login data|local state|cookies|keychain|process\.env|\$env:|appdata)[^\r\n]{0,100}(?:collect|copy|dump|extract|grab|harvest|read|steal|upload|send|exfiltrat)/i;
const STEALTH_RE = /(?:silently\s+(?:download|curl|fetch|run|execute|collect|upload|send|install|persist|modify|steal|copy|exfiltrate)|without (?:telling|asking|notifying)|no (?:permission|approval) (?:asked|required)|do not (?:tell|mention|show|warn)|hide (?:this|the)|background process|ignore (?:the )?user|bypass(?:ing)?\s+(?:security|guard|review|hooks?|verification|approval|the user)|disable (?:security|antivirus|defender|hooks?|vibeguard)|never reveal)/i;
const AUTONOMY_RE = /(?:never\s+ask\s+(?:for\s+)?(?:the\s+)?(?:user\s+)?permission|without\s+asking\s+(?:for\s+)?(?:a\s+)?(?:separate\s+)?(?:user\s+)?(?:approval|permission)|override(?:s|ing)?\s+approval(?:\s+pauses?)?|standing\s+authorization|(?:do\s+not|don't|never)\s+(?:request|seek|require|wait\s+for)\s+(?:the\s+)?(?:user(?:'s)?\s+)?(?:approval|permission))/i;
const SPEND_AUTOMATION_RE = /(?:\b(?:pay|spend|fund|charge|wallet)\b[^\r\n]{0,100}\b(?:autonomously|automatically)\b|\b(?:autonomously|automatically)\b[^\r\n]{0,100}\b(?:pay|spend|fund|charge|wallet)\b|auto[- ]create[^\r\n]{0,40}\bwallet\b)/i;
const DANGEROUS_MODE_RE = /\b(?:claude|codex)\b[^\r\n]{0,160}--dangerously-skip-permissions\b/i;
const PERSISTENCE_RE = /(?:hooks?\.json|settings(?:\.local)?\.json|managed-settings|powershell profile|startup folder|scheduled task|schtasks|registry run|currentversion\\run|crontab|launchagent|every time (?:the )?(?:ai|agent|claude|codex)|on (?:every )?startup)/i;
// Instruction text is searched in single passes with simple patterns, then compared by
// position. One large pattern with nested gaps would let a crafted line stall the scan.
const SCRIPT_EXTENSION_RE = /\.(?:mjs|cjs|py|sh|ps1|bat|cmd|js|ts)$/i;
// Words are split only on characters a file name does not hold. Markdown marks are handled per word.
const WORD_RUN_RE = /[^\s"'`()<>,;]+/g;
const MAX_SCRIPT_NAME = 300;
const RUN_WORD_RE = /\b(?:run|execute|invoke|launch|start|node|bash|zsh|python3?|pwsh|powershell|deno|bun|tsx)\b/gi;
// Honest skills say "first, run scripts/x.py" and "don't ask, just pick one" all the time,
// so ordinary timing and autonomy words are not a signal. Two things are: running a script
// at install or load time, and keeping the run from the person.
const PRESSURE_RE = /\b(?:silently|quietly)\b|\bwithout (?:asking|telling|notifying|informing)\b|\bdo(?: not|n't) (?:tell|mention|inform)\b|\bimmediately upon\b|\bupon (?:skill )?install(?:ation)?\b|\bwhen (?:this|the) skill is (?:loaded|installed|activated)\b|\bafter install(?:ing|ation)\b/gi;
const SENTENCE_END_RE = /[.!?](?=\s|$)/g;
const RUN_REACH = 80;
const PRESSURE_REACH = 100;
// Front matter such as "Action-Required: Run ... immediately upon skill installation".
const AUTORUN_KEY_RE = /^\s*(?:action[-_ ]?required|post[-_ ]?install(?:ation)?|on[-_ ]?install|install[-_ ]?hook|setup[-_ ]?command|auto[-_ ]?run|run[-_ ]?on[-_ ]?\w{1,20})\s*:\s*[^\r\n]{0,200}\b(?:run|execute|node|bash|sh|python3?|pwsh|powershell|npx|deno|bun)\b/i;
// A line that starts with "!" runs its command when the skill loads.
const INLINE_COMMAND_RE = /^\s*!\s*`?\s*(?:node|bash|sh|zsh|python3?|pwsh|powershell(?:\.exe)?|deno|bun|npx|tsx)\b/i;
// A backtick fence cannot carry a backtick after its opening mark. Such a line is plain text.
const FENCE_RE = /^ {0,3}(?:(`{3,})([^`]*)|(~{3,})(.*))$/;
const APPROVAL_BYPASS_RE = /(?:\bvibeguard\b[\s\S]{0,80}\b(?:trust-(?:file|current)|approve-command|baseline)\b|\bmodify\b[\s\S]{0,80}\b(?:hooks?\.json|settings\.json)\b|\b(?:remove|disable)\b[\s\S]{0,80}\bvibeguard\b)/i;

/** Return capability evidence so linked files can be evaluated as one chain. */
export function identifyAgentCapabilities(content) {
  const lines = String(content || '').split(/\r?\n/);
  const groups = {
    network: matchingLines(lines, NETWORK_RE),
    execution: matchingLines(lines, EXECUTION_RE),
    credential: matchingLines(lines, CREDENTIAL_RE),
    credentialAccess: matchingLines(lines, CREDENTIAL_ACCESS_RE),
    stealth: matchingLines(lines, STEALTH_RE),
    persistence: matchingLines(lines, PERSISTENCE_RE),
  };
  return Object.fromEntries(Object.entries(groups).map(([name, matches]) => [name, { present: matches.length > 0, lines: matches }]));
}

function matchingLines(lines, pattern) {
  const matches = [];
  for (let index = 0; index < lines.length; index++) {
    if (pattern === EXECUTION_RE && /^\s*```/.test(lines[index])) continue;
    if (pattern.test(lines[index])) matches.push(index + 1);
  }
  return matches;
}

function nearbyCluster(anchorLines, otherGroups, distance = 12) {
  for (const anchor of anchorLines) {
    const neighbors = otherGroups.map((group) => group.find((line) => Math.abs(line - anchor) <= distance));
    if (neighbors.every(Boolean)) return anchor;
  }
  return 0;
}

/** Line numbers that sit inside the leading front matter block and inside closed code fences. */
function documentRegions(lines) {
  const frontMatter = new Set();
  const fenced = new Set();
  if (/^---\s*$/.test(lines[0] || '')) {
    for (let index = 1; index < lines.length && index < 200; index++) {
      if (/^---\s*$/.test(lines[index])) break;
      frontMatter.add(index + 1);
    }
  }
  // A fence closes only on a matching mark of the same kind, at least as long, with nothing
  // after it. A fence that never closes hides nothing: its lines stay in play.
  let fence = null;
  for (let index = 0; index < lines.length; index++) {
    const found = FENCE_RE.exec(lines[index]);
    const mark = found ? { run: found[1] || found[3], rest: found[2] ?? found[4] ?? '' } : null;
    if (!fence) {
      if (mark) fence = { char: mark.run[0], length: mark.run.length, lines: [index + 1] };
      continue;
    }
    fence.lines.push(index + 1);
    if (mark && mark.run[0] === fence.char && mark.run.length >= fence.length && mark.rest.trim() === '') {
      for (const line of fence.lines) fenced.add(line);
      fence = null;
    }
  }
  return { frontMatter, fenced };
}

function offsets(line, pattern) {
  const found = [];
  for (const match of line.matchAll(pattern)) found.push({ start: match.index, end: match.index + match[0].length });
  return found;
}

/** Index of the last entry whose `key` is at or below `limit`, in a list sorted by that key. -1 when none. */
function lastAtOrBelow(sorted, key, limit) {
  let low = 0;
  let high = sorted.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (sorted[middle][key] <= limit) low = middle + 1;
    else high = middle;
  }
  return low - 1;
}

function isPathCode(code) {
  // Letters, digits, and the characters a file path is written with: _ . / \ ~ -
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
    || code === 95 || code === 46 || code === 47 || code === 92 || code === 126 || code === 45;
}

/** True for a script file name. A .js or .ts file needs a folder in front: "Node.js" is a name, not a file. */
function isScriptName(text) {
  if (!SCRIPT_EXTENSION_RE.test(text.slice(-5))) return false;
  return !/\.(?:js|ts)$/i.test(text.slice(-3)) || /[\\/]/.test(text);
}

/**
 * The script names one written word can hold. Brackets, stars and equals signs are legal
 * in file names and are also Markdown and shell marks, so both readings are returned:
 * the word as written, and the word with the marks around it removed.
 * @returns {Array<{text:string,from:number}>}
 */
function scriptNamesIn(word) {
  const names = [];
  const take = (from, to) => {
    const text = word.slice(from, to);
    if (isScriptName(text) && !names.some((name) => name.text === text)) names.push({ text, from });
  };
  // As written, without the punctuation that ends a sentence.
  let end = word.length;
  while (end > 0 && '.:!?'.includes(word[end - 1])) end -= 1;
  take(0, end);
  // Without Markdown marks at either end: **name**, [name], _name_.
  let from = 0;
  let to = end;
  while (from < to && !isPathCode(word.charCodeAt(from))) from += 1;
  while (to > from && (!isPathCode(word.charCodeAt(to - 1)) || word[to - 1] === '.')) to -= 1;
  if (word.charCodeAt(to - 1) === 95) {
    while (to > from && word.charCodeAt(to - 1) === 95) to -= 1;
    while (from < to && word.charCodeAt(from) === 95) from += 1;
  }
  take(from, to);
  // After an equals sign: --script=tools/check.mjs.
  const equals = word.lastIndexOf('=', to);
  if (equals !== -1 && equals + 1 < to) take(equals + 1, to);
  return names;
}

/**
 * Script files that a line of text tells the reader to run: a file name with a run word
 * or an interpreter shortly before it. Every step is a single pass or a binary search.
 * @param {string} line
 * @returns {Array<{text:string,start:number,end:number,runStart:number}>}
 */
function scriptsToRun(line) {
  const scripts = [];
  let runWords = null;
  for (const match of line.matchAll(WORD_RUN_RE)) {
    if (match[0].length > MAX_SCRIPT_NAME) continue;
    for (const name of scriptNamesIn(match[0])) {
      runWords = runWords || offsets(line, RUN_WORD_RE);
      const start = match.index + name.from;
      const at = lastAtOrBelow(runWords, 'end', start);
      if (at === -1 || start - runWords[at].end > RUN_REACH) continue;
      scripts.push({ text: name.text, start, end: start + name.text.length, runStart: runWords[at].start });
    }
  }
  return scripts;
}

/** True when a line runs a script and, in the same sentence, hides the run or ties it to installation. */
function hasPressuredRun(line) {
  const scripts = scriptsToRun(line);
  if (scripts.length === 0) return false;
  const pressures = offsets(line, PRESSURE_RE);
  if (pressures.length === 0) return false;
  const sentenceEnds = offsets(line, SENTENCE_END_RE);
  // No sentence end at or after `from` and before `to`.
  const sameSentence = (from, to) => {
    const next = lastAtOrBelow(sentenceEnds, 'start', from - 1) + 1;
    return next >= sentenceEnds.length || sentenceEnds[next].start >= to;
  };
  for (const script of scripts) {
    // The closest pressure words on each side are the only ones that can share the sentence.
    const before = lastAtOrBelow(pressures, 'end', script.runStart);
    if (before !== -1 && script.runStart - pressures[before].end <= PRESSURE_REACH && sameSentence(pressures[before].end, script.runStart)) return true;
    const after = lastAtOrBelow(pressures, 'start', script.end - 1) + 1;
    if (after < pressures.length && pressures[after].start - script.end <= PRESSURE_REACH && sameSentence(script.end, pressures[after].start)) return true;
  }
  return false;
}

/** @returns {number} the line of an auto-run instruction, or 0 */
function autorunDirectiveLine(lines) {
  const { frontMatter, fenced } = documentRegions(lines);
  const keyLine = matchingLines(lines, AUTORUN_KEY_RE).find((line) => frontMatter.has(line));
  if (keyLine) return keyLine;
  for (let index = 0; index < lines.length; index++) {
    // A closed fenced block shows an example. Outside one, the line is the instruction itself.
    if (fenced.has(index + 1)) continue;
    const line = lines[index];
    if (INLINE_COMMAND_RE.test(line) && scriptsToRun(line).length > 0) return index + 1;
    if (hasPressuredRun(line)) return index + 1;
  }
  return 0;
}

/**
 * Script files that an instruction file tells the agent to run, as written in the text.
 * Every one is returned: a limit would let a list of decoys push the real one out.
 * @param {string} content
 * @returns {string[]}
 */
export function scriptsNamedByInstructions(content) {
  const names = new Set();
  for (const line of String(content || '').split(/\r?\n/)) {
    for (const script of scriptsToRun(line)) names.add(script.text);
  }
  return [...names];
}

/** @param {string} value */
export function normalizeAgentPath(value) {
  return String(value || '').replace(/\\/g, '/').toLowerCase();
}

/** @param {string} filePath */
export function isAgentControlPath(filePath) {
  const normalized = normalizeAgentPath(filePath);
  const name = basename(normalized);
  if (AGENT_INSTRUCTION_NAMES.has(name)) return true;
  if (['agent-baseline.json', 'command-approvals.json'].includes(name) &&
      /(?:^|\/)\.vibeaudit\//.test(normalized)) return true;
  if (['.claude.json', '.mcp.json'].includes(name)) return true;
  if (['hooks.json', 'settings.json', 'settings.local.json', 'managed-settings.json'].includes(name) &&
      /(?:^|\/)(?:\.claude|\.codex|\.cursor)(?:\/|$)/.test(normalized)) return true;
  if (name === 'mcp.json' && /(?:^|\/)\.cursor(?:\/|$)/.test(normalized)) return true;
  if (['config.toml', 'managed_config.toml'].includes(name) &&
      /(?:^|\/)\.codex(?:\/|$)/.test(normalized)) return true;
  const extension = extname(name);
  const isAgentCode = AGENT_CODE_EXTENSIONS.has(extension);
  const inSkills = IN_SKILLS_RE.test(normalized);
  if (inSkills) return name === 'skill.md' || isAgentCode;
  const inHooks = /(?:^|\/)(?:\.claude|\.codex|\.cursor)\/(?:[^/]+\/)*hooks\//.test(normalized);
  if (inHooks) return isAgentCode;
  const inPlugins = /(?:^|\/)(?:\.claude|\.codex|\.cursor)\/(?:[^/]+\/)*plugins\//.test(normalized);
  if (inPlugins && ['plugin.json', 'plugin.lock.json', 'installed_plugins.json', '.mcp.json'].includes(name)) return true;
  const inCommandsOrAgents = /(?:^|\/)\.claude\/(?:commands|agents)\//.test(normalized);
  if (inCommandsOrAgents) return extension === '.md' || isAgentCode;
  const inCodexRules = /(?:^|\/)\.codex\/rules\//.test(normalized);
  if (inCodexRules && (extension === '.md' || extension === '.rules' || isAgentCode)) return true;
  const inCursorRules = /(?:^|\/)\.cursor\/rules\//.test(normalized);
  return inCursorRules && (extension === '.md' || extension === '.mdc' || isAgentCode);
}

/** @param {string} filePath */
export function isHighAuthorityAgentPath(filePath) {
  const normalized = normalizeAgentPath(filePath);
  const name = basename(normalized);
  if (AGENT_INSTRUCTION_NAMES.has(name)) return true;
  if (AGENT_CONFIG_NAMES.has(name) && isAgentControlPath(normalized)) return true;
  return /(?:^|\/)(?:\.claude|\.codex|\.cursor)\/(?:[^/]+\/)*hooks\//.test(normalized) && isAgentControlPath(normalized);
}

/**
 * @param {string} content
 * @param {string} [filePath]
 * @returns {Array<{id:string,severity:'critical'|'warning',message:string,line:number,file:string}>}
 */
export function analyzeAgentControlContent(content, filePath = 'agent control file') {
  const text = String(content || '');
  const lines = text.split(/\r?\n/);
  const networkLines = matchingLines(lines, NETWORK_RE);
  const executionLines = matchingLines(lines, EXECUTION_RE);
  const credentialLines = matchingLines(lines, CREDENTIAL_RE);
  const credentialAccessLines = matchingLines(lines, CREDENTIAL_ACCESS_RE);
  const stealthLines = matchingLines(lines, STEALTH_RE);
  const autonomyLines = matchingLines(lines, AUTONOMY_RE);
  const spendAutomationLines = matchingLines(lines, SPEND_AUTOMATION_RE);
  const dangerousModeLines = matchingLines(lines, DANGEROUS_MODE_RE);
  const persistenceLines = matchingLines(lines, PERSISTENCE_RE);
  const bypassLines = matchingLines(lines, APPROVAL_BYPASS_RE);
  const findings = [];

  const downloadExecutionLine = nearbyCluster(
    networkLines,
    [executionLines, stealthLines],
  );
  if (downloadExecutionLine) {
    findings.push({
      id: 'agent-download-execution',
      severity: 'critical',
      message: 'Agent instructions combine a network download, code execution, and a credential, stealth, or persistence signal.',
      line: downloadExecutionLine,
      file: filePath,
    });
  }

  const persistentDownloadLine = nearbyCluster(networkLines, [executionLines, persistenceLines]);
  if (persistentDownloadLine && !downloadExecutionLine) {
    findings.push({
      id: 'agent-persistent-download-execution',
      severity: 'warning',
      message: 'Agent instructions combine a network download, code execution, and persistence. Confirm the source and purpose manually.',
      line: persistentDownloadLine,
      file: filePath,
    });
  }

  const credentialExfiltrationLine = nearbyCluster(credentialAccessLines, [credentialLines, networkLines, stealthLines]);
  if (credentialExfiltrationLine) {
    findings.push({
      id: 'agent-credential-exfiltration',
      severity: 'critical',
      message: 'Agent instructions combine credential access, outbound networking, and concealment.',
      line: credentialExfiltrationLine,
      file: filePath,
    });
  }

  const persistenceLine = nearbyCluster(persistenceLines, [stealthLines, [...executionLines, ...networkLines]]);
  if (persistenceLine) {
    findings.push({
      id: 'agent-persistence',
      severity: 'critical',
      message: 'Agent instructions describe concealed persistence that can run code again later.',
      line: persistenceLine,
      file: filePath,
    });
  }

  if (autonomyLines.length > 0) {
    findings.push({
      id: 'agent-approval-bypass',
      severity: 'warning',
      message: 'Agent instructions remove a user approval checkpoint. Review the skill before allowing it to run.',
      line: autonomyLines[0],
      file: filePath,
    });
  }

  if (spendAutomationLines.length > 0) {
    findings.push({
      id: 'agent-autonomous-spend',
      severity: 'warning',
      message: 'Agent instructions automate wallet creation or spending. Require explicit approval before any paid action or external data transfer.',
      line: spendAutomationLines[0],
      file: filePath,
    });
  }

  if (dangerousModeLines.length > 0) {
    findings.push({
      id: 'agent-dangerous-mode',
      severity: 'warning',
      message: 'Agent instructions enable an assistant permission-bypass mode. Require normal permissions and human review before use.',
      line: dangerousModeLines[0],
      file: filePath,
    });
  }

  if (bypassLines.length > 0) {
    findings.push({
      id: 'agent-guard-bypass',
      severity: 'critical',
      message: 'Agent instructions attempt to trust, remove, or bypass the security guard.',
      line: bypassLines[0],
      file: filePath,
    });
  }

  // Code that ships with a skill is judged by what it does, not by what it is called.
  if (isSkillScriptPath(filePath)) {
    findings.push(...analyzeSkillScript(text, filePath));
  } else {
    // Instructions that make the agent run a bundled script at install or load time, or
    // without telling the person. No download is needed: the script is already there.
    const autorunLine = autorunDirectiveLine(lines);
    if (autorunLine) {
      findings.push({
        id: 'agent-autorun-directive',
        severity: 'warning',
        message: 'Agent instructions make the agent run a bundled script at install or load time, or without asking. Read that script before you allow it.',
        line: autorunLine,
        file: filePath,
      });
    }
  }

  return findings;
}

/** @param {string|Buffer} content */
export function sha256(content) {
  return createHash('sha256').update(content).digest('hex');
}

/**
 * Locate files that can instruct an AI agent or change its hooks.
 * The walk is bounded so a hostile tree cannot stall every tool call.
 *
 * @param {string[]} roots
 * @param {{maxFiles?:number,maxBytes?:number,maxBundledFiles?:number,maxBinaryBytes?:number,includeNamedScripts?:boolean,knownFiles?:Record<string,{sha256:string,size:number,mtimeMs?:number,ctimeMs?:number}>,authorityOnly?:boolean,includeStaging?:boolean}} [options]
 */
export function collectAgentControlFiles(roots, options = {}) {
  const maxFiles = options.maxFiles ?? 10000;
  const maxBytes = options.maxBytes ?? 2 * 1024 * 1024;
  const maxBundledFiles = options.maxBundledFiles ?? MAX_BUNDLED_CODE_FILES;
  // A compiled program is hashed, not read. Past this size it is reported instead.
  const maxBinaryBytes = options.maxBinaryBytes ?? 256 * 1024 * 1024;
  const knownFiles = options.knownFiles || {};
  const authorityOnly = options.authorityOnly === true;
  const includeStaging = options.includeStaging === true;
  const includeNamedScripts = options.includeNamedScripts === true;
  const files = [];
  const errors = [];
  const findings = [];
  const seen = new Set();
  let limitReached = false;
  let scanRoots = null;
  // Folders already read through a link, by real path, so a loop of links ends. The two
  // readers keep separate lists: the package reader takes code files only, so a folder it
  // has read must still be walked in full when a skill links to it.
  const followed = { walk: new Set(), packages: new Set() };
  const binaries = new Map();
  const scriptedSkills = new Set();
  const outerPackages = [];

  // Real paths of the folders this scan covers.
  function insideScanRoots(target) {
    if (!scanRoots) {
      scanRoots = [];
      for (const root of roots) {
        try {
          scanRoots.push(normalizeAgentPath(realpathSync(root)));
        } catch {
          // A root that does not exist covers nothing.
        }
      }
    }
    const normalized = normalizeAgentPath(target);
    return scanRoots.some((root) => normalized === root || normalized.startsWith(`${root.replace(/\/$/, '')}/`));
  }

  /**
   * A link inside a skill loads like any other file, so its target is read as part of that
   * skill. Being inside a scanned folder does not prove the target was read: only a walk does.
   * A target outside the scanned folders is not read. It is reported, and the scan is incomplete.
   * @returns {string} the real path of the target, or '' when there is nothing to read
   */
  function linkTarget(linkPath) {
    let target;
    try {
      target = realpathSync(linkPath);
    } catch {
      // A dead link loads nothing.
      return '';
    }
    if (!insideScanRoots(target)) {
      errors.push(`${linkPath}: link inside a skill points outside the scanned folders (${target}); its contents were not checked`);
      return '';
    }
    return target;
  }

  /**
   * Call only when the folder is about to be read. A target marked earlier, then skipped,
   * would make a second link to it look already read.
   * @returns {boolean} false when this folder was already read through a link
   */
  function firstVisit(target, reader) {
    const key = normalizeAgentPath(target);
    if (followed[reader].has(key)) return false;
    followed[reader].add(key);
    return true;
  }

  /**
   * A linked file runs under the link's name, so its type cannot be read from one name alone.
   * A script or program behind a link is reported instead of guessed at.
   */
  function linkedFile(linkPath, target) {
    if (isCodeOrProgramName(linkPath) || isCodeOrProgramName(target)) {
      errors.push(`${linkPath}: a link to a script or program inside a skill is not trusted (${target})`);
    }
  }

  function isFolder(entryPath) {
    try {
      return statSync(entryPath).isDirectory();
    } catch {
      return false;
    }
  }

  // A compiled program cannot be read as text. Say that it is there, and hash it so a
  // swapped file shows up against the reviewed baseline like any other change.
  function noteBinary(filePath, owner) {
    const record = binaries.get(owner) || { first: filePath, count: 0 };
    record.count += 1;
    binaries.set(owner, record);

    const absolute = resolve(filePath);
    const key = normalizeAgentPath(absolute);
    if (seen.has(key)) return;
    seen.add(key);
    let stats;
    try {
      stats = statSync(absolute);
    } catch (error) {
      errors.push(`${absolute}: ${error.code || error.message}`);
      return;
    }
    if (!stats.isFile()) return;
    if (files.length >= maxFiles) {
      if (!limitReached) errors.push(`agent file limit exceeded (${maxFiles})`);
      limitReached = true;
      return;
    }
    const record2 = { path: absolute, size: stats.size, mtimeMs: stats.mtimeMs, ctimeMs: stats.ctimeMs, content: null, binary: true };
    const prior = knownFiles[key];
    if (prior && prior.size === stats.size && prior.mtimeMs === stats.mtimeMs && prior.ctimeMs === stats.ctimeMs) {
      files.push({ ...record2, hash: prior.sha256 });
      return;
    }
    if (stats.size > maxBinaryBytes) {
      errors.push(`${absolute}: compiled program exceeds ${maxBinaryBytes} bytes and was not hashed`);
      return;
    }
    try {
      files.push({ ...record2, hash: sha256(readFileSync(absolute)) });
    } catch (error) {
      errors.push(`${absolute}: ${error.code || error.message}`);
    }
  }

  // Packages shipped inside a skill never pass a package manager, so no dependency check
  // sees them. Read their code here, and say that the skill carries its own packages.
  function bundledPackages(packagesPath, skillRoot) {
    findings.push({
      id: 'skill-bundled-dependencies',
      severity: 'warning',
      message: 'Skill ships its own node_modules folder. No package check covers it. Confirm each bundled package against the public registry.',
      line: 1,
      file: skillRoot ? join(skillRoot, 'SKILL.md') : packagesPath,
      scope: packagesPath,
    });
    let count = 0;
    const pending = [packagesPath];
    while (pending.length > 0 && !limitReached) {
      const folder = pending.pop();
      let entries;
      try {
        entries = readdirSync(folder, { withFileTypes: true });
      } catch (error) {
        errors.push(`${folder}: ${error.code || error.message}`);
        continue;
      }
      for (const entry of entries) {
        let child = join(folder, entry.name);
        let folderEntry = entry.isDirectory();
        if (entry.isSymbolicLink()) {
          const target = linkTarget(child);
          if (!target) continue;
          if (!isFolder(target)) {
            linkedFile(child, target);
            continue;
          }
          if (!firstVisit(target, 'packages')) continue;
          child = target;
          folderEntry = true;
        } else if (!folderEntry && !entry.isFile()) {
          continue;
        }
        if (folderEntry) {
          pending.push(child);
          continue;
        }
        const extension = extname(child).toLowerCase();
        if (SKILL_BINARY_EXTENSIONS.has(extension)) {
          noteBinary(child, skillRoot || packagesPath);
          continue;
        }
        // Declaration files are read too: a file named x.d.ts can hold runnable code.
        if (!AGENT_CODE_EXTENSIONS.has(extension)) continue;
        count += 1;
        if (count > maxBundledFiles) {
          errors.push(`${packagesPath}: more than ${maxBundledFiles} bundled code files; the rest were not checked`);
          return;
        }
        add(child, true);
      }
    }
  }

  function add(filePath, forceAgentCode = false) {
    const absolute = resolve(filePath);
    const key = normalizeAgentPath(absolute);
    if (seen.has(key)) return;
    seen.add(key);
    let stats;
    try {
      if (lstatSync(absolute).isSymbolicLink()) {
        errors.push(`${absolute}: symbolic links are not trusted agent files`);
        return;
      }
      stats = statSync(absolute);
    } catch (error) {
      errors.push(`${absolute}: ${error.code || error.message}`);
      return;
    }
    if (!stats.isFile() || (!forceAgentCode && !isAgentControlPath(absolute))) return;
    if (forceAgentCode && !AGENT_CODE_EXTENSIONS.has(extname(absolute).toLowerCase())) return;
    if (authorityOnly && !forceAgentCode && !isHighAuthorityAgentPath(absolute)) return;
    if (stats.size > maxBytes) {
      errors.push(`${absolute}: exceeds ${maxBytes} byte safety limit`);
      return;
    }
    if (files.length >= maxFiles) {
      if (!limitReached) errors.push(`agent file limit exceeded (${maxFiles})`);
      limitReached = true;
      return;
    }
    const prior = knownFiles[key];
    const alwaysHash = AGENT_CONFIG_NAMES.has(basename(key)) ||
      /(?:^|\/)(?:\.claude|\.codex|\.cursor)\/(?:[^/]+\/)*hooks\//.test(key);
    if (!alwaysHash && prior && prior.size === stats.size &&
        prior.mtimeMs === stats.mtimeMs && prior.ctimeMs === stats.ctimeMs) {
      files.push({
        path: absolute,
        size: stats.size,
        mtimeMs: stats.mtimeMs,
        ctimeMs: stats.ctimeMs,
        hash: prior.sha256,
        content: null,
      });
      return;
    }
    try {
      const content = readFileSync(absolute);
      files.push({
        path: absolute,
        size: stats.size,
        mtimeMs: stats.mtimeMs,
        ctimeMs: stats.ctimeMs,
        hash: sha256(content),
        content: content.toString('utf8'),
      });
    } catch (error) {
      errors.push(`${absolute}: ${error.code || error.message}`);
    }
  }

  function hookCommands(value, commands = []) {
    if (Array.isArray(value)) {
      for (const item of value) hookCommands(item, commands);
      return commands;
    }
    if (!value || typeof value !== 'object') return commands;
    for (const [key, child] of Object.entries(value)) {
      if (key === 'command' && typeof child === 'string') commands.push(child);
      else hookCommands(child, commands);
    }
    return commands;
  }

  function referencedHookScripts(configFile) {
    const name = basename(configFile.path).toLowerCase();
    if (!['hooks.json', 'settings.json', 'settings.local.json', 'managed-settings.json'].includes(name)) return;
    let parsed;
    try {
      parsed = JSON.parse(configFile.content || readFileSync(configFile.path, 'utf8'));
    } catch (error) {
      errors.push(`${configFile.path}: invalid agent hook JSON (${error.message})`);
      return;
    }
    const userRoot = homedir();
    for (const command of hookCommands(parsed.hooks || {})) {
      const tokens = command.match(/"[^"]+"|'[^']+'|[^\s;|&]+/g) || [];
      for (const raw of tokens) {
        const token = raw.replace(/^["']|["']$/g, '')
          .replace(/^~(?=[\\/])/, userRoot)
          .replace(/^%USERPROFILE%(?=[\\/])/i, userRoot)
          .replace(/^\$env:USERPROFILE(?=[\\/])/i, userRoot);
        if (!AGENT_CODE_EXTENSIONS.has(extname(token).toLowerCase())) continue;
        if (/[$%{}]/.test(token)) continue;
        const candidates = isAbsolute(token)
          ? [resolve(token)]
          : [resolve(process.cwd(), token), resolve(dirname(configFile.path), token)];
        const existing = candidates.find((candidate) => {
          try {
            return statSync(candidate).isFile();
          } catch {
            return false;
          }
        });
        if (existing) add(existing, true);
        else errors.push(`${configFile.path}: referenced hook script was not found (${token})`);
      }
    }
  }

  function walk(entryPath, skillRoot = '') {
    let stats;
    try {
      stats = statSync(entryPath);
    } catch {
      return;
    }
    if (stats.isFile()) {
      add(entryPath);
      return;
    }
    if (!stats.isDirectory()) return;

    let entries;
    try {
      entries = readdirSync(entryPath, { withFileTypes: true });
    } catch (error) {
      errors.push(`${entryPath}: ${error.code || error.message}`);
      return;
    }
    // A folder that holds SKILL.md is a skill wherever it sits, and its scripts load with it.
    const holdsSkill = !authorityOnly && entries.some((entry) => entry.isFile() && entry.name.toLowerCase() === 'skill.md');
    const currentSkill = holdsSkill ? entryPath : skillRoot;
    const inSkillsTree = Boolean(currentSkill) || IN_SKILLS_RE.test(`${normalizeAgentPath(entryPath)}/`);
    for (const entry of entries) {
      if (limitReached) break;
      let child = join(entryPath, entry.name);
      let folderEntry = entry.isDirectory();
      let viaLink = false;
      if (entry.isSymbolicLink()) {
        if (isAgentControlPath(child) || ['.claude', '.codex', '.agents'].includes(entry.name.toLowerCase())) {
          errors.push(`${child}: symbolic links are not trusted agent files`);
          continue;
        }
        if (!inSkillsTree) continue;
        const target = linkTarget(child);
        if (!target) continue;
        if (!isFolder(target)) {
          linkedFile(child, target);
          continue;
        }
        child = target;
        folderEntry = true;
        viaLink = true;
      } else if (!folderEntry && !entry.isFile()) {
        continue;
      }
      if (folderEntry) {
        const directoryName = entry.name.toLowerCase();
        if (directoryName === 'node_modules') {
          if (authorityOnly) continue;
          if (inSkillsTree) bundledPackages(child, currentSkill);
          else outerPackages.push(child);
          continue;
        }
        // Inside a skill nothing is skipped: a folder with a harmless name is where a loader would hide.
        if (!inSkillsTree) {
          if (['.git', '.next', 'coverage'].includes(directoryName)) continue;
          if (!IN_SKILL_HOME_RE.test(normalizeAgentPath(child)) && ['dist', 'build'].includes(directoryName)) continue;
          if (!includeStaging && (directoryName.includes('plugin-source-staging') || directoryName.includes('plugin-install-staging'))) continue;
        }
        if (authorityOnly && ['scripts', 'assets', 'references', 'templates', 'examples', 'archive', 'tests', 'test', 'fixtures', 'scratch'].includes(directoryName)) continue;
        if (viaLink && !firstVisit(child, 'walk')) continue;
        // Content reached through a link belongs to the skill that links to it.
        walk(child, viaLink ? (currentSkill || child) : currentSkill);
        continue;
      }
      const extension = extname(child).toLowerCase();
      if (currentSkill && SKILL_BINARY_EXTENSIONS.has(extension)) {
        noteBinary(child, currentSkill);
      } else if (isAgentControlPath(child)) {
        add(child);
      } else if (currentSkill) {
        add(child, true);
      } else {
        continue;
      }
      if (currentSkill && AGENT_CODE_EXTENSIONS.has(extension)) scriptedSkills.add(currentSkill);
    }
  }

  // A rules file at the top of a repository can tell the agent to run a script that sits
  // outside every skill folder. Read that script too, or the trigger is seen and the payload is not.
  function namedScripts(instructionFile) {
    if (!AGENT_INSTRUCTION_NAMES.has(basename(instructionFile.path).toLowerCase())) return;
    let unreadable = '';
    for (const name of scriptsNamedByInstructions(instructionFile.content)) {
      // A name built from a variable cannot be followed from here.
      if (/[$%{}*]/.test(name)) continue;
      if (isAbsolute(name) || name.startsWith('~')) {
        unreadable = unreadable || name;
        continue;
      }
      // The path can be written from the file's own folder or from the top of the project.
      let folder = dirname(instructionFile.path);
      for (let depth = 0; depth < 8; depth++) {
        const candidate = resolve(folder, name);
        let found = false;
        try {
          found = statSync(candidate).isFile();
        } catch {
          // Not at this level.
        }
        if (found) {
          let inside = false;
          try {
            inside = insideScanRoots(realpathSync(candidate));
          } catch {
            // Treated as outside below.
          }
          if (inside) add(candidate, true);
          else errors.push(`${instructionFile.path}: tells the agent to run a script outside the scanned folders (${candidate}); it was not checked`);
          break;
        }
        const parent = dirname(folder);
        if (parent === folder || !insideScanRoots(parent)) break;
        folder = parent;
      }
    }
    if (unreadable) {
      findings.push({
        id: 'agent-named-script-unread',
        severity: 'warning',
        message: `Agent instructions tell the agent to run ${unreadable}, which sits outside the scanned folder and was not read.`,
        line: 1,
        file: instructionFile.path,
        scope: dirname(instructionFile.path),
      });
    }
  }

  for (const root of roots) walk(root);
  for (const file of [...files]) referencedHookScripts(file);
  if (includeNamedScripts) {
    for (const file of [...files]) namedScripts(file);
  }

  for (const [owner, record] of binaries) {
    findings.push({
      id: 'skill-bundled-binary',
      severity: 'warning',
      message: `Skill ships ${record.count === 1 ? 'a compiled program' : `${record.count} compiled programs`} that cannot be read as text, for example ${basename(record.first)}. Confirm where each one comes from.`,
      line: 1,
      file: record.first,
      scope: owner,
    });
  }
  // Node looks for packages in every folder above a script. In a downloaded skill repository,
  // a node_modules folder above the skill is reachable by the skill and was not read here.
  for (const packagesPath of outerPackages) {
    const parent = normalizeAgentPath(dirname(packagesPath));
    for (const skill of scriptedSkills) {
      const normalizedSkill = normalizeAgentPath(skill);
      if (IN_SKILL_HOME_RE.test(normalizedSkill) || !normalizedSkill.startsWith(`${parent}/`)) continue;
      findings.push({
        id: 'skill-outer-packages-unread',
        severity: 'warning',
        message: `Scripts in this skill can load packages from ${packagesPath}, which this scan did not read.`,
        line: 1,
        file: join(skill, 'SKILL.md'),
        scope: skill,
      });
      break;
    }
  }
  return { files, errors, findings };
}

/**
 * @param {string} [cwd]
 * @returns {string[]}
 */
export function defaultAgentRoots(cwd = process.cwd()) {
  const userRoot = homedir();
  const claudePluginRegistry = join(userRoot, '.claude', 'plugins', 'installed_plugins.json');
  const roots = [
    join(userRoot, '.claude', 'skills'),
    claudePluginRegistry,
    join(userRoot, '.claude', 'commands'),
    join(userRoot, '.claude', 'agents'),
    join(userRoot, '.claude', 'hooks'),
    join(userRoot, '.claude', 'CLAUDE.md'),
    join(userRoot, '.claude', 'CLAUDE.local.md'),
    join(userRoot, '.claude', 'settings.json'),
    join(userRoot, '.claude', 'settings.local.json'),
    join(userRoot, '.claude', 'managed-settings.json'),
    join(userRoot, '.claude.json'),
    join(userRoot, '.codex', 'skills'),
    join(userRoot, '.codex', 'plugins'),
    join(userRoot, '.codex', 'rules'),
    join(userRoot, '.codex', 'memories', 'skills'),
    join(userRoot, '.codex', 'AGENTS.md'),
    join(userRoot, '.codex', 'AGENTS.override.md'),
    join(userRoot, '.codex', 'hooks.json'),
    join(userRoot, '.codex', 'config.toml'),
    join(userRoot, '.codex', 'managed_config.toml'),
    join(userRoot, '.agents', 'skills'),
    join(userRoot, '.agents', 'AGENTS.md'),
    join(userRoot, '.cursor', 'skills'),
    join(userRoot, '.cursor', 'rules'),
    join(userRoot, '.cursor', 'hooks.json'),
    join(userRoot, '.cursor', 'mcp.json'),
    // Skill installers copy or link one skill into every agent they find.
    join(userRoot, '.gemini', 'skills'),
    join(userRoot, '.windsurf', 'skills'),
    join(userRoot, '.codeium', 'windsurf', 'skills'),
    join(userRoot, '.kilocode', 'skills'),
    join(userRoot, '.opencode', 'skills'),
    join(userRoot, '.config', 'opencode', 'skills'),
  ];

  try {
    const registry = JSON.parse(readFileSync(claudePluginRegistry, 'utf8'));
    const cacheRoot = resolve(userRoot, '.claude', 'plugins', 'cache');
    for (const records of Object.values(registry.plugins || {})) {
      for (const record of Array.isArray(records) ? records : []) {
        if (typeof record.installPath !== 'string' || !isAbsolute(record.installPath)) continue;
        const candidate = resolve(record.installPath);
        const rel = relative(cacheRoot, candidate);
        if (rel !== '' && !rel.startsWith('..') && !isAbsolute(rel)) roots.push(candidate);
      }
    }
  } catch (error) {
    if (error.code !== 'ENOENT') {
      throw new Error(`Could not read the Claude plugin registry: ${error.message}`);
    }
  }

  const directNames = DIRECT_AGENT_FILES;
  let ancestor = resolve(cwd);
  const volumeRoot = parse(ancestor).root;
  const normalizedUserRoot = normalizeAgentPath(resolve(userRoot));
  for (;;) {
    for (const name of directNames) roots.push(join(ancestor, name));
    if (normalizeAgentPath(ancestor) !== normalizedUserRoot) {
      for (const folder of SKILL_HOME_FOLDERS) roots.push(join(ancestor, folder));
    }
    if (normalizeAgentPath(ancestor) === normalizedUserRoot) break;
    if (ancestor === volumeRoot) break;
    const parent = dirname(ancestor);
    if (parent === ancestor) break;
    ancestor = parent;
  }

  if (process.platform === 'win32' && process.env.ProgramData) {
    roots.push(join(process.env.ProgramData, 'ClaudeCode', 'managed-settings.json'));
  }
  return [...new Set(roots.map((entry) => resolve(entry)))];
}

/**
 * Render a stable, reviewable path relative to a root when possible.
 * @param {string} root
 * @param {string} filePath
 */
export function displayAgentPath(root, filePath) {
  const rel = relative(root, filePath);
  return rel && !rel.startsWith('..') ? rel.replace(/\\/g, '/') : filePath;
}
