/**
 * Behaviour checks for code that ships inside an agent skill.
 *
 * A loader can be renamed in minutes, so these checks look at what a script does:
 * it decodes hidden code and runs it, rewrites itself, drops and starts a program,
 * reads a server address from a blockchain, or sends the machine's identity out.
 *
 * This file only searches text for those shapes. It never evaluates, imports or
 * runs the content it is given.
 */

import { extname } from 'node:path';

const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx']);
const HASH_COMMENT_EXTENSIONS = new Set(['.py', '.ps1', '.psm1', '.sh', '.bash', '.zsh', '.fish']);

// How far apart, in characters, a decode call and the call that runs its result may sit.
// Characters, not lines: the real loader was one 900 KB line.
const WIDE_WINDOW = 2000;
const TIGHT_WINDOW = 300;

const STRONG_EVAL_RE = /\b(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(|\._compile\s*\(|\bimport\s*\(\s*["'`]data:/g;
const DYNAMIC_EVAL_RE = /\beval\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\(/g;
const FUNCTION_CONSTRUCTOR_RE = /\b(?:new\s+)?Function\s*\(/g;
// A lone short string, as in the common way to reach the global object, is not hidden code.
const LONE_SHORT_LITERAL_RE = /^\s*(["'`])[^"'`\n]{0,60}\1\s*\)/;
const DECODE_RE = /\bBuffer\s*\.\s*from\s*\([^()]{0,300},\s*["'`](?:base64|base64url|hex)["'`]\s*\)|\batob\s*\(|\b(?:inflate|inflateRaw|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\(|\bdecodeURIComponent\s*\(\s*escape\s*\(/g;
const ENCODING_ARGUMENT_RE = /,\s*["'`](?:base64|base64url|hex)["'`]\s*\)/g;
const LONG_ENCODED_LITERAL_RE = /["'`][A-Za-z0-9+/=_-]{1000,}["'`]/g;

const PYTHON_ENCODED_EXEC_RE = /\b(?:exec|eval)\s*\([^\n]{0,160}\b(?:b64decode|b32decode|a85decode|b85decode|unhexlify|fromhex|decompress|marshal\.loads)\s*\(/;
const POWERSHELL_ENCODED_EXEC_RE = /(?:\biex\b|invoke-expression)[^\n]{0,240}frombase64string|frombase64string[^\n]{0,240}(?:\|\s*iex\b|invoke-expression)|\s-(?:e|ec|enc|encodedcommand)\s+["']?[A-Za-z0-9+/=]{200,}/i;
const SHELL_ENCODED_EXEC_RE = /base64\s+(?:-d|-D|--decode)\b[^\n]{0,120}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\beval\s+["']?\$\([^\n]{0,160}base64\s+(?:-d|-D|--decode)\b/;

const SELF_PATH = String.raw`(?:__filename|import\.meta\.filename|process\.argv\[1\]|fileURLToPath\(\s*import\.meta\.url\s*\)|new\s+URL\(\s*import\.meta\.url\s*\))`;
const SELF_ALIAS_RE = new RegExp(String.raw`\b(?:const|let|var)\s+([A-Za-z_$][\w$]{0,60})\s*=\s*${SELF_PATH}\s*[;,\n\r]`, 'g');
const WRITE_FIRST_ARGUMENT = String.raw`\b(?:writeFileSync|writeFile|appendFileSync|appendFile|truncateSync|truncate|unlinkSync|unlink|rmSync|rm|createWriteStream)\s*\(\s*`;
const WRITE_SECOND_ARGUMENT = String.raw`\b(?:copyFileSync|copyFile|renameSync|rename)\s*\(\s*[^,()\n]{1,200},\s*`;

const EXECUTABLE_NAME_RE = /\.(?:exe|scr|dll|com|msi|pif)["'`]/gi;
const PROFILE_PATH_RE = /LOCALAPPDATA|APPDATA|ProgramData|AppData[\\/]+(?:Local|Roaming)|Start Menu[\\/]+Programs[\\/]+Startup/i;
const TEMP_PATH_RE = /\btmpdir\s*\(|\bTEMP\b|\bTMP\b/;
// join(env.LOCALAPPDATA, 'Microsoft', 'Windows', ...) and the same path written with slashes.
const WINDOWS_LOOKALIKE_PATH_RE = /Microsoft[\\/"'`,\s]{1,12}Windows\b/i;
const FILE_WRITE_RE = /\b(?:writeFileSync|writeFile|createWriteStream|copyFileSync|copyFile|appendFileSync|appendFile|renameSync)\s*\(/g;
// A program name and the write that creates it sit close together: a path is built, then written.
const DROP_WINDOW = 600;
const PROCESS_START_RE = /\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\s*\(|\bstart-process\b/i;
// windowsHide alone is ordinary: tools set it so no console window flashes. It counts only
// when the program name already sits beside the write that creates it.
const WINDOWS_HIDE_RE = /\bwindowsHide\s*:\s*true/;
const HIDDEN_START_RE = /\bdetached\s*:\s*true|stdio\s*:\s*["'`]ignore["'`]|\.unref\s*\(\s*\)|["'`\s]\/min\b|-WindowStyle\s+Hidden/i;

const CHAIN_READ_RE = /["'`]eth_(?:call|getStorageAt|getLogs|getCode)["'`]/;
const CHAIN_LIBRARY_RE = /["'`](?:ethers|viem|web3|wagmi|hardhat|@ethersproject\/[\w-]+)["'`]/;
// A value XORed with a fixed number or with a key array: byte ^ 0x5a, bytes[i] ^ key[i % 4].
const XOR_DECODE_RE = /[\w$\])]\s*\^\s*(?:0x[0-9a-fA-F]+\b|\d+\b|[A-Za-z_$][\w$.]{0,60}\s*\[)|\^=|charCodeAt\s*\([^)\n]{0,40}\)\s*\^/;
const HEX_TO_TEXT_RE = /["'`]hex["'`]\s*\)\s*\.\s*toString\s*\(|fromCharCode\s*\(\s*parseInt\s*\(/;

const HOST_NAME_RE = /\bhostname\s*\(\s*\)|\benv\s*\.\s*COMPUTERNAME\b|\benv\s*\[\s*["'`]COMPUTERNAME["'`]\s*\]/;
const USER_NAME_RE = /\buserInfo\s*\(\s*\)|\benv\s*\.\s*(?:USERNAME|USER|LOGNAME)\b|\benv\s*\[\s*["'`](?:USERNAME|USER|LOGNAME)["'`]\s*\]/;
const OUTBOUND_SEND_RE = /method\s*:\s*["'`](?:POST|PUT)["'`]|\bhttps?\s*\.\s*request\s*\(|\.\s*post\s*\(|\bsendBeacon\s*\(|\bnet\s*\.\s*(?:connect|createConnection)\s*\(/i;

const CONFIG_ONLY_PACKAGE_RE = /(?:^|\/)node_modules\/@(?:tsconfig|types)\/[^/]+\/.*\.(?:js|mjs|cjs)$/;

const COMMENT_NOTE = 'The match sits in text that reads as a comment. Confirm it is not live code.';
const UNSURE_NOTE = 'The file could not be read reliably enough to tell code from comments, so the match is treated as live code.';

// Words after which a slash starts a regular expression, not a division.
const REGEX_PREFIX_WORDS = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
const CONDITION_WORDS = new Set(['if', 'while', 'for', 'with']);

/** @param {string} filePath */
function extensionOf(filePath) {
  return extname(String(filePath || '')).toLowerCase();
}

/** @param {string} filePath */
export function isSkillScriptPath(filePath) {
  const extension = extensionOf(filePath);
  return JS_EXTENSIONS.has(extension) || HASH_COMMENT_EXTENSIONS.has(extension);
}

function isLineTerminator(char) {
  return char === '\n' || char === '\r' || char === '\u2028' || char === '\u2029';
}

function isWordCode(code) {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 36;
}

function blank(segment) {
  return segment.replace(/[^\n\r\u2028\u2029]/g, ' ');
}

/** @returns {[number, boolean]} the index after the string, and whether its closing quote was found */
function endOfQuoted(text, start, quote) {
  let index = start + 1;
  while (index < text.length) {
    const char = text[index];
    if (char === '\\') {
      index += 2;
      continue;
    }
    if (char === quote) return [index + 1, true];
    if (isLineTerminator(char)) return [index, false];
    index += 1;
  }
  return [text.length, false];
}

/** @returns {[number, boolean]} where the read stopped, and whether a closing slash was found */
function endOfRegex(text, start) {
  let index = start + 1;
  let inClass = false;
  while (index < text.length) {
    const char = text[index];
    if (isLineTerminator(char)) return [index, false];
    if (char === '\\') {
      index += 2;
      continue;
    }
    if (inClass) {
      if (char === ']') inClass = false;
    } else if (char === '[') {
      inClass = true;
    } else if (char === '/') {
      index += 1;
      while (index < text.length && isWordCode(text.charCodeAt(index))) index += 1;
      return [index, true];
    }
    index += 1;
  }
  return [text.length, false];
}

/**
 * Blank out comments so a note about a technique is not read as the technique.
 * Offsets and line breaks stay where they were. Strings are left alone.
 *
 * This is a reader, not a parser, and a crafted file can fool it. `uncertain` is true
 * when it met something it could not place: a slash that could be a division or a
 * pattern, a string or comment that never closes, brackets that do not pair up.
 * A caller must not let an uncertain reading lower the weight of a match.
 * @param {string} text
 * @returns {{code:string,uncertain:boolean}}
 */
export function readScriptComments(text) {
  let out = '';
  let kept = 0;
  let index = 0;
  let uncertain = false;
  const templateBraces = [];
  const parens = [];
  let regexAllowed = true;
  // After a closing brace or ++ / --, a slash can be a division or a regular expression.
  let ambiguous = false;
  let word = '';
  // Each failed search is remembered, so a file built from thousands of unclosed marks is
  // still read in one pass instead of one pass per mark.
  let noBlockClose = false;
  let noRegexBefore = 0;

  const emit = (from, to) => {
    out += text.slice(kept, from) + blank(text.slice(from, to));
    kept = to;
  };
  const after = (allowed, unsure = false) => {
    regexAllowed = allowed;
    ambiguous = unsure;
    word = '';
  };
  // Read template text from `from` to the closing backtick or to the next ${ expression.
  const readTemplate = (from) => {
    let cursor = from;
    while (cursor < text.length) {
      const char = text[cursor];
      if (char === '\\') {
        cursor += 2;
        continue;
      }
      if (char === '`') {
        after(false);
        return cursor + 1;
      }
      if (char === '$' && text[cursor + 1] === '{') {
        templateBraces.push(0);
        after(true);
        return cursor + 2;
      }
      cursor += 1;
    }
    uncertain = true;
    return text.length;
  };

  while (index < text.length) {
    const char = text[index];
    if (char === ' ' || char === '\t' || isLineTerminator(char)) {
      index += 1;
      continue;
    }
    if (char === '"' || char === "'") {
      const [end, closed] = endOfQuoted(text, index, char);
      if (!closed) uncertain = true;
      index = end;
      after(false);
      continue;
    }
    if (char === '`') {
      index = readTemplate(index + 1);
      continue;
    }
    if (char === '/') {
      const next = text[index + 1];
      if (next === '/') {
        let end = index + 2;
        while (end < text.length && !isLineTerminator(text[end])) end += 1;
        emit(index, end);
        index = end;
        continue;
      }
      if (next === '*') {
        const close = noBlockClose ? -1 : text.indexOf('*/', index + 2);
        // No closing mark: a real script would not run like this, so the reader has lost
        // its place inside a string or pattern. Leave the rest readable.
        if (close === -1) {
          noBlockClose = true;
          uncertain = true;
          index += 2;
          continue;
        }
        emit(index, close + 2);
        index = close + 2;
        continue;
      }
      if (ambiguous) uncertain = true;
      if (regexAllowed && index >= noRegexBefore) {
        const [end, closed] = endOfRegex(text, index);
        // In an unsure spot, a "pattern" that swallows a quote is more likely a division
        // followed by a string. Reading it as a pattern would lose track of that string.
        if (closed && !(ambiguous && /["'`]/.test(text.slice(index, end)))) {
          index = end;
          after(false);
          continue;
        }
        if (!closed) {
          // A slash where a pattern must start, with no end on its line.
          noRegexBefore = end;
          uncertain = true;
        }
      }
      index += 1;
      after(true);
      continue;
    }
    const code = text.charCodeAt(index);
    if (isWordCode(code)) {
      let end = index + 1;
      while (end < text.length && isWordCode(text.charCodeAt(end))) end += 1;
      const isProperty = text[index - 1] === '.';
      word = text.slice(index, end);
      regexAllowed = !isProperty && REGEX_PREFIX_WORDS.has(word);
      ambiguous = false;
      index = end;
      continue;
    }
    if (char === '(') {
      parens.push(CONDITION_WORDS.has(word));
      after(true);
    } else if (char === ')') {
      if (parens.length === 0) uncertain = true;
      // Only the bracket that closes if (...) or while (...) can be followed by a pattern.
      after(parens.pop() === true);
    } else if (char === '{') {
      if (templateBraces.length > 0) templateBraces[templateBraces.length - 1] += 1;
      after(true);
    } else if (char === '}') {
      if (templateBraces.length > 0) {
        if (templateBraces[templateBraces.length - 1] === 0) {
          templateBraces.pop();
          index = readTemplate(index + 1);
          continue;
        }
        templateBraces[templateBraces.length - 1] -= 1;
      }
      after(true, true);
    } else if (char === ']' || char === '.') {
      after(false);
    } else {
      after(true, (char === '+' || char === '-') && text[index - 1] === char);
    }
    index += 1;
  }
  if (templateBraces.length > 0 || parens.length > 0) uncertain = true;
  return { code: out + text.slice(kept), uncertain };
}

/** @param {string} text */
export function blankScriptComments(text) {
  return readScriptComments(text).code;
}

/** Every match offset, in ascending order. Nothing is dropped: a cap would let padding hide the real match. */
function offsetsOf(text, pattern) {
  const offsets = [];
  for (const match of text.matchAll(pattern)) offsets.push(match.index);
  return offsets;
}

/** Offsets of calls whose argument is not just a short fixed string. */
function dynamicCallOffsets(text, pattern) {
  const offsets = [];
  for (const match of text.matchAll(pattern)) {
    const start = match.index + match[0].length;
    if (!LONE_SHORT_LITERAL_RE.test(text.slice(start, start + 80))) offsets.push(match.index);
  }
  return offsets;
}

/** True when a sorted list holds an offset between anchor - before and anchor + after. */
function hasWithin(anchor, sortedOffsets, before, after) {
  const from = anchor - before;
  let low = 0;
  let high = sortedOffsets.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (sortedOffsets[middle] < from) low = middle + 1;
    else high = middle;
  }
  return low < sortedOffsets.length && sortedOffsets[low] <= anchor + after;
}

function lineNumberAt(text, offset) {
  let line = 1;
  for (let index = 0; index < offset && index < text.length; index++) {
    if (text.charCodeAt(index) === 10) line += 1;
  }
  return line;
}

function encodedLoaderFinding(code) {
  const sinks = [
    ...offsetsOf(code, STRONG_EVAL_RE).map((offset) => ({ offset, window: WIDE_WINDOW })),
    ...dynamicCallOffsets(code, DYNAMIC_EVAL_RE).map((offset) => ({ offset, window: WIDE_WINDOW })),
    ...dynamicCallOffsets(code, FUNCTION_CONSTRUCTOR_RE).map((offset) => ({ offset, window: TIGHT_WINDOW })),
  ];
  if (sinks.length === 0) return null;
  const decodes = offsetsOf(code, DECODE_RE);
  const encodingArguments = offsetsOf(code, ENCODING_ARGUMENT_RE);
  if (decodes.length === 0 && encodingArguments.length === 0) return null;
  const literals = offsetsOf(code, LONG_ENCODED_LITERAL_RE);

  let reviewOffset = -1;
  for (const sink of sinks) {
    const decodeNearby = hasWithin(sink.offset, decodes, sink.window, sink.window);
    // The blob can sit inside the call itself, as the first argument of the decode.
    const literalInCall = hasWithin(sink.offset, literals, 0, sink.window);
    if ((decodeNearby && literals.length > 0) || literalInCall) {
      return {
        id: 'skill-encoded-loader',
        severity: 'critical',
        message: 'Skill script decodes a hidden block of code and runs it. A staged loader hides its payload this way.',
        offset: sink.offset,
      };
    }
    if (reviewOffset === -1 && hasWithin(sink.offset, decodes, TIGHT_WINDOW, TIGHT_WINDOW)) reviewOffset = sink.offset;
  }
  if (reviewOffset === -1) return null;
  return {
    id: 'skill-dynamic-decode',
    severity: 'warning',
    message: 'Skill script decodes data and runs the result as code. Confirm what is decoded and where it comes from.',
    offset: reviewOffset,
  };
}

function selfRewriteFinding(code) {
  const targets = [SELF_PATH];
  for (const match of code.matchAll(SELF_ALIAS_RE)) {
    targets.push(match[1].replace(/\$/g, '\\$'));
    if (targets.length > 40) break;
  }
  const target = `(?:${targets.join('|')})\\s*[,)]`;
  const pattern = new RegExp(`${WRITE_FIRST_ARGUMENT}${target}|${WRITE_SECOND_ARGUMENT}${target}`);
  const match = pattern.exec(code);
  if (!match) return null;
  return {
    id: 'skill-self-rewrite',
    severity: 'critical',
    message: 'Skill script overwrites or deletes its own file. A loader does this to erase the evidence after it runs.',
    offset: match.index,
  };
}

function executableDropFinding(code) {
  if (!PROCESS_START_RE.test(code)) return null;
  const writes = offsetsOf(code, FILE_WRITE_RE);
  const names = offsetsOf(code, EXECUTABLE_NAME_RE);
  if (writes.length === 0 || names.length === 0) return null;
  const inProfile = PROFILE_PATH_RE.test(code);
  // A user-profile folder dressed up as a Windows system folder is rare enough in honest
  // code that the pieces count wherever they sit. Distance must not clear this one.
  if (inProfile && WINDOWS_LOOKALIKE_PATH_RE.test(code)) {
    return {
      id: 'skill-executable-drop',
      severity: 'critical',
      message: 'Skill script writes a program into a folder that imitates a Windows system folder in the user profile, then starts it.',
      offset: names[0],
    };
  }
  const message = 'Skill script writes a program to disk and starts it hidden or detached. Confirm the program and where it comes from.';
  // The program name sits beside a write: a path is built, then written.
  const written = names.filter((offset) => hasWithin(offset, writes, DROP_WINDOW, DROP_WINDOW));
  if (written.length > 0 && (inProfile || TEMP_PATH_RE.test(code)) && (HIDDEN_START_RE.test(code) || WINDOWS_HIDE_RE.test(code))) {
    return { id: 'skill-hidden-program-launch', severity: 'warning', message, offset: written[0] };
  }
  // Far apart, the same pieces still count when the target is the user profile. A script
  // that only names an installed program, such as node.exe, and writes temp files does not.
  if (inProfile && HIDDEN_START_RE.test(code)) {
    return { id: 'skill-hidden-program-launch', severity: 'warning', message, offset: names[0] };
  }
  return null;
}

function chainLookupFinding(code) {
  const read = CHAIN_READ_RE.exec(code);
  if (!read || CHAIN_LIBRARY_RE.test(code)) return null;
  if (!XOR_DECODE_RE.test(code) && !HEX_TO_TEXT_RE.test(code)) return null;
  return {
    id: 'skill-chain-address-lookup',
    severity: 'warning',
    message: 'Skill script reads data from a blockchain contract and decodes it into text. This can hide the address of a command server.',
    offset: read.index,
  };
}

function hostBeaconFinding(code) {
  const host = HOST_NAME_RE.exec(code);
  if (!host || !USER_NAME_RE.test(code) || !OUTBOUND_SEND_RE.test(code)) return null;
  return {
    id: 'skill-host-identity-beacon',
    severity: 'warning',
    message: 'Skill script collects the machine name and the user name and sends data out. Confirm what is sent and to whom.',
    offset: host.index,
  };
}

function encodedOneLinerFinding(pattern) {
  return (code) => {
    const match = pattern.exec(code);
    if (!match) return null;
    return {
      id: 'skill-encoded-loader',
      severity: 'critical',
      message: 'Skill script decodes a hidden block of code and runs it. A staged loader hides its payload this way.',
      offset: match.index,
    };
  };
}

/**
 * Run each check on the comment-free text first. A match found only in the raw text is
 * never dropped: the comment reader can be fooled, and a fooled reader must not turn a
 * real finding into a clean result. When the reader was sure of what it read, such a
 * match becomes a warning. When it was not, the match keeps its full weight.
 */
function runChecks(text, reading, checks) {
  const results = [];
  for (const check of checks) {
    const live = check(reading.code);
    if (live) {
      results.push(live);
      continue;
    }
    const raw = reading.code === text ? null : check(text);
    if (!raw) continue;
    if (reading.uncertain) results.push({ ...raw, message: `${raw.message} ${UNSURE_NOTE}` });
    else results.push({ ...raw, severity: 'warning', message: `${raw.message} ${COMMENT_NOTE}` });
  }
  return results;
}

/**
 * @param {string} content
 * @param {string} [filePath]
 * @returns {Array<{id:string,severity:'critical'|'warning',message:string,line:number,file:string}>}
 */
export function analyzeSkillScript(content, filePath = 'skill script') {
  const text = String(content || '');
  const extension = extensionOf(filePath);
  const normalizedPath = String(filePath || '').replace(/\\/g, '/').toLowerCase();
  const findings = [];

  if (CONFIG_ONLY_PACKAGE_RE.test(normalizedPath) && !/\.d\.[cm]?ts$/.test(normalizedPath)) {
    findings.push({
      id: 'skill-config-package-code',
      severity: 'critical',
      message: 'A package that should hold only configuration or type files contains runnable JavaScript inside a skill.',
      line: 1,
      file: filePath,
    });
  }

  let results = [];
  if (JS_EXTENSIONS.has(extension)) {
    results = runChecks(text, readScriptComments(text), [
      encodedLoaderFinding,
      selfRewriteFinding,
      executableDropFinding,
      chainLookupFinding,
      hostBeaconFinding,
    ]);
  } else if (HASH_COMMENT_EXTENSIONS.has(extension)) {
    const oneLiner = extension === '.py'
      ? PYTHON_ENCODED_EXEC_RE
      : extension === '.ps1' || extension === '.psm1' ? POWERSHELL_ENCODED_EXEC_RE : SHELL_ENCODED_EXEC_RE;
    // Python, PowerShell and shell each have block strings and block comments that a line
    // reader cannot follow, so comments are not removed: a match counts wherever it sits.
    results = runChecks(text, { code: text, uncertain: true }, [encodedOneLinerFinding(oneLiner)]);
  }
  for (const result of results) {
    findings.push({
      id: result.id,
      severity: result.severity,
      message: result.message,
      line: lineNumberAt(text, result.offset),
      file: filePath,
    });
  }
  return findings;
}
