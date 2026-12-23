/**
 * Behaviour checks for code that ships inside an agent skill.
 *
 * A loader can be renamed in minutes, so these checks look at what a script does:
 * it decodes hidden code and runs it, rewrites itself, drops and starts a program,
 * reads a server address from a blockchain, or sends the machine's identity out.
 * Content is read as text only. Nothing here runs it.
 */

import { extname } from 'node:path';

const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx']);
const HASH_COMMENT_EXTENSIONS = new Set(['.py', '.ps1', '.psm1', '.sh', '.bash', '.zsh', '.fish']);

// How far apart, in characters, a decode call and the call that runs its result may sit.
// Characters, not lines: the real loader was one 900 KB line.
const WIDE_WINDOW = 2000;
const TIGHT_WINDOW = 300;
const MAX_OFFSETS = 200;

const STRONG_EVAL_RE = /\b(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(|\._compile\s*\(|\bimport\s*\(\s*["'`]data:/g;
const DYNAMIC_EVAL_RE = /\beval\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\(/g;
const FUNCTION_CONSTRUCTOR_RE = /\b(?:new\s+)?Function\s*\(/g;
// eval("this") and Function("return this") are a common way to reach the global object.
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

const EXECUTABLE_NAME_RE = /\.(?:exe|scr|dll|com|msi|pif)["'`]/i;
const PROFILE_PATH_RE = /LOCALAPPDATA|APPDATA|ProgramData|AppData[\\/]+(?:Local|Roaming)|Start Menu[\\/]+Programs[\\/]+Startup/i;
const TEMP_PATH_RE = /\btmpdir\s*\(|\bTEMP\b|\bTMP\b/;
// join(env.LOCALAPPDATA, 'Microsoft', 'Windows', ...) and the same path written with slashes.
const WINDOWS_LOOKALIKE_PATH_RE = /Microsoft[\\/"'`,\s]{1,12}Windows\b/i;
const FILE_WRITE_RE = /\b(?:writeFileSync|writeFile|createWriteStream|copyFileSync|copyFile|appendFileSync|appendFile|renameSync)\s*\(/;
const PROCESS_START_RE = /\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\s*\(|\bstart-process\b/i;
const HIDDEN_START_RE = /\bdetached\s*:\s*true|\bwindowsHide\s*:\s*true|stdio\s*:\s*["'`]ignore["'`]|\.unref\s*\(\s*\)|["'`\s]\/min\b|-WindowStyle\s+Hidden/i;

const CHAIN_READ_RE = /["'`]eth_(?:call|getStorageAt|getLogs|getCode)["'`]/;
const CHAIN_LIBRARY_RE = /["'`](?:ethers|viem|web3|wagmi|hardhat|@ethersproject\/[\w-]+)["'`]/;
const XOR_DECODE_RE = /\^\s*[A-Za-z_$][\w$.]{0,60}\s*\[|\]\s*\^\s*[\w$([]|\^=|charCodeAt\s*\([^)\n]{0,40}\)\s*\^/;
const HEX_TO_TEXT_RE = /["'`]hex["'`]\s*\)\s*\.\s*toString\s*\(|fromCharCode\s*\(\s*parseInt\s*\(/;

const HOST_NAME_RE = /\bhostname\s*\(\s*\)|\benv\s*\.\s*COMPUTERNAME\b|\benv\s*\[\s*["'`]COMPUTERNAME["'`]\s*\]/;
const USER_NAME_RE = /\buserInfo\s*\(\s*\)|\benv\s*\.\s*(?:USERNAME|USER|LOGNAME)\b|\benv\s*\[\s*["'`](?:USERNAME|USER|LOGNAME)["'`]\s*\]/;
const OUTBOUND_SEND_RE = /method\s*:\s*["'`](?:POST|PUT)["'`]|\bhttps?\s*\.\s*request\s*\(|\.\s*post\s*\(|\bsendBeacon\s*\(|\bnet\s*\.\s*(?:connect|createConnection)\s*\(/i;

const CONFIG_ONLY_PACKAGE_RE = /(?:^|\/)node_modules\/@(?:tsconfig|types)\/[^/]+\/.*\.(?:js|mjs|cjs)$/;

/** @param {string} filePath */
function extensionOf(filePath) {
  return extname(String(filePath || '')).toLowerCase();
}

/** @param {string} filePath */
export function isSkillScriptPath(filePath) {
  const extension = extensionOf(filePath);
  return JS_EXTENSIONS.has(extension) || HASH_COMMENT_EXTENSIONS.has(extension);
}

function blank(segment) {
  return segment.replace(/[^\n\r]/g, ' ');
}

function endOfString(text, start, quote) {
  let index = start + 1;
  while (index < text.length) {
    const char = text[index];
    if (char === '\\') {
      index += 2;
      continue;
    }
    if (char === quote) return index + 1;
    if (quote !== '`' && char === '\n') return index;
    index += 1;
  }
  return text.length;
}

/**
 * Blank out comments so a note about a technique is not read as the technique.
 * Offsets and line breaks stay where they were. Strings are left alone.
 * @param {string} text
 */
export function blankScriptComments(text) {
  let out = '';
  let kept = 0;
  let index = 0;
  while (index < text.length) {
    const char = text[index];
    if (char === '"' || char === "'" || char === '`') {
      index = endOfString(text, index, char);
      continue;
    }
    if (char === '/' && (text[index + 1] === '/' || text[index + 1] === '*')) {
      let end;
      if (text[index + 1] === '/') {
        end = text.indexOf('\n', index);
        if (end === -1) end = text.length;
      } else {
        end = text.indexOf('*/', index + 2);
        end = end === -1 ? text.length : end + 2;
      }
      out += text.slice(kept, index) + blank(text.slice(index, end));
      kept = end;
      index = end;
      continue;
    }
    index += 1;
  }
  return out + text.slice(kept);
}

function blankHashComments(text) {
  return text.replace(/^[ \t]*#[^\n\r]*/gm, blank);
}

function offsetsOf(text, pattern) {
  const offsets = [];
  for (const match of text.matchAll(pattern)) {
    offsets.push(match.index);
    if (offsets.length >= MAX_OFFSETS) break;
  }
  return offsets;
}

/** Offsets of calls whose argument is not just a short fixed string. */
function dynamicCallOffsets(text, pattern) {
  const offsets = [];
  for (const match of text.matchAll(pattern)) {
    const after = text.slice(match.index + match[0].length, match.index + match[0].length + 80);
    if (LONE_SHORT_LITERAL_RE.test(after)) continue;
    offsets.push(match.index);
    if (offsets.length >= MAX_OFFSETS) break;
  }
  return offsets;
}

function hasWithin(anchor, offsets, before, after) {
  return offsets.some((offset) => offset - anchor >= -before && offset - anchor <= after);
}

function lineNumberAt(text, offset) {
  let line = 1;
  for (let index = 0; index < offset && index < text.length; index++) {
    if (text.charCodeAt(index) === 10) line += 1;
  }
  return line;
}

function lineOfFirst(text, pattern) {
  const match = pattern.exec(text);
  pattern.lastIndex = 0;
  return match ? lineNumberAt(text, match.index) : 1;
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
    // The blob can sit inside the call itself: runInThisContext(Buffer.from('<blob>', 'base64')).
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
    if (targets.length > 12) break;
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
  if (!EXECUTABLE_NAME_RE.test(code) || !FILE_WRITE_RE.test(code) || !PROCESS_START_RE.test(code)) return null;
  const inProfile = PROFILE_PATH_RE.test(code);
  const offset = EXECUTABLE_NAME_RE.exec(code).index;
  if (inProfile && WINDOWS_LOOKALIKE_PATH_RE.test(code)) {
    return {
      id: 'skill-executable-drop',
      severity: 'critical',
      message: 'Skill script writes a program into a folder that imitates a Windows system folder in the user profile, then starts it.',
      offset,
    };
  }
  if ((inProfile || TEMP_PATH_RE.test(code)) && HIDDEN_START_RE.test(code)) {
    return {
      id: 'skill-hidden-program-launch',
      severity: 'warning',
      message: 'Skill script writes a program to disk and starts it hidden or detached. Confirm the program and where it comes from.',
      offset,
    };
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
  const add = (finding, source) => {
    if (!finding) return;
    findings.push({
      id: finding.id,
      severity: finding.severity,
      message: finding.message,
      line: finding.line || lineNumberAt(source, finding.offset || 0),
      file: filePath,
    });
  };

  if (CONFIG_ONLY_PACKAGE_RE.test(normalizedPath) && !/\.d\.[cm]?ts$/.test(normalizedPath)) {
    add({
      id: 'skill-config-package-code',
      severity: 'critical',
      message: 'A package that should hold only configuration or type files contains runnable JavaScript inside a skill.',
      line: 1,
    }, text);
  }

  if (JS_EXTENSIONS.has(extension)) {
    const code = blankScriptComments(text);
    add(encodedLoaderFinding(code), code);
    add(selfRewriteFinding(code), code);
    add(executableDropFinding(code), code);
    add(chainLookupFinding(code), code);
    add(hostBeaconFinding(code), code);
    return findings;
  }

  if (!HASH_COMMENT_EXTENSIONS.has(extension)) return findings;
  const code = blankHashComments(text);
  const oneLiner = extension === '.py'
    ? PYTHON_ENCODED_EXEC_RE
    : extension === '.ps1' || extension === '.psm1' ? POWERSHELL_ENCODED_EXEC_RE : SHELL_ENCODED_EXEC_RE;
  if (oneLiner.test(code)) {
    add({
      id: 'skill-encoded-loader',
      severity: 'critical',
      message: 'Skill script decodes a hidden block of code and runs it. A staged loader hides its payload this way.',
      line: lineOfFirst(code, oneLiner),
    }, code);
  }
  return findings;
}
