/**
 * Path rules for skill folders, shared by every file source: the local walk,
 * the GitHub tree listing and the GitHub tarball.
 *
 * A skill is any folder that holds a SKILL.md. Packages shipped inside one never
 * pass a package manager, so their code is read with the skill.
 */

import { extname } from 'node:path';

/** Script and program source types an agent can be told to run. */
export const AGENT_CODE_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.py', '.rb', '.go', '.rs',
  '.ps1', '.psm1', '.sh', '.bash', '.zsh', '.fish', '.bat', '.cmd',
  '.vbs', '.wsf',
]);
/** Compiled programs. They cannot be read as text, so they are reported, not analyzed. */
export const SKILL_BINARY_EXTENSIONS = new Set(['.node', '.exe', '.dll', '.so', '.dylib', '.scr', '.com', '.msi', '.pif']);
/** Folders the main scan skips, which inside a skill can still hold code the skill runs. */
export const SKILL_HIDDEN_FOLDERS = new Set(['node_modules', 'dist', 'build']);
// Keeps a hostile tree from stalling a scan. Going over it is reported, never skipped in silence.
export const MAX_BUNDLED_CODE_FILES = 2000;

function segments(relativePath) {
  return String(relativePath || '').replace(/\\/g, '/').split('/').filter(Boolean);
}

/** Type declarations describe code and hold none. @param {string} filePath */
export function isDeclarationFile(filePath) {
  return /\.d\.[cm]?ts$/i.test(String(filePath || ''));
}

function hasRootAbove(parts, skillRoots) {
  for (let length = parts.length; length >= 0; length--) {
    if (skillRoots.has(parts.slice(0, length).join('/').toLowerCase())) return true;
  }
  return false;
}

/**
 * Folders that hold a SKILL.md, from a full list of file paths. '' is the top folder.
 * @param {Iterable<string>} paths
 * @returns {Set<string>}
 */
export function skillRootsFromPaths(paths) {
  const roots = new Set();
  for (const path of paths) {
    const parts = segments(path);
    if (parts.length > 0 && parts[parts.length - 1].toLowerCase() === 'skill.md') {
      roots.add(parts.slice(0, -1).join('/').toLowerCase());
    }
  }
  return roots;
}

/**
 * True when a file sits in a skill folder or below one.
 * @param {string} relativePath
 * @param {Set<string>} skillRoots
 */
export function isInsideSkill(relativePath, skillRoots) {
  return hasRootAbove(segments(relativePath).slice(0, -1), skillRoots);
}

/**
 * True for code that a skill ships in a folder the main scan skips: its own
 * node_modules, dist or build folder.
 * @param {string} relativePath
 * @param {Set<string>} skillRoots
 * @param {Set<string>} [ignoredFolders] folder names that hide a skill when they sit above it
 */
export function isHiddenSkillCode(relativePath, skillRoots, ignoredFolders = new Set()) {
  const parts = segments(relativePath);
  const at = parts.findIndex((part) => SKILL_HIDDEN_FOLDERS.has(part));
  if (at === -1) return false;
  const name = parts[parts.length - 1];
  if (!AGENT_CODE_EXTENSIONS.has(extname(name).toLowerCase()) || isDeclarationFile(name)) return false;
  const above = parts.slice(0, at);
  if (above.some((part) => ignoredFolders.has(part))) return false;
  return hasRootAbove(above, skillRoots);
}
