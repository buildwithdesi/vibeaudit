import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const INSTALLER = join(REPO_ROOT, 'scripts', 'install-vibeguard.ps1');
const ENTRY_POINTS = ['bin/vibeguard.js', 'bin/vibeguard-hook.js'];
const IMPORT_RE = /(?:import|export)\s+(?:[^"';]*?\s+from\s+)?["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/g;

/** Follow static relative imports from the installed entry points. */
function importClosure() {
  const files = new Set();
  const packages = new Set();
  const queue = ENTRY_POINTS.map((entry) => join(REPO_ROOT, entry));
  while (queue.length > 0) {
    const file = queue.pop();
    if (files.has(file)) continue;
    files.add(file);
    for (const match of readFileSync(file, 'utf8').matchAll(IMPORT_RE)) {
      const specifier = match[1] || match[2];
      if (specifier.startsWith('.')) queue.push(resolve(dirname(file), specifier));
      else packages.add(specifier);
    }
  }
  return {
    files: [...files].map((file) => relative(REPO_ROOT, file).replace(/\\/g, '/')),
    packages: [...packages],
  };
}

/**
 * Rebuild what the installer copies, without running it: the installer also edits
 * machine-wide agent settings, which a test must never do.
 */
function buildInstalledRuntime(root) {
  mkdirSync(join(root, 'bin'), { recursive: true });
  for (const entry of ENTRY_POINTS) cpSync(join(REPO_ROOT, entry), join(root, entry));
  cpSync(join(REPO_ROOT, 'src'), join(root, 'src'), { recursive: true });
  writeFileSync(join(root, 'package.json'), '{"type":"module"}\r\n');
}

function isolatedEnv(root) {
  return {
    ...process.env,
    HOME: root,
    USERPROFILE: root,
    VIBEGUARD_BASELINE: join(root, 'no-baseline.json'),
  };
}

describe('VibeGuard installed runtime', () => {
  it('installer copies both entry points and the whole src tree', () => {
    const script = readFileSync(INSTALLER, 'utf8');
    for (const entry of ENTRY_POINTS) {
      assert.match(script, new RegExp(entry.replace('/', '\\\\').replace('.', '\\.')));
    }
    assert.match(
      script,
      /Copy-Item -LiteralPath \(Join-Path \$projectRoot 'src'\) -Destination \$runtimeSource -Recurse -Force/,
      'the installer must copy src recursively; a partial copy cannot load the CLI',
    );
    assert.doesNotMatch(script, /-Filter '\*\.js' -File/, 'a filtered copy drops modules the entry points import');
  });

  it('entry points import only files the installer copies and Node built-ins', () => {
    const closure = importClosure();
    for (const file of closure.files) {
      assert.ok(file.startsWith('bin/') || file.startsWith('src/'), `${file} is outside bin/ and src/`);
    }
    // The installed runtime has no node_modules folder.
    assert.deepEqual(closure.packages.filter((name) => !name.startsWith('node:')), []);
  });

  it('the copied CLI starts and answers a command check', () => {
    const root = mkdtempSync(join(tmpdir(), 'vibeguard-runtime-test-'));
    try {
      buildInstalledRuntime(root);
      const help = spawnSync(process.execPath, [join(root, 'bin', 'vibeguard.js')], {
        cwd: root, env: isolatedEnv(root), encoding: 'utf8',
      });
      assert.equal(help.status, 0, help.stderr);
      assert.match(help.stdout, /VibeGuard/);

      const check = spawnSync(process.execPath, [
        join(root, 'bin', 'vibeguard.js'), 'check-command', '--command', 'git status', '--json',
      ], { cwd: root, env: isolatedEnv(root), encoding: 'utf8' });
      assert.equal(check.status, 0, check.stderr);
      assert.equal(JSON.parse(check.stdout).decision, 'allow');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('the copied hook starts and allows a harmless read', () => {
    const root = mkdtempSync(join(tmpdir(), 'vibeguard-runtime-hook-test-'));
    try {
      buildInstalledRuntime(root);
      const hook = spawnSync(process.execPath, [join(root, 'bin', 'vibeguard-hook.js')], {
        cwd: root,
        env: isolatedEnv(root),
        encoding: 'utf8',
        input: JSON.stringify({
          hook_event_name: 'PreToolUse',
          tool_name: 'Read',
          tool_input: { file_path: 'notes/readme.txt' },
        }),
      });
      assert.equal(hook.status, 0, hook.stderr);
      assert.equal(hook.stdout.trim(), '', 'a plain allow prints nothing');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('the hook denies when its runtime is missing, as it is mid-update or after a failed copy', () => {
    const root = mkdtempSync(join(tmpdir(), 'vibeguard-runtime-missing-test-'));
    try {
      mkdirSync(join(root, 'bin'), { recursive: true });
      cpSync(join(REPO_ROOT, 'bin', 'vibeguard-hook.js'), join(root, 'bin', 'vibeguard-hook.js'));
      writeFileSync(join(root, 'package.json'), '{"type":"module"}\r\n');
      const hook = spawnSync(process.execPath, [join(root, 'bin', 'vibeguard-hook.js')], {
        cwd: root,
        env: isolatedEnv(root),
        encoding: 'utf8',
        input: JSON.stringify({
          hook_event_name: 'PreToolUse',
          tool_name: 'Bash',
          tool_input: { command: 'git status' },
        }),
      });
      assert.equal(hook.status, 2, 'a missing runtime must block, not pass the call through');
      assert.match(hook.stderr, /failed closed/);
      const answer = JSON.parse(hook.stdout);
      assert.equal(answer.hookSpecificOutput.permissionDecision, 'deny');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('the hook denies when its runtime loads but is empty, as a cut-off copy leaves it', () => {
    const root = mkdtempSync(join(tmpdir(), 'vibeguard-runtime-empty-test-'));
    try {
      mkdirSync(join(root, 'bin'), { recursive: true });
      mkdirSync(join(root, 'src', 'guard'), { recursive: true });
      cpSync(join(REPO_ROOT, 'bin', 'vibeguard-hook.js'), join(root, 'bin', 'vibeguard-hook.js'));
      writeFileSync(join(root, 'src', 'guard', 'hook.js'), '');
      writeFileSync(join(root, 'package.json'), '{"type":"module"}\r\n');
      const hook = spawnSync(process.execPath, [join(root, 'bin', 'vibeguard-hook.js')], {
        cwd: root,
        env: isolatedEnv(root),
        encoding: 'utf8',
        input: JSON.stringify({
          hook_event_name: 'PreToolUse',
          tool_name: 'Bash',
          tool_input: { command: 'git status' },
        }),
      });
      assert.equal(hook.status, 2, 'an empty runtime must block, not pass the call through');
      assert.match(hook.stderr, /missing export/);
      assert.equal(JSON.parse(hook.stdout).hookSpecificOutput.permissionDecision, 'deny');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
