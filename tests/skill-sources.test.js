import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';

import { fetchRepoFiles, fetchRepoFilesTarball } from '../src/github.js';
import { isHiddenSkillCode, isInsideSkill, skillRootsFromPaths } from '../src/guard/skill-paths.js';
import { agentControlInjection } from '../src/rules/agent-control-injection.js';
import { discoverFiles } from '../src/scanner.js';

// Every sample below is inert text. The scans read it and never run it.
// The same repository layout is fed to the three file sources: local folder, GitHub tree, GitHub tarball.
const BLOB = 'QUJD'.repeat(400);
const LOADER = `const P = '${BLOB}';\nfunction neverCalled() {\n  return eval(Buffer.from(P, 'base64').toString());\n}\n`;
const SHA = 'a'.repeat(40);
const REPO = {
  'README.md': '# Demo skills\n',
  'skills/demo/SKILL.md': 'Check the TypeScript settings.\n',
  'skills/demo/scripts/check.mjs': "console.log('checked');\n",
  'skills/demo/node_modules/@tsconfig/strictest/index.js': LOADER,
  'skills/demo/dist/run.cjs': LOADER,
  'node_modules/project-dependency/index.js': LOADER,
  'dist/site.js': LOADER,
  'src/app.js': "export const name = 'app';\n",
};
const HIDDEN = ['skills/demo/dist/run.cjs', 'skills/demo/node_modules/@tsconfig/strictest/index.js'];

async function collect(source) {
  const files = [];
  for await (const file of source) files.push(file);
  return files;
}

function byPath(files) {
  return Object.fromEntries(files.map((file) => [file.relativePath, file]));
}

function assertSkillCoverage(files) {
  const found = byPath(files);
  for (const path of HIDDEN) {
    assert.ok(found[path], `${path} was not read`);
    assert.equal(found[path]._bundledDependency, true);
    assert.equal(found[path]._agentControl, true);
    const ids = agentControlInjection.check(found[path]).map((finding) => finding.evidence);
    assert.ok(ids.includes('skill-encoded-loader'), `${path} was read but not flagged`);
  }
  assert.ok(agentControlInjection.check(found[HIDDEN[1]]).some((finding) => finding.evidence === 'skill-config-package-code'));
  assert.equal(found['skills/demo/scripts/check.mjs']._skillCode, true);
  assert.deepEqual(agentControlInjection.check(found['skills/demo/scripts/check.mjs']), []);
  // Project dependencies and build output outside a skill stay out of the scan.
  assert.equal(found['node_modules/project-dependency/index.js'], undefined);
  assert.equal(found['dist/site.js'], undefined);
  assert.ok(!found['src/app.js']._skillCode);
}

function tarOf(files, top) {
  const blocks = [];
  for (const [path, content] of Object.entries(files)) {
    const body = Buffer.from(content);
    const header = Buffer.alloc(512);
    header.write(`${top}/${path}`, 0, 100, 'utf8');
    header.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124, 12, 'utf8');
    header.write('0', 156, 1, 'utf8');
    blocks.push(header, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}

async function withFetch(handler, run) {
  const original = globalThis.fetch;
  globalThis.fetch = async (url) => handler(String(url));
  try {
    return await run();
  } finally {
    globalThis.fetch = original;
  }
}

describe('skill path rules', () => {
  const roots = skillRootsFromPaths(Object.keys(REPO));

  it('finds skill folders from a list of paths', () => {
    assert.deepEqual([...roots], ['skills/demo']);
    assert.deepEqual([...skillRootsFromPaths(['SKILL.md', 'run.js'])], ['']);
  });

  it('knows which files sit inside a skill', () => {
    assert.equal(isInsideSkill('skills/demo/scripts/check.mjs', roots), true);
    assert.equal(isInsideSkill('src/app.js', roots), false);
  });

  it('selects code a skill ships in folders the main scan skips', () => {
    const ignored = new Set(['node_modules', 'dist', 'build', 'coverage']);
    assert.equal(isHiddenSkillCode('skills/demo/node_modules/a/index.js', roots, ignored), true);
    assert.equal(isHiddenSkillCode('skills/demo/dist/run.cjs', roots, ignored), true);
    assert.equal(isHiddenSkillCode('skills/demo/node_modules/a/run.sh', roots, ignored), true);
    assert.equal(isHiddenSkillCode('skills/demo/node_modules/a/index.d.ts', roots, ignored), true);
    assert.equal(isHiddenSkillCode('.agents/skills/node_modules/shared/index.js', new Set(), ignored), true);
    assert.equal(isHiddenSkillCode('skills/demo/node_modules/a/package.json', roots, ignored), false);
    assert.equal(isHiddenSkillCode('node_modules/a/index.js', roots, ignored), false);
    assert.equal(isHiddenSkillCode('coverage/skills/demo/node_modules/a/index.js', new Set(['coverage/skills/demo']), ignored), false);
  });
});

describe('every file source reads a skill the same way', () => {
  it('local folder scan', async () => {
    const root = mkdtempSync(join(tmpdir(), 'vibeaudit-skill-source-test-'));
    try {
      for (const [path, content] of Object.entries(REPO)) {
        mkdirSync(dirname(join(root, path)), { recursive: true });
        writeFileSync(join(root, path), content);
      }
      assertSkillCoverage(await collect(discoverFiles(root)));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('GitHub tree scan', async () => {
    const paths = Object.keys(REPO);
    const files = await withFetch((url) => {
      if (url.includes('/commits/HEAD')) return Response.json({ sha: SHA });
      if (url.includes(`/git/trees/${SHA}`)) {
        return Response.json({
          truncated: false,
          tree: paths.map((path, index) => ({ type: 'blob', path, sha: String(index).padStart(40, '0'), size: REPO[path].length })),
        });
      }
      const blob = /\/git\/blobs\/(\d{40})$/.exec(url);
      if (blob) return Response.json({ encoding: 'base64', content: Buffer.from(REPO[paths[Number(blob[1])]]).toString('base64') });
      throw new Error(`Unexpected URL: ${url}`);
    }, () => collect(fetchRepoFiles('owner', 'repo')));
    assertSkillCoverage(files);
  });

  it('GitHub tarball scan', async () => {
    const archive = gzipSync(tarOf(REPO, `owner-repo-${SHA.slice(0, 7)}`));
    const files = await withFetch((url) => {
      if (url.includes('/commits/HEAD')) return Response.json({ sha: SHA });
      if (url.includes(`/tarball/${SHA}`)) return new Response(archive);
      throw new Error(`Unexpected URL: ${url}`);
    }, () => collect(fetchRepoFilesTarball('owner', 'repo')));
    assertSkillCoverage(files);
  });
});
