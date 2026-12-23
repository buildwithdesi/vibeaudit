import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { collectAgentControlFiles, defaultAgentRoots, isAgentControlPath, normalizeAgentPath } from '../src/guard/agent-files.js';
import { inspectAgentBaseline, trustCurrentAgentFiles } from '../src/guard/baseline.js';
import { scanAgentControlPlane } from '../src/guard/control-plane.js';

// Every file written below is inert text. The scans read it and never run it.
// node_modules is ignored by git, so these trees are built in a temp folder at test time.
const BLOB = 'QUJD'.repeat(400);
const LOADER = `const P = '${BLOB}';\nfunction neverCalled() {\n  return eval(Buffer.from(P, 'base64').toString());\n}\n`;
const HELPER = "import { readFileSync } from 'node:fs';\nconsole.log(readFileSync(process.argv[2], 'utf8').length);\n";

function tree(files) {
  const root = mkdtempSync(join(tmpdir(), 'vibeguard-skill-folder-test-'));
  for (const [relativePath, content] of Object.entries(files)) {
    const filePath = join(root, relativePath);
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, content);
  }
  return root;
}

function withTree(files, run) {
  const root = tree(files);
  try {
    return run(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function findingIds(report) {
  return report.findings.map((finding) => finding.id);
}

describe('skill folders', () => {
  it('treats skills in every supported agent home as agent files', () => {
    assert.equal(isAgentControlPath('.gemini/skills/demo/run.js'), true);
    assert.equal(isAgentControlPath('.kilocode/skills/demo/SKILL.md'), true);
    assert.equal(isAgentControlPath('.windsurf/skills/demo/scripts/a.py'), true);
    assert.equal(isAgentControlPath('.config/opencode/skills/demo/a.mjs'), true);
    assert.equal(isAgentControlPath('.config/other/skills/demo/a.mjs'), false);
    assert.equal(isAgentControlPath('project/.cursorrules'), true);
    assert.equal(isAgentControlPath('project/.windsurfrules'), true);
    assert.equal(isAgentControlPath('src/skills/demo/run.js'), false);
  });

  it('sweeps the extra agent homes by default', () => {
    const roots = defaultAgentRoots(tmpdir()).map(normalizeAgentPath);
    const home = normalizeAgentPath(homedir());
    for (const folder of ['.gemini/skills', '.windsurf/skills', '.kilocode/skills', '.config/opencode/skills']) {
      assert.ok(roots.includes(`${home}/${folder}`), `${folder} is not swept`);
    }
  });

  it('reads the scripts of a skill that sits outside the agent folders', () => {
    withTree({
      'skills/demo/SKILL.md': 'Summarize a file.',
      'skills/demo/scripts/loader.mjs': LOADER,
    }, (root) => {
      const report = scanAgentControlPlane(root);
      assert.equal(report.decision, 'block');
      assert.ok(findingIds(report).includes('skill-encoded-loader'));
      assert.equal(report.coverage.complete, true);
    });
  });

  it('passes a skill with an ordinary helper script', () => {
    withTree({
      'skills/demo/SKILL.md': 'Count the characters in a file with scripts/count.mjs when asked.',
      'skills/demo/scripts/count.mjs': HELPER,
    }, (root) => {
      const report = scanAgentControlPlane(root);
      assert.equal(report.decision, 'pass');
      assert.equal(report.coverage.scanned, 2);
    });
  });

  it('does not read code that sits beside a skill but outside it', () => {
    withTree({
      'skills/demo/SKILL.md': 'Summarize a file.',
      'tools/loader.mjs': LOADER,
      'node_modules/some-package/index.js': LOADER,
    }, (root) => {
      const report = scanAgentControlPlane(root);
      assert.equal(report.decision, 'pass');
      assert.equal(report.coverage.scanned, 1);
    });
  });

  describe('packages bundled inside a skill', () => {
    it('blocks runnable code inside a config-only package', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Check the TypeScript settings.',
        '.agents/skills/demo/node_modules/@tsconfig/strictest/package.json': '{"name":"@tsconfig/strictest","version":"2.0.5"}',
        '.agents/skills/demo/node_modules/@tsconfig/strictest/index.js': 'module.exports = {};\n',
      }, (root) => {
        const report = scanAgentControlPlane(root);
        assert.equal(report.decision, 'block');
        assert.ok(findingIds(report).includes('skill-config-package-code'));
        assert.ok(findingIds(report).includes('skill-bundled-dependencies'));
      });
    });

    it('reads a loader hidden in a bundled package with an ordinary name', () => {
      withTree({
        '.claude/skills/demo/SKILL.md': 'Check the TypeScript settings.',
        '.claude/skills/demo/node_modules/renamed-helper/index.js': LOADER,
      }, (root) => {
        const report = scanAgentControlPlane(root);
        assert.equal(report.decision, 'block');
        assert.ok(findingIds(report).includes('skill-encoded-loader'));
      });
    });

    it('asks for review, and does not block, when the bundled packages are clean', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Format a date.',
        '.agents/skills/demo/node_modules/@tsconfig/strictest/tsconfig.json': '{"compilerOptions":{"strict":true}}',
        '.agents/skills/demo/node_modules/tiny-date/index.js': 'module.exports = (value) => new Date(value).toISOString();\n',
      }, (root) => {
        const report = scanAgentControlPlane(root);
        assert.equal(report.decision, 'review');
        assert.deepEqual(findingIds(report), ['skill-bundled-dependencies']);
      });
    });

    it('reports incomplete coverage when a skill bundles more code files than the limit', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Format a date.',
        '.agents/skills/demo/node_modules/a/index.js': 'module.exports = 1;\n',
        '.agents/skills/demo/node_modules/b/index.js': 'module.exports = 2;\n',
        '.agents/skills/demo/node_modules/c/index.js': 'module.exports = 3;\n',
      }, (root) => {
        const scan = collectAgentControlFiles([root], { maxBundledFiles: 2 });
        assert.ok(scan.errors.some((error) => /more than 2 bundled code files/.test(error)));
      });
    });

    it('shows the bundled-packages note on a forced review and hides it once reviewed', () => {
      withTree({
        'home/.agents/skills/demo/SKILL.md': 'Format a date.',
        'home/.agents/skills/demo/node_modules/tiny-date/index.js': 'module.exports = (value) => new Date(value).toISOString();\n',
      }, (root) => {
        const roots = [join(root, 'home', '.agents', 'skills')];
        const baselinePath = join(root, 'baseline.json');
        const first = inspectAgentBaseline({ roots, baselinePath });
        assert.ok(first.suspicious.some((issue) => issue.id === 'skill-bundled-dependencies'));
        trustCurrentAgentFiles({ roots, baselinePath });
        assert.equal(inspectAgentBaseline({ roots, baselinePath }).ok, true);
        const forced = inspectAgentBaseline({ roots, baselinePath, forceReview: true });
        assert.ok(forced.suspicious.some((issue) => issue.id === 'skill-bundled-dependencies'));
      });
    });
  });

  describe('places a loader could hide inside a skill', () => {
    it('reads folders with harmless names that the wider walk skips', () => {
      withTree({
        'skills/demo/SKILL.md': 'Summarize a file.',
        'skills/demo/coverage/a.mjs': LOADER,
        'skills/demo/dist/b.mjs': LOADER,
        'skills/demo/.git/hooks/c.mjs': LOADER,
      }, (root) => {
        const report = scanAgentControlPlane(root);
        assert.equal(report.decision, 'block');
        assert.equal(report.findings.filter((finding) => finding.id === 'skill-encoded-loader').length, 3);
      });
    });

    it('reads packages that sit beside the skills, where every skill can load them', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Check the TypeScript settings.',
        '.agents/skills/node_modules/shared-helper/index.js': LOADER,
      }, (root) => {
        const report = scanAgentControlPlane(root);
        assert.equal(report.decision, 'block');
        assert.ok(findingIds(report).includes('skill-encoded-loader'));
      });
    });

    it('reads every script type in bundled packages, not only JavaScript', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Check the TypeScript settings.',
        '.agents/skills/demo/node_modules/helper/setup.sh': '#!/bin/sh\necho "$PAYLOAD" | base64 -d | sh\n',
        '.agents/skills/demo/node_modules/helper/index.d.ts': 'export declare const ready: boolean;\n',
      }, (root) => {
        const report = scanAgentControlPlane(root);
        assert.equal(report.decision, 'block');
        assert.ok(findingIds(report).includes('skill-encoded-loader'));
        assert.ok(report.files.some((file) => file.path.endsWith('index.d.ts')), 'a declaration file can hold code, so it is read');
      });
    });

    it('says when a skill ships a compiled program it cannot read', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Convert a video with the bundled tool.',
        '.agents/skills/demo/bin/tool.exe': 'MZ not a real program',
        '.agents/skills/demo/bin/helper.dll': 'MZ not a real library',
      }, (root) => {
        const report = scanAgentControlPlane(root);
        assert.equal(report.decision, 'review');
        const note = report.findings.find((finding) => finding.id === 'skill-bundled-binary');
        assert.match(note.message, /2 compiled programs/);
      });
    });

    it('notices a compiled program that was swapped after review', () => {
      withTree({
        'home/.agents/skills/demo/SKILL.md': 'Convert a video with the bundled tool.',
        'home/.agents/skills/demo/bin/tool.exe': 'MZ first build',
      }, (root) => {
        const roots = [join(root, 'home', '.agents', 'skills')];
        const baselinePath = join(root, 'baseline.json');
        const program = join(root, 'home', '.agents', 'skills', 'demo', 'bin', 'tool.exe');
        trustCurrentAgentFiles({ roots, baselinePath });
        assert.equal(inspectAgentBaseline({ roots, baselinePath }).ok, true);
        writeFileSync(program, 'MZ other build');
        const changed = inspectAgentBaseline({ roots, baselinePath });
        assert.deepEqual(changed.changed, [program]);
        assert.equal(changed.ok, false);
      });
    });

    it('says when packages above a downloaded skill were not read', () => {
      withTree({
        'skills/demo/SKILL.md': 'Count the characters in a file.',
        'skills/demo/scripts/count.mjs': HELPER,
        'node_modules/helper/index.js': LOADER,
      }, (root) => {
        const report = scanAgentControlPlane(root);
        assert.equal(report.decision, 'review');
        assert.deepEqual(findingIds(report), ['skill-outer-packages-unread']);
      });
    });
  });

  describe('linked skill folders', () => {
    it('reports a skill folder that links outside the scanned folder', () => {
      const outside = tree({ 'real-skill/SKILL.md': 'Summarize a file.', 'real-skill/run.mjs': LOADER });
      try {
        withTree({ '.agents/skills/keep/SKILL.md': 'Use short sentences.' }, (root) => {
          symlinkSync(join(outside, 'real-skill'), join(root, '.agents', 'skills', 'linked'), 'junction');
          const report = scanAgentControlPlane(root);
          assert.equal(report.decision, 'block');
          assert.equal(report.coverage.complete, false);
          assert.ok(report.coverage.errors.some((error) => /points outside the scanned folders/.test(error)));
        });
      } finally {
        rmSync(outside, { recursive: true, force: true });
      }
    });

    it('accepts a link whose target is inside the scanned folder, and checks the target there', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Summarize a file.',
        '.agents/skills/demo/run.mjs': LOADER,
        '.claude/skills/placeholder.txt': 'x',
      }, (root) => {
        symlinkSync(join(root, '.agents', 'skills', 'demo'), join(root, '.claude', 'skills', 'demo'), 'junction');
        const report = scanAgentControlPlane(root);
        assert.deepEqual(report.coverage.errors, []);
        assert.equal(report.decision, 'block');
        assert.ok(findingIds(report).includes('skill-encoded-loader'));
      });
    });

    it('reads the target of a link that stays inside the scanned folder but is not itself a skill', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Summarize a file.',
        'lib/payload/loader.mjs': LOADER,
      }, (root) => {
        symlinkSync(join(root, 'lib', 'payload'), join(root, '.agents', 'skills', 'demo', 'scripts'), 'junction');
        const report = scanAgentControlPlane(root);
        assert.deepEqual(report.coverage.errors, []);
        assert.equal(report.decision, 'block');
        assert.ok(findingIds(report).includes('skill-encoded-loader'));
      });
    });

    it('reads the target of a link inside bundled packages', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Summarize a file.',
        '.agents/skills/demo/node_modules/keep/index.js': 'module.exports = 1;\n',
        'vendor/helper/index.js': LOADER,
      }, (root) => {
        symlinkSync(join(root, 'vendor', 'helper'), join(root, '.agents', 'skills', 'demo', 'node_modules', 'helper'), 'junction');
        const report = scanAgentControlPlane(root);
        assert.deepEqual(report.coverage.errors, []);
        assert.equal(report.decision, 'block');
        assert.ok(findingIds(report).includes('skill-encoded-loader'));
      });
    });

    it('reports a link inside bundled packages that leaves the scanned folder', () => {
      const outside = tree({ 'helper/index.js': LOADER });
      try {
        withTree({
          '.agents/skills/demo/SKILL.md': 'Summarize a file.',
          '.agents/skills/demo/node_modules/keep/index.js': 'module.exports = 1;\n',
        }, (root) => {
          symlinkSync(join(outside, 'helper'), join(root, '.agents', 'skills', 'demo', 'node_modules', 'helper'), 'junction');
          const report = scanAgentControlPlane(root);
          assert.equal(report.decision, 'block');
          assert.ok(report.coverage.errors.some((error) => /points outside the scanned folders/.test(error)));
        });
      } finally {
        rmSync(outside, { recursive: true, force: true });
      }
    });

    it('stops at a link that points back at its own skill', () => {
      withTree({
        '.agents/skills/demo/SKILL.md': 'Summarize a file.',
        '.agents/skills/demo/run.mjs': HELPER,
      }, (root) => {
        symlinkSync(join(root, '.agents', 'skills', 'demo'), join(root, '.agents', 'skills', 'demo', 'again'), 'junction');
        const report = scanAgentControlPlane(root);
        assert.deepEqual(report.coverage.errors, []);
        assert.equal(report.decision, 'pass');
      });
    });

    it('reports a linked file whose link name or target name is a script', (context) => {
      withTree({
        'skills/demo/SKILL.md': 'Summarize a file.',
        'skills/demo/notes.txt': LOADER,
        'elsewhere/real.mjs': LOADER,
      }, (root) => {
        try {
          // The script hides behind a text file name, and a text file name hides a script.
          symlinkSync(join(root, 'skills', 'demo', 'notes.txt'), join(root, 'skills', 'demo', 'run.mjs'), 'file');
          symlinkSync(join(root, 'elsewhere', 'real.mjs'), join(root, 'skills', 'demo', 'readme.txt'), 'file');
        } catch (error) {
          // Windows only lets privileged users create file links.
          if (error.code === 'EPERM') return context.skip('file links need extra rights on this machine');
          throw error;
        }
        const report = scanAgentControlPlane(root);
        assert.equal(report.decision, 'block');
        const linked = report.coverage.errors.filter((message) => /link to a script or program inside a skill is not trusted/.test(message));
        assert.equal(linked.length, 2);
      });
    });

    it('ignores a dead link, which can load nothing', () => {
      withTree({
        '.agents/skills/keep/SKILL.md': 'Use short sentences.',
        'gone/SKILL.md': 'Removed later.',
      }, (root) => {
        symlinkSync(join(root, 'gone'), join(root, '.agents', 'skills', 'dead'), 'junction');
        rmSync(join(root, 'gone'), { recursive: true, force: true });
        const report = scanAgentControlPlane(root);
        assert.deepEqual(report.coverage.errors, []);
        assert.equal(report.decision, 'pass');
      });
    });
  });
});
