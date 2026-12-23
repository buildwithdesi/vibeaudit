import { discoverFiles } from './scanner.js';
import { resolveRules, unknownRuleIds } from './rules/index.js';
import { report } from './reporter.js';
import { loadConfig, getDefaultConfig } from './config.js';
import { CWE_MAP } from './data/cwe-map.js';
import { runSCA } from './sca/index.js';
import { isSuppressed, pathDisabledFor } from './suppress.js';
import { createProjectContext, collectProjectFact, applyProjectContext } from './project-context.js';
import { parseGitHubTarget, fetchRemoteConfig } from './github.js';
import { yellow, dim } from './colors.js';

function normalizeFormat(format) {
  if (format === 'md') return 'markdown';
  return format;
}

/**
 * Check whether a relative path has any path segment matching one of the ignore
 * patterns. Applied uniformly to local AND remote file sources — local discovery
 * already skips ignored directories at walk time (this is a harmless no-op there),
 * but remote sources (GitHub API) fetch everything up front, so this is the only
 * place that actually honors a project's .vibe-audit.json "ignore" list for them.
 *
 * @param {string} relativePath
 * @param {string[]} ignore
 * @returns {boolean}
 */
function isIgnoredPath(relativePath, ignore) {
  if (!ignore || ignore.length === 0) return false;
  const normalized = relativePath.replace(/\\/g, '/');
  const segments = normalized.split('/');
  return ignore.some((pattern) => {
    const name = pattern.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/$/, '');
    return name.includes('/')
      ? normalized === name || normalized.startsWith(`${name}/`)
      : segments.includes(name);
  });
}

/**
 * Run rules against a file iterator (local or remote).
 * @param {AsyncIterable} fileSource
 * @param {Array} rules
 * @param {boolean} deep
 * @param {object} [config] - resolved config (exposes customEscapers / customAuthGuards / disableForPaths to rules via file._config)
 * @returns {Promise<{ findings: Array, filesScanned: number }>}
 */
async function runRules(fileSource, rules, deep, config = {}) {
  const findings = [];
  let filesScanned = 0;
  const failedRules = new Set();

  const projectContext = createProjectContext();

  for await (const file of fileSource) {
    if (isIgnoredPath(file.relativePath, config.ignore)) continue;
    filesScanned++;
    if (deep) file._deepMode = true;
    file._config = config;

    // Cheap, and the stream is one-shot: record project-wide facts now so
    // findings can be re-scored after the loop without buffering every file.
    try {
      collectProjectFact(file, projectContext);
    } catch {
      // Never let context collection break a scan.
    }
    // Code bundled inside a skill is someone else's package: only the rules written for it run.
    const applicableRules = file._bundledDependency
      ? rules.filter((rule) => rule.bundledDependencies)
      : file._agentControl
        ? rules.filter((rule) => rule.controlPlane)
        : rules;
    for (const rule of applicableRules) {
      if (pathDisabledFor(config, rule.id, file.relativePath)) continue;
      try {
        const ruleFindings = rule.check(file) || [];
        for (const finding of ruleFindings) {
          if (!config.allowInlineSuppressions || !isSuppressed(file, finding)) findings.push(finding);
        }
      } catch {
        const key = `${rule.id}:${file.relativePath}`;
        if (!failedRules.has(key)) {
          failedRules.add(key);
          findings.push({
            ruleId: 'scan-incomplete',
            ruleName: 'Scan Incomplete',
            severity: 'warning',
            message: `${rule.id} could not analyze this file. The result is incomplete.`,
            file: file.relativePath,
            line: 0,
            fix: 'Preserve the file, report the parser failure, and rerun after the scanner can analyze it.',
          });
        }
      }
    }
  }

  return { findings: applyProjectContext(findings, projectContext), filesScanned };
}

/**
 * Run the full audit pipeline.
 *
 * @param {string} targetDir - Absolute path to project root (or display label for remote)
 * @param {Object} [cliOptions] - Options from CLI flags (override config)
 * @param {string} [cliOptions.format]
 * @param {string[]} [cliOptions.rules]
 * @param {string[]} [cliOptions.exclude]
 * @param {boolean} [cliOptions.strict]
 * @param {boolean} [cliOptions.skipSca]
 * @param {boolean} [cliOptions.osv]
 * @param {object} [cliOptions.osvOptions] - Test or embedding seam for the trusted OSV adapter
 * @param {boolean} [cliOptions.deep]
 * @param {boolean} [cliOptions.warn] - Report findings and exit 0. A thrown scan error still fails.
 * @param {AsyncIterable} [cliOptions.fileSource] - Custom file source (e.g. GitHub API). If provided, skips local file discovery.
 * @param {string[]} [cliOptions.extraIgnore] - Baseline ignore patterns merged on top of the resolved config's ignore list. Applied to every file source, so a self/portfolio scan can always exclude reports/ and test fixtures even when a remote .vibe-audit.json fetch fails open to an empty ignore list.
 * @param {import('./config.js').VibeAuditConfig} [cliOptions.config] - Pre-resolved config. Skips loadConfig()/fetchRemoteConfig() entirely (used by tests and callers that already resolved config).
 * @returns {Promise<{ findings: import('./rules/types.js').Finding[], exitCode: number }>}
 */
export async function audit(targetDir, cliOptions = {}) {
  const start = performance.now();

  // Load config. For remote scans (GitHub-fetched files), fetch the target repo's own
  // .vibe-audit.json over the API so remote runs respect the same ignore/rules/exclude
  // config a local `vibeaudit .` run would — otherwise test fixtures containing fake
  // secrets get flagged as if they were production code.
  // `cliOptions.config` lets callers (tests, or callers that already resolved config)
  // skip both the local file read and the remote API round-trip.
  let config;
  const trustTargetConfig = cliOptions.trustTargetConfig === true;
  if (cliOptions.config) {
    config = { ...cliOptions.config, allowInlineSuppressions: true };
  } else if (cliOptions.fileSource && trustTargetConfig) {
    // targetDir may be "owner/repo" (morning-scan.js) or "github://owner/repo" (CLI) — try both.
    const target = parseGitHubTarget(targetDir.replace(/^github:\/\//, '')) || parseGitHubTarget(targetDir);
    const remoteConfig = target
      ? await fetchRemoteConfig(target.owner, target.repo, { branch: cliOptions.remoteRef || 'HEAD' })
      : null;
    config = remoteConfig || getDefaultConfig();
    if (remoteConfig) {
      // stderr, not stdout — must not corrupt --format json output for CI pipelines
      console.error(yellow(dim('  Remote .vibe-audit.json applied — the scanned repo controls its own ignore/list settings.')));
    }
  } else if (!cliOptions.fileSource && trustTargetConfig) {
    config = await loadConfig(targetDir);
    config.allowInlineSuppressions = true;
  } else {
    config = getDefaultConfig();
  }

  // Baseline ignores that always apply on top of the resolved config. Remote scans
  // (GitHub API) rely on fetchRemoteConfig() to supply a repo's ignore list, but that
  // call fails open — a rate limit, 404, or an unreachable raw HEAD ref returns null and
  // falls back to getDefaultConfig()'s EMPTY ignore. That is exactly how the portfolio
  // self-scan graded its own reports/ and test fixtures as criticals. A caller-supplied
  // baseline guarantees those paths never count, regardless of whether the fetch lands.
  if (cliOptions.extraIgnore?.length) {
    config = { ...config, ignore: [...(config.ignore || []), ...cliOptions.extraIgnore] };
  }

  const format = normalizeFormat(cliOptions.format || config.format);
  const ruleIds = cliOptions.rules?.length ? cliOptions.rules : config.rules;
  const excludeIds = cliOptions.exclude?.length ? cliOptions.exclude : config.exclude;
  const strict = cliOptions.strict ?? config.strict;
  const skipSca = cliOptions.skipSca ?? false;
  const osv = cliOptions.osv ?? config.osv ?? true;
  const deep = cliOptions.deep ?? false;

  const unknown = unknownRuleIds([...(ruleIds || []), ...(excludeIds || [])]);
  if (unknown.length > 0) {
    throw new Error(`Unknown rule ID${unknown.length === 1 ? '' : 's'}: ${unknown.join(', ')}`);
  }

  // Resolve which rules to run.
  const rules = resolveRules(ruleIds, excludeIds);

  // Scan files and run rules — use custom file source or local discovery.
  const fileSource = cliOptions.fileSource || discoverFiles(targetDir, config.ignore);
  const { findings, filesScanned } = await runRules(fileSource, rules, deep, config);

  // SCA: Dependency vulnerability scanning (only for local scans).
  if (!skipSca && !cliOptions.fileSource) {
    try {
      const scaFindings = await runSCA(targetDir, {
        osv,
        osvOptions: cliOptions.osvOptions,
      });
      findings.push(...scaFindings);
    } catch {
      findings.push({
        ruleId: 'scan-incomplete',
        ruleName: 'Scan Incomplete',
        severity: 'warning',
        message: 'Dependency analysis failed. The result does not cover installed package vulnerabilities.',
        file: 'package.json',
        line: 0,
        fix: 'Repair the package-manager audit environment and rerun VibeAudit.',
      });
    }
  }

  const durationMs = Math.round(performance.now() - start);

  // Enrich findings with CWE/CVSS/OWASP metadata.
  for (const f of findings) {
    const meta = CWE_MAP[f.ruleId];
    if (meta) {
      f.cweId ??= meta.cweId;
      f.cvssScore ??= meta.cvssScore;
      f.owaspCategory ??= meta.owaspCategory;
    }
  }

  // Sort: criticals first, then warnings, then info.
  const severityOrder = { critical: 0, warning: 1, info: 2 };
  findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

  // Report.
  await report(findings, format, {
    filesScanned,
    rulesRun: rules.length,
    durationMs,
    targetDir,
  });

  // Exit code: 1 if criticals found, 1 if warnings + strict mode, 0 otherwise.
  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasWarning = findings.some((f) => f.severity === 'warning');
  const exitCode = cliOptions.warn ? 0 : (hasCritical ? 1 : strict && hasWarning ? 1 : 0);

  return { findings, exitCode };
}
