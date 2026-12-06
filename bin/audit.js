#!/usr/bin/env node

import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { audit } from '../src/engine.js';
import { compareReports } from '../src/diff.js';
import { toMarkdown, toSarif, toText } from '../src/format.js';
import { autoImportPolicy, importMcpConfig, importToolManifest } from '../src/importers.js';
import { SEVERITY_ORDER } from '../src/policy.js';
import { RULE_METADATA } from '../src/rules.js';
import { MAX_INPUT_BYTES, ValidationError } from '../src/validate.js';

const VALID_FORMATS = new Set(['text', 'markdown', 'json', 'sarif']);
const VALID_FAIL_ON = new Set(['critical', 'high', 'medium', 'low']);
const VALID_IMPORTS = new Set(['auto', 'native', 'mcp', 'tools']);

function printUsage() {
  process.stderr.write(
    'Usage: audit <file.json> [--format text|markdown|json|sarif] [--fail-on critical|high|medium|low] [--baseline <prev.json>] [--import auto|native|mcp|tools] [--list-rules] [--init-ci]\n'
  );
}

function printCiWorkflow() {
  process.stdout.write(
    `name: Agent Permission Audit\n\non:\n  push:\n    branches: [main]\n  pull_request:\n\njobs:\n  audit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n        with:\n          node-version: "22"\n      - name: Run Agent Permission Audit (SARIF)\n        run: node bin/audit.js examples/safer.json --format sarif --fail-on high > audit.sarif\n      - name: Upload SARIF to GitHub Code Scanning\n        if: always()\n        uses: github/codeql-action/upload-sarif@v3\n        with:\n          sarif_file: audit.sarif\n`
  );
}

function matchOption(arg, flagName, argv, index) {
  if (arg === flagName) {
    return { matched: true, value: argv[index + 1], nextIndex: index + 1 };
  }
  if (arg.startsWith(`${flagName}=`)) {
    return { matched: true, value: arg.slice(flagName.length + 1), nextIndex: index };
  }
  return { matched: false };
}

function parseArgs(argv) {
  let file = null;
  let format = 'text';
  let failOn = null;
  let baseline = null;
  let importMode = 'native';

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') return { help: true };
    if (arg === '--list-rules') return { listRules: true };
    if (arg === '--init-ci') return { initCi: true };

    const fmtOpt = matchOption(arg, '--format', argv, i);
    if (fmtOpt.matched) {
      i = fmtOpt.nextIndex;
      if (!fmtOpt.value || !VALID_FORMATS.has(fmtOpt.value)) {
        return { error: `Invalid --format "${fmtOpt.value ?? ''}". Use text, markdown, json, or sarif.` };
      }
      format = fmtOpt.value;
      continue;
    }

    const failOpt = matchOption(arg, '--fail-on', argv, i);
    if (failOpt.matched) {
      i = failOpt.nextIndex;
      if (!failOpt.value || !VALID_FAIL_ON.has(failOpt.value)) {
        return { error: `Invalid --fail-on "${failOpt.value ?? ''}". Use critical, high, medium, or low.` };
      }
      failOn = failOpt.value;
      continue;
    }

    const baseOpt = matchOption(arg, '--baseline', argv, i);
    if (baseOpt.matched) {
      i = baseOpt.nextIndex;
      if (!baseOpt.value) return { error: 'Missing file path after --baseline.' };
      baseline = baseOpt.value;
      continue;
    }

    const impOpt = matchOption(arg, '--import', argv, i);
    if (impOpt.matched) {
      i = impOpt.nextIndex;
      if (!impOpt.value || !VALID_IMPORTS.has(impOpt.value)) {
        return { error: `Invalid --import "${impOpt.value ?? ''}". Use auto, native, mcp, or tools.` };
      }
      importMode = impOpt.value;
      continue;
    }

    if (arg.startsWith('-')) return { error: `Unknown option "${arg}".` };
    if (file !== null) return { error: `Unexpected extra argument "${arg}".` };
    file = arg;
  }

  if (!file) {
    return { error: 'Missing required <file.json> argument.' };
  }

  return { file, format, failOn, baseline, importMode, help: false };
}

function exceedsThreshold(report, failOn) {
  if (!failOn) return false;
  const threshold = SEVERITY_ORDER[failOn];
  for (const agent of report.agents) {
    for (const finding of agent.findings) {
      if (SEVERITY_ORDER[finding.severity] <= threshold) {
        return true;
      }
    }
  }
  return false;
}

async function readAndAuditFile(fileArg, importMode = 'native') {
  const resolvedPath = path.resolve(process.cwd(), fileArg);

  let fileStats;
  try {
    fileStats = await stat(resolvedPath);
  } catch (err) {
    return { error: `cannot read "${fileArg}" (${err.code || err.message}).` };
  }

  if (!fileStats.isFile()) {
    return { error: `"${fileArg}" is not a regular file.` };
  }

  if (fileStats.size > MAX_INPUT_BYTES) {
    return { error: `"${fileArg}" exceeds the ${MAX_INPUT_BYTES} byte limit.` };
  }

  let raw;
  try {
    raw = await readFile(resolvedPath, 'utf8');
  } catch (err) {
    return { error: `failed reading "${fileArg}" (${err.message}).` };
  }

  try {
    let inputForAudit = raw;
    if (importMode === 'mcp') {
      inputForAudit = importMcpConfig(raw).policy;
    } else if (importMode === 'tools') {
      inputForAudit = importToolManifest(raw).policy;
    } else if (importMode === 'auto') {
      inputForAudit = autoImportPolicy(raw).policy;
    }
    return { report: audit(inputForAudit) };
  } catch (err) {
    return {
      error: err.message,
      isValidation: err instanceof ValidationError,
    };
  }
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help) {
    printUsage();
    process.exitCode = 0;
    return;
  }
  if (parsed.listRules) {
    for (const rule of RULE_METADATA) {
      process.stdout.write(`${rule.id} [${rule.severity}] — ${rule.condition}\n`);
    }
    process.exitCode = 0;
    return;
  }
  if (parsed.initCi) {
    printCiWorkflow();
    process.exitCode = 0;
    return;
  }
  if (parsed.error) {
    process.stderr.write(`Error: ${parsed.error}\n`);
    printUsage();
    process.exitCode = 2;
    return;
  }

  const targetRes = await readAndAuditFile(parsed.file, parsed.importMode);
  if (targetRes.error) {
    process.stderr.write(
      targetRes.isValidation ? `${targetRes.error}\n` : `Error: ${targetRes.error}\n`
    );
    process.exitCode = 2;
    return;
  }

  const report = targetRes.report;

  if (parsed.baseline) {
    const baseRes = await readAndAuditFile(parsed.baseline, parsed.importMode);
    if (baseRes.error) {
      process.stderr.write(
        baseRes.isValidation ? `${baseRes.error}\n` : `Error: ${baseRes.error}\n`
      );
      process.exitCode = 2;
      return;
    }
    report.baseline_comparison = compareReports(baseRes.report, report);
  }

  if (parsed.format === 'sarif') {
    process.stdout.write(`${JSON.stringify(toSarif(report, parsed.file), null, 2)}\n`);
  } else if (parsed.format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (parsed.format === 'markdown') {
    process.stdout.write(`${toMarkdown(report)}\n`);
  } else {
    process.stdout.write(`${toText(report)}\n`);
  }

  process.exitCode = exceedsThreshold(report, parsed.failOn) ? 1 : 0;
}

await main();
