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

const OPTION_VALIDATORS = Object.freeze({
  '--format': {
    key: 'format',
    valid: VALID_FORMATS,
    err: (val) => `Invalid --format "${val ?? ''}". Use text, markdown, json, or sarif.`,
  },
  '--fail-on': {
    key: 'failOn',
    valid: VALID_FAIL_ON,
    err: (val) => `Invalid --fail-on "${val ?? ''}". Use critical, high, medium, or low.`,
  },
  '--import': {
    key: 'importMode',
    valid: VALID_IMPORTS,
    err: (val) => `Invalid --import "${val ?? ''}". Use auto, native, mcp, or tools.`,
  },
});

function parseArgs(argv) {
  const opts = { file: null, format: 'text', failOn: null, baseline: null, importMode: 'native', help: false };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') return { help: true };
    if (arg === '--list-rules') return { listRules: true };
    if (arg === '--init-ci') return { initCi: true };

    const eqIdx = arg.indexOf('=');
    const flagName = eqIdx >= 0 ? arg.slice(0, eqIdx) : arg;

    if (flagName === '--baseline') {
      const baseOpt = matchOption(arg, '--baseline', argv, i);
      i = baseOpt.nextIndex;
      if (!baseOpt.value) return { error: 'Missing file path after --baseline.' };
      opts.baseline = baseOpt.value;
      continue;
    }

    const spec = Object.hasOwn(OPTION_VALIDATORS, flagName) ? OPTION_VALIDATORS[flagName] : null;
    if (spec) {
      const matched = matchOption(arg, flagName, argv, i);
      i = matched.nextIndex;
      if (!matched.value || !spec.valid.has(matched.value)) {
        return { error: spec.err(matched.value) };
      }
      opts[spec.key] = matched.value;
      continue;
    }

    if (arg.startsWith('-')) return { error: `Unknown option "${arg}".` };
    if (opts.file !== null) return { error: `Unexpected extra argument "${arg}".` };
    opts.file = arg;
  }

  if (!opts.file) {
    return { error: 'Missing required <file.json> argument.' };
  }

  return opts;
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

const FORMATTERS = Object.freeze({
  sarif: (report, file) => JSON.stringify(toSarif(report, file), null, 2),
  json: (report) => JSON.stringify(report, null, 2),
  markdown: (report) => toMarkdown(report),
  text: (report) => toText(report),
});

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

  const formatter = FORMATTERS[parsed.format] || FORMATTERS.text;
  process.stdout.write(`${formatter(report, parsed.file)}\n`);

  process.exitCode = exceedsThreshold(report, parsed.failOn) ? 1 : 0;
}

await main();
