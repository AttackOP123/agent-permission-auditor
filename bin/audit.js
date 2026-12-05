#!/usr/bin/env node

import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { audit } from '../src/engine.js';
import { toMarkdown, toText } from '../src/format.js';
import { SEVERITY_ORDER } from '../src/policy.js';
import { MAX_INPUT_BYTES, ValidationError } from '../src/validate.js';

const VALID_FORMATS = new Set(['text', 'markdown', 'json']);
const VALID_FAIL_ON = new Set(['critical', 'high', 'medium', 'low']);

function printUsage() {
  process.stderr.write(
    'Usage: audit <file.json> [--format text|markdown|json] [--fail-on critical|high|medium|low]\n'
  );
}

function parseArgs(argv) {
  let file = null;
  let format = 'text';
  let failOn = null;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      return { help: true };
    }
    if (arg === '--format' || arg.startsWith('--format=')) {
      const value = arg.includes('=') ? arg.split('=')[1] : argv[++i];
      if (!value || !VALID_FORMATS.has(value)) {
        return { error: `Invalid --format "${value ?? ''}". Use text, markdown, or json.` };
      }
      format = value;
      continue;
    }
    if (arg === '--fail-on' || arg.startsWith('--fail-on=')) {
      const value = arg.includes('=') ? arg.split('=')[1] : argv[++i];
      if (!value || !VALID_FAIL_ON.has(value)) {
        return { error: `Invalid --fail-on "${value ?? ''}". Use critical, high, medium, or low.` };
      }
      failOn = value;
      continue;
    }
    if (arg.startsWith('-')) {
      return { error: `Unknown option "${arg}".` };
    }
    if (file !== null) {
      return { error: `Unexpected extra argument "${arg}".` };
    }
    file = arg;
  }

  if (!file) {
    return { error: 'Missing required <file.json> argument.' };
  }

  return { file, format, failOn, help: false };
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

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help) {
    printUsage();
    process.exitCode = 0;
    return;
  }
  if (parsed.error) {
    process.stderr.write(`Error: ${parsed.error}\n`);
    printUsage();
    process.exitCode = 2;
    return;
  }

  const resolvedPath = path.resolve(process.cwd(), parsed.file);

  let fileStats;
  try {
    fileStats = await stat(resolvedPath);
  } catch (err) {
    process.stderr.write(`Error: cannot read "${parsed.file}" (${err.code || err.message}).\n`);
    process.exitCode = 2;
    return;
  }

  if (!fileStats.isFile()) {
    process.stderr.write(`Error: "${parsed.file}" is not a regular file.\n`);
    process.exitCode = 2;
    return;
  }

  if (fileStats.size > MAX_INPUT_BYTES) {
    process.stderr.write(
      `Error: "${parsed.file}" exceeds the ${MAX_INPUT_BYTES} byte limit.\n`
    );
    process.exitCode = 2;
    return;
  }

  let raw;
  try {
    raw = await readFile(resolvedPath, 'utf8');
  } catch (err) {
    process.stderr.write(`Error: failed reading "${parsed.file}" (${err.message}).\n`);
    process.exitCode = 2;
    return;
  }

  let report;
  try {
    report = audit(raw);
  } catch (err) {
    if (err instanceof ValidationError) {
      process.stderr.write(`${err.message}\n`);
    } else {
      process.stderr.write(`Error: ${err.message}\n`);
    }
    process.exitCode = 2;
    return;
  }

  if (parsed.format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (parsed.format === 'markdown') {
    process.stdout.write(`${toMarkdown(report)}\n`);
  } else {
    process.stdout.write(`${toText(report)}\n`);
  }

  process.exitCode = exceedsThreshold(report, parsed.failOn) ? 1 : 0;
}

await main();
