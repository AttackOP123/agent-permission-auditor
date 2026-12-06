/**
 * Zero-dependency static syntax and code-hygiene checker across all repository JS files.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');
const TARGET_DIRS = ['bin', 'scripts', 'server', 'src', 'web', 'test'];
const UNSAFE_PATTERNS = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval)\b|\bnew\s+Function\b/;

function collectJsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectJsFiles(full));
    } else if (entry.name.endsWith('.js')) {
      out.push(full);
    }
  }
  return out;
}

/**
 * Checks syntax and static safety invariants across all target JS directories.
 * @param {string} [rootDir]
 * @returns {{ checked: number, errors: string[] }}
 */
export function runQualityChecks(rootDir = ROOT_DIR) {
  const files = TARGET_DIRS.flatMap((dir) => collectJsFiles(path.join(rootDir, dir)));
  const errors = [];

  for (const file of files) {
    const rel = path.relative(rootDir, file);
    try {
      execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
    } catch (err) {
      errors.push(`${rel}: syntax error (${err.message})`);
    }

    if (rel.startsWith(`web${path.sep}`)) {
      const source = readFileSync(file, 'utf8');
      if (UNSAFE_PATTERNS.test(source)) {
        errors.push(`${rel}: contains forbidden unsafe DOM/eval API`);
      }
    }
  }

  return { checked: files.length, errors };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { checked, errors } = runQualityChecks();
  if (errors.length > 0) {
    process.stderr.write(`Quality check failed:\n- ${errors.join('\n- ')}\n`);
    process.exitCode = 1;
  } else {
    process.stdout.write(`Quality check passed across ${checked} JS modules.\n`);
  }
}
