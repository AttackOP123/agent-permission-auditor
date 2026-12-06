/**
 * Assembles the static publish directory (_site/) for Netlify or static CDN hosting.
 * Copies only web/, src/, and examples/ without modifying source files.
 */

import { cpSync, mkdirSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_ROOT = path.resolve(__dirname, '..');

/**
 * Builds the static site directory from web/, src/, and examples/.
 * @param {string} [rootDir]
 * @param {string} [outDir]
 * @returns {string}
 */
export function buildStaticSite(
  rootDir = DEFAULT_ROOT,
  outDir = path.join(rootDir, '_site')
) {
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });

  cpSync(path.join(rootDir, 'web'), outDir, { recursive: true });
  cpSync(path.join(rootDir, 'src'), path.join(outDir, 'src'), { recursive: true });
  cpSync(path.join(rootDir, 'examples'), path.join(outDir, 'examples'), { recursive: true });

  return outDir;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const out = buildStaticSite();
  process.stdout.write(`Built static site at ${out}\n`);
}
