import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildStaticSite } from '../scripts/build-static.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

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

describe('static site builder', () => {
  it('assembles web/, src/, and examples/ and resolves every ES module import inside _site/', async () => {
    const tempOut = await mkdtemp(path.join(tmpdir(), 'apa-site-build-'));
    try {
      buildStaticSite(ROOT, tempOut);

      for (const expected of [
        'index.html',
        'app.js',
        'dom.js',
        'render-graph.js',
        'builders.js',
        'styles.css',
        path.join('src', 'engine.js'),
        path.join('src', 'diff.js'),
        path.join('src', 'story.js'),
        path.join('examples', 'risky.json'),
        path.join('examples', 'safer.json'),
      ]) {
        assert.equal(existsSync(path.join(tempOut, expected)), true, `Missing ${expected}`);
      }

      assert.equal(existsSync(path.join(tempOut, 'package.json')), false);
      assert.equal(existsSync(path.join(tempOut, 'server')), false);

      // Verify every static import specifier in _site/*.js resolves to an existing file in _site/
      const jsFiles = collectJsFiles(tempOut);
      for (const file of jsFiles) {
        const source = readFileSync(file, 'utf8');
        for (const match of source.matchAll(/(?:^|\n)\s*import\s+[\s\S]*?\bfrom\s+['"]([^'"]+)['"]/g)) {
          const spec = match[1];
          const resolved = spec.startsWith('/')
            ? path.join(tempOut, spec.slice(1))
            : path.resolve(path.dirname(file), spec);
          assert.equal(
            existsSync(resolved),
            true,
            `Broken import "${spec}" in ${path.relative(tempOut, file)}`
          );
        }
      }
    } finally {
      await rm(tempOut, { recursive: true, force: true });
    }
  });
});
