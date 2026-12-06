import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildStaticSite } from '../scripts/build-static.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

describe('static site builder', () => {
  it('assembles web/, src/, and examples/ without exposing server/ or package.json', async () => {
    const tempOut = await mkdtemp(path.join(tmpdir(), 'apa-site-build-'));
    try {
      buildStaticSite(ROOT, tempOut);

      for (const expected of [
        'index.html',
        'app.js',
        'styles.css',
        path.join('src', 'engine.js'),
        path.join('src', 'diff.js'),
        path.join('examples', 'risky.json'),
        path.join('examples', 'safer.json'),
      ]) {
        assert.equal(existsSync(path.join(tempOut, expected)), true, `Missing ${expected}`);
      }

      assert.equal(existsSync(path.join(tempOut, 'package.json')), false);
      assert.equal(existsSync(path.join(tempOut, 'server')), false);
    } finally {
      await rm(tempOut, { recursive: true, force: true });
    }
  });
});
