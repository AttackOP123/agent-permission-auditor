import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { createServer, resolvePublicPath, SECURITY_HEADERS } from '../server/serve.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

async function withServer(fn) {
  const server = createServer(ROOT);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

describe('static server security and routing', () => {
  it('resolvePublicPath allows web/, src/, and examples/ and blocks traversal, null bytes, and unknown extensions', () => {
    const rootRes = resolvePublicPath('/', ROOT);
    assert.equal(rootRes.ok, true);
    assert.equal(rootRes.filePath, path.join(ROOT, 'web', 'index.html'));

    const srcRes = resolvePublicPath('/src/engine.js', ROOT);
    assert.equal(srcRes.ok, true);

    const exRes = resolvePublicPath('/examples/risky.json', ROOT);
    assert.equal(exRes.ok, true);

    for (const badPath of [
      '/../package.json',
      '/src/../package.json',
      '/src/%2e%2e/package.json',
      '/src/%2E%2E%2Fserver/serve.js',
      '/src/engine.js%00.png',
      '/src/engine.js\0',
      '/server/serve.js',
      '/package.json',
      '/src/engine.txt',
      '/README.md',
    ]) {
      const blocked = resolvePublicPath(badPath, ROOT);
      assert.equal(blocked.ok, false, `Expected ${badPath} to be blocked`);
    }
  });

  it('serves allowed files with strict CSP and security headers, and rejects POST', async () => {
    await withServer(async (baseUrl) => {
      const engineRes = await fetch(`${baseUrl}/src/engine.js`);
      assert.equal(engineRes.status, 200);
      assert.equal(
        engineRes.headers.get('content-security-policy'),
        SECURITY_HEADERS['Content-Security-Policy']
      );
      assert.equal(engineRes.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(engineRes.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(engineRes.headers.get('cross-origin-resource-policy'), 'same-origin');

      const headRes = await fetch(`${baseUrl}/examples/safer.json`, { method: 'HEAD' });
      assert.equal(headRes.status, 200);

      const etag = engineRes.headers.get('etag');
      assert.ok(etag && etag.startsWith('W/"'));
      const cachedRes = await fetch(`${baseUrl}/src/engine.js`, { headers: { 'If-None-Match': etag } });
      assert.equal(cachedRes.status, 304);

      const notFoundRes = await fetch(`${baseUrl}/examples/missing-file.json`);
      assert.equal(notFoundRes.status, 404);
      assert.equal((await fetch(`${baseUrl}/src/%E0%A4%A`)).status, 400);
      assert.equal((await fetch(`${baseUrl}/src/`)).status, 403);
      assert.equal((await fetch(`${baseUrl}/healthz`, { method: 'HEAD' })).status, 200);
      assert.equal(await headRes.text(), '');

      const postRes = await fetch(`${baseUrl}/examples/safer.json`, { method: 'POST' });
      assert.equal(postRes.status, 405);

      const blockedRes = await fetch(`${baseUrl}/package.json`);
      assert.equal(blockedRes.status, 403);

      const healthRes = await fetch(`${baseUrl}/healthz`);
      assert.equal(healthRes.status, 200);
      assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
      const healthJson = await healthRes.json();
      assert.equal(healthJson.status, 'ok');
    });
  });

  it('serves all browser UI assets and shared modules cleanly without innerHTML', async () => {
    const appSource = readFileSync(path.join(ROOT, 'web', 'app.js'), 'utf8');
    assert.equal(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/.test(appSource), false);

    await withServer(async (baseUrl) => {
      for (const route of [
        '/',
        '/styles.css',
        '/app.js',
        '/dom.js',
        '/render-graph.js',
        '/render-report.js',
        '/simulator.js',
        '/builders.js',
        '/src/engine.js',
        '/src/format.js',
        '/src/validate.js',
        '/src/capabilities.js',
        '/src/rules.js',
        '/src/policy.js',
        '/src/scopes.js',
        '/src/diff.js',
        '/src/attack-paths.js',
        '/src/split.js',
        '/src/importers.js',
        '/src/story.js',
        '/examples/risky.json',
        '/examples/safer.json',
        '/examples/healthcare-triage.json',
        '/examples/devops-coder.json',
        '/examples/enterprise-mesh.json',
      ]) {
        const res = await fetch(`${baseUrl}${route}`);
        assert.equal(res.status, 200, `Expected ${route} to return 200`);
      }
    });
  });
});
