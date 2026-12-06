import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SECURITY_HEADERS } from '../server/serve.js';
import { runQualityChecks } from '../scripts/check-quality.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

describe('accessibility invariants and CSP header parity', () => {
  it('enforces single h1, landmarks, live status region, and matching labels in web/index.html', () => {
    const html = readFileSync(path.join(ROOT, 'web', 'index.html'), 'utf8');

    const h1Matches = html.match(/<h1\b/gi) || [];
    assert.equal(h1Matches.length, 1, 'Expected exactly one <h1>');

    assert.match(html, /class="skip-link"[^>]*href="#main-content"/);
    assert.match(html, /<header\b/);
    assert.match(html, /<main\b[^>]*id="main-content"[^>]*tabindex="-1"/);
    assert.match(html, /<footer\b/);
    assert.match(html, /role="status"[^>]*aria-live="polite"/);
    assert.match(html, /id="graph-wrap"[^>]*tabindex="0"/);
    assert.match(html, /id="suggested-policy-code"[^>]*tabindex="0"/);

    // Every input/textarea/select with an id must have a matching <label for="...">
    const controlIds = [];
    for (const match of html.matchAll(/<(?:input|textarea|select)\b[^>]*\bid="([^"]+)"/gi)) {
      controlIds.push(match[1]);
    }
    assert.ok(controlIds.length > 0);
    for (const id of controlIds) {
      const labelRe = new RegExp(`<label\\b[^>]*\\bfor="${id}"`, 'i');
      assert.match(html, labelRe, `Control #${id} must have a matching <label for="${id}">`);
    }

    // No inline event handlers or inline style attributes that violate strict CSP
    assert.equal(/\bon(?:click|change|input|submit|load)=/i.test(html), false);
    assert.equal(/\bstyle="/i.test(html), false);
  });

  it('keeps DOM manipulation safe and CSP headers identical across server/serve.js and netlify.toml', () => {
    for (const fileName of ['app.js', 'dom.js', 'render-graph.js', 'render-report.js', 'simulator.js', 'builders.js']) {
      const jsSource = readFileSync(path.join(ROOT, 'web', fileName), 'utf8');
      assert.equal(
        /\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\bdocument\.write\b/.test(jsSource),
        false,
        `${fileName} must never use unsafe HTML injection APIs`
      );
    }

    const netlifyToml = readFileSync(path.join(ROOT, 'netlify.toml'), 'utf8');
    for (const [headerName, headerValue] of Object.entries(SECURITY_HEADERS)) {
      assert.ok(
        netlifyToml.includes(`${headerName} = "${headerValue}"`),
        `netlify.toml must match ${headerName} header from server/serve.js`
      );
    }
    const quality = runQualityChecks(ROOT);
    assert.deepEqual(quality.errors, []);
    assert.ok(quality.checked >= 30);
  });
});
