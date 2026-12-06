import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validatePolicy } from '../src/validate.js';
import { audit } from '../src/engine.js';
import { buildSplitPolicy, applySingleFix } from '../src/split.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RISKY_PATH = path.resolve(__dirname, '..', 'examples', 'risky.json');

describe('role-split recommender and single-finding fixes', () => {
  it('splits risky.json into isolated least-privilege agents reducing score to 0 minimal', () => {
    const raw = JSON.parse(readFileSync(RISKY_PATH, 'utf8'));
    const snapshot = JSON.stringify(raw);
    const { split_policy, split_notes } = buildSplitPolicy(validatePolicy(raw));

    assert.equal(JSON.stringify(raw), snapshot);
    assert.ok(split_notes.length > 0);

    const reAudited = audit(split_policy);
    assert.equal(reAudited.summary.overall_score, 0);
    assert.equal(reAudited.summary.rating, 'minimal');
    assert.equal(reAudited.summary.findings, 0);
  });

  it('applySingleFix resolves targeted findings without mutating original policy', () => {
    const raw = validatePolicy({
      agents: [
        {
          name: 'worker',
          scopes: ['files.*', 'payments.send'],
          third_party_sharing: true,
        },
      ],
    });
    const snapshot = JSON.stringify(raw);

    const fixedWildcard = applySingleFix(raw, {
      id: 'BROAD_SCOPE',
      agent: 'worker',
      scopes: ['files.*'],
    });
    assert.equal(JSON.stringify(raw), snapshot);
    assert.deepEqual(fixedWildcard.agents[0].scopes, ['payments.send']);

    const fixedMoney = applySingleFix(fixedWildcard, {
      id: 'MONEY_CONTROLS',
      agent: 'worker',
      scopes: ['payments.send'],
    });
    assert.equal(fixedMoney.agents[0].spend_limit_per_day, 50);
    assert.deepEqual(fixedMoney.agents[0].requires_approval, ['payments.send']);
  });
});
