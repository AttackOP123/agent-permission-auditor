import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy } from '../src/validate.js';
import { buildSuggestedPolicy, buildChecklist } from '../src/policy.js';

describe('policy recommendations', () => {
  it('removes wildcards/unknowns, gates high-impact scopes, caps limits/expiry/retention, and never mutates input', () => {
    const raw = {
      owner: 'Ada',
      agents: [
        {
          name: 'banker',
          scopes: ['banking.read', 'payments.send', 'files.*', 'custom.unknown'],
          spend_limit_per_day: 1200,
          scope_expiry_days: 120,
          audit_log: false,
          data_retention_days: 365,
        },
        {
          name: 'reader',
          scopes: ['contacts.read'],
          spend_limit_per_day: null,
          scope_expiry_days: 14,
          audit_log: false,
          data_retention_days: null,
        },
      ],
    };
    const snapshot = JSON.stringify(raw);
    const validated = validatePolicy(raw);
    const { suggested_policy, removed_scopes } = buildSuggestedPolicy(validated);

    assert.equal(JSON.stringify(raw), snapshot);
    assert.deepEqual(
      removed_scopes.map((r) => r.scope),
      ['files.*', 'custom.unknown']
    );

    const banker = suggested_policy.agents[0];
    assert.deepEqual(banker.scopes, ['banking.read', 'payments.send']);
    assert.deepEqual(banker.requires_approval, ['payments.send']);
    assert.equal(banker.spend_limit_per_day, 50);
    assert.equal(banker.scope_expiry_days, 30);
    assert.equal(banker.audit_log, true);
    assert.equal(banker.data_retention_days, 90);

    const reader = suggested_policy.agents[1];
    assert.equal(reader.requires_approval, false);
    assert.equal(reader.spend_limit_per_day, null);
    assert.equal(reader.scope_expiry_days, 14);
    assert.equal(reader.audit_log, true);
    assert.equal(reader.data_retention_days, 30);
  });

  it('preserves spend limits <= 500 and keeps policy stable on second pass', () => {
    const validated = validatePolicy({
      agents: [
        {
          name: 'buyer',
          scopes: ['payments.send'],
          spend_limit_per_day: 250,
          scope_expiry_days: 20,
          audit_log: false,
        },
      ],
    });
    const pass1 = buildSuggestedPolicy(validated).suggested_policy;
    assert.equal(pass1.agents[0].spend_limit_per_day, 250);

    const pass2 = buildSuggestedPolicy(validatePolicy(pass1)).suggested_policy;
    assert.deepEqual(pass2, pass1);
  });

  it('orders checklist by severity and removes duplicate actions', () => {
    const checklist = buildChecklist([
      { id: 'LONG_RETENTION', severity: 'low', agent: 'b', fix: 'Reduce retention.', scopes: ['contacts.read'] },
      { id: 'NO_AUDIT_LOG', severity: 'medium', agent: 'a', fix: 'Enable audit_log.', scopes: ['email.send'] },
      { id: 'NO_AUDIT_LOG', severity: 'medium', agent: 'b', fix: 'Enable audit_log.', scopes: ['files.share'] },
      { id: 'LETHAL_TRIFECTA', severity: 'critical', agent: 'a', fix: 'Split roles.', scopes: ['email.read'] },
    ]);

    assert.deepEqual(
      checklist.map((item) => item.severity),
      ['critical', 'medium', 'low']
    );
    assert.equal(checklist[1].action, 'Enable audit_log.');
    assert.deepEqual(checklist[1].agents, ['a', 'b']);
  });
});
