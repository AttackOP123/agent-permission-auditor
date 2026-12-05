import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy } from '../src/validate.js';
import { analyzeCapabilities } from '../src/capabilities.js';
import {
  ruleLethalTrifecta,
  ruleMoneyControls,
  ruleInjectionToAction,
  ruleCredentialAccess,
  ruleDestructiveUngated,
  ruleBroadScope,
  ruleUnknownScope,
  ruleNoExpiry,
  ruleNoAuditLog,
  ruleThirdPartySharing,
  ruleLongRetention,
  ruleDelegationEscalation,
  ruleDelegationCycle,
  RULE_METADATA,
  ALL_RULES,
} from '../src/rules.js';

function analyzeSingle(policyObj, agentName = null) {
  const policy = validatePolicy(policyObj);
  const map = analyzeCapabilities(policy);
  return map.get(agentName ?? policy.agents[0].name);
}

describe('security rules', () => {
  it('LETHAL_TRIFECTA: critical when outbound ungated, medium when gated, works across delegation', () => {
    const ungated = analyzeSingle({
      agents: [{ name: 'a', scopes: ['email.read', 'email.send'] }],
    });
    assert.equal(ruleLethalTrifecta(ungated).severity, 'critical');

    const gated = analyzeSingle({
      agents: [{ name: 'a', scopes: ['email.read', 'email.send'], requires_approval: ['email.send'] }],
    });
    assert.equal(ruleLethalTrifecta(gated).severity, 'medium');

    const delegated = analyzeSingle(
      {
        agents: [
          { name: 'reader', scopes: ['email.read'], delegates_to: ['sender'] },
          { name: 'sender', scopes: ['messages.send'] },
        ],
      },
      'reader'
    );
    assert.equal(ruleLethalTrifecta(delegated).severity, 'critical');
  });

  it('MONEY_CONTROLS: checks missing limit, >500, <=500 with ungated, and clean <=500 gated', () => {
    const noLimitUngated = analyzeSingle({ agents: [{ name: 'a', scopes: ['payments.send'] }] });
    assert.equal(ruleMoneyControls(noLimitUngated).severity, 'critical');

    const noLimitGated = analyzeSingle({
      agents: [{ name: 'a', scopes: ['payments.send'], requires_approval: true }],
    });
    assert.equal(ruleMoneyControls(noLimitGated).severity, 'high');

    const over500 = analyzeSingle({
      agents: [{ name: 'a', scopes: ['payments.send'], spend_limit_per_day: 501, requires_approval: true }],
    });
    assert.equal(ruleMoneyControls(over500).severity, 'medium');

    const boundary500Ungated = analyzeSingle({
      agents: [{ name: 'a', scopes: ['payments.send'], spend_limit_per_day: 500 }],
    });
    assert.equal(ruleMoneyControls(boundary500Ungated).severity, 'medium');

    const clean = analyzeSingle({
      agents: [{ name: 'a', scopes: ['payments.send'], spend_limit_per_day: 500, requires_approval: true }],
    });
    assert.equal(ruleMoneyControls(clean), null);
  });

  it('INJECTION_TO_ACTION: fires high on untrusted input + ungated action capability', () => {
    const hit = analyzeSingle({
      agents: [{ name: 'a', scopes: ['web.browse', 'code.execute'] }],
    });
    assert.equal(ruleInjectionToAction(hit).severity, 'high');

    const gated = analyzeSingle({
      agents: [{ name: 'a', scopes: ['web.browse', 'code.execute'], requires_approval: ['code.execute'] }],
    });
    assert.equal(ruleInjectionToAction(gated), null);
  });

  it('CREDENTIAL_ACCESS: high normally, critical when data can leave ungated', () => {
    const high = analyzeSingle({ agents: [{ name: 'a', scopes: ['passwords.read'] }] });
    assert.equal(ruleCredentialAccess(high).severity, 'high');

    const critical = analyzeSingle({
      agents: [{ name: 'a', scopes: ['passwords.read', 'web.post'] }],
    });
    assert.equal(ruleCredentialAccess(critical).severity, 'critical');
  });

  it('DESTRUCTIVE_UNGATED, BROAD_SCOPE, and UNKNOWN_SCOPE check boundaries', () => {
    const ctx = analyzeSingle({
      agents: [{ name: 'a', scopes: ['files.*', 'custom.magic'] }],
    });
    assert.equal(ruleDestructiveUngated(ctx).severity, 'high');
    assert.equal(ruleBroadScope(ctx).severity, 'high');
    assert.equal(ruleUnknownScope(ctx).severity, 'medium');

    const gatedFiles = analyzeSingle({
      agents: [{ name: 'a', scopes: ['files.delete'], requires_approval: true }],
    });
    assert.equal(ruleDestructiveUngated(gatedFiles), null);
  });

  it('NO_EXPIRY and NO_AUDIT_LOG enforce 90-day boundary and high-impact logging', () => {
    const missingExpiry = analyzeSingle({ agents: [{ name: 'a', scopes: ['health.read'] }] });
    assert.equal(ruleNoExpiry(missingExpiry).severity, 'medium');

    const over90 = analyzeSingle({
      agents: [{ name: 'a', scopes: ['health.read'], scope_expiry_days: 91 }],
    });
    assert.equal(ruleNoExpiry(over90).severity, 'medium');

    const exact90 = analyzeSingle({
      agents: [{ name: 'a', scopes: ['health.read'], scope_expiry_days: 90 }],
    });
    assert.equal(ruleNoExpiry(exact90), null);

    const noLog = analyzeSingle({ agents: [{ name: 'a', scopes: ['email.send'] }] });
    assert.equal(ruleNoAuditLog(noLog).severity, 'medium');

    const withLog = analyzeSingle({
      agents: [{ name: 'a', scopes: ['email.send'], audit_log: true }],
    });
    assert.equal(ruleNoAuditLog(withLog), null);
  });

  it('THIRD_PARTY_SHARING and LONG_RETENTION handle sensitivity and 90-day boundary', () => {
    const normalShare = analyzeSingle({
      agents: [{ name: 'a', scopes: ['contacts.read'], third_party_sharing: true }],
    });
    assert.equal(ruleThirdPartySharing(normalShare).severity, 'medium');

    const healthShare = analyzeSingle({
      agents: [{ name: 'a', scopes: ['health.read'], third_party_sharing: true }],
    });
    assert.equal(ruleThirdPartySharing(healthShare).severity, 'high');

    const ret91 = analyzeSingle({
      agents: [{ name: 'a', scopes: ['contacts.read'], data_retention_days: 91 }],
    });
    assert.equal(ruleLongRetention(ret91).severity, 'low');

    const ret90 = analyzeSingle({
      agents: [{ name: 'a', scopes: ['contacts.read'], data_retention_days: 90 }],
    });
    assert.equal(ruleLongRetention(ret90), null);
  });

  it('DELEGATION_ESCALATION and DELEGATION_CYCLE detect escalation and loops', () => {
    const withUntrusted = analyzeSingle(
      {
        agents: [
          { name: 'a', scopes: ['web.browse'], delegates_to: ['b'] },
          { name: 'b', scopes: ['smarthome.control'] },
        ],
      },
      'a'
    );
    assert.equal(ruleDelegationEscalation(withUntrusted).severity, 'high');

    const withoutUntrusted = analyzeSingle(
      {
        agents: [
          { name: 'a', scopes: ['calendar.read'], delegates_to: ['b'] },
          { name: 'b', scopes: ['smarthome.control'] },
        ],
      },
      'a'
    );
    assert.equal(ruleDelegationEscalation(withoutUntrusted).severity, 'medium');

    const cycle = analyzeSingle(
      {
        agents: [
          { name: 'a', scopes: ['calendar.read'], delegates_to: ['b'] },
          { name: 'b', scopes: ['contacts.read'], delegates_to: ['a'] },
        ],
      },
      'a'
    );
    assert.equal(ruleDelegationCycle(cycle).severity, 'medium');
    assert.match(ruleDelegationCycle(cycle).detail, /a -> b -> a/);
  });

  it('RULE_METADATA documents all 13 rules', () => {
    assert.equal(RULE_METADATA.length, ALL_RULES.length);
    assert.equal(RULE_METADATA.length, 13);
    assert.ok(RULE_METADATA.every((r) => r.id && r.title && r.condition && r.severity));
  });
});
