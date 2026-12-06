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

  it('applySingleFix cleans dangling delegation targets on split and resolves delegated or wildcard findings', () => {
    const mesh = JSON.parse(
      readFileSync(path.resolve(__dirname, '..', 'examples', 'enterprise-mesh.json'), 'utf8')
    );
    const meshReport = audit(mesh);
    const routerTrifecta = meshReport.agents
      .find((a) => a.name === 'triage-router')
      .findings.find((f) => f.id === 'LETHAL_TRIFECTA');
    const afterRouterSplit = audit(applySingleFix(validatePolicy(mesh), routerTrifecta));
    assert.ok(afterRouterSplit.summary.agents >= mesh.agents.length);

    const frontInjection = meshReport.agents
      .find((a) => a.name === 'front-desk')
      .findings.find((f) => f.id === 'INJECTION_TO_ACTION');
    const afterFrontInjection = audit(applySingleFix(validatePolicy(mesh), frontInjection));
    const resolvedFront = afterFrontInjection.agents
      .find((a) => a.name === 'front-desk')
      .findings.some((f) => f.id === 'INJECTION_TO_ACTION');
    assert.equal(resolvedFront, false);

    const risky = JSON.parse(readFileSync(RISKY_PATH, 'utf8'));
    const riskyReport = audit(risky);
    const browserTrifecta = riskyReport.agents
      .find((a) => a.name === 'research-browser')
      .findings.find((f) => f.id === 'LETHAL_TRIFECTA');
    const afterBrowserFix = audit(applySingleFix(validatePolicy(risky), browserTrifecta));
    const fixedBrowserTrifecta = afterBrowserFix.agents
      .find((a) => a.name === 'research-browser')
      .findings.find((f) => f.id === 'LETHAL_TRIFECTA');
    assert.equal(fixedBrowserTrifecta.severity, 'medium');

    const credPolicy = validatePolicy({
      agents: [{ name: 'deployer', scopes: ['passwords.read', 'web.post'] }],
    });
    const credFinding = audit(credPolicy).agents[0].findings.find((f) => f.id === 'CREDENTIAL_ACCESS');
    const step1 = applySingleFix(credPolicy, credFinding);
    const step1Finding = audit(step1).agents[0].findings.find((f) => f.id === 'CREDENTIAL_ACCESS');
    assert.equal(step1Finding.severity, 'high');
    const step2 = applySingleFix(step1, step1Finding);
    const step2Finding = audit(step2).agents[0].findings.find((f) => f.id === 'CREDENTIAL_ACCESS');
    assert.equal(step2Finding, undefined);
  });

  it('applySingleFix handles remaining single-rule fixes and unique split naming', () => {
    const messy = validatePolicy({
      agents: [
        {
          name: 'ops',
          scopes: ['custom.tool', 'files.write', 'health.read', 'banking.transfer'],
          third_party_sharing: true,
          data_retention_days: 180,
          delegates_to: ['ops-reader'],
        },
        {
          name: 'ops-reader',
          scopes: ['email.read', 'email.send'],
          delegates_to: ['ops'],
        },
      ],
    });
    let current = messy;
    for (const id of [
      'UNKNOWN_SCOPE',
      'NO_EXPIRY',
      'NO_AUDIT_LOG',
      'THIRD_PARTY_SHARING',
      'LONG_RETENTION',
      'DESTRUCTIVE_UNGATED',
      'MONEY_CONTROLS',
      'DELEGATION_ESCALATION',
      'NONEXISTENT_RULE',
    ]) {
      current = applySingleFix(current, { id, agent: 'ops', scopes: ['files.write'] });
    }
    const afterOps = audit(current).agents.find((a) => a.name === 'ops');
    assert.equal(afterOps.controls.audit_log, true);
    assert.equal(afterOps.controls.spend_limit_per_day, 50);
    assert.equal(afterOps.controls.third_party_sharing, false);
    assert.equal(afterOps.controls.data_retention_days, 30);
    assert.deepEqual(afterOps.controls.delegates_to, []);

    const splitDuplicate = buildSplitPolicy(
      validatePolicy({
        agents: [
          { name: 'mail', scopes: ['email.read', 'email.send'] },
          { name: 'mail-reader', scopes: ['calendar.read'] },
        ],
      })
    );
    assert.ok(splitDuplicate.split_policy.agents.some((a) => a.name === 'mail-reader-2'));
  });
});
