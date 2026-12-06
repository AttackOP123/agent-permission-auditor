import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validatePolicy } from '../src/validate.js';
import { analyzeCapabilities } from '../src/capabilities.js';
import { audit } from '../src/engine.js';
import {
  computeTrustGrade,
  buildPlainLanguageStory,
  simulateAttackScenario,
  EVERYDAY_RULE_LABELS,
} from '../src/story.js';
import { RULE_METADATA } from '../src/rules.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RISKY_PATH = path.resolve(__dirname, '..', 'examples', 'risky.json');

describe('plain-language story, trust grades, and attack simulator', () => {
  it('maps every rule ID in RULE_METADATA to an everyday label and computes A+..F grades', () => {
    for (const rule of RULE_METADATA) {
      assert.ok(EVERYDAY_RULE_LABELS[rule.id], `Missing everyday label for ${rule.id}`);
    }
    assert.equal(computeTrustGrade(0).grade, 'A+');
    assert.equal(computeTrustGrade(15).grade, 'A');
    assert.equal(computeTrustGrade(35).grade, 'B');
    assert.equal(computeTrustGrade(50).grade, 'C');
    assert.equal(computeTrustGrade(70).grade, 'D');
    assert.equal(computeTrustGrade(89).grade, 'F');
  });

  it('builds plain-language stories and simulates attack succeeding on risky.json then blocked after role split', () => {
    const raw = JSON.parse(readFileSync(RISKY_PATH, 'utf8'));
    const riskyPolicy = validatePolicy(raw);
    const riskyReport = audit(riskyPolicy);

    const stories = buildPlainLanguageStory(riskyReport);
    assert.ok(stories.length > 0);

    const simRisky = simulateAttackScenario(
      riskyPolicy,
      riskyReport,
      'malicious-email',
      analyzeCapabilities(riskyPolicy)
    );
    assert.equal(simRisky.blocked, false);
    assert.deepEqual(simRisky.compromisedNodes, ['inbox-assistant', 'finance-agent']);
    assert.equal(simRisky.steps[simRisky.steps.length - 1].status, 'impact');

    const splitPolicy = validatePolicy(riskyReport.recommendations.split_policy);
    const splitReport = audit(splitPolicy);
    const simSplit = simulateAttackScenario(
      splitPolicy,
      splitReport,
      'malicious-email',
      analyzeCapabilities(splitPolicy)
    );
    assert.equal(simSplit.blocked, true);
    assert.equal(simSplit.steps[simSplit.steps.length - 1].status, 'blocked');
  });

  it('builds minimal stories cleanly and detects web/chat/boundary simulation triggers', () => {
    const cleanPolicy = validatePolicy({ agents: [{ name: 'reader', scopes: ['calendar.read'] }] });
    const cleanReport = audit(cleanPolicy);
    const cleanStories = buildPlainLanguageStory(cleanReport);
    assert.equal(cleanStories.length, 1);
    assert.equal(cleanStories[0].severity, 'minimal');

    const boundarySim = simulateAttackScenario(
      cleanPolicy,
      cleanReport,
      'rogue-message',
      analyzeCapabilities(cleanPolicy)
    );
    assert.equal(boundarySim.blocked, true);
    assert.equal(boundarySim.steps[0].actor, 'Boundary Check');

    const webPolicy = validatePolicy({ agents: [{ name: 'surfer', scopes: ['web.browse', 'email.send'] }] });
    const webReport = audit(webPolicy);
    const webSim = simulateAttackScenario(webPolicy, webReport, 'auto', analyzeCapabilities(webPolicy));
    assert.equal(webSim.blocked, false);
    assert.equal(webSim.trigger, 'malicious-webpage');

    const credPolicy = validatePolicy({ agents: [{ name: 'leaker', scopes: ['passwords.read', 'web.post'] }] });
    const credReport = audit(credPolicy);
    const credStories = buildPlainLanguageStory(credReport);
    assert.ok(credStories.some((s) => /passwords/i.test(s.title)));
  });
});
