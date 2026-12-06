import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  CAPABILITIES,
  KNOWN_SCOPES,
  isKnownScope,
  isWildcardScope,
  getScopeMeta,
  expandScope,
  isHighImpactScope,
  isSensitiveScope,
} from '../src/scopes.js';

describe('scopes catalog', () => {
  it('defines all 8 expected capabilities and 23 concrete scopes', () => {
    assert.equal(CAPABILITIES.length, 8);
    assert.deepEqual(CAPABILITIES, [
      'private_data',
      'untrusted_input',
      'external_comm',
      'money',
      'destructive',
      'credentials',
      'execute',
      'physical',
    ]);
    assert.equal(KNOWN_SCOPES.length, 23);
  });

  it('maps concrete scopes to expected capabilities', () => {
    assert.deepEqual(getScopeMeta('email.read').capabilities, ['private_data', 'untrusted_input']);
    assert.deepEqual(getScopeMeta('email.send').capabilities, ['external_comm']);
    assert.deepEqual(getScopeMeta('shell.execute').capabilities, ['execute', 'destructive']);
    assert.deepEqual(getScopeMeta('payments.send').capabilities, ['money']);
    assert.deepEqual(getScopeMeta('passwords.read').capabilities, ['credentials']);
    assert.deepEqual(getScopeMeta('smarthome.control').capabilities, ['physical']);
  });

  it('expands global and namespace wildcards', () => {
    const star = expandScope('*');
    assert.equal(star.wildcard, true);
    assert.equal(star.unknown, false);
    assert.equal(star.scopes.length, KNOWN_SCOPES.length);

    const filesStar = expandScope('files.*');
    assert.equal(filesStar.wildcard, true);
    assert.equal(filesStar.unknown, false);
    assert.deepEqual(filesStar.scopes, ['files.read', 'files.write', 'files.delete', 'files.share']);

    const filesAll = expandScope('files.all');
    assert.equal(filesAll.wildcard, true);
    assert.deepEqual(filesAll.scopes, ['files.read', 'files.write', 'files.delete', 'files.share']);
  });

  it('expands unknown scopes and unknown namespace wildcards to nothing', () => {
    assert.deepEqual(expandScope('magic.spell'), {
      scopes: [],
      wildcard: false,
      unknown: true,
    });
    assert.deepEqual(expandScope('magic.*'), {
      scopes: [],
      wildcard: true,
      unknown: true,
    });
    assert.equal(isWildcardScope('email.read'), false);
    assert.equal(isWildcardScope('email.all'), true);
    assert.equal(isWildcardScope(123), false);
    assert.deepEqual(expandScope(null), { scopes: [], wildcard: false, unknown: true });
  });

  it('avoids Object prototype collisions using Object.hasOwn', () => {
    for (const protoKey of ['__proto__', 'constructor', 'toString', 'valueOf', 'hasOwnProperty']) {
      assert.equal(isKnownScope(protoKey), false);
      assert.equal(getScopeMeta(protoKey), null);
      assert.deepEqual(expandScope(protoKey), { scopes: [], wildcard: false, unknown: true });
    }
  });

  it('distinguishes high-impact and sensitive scopes', () => {
    assert.equal(isHighImpactScope('payments.send'), true);
    assert.equal(isHighImpactScope('email.send'), true);
    assert.equal(isHighImpactScope('web.browse'), false);
    assert.equal(isSensitiveScope('health.read'), true);
    assert.equal(isSensitiveScope('web.browse'), false);
  });
});
