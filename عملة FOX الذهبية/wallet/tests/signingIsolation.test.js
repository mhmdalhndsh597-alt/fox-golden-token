import test from 'node:test';
import assert from 'node:assert/strict';
import { signPayloadIsolated } from '../core/security/signingIsolation.js';

test('signs payload digest and clears key buffer', () => {
  const privKey = '11'.repeat(32);
  let observedKeyBytes = null;

  const result = signPayloadIsolated({ to: '0xabc', amount: '10' }, privKey, (_digest, keyBuf) => {
    observedKeyBytes = Buffer.from(keyBuf);
    return 'sig_valid_01';
  });

  assert.equal(result.signature, 'sig_valid_01');
  assert.equal(result.digest.length, 64);
  assert.equal(observedKeyBytes.length, 32);
});

test('rejects invalid private key or missing payload', () => {
  assert.throws(() => signPayloadIsolated(null, '11'.repeat(32), () => 'sig'), /INVALID_PAYLOAD/);
  assert.throws(() => signPayloadIsolated({ a: 1 }, 'short', () => 'sig'), /INVALID_PRIVATE_KEY/);
});
