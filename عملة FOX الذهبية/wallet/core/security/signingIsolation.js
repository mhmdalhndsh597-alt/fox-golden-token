import crypto from 'node:crypto';

export function signPayloadIsolated(payload, privateKeyHex, signFn) {
  if (!payload || typeof payload !== 'object') {
    throw new Error('INVALID_PAYLOAD');
  }
  if (typeof privateKeyHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(privateKeyHex)) {
    throw new Error('INVALID_PRIVATE_KEY');
  }
  if (typeof signFn !== 'function') {
    throw new Error('SIGN_HANDLER_REQUIRED');
  }

  const keyBuf = Buffer.from(privateKeyHex, 'hex');
  try {
    const digest = crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    const signature = signFn(digest, keyBuf);
    if (typeof signature !== 'string' || signature.length === 0) {
      throw new Error('INVALID_SIGNATURE_OUTPUT');
    }
    return {
      digest,
      signature
    };
  } finally {
    keyBuf.fill(0);
  }
}
