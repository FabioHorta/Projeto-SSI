/** Exercise fixed owner-only contract regressions when the crypto modules exist. */
import { existsSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

function requireCheck(condition, label) {
  if (!condition) throw new Error(label);
}

function requireRejection(action, label) {
  let rejected = false;
  try { action(); } catch { rejected = true; }
  requireCheck(rejected, label);
}

async function check(root) {
  const directory = path.join(root, 'frontend/crypto/src');
  if (!existsSync(directory)) {
    console.log('Crypto contract: NOT APPLICABLE (no crypto source directory).');
    return;
  }
  const params = await import(pathToFileURL(path.join(directory, 'params.js')).href);
  const expected = {
    NONCE_LENGTH_BYTES: 12, FORMAT_VERSION: 1, AES_KEY_LENGTH_BITS: 256,
    AES_TAG_LENGTH_BITS: 128, DEK_LENGTH_BYTES: 32, RSA_OAEP_MODULUS_LENGTH_BITS: 3072,
    RSA_WRAPPED_KEY_BYTES: 384, MAX_PLAINTEXT_BYTES: 10485760, MAX_CONTENT_BYTES: 10485776,
    MAX_METADATA_BYTES: 16384, MAX_FILENAME_BYTES: 255, MAX_MIME_BYTES: 127,
    ECDSA_CURVE: 'P-256', ECDSA_SIGNATURE_LENGTH_BYTES: 64, SHA_256_LENGTH_BYTES: 32,
    SHAMIR_MIN_THRESHOLD: 2, SHAMIR_MAX_PARTICIPANTS: 10,
  };
  for (const [name, value] of Object.entries(expected)) {
    requireCheck(params[name] === value, `Parameter ${name} differs from the approved contract.`);
  }
  const encoding = await import(pathToFileURL(path.join(directory, 'encoding.js')).href);
  const bytes = new Uint8Array([0, 255]);
  requireCheck(encoding.toBase64Url(bytes) === 'AP8', 'Base64url encoding regression.');
  requireCheck(JSON.stringify(Array.from(encoding.fromBase64Url('AP8'))) === '[0,255]', 'Base64url round trip regression.');
  for (const invalid of ['AB', 'AA=', 'A', '+/']) {
    requireRejection(() => encoding.fromBase64Url(invalid), 'Noncanonical Base64url was accepted.');
  }
  requireCheck(encoding.concatBytes().length === 0, 'Empty byte concatenation regression.');
  requireCheck(JSON.stringify(Array.from(encoding.concatBytes(new Uint8Array([1]), new Uint8Array([2, 3]))))
    === '[1,2,3]', 'Multiple byte-array concatenation regression.');
  requireCheck(encoding.canonicalize({ b: 1, a: 'x' }) === '{"a":"x","b":1}', 'Canonical ASCII object regression.');
  requireRejection(() => encoding.canonicalize(String.fromCharCode(0xd800)), 'Invalid Unicode was accepted.');
  requireRejection(() => encoding.canonicalize(new Array(1)), 'Sparse array was accepted.');
  requireRejection(() => encoding.utf8Decode(new Uint8Array([255])), 'Invalid UTF-8 was accepted.');
  console.log('PASS: owner-only crypto parameters and encoding regressions. Full crypto tests remain mandatory.');
}

try {
  await check(path.resolve(process.argv[2] || process.cwd()));
} catch (error) {
  console.error(`Crypto contract: FAIL (${error.name}: ${error.message})`);
  process.exitCode = 1;
}
