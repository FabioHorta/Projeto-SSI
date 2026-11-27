/** Test gate failure/skip mechanics using narrow synthetic module doubles. */
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';

const checker = path.resolve('security/check-crypto-contract.mjs');
const constants = {
  NONCE_LENGTH_BYTES: 12, FORMAT_VERSION: 1, AES_KEY_LENGTH_BITS: 256,
  AES_TAG_LENGTH_BITS: 128, DEK_LENGTH_BYTES: 32, RSA_OAEP_MODULUS_LENGTH_BITS: 3072,
  RSA_WRAPPED_KEY_BYTES: 384, MAX_PLAINTEXT_BYTES: 10485760, MAX_CONTENT_BYTES: 10485776,
  MAX_METADATA_BYTES: 16384, MAX_FILENAME_BYTES: 255, MAX_MIME_BYTES: 127,
  ECDSA_CURVE: 'P-256', ECDSA_SIGNATURE_LENGTH_BYTES: 64, SHA_256_LENGTH_BYTES: 32,
  SHAMIR_MIN_THRESHOLD: 2, SHAMIR_MAX_PARTICIPANTS: 10,
};
const encodingDouble = `
export function toBase64Url(bytes) { return Buffer.from(bytes).toString('base64url'); }
export function fromBase64URL(text) {
  const bytes = new Uint8Array(Buffer.from(text, 'base64url'));
  if (toBase64Url(bytes) !== text) throw new Error('noncanonical');
  return bytes;
}
export function concatBytes(...arrays) { return new Uint8Array(arrays.flatMap(a => Array.from(a))); }
export function canonicalize(value) {
  if (typeof value === 'string' || Array.isArray(value)) throw new Error('synthetic rejection');
  return '{"a":"x","b":1}';
}
export function utf8Decode(bytes) { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
`;

function fixture(parameters = constants, encoding = encodingDouble) {
  const root = mkdtempSync(path.join(os.tmpdir(), 'ssi-ci-'));
  const directory = path.join(root, 'frontend/crypto/src');
  mkdirSync(directory, { recursive: true });
  writeFileSync(path.join(root, 'package.json'), '{"type":"module"}');
  writeFileSync(path.join(directory, 'params.js'), Object.entries(parameters)
    .map(([key, value]) => `export const ${key} = ${JSON.stringify(value)};`).join('\n'));
  writeFileSync(path.join(directory, 'encoding.js'), encoding);
  return root;
}

function removeFixture(root) {
  const resolved = path.resolve(root);
  assert.equal(path.dirname(resolved), path.resolve(os.tmpdir()));
  assert.ok(path.basename(resolved).startsWith('ssi-ci-'));
  rmSync(resolved, { recursive: true, force: true });
}

function run(root) {
  return spawnSync(process.execPath, [checker, root], { encoding: 'utf8', timeout: 15000 });
}

test('accepts a narrow passing fixture without claiming complete crypto', () => {
  const root = fixture();
  try { assert.equal(run(root).status, 0); } finally { removeFixture(root); }
});

test('rejects the wrong nonce constant', () => {
  const root = fixture({ ...constants, NONCE_LENGTH_BYTES: 92 });
  try { assert.equal(run(root).status, 1); } finally { removeFixture(root); }
});

test('rejects a malformed regular expression before module import', () => {
  const root = fixture(constants, "/^[A-Za-z0-0_-]*$./test('AA');");
  try { assert.equal(run(root).status, 1); } finally { removeFixture(root); }
});

test('rejects a broken Base64url accumulator', () => {
  const broken = encodingDouble.replace("return Buffer.from(bytes).toString('base64url');", "throw new ReferenceError('bin');");
  const root = fixture(constants, broken);
  try { assert.equal(run(root).status, 1); } finally { removeFixture(root); }
});

test('rejects incorrect concatenation', () => {
  const broken = encodingDouble.replace('new Uint8Array(arrays.flatMap(a => Array.from(a)))', 'new Uint8Array(0)');
  const root = fixture(constants, broken);
  try { assert.equal(run(root).status, 1); } finally { removeFixture(root); }
});

test('does not claim a crypto test when the modules are absent', () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'ssi-ci-'));
  try {
    const result = run(root);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /NOT APPLICABLE/);
  } finally { removeFixture(root); }
});
