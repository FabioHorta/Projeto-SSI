import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalize, fromBase64Url } from '../crypto/src/encoding.js';
import { FormatError } from '../crypto/src/errors.js';
import * as files from '../crypto/src/files.js';
import * as vault from '../crypto/src/key-vault.js';
import * as signatures from '../crypto/src/signatures.js';
import { combineShares } from '../crypto/src/sharing.js';

test('canonicalization rejects invalid Unicode in values and property names', () => {
  for (const value of ['\ud800', '\udc00', { ['\ud800']: 'x' }, { x: '\udc00' }]) {
    assert.throws(() => canonicalize(value), FormatError);
  }
  assert.equal(canonicalize('😀'), JSON.stringify('😀'));
});

test('canonicalization rejects sparse arrays and non-JSON object types', () => {
  const sparse = [1, 2, 3];
  delete sparse[1];
  for (const value of [new Array(1), sparse, new Date(), new Uint8Array([1])]) {
    assert.throws(() => canonicalize(value), FormatError);
  }
  assert.equal(canonicalize([null, 1]), '[null,1]');
});

test('metadata envelope uses the closed backend format_version schema', async () => {
  const dek = await files.generateDek();
  const id = files.generateFileId();
  const plain = { filename: 'report.txt', mime: 'text/plain' };
  const envelope = await files.encryptMetadata(dek, plain, id, 1);
  assert.deepEqual(Object.keys(envelope).sort(), ['ciphertext', 'format_version', 'nonce']);
  assert.equal(envelope.format_version, 1);
  assert.deepEqual(await files.decryptMetadata(dek, envelope, id, 1), plain);
  await assert.rejects(files.decryptMetadata(dek, { ...envelope, extra: 1 }, id, 1), FormatError);
});

test('plaintext metadata and initial revision follow the owner-only contract', async () => {
  const dek = await files.generateDek();
  const id = files.generateFileId();
  for (const metadata of [{ filename: 'a\n.txt', mime: 'x/y' }, { filename: 'a', mime: '' }]) {
    await assert.rejects(files.encryptMetadata(dek, metadata, id, 1), FormatError);
  }
  assert.throws(() => files.buildAad(id, 2, 'content'), FormatError);
});

function manifest() {
  return {
    format_version: 1, file_id: crypto.randomUUID(), revision: 1, sharing_mode: 'owner_only',
    owner_id: crypto.randomUUID(), encryption_algorithm: 'AES-256-GCM',
    content_nonce: 'AAAAAAAAAAAAAAAA', metadata_nonce: 'AQEBAQEBAQEBAQEB',
    content_sha256: 'a'.repeat(64), metadata_sha256: 'b'.repeat(64), wrapped_key_sha256: 'c'.repeat(64),
    rsa_key_id: crypto.randomUUID(), signing_key_id: crypto.randomUUID(),
  };
}

test('manifest requires server UUID references, revision one and distinct nonces', () => {
  const valid = manifest();
  signatures.checkManifest(valid);
  for (const field of ['owner_id', 'rsa_key_id', 'signing_key_id']) {
    assert.throws(() => signatures.checkManifest({ ...valid, [field]: 'a'.repeat(64) }), FormatError);
  }
  assert.throws(() => signatures.checkManifest({ ...valid, revision: 2 }), FormatError);
  assert.throws(() => signatures.checkManifest({ ...valid, metadata_nonce: valid.content_nonce }), FormatError);
});

test('registration exports closed public JWKs, separate from local fingerprints', async () => {
  const rsa = await vault.generateRsaKeyPair();
  const signing = await signatures.generateSigningKeyPair();
  const rsaJwk = await vault.exportRegistrationJwk(rsa.publicKey);
  const ecJwk = await vault.exportRegistrationJwk(signing.publicKey);
  assert.deepEqual(Object.keys(rsaJwk).sort(), ['e', 'kty', 'n']);
  assert.equal(rsaJwk.e, 'AQAB');
  assert.equal(fromBase64Url(rsaJwk.n).length, 384);
  assert.deepEqual(Object.keys(ecJwk).sort(), ['crv', 'kty', 'x', 'y']);
  assert.equal(ecJwk.crv, 'P-256');
  await assert.rejects(vault.exportRegistrationJwk(rsa.privateKey), FormatError);
});

test('experimental share recovery rejects forged thresholds and out-of-range indices', () => {
  for (const k of [0, 1, 11]) {
    assert.throws(() => combineShares([new Uint8Array([1, k, 1, 9])]), FormatError);
  }
  assert.throws(() => combineShares([new Uint8Array([1, 2, 11, 9]), new Uint8Array([1, 2, 2, 8])]), FormatError);
});
