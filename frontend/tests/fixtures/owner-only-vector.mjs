/** Generate synthetic Web Crypto output for the Python interoperability test; no private data is exported. */
import process from 'node:process';
import * as files from '../../crypto/src/files.js';
import * as vault from '../../crypto/src/key-vault.js';
import * as signatures from '../../crypto/src/signatures.js';
import { canonicalize, toBase64Url } from '../../crypto/src/encoding.js';

const owner = crypto.randomUUID();
const rsaId = crypto.randomUUID();
const signingId = crypto.randomUUID();
const rsa = await vault.generateRsaKeyPair();
const signing = await signatures.generateSigningKeyPair();
const dek = await files.generateDek();
const fileId = files.generateFileId();
const plaintext = new TextEncoder().encode('Synthetic Web Crypto/Python interoperability vector.');
const content = await files.encryptContent(dek, plaintext, fileId, 1);
const metadata = await files.encryptMetadata(dek, { filename: 'relatório.txt', mime: 'text/plain' }, fileId, 1);
const wrapper = await vault.wrapDek(dek, rsa.publicKey);
const manifest = await signatures.buildManifest({
  fileId, revision: 1, ownerId: owner,
  contentNonce: content.nonce, contentCiphertext: content.ciphertext, metadataEnvelope: metadata,
  wrappedKey: wrapper, rsaKeyId: rsaId, signingKeyId: signingId,
});
process.stdout.write(JSON.stringify({
  content: toBase64Url(content.ciphertext), encrypted_metadata: metadata, manifest,
  signature: await signatures.signManifest(signing.privateKey, manifest), wrapped_key: toBase64Url(wrapper),
  rsa_jwk: await vault.exportRegistrationJwk(rsa.publicKey), signing_jwk: await vault.exportRegistrationJwk(signing.publicKey),
  canonical_manifest: signatures.manifestCanonicalString(manifest), canonical_metadata: canonicalize(metadata),
}));
