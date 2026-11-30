/** Owner-only encrypted upload and authenticated download; no unverified plaintext is released. */
import * as files from '../crypto/src/files.js';
import * as signatures from '../crypto/src/signatures.js';
import { wrapDek, unwrapDek } from '../crypto/src/key-vault.js';
import { canonicalize, fromBase64Url, toBase64Url } from '../crypto/src/encoding.js';
import { MAX_PLAINTEXT_BYTES } from '../crypto/src/params.js';

export class OwnerFiles {
  constructor(api, keys) { this.api = api; this.keys = keys; }
  guard() {
    if (this.api.identity?.id !== this.keys.owner || this.api.generation !== this.keys.generation) {
      throw Error('Session changed. Unlock keys again.');
    }
  }
  async prepare(bytes, metadata) {
    this.guard();
    if (!(bytes instanceof Uint8Array) || bytes.length > MAX_PLAINTEXT_BYTES) throw Error('File exceeds 10 MiB.');
    const fileId = files.generateFileId(), operationId = crypto.randomUUID();
    const dek = await files.generateDek();
    const content = await files.encryptContent(dek, bytes, fileId, 1);
    const encrypted_metadata = await files.encryptMetadata(dek, metadata, fileId, 1);
    const wrapper = await wrapDek(dek, this.keys.rsaPublic);
    const manifest = await signatures.buildManifest({ fileId, revision: 1, ownerId: this.keys.owner,
      contentNonce: content.nonce, contentCiphertext: content.ciphertext, metadataEnvelope: encrypted_metadata,
      wrappedKey: wrapper, rsaKeyId: this.keys.rsaId, signingKeyId: this.keys.signingId });
    const signature = await signatures.signManifest(this.keys.signingPrivate, manifest);
    this.guard();
    return { fileId, operationId, parts: { content: content.ciphertext, encrypted_metadata, manifest,
      signature, wrapped_key: toBase64Url(wrapper) } };
  }
  async submit(prepared) {
    this.guard();
    if (prepared.parts.manifest.owner_id !== this.keys.owner) throw Error('Upload belongs to another account.');
    const form = new FormData();
    form.append('content', new Blob([prepared.parts.content], { type: 'application/octet-stream' }), 'content.bin');
    for (const name of ['encrypted_metadata', 'manifest']) form.append(name, canonicalize(prepared.parts[name]));
    for (const name of ['signature', 'wrapped_key']) form.append(name, prepared.parts[name]);
    const result = await this.api.upload(prepared.operationId, form);
    this.guard();
    if (result.status === 201 && result.body.file_id === prepared.fileId && result.body.revision === 1 &&
        result.body.sharing_mode === 'owner_only') return result;
    if (result.status === 202 && result.body.operation_id === prepared.operationId && result.body.status === 'pending') return result;
    throw Error('Unexpected upload result.');
  }
  async download(fileId) {
    this.guard();
    const bundle = await this.api.metadata(fileId), manifest = signatures.checkManifest(bundle.manifest);
    if (manifest.file_id !== fileId || manifest.owner_id !== this.keys.owner || manifest.rsa_key_id !== this.keys.rsaId ||
        manifest.signing_key_id !== this.keys.signingId || bundle.encrypted_metadata.nonce !== manifest.metadata_nonce) {
      throw Error('The file requires a different local key version or has invalid context.');
    }
    await signatures.verifyManifest(this.keys.signingPublic, manifest, bundle.signature);
    const wrapper = fromBase64Url(bundle.wrapped_key);
    if (await signatures.metadataDigest(bundle.encrypted_metadata) !== manifest.metadata_sha256 ||
        await signatures.wrappedKeyDigest(wrapper) !== manifest.wrapped_key_sha256) throw Error('Invalid encrypted metadata.');
    const content = await this.api.content(fileId);
    if (await signatures.contentDigest(content) !== manifest.content_sha256) throw Error('Invalid encrypted content.');
    const dek = await unwrapDek(wrapper, this.keys.rsaPrivate);
    const metadata = await files.decryptMetadata(dek, bundle.encrypted_metadata, fileId, 1);
    const bytes = await files.decryptContent(dek, fromBase64Url(manifest.content_nonce), content, fileId, 1);
    this.guard();
    return { metadata, bytes };
  }
}
