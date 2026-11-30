/** Stage encrypted local keys before registration; reconcile committed IDs after response loss. */
import * as keys from '../crypto/src/key-vault.js';
import { generateSigningKeyPair, sign, verify, sha256Hex } from '../crypto/src/signatures.js';
import { canonicalBytes, canonicalize, fromBase64Url, toBase64Url } from '../crypto/src/encoding.js';
import { UUID_RE } from '../crypto/src/params.js';

export async function importJwk(jwk, purpose) {
  const rsa = purpose === 'rsa-oaep';
  if (!['rsa-oaep', 'ecdsa-signing'].includes(purpose) || canonicalize(Object.keys(jwk).sort()) !==
      canonicalize(rsa ? ['e', 'kty', 'n'] : ['crv', 'kty', 'x', 'y'])) throw Error('Invalid public key.');
  return crypto.subtle.importKey('jwk', jwk, rsa ? { name: 'RSA-OAEP', hash: 'SHA-256' } :
    { name: 'ECDSA', namedCurve: 'P-256' }, false, rsa ? ['wrapKey'] : ['verify']);
}

export class LocalVault {
  constructor(store, api) { this.store = store; this.api = api; }
  guard(owner, generation) {
    if (this.api.identity?.id !== owner || this.api.generation !== generation) throw Error('Session changed. Unlock again.');
  }
  async create(password) {
    const owner = this.api.identity?.id, generation = this.api.generation;
    if (!owner || typeof password !== 'string' || password.length < 12 || password.length > 1024) {
      throw Error('Use a separate local unlock password of 12–1024 characters.');
    }
    const rsa = await keys.generateRsaKeyPair(), signing = await generateSigningKeyPair();
    const row = { local_id: crypto.randomUUID(), owner_id: owner, version: 1, phase: 'prepared',
      rsa_jwk: await keys.exportRegistrationJwk(rsa.publicKey), signing_jwk: await keys.exportRegistrationJwk(signing.publicKey),
      rsa_blob: await keys.exportPrivateKeyEncrypted(rsa.privateKey, password, 'rsa'),
      signing_blob: await keys.exportPrivateKeyEncrypted(signing.privateKey, password, 'ecdsa') };
    this.guard(owner, generation);
    await this.store.put(row);
    return this.unlock(row.local_id, password);
  }
  async reconcile(row, generation) {
    for (const [id, purpose, jwk] of [[row.rsa_key_id, 'rsa-oaep', row.rsa_jwk],
      [row.signing_key_id, 'ecdsa-signing', row.signing_jwk]]) {
      const trusted = await this.api.key(id);
      if (trusted.id !== id || trusted.purpose !== purpose || canonicalize(trusted.public_jwk) !== canonicalize(jwk) ||
          trusted.fingerprint !== await sha256Hex(canonicalBytes(jwk))) throw Error('Registered key does not match the local vault.');
    }
    this.guard(row.owner_id, generation);
    row.phase = 'active';
    await this.store.put(row);
  }
  async retryRegistration(id, password) {
    const owner = this.api.identity?.id, generation = this.api.generation;
    const previous = await this.store.get(id);
    if (!previous || previous.owner_id !== owner || previous.phase !== 'registering' ||
        !Number.isFinite(Date.parse(previous.expires_at)) || Date.parse(previous.expires_at) > Date.now()) {
      throw Error('Only an expired unresolved registration may be retried explicitly.');
    }
    for (const keyId of [previous.rsa_key_id, previous.signing_key_id]) {
      try { await this.api.key(keyId); }
      catch (error) { if (error.status === 404) continue; throw error; }
      throw Error('Existing registered keys must be recovered, not replaced.');
    }
    await keys.importPrivateKeyEncrypted(previous.rsa_blob, password);
    await keys.importPrivateKeyEncrypted(previous.signing_blob, password);
    this.guard(owner, generation);
    const next = { ...previous, local_id: crypto.randomUUID(), phase: 'prepared' };
    await this.store.put(next);
    return this.unlock(next.local_id, password);
  }
  async unlock(id, password) {
    const owner = this.api.identity?.id, generation = this.api.generation;
    const row = await this.store.get(id);
    if (!row || row.owner_id !== owner || row.version !== 1) throw Error('No local keys for this account.');
    const rsaPrivate = await keys.importPrivateKeyEncrypted(row.rsa_blob, password);
    const signingPrivate = await keys.importPrivateKeyEncrypted(row.signing_blob, password);
    const rsaPublic = await importJwk(row.rsa_jwk, 'rsa-oaep');
    const signingPublic = await importJwk(row.signing_jwk, 'ecdsa-signing');
    this.guard(owner, generation);
    if (row.phase === 'prepared') {
      const response = await this.api.challenge({ rsa_jwk: row.rsa_jwk, signing_jwk: row.signing_jwk });
      const raw = fromBase64Url(response.association);
      const association = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
      if (canonicalize(association) !== new TextDecoder().decode(raw) || association.domain !== 'ssi-key-registration-v1' ||
          association.owner_id !== owner || association.challenge_id !== response.challenge_id ||
          !UUID_RE.test(response.challenge_id) || !UUID_RE.test(response.rsa_key_id) || !UUID_RE.test(response.signing_key_id) ||
          response.rsa_key_id === response.signing_key_id || association.expires_at !== response.expires_at ||
          !Number.isFinite(Date.parse(response.expires_at)) || Date.parse(response.expires_at) <= Date.now() ||
          canonicalize(association.keys) !== canonicalize([
            { id: response.rsa_key_id, purpose: 'rsa-oaep', public_jwk: row.rsa_jwk },
            { id: response.signing_key_id, purpose: 'ecdsa-signing', public_jwk: row.signing_jwk },
          ])) throw Error('Invalid key association.');
      const proof = await sign(signingPrivate, raw);
      await verify(signingPublic, raw, proof);
      Object.assign(row, { phase: 'registering', challenge_id: response.challenge_id,
        rsa_key_id: response.rsa_key_id, signing_key_id: response.signing_key_id, expires_at: response.expires_at });
      this.guard(owner, generation);
      await this.store.put(row);
      const result = await this.api.register({ challenge_id: response.challenge_id, proof: toBase64Url(proof) });
      if (result.rsa_key_id !== row.rsa_key_id || result.signing_key_id !== row.signing_key_id) throw Error('Invalid registration result.');
    }
    // A registering vault after response loss uses trusted lookup, never an automatic new keypair.
    if (!['active', 'registering'].includes(row.phase)) throw Error('Local vault requires review.');
    await this.reconcile(row, generation);
    return { owner, generation, localId: row.local_id, rsaId: row.rsa_key_id, signingId: row.signing_key_id,
      rsaPrivate, rsaPublic, signingPrivate, signingPublic };
  }
}
