import test from 'node:test';
import assert from 'node:assert/strict';
import { OwnerApi } from '../owner/api.js';
import { OwnerFiles } from '../owner/files.js';
import { LocalVault } from '../owner/vault.js';
import { canonicalBytes, fromBase64Url } from '../crypto/src/encoding.js';
import { sha256Hex, verify } from '../crypto/src/signatures.js';

function memoryStore() {
  const rows = new Map();
  return { async get(id) { return structuredClone(rows.get(id)); },
    async put(row) { rows.set(row.local_id, structuredClone(row)); },
    async list(owner) { return structuredClone([...rows.values()].filter(r => r.owner_id === owner)); }, rows };
}
function registrationApi(owner) {
  const registered = new Map();
  return { identity: { id: owner, csrf_token: 'synthetic-csrf' }, generation: 0,
    async challenge(body) {
      const ids = [crypto.randomUUID(), crypto.randomUUID()];
      const association = { domain: 'ssi-key-registration-v1', challenge_id: crypto.randomUUID(), owner_id: owner,
        session_id: 's'.repeat(64), nonce: 'a'.repeat(43), expires_at: new Date(Date.now()+300000).toISOString(),
        keys: ids.map((id,i) => ({id, purpose: i ? 'ecdsa-signing':'rsa-oaep', public_jwk: i ? body.signing_jwk:body.rsa_jwk})) };
      this.association = association;
      const {toBase64Url} = await import('../crypto/src/encoding.js');
      return {challenge_id: association.challenge_id, association: toBase64Url(canonicalBytes(association)),
        expires_at: association.expires_at, rsa_key_id: ids[0], signing_key_id: ids[1]};
    },
    async register(body) {
      const a = this.association;
      const key = await crypto.subtle.importKey('jwk', a.keys[1].public_jwk, {name:'ECDSA', namedCurve:'P-256'},false,['verify']);
      await verify(key, canonicalBytes(a), fromBase64Url(body.proof));
      for (const row of a.keys) registered.set(row.id, {...row, fingerprint: await sha256Hex(canonicalBytes(row.public_jwk))});
      if (this.loseResponse) throw Error('synthetic lost response');
      return {rsa_key_id:a.keys[0].id, signing_key_id:a.keys[1].id};
    },
    async key(id) { const r=registered.get(id); if (!r) throw Object.assign(Error('missing'), {status:404}); return r; },
    registered };
}

test('registration response loss recovers durable encrypted keys without generating a replacement', async () => {
  const api = registrationApi(crypto.randomUUID()); api.loseResponse = true;
  const store=memoryStore(), vault=new LocalVault(store,api);
  await assert.rejects(vault.create('separate synthetic unlock password'));
  const staged=[...store.rows.values()][0];
  assert.equal(staged.phase,'registering');
  assert.equal(JSON.stringify(staged).includes('PRIVATE KEY'),false);
  api.loseResponse=false;
  const recovered=await new LocalVault(store,api).unlock(staged.local_id,'separate synthetic unlock password');
  assert.equal(recovered.rsaId,staged.rsa_key_id);
  assert.equal(store.rows.size,1);
  await assert.rejects(new LocalVault(store,api).unlock(staged.local_id,'wrong password'));
  api.identity={id:crypto.randomUUID()};
  await assert.rejects(new LocalVault(store,api).unlock(staged.local_id,'separate synthetic unlock password'));
});

test('real crypto owner round-trip rejects ciphertext substitution and retries identical upload bytes', async () => {
  const api=registrationApi(crypto.randomUUID()), vault=new LocalVault(memoryStore(),api);
  const keys=await vault.create('separate synthetic unlock password');
  const controller=new OwnerFiles(api,keys);
  const plaintext=new TextEncoder().encode('Synthetic owner-only complete crypto flow.');
  const prepared=await controller.prepare(plaintext,{filename:'<img src=x>.txt',mime:'text/plain'});
  let previous;
  api.upload=async (id,form) => {
    const bytes=new Uint8Array(await form.get('content').arrayBuffer());
    if (previous) assert.deepEqual(bytes,previous);
    previous=bytes;
    return {status:202,body:{operation_id:id,status:'pending'}};
  };
  await controller.submit(prepared); await controller.submit(prepared);
  const bundle={encrypted_metadata:prepared.parts.encrypted_metadata, manifest:prepared.parts.manifest,
    signature:prepared.parts.signature, wrapped_key:prepared.parts.wrapped_key};
  api.metadata=async()=>structuredClone(bundle); api.content=async()=>prepared.parts.content.slice();
  const result=await controller.download(prepared.fileId);
  assert.deepEqual(result.bytes,plaintext); assert.equal(result.metadata.filename,'<img src=x>.txt');
  api.content=async()=>{ const bad=prepared.parts.content.slice(); bad[0]^=1; return bad; };
  await assert.rejects(controller.download(prepared.fileId));
  api.generation++;
  await assert.rejects(controller.submit(prepared));
});

test('API bounds responses and includes CSRF only on authenticated same-origin writes',async()=>{
 const calls=[];
 const api=new OwnerApi(async(path,options)=>{
   calls.push({path,options});
   return new Response(JSON.stringify({id:crypto.randomUUID(),csrf_token:'synthetic-csrf'}),{headers:{'Content-Type':'application/json'}});
 });
 await api.session(); await api.challenge({rsa_jwk:{},signing_jwk:{}});
 assert.equal(calls[1].options.headers['X-CSRF-Token'],'synthetic-csrf');
 assert.equal(calls[1].options.credentials,'same-origin');
 assert.equal(calls[1].options.redirect,'error');
 const huge=new OwnerApi(async()=>new Response('x'.repeat(65537)));
 await assert.rejects(huge.session());
 api.clear(); await assert.rejects(api.challenge({}));
});


test('expired uncommitted registration retries the same durable keys only on explicit request',async()=>{
 const api=registrationApi(crypto.randomUUID()), store=memoryStore(), vault=new LocalVault(store,api);
 const original=api.register; api.register=async()=>{throw Error('request never committed');};
 await assert.rejects(vault.create('separate synthetic unlock password'));
 const row=[...store.rows.values()][0];
 await assert.rejects(vault.retryRegistration(row.local_id,'separate synthetic unlock password'));
 row.expires_at=new Date(Date.now()-1000).toISOString(); await store.put(row);
 api.register=original;
 const recovered=await vault.retryRegistration(row.local_id,'separate synthetic unlock password');
 assert.notEqual(recovered.localId,row.local_id);
 const next=await store.get(recovered.localId);
 assert.deepEqual(next.rsa_jwk,row.rsa_jwk);
 assert.equal(store.rows.size,2);
});
