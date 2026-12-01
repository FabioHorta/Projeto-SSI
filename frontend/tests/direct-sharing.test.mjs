import assert from 'node:assert/strict'
import test, { before } from 'node:test'
import * as shared from '../shared-flow.js'
import { generateRsaKeyPair, exportRegistrationJwk } from '../crypto/src/key-vault.js'
import { fromBase64Url } from '../crypto/src/encoding.js'

let people, prepared, meta, content
const plaintext = new TextEncoder().encode('Direct secret: each recipient opens independently.')
before(async () => {
    people = await Promise.all(['owner', 'recipient', 'outsider'].map(async name => {
        const rsa = await generateRsaKeyPair()
        const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
        const id = crypto.randomUUID(), rsaId = crypto.randomUUID(), signingId = crypto.randomUUID()
        return { directory: { id, name, rsa: { id: rsaId, public_jwk: await exportRegistrationJwk(rsa.publicKey) },
            signing: { id: signingId, public_jwk: await exportRegistrationJwk(signing.publicKey) } },
            vault: { ownerId: id, rsaKeyId: rsaId, signingKeyId: signingId,
                rsaPrivateKey: rsa.privateKey, signingPrivateKey: signing.privateKey } }
    }))
    prepared = await shared.prepareDirectUpload({ vault: people[0].vault, bytes: plaintext,
        filename: 'direct.txt', mime: 'text/plain', participants: people.slice(0, 2).map(p => p.directory) })
    const body = prepared.body
    meta = { manifest: JSON.parse(body.get('manifest')), policy: JSON.parse(body.get('policy')),
        signature: body.get('signature'), encrypted_metadata: JSON.parse(body.get('encrypted_metadata')) }
    content = new Uint8Array(await body.get('content').arrayBuffer())
})

test('direct sharing creates a signed policy and both recipients open independently', async () => {
    assert.equal(meta.manifest.sharing_mode, 'direct')
    assert.equal(meta.policy.domain, 'ssi-direct-policy-v1')
    assert.equal(meta.policy.total_n, 2)
    assert.equal('threshold_k' in meta.policy, false)
    const envelopes = JSON.parse(prepared.body.get('recipient_envelopes'))
    for (const [index, person] of people.slice(0, 2).entries()) {
        assert.equal(fromBase64Url(envelopes[index].encrypted_envelope).length, 384)
        assert.equal('share_index' in envelopes[index], false)
        const file = await shared.openDirectFile({ vault: person.vault, fileId: prepared.fileId, meta, content,
            ownerDirectoryEntry: people[0].directory,
            envelope: { envelope: envelopes[index].encrypted_envelope, rsa_key_id: person.vault.rsaKeyId } })
        assert.equal(file.filename, 'direct.txt')
        assert.deepEqual(file.bytes, plaintext)
    }
})

test('outsiders, substituted envelopes, altered policy and ciphertext cannot open a direct file', async () => {
    const envelope = JSON.parse(prepared.body.get('recipient_envelopes'))[1]
    const args = { vault: people[1].vault, fileId: prepared.fileId, meta, content, ownerDirectoryEntry: people[0].directory,
        envelope: { envelope: envelope.encrypted_envelope, rsa_key_id: people[1].vault.rsaKeyId } }
    await assert.rejects(() => shared.openDirectFile({ ...args, vault: people[2].vault }))
    await assert.rejects(() => shared.openDirectFile({ ...args, fileId: crypto.randomUUID() }), /requested file/)
    await assert.rejects(() => shared.openDirectFile({ ...args, envelope: { ...args.envelope, rsa_key_id: crypto.randomUUID() } }))
    const wrongEnvelope = JSON.parse(prepared.body.get('recipient_envelopes'))[0].encrypted_envelope
    await assert.rejects(() => shared.openDirectFile({ ...args, envelope: { ...args.envelope, envelope: wrongEnvelope } }))
    const changed = structuredClone(meta); changed.policy.total_n = 3
    await assert.rejects(() => shared.openDirectFile({ ...args, meta: changed }))
    const corrupt = content.slice(); corrupt[0] ^= 1
    await assert.rejects(() => shared.openDirectFile({ ...args, content: corrupt }))
    const alteredMeta = structuredClone(meta); alteredMeta.encrypted_metadata.nonce = meta.manifest.content_nonce
    await assert.rejects(() => shared.openDirectFile({ ...args, meta: alteredMeta }))
})

test('direct upload rejects duplicate participants and a missing owner', async () => {
    const args = { vault: people[0].vault, bytes: plaintext, filename: 'file.txt', mime: 'text/plain' }
    await assert.rejects(() => shared.prepareDirectUpload({ ...args, participants: [people[1].directory] }))
    await assert.rejects(() => shared.prepareDirectUpload({ ...args, participants: [people[0].directory, people[0].directory] }))
})
