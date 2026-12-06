import assert from 'node:assert/strict'
import test, { before } from 'node:test'
import * as shared from '../shared-flow.js'
import { generateRsaKeyPair, exportRegistrationJwk } from '../crypto/src/key-vault.js'
import { canonicalBytes, fromBase64Url, toBase64Url } from '../crypto/src/encoding.js'
import { sign } from '../crypto/src/signatures.js'
import { decryptShare } from '../crypto/src/share-envelopes.js'
import { AuthenticationError } from '../crypto/src/errors.js'

let original, current, previousFile, owner, recipient, forwarded, forwardingContext, requestPrivateKey, otherPrivateKey, approvalArgs
const plaintext = new TextEncoder().encode('Synthetic adversarial control: only verified plaintext may be returned.')

async function identity(id = crypto.randomUUID()) {
    const rsa = await generateRsaKeyPair()
    const signing = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    const rsaId = crypto.randomUUID(), signingId = crypto.randomUUID()
    return { directory: { id, rsa: { id: rsaId, public_jwk: await exportRegistrationJwk(rsa.publicKey) },
        signing: { id: signingId, public_jwk: await exportRegistrationJwk(signing.publicKey) } },
        vault: { ownerId: id, rsaKeyId: rsaId, signingKeyId: signingId,
            rsaPrivateKey: rsa.privateKey, signingPrivateKey: signing.privateKey } }
}

async function directFixture(fileOwner, fileRecipient) {
    const prepared = await shared.prepareDirectUpload({ vault: fileOwner.vault, bytes: plaintext,
        filename: 'synthetic.txt', mime: 'text/plain', participants: [fileOwner.directory, fileRecipient.directory] })
    const body = prepared.body
    return { vault: fileRecipient.vault, fileId: prepared.fileId,
        ownerDirectoryEntry: fileOwner.directory,
        meta: { manifest: JSON.parse(body.get('manifest')), policy: JSON.parse(body.get('policy')),
            signature: body.get('signature'), encrypted_metadata: JSON.parse(body.get('encrypted_metadata')) },
        content: new Uint8Array(await body.get('content').arrayBuffer()),
        envelope: { envelope: JSON.parse(body.get('recipient_envelopes'))[1].encrypted_envelope,
            rsa_key_id: fileRecipient.vault.rsaKeyId } }
}

async function rejectsWithoutRelease(action, expected) {
    let released
    await assert.rejects(async () => { released = await action() }, expected)
    assert.equal(released, undefined, 'a rejected operation must never resolve with plaintext or a share')
}

before(async () => {
    const oldOwner = await identity(), oldRecipient = await identity()
    original = await directFixture(oldOwner, oldRecipient)
    owner = await identity(oldOwner.directory.id)
    recipient = await identity(oldRecipient.directory.id)
    previousFile = await directFixture(owner, recipient)
    current = await directFixture(owner, recipient)

    const prepared = await shared.prepareThresholdUpload({ vault: owner.vault, bytes: plaintext,
        filename: 'collective.txt', mime: 'text/plain', k: 2, participants: [owner.directory, recipient.directory] })
    const meta = { manifest: JSON.parse(prepared.body.get('manifest')) }
    const request = await shared.createOpenRequest({ vault: owner.vault, meta })
    const recipientEnvelope = JSON.parse(prepared.body.get('recipient_envelopes'))[1]
    approvalArgs = { vault: recipient.vault, meta, initiatorDirectoryEntry: owner.directory,
        request: request.body, shareEnvelope: {
            envelope: recipientEnvelope.encrypted_envelope, share_index: recipientEnvelope.share_index,
            share_commitment: recipientEnvelope.share_commitment } }
    const approval = await shared.createApproval(approvalArgs)
    forwarded = fromBase64Url(approval.forwarded_envelope)
    forwardingContext = { fileId: prepared.fileId, revision: 1, shareIndex: recipientEnvelope.share_index,
        requestId: request.body.signed_request.request_id }
    requestPrivateKey = request.ephemeralPrivateKey
    otherPrivateKey = original.vault.rsaPrivateKey
})

for (const part of ['content', 'metadata', 'signature', 'recipient envelope']) {
    for (const position of ['first', 'middle', 'last']) {
        test(`direct ${part}: one-bit flip in ${position} byte rejects without plaintext release`, async () => {
            const args = { ...current, meta: structuredClone(current.meta), envelope: { ...current.envelope } }
            const bytes = part === 'content' ? current.content.slice()
                : fromBase64Url(part === 'metadata' ? args.meta.encrypted_metadata.ciphertext
                    : part === 'signature' ? args.meta.signature : args.envelope.envelope)
            const index = position === 'first' ? 0 : position === 'last' ? bytes.length - 1 : Math.floor(bytes.length / 2)
            bytes[index] ^= 1
            if (part === 'content') args.content = bytes
            else if (part === 'metadata') args.meta.encrypted_metadata.ciphertext = toBase64Url(bytes)
            else if (part === 'signature') args.meta.signature = toBase64Url(bytes)
            else args.envelope.envelope = toBase64Url(bytes)
            await rejectsWithoutRelease(() => shared.openDirectFile(args),
                part === 'signature' ? /Invalid owner signature/ : part === 'recipient envelope' ? /signed policy/ : /signed manifest/)
        })
    }
}

test('positive controls: current and older authorized key material open their matching original files; age alone is not revocation', async () => {
    for (const fixture of [original, previousFile, current]) {
        const result = await shared.openDirectFile(fixture)
        assert.deepEqual(result.bytes, plaintext)
    }
})

test('old RSA private key substituted under the current key ID cannot unwrap current ciphertext', async () => {
    await rejectsWithoutRelease(() => shared.openDirectFile({ ...current,
        vault: { ...current.vault, rsaPrivateKey: original.vault.rsaPrivateKey } }))
})

test('old RSA key version ID is rejected before use for a newer recipient envelope', async () => {
    await rejectsWithoutRelease(() => shared.openDirectFile({ ...current, vault: original.vault }), /matching recipient key/)
})

test('old signing key ID cannot replace the registered current owner key', async () => {
    await rejectsWithoutRelease(() => shared.openDirectFile({ ...current,
        ownerDirectoryEntry: original.ownerDirectoryEntry }), /file owner key/)
})

test('wrong signing public key under the expected current ID fails actual ECDSA verification', async () => {
    const substituted = { ...current.ownerDirectoryEntry, signing: {
        ...current.ownerDirectoryEntry.signing, public_jwk: original.ownerDirectoryEntry.signing.public_jwk } }
    await rejectsWithoutRelease(() => shared.openDirectFile({ ...current,
        ownerDirectoryEntry: substituted }), /Invalid owner signature/)
})

test('an envelope from an older different file for the same account and key fails signed policy binding', async () => {
    assert.equal(previousFile.vault.rsaKeyId, current.vault.rsaKeyId)
    assert.notEqual(previousFile.fileId, current.fileId)
    await rejectsWithoutRelease(() => shared.openDirectFile({ ...current, envelope: previousFile.envelope }), /signed policy/)
})

test('a complete valid older file bundle cannot satisfy a different requested file ID', async () => {
    await rejectsWithoutRelease(() => shared.openDirectFile({ ...previousFile, fileId: current.fileId }), /requested file/)
})

test('forwarded share positive control decrypts only under its original request context', async () => {
    const share = await decryptShare(forwarded, requestPrivateKey, forwardingContext)
    assert.equal(share.length, 33)
    share.fill(0)
})

for (const field of ['requestId', 'fileId', 'shareIndex']) {
    test(`forwarded share replay with wrong ${field} rejects without returning a share`, async () => {
        const context = { ...forwardingContext, [field]: field === 'shareIndex' ? 1 : crypto.randomUUID() }
        await rejectsWithoutRelease(() => decryptShare(forwarded, requestPrivateKey, context), AuthenticationError)
    })
}

test('forwarded share opened with an older unrelated RSA private key rejects without returning a share', async () => {
    await rejectsWithoutRelease(() => decryptShare(forwarded, otherPrivateKey, forwardingContext), AuthenticationError)
})

test('approval refuses an open request whose ephemeral key was swapped by the backend', async () => {
    const attacker = await generateRsaKeyPair()
    const args = structuredClone({ ...approvalArgs, vault: undefined })
    args.vault = approvalArgs.vault
    args.request.signed_request.ephemeral_rsa_jwk = await exportRegistrationJwk(attacker.publicKey)
    await rejectsWithoutRelease(() => shared.createApproval(args), /Invalid initiator signature/)
})

test('approval refuses an open request signed by a key other than the initiator directory key', async () => {
    const impostor = await identity(owner.directory.id)
    await rejectsWithoutRelease(() => shared.createApproval({ ...approvalArgs, initiatorDirectoryEntry: impostor.directory }),
        /not signed by the initiator key/)
})

test('approval refuses an unsigned open request', async () => {
    await rejectsWithoutRelease(() => shared.createApproval({ ...approvalArgs,
        request: { signed_request: approvalArgs.request.signed_request } }), /cannot be verified/)
})

async function resigned(change) {
    const signed = { ...approvalArgs.request.signed_request, ...change }
    const signature = toBase64Url(await sign(owner.vault.signingPrivateKey, canonicalBytes(signed)))
    return { ...approvalArgs, request: { signed_request: signed, signature } }
}

test('approval refuses a validly signed but expired open request', async () => {
    await rejectsWithoutRelease(async () => shared.createApproval(
        await resigned({ expires_at: '2000-01-01T00:00:00+00:00' })), /expired/)
})

test('approval refuses a validly signed open request for another file or policy', async () => {
    for (const change of [{ file_id: crypto.randomUUID() }, { policy_digest: 'a'.repeat(64) }])
        await rejectsWithoutRelease(async () => shared.createApproval(await resigned(change)), /does not match the signed manifest/)
})

test('AT-20 residual: a directory key swap after first contact is refused', async () => {
    const { pinDirectoryEntry } = await import('../api/client.js')
    const store = new Map(), storage = { getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) }
    const entry = (n) => ({ id: 'u1', rsa: { public_jwk: { kty: 'RSA', n, e: 'AQAB' } }, signing: { public_jwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } } })
    pinDirectoryEntry(entry('a'), storage)
    pinDirectoryEntry(entry('a'), storage)
    assert.throws(() => pinDirectoryEntry(entry('b'), storage), /changed since this browser first saw them/)
    assert.throws(() => pinDirectoryEntry(entry('a'), null), /storage.*unavailable/i)
})
