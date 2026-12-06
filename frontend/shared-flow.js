/**
 * Direct and collective sharing for the demo UI, built from the crypto library.
 *
 * Upload:  random DEK → AES-256-GCM content/metadata → Shamir split of the DEK (audited library) →
 *          each share RSA-OAEP-encrypted to one participant → signed policy + signed v2 manifest.
 * Direct: the complete DEK is RSA-OAEP-encrypted separately for each authorized recipient.
 * Open:    the initiator signs a request with a fresh ephemeral RSA key; each approving participant
 *          decrypts only their own share, checks its commitment and re-encrypts it to the ephemeral key;
 *          with k approvals the initiator rebuilds the DEK locally. The server never sees a share or the DEK.
 */
import { canonicalBytes, fromBase64Url, toBase64Url } from './crypto/src/encoding.js'
import * as files from './crypto/src/files.js'
import { sign, verify, sha256Hex, metadataDigest } from './crypto/src/signatures.js'
import { generateRsaKeyPair, exportRegistrationJwk, wrapDek, unwrapDek } from './crypto/src/key-vault.js'
import { computeDirectPolicyDigest } from './crypto/src/direct-policy.js'
import { buildShareEnvelopesLib, openShareEnvelope, encryptShare, decryptShare, verifyShareCommitment }
    from './crypto/src/share-envelopes.js'
import { buildCollectivePolicy, computePolicyDigest, verifyPolicyDigest } from './crypto/src/collective-policy.js'
import { combineDekLib } from './crypto/src/shamir-library.js'
import { ENCRYPTION_ALGORITHM_ID } from './crypto/src/params.js'

const REVISION = 1
/** Resolve display names to cryptographic identities; aliases cannot count as extra people. */
export async function resolveParticipants(ownerId, text, directory) {
    const names = [...new Set(text.split(/\s+/).filter(Boolean))]
    const entries = await Promise.all([
        directory.keyDirectory(ownerId),
        ...names.map(name => directory.keyDirectoryByName(name))
    ])
    return [...new Map(entries.map(entry => [entry.id, entry])).values()]
}

const importRsa = jwk => crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt'])
const importEcdsa = jwk => crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
const signB64 = async (key, object) => toBase64Url(await sign(key, canonicalBytes(object)))
const randomB64 = n => toBase64Url(crypto.getRandomValues(new Uint8Array(n)))
/** Same UTC format the server accepts: seconds precision and an explicit +00:00 offset. */
const expiresIn = ms => new Date(Math.floor((Date.now() + ms) / 1000) * 1000).toISOString().replace('.000Z', '+00:00')

/**
 * @param {object} p
 * @param {object} p.vault unlocked owner vault
 * @param {{id:string, rsa:{id:string, public_jwk:object}}[]} p.participants directory entries, owner included
 * @param {number} p.k threshold
 * @returns {Promise<{fileId: string, body: FormData}>} prepared POST /shared-files data, safe to resend
 */
export const prepareThresholdUpload = args => prepareSharedUpload({ ...args, mode: 'threshold' })
export const prepareDirectUpload = args => prepareSharedUpload({ ...args, mode: 'direct' })

async function prepareSharedUpload({ vault, bytes, filename, mime, participants, k, mode }) {
    if (!participants.some(p => p.id === vault.ownerId)) throw new Error('The owner must be a participant.')
    if (participants.length > 10 || new Set(participants.map(p => p.id)).size !== participants.length)
        throw new Error('Choose at most 10 distinct participants.')
    const fileId = files.generateFileId()
    const dek = await files.generateDek()
    const content = await files.encryptContent(dek, bytes, fileId, REVISION)
    const metadata = await files.encryptMetadata(dek, { filename, mime: mime || 'application/octet-stream' }, fileId, REVISION)

    const entries = mode === 'direct' ? await Promise.all(participants.map(async p => {
        const key = await crypto.subtle.importKey('jwk', p.rsa.public_jwk,
            { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['wrapKey'])
        const envelope = await wrapDek(dek, key)
        return { participant_id: p.id, rsa_key_id: p.rsa.id, envelope, envelope_sha256: await sha256Hex(envelope) }
    })) : await buildShareEnvelopesLib({ dek, k, fileId, revision: REVISION, participants: await Promise.all(
        participants.map(async p => ({ participantId: p.id, rsaKeyId: p.rsa.id, rsaPublicKey: await importRsa(p.rsa.public_jwk) }))) })
    const policy = mode === 'direct' ? {
        domain: 'ssi-direct-policy-v1', policy_id: crypto.randomUUID(), file_id: fileId, revision: REVISION,
        owner_id: vault.ownerId, sharing_mode: 'direct', total_n: entries.length,
        recipients: entries.map(({ participant_id, rsa_key_id, envelope_sha256 }) =>
            ({ participant_id, rsa_key_id, envelope_sha256 }))
    } : buildCollectivePolicy({ policyId: crypto.randomUUID(), fileId, revision: REVISION,
        ownerId: vault.ownerId, k, entries })
    const manifest = {
        domain: 'ssi-shared-file-manifest-v2', format_version: 2, file_id: fileId, revision: REVISION,
        owner_id: vault.ownerId, sharing_mode: mode, encryption_algorithm: ENCRYPTION_ALGORITHM_ID,
        content_nonce: toBase64Url(content.nonce), metadata_nonce: metadata.nonce,
        content_sha256: await sha256Hex(content.ciphertext), metadata_sha256: await metadataDigest(metadata),
        policy_id: policy.policy_id, policy_digest: await (mode === 'direct' ? computeDirectPolicyDigest(policy) : computePolicyDigest(policy)),
        signing_key_id: vault.signingKeyId
    }
    const envelopes = entries.map(e => ({
        participant_id: e.participant_id, rsa_key_id: e.rsa_key_id, encrypted_envelope: toBase64Url(e.envelope),
        envelope_sha256: e.envelope_sha256, share_index: e.share_index, share_commitment: e.share_commitment
    }))
    const body = new FormData()
    body.append('content', new Blob([content.ciphertext], { type: 'application/octet-stream' }), 'content.bin')
    // Control parts are plain text fields (the server rejects them as file parts).
    body.append('encrypted_metadata', JSON.stringify(metadata))
    body.append('manifest', JSON.stringify(manifest))
    body.append('signature', await signB64(vault.signingPrivateKey, manifest))
    body.append('policy', JSON.stringify(policy))
    body.append('recipient_envelopes', JSON.stringify(envelopes))
    return { fileId, body }
}

/** Verifies the owner's manifest signature and the policy digest before anything is trusted. */
export async function verifySharedMetadata(meta, ownerDirectoryEntry) {
    const { manifest, policy } = meta
    const ownerKey = await importEcdsa(ownerDirectoryEntry.signing.public_jwk)
    if (manifest.signing_key_id !== ownerDirectoryEntry.signing.id || manifest.owner_id !== ownerDirectoryEntry.id)
        throw new Error('Manifest is not signed by the file owner key.')
    if (!(await verify(ownerKey, canonicalBytes(manifest), fromBase64Url(meta.signature))))
        throw new Error('Invalid owner signature on the manifest.')
    if (manifest.sharing_mode !== policy.sharing_mode || manifest.file_id !== policy.file_id
        || manifest.owner_id !== policy.owner_id || manifest.policy_id !== policy.policy_id
        || manifest.revision !== policy.revision || manifest.revision !== REVISION)
        throw new Error('Policy context does not match the manifest.')
    if (!(policy.sharing_mode === 'direct'
        ? await computeDirectPolicyDigest(policy) === manifest.policy_digest
        : await verifyPolicyDigest(policy, manifest.policy_digest)))
        throw new Error('Policy does not match the signed manifest.')
    return meta
}

/** Each authorized recipient opens their own complete DEK without requesting any approvals. */
export async function openDirectFile({ vault, fileId, meta, ownerDirectoryEntry, envelope, content }) {
    await verifySharedMetadata(meta, ownerDirectoryEntry)
    const { manifest, policy } = meta
    if (manifest.file_id !== fileId) throw new Error('Manifest does not match the requested file.')
    if (manifest.sharing_mode !== 'direct') throw new Error('This file requires collective approval.')
    const recipient = policy.recipients.find(r => r.participant_id === vault.ownerId)
    if (!recipient || recipient.rsa_key_id !== vault.rsaKeyId || envelope.rsa_key_id !== vault.rsaKeyId)
        throw new Error('This account has no matching recipient key.')
    const wrapped = fromBase64Url(envelope.envelope)
    if (await sha256Hex(wrapped) !== recipient.envelope_sha256)
        throw new Error('Recipient envelope does not match the signed policy.')
    if (await sha256Hex(content) !== manifest.content_sha256
        || await metadataDigest(meta.encrypted_metadata) !== manifest.metadata_sha256
        || meta.encrypted_metadata.nonce !== manifest.metadata_nonce)
        throw new Error('Encrypted file does not match the signed manifest.')
    const dek = await unwrapDek(wrapped, vault.rsaPrivateKey)
    const metadata = await files.decryptMetadata(dek, meta.encrypted_metadata, manifest.file_id, manifest.revision)
    const bytes = await files.decryptContent(dek, fromBase64Url(manifest.content_nonce), content,
        manifest.file_id, manifest.revision)
    return { ...metadata, bytes }
}

/** Initiator: signed open request with a fresh ephemeral RSA key (kept in memory only). */
export async function createOpenRequest({ vault, meta }) {
    const ephemeral = await generateRsaKeyPair()
    const signedRequest = {
        domain: 'ssi-open-request-v1', request_id: crypto.randomUUID(), action: 'open',
        file_id: meta.manifest.file_id, revision: REVISION, policy_digest: meta.manifest.policy_digest,
        initiator_id: vault.ownerId, initiator_signing_key_id: vault.signingKeyId,
        ephemeral_rsa_jwk: await exportRegistrationJwk(ephemeral.publicKey),
        nonce: randomB64(32), expires_at: expiresIn(4 * 60 * 1000)
    }
    return { body: { signed_request: signedRequest, signature: await signB64(vault.signingPrivateKey, signedRequest) },
        ephemeralPrivateKey: ephemeral.privateKey }
}

/**
 * Before a share leaves this browser: the request must be signed by the initiator's registered key and
 * bound to the verified manifest, so a backend cannot swap in its own ephemeral key (AT-20).
 */
async function verifyOpenRequest(signed, signature, meta, initiator) {
    if (!signature || !meta?.manifest || !initiator?.signing)
        throw new Error('Open request cannot be verified.')
    if (signed.initiator_id !== initiator.id || signed.initiator_signing_key_id !== initiator.signing.id)
        throw new Error('Open request is not signed by the initiator key.')
    if (!(await verify(await importEcdsa(initiator.signing.public_jwk), canonicalBytes(signed), fromBase64Url(signature))))
        throw new Error('Invalid initiator signature on the open request.')
    if (signed.domain !== 'ssi-open-request-v1' || signed.action !== 'open' || signed.revision !== REVISION
        || signed.file_id !== meta.manifest.file_id || signed.policy_digest !== meta.manifest.policy_digest)
        throw new Error('Open request does not match the signed manifest.')
    if (!(Date.parse(signed.expires_at) > Date.now())) throw new Error('Open request has expired.')
}

/** Participant: verify the request, decrypt own share, check it, re-encrypt it to the request's ephemeral key, sign the approval. */
export async function createApproval({ vault, request, shareEnvelope, meta, initiatorDirectoryEntry }) {
    const signed = request.signed_request
    await verifyOpenRequest(signed, request.signature, meta, initiatorDirectoryEntry)
    const shareIndex = shareEnvelope.share_index
    const share = await openShareEnvelope({ envelope: fromBase64Url(shareEnvelope.envelope),
        rsaPrivateKey: vault.rsaPrivateKey, context: { fileId: signed.file_id, revision: REVISION, shareIndex },
        commitment: shareEnvelope.share_commitment })
    let forwarded
    try {
        forwarded = await encryptShare(share, await importRsa(signed.ephemeral_rsa_jwk),
            { fileId: signed.file_id, revision: REVISION, shareIndex, requestId: signed.request_id })
    } finally { share.fill(0) }
    const approval = {
        domain: 'ssi-open-approval-v1', request_id: signed.request_id, file_id: signed.file_id, revision: REVISION,
        policy_digest: signed.policy_digest, participant_id: vault.ownerId,
        participant_signing_key_id: vault.signingKeyId, share_index: shareIndex,
        share_commitment: shareEnvelope.share_commitment, forwarded_envelope_sha256: await sha256Hex(forwarded),
        expires_at: signed.expires_at
    }
    return { signed_approval: approval, signature: await signB64(vault.signingPrivateKey, approval),
        forwarded_envelope: toBase64Url(forwarded) }
}

/** Initiator: open k forwarded shares, check each against the signed policy, rebuild the DEK, decrypt. */
export async function openWithBundle({ meta, bundle, ephemeralPrivateKey, requestId, content }) {
    const { manifest, policy } = meta
    const fileId = manifest.file_id
    const commitments = new Map(policy.recipients.map(r => [r.share_index, r.share_commitment]))
    const shares = []
    try {
        for (const { approval, forwarded_envelope: forwarded } of bundle.approvals) {
            const context = { fileId, revision: REVISION, shareIndex: approval.share_index, requestId }
            const share = await decryptShare(fromBase64Url(forwarded), ephemeralPrivateKey, context)
            if (!(await verifyShareCommitment(share, { fileId, revision: REVISION, shareIndex: approval.share_index },
                commitments.get(approval.share_index)))) throw new Error('A forwarded share does not match the policy.')
            shares.push(share)
        }
        const dek = await combineDekLib(shares, policy.threshold_k)
        const metadata = await files.decryptMetadata(dek, meta.encrypted_metadata, fileId, REVISION)
        if (await sha256Hex(content) !== manifest.content_sha256) throw new Error('Ciphertext does not match the manifest.')
        const bytes = await files.decryptContent(dek, fromBase64Url(manifest.content_nonce), content, fileId, REVISION)
        return { ...metadata, bytes, sharesUsed: shares.length }
    } finally { for (const s of shares) s.fill(0) }
}
