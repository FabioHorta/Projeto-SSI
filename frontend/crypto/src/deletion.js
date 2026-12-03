/** Owner-signed deletion request helpers for the owner-only file API. */
import { DELETION_REQUEST_TTL_MS, ECDSA_SIGNATURE_LENGTH_BYTES, SHA_256, UUID_RE } from './params.js'
import { canonicalBytes, toBase64Url, toHex } from './encoding.js'
import { checkManifest, sign } from './signatures.js'
import { FormatError } from './errors.js'

/**
 * Builds the detached owner signature accepted by POST /files/{id}/deletion.
 * The manifest must be the verified owner-only manifest for the current file.
 */
export async function createOwnerDeletionAuthorization({
    manifest,
    ownerId,
    signingKeyId,
    signingPrivateKey,
    now = Date.now()
}) {
    if (!manifest || manifest.owner_id !== ownerId || !signingKeyId || !signingPrivateKey)
        throw new FormatError('verified manifest, owner and signing key are required')
    // The backend schema (OwnerDeletionRequest) only accepts canonical lowercase UUIDs.
    if (!UUID_RE.test(ownerId) || !UUID_RE.test(signingKeyId))
        throw new FormatError('owner and signing key IDs must be lowercase UUIDs')
    if (!Number.isSafeInteger(now)) throw new FormatError('invalid clock value')

    const checkedManifest = checkManifest(manifest)
    // Must be byte-identical to the backend's stored canonical manifest (RFC 8785), because the
    // server hashes those stored bytes and compares with file_manifest_sha256.
    const manifestBytes = canonicalBytes(checkedManifest)
    const digest = new Uint8Array(await crypto.subtle.digest(SHA_256, manifestBytes))
    // Whole seconds, UTC, '+00:00' suffix: the exact format the backend re-serialises and compares.
    const expiresAt = new Date(Math.floor((now + DELETION_REQUEST_TTL_MS) / 1000) * 1000)
        .toISOString().replace('.000Z', '+00:00')
    const signedRequest = {
        domain: 'ssi-delete-request-v1',
        request_id: crypto.randomUUID().toLowerCase(),
        action: 'delete',
        file_id: checkedManifest.file_id,
        revision: checkedManifest.revision,
        owner_id: ownerId,
        signing_key_id: signingKeyId,
        file_manifest_sha256: toHex(digest),
        nonce: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        expires_at: expiresAt
    }
    const signature = await sign(signingPrivateKey, canonicalBytes(signedRequest))
    if (signature.length !== ECDSA_SIGNATURE_LENGTH_BYTES)
        throw new FormatError('unexpected deletion signature length')
    return { signed_request: signedRequest, signature: toBase64Url(signature) }
}
