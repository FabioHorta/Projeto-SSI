/**
 * Same-origin API client for the demo UI (adapted from Chloe's first client, branch `frontend`, commit 0cce033): session cookies only (no Bearer token in JS), CSRF token from GET /auth/session,
 * multipart upload built by crypto/src/owner-flow.js (canonical JSON parts, fixed order), errors in the backend's safe { code, message, request_id } shape.
 */

let csrfToken = null

export class ApiError extends Error {
    constructor(status, code, message) {
        super(message || `Request failed (${status})`)
        this.status = status
        this.code = code
    }
}

async function call(path, { method = 'GET', body, headers = {}, write = false, binary = false } = {}) {
    const finalHeaders = new Headers(headers)
    if (write) {
        if (!csrfToken) throw new ApiError(401, 'NO_SESSION', 'Sign in again.')
        finalHeaders.set('X-CSRF-Token', csrfToken)
    }
    const response = await fetch(path, {
        method, body, headers: finalHeaders,
        credentials: 'same-origin', cache: 'no-store', redirect: 'error'
    })
    if (!response.ok) {
        let code = null, message = null
        // File routes send { code, message }; FastAPI auth errors send { detail }; proxies may send plain text.
        try {
            const body = await response.json()
            code = body.code ?? null
            message = body.message ?? (typeof body.detail === 'string' ? body.detail : null)
        } catch { /* non-JSON error body */ }
        if (response.status === 401) csrfToken = null
        throw new ApiError(response.status, code, message)
    }
    if (response.status === 204) return null
    if (binary) return new Uint8Array(await response.arrayBuffer())
    return { status: response.status, body: await response.json() }
}

const json = (path, value) => call(path, {
    method: 'POST', write: true, body: JSON.stringify(value),
    headers: { 'Content-Type': 'application/json' }
})
const id = value => encodeURIComponent(value)

// ---- session ----------------------------------------------------------------
export async function getSession() {
    const { body } = await call('/auth/session')
    csrfToken = body.csrf_token
    return body
}
export function getCsrfToken() { return csrfToken }
export function redirectOidcLogin() { window.location.href = '/auth/oidc/login' }
export async function logout() {
    try { await call('/auth/logout', { method: 'POST', write: true }) } finally { csrfToken = null }
}

// ---- pseudonymous (anonymous with traceability) login ------------------------
// Names match crypto/src/anonymous-auth.js. Challenge/login run before a session exists, so no CSRF header.
const publicJson = (path, value) => call(path, {
    method: 'POST', body: JSON.stringify(value), headers: { 'Content-Type': 'application/json' }
}).then(r => r.body)
export const anonymousApi = {
    requestAnonymousChallenge: body => publicJson('/auth/anonymous/challenge', body),
    completeAnonymousLogin: body => publicJson('/auth/anonymous/login', body),
    createInvitation: () => json('/auth/anonymous/invitations', {}).then(r => r.body)
}

// ---- key registration (injected into owner-flow.registerNewKeyPair) ---------
export const keyApi = {
    requestKeyChallenge: body => json('/auth/keys/challenge', body).then(r => r.body),
    submitKeyProof: body => json('/auth/keys', body).then(r => r.body)
}

// ---- owner files --------------------------------------------------------------
export async function listFiles() { return (await call('/files?limit=50')).body.files }
export async function fileBundle(fileId) { return (await call(`/files/${id(fileId)}`)).body }
export function fileContent(fileId) { return call(`/files/${id(fileId)}/content`, { binary: true }) }

/** request = owner-flow.buildUploadRequest(prepared, { csrfToken }) */
export function uploadFile(request) {
    return call('/files', { method: 'POST', write: true, body: request.body,
        headers: { 'Idempotency-Key': request.headers['Idempotency-Key'] } })
}

/** body = deletion.createOwnerDeletionAuthorization(...) */
export async function requestDeletion(fileId, body) {
    return (await json(`/files/${id(fileId)}/deletion`, body)).body
}

// ---- direct and collective sharing ----------------------------------------------
export async function keyDirectory(userId) { return (await call(`/auth/keys/directory/${id(userId)}`)).body }
export async function keyDirectoryByName(name) { return (await call(`/auth/keys/directory?name=${id(name)}`)).body }
export async function listSharedFiles() { return (await call('/shared-files')).body.files }
export function uploadShared(body) { return call('/shared-files', { method: 'POST', write: true, body }) }
export async function sharedMetadata(fileId) { return (await call(`/shared-files/${id(fileId)}/metadata`)).body }
export function sharedContent(fileId) { return call(`/shared-files/${id(fileId)}/content`, { binary: true }) }
export async function shareEnvelope(fileId) { return (await call(`/shared-files/${id(fileId)}/share-envelope`)).body }
export async function directEnvelope(fileId) { return (await call(`/shared-files/${id(fileId)}/direct-envelope`)).body }
export async function createOpenRequest(fileId, body) {
    return (await json(`/shared-files/${id(fileId)}/open-requests`, body)).body
}
export async function listOpenRequests() { return (await call('/open-requests')).body.requests }
export async function approveOpenRequest(requestId, body) {
    return (await json(`/open-requests/${id(requestId)}/approvals`, body)).body
}
export async function openRequestStatus(requestId) { return (await call(`/open-requests/${id(requestId)}`)).body }
export async function openBundle(requestId) { return (await call(`/open-requests/${id(requestId)}/bundle`)).body }

export async function listAuditEvents(beforeId) {
    const cursor = beforeId === undefined ? '' : `&before_id=${id(beforeId)}`
    return (await call(`/audit/events?limit=50${cursor}`)).body
}
