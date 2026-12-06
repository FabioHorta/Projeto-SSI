/**
 * Encrypted files, direct/collective sharing and deletion, built on Chloe's layout/CSS.
 * Plaintext, file keys and private keys never leave the browser; untrusted text is rendered with textContent only.
 */
import * as api from './api/client.js'
import { uploadUntilActive } from './api/upload.js'
import { DOWNLOAD_URL_REVOKE_MS } from './api/settings.js'
import { createIndexedDbKeyStore } from './crypto/src/key-store.js'
import {
    registerNewKeyPair, hasKeyVault, unlockKeyVault, discardUnregisteredVault,
    fileToUploadInput, prepareOwnerOnlyUpload, buildUploadRequest, openOwnerOnlyDownload
} from './crypto/src/owner-flow.js'
import { createOwnerDeletionAuthorization } from './crypto/src/deletion.js'
import { checkManifest } from './crypto/src/signatures.js'
import { enrollAnonymous, loginAnonymous } from './crypto/src/anonymous-auth.js'
import * as shared from './shared-flow.js'
import { confirmContactKeys, contactFingerprints, vaultFingerprints, verifyContactForUse } from './key-trust.js'

const root = document.getElementById('app')
const store = createIndexedDbKeyStore()
let session = null
let vault = null

function clearAuthState() {
    vault?.lock()
    vault = null
    session = null
    myRequests.clear()
}

// ---- small DOM helpers (no innerHTML anywhere) ---------------------------------
function el(tag, { cls, text, attrs = {} } = {}, children = []) {
    const node = document.createElement(tag)
    if (cls) node.className = cls
    if (text !== undefined) node.textContent = text
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value)
    for (const child of children) node.append(child)
    return node
}
function button(label, cls, action) {
    const node = el('button', { cls, text: label, attrs: { type: 'button' } })
    node.addEventListener('click', async () => {
        node.disabled = true
        try { await action() } catch (error) { status(describe(error), true) } finally { node.disabled = false }
    })
    return node
}
let statusLine = null
function status(text, isError = false) {
    if (!statusLine) return
    statusLine.textContent = text
    statusLine.style.color = isError ? '#ff9b9b' : 'var(--color-ligth)'
}
function describe(error) {
    if (error instanceof api.ApiError) {
        if (error.status === 401) {
            clearAuthState()
            setTimeout(start, 0)
            return 'Session expired. Sign in again.'
        }
        const fallback = STATUS_TEXT[error.status] || 'The server rejected the request.'
        const text = error.message && !error.message.startsWith('Request failed') ? error.message : fallback
        return `${text} (HTTP ${error.status}${error.code ? ` ${error.code}` : ''})`
    }
    return error?.message || 'Action failed for an unknown reason.'
}
// Readable reasons for errors whose body carries no message (proxy limits, plain-text 5xx).
const STATUS_TEXT = {
    400: 'The request was invalid.', 403: 'You are not allowed to do this.', 404: 'Not found, or you have no access.',
    409: 'Conflict with the current state; refresh and try again.', 413: 'The file is too large.',
    429: 'Too many attempts; wait a moment and try again.', 502: 'The server is not reachable.',
    503: 'The server is busy or a dependency is down; try again in a few seconds.', 504: 'The server took too long to answer.'
}
const show = screen => root.replaceChildren(screen)

// ---- login screen ---------------------------------------------------------------
function loginScreen(note) {
    clearAuthState()
    statusLine = el('p', { cls: 'label', attrs: { role: 'status' } })
    show(el('div', { cls: 'main_container' }, [
        el('h1', { cls: 'title', text: 'Perdeu-se na Cloud' }),
        note ? el('p', { cls: 'label', text: note }) : '',
        el('div', { cls: 'card_section', attrs: { style: 'max-width:420px;width:100%' } }, [
            el('h2', { cls: 'sub_title', text: 'Agency staff' }),
            button('Sign in with SSO', 'button_sso', async () => api.redirectOidcLogin()),
            el('h2', { cls: 'sub_title', text: 'Anonymous', attrs: { style: 'margin-top:1.5rem' } }),
            anonymousSection()
        ]),
        statusLine
    ]))
}

// ---- pseudonymous login (anonymity with traceability) --------------------------
// The browser only remembers which local vault belongs to which pseudonym; no name or email exists.
const PSEUDONYMS = 'ssi-pseudonym-vaults'
const knownPseudonyms = () => JSON.parse(localStorage.getItem(PSEUDONYMS) || '{}')
function rememberPseudonym(pseudonym, userId) {
    localStorage.setItem(PSEUDONYMS, JSON.stringify({ ...knownPseudonyms(), [pseudonym]: userId }))
}

function anonymousSection() {
    const input = (placeholder, type = 'text') =>
        el('input', { cls: 'input', attrs: { type, placeholder, autocomplete: 'off' } })
    const known = Object.keys(knownPseudonyms())
    const box = el('div')

    function signInForm() {
        const pseudonym = el('select', { cls: 'input', attrs: { 'aria-label': 'Your pseudonym' } },
            known.slice().reverse().map(p => el('option', { text: p, attrs: { value: p } })))
        const password = input('Local key password', 'password')
        box.replaceChildren(pseudonym, password,
            button('Sign in with signature', 'button', async () => {
                const userId = knownPseudonyms()[pseudonym.value]
                if (!userId) throw new Error('This browser holds no keys for that pseudonym.')
                if (!password.value) throw new Error('Enter your local key password.')
                const unlocked = await unlockKeyVault({ userId, password: password.value, store })
                password.value = ''
                await loginAnonymous({ pseudonym: pseudonym.value, userId,
                    signingPrivateKey: unlocked.signingPrivateKey, signingPublicKey: unlocked.signingPublicKey,
                    api: api.anonymousApi })
                vault = unlocked
                session = await api.getSession()
                await mainScreen()
                status('Signed in by ECDSA challenge-response; no civil identity was used.')
            }),
            button('I have a new invitation', 'button_small', async () => enrolForm()))
    }

    function enrolForm() {
        const invitation = input('One-time invitation')
        const newPassword = input('New local key password (min. 12 chars)', 'password')
        box.replaceChildren(invitation, newPassword,
            button('Create pseudonymous identity', 'button', async () => {
                if (!/^[A-Za-z0-9_-]{32,128}$/.test(invitation.value.trim()))
                    throw new Error('That is not an invitation code. Paste the code you received (about 43 characters).')
                if (newPassword.value.length < 12) throw new Error('The password needs at least 12 characters.')
                status('Creating your keys…')
                // enrollAnonymous stores the encrypted vault itself (staged, then registered).
                const { account } = await enrollAnonymous({ invitation: invitation.value.trim(),
                    password: newPassword.value, store, api: api.anonymousApi })
                rememberPseudonym(account.pseudonym, account.id)
                vault = await unlockKeyVault({ userId: account.id, password: newPassword.value, store })
                newPassword.value = ''
                session = await api.getSession()
                await mainScreen()
                status(`You are ${account.pseudonym}. Keep this name and your password: there is no recovery.`)
            }),
            ...(known.length ? [button('Back to sign in', 'button_small', async () => signInForm())] : []))
    }

    if (known.length) signInForm(); else enrolForm()
    return box
}

// ---- key vault panel ------------------------------------------------------------
async function keyPanel(onReady) {
    const section = el('section', { cls: 'card_section' })
    const password = el('input', { cls: 'input', attrs: {
        type: 'password', autocomplete: 'off', placeholder: 'Local key password (min. 12 chars, not your SSO password)'
    } })
    const exists = await hasKeyVault({ userId: session.id, store })
    section.append(el('h2', { cls: 'sub_title', text: 'Your keys (kept encrypted in this browser)' }), password)

    if (!exists) {
        section.append(button('Create and register my keys', 'button_action', async () => {
            if (password.value.length < 12) throw new Error('Use at least 12 characters.')
            status('Generating RSA-OAEP 3072 and ECDSA P-256 key pairs…')
            await registerNewKeyPair({ userId: session.id, password: password.value, store, api: api.keyApi })
            vault = await unlockKeyVault({ userId: session.id, password: password.value, store })
            password.value = ''
            status('Keys created, public keys registered, private keys stored encrypted.')
            onReady()
        }))
    } else {
        section.append(button('Unlock my keys', 'button_action', async () => {
            const unlocked = await unlockKeyVault({ userId: session.id, password: password.value, store })
            password.value = ''
            if (!unlocked.registered) {
                const record = await store.get(session.id)
                unlocked.lock()
                throw new Error(record?.rsa_key_id || record?.signing_key_id
                    ? 'Key registration is incomplete. Keep these keys; their server registration must be checked before recovery.'
                    : 'These keys have not been registered. Discard them and create new ones.')
            }
            vault = unlocked
            status('Keys unlocked in memory.')
            onReady()
        }))
        section.append(button('Discard unregistered keys', 'button_small button_danger', async () => {
            const removed = await discardUnregisteredVault({ userId: session.id, store })
            status(removed ? 'Unregistered keys discarded.' : 'Registered keys are never discarded here.')
            if (removed) mainScreen()
        }))
    }
    return section
}

// ---- files panel ----------------------------------------------------------------
async function filesPanel() {
    const section = el('section', { cls: 'card_section' })
    const list = el('div', { cls: 'files_list' })
    const picker = el('input', { cls: 'input', attrs: { type: 'file', 'aria-label': 'File to encrypt' } })

    async function refresh() {
        const files = await api.listFiles()
        list.replaceChildren()
        if (!files.length) list.append(el('p', { cls: 'label', text: 'No active files.' }))
        for (const ref of files) list.append(fileRow(ref.file_id, refresh))
    }

    section.append(
        el('h2', { cls: 'sub_title', text: 'Encrypted files' }),
        el('div', { cls: 'upload_container' }, [picker, button('Encrypt and upload', 'button_action', async () => {
            const file = picker.files[0]
            if (!file) throw new Error('Choose a file first.')
            status('Encrypting in the browser (AES-256-GCM)…')
            const prepared = await prepareOwnerOnlyUpload({ vault, ...(await fileToUploadInput(file)) })
            await uploadUntilActive(() => api.uploadFile(buildUploadRequest(prepared, { csrfToken: api.getCsrfToken() })),
                { onPending: () => status('Upload pending (per-file KMS key being provisioned)…') })
            status('Upload complete: only ciphertext was sent.')
            picker.value = ''
            await refresh()
        })]),
        button('Refresh', 'button_small', refresh),
        list
    )
    await refresh()
    return section
}

function fileRow(fileId, refresh) {
    const name = el('span', { cls: 'label', text: fileId })
    const row = el('div', { cls: 'file_row' }, [name])
    let bundle = null

    async function open() {
        bundle = await api.fileBundle(fileId)
        const content = await api.fileContent(fileId)
        return openOwnerOnlyDownload({ vault, fileId, bundle, content })
    }

    row.append(el('div', { cls: 'file_actions' }, [
        button('Decrypt and download', 'button_small', async () => {
            const file = await open()
            name.textContent = `${file.filename} (${fileId})`
            download(file.filename, file.bytes)
            status('Signature, hashes and GCM tags verified before release.')
        }),
        button('Delete (crypto-shredding)', 'button_small button_danger', async () => {
            if (!confirm('Delete permanently? The per-file key will be destroyed.')) return
            bundle = bundle || await api.fileBundle(fileId)
            const body = await createOwnerDeletionAuthorization({
                manifest: checkManifest(bundle.manifest), ownerId: session.id,
                signingKeyId: vault.signingKeyId, signingPrivateKey: vault.signingPrivateKey
            })
            const result = await api.requestDeletion(fileId, body)
            status(`Signed deletion accepted (${result.state}). The KMS key will be destroyed.`)
            await refresh()
        })
    ]))
    return row
}

// ---- shared files -------------------------------------------------------
// Ephemeral private keys of my open requests live only in this page's memory.
const myRequests = new Map()

function download(filename, bytes) {
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }))
    el('a', { attrs: { href: url, download: filename.replace(/[\\/]/g, '_') } }).click()
    setTimeout(() => URL.revokeObjectURL(url), DOWNLOAD_URL_REVOKE_MS)
}

async function verifiedMeta(fileId) {
    const meta = await api.sharedMetadata(fileId)
    return shared.verifySharedMetadata(meta, await trustedDirectory(meta.manifest.owner_id))
}

async function trustedDirectory(userId) {
    return verifyContactForUse(await api.keyDirectory(userId), vault)
}

async function contactKeyPanel() {
    const own = await vaultFingerprints(vault)
    const name = el('input', { cls: 'input', attrs: { 'aria-label': 'Contact sharing name' } })
    const rsa = el('input', { cls: 'input', attrs: { 'aria-label': 'Expected contact RSA fingerprint' } })
    const signing = el('input', { cls: 'input', attrs: { 'aria-label': 'Expected contact signing fingerprint' } })
    const preview = el('p', { cls: 'label', attrs: { style: 'overflow-wrap:anywhere' } })
    return el('section', { cls: 'card_section' }, [
        el('h2', { cls: 'sub_title', text: 'Contact key verification' }),
        el('p', { cls: 'label', text: 'Exchange both full fingerprints through an independent trusted channel, in person or using an already authenticated contact. Values shown by this server alone do not authenticate the contact.' }),
        el('p', { cls: 'label', attrs: { style: 'overflow-wrap:anywhere', 'data-testid': 'own-key-fingerprints' },
            text: `My local SHA-256 SPKI fingerprints — RSA: ${own.rsa}; signing: ${own.signing}` }),
        el('label', { cls: 'label', text: 'Contact sharing name:' }), name,
        button('Inspect contact keys', 'button_small', async () => {
            const entry = await api.keyDirectoryByName(name.value.trim())
            const pair = await contactFingerprints(entry)
            preview.textContent = `Unverified directory candidate — account ${entry.id}; RSA: ${pair.rsa}; signing: ${pair.signing}`
        }), preview,
        el('label', { cls: 'label', text: 'RSA fingerprint obtained from the contact:' }), rsa,
        el('label', { cls: 'label', text: 'Signing fingerprint obtained from the contact:' }), signing,
        button('Verify contact keys', 'button_action', async () => {
            const entry = await api.keyDirectoryByName(name.value.trim())
            await confirmContactKeys(entry, { rsa: rsa.value.trim(), signing: signing.value.trim() })
            status(`Contact keys independently verified for ${entry.name || entry.pseudonym || entry.id}.`)
        })
    ])
}

async function sharedFilesPanel(mode = 'threshold') {
    const direct = mode === 'direct'
    const section = el('section', { cls: 'card_section' })
    const picker = el('input', { cls: 'input', attrs: { type: 'file',
        'aria-label': direct ? 'File to share directly' : 'File to share collectively' } })
    const others = el('textarea', { cls: 'input', attrs: { rows: '3',
        'aria-label': direct ? 'Direct recipient names' : 'Participant names',
        placeholder: `${direct ? 'Direct recipients' : 'Other participants'}: institutional usernames or anon-… pseudonyms, one per line (you are included automatically)` } })
    const k = el('input', { cls: 'input', attrs: { type: 'number', min: '2', max: '10', value: '2', 'aria-label': 'Threshold k' } })
    const list = el('div', { cls: 'files_list' })
    const approvals = el('div', { cls: 'files_list' })

    async function refresh() {
        list.replaceChildren()
        for (const f of (await api.listSharedFiles()).filter(file => file.sharing_mode === mode)) {
            const row = el('div', { cls: 'file_row' }, [el('span', { cls: 'label',
                text: `${f.file_id} — ${direct ? 'direct access' : `${f.threshold_k}-of-${f.total_n}, my share #${f.share_index}`}${f.is_owner ? ' (owner)' : f.owner_name ? ` (owner: ${f.owner_name})` : ''}` })])
            if (direct) {
                row.append(button('Open direct file', 'button_small', async () => {
                    const meta = await api.sharedMetadata(f.file_id)
                    const file = await shared.openDirectFile({ vault, fileId: f.file_id, meta,
                        ownerDirectoryEntry: await trustedDirectory(meta.manifest.owner_id),
                        envelope: await api.directEnvelope(f.file_id), content: await api.sharedContent(f.file_id) })
                    download(file.filename, file.bytes)
                    status(`${file.filename} decrypted in this browser; no approvals needed.`)
                }))
                list.append(row)
                continue
            }
            row.append(el('div', { cls: 'file_actions' }, [
                button('Request opening', 'button_small', async () => {
                    const meta = await verifiedMeta(f.file_id)
                    const { body, ephemeralPrivateKey } = await shared.createOpenRequest({ vault, meta })
                    const requestId = body.signed_request.request_id
                    await api.createOpenRequest(f.file_id, body)
                    myRequests.set(requestId, { fileId: f.file_id, meta, ephemeralPrivateKey })
                    await approve({ request_id: requestId, signed_request: body.signed_request, signature: body.signature })
                    status(`Opening requested; my own share was forwarded. Waiting for ${f.threshold_k - 1} more participant(s).`)
                    await refresh()
                }),
                button('Open', 'button_small', async () => {
                    const entry = [...myRequests.entries()].find(([, r]) => r.fileId === f.file_id)
                    if (!entry) throw new Error('Request opening first (from this page).')
                    const [requestId, request] = entry
                    const state = await api.openRequestStatus(requestId)
                    if (state.state !== 'READY')
                        throw new Error(`Only ${state.approval_count} of ${state.required} shares: the key cannot be rebuilt yet.`)
                    const bundle = await api.openBundle(requestId)
                    const file = await shared.openWithBundle({ meta: request.meta, bundle, requestId,
                        ephemeralPrivateKey: request.ephemeralPrivateKey, content: await api.sharedContent(f.file_id) })
                    myRequests.delete(requestId)
                    download(file.filename, file.bytes)
                    status(`Key rebuilt in this browser from ${file.sharesUsed} shares; ${file.filename} decrypted.`)
                })
            ]))
            list.append(row)
        }
        if (direct) return
        approvals.replaceChildren()
        for (const r of await api.listOpenRequests()) {
            if (r.approved_by_me || r.state !== 'PENDING') continue
            approvals.append(el('div', { cls: 'file_row' }, [
                el('span', { cls: 'label', text: `Request ${r.request_id.slice(0, 8)} by ${r.initiator_name || r.initiator_id} for ${r.file_id} ` +
                    `(${r.approval_count}/${r.required}, expires ${r.expires_at.slice(11, 19)} UTC)` }),
                button('Approve: forward my share', 'button_small', async () => {
                    await approve(r)
                    status('My share was re-encrypted to the requester\'s key and the approval signed.')
                    await refresh()
                })
            ]))
        }
        if (!approvals.children.length) approvals.append(el('p', { cls: 'label', text: 'No requests waiting for you.' }))
    }

    async function approve(request) {
        const fileId = request.signed_request.file_id
        const meta = await verifiedMeta(fileId)
        const initiatorDirectoryEntry = await trustedDirectory(request.signed_request.initiator_id)
        const body = await shared.createApproval({ vault, request, meta, initiatorDirectoryEntry,
            shareEnvelope: await api.shareEnvelope(fileId) })
        return api.approveOpenRequest(request.request_id, body)
    }

    section.append(
        el('h2', { cls: 'sub_title', text: direct ? 'Direct sharing' : 'Collective files (k-of-n, Shamir)' }),
        el('p', { cls: 'label', attrs: { 'data-testid': direct ? 'direct-sharing-name' : 'sharing-name' },
            text: session.name || session.pseudonym
                ? `My sharing name (give it to other participants): ${session.name || session.pseudonym}`
                : 'No sharing name: your SSO username is already held by another account, so others cannot find you by name. Ask an administrator to release it.' }),
        ...(direct ? [el('p', { cls: 'label', text: 'Each recipient can open independently, without approvals.' })] : []),
        picker, others,
        ...(direct ? [] : [el('label', { cls: 'label', text: 'Minimum participants k:' }), k]),
        button(direct ? 'Encrypt and share directly' : 'Encrypt and share with threshold', 'button_action', async () => {
            const file = picker.files[0]
            if (!file) throw new Error('Choose a file first.')
            const participants = await shared.resolveParticipants(session.id, others.value, api)
            await Promise.all(participants.map(entry => verifyContactForUse(entry, vault)))
            if (participants.length < 2 || participants.length > 10)
                throw new Error('Choose 1 to 9 other recipients; you are included automatically.')
            if (!direct && (!Number.isInteger(Number(k.value)) || Number(k.value) < 2 || Number(k.value) > participants.length))
                throw new Error('Choose a threshold between 2 and the number of participants.')
            status(direct ? 'Encrypting the file key separately for each recipient…'
                : 'Splitting the file key with Shamir and encrypting one share per participant…')
            const { bytes, filename, mime } = await fileToUploadInput(file)
            const prepare = direct ? shared.prepareDirectUpload : shared.prepareThresholdUpload
            const { body } = await prepare({ vault, bytes, filename, mime, participants,
                k: Number(k.value) })
            await uploadUntilActive(() => api.uploadShared(body))
            picker.value = ''
            status(`${direct ? 'Shared directly' : `Shared ${k.value}-of-${participants.length}`}. Key fingerprints: ` +
                participants.map(p => `${p.pseudonym || p.id.slice(0, 8)} ${p.rsa.fingerprint.slice(0, 12)}`).join(', '))
            await refresh()
        }),
        button(direct ? 'Refresh direct files' : 'Refresh', 'button_small', refresh),
        list,
        ...(direct ? [] : [el('h2', { cls: 'sub_title', text: 'Requests waiting for my approval' }), approvals])
    )
    await refresh()
    return section
}

async function auditPanel() {
    const section = el('section', { cls: 'card_section' })
    const list = el('div', { cls: 'files_list' })
    const note = el('p', { cls: 'label', attrs: { role: 'status' } })
    let nextBeforeId = null
    const older = button('Older events', 'button_small', async () => {
        if (nextBeforeId !== null) await load(nextBeforeId)
        older.hidden = nextBeforeId === null
    })
    older.hidden = true
    async function load(beforeId) {
        note.textContent = 'Loading audit events?'
        try {
            const page = await api.listAuditEvents(beforeId)
            if (beforeId === undefined) list.replaceChildren()
            for (const event of page.events) list.append(el('p', { cls: 'label',
                attrs: { 'data-testid': 'audit-event' },
                text: `${event.timestamp} | ${event.actor} | ${event.action} | ${event.resource_type}${event.resource_id ? ': ' + event.resource_id : ''} | ${event.outcome}` }))
            nextBeforeId = page.next_before_id
            older.hidden = nextBeforeId === null
            note.textContent = list.children.length ? 'Newest events first.' : 'No audit events.'
        } catch (error) {
            note.textContent = describe(error)
        }
    }
    section.append(el('h2', { cls: 'sub_title', text: 'Audit events' }),
        button('Refresh audit', 'button_small', () => load()), older, note, list)
    await load()
    return section
}

// ---- main screen ------------------------------------------------------------------
async function mainScreen() {
    statusLine = el('p', { cls: 'label', attrs: { role: 'status' } })
    const header = el('div', { cls: 'header' }, [
        el('h1', { cls: 'header_title', text: 'Perdeu-se na Cloud' }),
        el('span', { cls: 'label', text: session.pseudonym ? `Pseudonym: ${session.pseudonym}` : `Account: ${session.name || 'Sign in again to load your name'}` }),
        button('Log out', 'button_out', async () => {
            clearAuthState()
            await api.logout().catch(() => {})
            loginScreen('Signed out.')
        })
    ])
    const page = el('div', { cls: 'main_container main_page_layout' }, [header, statusLine])
    show(page)
    if (vault) page.append(await contactKeyPanel(), await filesPanel(), await sharedFilesPanel('direct'), await sharedFilesPanel())
    else page.append(await keyPanel(mainScreen))
    if (['ADMIN', 'AUDITOR'].includes(session.role)) page.append(await auditPanel())
}

async function start() {
    try {
        const nextSession = await api.getSession()
        if (session?.id !== nextSession.id || (vault && vault.ownerId !== nextSession.id)) clearAuthState()
        session = nextSession
        await mainScreen()
    } catch (error) {
        clearAuthState()
        if (error instanceof api.ApiError && error.status === 401) loginScreen()
        else loginScreen('Service unavailable. No action was completed.')
    }
}

start()
