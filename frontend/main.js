/**
 * Real demo UI (owner-only flow + deletion), built on Chloe's layout/CSS and the crypto library.
 * Plaintext, file keys and private keys never leave the browser; untrusted text is rendered with textContent only.
 */
import * as api from './api/client.js'
import { createIndexedDbKeyStore } from './crypto/src/key-store.js'
import {
    registerNewKeyPair, hasKeyVault, unlockKeyVault, discardUnregisteredVault,
    fileToUploadInput, prepareOwnerOnlyUpload, buildUploadRequest, openOwnerOnlyDownload
} from './crypto/src/owner-flow.js'
import { createOwnerDeletionAuthorization } from './crypto/src/deletion.js'
import { checkManifest } from './crypto/src/signatures.js'
import { enrollAnonymous, loginAnonymous } from './crypto/src/anonymous-auth.js'
import { exportPrivateKeyEncrypted } from './crypto/src/key-vault.js'
import * as shared from './shared-flow.js'

const root = document.getElementById('app')
const store = createIndexedDbKeyStore()
let session = null
let vault = null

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
        if (error.status === 401) { setTimeout(start, 0); return 'Session expired. Sign in again.' }
        return `${error.message} (${error.code || error.status})`
    }
    return error?.message || 'Action failed.'
}
const show = screen => root.replaceChildren(screen)

// ---- login screen ---------------------------------------------------------------
// Two choices only: institutional SSO, or anonymous (pseudonymous) access. Errors explain themselves.
function loginScreen(note) {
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

    // Returning: pseudonyms whose keys are in THIS browser, chosen from a list.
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
                await loginAnonymous({ pseudonym: pseudonym.value,
                    signingPrivateKey: unlocked.signingPrivateKey, api: api.anonymousApi })
                vault = unlocked
                session = await api.getSession()
                await mainScreen()
                status('Signed in by ECDSA challenge-response; no civil identity was used.')
            }),
            button('I have a new invitation', 'button_small', async () => enrolForm()))
    }

    // First time: one-time invitation code + a new local password.
    function enrolForm() {
        const invitation = input('One-time invitation')
        const newPassword = input('New local key password (min. 12 chars)', 'password')
        box.replaceChildren(invitation, newPassword,
            button('Create pseudonymous identity', 'button', async () => {
                if (!/^[A-Za-z0-9_-]{32,128}$/.test(invitation.value.trim()))
                    throw new Error('That is not an invitation code. Paste the code you received (about 43 characters).')
                if (newPassword.value.length < 12) throw new Error('The password needs at least 12 characters.')
                status('Creating your keys…')
                const { account, rsa, signing, rsaJwk, signingJwk } =
                    await enrollAnonymous({ invitation: invitation.value.trim(), api: api.anonymousApi })
                await store.create({
                    version: 1, user_id: account.id, phase: 'registered',
                    rsa_private_blob: await exportPrivateKeyEncrypted(rsa.privateKey, newPassword.value, 'rsa'),
                    signing_private_blob: await exportPrivateKeyEncrypted(signing.privateKey, newPassword.value, 'ecdsa'),
                    rsa_public_jwk: rsaJwk, signing_public_jwk: signingJwk,
                    rsa_key_id: account.key_ids.rsa_key_id, signing_key_id: account.key_ids.signing_key_id,
                    challenge_id: null
                })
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
                unlocked.lock()
                throw new Error('This browser has unregistered keys. Discard them and create new ones.')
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
            await submitUntilActive(prepared)
            picker.value = ''
            await refresh()
        })]),
        button('Refresh', 'button_small', refresh),
        list
    )
    await refresh()
    return section
}

/** Resubmits the same prepared bytes (same Idempotency-Key) while the server is still provisioning. */
async function submitUntilActive(prepared) {
    for (let attempt = 0; attempt < 15; attempt++) {
        const result = await api.uploadFile(buildUploadRequest(prepared, { csrfToken: api.getCsrfToken() }))
        if (result.status === 201) { status('Upload complete: only ciphertext was sent.'); return }
        status('Upload pending (per-file KMS key being provisioned)…')
        await new Promise(resolve => setTimeout(resolve, 2000))
    }
    throw new Error('Upload still pending. Try again later with the same file.')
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
            const url = URL.createObjectURL(new Blob([file.bytes], { type: 'application/octet-stream' }))
            const link = el('a', { attrs: { href: url, download: file.filename.replace(/[\\/]/g, '_') } })
            link.click()
            setTimeout(() => URL.revokeObjectURL(url), 1000)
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

// ---- collective k-of-n files -------------------------------------------------------
// Ephemeral private keys of my open requests live only in this page's memory.
const myRequests = new Map()

function download(filename, bytes) {
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }))
    el('a', { attrs: { href: url, download: filename.replace(/[\\/]/g, '_') } }).click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
}

async function verifiedMeta(fileId) {
    const meta = await api.sharedMetadata(fileId)
    return shared.verifySharedMetadata(meta, await api.keyDirectory(meta.manifest.owner_id))
}

async function collectivePanel() {
    const section = el('section', { cls: 'card_section' })
    const picker = el('input', { cls: 'input', attrs: { type: 'file', 'aria-label': 'File to share collectively' } })
    const others = el('textarea', { cls: 'input', attrs: { rows: '3',
        'aria-label': 'Participant names',
        placeholder: 'Other participants: institutional usernames or anon-… pseudonyms, one per line (you are included automatically)' } })
    const k = el('input', { cls: 'input', attrs: { type: 'number', min: '2', max: '10', value: '2', 'aria-label': 'Threshold k' } })
    const list = el('div', { cls: 'files_list' })
    const approvals = el('div', { cls: 'files_list' })

    async function refresh() {
        list.replaceChildren()
        for (const f of await api.listSharedFiles()) {
            const row = el('div', { cls: 'file_row' }, [el('span', { cls: 'label',
                text: `${f.file_id} — ${f.threshold_k}-of-${f.total_n}, my share #${f.share_index}${f.is_owner ? ' (owner)' : ''}` })])
            row.append(el('div', { cls: 'file_actions' }, [
                button('Request opening', 'button_small', async () => {
                    const meta = await verifiedMeta(f.file_id)
                    const { body, ephemeralPrivateKey } = await shared.createOpenRequest({ vault, meta })
                    const requestId = body.signed_request.request_id
                    await api.createOpenRequest(f.file_id, body)
                    myRequests.set(requestId, { fileId: f.file_id, meta, ephemeralPrivateKey })
                    await approve({ request_id: requestId, signed_request: body.signed_request })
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
        await verifiedMeta(fileId)
        const body = await shared.createApproval({ vault, request, shareEnvelope: await api.shareEnvelope(fileId) })
        return api.approveOpenRequest(request.request_id, body)
    }

    section.append(
        el('h2', { cls: 'sub_title', text: 'Collective files (k-of-n, Shamir)' }),
        el('p', { cls: 'label', attrs: { 'data-testid': 'sharing-name' },
            text: session.name || session.pseudonym
                ? `My sharing name (give it to other participants): ${session.name || session.pseudonym}`
                : 'Sharing name unavailable. Sign out and sign in with SSO again.' }),
        picker, others, el('label', { cls: 'label', text: 'Minimum participants k:' }), k,
        button('Encrypt and share with threshold', 'button_action', async () => {
            const file = picker.files[0]
            if (!file) throw new Error('Choose a file first.')
            const participants = await shared.resolveParticipants(session.id, others.value, api)
            if (!Number.isInteger(Number(k.value)) || Number(k.value) < 2 || Number(k.value) > participants.length
                || participants.length > 10)
                throw new Error('Choose 2 to 10 distinct participants and a threshold between 2 and the number of participants.')
            status('Splitting the file key with Shamir and encrypting one share per participant…')
            const { bytes, filename, mime } = await fileToUploadInput(file)
            const { body } = await shared.prepareThresholdUpload({ vault, bytes, filename, mime, participants,
                k: Number(k.value) })
            for (let attempt = 0; attempt < 15; attempt++) {
                const result = await api.uploadShared(body)
                if (result.status !== 202) break
                await new Promise(resolve => setTimeout(resolve, 2000))
            }
            picker.value = ''
            status(`Shared ${k.value}-of-${participants.length}. Key fingerprints: ` +
                participants.map(p => `${p.name || p.pseudonym || p.id.slice(0, 8)} ${p.rsa.fingerprint.slice(0, 12)}`).join(', '))
            await refresh()
        }),
        button('Refresh', 'button_small', refresh),
        list,
        el('h2', { cls: 'sub_title', text: 'Requests waiting for my approval' }),
        approvals
    )
    await refresh()
    return section
}

// ---- main screen ------------------------------------------------------------------
async function mainScreen() {
    statusLine = el('p', { cls: 'label', attrs: { role: 'status' } })
    const header = el('div', { cls: 'header' }, [
        el('h1', { cls: 'header_title', text: 'Perdeu-se na Cloud' }),
        el('span', { cls: 'label', text: session.pseudonym ? `Pseudonym: ${session.pseudonym}` : `Account: ${session.name || 'Sign in again to load your name'}` }),
        button('Log out', 'button_out', async () => {
            vault?.lock(); vault = null
            await api.logout().catch(() => {})
            loginScreen('Signed out.')
        })
    ])
    const page = el('div', { cls: 'main_container main_page_layout' }, [header, statusLine])
    show(page)
    if (vault) page.append(await filesPanel(), await collectivePanel())
    else page.append(await keyPanel(mainScreen))
}

async function start() {
    try {
        session = await api.getSession()
        await mainScreen()
    } catch (error) {
        if (error instanceof api.ApiError && error.status === 401) loginScreen()
        else loginScreen('Service unavailable. No action was completed.')
    }
}

start()
