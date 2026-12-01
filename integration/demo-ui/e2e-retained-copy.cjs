/** Demonstrate the explicit limit of erasure: an authorized pre-deletion cache cannot be revoked. */
const fs = require('node:fs')
const path = require('node:path')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { chromium } = require(path.join(process.cwd(), '.tools/browser-tests/node_modules/playwright'))
const { ORIGIN, NGROK } = require('./browser_helpers.cjs')
const out = process.argv[2] || 'docs/deliverables/04-validation-plan/evidence/2026-12-01-complete-demo'
const directory = 'secrets/file-demo/browser-evidence'
const password = JSON.parse(fs.readFileSync(path.join(directory, 'local-passwords.json'))).A

;(async () => {
    const context = await chromium.launchPersistentContext(path.resolve(directory, 'profile-A'), {
        headless: true, ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK
    })
    try {
        await context.route('**/*', route => route.continue())
        const page = context.pages()[0] || await context.newPage(); await page.goto(ORIGIN)
        const created = await page.evaluate(async password => {
            const api = await import('/api/client.js'), shared = await import('/shared-flow.js')
            const { uploadUntilActive } = await import('/api/upload.js')
            const { unlockKeyVault } = await import('/crypto/src/owner-flow.js')
            const { createIndexedDbKeyStore } = await import('/crypto/src/key-store.js')
            const { canonicalBytes, toBase64Url } = await import('/crypto/src/encoding.js')
            const { sign } = await import('/crypto/src/signatures.js')
            const session = await api.getSession()
            const vault = await unlockKeyVault({ userId: session.id, password, store: createIndexedDbKeyStore() })
            try {
                const owner = await api.keyDirectory(session.id)
                const text = 'Authorized cache retained BEFORE deletion: synthetic evidence only.'
                const prepared = await shared.prepareDirectUpload({ vault, bytes: new TextEncoder().encode(text),
                    filename: 'retained-copy-limit.txt', mime: 'text/plain', participants: [owner] })
                await uploadUntilActive(() => api.uploadShared(prepared.body))
                globalThis.retainedEvidence = { fileId: prepared.fileId, meta: await api.sharedMetadata(prepared.fileId),
                    ownerDirectoryEntry: owner, envelope: await api.directEnvelope(prepared.fileId), content: await api.sharedContent(prepared.fileId), text }
                const request = { domain: 'ssi-delete-request-v1', request_id: crypto.randomUUID(), action: 'delete',
                    file_id: prepared.fileId, revision: 1, policy_digest: globalThis.retainedEvidence.meta.manifest.policy_digest,
                    owner_id: session.id, owner_signing_key_id: vault.signingKeyId,
                    nonce: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
                    expires_at: new Date(Math.floor((Date.now() + 180000) / 1000) * 1000).toISOString().replace('.000Z', '+00:00') }
                const response = await fetch(`/shared-files/${prepared.fileId}/deletion-requests`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': api.getCsrfToken() },
                    body: JSON.stringify({ signed_request: request, signature: toBase64Url(await sign(vault.signingPrivateKey, canonicalBytes(request))) }) })
                return { file_id: prepared.fileId, deletion_status: response.status }
            } finally { vault.lock() }
        }, password)
        assert.equal(created.deletion_status, 202)
        let deletionProof
        for (let attempt = 0; attempt < 20; attempt++) {
            try {
                deletionProof = execFileSync(path.resolve('.venv/Scripts/python.exe'), ['integration/demo-ui/shared_deletion_evidence.py', created.file_id],
                    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 }); break
            } catch (error) { if (attempt === 19) throw error; await page.waitForTimeout(1000) }
        }
        const result = await page.evaluate(async password => {
            const api = await import('/api/client.js'), shared = await import('/shared-flow.js')
            const { unlockKeyVault } = await import('/crypto/src/owner-flow.js')
            const { createIndexedDbKeyStore } = await import('/crypto/src/key-store.js')
            const session = await api.getSession()
            const vault = await unlockKeyVault({ userId: session.id, password, store: createIndexedDbKeyStore() })
            try {
                const snapshot = globalThis.retainedEvidence
                const denied = await fetch(`/shared-files/${snapshot.fileId}/direct-envelope`)
                const recovered = await shared.openDirectFile({ vault, ...snapshot })
                return { server_access_after_deletion: denied.status,
                    authorized_pre_deletion_cache_still_decrypts: new TextDecoder().decode(recovered.bytes) === snapshot.text }
            } finally { vault.lock(); delete globalThis.retainedEvidence }
        }, password)
        assert.equal(result.server_access_after_deletion, 404)
        assert.equal(result.authorized_pre_deletion_cache_still_decrypts, true)
        const text = 'COMMAND: node integration/demo-ui/e2e-retained-copy.cjs <evidence-directory>\n\n' + deletionProof +
            '\nOBSERVED AFTER CONFIRMED DELETION:\n' + JSON.stringify(result, null, 2) +
            '\n\nEXPECTED LIMITATION: cryptographic deletion prevents future server unwrap/access. It cannot revoke plaintext or usable key material already delivered to an authorized client. This is not recorded as a blocked attack.\n'
        fs.writeFileSync(path.join(out, '89-retained-authorized-copy-limit.txt'), text)
        console.log('PASS: new server access denied; EXPECTED LIMITATION: authorized pre-deletion cache still decrypts.')
    } finally { await context.close() }
})().catch(error => { console.error('FAILED:', error.message.split('\n')[0]); process.exitCode = 1 })
