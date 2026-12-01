/** Live supplementary API/security checks and the authorized audit UI; only test identities/files. */
const fs = require('node:fs')
const path = require('node:path')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { chromium } = require(path.join(process.cwd(), '.tools/browser-tests/node_modules/playwright'))
const { ORIGIN, NGROK, login } = require('./browser_helpers.cjs')
const out = process.argv[2] || 'docs/deliverables/04-validation-plan/evidence/2026-12-01-complete-demo'
const directory = 'secrets/file-demo/browser-evidence'
const users = JSON.parse(fs.readFileSync('secrets/file-demo/oidc.json')).users
const passwords = JSON.parse(fs.readFileSync(path.join(directory, 'local-passwords.json')))
const invitation = fs.readFileSync(path.join(directory, 'invitation.txt'), 'utf8').trim()
const contexts = [], pages = {}, checks = []
const suffix = process.env.E2E_ACCOUNT_SUFFIX || ''  // same fresh accounts/profiles as e2e-complete.cjs
const PY = path.resolve('.venv/Scripts/python.exe')
async function check(name, run) {
    console.log('RUN:', name)
    try { const detail = await run(); checks.push({ name, passed: true, detail: detail ?? null }); console.log('PASS:', name) }
    catch (error) { checks.push({ name, passed: false, error: error.message.split('\n')[0] }); throw error }
    finally { fs.writeFileSync(path.join(out, 'controls-results.json'), JSON.stringify(checks, null, 2)) }
}
function expireDeletionRequest(requestId) {  // test fixture: move one synthetic request's deadline into the past
    const source = `import psycopg
from pathlib import Path
e=dict(line.split('=',1) for line in Path('secrets/file-demo/db.env').read_text().splitlines() if '=' in line)
with psycopg.connect(host='127.0.0.1',port=15432,dbname=e['POSTGRES_DB'],user=e['POSTGRES_USER'],password=e['POSTGRES_PASSWORD']) as c:
    rows=c.execute("UPDATE shared_deletion_requests SET expires_at=now()-interval '1 second' WHERE id=%s AND state='PENDING' RETURNING id", (${JSON.stringify(requestId)},)).fetchall()
    assert len(rows)==1
print('expired')`
    return execFileSync(PY, ['-c', source], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}
function demoDocker(action, service) {  // isolated file-demo containers only (fault injection)
    execFileSync('docker', [action, 'perdeu-se-file-demo-files-' + service + '-1'], { stdio: 'ignore' })
}
function sharedDeletionState(fileId) {
    return execFileSync('docker', ['exec', 'perdeu-se-file-demo-files-db-1', 'psql', '-U', 'file_demo_admin', '-d',
        'cloud_file_demo', '-At', '-c', `SELECT d.state || ' ' || f.status FROM shared_file_deletions d JOIN shared_files f USING (file_id) WHERE file_id = '${fileId}'`],
        { encoding: 'utf8' }).trim()
}
async function waitDeletion(fileId, pattern, seconds) {
    for (let i = 0; i < seconds / 3; i++) {
        const state = sharedDeletionState(fileId); if (pattern.test(state)) return state
        await new Promise(resolve => setTimeout(resolve, 3000))
    }
    throw new Error(`deletion of ${fileId} did not reach ${pattern} (last: ${sharedDeletionState(fileId)})`)
}
function proveDeleted(fileId) {
    return execFileSync(PY, ['integration/demo-ui/shared_deletion_evidence.py', fileId],
        { encoding: 'utf8', }).trim()
}
function demoUp() { execFileSync(PY, ['infra/file-demo.py', 'up'], { stdio: 'ignore', timeout: 900000 }) }
function role(value) {
    const source = `import json,psycopg
from pathlib import Path
e=dict(line.split('=',1) for line in Path('secrets/file-demo/db.env').read_text().splitlines() if '=' in line)
with psycopg.connect(host='127.0.0.1',port=15432,dbname=e['POSTGRES_DB'],user=e['POSTGRES_USER'],password=e['POSTGRES_PASSWORD']) as c:
    rows=c.execute("UPDATE users SET role=%s WHERE username=%s AND auth_type='SSO' RETURNING id", (${JSON.stringify(value)},'ssi-file-demo-user-provaauditor')).fetchall()
    assert len(rows)==1
print('Dedicated test auditor application role: ${value}')`
    return execFileSync(PY, ['-c', source], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}
async function task(name, action, args = {}) {
    return pages[name].evaluate(async ({ action, args, password }) => {
        const api = await import('/api/client.js')
        const current = await api.getSession()
        const post = async (route, body) => {
            const response = await fetch(route, { method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': api.getCsrfToken() }, body: JSON.stringify(body) })
            return { status: response.status, body: await response.json() }
        }
        if (action === 'probe') { const response = await fetch(args.path); return { status: response.status, body: await response.json().catch(() => null) } }
        if (action === 'invite-replay') {
            const key = await api.keyDirectory(current.id)
            return post('/auth/anonymous/challenge', { invitation: args.invitation, rsa_jwk: key.rsa.public_jwk, signing_jwk: key.signing.public_jwk })
        }
        const { unlockKeyVault } = await import('/crypto/src/owner-flow.js')
        const { createIndexedDbKeyStore } = await import('/crypto/src/key-store.js')
        const shared = await import('/shared-flow.js')
        const { uploadUntilActive } = await import('/api/upload.js')
        const { sign } = await import('/crypto/src/signatures.js')
        const { canonicalBytes, toBase64Url, fromBase64Url } = await import('/crypto/src/encoding.js')
        const vault = await unlockKeyVault({ userId: current.id, password, store: createIndexedDbKeyStore() })
        const signed = async value => toBase64Url(await sign(vault.signingPrivateKey, canonicalBytes(value)))
        const expiry = () => new Date(Math.floor((Date.now() + 180000) / 1000) * 1000).toISOString().replace('.000Z', '+00:00')
        try {
            if (action === 'setup') {
                const participants = await shared.resolveParticipants(current.id, args.names.join('\n'), api)
                const prepare = args.mode === 'direct' ? shared.prepareDirectUpload : shared.prepareThresholdUpload
                const prepared = await prepare({ vault, bytes: new TextEncoder().encode('Supplementary security evidence synthetic file'),
                    filename: 'api-security-proof.txt', mime: 'text/plain', participants, k: 3 })
                await uploadUntilActive(() => api.uploadShared(prepared.body))
                const replay = await api.uploadShared(prepared.body)
                let retryError = null
                try { await uploadUntilActive(() => api.uploadShared(prepared.body)) } catch (error) { retryError = error.message }
                return { file_id: prepared.fileId, active_replay_status: replay.status, helper_error: retryError }
            }
            if (action === 'open-request') {
                const meta = await api.sharedMetadata(args.file_id)
                const created = await shared.createOpenRequest({ vault, meta })
                if (args.expired) {
                    created.body.signed_request.expires_at = '2020-01-01T00:00:00+00:00'
                    created.body.signature = await signed(created.body.signed_request)
                }
                if (args.invalid_signature) {
                    const bytes = fromBase64Url(created.body.signature); bytes[0] ^= 1; created.body.signature = toBase64Url(bytes)
                }
                const body = args.replay || created.body
                const response = await post(`/shared-files/${args.file_id}/open-requests`, body)
                return { ...response, submitted: body }
            }
            if (action === 'approve') {
                const body = await shared.createApproval({ vault, request: args.request, shareEnvelope: await api.shareEnvelope(args.file_id) })
                if (args.invalid_signature) { const bytes = fromBase64Url(body.signature); bytes[0] ^= 1; body.signature = toBase64Url(bytes) }
                const submitted = args.replay || body
                const response = await post(`/open-requests/${args.request.signed_request.request_id}/approvals`, submitted)
                return { ...response, submitted }
            }
            if (action === 'delete-request') {
                const meta = await api.sharedMetadata(args.file_id)
                const value = { domain: 'ssi-delete-request-v1', request_id: crypto.randomUUID(), action: 'delete',
                    file_id: args.file_id, revision: 1, policy_digest: meta.manifest.policy_digest,
                    owner_id: current.id, owner_signing_key_id: vault.signingKeyId,
                    nonce: toBase64Url(crypto.getRandomValues(new Uint8Array(32))), expires_at: expiry() }
                const response = await post(`/shared-files/${args.file_id}/deletion-requests`, { signed_request: value, signature: await signed(value) })
                return { ...response, request: value }
            }
            if (action === 'delete-approve') {
                const request = args.request
                const value = { domain: 'ssi-delete-approval-v1', request_id: request.request_id,
                    file_id: request.file_id, revision: args.revision ?? 1, policy_digest: args.policy_digest ?? request.policy_digest,
                    participant_id: current.id, participant_signing_key_id: vault.signingKeyId, expires_at: request.expires_at }
                const submitted = args.replay || { signed_approval: value, signature: await signed(value) }
                return { ...(await post(`/deletion-requests/${request.request_id}/approvals`, submitted)), submitted }
            }
            throw new Error('Unknown evidence task')
        } finally { vault.lock() }
    }, { action, args, password: passwords[name] })
}

;(async () => {
    try {
        for (const name of ['A', 'B', 'C', 'D']) {
            const context = await chromium.launchPersistentContext(path.resolve(directory, 'profile-' + name + (name === 'D' ? '' : suffix)), {
                headless: true, ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK, viewport: { width: 1440, height: 1100 }
            })
            contexts.push(context); pages[name] = context.pages()[0] || await context.newPage()
            await context.route('**/*', route => route.continue())
            await pages[name].goto(ORIGIN)
            const response = await pages[name].request.get(ORIGIN + '/auth/session')
            if (response.status() === 401) {
                if (name === 'D') await login(pages[name], 'ssi-file-demo-user-provaauditor', users['ssi-file-demo-user-provaauditor'])
                else if (name === 'C') {
                    await pages[name].getByPlaceholder('Local key password', { exact: true }).fill(passwords.C)
                    await pages[name].getByRole('button', { name: 'Sign in with signature', exact: true }).click()
                } else {
                    const account = 'ssi-file-demo-user-' + (name === 'A' ? 'provafabio' : 'provabenedita') + suffix
                    await pages[name].getByRole('button', { name: 'Sign in with SSO' }).click()
                    const uid = pages[name].locator('input[name="uidField"]')
                    await uid.or(pages[name].getByRole('button', { name: /Create and register my keys|Unlock my keys/ })).waitFor({ timeout: 60000 })
                    if (await uid.isVisible().catch(() => false)) {
                        await uid.fill(account); await uid.press('Tab'); await pages[name].waitForTimeout(500)
                        await pages[name].getByRole('button', { name: /log in/i }).click()
                        const password = pages[name].locator('ak-stage-password input[name="password"]')
                        await password.waitFor(); await password.fill(users[account]); await password.press('Tab')
                        await pages[name].waitForTimeout(500)
                        await pages[name].getByRole('button', { name: /log in|continue/i }).click()
                    }
                }
                await pages[name].getByRole('button', { name: /Create and register my keys|Unlock my keys/ }).waitFor({ timeout: 60000 })
            }
        }
        await check('Audit role provisioning is limited to dedicated test auditor', async () => role('AUDITOR'))
        await pages.D.reload()
        await check('AUDITOR sees audit panel without file keys; real events rendered', async () => {
            await pages.D.getByRole('heading', { name: 'Audit events', exact: true }).waitFor()
            await pages.D.getByTestId('audit-event').first().waitFor()
            await pages.D.getByRole('heading', { name: 'Audit events', exact: true }).scrollIntoViewIfNeeded()
            await pages.D.screenshot({ path: path.join(out, '60-auditor-panel.png'), fullPage: false })
            const response = await pages.D.request.get(ORIGIN + '/audit/events?limit=3')
            assert.equal(response.status(), 200)
            const body = await response.json()
            assert.equal(body.events.length, 3)
            for (const event of body.events) assert.deepEqual(Object.keys(event).sort(), ['action', 'actor', 'id', 'outcome', 'resource_id', 'resource_type', 'timestamp'].sort())
            assert.equal(response.headers()['cache-control'], 'no-store')
            return { role: 'AUDITOR', event_count: body.events.length, safe_fields: Object.keys(body.events[0]) }
        })
        await check('USER staff and pseudonymous accounts cannot access global audit', async () => {
            const statuses = {}
            for (const name of ['A', 'B', 'C']) {
                const response = await pages[name].request.get(ORIGIN + '/audit/events')
                assert.equal(response.status(), 403); statuses[name] = response.status()
                assert.equal(await pages[name].getByRole('heading', { name: 'Audit events', exact: true }).count(), 0)
            }
            return statuses
        })
        await check('Audit cursor pagination has no overlap and enforces bounded limits', async () => {
            const first = await (await pages.D.request.get(ORIGIN + '/audit/events?limit=3')).json()
            const second = await (await pages.D.request.get(ORIGIN + `/audit/events?limit=3&before_id=${first.next_before_id}`)).json()
            assert.ok(second.events.every(event => event.id < first.next_before_id))
            assert.equal((await pages.D.request.get(ORIGIN + '/audit/events?limit=101')).status(), 422)
            await pages.D.getByRole('button', { name: 'Older events', exact: true }).click()
            return { pages: 2, no_overlap: true, excessive_limit_status: 422 }
        })
        await check('Revoking auditor role is effective immediately without logout', async () => {
            role('USER')
            try { assert.equal((await pages.D.request.get(ORIGIN + '/audit/events')).status(), 403) }
            finally { role('AUDITOR') }
            return { revoked_role_status: 403, restored_role: 'AUDITOR' }
        })
        await check('Used anonymous invitation cannot enrol another account', async () => {
            const response = await task('C', 'invite-replay', { invitation }); assert.equal(response.status, 401); return { status: response.status }
        })
        let directId, thresholdId, open, approval, deletion
        const accountB = 'ssi-file-demo-user-provabenedita' + suffix
        const c = await (await pages.C.request.get(ORIGIN + '/auth/session')).json()
        await check('Idempotent direct upload replay remains ACTIVE and is accepted by client polling', async () => {
            const result = await task('A', 'setup', { mode: 'direct', names: [accountB] }); directId = result.file_id
            assert.equal(result.active_replay_status, 200)
            assert.equal(result.helper_error, null, JSON.stringify(result)); return result
        })
        await check('Threshold API setup with three independent key holders', async () => {
            const result = await task('A', 'setup', { mode: 'threshold', names: [accountB, c.pseudonym] }); thresholdId = result.file_id
            assert.equal(result.helper_error, null); return result
        })
        await check('Expired or incorrectly signed open requests are refused', async () => {
            const expired = await task('A', 'open-request', { file_id: thresholdId, expired: true })
            const invalid = await task('A', 'open-request', { file_id: thresholdId, invalid_signature: true })
            assert.equal(expired.status, 403); assert.equal(invalid.status, 403); return { expired: 403, invalid_signature: 403 }
        })
        await check('Signed opening request cannot be replayed', async () => {
            open = await task('A', 'open-request', { file_id: thresholdId }); assert.equal(open.status, 201)
            const replay = await task('A', 'open-request', { file_id: thresholdId, replay: open.submitted })
            assert.equal(replay.status, 409); return { initial: 201, replay: 409 }
        })
        await check('Invalid approval signature and duplicate approval are refused', async () => {
            const args = { file_id: thresholdId, request: open.submitted }
            const invalid = await task('B', 'approve', { ...args, invalid_signature: true }); assert.equal(invalid.status, 403)
            approval = await task('B', 'approve', args); assert.equal(approval.status, 201)
            const replay = await task('B', 'approve', { ...args, replay: approval.submitted }); assert.equal(replay.status, 409)
            return { invalid_signature: 403, valid: 201, replay: 409 }
        })
        await check('Direct recipient cannot authorize deletion; owner can', async () => {
            assert.equal((await task('B', 'delete-request', { file_id: directId })).status, 403)
            const result = await task('A', 'delete-request', { file_id: directId }); assert.equal(result.status, 202)
            return { non_owner: 403, owner: result.status, file_id: directId, state: result.body.state }
        })
        await check('Collective deletion waits for k-1 OTHER approvals', async () => {
            deletion = await task('A', 'delete-request', { file_id: thresholdId }); assert.equal(deletion.status, 201)
            const before = await task('A', 'probe', { path: `/shared-files/${thresholdId}/content` }); assert.equal(before.status, 200)
            const first = await task('B', 'delete-approve', { request: deletion.request }); assert.equal(first.status, 201)
            const still = await task('A', 'probe', { path: `/shared-files/${thresholdId}/content` }); assert.equal(still.status, 200)
            const second = await task('C', 'delete-approve', { request: deletion.request }); assert.equal(second.status, 202)
            return { file_id: thresholdId, request: 201, one_other_approval: 201, still_readable_before_quorum: true,
                second_other_approval: 202, state: second.body.state }
        })
        await check('SR-18 collective deletion: owner, stale and duplicate approvals refused; expired quorum neither deletes nor blocks', async () => {
            const fileId = (await task('A', 'setup', { mode: 'threshold', names: [accountB, c.pseudonym] })).file_id
            const seen = {}
            const first = await task('A', 'delete-request', { file_id: fileId }); seen.request = first.status
            seen.concurrent_request = (await task('A', 'delete-request', { file_id: fileId })).status
            seen.owner_self_approval = (await task('A', 'delete-approve', { request: first.request })).status
            seen.stale_revision = (await task('B', 'delete-approve', { request: first.request, revision: 2 })).status
            seen.other_policy = (await task('B', 'delete-approve', { request: first.request, policy_digest: 'A'.repeat(43) })).status
            const valid = await task('B', 'delete-approve', { request: first.request }); seen.valid_approval = valid.status
            seen.duplicate_approval = (await task('B', 'delete-approve', { request: first.request, replay: valid.submitted })).status
            expireDeletionRequest(first.request.request_id)
            seen.approval_after_expiry = (await task('C', 'delete-approve', { request: first.request })).status
            seen.readable_after_expiry = (await task('A', 'probe', { path: `/shared-files/${fileId}/content` })).status
            seen.new_request_after_expiry = (await task('A', 'delete-request', { file_id: fileId })).status
            const expected = { request: 201, concurrent_request: 409, owner_self_approval: 403, stale_revision: 403,
                other_policy: 422, valid_approval: 201, duplicate_approval: 409, approval_after_expiry: 404,
                readable_after_expiry: 200, new_request_after_expiry: 201 }
            assert.deepEqual(seen, expected, 'observed ' + JSON.stringify(seen))
            return { file_id: fileId, ...seen }
        })
        if (process.env.E2E_FAULTS === '1') {
            await check('SR-18 KMS outage: unconfirmed KE destruction keeps the file blocked; resumes to DELETED', async () => {
                const fileId = (await task('A', 'setup', { mode: 'direct', names: [accountB] })).file_id
                demoDocker('stop', 'openbao')
                try {
                    assert.equal((await task('A', 'delete-request', { file_id: fileId })).status, 202)
                    await new Promise(resolve => setTimeout(resolve, 20000))
                    const during = sharedDeletionState(fileId); assert.match(during, /^KE_DESTRUCTION_PENDING DELETE_PENDING$/)
                    const blocked = (await task('B', 'probe', { path: `/shared-files/${fileId}/content` })).status
                    assert.notEqual(blocked, 200)
                    demoUp()
                    const after = await waitDeletion(fileId, /^DELETED /, 240)
                    return { file_id: fileId, during_outage: during, recipient_read_during_outage: blocked, after_recovery: after, proof: proveDeleted(fileId).split(/\r?\n/) }
                } finally { demoUp() }
            })
            await check('SR-18 storage outage: partial cleanup stays CLEANUP_PENDING; resumes to DELETED', async () => {
                const fileId = (await task('A', 'setup', { mode: 'direct', names: [accountB] })).file_id
                demoDocker('stop', 'minio')
                try {
                    assert.equal((await task('A', 'delete-request', { file_id: fileId })).status, 202)
                    const during = await waitDeletion(fileId, /^CLEANUP_PENDING /, 120)
                    await new Promise(resolve => setTimeout(resolve, 20000))
                    const still = sharedDeletionState(fileId); assert.match(still, /^CLEANUP_PENDING /)
                    demoUp()
                    const after = await waitDeletion(fileId, /^DELETED /, 240)
                    return { file_id: fileId, during_outage: during, still_after_20s: still, after_recovery: after, proof: proveDeleted(fileId).split(/\r?\n/) }
                } finally { demoUp() }
            })
        }
        await check('Identity administration and internal test/code paths are not public', async () => {
            const statuses = {}
            for (const route of ['/identity/admin/', '/identity/api/v3/core/users/', '/tests/owner-flow.test.mjs', '/secrets/file-demo/oidc.json']) {
                const response = await pages.D.request.get(ORIGIN + route); assert.equal(response.status(), 404); statuses[route] = 404
            }
            return statuses
        })
        console.log('COMPLETE:', checks.length, 'supplementary checks passed')
    } catch (error) {
        console.error('FAILED:', error.message.split('\n')[0]); process.exitCode = 1
    } finally { for (const context of contexts) await context.close() }
})()
