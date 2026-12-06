/** Genuine public-demo browser evidence using isolated test identities and synthetic files only. */
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { chromium, request: playwrightRequest } = require(path.join(process.cwd(), '.tools/browser-tests/node_modules/playwright'))
const { ORIGIN, NGROK, waitStatus, statusOf } = require('./browser_helpers.cjs')

const out = process.argv[2] || 'docs/deliverables/04-validation-plan/evidence/2026-12-01-complete-demo'
const secretDir = 'secrets/file-demo/browser-evidence'
fs.mkdirSync(out, { recursive: true })
const users = JSON.parse(fs.readFileSync('secrets/file-demo/oidc.json', 'utf8')).users
// E2E_ACCOUNT_SUFFIX selects a fresh pair of synthetic accounts and browser profiles (per-owner quotas fill up across runs).
const suffix = process.env.E2E_ACCOUNT_SUFFIX || ''
const accountNames = { A: 'ssi-file-demo-user-provafabio' + suffix, B: 'ssi-file-demo-user-provabenedita' + suffix }
const invitation = fs.readFileSync(path.join(secretDir, 'invitation.txt'), 'utf8').trim()
const passwordFile = path.join(secretDir, 'local-passwords.json')
const passwords = fs.existsSync(passwordFile) ? JSON.parse(fs.readFileSync(passwordFile)) :
    Object.fromEntries(['A', 'B', 'C'].map(name => [name, 'local-' + crypto.randomBytes(16).toString('hex')]))
fs.writeFileSync(passwordFile, JSON.stringify(passwords))
const results = { origin: ORIGIN, started_at: new Date().toISOString(), tests: [], files: {} }
const actors = {}, http = [], pageErrors = [], contexts = []
const runId = Date.now().toString(36)
const redacted = text => [...Object.values(users), ...Object.values(passwords), invitation]
    .reduce((safe, secret) => safe.split(secret).join('[REDACTED]'), String(text))
function save() {
    fs.writeFileSync(path.join(out, 'results.json'), JSON.stringify(results, null, 2))
    fs.writeFileSync(path.join(out, 'http-statuses.json'), JSON.stringify(http, null, 2))
}
async function check(name, action) {
    console.log('RUN:', name)
    try { const detail = await action(); results.tests.push({ name, passed: true, detail: detail ?? null }); save(); console.log('PASS:', name) }
    catch (error) { results.tests.push({ name, passed: false, error: redacted(error.message.split('\n')[0]) }); save(); throw error }
}
async function shot(actor, name) {
    await actors[actor].page.screenshot({ path: path.join(out, name + '.png'), fullPage: true,
        mask: [actors[actor].page.locator('input[type="password"], input[placeholder="One-time invitation"]')], maskColor: '#153c32' })
}
async function contextFor(name) {
    const context = await chromium.launchPersistentContext(path.resolve(secretDir, 'profile-' + name + suffix), {
        headless: true, ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK,
        acceptDownloads: true, viewport: { width: 1440, height: 1100 }
    })
    contexts.push(context)
    await context.route('**/*', route => route.continue())
    const page = context.pages()[0] || await context.newPage()
    page.on('dialog', dialog => dialog.accept())
    page.on('pageerror', error => pageErrors.push({ actor: name, message: redacted(error.message) }))
    page.on('response', response => {
        const url = new URL(response.url())
        if (url.origin === ORIGIN && !url.pathname.endsWith('.js') && !url.pathname.endsWith('.css'))
            http.push({ actor: name, method: response.request().method(), path: url.pathname, status: response.status() })
    })
    actors[name] = { page, context }
    return page
}
const panel = (name, title) => actors[name].page.getByRole('heading', { name: title, exact: true }).locator('..')
const ownerPanel = name => panel(name, 'Encrypted files')
const sharedPanel = (name, mode) => panel(name, mode === 'direct' ? 'Direct sharing' : 'Collective files (k-of-n, Shamir)')
const row = (name, mode, id) => sharedPanel(name, mode).locator('.file_row', { hasText: id })
async function api(name, route, options = {}) {
    const response = await actors[name].page.request.fetch(ORIGIN + route, options)
    return { status: response.status(), body: await response.json().catch(() => null) }
}
async function session(name) { return (await api(name, '/auth/session')).body }
async function unlock(name) {
    const page = actors[name].page
    await page.getByRole('button', { name: /Create and register my keys|Unlock my keys/ }).waitFor({ timeout: 60000 })
    await page.getByPlaceholder(/Local key password/).fill(passwords[name])
    await page.getByRole('button', { name: /Create and register my keys|Unlock my keys/ }).click()
    await page.getByRole('button', { name: 'Encrypt and upload', exact: true }).waitFor({ timeout: 60000 })
    actors[name].session = await session(name)
}
async function sso(name) {
    const page = await contextFor(name)
    await page.goto(ORIGIN)
    const current = await api(name, '/auth/session')
    if (current.status !== 200) {
        // A persistent test profile may retain the IdP SSO cookie after application logout.
        await page.getByRole('button', { name: 'Sign in with SSO' }).click()
        await page.waitForURL(url => !url.pathname.endsWith('/auth/oidc/login'))
        const uid = page.locator('input[name="uidField"]')
        await uid.or(page.getByRole('button', { name: /Create and register my keys|Unlock my keys/ })).waitFor({ timeout: 60000 })
        if (await uid.isVisible().catch(() => false)) {
            await uid.fill(accountNames[name]); await uid.press('Tab'); await page.waitForTimeout(500)
            await page.getByRole('button', { name: /log in/i }).click()
            const password = page.locator('ak-stage-password input[name="password"]')
            await password.waitFor(); await password.fill(users[accountNames[name]])
            await password.press('Tab'); await page.waitForTimeout(500)
            await page.getByRole('button', { name: /log in|continue/i }).click()
        }
    }
    await unlock(name)
}
async function downloadFrom(name, button, expected) {
    const page = actors[name].page
    const [download] = await Promise.all([page.waitForEvent('download', { timeout: 15000 }), button.click()])
    const bytes = fs.readFileSync(await download.path())
    assert.ok(bytes.equals(expected), 'Downloaded bytes differ from the original synthetic file')
    return { filename: download.suggestedFilename(), bytes: bytes.length,
        sha256: crypto.createHash('sha256').update(bytes).digest('hex') }
}
async function share(mode, k, recipients, text, label) {
    const page = actors.A.page, section = sharedPanel('A', mode)
    const before = new Set((await api('A', '/shared-files')).body.files.map(file => file.file_id))
    await section.locator('input[type=file]').setInputFiles({ name: `${label}-${runId}.txt`, mimeType: 'text/plain', buffer: text })
    await section.getByRole('textbox').fill(recipients.join('\n'))
    if (mode === 'threshold') await section.getByRole('spinbutton').fill(String(k))
    let uploadRequest
    const capture = request => { if (new URL(request.url()).pathname === '/shared-files' && request.method() === 'POST') uploadRequest = request }
    page.on('request', capture)
    await section.getByRole('button', { name: mode === 'direct' ? 'Encrypt and share directly' : 'Encrypt and share with threshold', exact: true }).click()
    await waitStatus(page, mode === 'direct' ? /Shared directly/ : new RegExp(`Shared ${k}-of-3`), 90000)
    page.off('request', capture)
    const added = (await api('A', '/shared-files')).body.files.find(file => !before.has(file.file_id))
    assert.ok(added, 'No new shared file found')
    assert.ok(uploadRequest, 'No upload request observed')
    const requestBody = uploadRequest.postDataBuffer()
    if (requestBody) assert.ok(!requestBody.includes(text), 'Plaintext leaked in upload request')
    else results.multipart_observation = 'Chromium did not expose streaming multipart bytes; no wire-body inspection claim is made.'
    results.files[label] = added.file_id
    return added.file_id
}
async function requestOpening(name, id) {
    const page = actors[name].page
    const responsePromise = page.waitForResponse(response => response.request().method() === 'POST'
        && new URL(response.url()).pathname === `/shared-files/${id}/open-requests`)
    await row(name, 'threshold', id).getByRole('button', { name: 'Request opening', exact: true }).click()
    const response = await responsePromise
    assert.equal(response.status(), 201)
    const body = await response.json()
    await waitStatus(page, /Opening requested/)
    return body.request_id
}
async function approve(name, id) {
    const page = actors[name].page
    await sharedPanel(name, 'threshold').getByRole('button', { name: 'Refresh', exact: true }).click()
    const button = sharedPanel(name, 'threshold').locator('.file_row', { hasText: id })
        .getByRole('button', { name: 'Approve: forward my share', exact: true })
    const responsePromise = page.waitForResponse(response => response.request().method() === 'POST'
        && /^\/open-requests\/[^/]+\/approvals$/.test(new URL(response.url()).pathname))
    await button.click()
    const response = await responsePromise
    assert.equal(response.status(), 201)
    await waitStatus(page, /approval signed/)
}
async function refuseOpen(name, id, count, k) {
    const page = actors[name].page
    let downloads = 0
    const observed = () => downloads++
    page.on('download', observed)
    await row(name, 'threshold', id).getByRole('button', { name: 'Open', exact: true }).click()
    await waitStatus(page, new RegExp(`Only ${count} of ${k} shares`))
    page.off('download', observed)
    assert.equal(downloads, 0)
}
function commandEvidence(action, id) {
    return execFileSync(path.resolve('.venv/Scripts/python.exe'), ['integration/demo-ui/security_evidence.py', action, id],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 })
}

;(async () => {
    try {
        await check('SSO A and browser key registration/unlock', async () => { await sso('A'); await shot('A', '01-fabio-sso-keys'); return actors.A.session.name })
        await check('SSO B in an isolated browser profile', async () => { await sso('B'); await shot('B', '02-benedita-sso-keys'); return actors.B.session.name })
        await check('Anonymous identity creation or signed re-login', async () => {
            const page = await contextFor('C'); await page.goto(ORIGIN)
            if ((await api('C', '/auth/session')).status !== 200) {
                const signature = page.getByRole('button', { name: 'Sign in with signature', exact: true })
                if (await signature.isVisible()) {
                    await page.getByPlaceholder('Local key password', { exact: true }).fill(passwords.C); await signature.click()
                } else {
                    await page.getByPlaceholder('One-time invitation', { exact: true }).fill(invitation)
                    await page.getByPlaceholder('New local key password (min. 12 chars)', { exact: true }).fill(passwords.C)
                    await page.getByRole('button', { name: 'Create pseudonymous identity', exact: true }).click()
                }
            }
            const unlockButton = page.getByRole('button', { name: 'Unlock my keys', exact: true })
            await unlockButton.or(page.getByRole('button', { name: 'Encrypt and upload', exact: true })).waitFor({ timeout: 60000 })
            if (await unlockButton.isVisible()) await unlock('C')
            actors.C.session = await session('C'); assert.match(actors.C.session.pseudonym, /^anon-/)
            await shot('C', '03-anonymous-identity'); return actors.C.session.pseudonym
        })
        await check('Session cookies are Secure and HttpOnly; invalid CSRF is refused', async () => {
            // Exchange fingerprints from each participant's local vault, not from the untrusted directory.
            const fingerprints = {}
            for (const [name, actor] of Object.entries(actors)) {
                const own = await actor.page.getByTestId('own-key-fingerprints').innerText()
                const match = /RSA: ([a-f0-9]{64}); signing: ([a-f0-9]{64})/.exec(own)
                assert.ok(match, 'Local vault fingerprints must be available')
                fingerprints[name] = { rsa: match[1], signing: match[2] }
            }
            for (const [name, actor] of Object.entries(actors)) for (const peer of Object.keys(actors)) {
                if (peer === name) continue
                await actor.page.getByRole('textbox', { name: 'Contact sharing name', exact: true })
                    .fill(actors[peer].session.name || actors[peer].session.pseudonym)
                await actor.page.getByRole('textbox', { name: 'Expected contact RSA fingerprint', exact: true }).fill(fingerprints[peer].rsa)
                await actor.page.getByRole('textbox', { name: 'Expected contact signing fingerprint', exact: true }).fill(fingerprints[peer].signing)
                await actor.page.getByRole('button', { name: 'Verify contact keys', exact: true }).click()
                await waitStatus(actor.page, /independently verified/)
            }
            const cookie = (await actors.A.context.cookies()).find(value => value.name === '__Host-session')
            assert.ok(cookie?.secure && cookie.httpOnly)
            assert.equal((await api('A', '/auth/logout', { method: 'POST', headers: { Origin: ORIGIN, 'X-CSRF-Token': 'invalid' } })).status, 403)
            assert.equal((await api('A', '/auth/session')).status, 200)
            return { cookie: cookie.name, secure: cookie.secure, httpOnly: cookie.httpOnly, sameSite: cookie.sameSite, invalid_csrf_status: 403 }
        })
        const ownerText = Buffer.from('Confidential synthetic report for validation. '.repeat(80) + runId)
        let ownerId
        await check('Owner encrypted upload and verified download equals original bytes', async () => {
            const page = actors.A.page, section = ownerPanel('A')
            const before = new Set((await api('A', '/files?limit=50')).body.files.map(file => file.file_id))
            await section.locator('input[type=file]').setInputFiles({ name: `owner-${runId}.txt`, mimeType: 'text/plain', buffer: ownerText })
            await section.getByRole('button', { name: 'Encrypt and upload', exact: true }).click(); await waitStatus(page, /Upload complete/, 90000)
            ownerId = (await api('A', '/files?limit=50')).body.files.find(file => !before.has(file.file_id)).file_id
            results.files.owner = ownerId
            const proof = await downloadFrom('A', section.locator('.file_row', { hasText: ownerId }).getByRole('button', { name: 'Decrypt and download', exact: true }), ownerText)
            await shot('A', '04-owner-upload-download'); return proof
        })
        await check('Other authenticated accounts cannot read owner metadata or ciphertext', async () => {
            const statuses = {}
            for (const actor of ['B', 'C']) for (const suffix of ['', '/content']) {
                const result = await api(actor, `/files/${ownerId}${suffix}`); statuses[actor + suffix] = result.status; assert.equal(result.status, 404)
            }
            return statuses
        })
        await check('Database and MinIO storage contain encrypted metadata and ciphertext', async () => {
            fs.writeFileSync(path.join(out, '05-storage-ciphertext.txt'), commandEvidence('storage', ownerId)); return { file_id: ownerId }
        })
        const directText = Buffer.from('Direct sharing: Benedita opens independently. ' + runId)
        let directId
        await check('Direct sharing A to B; B opens independently without approvals', async () => {
            directId = await share('direct', null, [actors.B.session.name], directText, 'direct')
            await sharedPanel('B', 'direct').getByRole('button', { name: 'Refresh direct files', exact: true }).click()
            const proof = await downloadFrom('B', row('B', 'direct', directId).getByRole('button', { name: 'Open direct file', exact: true }), directText)
            await shot('A', '10-direct-shared'); await shot('B', '11-direct-opened-by-benedita'); return proof
        })
        await check('Anonymous non-recipient is denied all direct-file read endpoints', async () => {
            const statuses = {}
            for (const suffix of ['metadata', 'content', 'direct-envelope']) {
                const response = await api('C', `/shared-files/${directId}/${suffix}`); statuses[suffix] = response.status; assert.equal(response.status, 404)
            }
            return statuses
        })
        await check('Direct recipient rejects a changed ciphertext and releases no download', async () => {
            const page = actors.B.page, url = ORIGIN + `/shared-files/${directId}/content`
            let downloads = 0; const observed = () => downloads++; page.on('download', observed)
            await page.route(url, async route => { const response = await route.fetch(); const bytes = await response.body(); bytes[0] ^= 1; await route.fulfill({ response, body: bytes }) })
            await row('B', 'direct', directId).getByRole('button', { name: 'Open direct file', exact: true }).click()
            await waitStatus(page, /does not match|mismatch|invalid|could not/i)
            await shot('B', '12-direct-tampered-rejected'); await page.unroute(url); page.off('download', observed); assert.equal(downloads, 0)
            return { manipulation: 'one response byte changed by browser interception, storage unchanged', downloads, status: await statusOf(page) }
        })
        const recipients = [actors.B.session.name, actors.C.session.pseudonym]
        for (const k of [2, 3]) {
            const text = Buffer.from(`Collective ${k}-of-3 synthetic secret ${runId}`)
            let id, requestId
            await check(`Collective ${k}-of-3 upload by participant names`, async () => {
                id = await share('threshold', k, recipients, text, `collective${k}`)
                await shot('A', `${k}0-collective-${k}-shared`); return { file_id: id, threshold: k, participants: 3 }
            })
            await check(`Collective ${k}-of-3 refuses opening with only requester share`, async () => {
                requestId = await requestOpening('A', id); await refuseOpen('A', id, 1, k)
                await shot('A', `${k}1-collective-${k}-one-share-refused`); return { request_id: requestId, shares: 1 }
            })
            await check(`B approves collective ${k}-of-3 for A`, async () => { await approve('B', id); await shot('B', `${k}2-collective-${k}-benedita-approved`) })
            if (k === 3) await check('Collective 3-of-3 still refuses k-1 shares', async () => {
                await refuseOpen('A', id, 2, 3); await shot('A', '33-collective-3-two-shares-refused')
                await approve('C', id); await shot('C', '34-collective-3-anonymous-approved')
            })
            await check(`Collective ${k}-of-3 opens when quorum is reached; exact bytes`, async () => {
                const proof = await downloadFrom('A', row('A', 'threshold', id).getByRole('button', { name: 'Open', exact: true }), text)
                await shot('A', `${k}5-collective-${k}-opened`); return proof
            })
            await check(`Approval of ${k}-of-3 does not let the approver retrieve requester's bundle`, async () => {
                const status = (await api('B', `/open-requests/${requestId}/bundle`)).status; assert.equal(status, 404)
                await row('B', 'threshold', id).getByRole('button', { name: 'Open', exact: true }).click()
                await waitStatus(actors.B.page, /Request opening first/); await shot('B', `${k}6-approver-needs-own-request`)
                return { other_request_bundle_status: status }
            })
            if (k === 2) await check('B opens the same 2-of-3 file through a separate request approved by C', async () => {
                await requestOpening('B', id); await approve('C', id)
                const proof = await downloadFrom('B', row('B', 'threshold', id).getByRole('button', { name: 'Open', exact: true }), text)
                await shot('B', '27-benedita-own-request-opened'); return proof
            })
        }
        await check('Owner rejects actual MinIO ciphertext tampering', async () => {
            const text = commandEvidence('tamper', ownerId)
            fs.writeFileSync(path.join(out, '40-storage-tamper-command.txt'), text)
            const page = actors.A.page; let downloads = 0; const observed = () => downloads++; page.on('download', observed)
            const responsePromise = page.waitForResponse(response => new URL(response.url()).pathname === `/files/${ownerId}/content`)
            await ownerPanel('A').locator('.file_row', { hasText: ownerId }).getByRole('button', { name: 'Decrypt and download', exact: true }).click()
            const response = await responsePromise
            assert.equal(response.status(), 503)
            await waitStatus(page, /SERVICE_UNAVAILABLE/)
            page.off('download', observed); assert.equal(downloads, 0); await shot('A', '41-owner-tampered-rejected')
            return { file_id: ownerId, downloads, http_status: response.status(), status: await statusOf(page),
                boundary: 'server rejected the altered stored ciphertext; direct-file interception separately tests client validation' }
        })
        await check('Owner crypto-shredding reaches DELETED; KMS key and ciphertext absent', async () => {
            await ownerPanel('A').locator('.file_row', { hasText: ownerId }).getByRole('button', { name: /Delete/ }).click()
            await waitStatus(actors.A.page, /deletion accepted/); await shot('A', '42-deletion-accepted')
            let proof
            for (let attempt = 0; attempt < 30; attempt++) {
                try { proof = commandEvidence('deleted', ownerId); break } catch (error) { if (attempt === 29) throw error; await actors.A.page.waitForTimeout(2000) }
            }
            assert.match(proof, /state = DELETED/); assert.match(proof, /HTTP 404/)
            fs.writeFileSync(path.join(out, '43-crypto-shredding-proof.txt'), proof); return { file_id: ownerId, state: 'DELETED' }
        })
        await check('Anonymous wrong local password refused; correct signed re-login preserves identity', async () => {
            const page = actors.C.page, original = actors.C.session.id
            await page.getByRole('button', { name: 'Log out', exact: true }).click()
            await page.getByPlaceholder('Local key password', { exact: true }).fill('incorrect-local-password')
            await page.getByRole('button', { name: 'Sign in with signature', exact: true }).click()
            await waitStatus(page, /wrong password|corrupted key/i); assert.equal((await api('C', '/auth/session')).status, 401)
            await shot('C', '50-anonymous-wrong-password')
            await page.getByPlaceholder('Local key password', { exact: true }).fill(passwords.C)
            await page.getByRole('button', { name: 'Sign in with signature', exact: true }).click()
            await waitStatus(page, /challenge-response/); assert.equal((await session('C')).id, original)
            await shot('C', '51-anonymous-signed-relogin'); return { same_identity: true }
        })
        await check('Old application cookie cannot be replayed after logout', async () => {
            const page = actors.B.page, cookie = (await actors.B.context.cookies(ORIGIN)).find(value => value.name === '__Host-session')
            const loggedOut = page.waitForResponse(response => response.request().method() === 'POST'
                && new URL(response.url()).pathname === '/auth/logout')
            await page.getByRole('button', { name: 'Log out', exact: true }).click()
            assert.equal((await loggedOut).status(), 204)
            // Fresh request context: only the revoked cookie is sent, never a newer one from the browser profile.
            const isolated = await playwrightRequest.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK })
            const response = await isolated.fetch(ORIGIN + '/auth/session', { headers: { Cookie: cookie.name + '=' + cookie.value } })
            const replay = { status: response.status() }; await isolated.dispose()
            assert.equal(replay.status, 401); await shot('B', '52-logout-replay-denied'); return { replay_status: replay.status }
        })
        assert.deepEqual(pageErrors, [])
        results.finished_at = new Date().toISOString(); results.page_errors = pageErrors; save()
        console.log('COMPLETE:', results.tests.length, 'browser checks passed')
    } catch (error) {
        console.error('FAILED:', redacted(error.message.split('\n')[0]))
        for (const name of Object.keys(actors)) await shot(name, 'failure-' + name).catch(() => {})
        results.page_errors = pageErrors; results.finished_at = new Date().toISOString(); save(); process.exitCode = 1
    } finally { for (const context of contexts) await context.close() }
})()
