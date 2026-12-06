/**
 * Real-browser AT-20 check: a compromised backend swaps the ephemeral key of a collective open request.
 * Cases before B approves: db-swap, no-signature, directory-swap (residual risk); records whether B's browser approved.
 *
 *   node integration/demo-ui/e2e-at20-ephemeral.cjs <evidence-dir>
 */
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const { execFileSync } = require('node:child_process')
const { chromium } = require(path.join(process.cwd(), '.tools/browser-tests/node_modules/playwright'))
const { ORIGIN, NGROK, waitStatus, outputDirectory, loadUsers, login, statusOf } = require('./browser_helpers.cjs')

const out = outputDirectory()
const users = loadUsers()
// AT20_SUFFIX picks a fresh account pair (python infra/file-demo.py add-user at20<suffix>a / ...b).
const suffix = process.env.AT20_SUFFIX || ''
const [userA, userB] = [`ssi-file-demo-user-at20${suffix}a`, `ssi-file-demo-user-at20${suffix}b`]
const psql = sql => execFileSync('docker', ['exec', '-i', 'perdeu-se-file-demo-files-db-1', 'psql', '-U', 'file_demo_admin',
    '-d', 'cloud_file_demo', '-At', '-c', sql], { encoding: 'utf8' }).trim()

async function ssoUser(browser, username) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK, viewport: { width: 1280, height: 1400 } })
    const page = await context.newPage()
    await login(page, username, users[username])
    const keyButton = page.getByRole('button', { name: /Create and register my keys|Unlock my keys/ })
    await keyButton.waitFor({ timeout: 60000 })
    const localPassword = 'local-' + crypto.randomBytes(8).toString('hex')
    await page.getByPlaceholder(/Local key password/).fill(localPassword)
    await keyButton.click()
    await page.getByRole('button', { name: 'Encrypt and share with threshold' }).waitFor({ timeout: 60000 })
    // The demo backend runs with --limit-concurrency 4; a start-up burst can leave the session name unloaded.
    for (let i = 0; i < 5 && /unavailable/.test(await page.getByTestId('sharing-name').innerText()); i++) {
        await page.waitForTimeout(2000)
        await page.reload()
        await page.getByRole('button', { name: /Unlock my keys|Encrypt and share with threshold/ }).first().waitFor({ timeout: 60000 })
        const unlock = page.getByRole('button', { name: 'Unlock my keys' })
        if (await unlock.isVisible()) {
            await page.getByPlaceholder(/Local key password/).fill(localPassword)
            await unlock.click()
            await page.getByRole('button', { name: 'Encrypt and share with threshold' }).waitFor({ timeout: 60000 })
        }
    }
    await page.waitForLoadState('networkidle')
    return page
}

const attackerRsa = () => crypto.generateKeyPairSync('rsa', { modulusLength: 3072, publicExponent: 0x10001 })
const rsaJwk = publicKey => { const { kty, n, e } = publicKey.export({ format: 'jwk' }); return { kty, n, e } }

/** Approve on B's page; returns { status, approvalPosts } without throwing on the expected refusal. */
async function tryApprove(B, name) {
    const posts = []
    const listener = request => { if (request.method() === 'POST' && /\/open-requests\/[^/]+\/approvals$/.test(request.url())) posts.push(request.url()) }
    B.on('request', listener)
    // Wait for the refreshed list so the click hits the re-rendered (possibly tampered) request.
    await Promise.all([B.waitForResponse(r => /\/open-requests$/.test(r.url())),
        B.getByRole('button', { name: 'Refresh' }).last().click()])
    await B.waitForTimeout(500)
    // Clear the previous case's message so the wait below sees only this attempt's result.
    await B.evaluate(() => { document.querySelector('[role=status]').textContent = '' })
    await B.getByRole('button', { name: 'Approve: forward my share' }).first().click()
    await B.waitForFunction(() => {
        const s = document.querySelector('[role=status]')?.textContent || ''
        return /approval signed|open request|Open request|Invalid|cannot be verified/i.test(s)
    }, null, { timeout: 30000 })
    await B.waitForTimeout(1500)
    B.off('request', listener)
    await B.screenshot({ path: path.join(out, `${name}.png`), fullPage: true })
    return { status: await statusOf(B), approval_posts: posts.length }
}

;(async () => {
    const { canonicalBytes } = await import(path.join(process.cwd(), 'frontend/crypto/src/encoding.js').replace(/\\/g, '/').replace(/^([A-Z]):/, 'file:///$1:'))
    const browser = await chromium.launch({ headless: true })
    let A, B
    const results = { started_at: new Date().toISOString(), origin: ORIGIN }
    try {
        A = await ssoUser(browser, userA)
        B = await ssoUser(browser, userB)
        // The demo backend runs with --limit-concurrency 4: let both pages finish their start-up requests.
        await A.waitForLoadState('networkidle'); await B.waitForLoadState('networkidle'); await A.waitForTimeout(3000)
        const idB = (await B.getByTestId('sharing-name').innerText()).split(': ').at(-1)

        await A.locator('input[aria-label="File to share collectively"]').setInputFiles(
            { name: 'at20-secret.txt', mimeType: 'text/plain', buffer: Buffer.from('AT-20 synthetic secret.\n') })
        await A.getByPlaceholder(/Other participants/).fill(idB)
        await A.locator('input[aria-label="Threshold k"]').fill('2')
        await A.getByRole('button', { name: 'Encrypt and share with threshold' }).click()
        await waitStatus(A, /Shared 2-of-2/, 90000)
        await A.getByRole('button', { name: 'Request opening' }).click()
        await waitStatus(A, /Opening requested/)

        const requestId = psql("SELECT id FROM shared_open_requests ORDER BY created_at DESC LIMIT 1")
        results.request_id = requestId
        const original = JSON.parse(psql(`SELECT payload FROM shared_open_requests WHERE id = '${requestId}'`))

        // 1. Ephemeral key swapped directly in the database.
        const attacker = attackerRsa()
        const swapped = { ...original, ephemeral_rsa_jwk: rsaJwk(attacker.publicKey) }
        psql(`UPDATE shared_open_requests SET payload = '${JSON.stringify(swapped).replace(/'/g, "''")}'::json WHERE id = '${requestId}'`)
        results.db_swap = await tryApprove(B, '01-db-swap-refused')
        psql(`UPDATE shared_open_requests SET payload = '${JSON.stringify(original).replace(/'/g, "''")}'::json WHERE id = '${requestId}'`)

        // 2. Response served without the request signature.
        await B.route('**/open-requests', async route => {
            const response = await route.fetch(); const body = await response.json()
            for (const r of body.requests) delete r.signature
            await route.fulfill({ response, json: body })
        })
        results.no_signature = await tryApprove(B, '02-no-signature-refused')
        await B.unroute('**/open-requests')

        // 3. Residual risk: backend also swaps the initiator's signing key in the directory.
        const signer = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
        const { kty, crv, x, y } = signer.publicKey.export({ format: 'jwk' })
        let forged
        await B.route('**/open-requests', async route => {
            const response = await route.fetch(); const body = await response.json()
            for (const r of body.requests.filter(r => r.request_id === requestId)) {
                r.signed_request = { ...r.signed_request, ephemeral_rsa_jwk: rsaJwk(attacker.publicKey) }
                r.signature = crypto.sign('sha256', Buffer.from(canonicalBytes(r.signed_request)),
                    { key: signer.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')
                forged = r.signed_request
            }
            await route.fulfill({ response, json: body })
        })
        await B.route(`**/auth/keys/directory/${original.initiator_id}`, async route => {
            const response = await route.fetch(); const body = await response.json()
            body.signing = { ...body.signing, public_jwk: { kty, crv, x, y } }
            await route.fulfill({ response, json: body })
        })
        let captured
        await B.route('**/open-requests/*/approvals', async route => {
            captured = route.request().postDataJSON()
            await route.abort()  // keep the forged approval out of the real database
        })
        results.directory_swap = await tryApprove(B, '03-directory-swap-residual')
        results.directory_swap.forwarded_share_to_attacker_key = Boolean(captured?.forwarded_envelope)
        if (captured?.forwarded_envelope) {
            results.directory_swap.forwarded_envelope_bytes = Buffer.from(captured.forwarded_envelope, 'base64url').length
        }
        results.directory_swap.forged_request_initiator = forged?.initiator_id === original.initiator_id
    } catch (error) {
        results.error = error.message.split('\n')[0]
        for (const [name, page] of [['A', A], ['B', B]]) if (page) {
            results[`status_${name}`] = await statusOf(page).catch(() => '?')
            await page.screenshot({ path: path.join(out, `failure-${name}.png`), fullPage: true }).catch(() => {})
        }
        process.exitCode = 1
    } finally {
        await browser.close()
        fs.writeFileSync(path.join(out, 'results.json'), JSON.stringify(results, null, 2) + '\n')
        console.log(JSON.stringify(results, null, 2))
    }
})()
