/**
 * Real-browser check of pseudonymous access (R-D): enrol with a one-time invitation, upload,
 * sign out, sign in again only with pseudonym + signature, and see the same files.
 *
 *   INVITATION=<one-time secret> node integration/demo-ui/e2e-anonymous.cjs <screenshot-dir>
 */
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const { chromium } = require(path.join(process.cwd(), '.tools/browser-tests/node_modules/playwright'))

const ORIGIN = process.env.DEMO_ORIGIN || 'https://localhost:18443'
// ngrok shows an interstitial to browsers unless this header is sent.
const NGROK = { 'ngrok-skip-browser-warning': '1' }
const out = process.argv[2] || path.join(process.cwd(), '.tools/demo-ui-evidence')
fs.mkdirSync(out, { recursive: true })
const invitation = process.env.INVITATION
if (!invitation) throw new Error('Set INVITATION.')

const waitStatus = (page, pattern, timeout = 60000) => page.waitForFunction(
    p => new RegExp(p).test(document.querySelector('[role=status]')?.textContent || ''), pattern.source, { timeout })

;(async () => {
    const browser = await chromium.launch({ headless: true })
    const results = {}
    let page
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK, viewport: { width: 1280, height: 1000 } })
        page = await context.newPage()
        const errors = []
        page.on('pageerror', e => errors.push(e.message))
        const password = 'anon-local-' + crypto.randomBytes(6).toString('hex')

        await page.goto(ORIGIN)
        await page.getByPlaceholder('One-time invitation').fill(invitation)
        await page.getByPlaceholder('New local key password (min. 12 chars)').fill(password)
        await page.screenshot({ path: path.join(out, '11-anonymous-enrol.png') })
        await page.getByRole('button', { name: 'Create pseudonymous identity' }).click()
        await waitStatus(page, /You are anon-/)
        const header = await page.locator('.header').innerText()
        results.pseudonym = (header.match(/anon-[A-Za-z0-9_-]+/) || [])[0]
        results.enrolled = Boolean(results.pseudonym)

        await page.locator('input[aria-label="File to encrypt"]').setInputFiles({ name: 'source-report.txt', mimeType: 'text/plain',
            buffer: Buffer.from('Confidential source document (synthetic)\n') })
        await page.getByRole('button', { name: 'Encrypt and upload' }).click()
        await waitStatus(page, /Upload complete/, 90000)
        await page.screenshot({ path: path.join(out, '12-anonymous-files.png') })
        results.upload_as_pseudonym = true

        await page.getByRole('button', { name: 'Log out' }).click()
        await page.getByRole('button', { name: 'Sign in with signature' }).waitFor()
        await page.getByPlaceholder('Local key password', { exact: true }).fill(password)
        await page.getByRole('button', { name: 'Sign in with signature' }).click()
        await waitStatus(page, /challenge-response/)
        await page.locator('.file_row').first().waitFor()
        results.relogin_same_identity = (await page.locator('.header').innerText()).includes(results.pseudonym)
        results.files_after_relogin = await page.locator('.file_row').count()
        await page.screenshot({ path: path.join(out, '13-anonymous-relogin.png') })

        // Wrong password never reaches the server: the private key cannot be decrypted locally.
        await page.getByRole('button', { name: 'Log out' }).click()
        await page.getByPlaceholder('Local key password', { exact: true }).fill('wrong-password-123')
        await page.getByRole('button', { name: 'Sign in with signature' }).click()
        await page.waitForTimeout(3000)
        results.wrong_password_rejected = await page.getByRole('button', { name: 'Sign in with signature' }).isVisible()
        results.page_errors = errors
        console.log(JSON.stringify(results, null, 2))
        if (!results.relogin_same_identity || !results.wrong_password_rejected || errors.length) process.exitCode = 1
    } catch (error) {
        console.log(JSON.stringify(results))
        if (page) await page.screenshot({ path: path.join(out, 'failure-anonymous.png') }).catch(() => {})
        console.error('FAILED:', error.message.split('\n')[0])
        process.exitCode = 1
    } finally { await browser.close() }
})()
