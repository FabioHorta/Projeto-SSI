/**
 * Real-browser end-to-end check of the demo UI (owner flow + crypto-shredding) against the local file demo.
 * Uses only the synthetic file-demo accounts; never prints credentials. Screenshots are evidence for the reports.
 *
 *   node integration/demo-ui/e2e.cjs <screenshot-dir>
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
const users = JSON.parse(fs.readFileSync('secrets/file-demo/oidc.json', 'utf8')).users
const username = Object.keys(users)[Number(process.env.DEMO_USER_INDEX || 0)]

async function login(page) {
    await page.goto(ORIGIN)
    await page.getByRole('button', { name: 'Sign in with SSO' }).click()
    await page.locator('input[name="uidField"]').fill(username)
    await page.locator('input[name="uidField"]').press('Tab')
    await page.waitForTimeout(500)
    await page.getByRole('button', { name: /log in/i }).click()
    await page.locator('ak-stage-password input[name="password"]').fill(users[username])
    await page.locator('ak-stage-password input[name="password"]').press('Tab')
    await page.waitForTimeout(500)
    await page.getByRole('button', { name: /log in|continue/i }).click()
    await page.getByRole('button', { name: 'Log out' }).waitFor()
}

const statusText = page => page.locator('[role=status]').innerText()
async function waitStatus(page, pattern, timeout = 60000) {
    await page.waitForFunction(p => new RegExp(p).test(document.querySelector('[role=status]')?.textContent || ''),
        pattern.source, { timeout })
}

;(async () => {
    const browser = await chromium.launch({ headless: true })
    const results = {}
    let page
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK, acceptDownloads: true, viewport: { width: 1280, height: 900 } })
        page = await context.newPage()
        const failures = []
        page.on('pageerror', e => failures.push('pageerror: ' + e.message))
        page.on('dialog', d => d.accept())

        await page.goto(ORIGIN)
        await page.getByRole('button', { name: 'Sign in with SSO' }).waitFor()
        await page.screenshot({ path: path.join(out, '01-login.png') })
        await login(page)
        results.oidc_login = true

        // Keys: a fresh browser context has no vault, so keys are created and registered.
        const password = 'demo-local-password-' + crypto.randomBytes(6).toString('hex')
        await page.locator('input[type=password]').fill(password)
        await page.screenshot({ path: path.join(out, '02-keys.png') })
        await page.getByRole('button', { name: 'Create and register my keys' }).click()
        await page.getByRole('button', { name: 'Encrypt and upload' }).waitFor({ timeout: 60000 })
        results.keys_registered = true

        // Upload a synthetic file.
        const plaintext = Buffer.from('Synthetic evidence file for the SSI demo ' + new Date().toISOString() + '\n')
        await page.locator('input[aria-label="File to encrypt"]').setInputFiles({ name: 'demo-evidence.txt', mimeType: 'text/plain', buffer: plaintext })
        await page.getByRole('button', { name: 'Encrypt and upload' }).click()
        await waitStatus(page, /Upload complete/, 90000)
        await page.locator('.file_row').first().waitFor()
        await page.screenshot({ path: path.join(out, '03-uploaded.png') })
        results.upload_active = true

        // Download, decrypt and compare bytes.
        const [download] = await Promise.all([
            page.waitForEvent('download'),
            page.locator('.file_row').first().getByRole('button', { name: 'Decrypt and download' }).click()
        ])
        const bytes = fs.readFileSync(await download.path())
        results.download_identical = bytes.equals(plaintext)
        results.download_filename = download.suggestedFilename()
        await waitStatus(page, /verified/)
        await page.screenshot({ path: path.join(out, '04-downloaded.png') })

        // Crypto-shredding deletion.
        const rows = await page.locator('.file_row').count()
        await page.locator('.file_row').first().getByRole('button', { name: /Delete/ }).click()
        await waitStatus(page, /deletion accepted/)
        await page.screenshot({ path: path.join(out, '05-deleted.png') })
        results.deletion_accepted = true
        results.rows_before_after = [rows, await page.locator('.file_row').count()]
        results.final_status = await statusText(page)
        results.page_errors = failures
        console.log(JSON.stringify(results, null, 2))
        if (!results.download_identical || failures.length) process.exitCode = 1
    } catch (error) {
        console.log(JSON.stringify(results))
        if (page) { await page.screenshot({ path: path.join(out, 'failure.png') }).catch(() => {}); console.error('URL:', new URL(page.url()).pathname) }
        console.error('FAILED:', error.message.split('\n')[0])
        process.exitCode = 1
    } finally { await browser.close() }
})()
