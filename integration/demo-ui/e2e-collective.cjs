/**
 * Real-browser check of collective k-of-n opening (R-C) with three separate people/browsers:
 * A (SSO) shares a file 3-of-3 with B (SSO) and C (pseudonymous). Opening must fail with 1 and 2 shares
 * (k-1) and succeed with 3, rebuilding the key only in A's browser.
 *
 *   INVITATION=<one-time secret> node integration/demo-ui/e2e-collective.cjs <screenshot-dir>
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
const [userA, userB] = Object.keys(users)

const statusOf = page => page.locator('[role=status]').innerText()
const waitStatus = (page, pattern, timeout = 90000) => page.waitForFunction(
    p => new RegExp(p).test(document.querySelector('[role=status]')?.textContent || ''), pattern.source, { timeout })
const sharingName = async page => (await page.getByTestId('sharing-name').innerText()).split(': ').at(-1)

async function ssoUser(browser, username, pages, name) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK, acceptDownloads: true, viewport: { width: 1280, height: 1400 } })
    const page = await context.newPage()
    pages[name] = page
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
    const keyButton = page.getByRole('button', { name: /Create and register my keys|Unlock my keys/ })
    await keyButton.waitFor({ timeout: 60000 })
    await page.getByPlaceholder(/Local key password/).fill('local-' + crypto.randomBytes(8).toString('hex'))
    await keyButton.click()
    await page.getByRole('button', { name: 'Encrypt and share with threshold' }).waitFor({ timeout: 60000 })
    return page
}

async function anonymousUser(browser, pages) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK, viewport: { width: 1280, height: 1400 } })
    const page = await context.newPage()
    pages.C = page
    await page.goto(ORIGIN)
    await page.getByPlaceholder('One-time invitation').fill(process.env.INVITATION)
    await page.getByPlaceholder('New local key password (min. 12 chars)').fill('local-' + crypto.randomBytes(8).toString('hex'))
    await page.getByRole('button', { name: 'Create pseudonymous identity' }).click()
    await page.getByRole('button', { name: 'Encrypt and share with threshold' }).waitFor({ timeout: 60000 })
    return page
}

async function approve(page) {
    await page.getByRole('button', { name: 'Refresh' }).last().click()
    await page.getByRole('button', { name: 'Approve: forward my share' }).first().click()
    await waitStatus(page, /approval signed/)
}

;(async () => {
    const browser = await chromium.launch({ headless: true })
    const results = {}
    const pages = {}
    try {
        await ssoUser(browser, userA, pages, 'A')
        await ssoUser(browser, userB, pages, 'B')
        await anonymousUser(browser, pages)
        const ids = { B: await sharingName(pages.B), C: await sharingName(pages.C) }
        results.participants = 3

        // A shares 3-of-3.
        const A = pages.A
        const plaintext = Buffer.from('Collective secret (synthetic): opens only with all three participants.\n')
        await A.locator('input[aria-label="File to share collectively"]').setInputFiles(
            { name: 'collective-secret.txt', mimeType: 'text/plain', buffer: plaintext })
        await A.getByPlaceholder(/Other participants/).fill(`${ids.B}\n${ids.C}`)
        await A.locator('input[aria-label="Threshold k"]').fill('3')
        await A.getByRole('button', { name: 'Encrypt and share with threshold' }).click()
        await waitStatus(A, /Shared 3-of-3/)
        await A.screenshot({ path: path.join(out, '21-collective-shared.png'), fullPage: true })
        results.shared_3_of_3 = true

        // A requests opening (forwards its own share): 1 of 3.
        await A.getByRole('button', { name: 'Request opening' }).click()
        await waitStatus(A, /Opening requested/)
        await A.getByRole('button', { name: 'Open', exact: true }).click()
        await waitStatus(A, /Only 1 of 3 shares/)
        results.one_share_refused = await statusOf(A)

        // B approves: 2 of 3 = k-1, still refused.
        await approve(pages.B)
        await pages.B.screenshot({ path: path.join(out, '22-collective-approve.png'), fullPage: true })
        await A.getByRole('button', { name: 'Open', exact: true }).click()
        await waitStatus(A, /Only 2 of 3 shares/)
        results.k_minus_1_refused = await statusOf(A)
        await A.screenshot({ path: path.join(out, '23-collective-k-minus-1.png'), fullPage: true })

        // C (pseudonymous) approves: 3 of 3 → A rebuilds the key and decrypts.
        await approve(pages.C)
        const [download] = await Promise.all([
            A.waitForEvent('download'),
            A.getByRole('button', { name: 'Open', exact: true }).click()
        ])
        results.opened_with_k = fs.readFileSync(await download.path()).equals(plaintext)
        await waitStatus(A, /Key rebuilt/)
        results.final_status = await statusOf(A)
        await A.screenshot({ path: path.join(out, '24-collective-opened.png'), fullPage: true })
        console.log(JSON.stringify(results, null, 2))
        if (!results.opened_with_k) process.exitCode = 1
    } catch (error) {
        console.log(JSON.stringify(results))
        for (const [name, page] of Object.entries(pages)) {
            await page.screenshot({ path: path.join(out, `failure-collective-${name}.png`), fullPage: true }).catch(() => {})
            console.error(name, 'status:', await statusOf(page).catch(() => '?'))
        }
        console.error('FAILED:', error.message.split('\n')[0])
        process.exitCode = 1
    } finally { await browser.close() }
})()
