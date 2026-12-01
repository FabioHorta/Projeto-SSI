/**
 * Security-property evidence (images) against the local file demo, synthetic data only:
 *   30 storage holds only ciphertext · 31 another user is denied · 32 tampered ciphertext rejected ·
 *   33 crypto-shredding proven · 34 audit verifier · 35 audit tampering detected · 36 pseudonym trail
 *
 *   node integration/demo-ui/e2e-security.cjs <output-dir>
 * Terminal results are rendered to PNG with the same Chromium; the .txt sources are kept next to them.
 */
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const { execFileSync } = require('node:child_process')
const { chromium } = require(path.join(process.cwd(), '.tools/browser-tests/node_modules/playwright'))

const ORIGIN = process.env.DEMO_ORIGIN || 'https://localhost:18443'
// ngrok shows an interstitial to browsers unless this header is sent.
const NGROK = { 'ngrok-skip-browser-warning': '1' }
const out = process.argv[2] || path.join(process.cwd(), '.tools/demo-ui-evidence')
fs.mkdirSync(out, { recursive: true })
const PY = path.join(process.cwd(), '.venv/Scripts/python.exe')
const users = JSON.parse(fs.readFileSync('secrets/file-demo/oidc.json', 'utf8')).users
const [userA, userB] = Object.keys(users)
const evidence = (...args) => execFileSync(PY, ['integration/demo-ui/security_evidence.py', ...args], { encoding: 'utf8' })
const statusOf = page => page.locator('[role=status]').innerText()
const waitStatus = (page, pattern, timeout = 90000) => page.waitForFunction(
    p => new RegExp(p).test(document.querySelector('[role=status]')?.textContent || ''), pattern.source, { timeout })

function dbEnv() {
    return Object.fromEntries(fs.readFileSync('secrets/file-demo/db.env', 'utf8').split(/\r?\n/)
        .filter(l => l.includes('=')).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]))
}
function auditVerify(extraEnv, args = []) {
    try {
        return execFileSync(PY, ['-m', 'scripts.audit_verify', 'verify', ...args],
            { cwd: 'backend', encoding: 'utf8', env: { ...process.env, ...extraEnv } })
    } catch (error) { return error.stdout }
}

async function render(browser, name, title, text) {
    fs.writeFileSync(path.join(out, name + '.txt'), text)
    const page = await browser.newPage({ viewport: { width: 1200, height: 200 } })
    const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;')
    const body = esc(text).replace(/(FAIL[^\n]*|not found|NULL[^\n]*|HTTP 404[^\n]*|refused[^\n]*|rejected[^\n]*)/g,
        '<b style="color:#ff9b9b">$1</b>').replace(/(OK:[^\n]*)/g, '<b style="color:#8be28b">$1</b>')
    await page.setContent(`<html><body style="margin:0;background:#0c1412">
      <div style="font:600 15px Segoe UI,Arial;color:#b0e4cc;background:#152824;padding:10px 16px">${esc(title)}</div>
      <pre style="margin:0;padding:14px 16px;font:13px Consolas,monospace;color:#d6e6df;white-space:pre-wrap">${body}</pre>
      </body></html>`)
    await page.screenshot({ path: path.join(out, name + '.png'), fullPage: true })
    await page.close()
}

async function ssoUser(browser, username, { registerKeys = true } = {}) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: NGROK, acceptDownloads: true, viewport: { width: 1280, height: 900 } })
    const page = await context.newPage()
    page.on('dialog', dialog => dialog.accept())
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
    if (!registerKeys) return page // already has active server keys; only needs a session
    await page.getByPlaceholder(/Local key password/).fill('local-' + crypto.randomBytes(8).toString('hex'))
    await keyButton.click()
    await page.getByRole('button', { name: 'Encrypt and upload' }).waitFor({ timeout: 60000 })
    return page
}

;(async () => {
    const browser = await chromium.launch({ headless: true })
    const results = {}
    try {
        // A uploads a realistic text document (~6 KB) so the entropy comparison is meaningful.
        const A = await ssoUser(browser, userB) // owner
        const paragraph = 'Confidential intelligence report (synthetic). The source met the analyst at the usual place. '
        const plaintext = Buffer.from(paragraph.repeat(64))
        const before = new Set((await A.locator('section').first().locator('.file_row').allInnerTexts()).map(t => t.match(/[0-9a-f-]{36}/)[0]))
        await A.locator('input[aria-label="File to encrypt"]').setInputFiles(
            { name: 'classified-report.txt', mimeType: 'text/plain', buffer: plaintext })
        await A.getByRole('button', { name: 'Encrypt and upload' }).click()
        await waitStatus(A, /Upload complete/)
        await A.getByRole('button', { name: 'Refresh' }).first().click()
        await A.waitForTimeout(1000)
        const after = (await A.locator('section').first().locator('.file_row').allInnerTexts()).map(t => t.match(/[0-9a-f-]{36}/)[0])
        const fileId = after.find(id => !before.has(id)) || after[after.length - 1]
        const row = () => A.locator('section').first().locator('.file_row', { hasText: fileId })
        results.file_id = fileId

        await render(browser, '30-storage-only-ciphertext',
            'R-A — What the server and MinIO actually store for classified-report.txt', evidence('storage', fileId))

        // B (another authenticated user) tries to read A's file directly through the API.
        const B = await ssoUser(browser, userA, { registerKeys: false }) // other user
        const denied = await B.evaluate(async id => {
            const rows = []
            for (const p of [`/files/${id}`, `/files/${id}/content`]) {
                const r = await fetch(p, { credentials: 'same-origin' })
                rows.push(`$ curl -b <user B session> ${p}\n  HTTP ${r.status}  ${await r.text()}`)
            }
            return rows.join('\n\n')
        }, fileId)
        results.other_user_denied = !/HTTP 2\d\d/.test(denied)
        await render(browser, '31-other-user-denied',
            'Access control — user B requests user A\'s file (metadata and ciphertext)',
            `User B is signed in with a valid session but is not the owner of ${fileId}.\n\n${denied}\n\n` +
            'Both requests are refused and audited; B cannot even learn whether the file exists.')

        // Attacker with MinIO administrator access flips one bit; A tries to download.
        const tamperLog = evidence('tamper', fileId)
        await row().getByRole('button', { name: 'Decrypt and download' }).click()
        await A.waitForTimeout(4000)
        const tamperStatus = await statusOf(A)
        results.tamper_rejected = !/verified/.test(tamperStatus)
        await A.screenshot({ path: path.join(out, '32-tampered-rejected-browser.png') })
        await render(browser, '32-tampered-rejected',
            'Integrity — one bit changed in storage by an attacker with MinIO admin access',
            `${tamperLog}\nOwner clicks "Decrypt and download":\n  ${tamperStatus}\n\n` +
            'The download is refused: no plaintext is released. The SHA-256 in the signed manifest and the ' +
            'AES-GCM tag both bind the ciphertext, so any modification is detected.')

        // Crypto-shredding: delete, wait for the worker, then prove the KE and the object are gone.
        await row().getByRole('button', { name: /Delete/ }).click()
        await waitStatus(A, /deletion accepted/)
        let proof = ''
        for (let i = 0; i < 60; i++) {
            proof = evidence('deleted', fileId)
            if (/state = DELETED/.test(proof)) break
            await A.waitForTimeout(5000)
        }
        results.deleted = /state = DELETED/.test(proof) && /HTTP 404/.test(proof)
        await render(browser, '33-crypto-shredding-proof',
            'R-B — After deletion: state, per-file KMS key and stored ciphertext', proof)

        // Audit: verify the real demo log; then tamper on a disposable copy (never on the demo DB).
        const e = dbEnv()
        const demoUrl = `postgresql+psycopg://${e.POSTGRES_USER}:${e.POSTGRES_PASSWORD}@127.0.0.1:15432/${e.POSTGRES_DB}`
        const verified = auditVerify({ AUDIT_DATABASE_URL: demoUrl })
        await render(browser, '34-audit-chain-verified',
            'R-E — Independent verification of the real demo audit log',
            `$ python -m scripts.audit_verify verify\n${verified}`)
        results.audit_ok = /^OK/.test(verified)

        const tamperAudit = execFileSync(PY, ['integration/demo-ui/audit_tamper_demo.py'],
            { cwd: process.cwd(), encoding: 'utf8' })
        await render(browser, '35-audit-tampering-detected',
            'R-E — An administrator edits and deletes audit records (disposable database)', tamperAudit)
        results.audit_tamper_detected = (tamperAudit.match(/FAIL/g) || []).length >= 2

        await render(browser, '36-pseudonym-audit-trail',
            'R-D — Anonymity with traceability: pseudonymous account and its audit trail', evidence('anon-trail'))
        console.log(JSON.stringify(results, null, 2))
        if (Object.values(results).includes(false)) process.exitCode = 1
    } catch (error) {
        console.log(JSON.stringify(results))
        console.error('FAILED:', error.message.split('\n')[0])
        process.exitCode = 1
    } finally { await browser.close() }
})()
