const fs = require('node:fs')
const path = require('node:path')

const ORIGIN = process.env.DEMO_ORIGIN || 'https://localhost:18443'
// ngrok requires this header to bypass its browser interstitial.
const NGROK = { 'ngrok-skip-browser-warning': '1' }
const statusOf = page => page.locator('[role=status]').innerText()
const waitStatus = (page, pattern, timeout = 60000) => page.waitForFunction(
    p => new RegExp(p).test(document.querySelector('[role=status]')?.textContent || ''), pattern.source, { timeout })
const loadUsers = () => JSON.parse(fs.readFileSync('secrets/file-demo/oidc.json', 'utf8')).users
function outputDirectory() {
    const directory = process.argv[2] || path.join(process.cwd(), '.tools/demo-ui-evidence')
    fs.mkdirSync(directory, { recursive: true })
    return directory
}
async function login(page, username, password) {
    await page.goto(ORIGIN)
    await page.getByRole('button', { name: 'Sign in with SSO' }).click()
    await page.locator('input[name="uidField"]').fill(username)
    await page.locator('input[name="uidField"]').press('Tab')
    await page.waitForTimeout(500)
    await page.getByRole('button', { name: /log in/i }).click()
    await page.locator('ak-stage-password input[name="password"]').fill(password)
    await page.locator('ak-stage-password input[name="password"]').press('Tab')
    await page.waitForTimeout(500)
    await page.getByRole('button', { name: /log in|continue/i }).click()
}
module.exports = { ORIGIN, NGROK, statusOf, waitStatus, loadUsers, outputDirectory, login }
