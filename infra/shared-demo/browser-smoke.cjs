/** Opt-in real Chromium smoke test. Uses only the dedicated local demo account; never emits credentials. */
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require(path.join(process.cwd(), '.tools/browser-tests/node_modules/playwright'));
(async () => {
  const account = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'secrets/shared-demo/account.json'), 'utf8'));
  const origin = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'secrets/shared-demo/prepared.json'), 'utf8')).origin;
  const browser = await chromium.launch({ headless: true });
  let diagnostic;
  try {
    const context = await browser.newContext({ extraHTTPHeaders: { 'ngrok-skip-browser-warning': 'true' } });
    const page = await context.newPage();
    const failures = [];
    diagnostic = async () => ({ failures, currentPath: new URL(page.url()).pathname,
      cookieFlags: (await context.cookies()).map(cookie => ({ name: cookie.name, secure: cookie.secure, httpOnly: cookie.httpOnly, path: cookie.path })),
      deniedTextVisible: /permission denied|permissão negada/i.test(await page.locator('body').innerText()) });
    page.on('response', response => {
      const pathname = new URL(response.url()).pathname;
      if (response.status() >= 400 && !(pathname === '/auth/session' && response.status() === 401)) {
        failures.push({ path: pathname, status: response.status() });
      }
    });
    await page.goto(origin);
    await page.getByRole('link', { name: 'Sign in', exact: true }).click();
    await page.locator('input[name="uidField"]').fill(account.username);
    await page.locator('input[name="uidField"]').press('Tab');
    await page.waitForTimeout(500);
    await page.getByRole('button', { name: /log in/i }).click();
    await page.locator('ak-stage-password input[name="password"]').fill(account.password);
    await page.locator('ak-stage-password input[name="password"]').press('Tab');
    await page.waitForTimeout(500);
    await page.getByRole('button', { name: /log in|continue/i }).click();
    await page.getByRole('button', { name: 'Sign out', exact: true }).waitFor({ state: 'visible' });
    const signedIn = (await page.locator('#status').innerText()).startsWith('Signed in as ');
    const cookies = await context.cookies();
    const session = cookies.find(cookie => cookie.name === '__Host-session');
    const idpSession = cookies.find(cookie => cookie.name === 'authentik_session');
    const csrf = cookies.find(cookie => cookie.name === 'authentik_csrf');
    if (!signedIn || !session?.secure || !session.httpOnly || !idpSession?.secure || !idpSession.httpOnly
        || !csrf?.secure || csrf.httpOnly) throw new Error('Cookie/session policy failed');
    await page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await page.getByRole('link', { name: 'Sign in', exact: true }).waitFor({ state: 'visible' });
    if ((await page.locator('#status').innerText()) !== 'Not signed in.') throw new Error('Logout UI failed');
    if (failures.length) throw new Error('Unexpected browser resource failure');
    const artifacts = path.join(process.cwd(), '.tools/shared-demo-browser');
    fs.mkdirSync(artifacts, { recursive: true });
    await page.screenshot({ path: path.join(artifacts, 'logout-success.png') });
    console.log(JSON.stringify({ browser_login: true, browser_logout: true, secure_httponly_session: true,
      idp_secure_cookie_flags: true, failures }));
  } catch (error) {
    if (diagnostic) console.log(JSON.stringify(await diagnostic()));
    throw error;
  } finally { await browser.close(); }
})().catch(error => { console.error(JSON.stringify({ failure_type: error.name })); process.exitCode = 1; });
