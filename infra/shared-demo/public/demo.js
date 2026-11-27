/** Keep the session/CSRF state in memory; render server identity as literal text. */
const status = document.getElementById('status');
const login = document.getElementById('login');
const logout = document.getElementById('logout');
let csrf;
async function refresh() {
  const response = await fetch('/auth/session', { credentials: 'same-origin', cache: 'no-store' });
  if (response.status === 401) {
    status.textContent = 'Not signed in.';
    login.hidden = false;
    logout.hidden = true;
    csrf = undefined;
    return;
  }
  if (!response.ok) throw new Error('Session unavailable');
  const identity = await response.json();
  csrf = identity.csrf_token;
  status.textContent = `Signed in as ${identity.pseudonym || identity.id}.`;
  login.hidden = true;
  logout.hidden = false;
}
logout.addEventListener('click', async () => {
  logout.disabled = true;
  try {
    const response = await fetch('/auth/logout', {
      method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': csrf },
    });
    if (!response.ok) throw new Error('Sign out unavailable');
    csrf = undefined;
    await refresh();
  } catch { status.textContent = 'Sign out could not be confirmed. Please try again.'; }
  finally { logout.disabled = false; }
});
refresh().catch(() => { status.textContent = 'Sign in is temporarily unavailable.'; });
