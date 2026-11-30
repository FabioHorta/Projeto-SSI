/** Real owner-only UI; renders untrusted text literally and releases downloads only after verification. */
import { OwnerApi } from './api.js';
import { openVaultStore } from './store.js';
import { LocalVault } from './vault.js';
import { OwnerFiles } from './files.js';

const root = document.getElementById('app'), api = new OwnerApi();
let store, vault, controller, pending, epoch = 0;
const node = (tag, text) => { const element = document.createElement(tag); if (text) element.textContent = text; return element; };
const button = (label, action) => {
  const element = node('button', label);
  element.type = 'button';
  element.addEventListener('click', async () => {
    const started = epoch;
    element.disabled = true;
    try { await action(); }
    catch { if (started === epoch) message('Action did not complete. Keep pending encrypted data and retry, or unlock the matching local key version.'); }
    finally { if (element.isConnected) element.disabled = false; }
  });
  return element;
};
let notice;
function message(text) { if (notice) notice.textContent = text; }
function clearLocal() { epoch++; api.clear(); controller = null; pending = null; }
function signedOut() {
  clearLocal();
  root.replaceChildren(node('h1', 'Perdeu-se na Cloud'), node('p', 'Sign in to access your encrypted files.'));
  const link = node('a', 'Sign in'); link.href = '/auth/oidc/login'; root.append(link);
}
api.onExpired = signedOut;
async function refreshFiles(section, started) {
  const result = await api.list();
  if (started !== epoch) return;
  if (!Array.isArray(result.files) || result.files.length > 20) throw Error('Invalid file list.');
  section.replaceChildren(node('h2', 'Your active encrypted files'));
  for (const reference of result.files) {
    const row = node('p', reference.file_id + ' ');
    row.append(button('Verify and download', async () => {
      if (!controller) throw Error('Unlock the matching key version first.');
      const operationEpoch = epoch;
      const result = await controller.download(reference.file_id);
      if (operationEpoch !== epoch) return;
      const url = URL.createObjectURL(new Blob([result.bytes], { type: 'application/octet-stream' }));
      const link = node('a', 'Download verified file: ' + result.metadata.filename);
      link.download = result.metadata.filename.replace(/[\\/]/g, '_'); link.href = url;
      row.append(link); link.click();
      setTimeout(() => { URL.revokeObjectURL(url); link.remove(); }, 1000);
      message('File signature, hashes and encryption tags verified before download.');
    }));
    section.append(row);
  }
  if (!result.files.length) section.append(node('p', 'No active files. Pending uploads are not available for download.'));
}

async function signedIn(identity) {
  const started = ++epoch;
  root.replaceChildren(node('h1', 'Perdeu-se na Cloud'), node('p', 'Signed in as ' + identity.id));
  notice = node('p'); notice.setAttribute('role', 'status'); root.append(notice);
  root.append(button('Sign out', async () => {
    // Invalidate local work immediately, even when the server cannot confirm logout.
    epoch++; controller = null; pending = null;
    try { await api.logout(); signedOut(); }
    catch { signedOut(); root.append(node('p', 'Server logout could not be confirmed. Close the browser and retry signing out.')); }
  }));
  root.append(node('p', 'Your unlock password protects keys on this browser only. Losing it or clearing browser data can lose access. Use synthetic demo files.'));
  const password = node('input'); password.type = 'password'; password.autocomplete = 'off';
  password.placeholder = 'Separate local key unlock password'; password.setAttribute('aria-label', 'Local key unlock password');
  const selector = node('select'); selector.setAttribute('aria-label', 'Local key version');
  async function listVaults() {
    const rows = await store.list(identity.id);
    if (started !== epoch) return;
    selector.replaceChildren();
    for (const row of rows) {
      const option = node('option', row.local_id + ' (' + row.phase + ')'); option.value = row.local_id; selector.append(option);
    }
  }
  root.append(node('h2', 'Local encrypted keys'), selector, password);
  root.append(button('Create and register local keys', async () => {
    if (controller || (await store.list(identity.id)).length) throw Error('Use an existing key version.');
    const value = password.value; password.value = '';
    const keys = await vault.create(value);
    if (started !== epoch) return;
    controller = new OwnerFiles(api, keys); await listVaults(); message('Keys registered and unlocked on this browser.');
  }));
  root.append(button('Unlock / recover registration', async () => {
    const value = password.value; password.value = '';
    const keys = await vault.unlock(selector.value, value);
    if (started !== epoch) return;
    controller = new OwnerFiles(api, keys); await listVaults(); message('Local keys unlocked; server association verified.');
  }));
  root.append(button('Retry expired uncommitted registration', async () => {
    const value = password.value; password.value = '';
    const keys = await vault.retryRegistration(selector.value, value);
    if (started !== epoch) return;
    controller = new OwnerFiles(api, keys); await listVaults(); message('Existing local keys registered after explicit recovery.');
  }));
  const upload = node('input'); upload.type = 'file'; upload.setAttribute('aria-label', 'File to encrypt');
  const section = node('section');
  root.append(node('h2', 'Encrypted owner-only upload'), upload);
  root.append(button('Encrypt and upload', async () => {
    if (!controller || pending) throw Error('Unlock first, or resolve the pending upload.');
    const file = upload.files[0];
    if (!file || file.size > 10 * 1024 * 1024) throw Error('Select a file of at most 10 MiB.');
    const flow = controller;
    const prepared = await flow.prepare(new Uint8Array(await file.arrayBuffer()),
      { filename: file.name, mime: file.type || 'application/octet-stream' });
    if (started !== epoch) return;
    pending = prepared; upload.value = '';
    const result = await flow.submit(prepared);
    if (started !== epoch) return;
    if (result.status === 201) { pending = null; message('Encrypted file is active.'); await refreshFiles(section, started); }
    else message('Upload pending. Retry the same encrypted operation after provisioning finishes.');
  }));
  root.append(button('Retry pending encrypted upload', async () => {
    if (!controller || !pending) throw Error('There is no pending encrypted operation in this page.');
    const result = await controller.submit(pending);
    if (started !== epoch) return;
    if (result.status === 201) { pending = null; message('Encrypted file is active.'); await refreshFiles(section, started); }
    else message('Still pending; no successful upload has been reported.');
  }));
  root.append(node('p', 'Pending encrypted bytes stay in this page only. Reloading requires reselection/recovery; it does not mean the upload succeeded.'));
  root.append(button('Refresh file list', () => refreshFiles(section, started)), section);
  await listVaults(); await refreshFiles(section, started);
}

try {
  const identity = await api.session();
  store = await openVaultStore(); vault = new LocalVault(store, api);
  await signedIn(identity);
} catch (error) {
  if (error.status === 401) signedOut();
  else { root.replaceChildren(node('h1', 'Perdeu-se na Cloud'), node('p', 'Application unavailable. No file action was completed.')); }
}
