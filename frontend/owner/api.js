/** Same-origin cookie API with bounded reads, CSRF writes and explicit session invalidation. */
import { UUID_RE } from '../crypto/src/params.js';

const identifier = value => {
  if (typeof value !== 'string' || !UUID_RE.test(value)) throw Error('Invalid identifier.');
  return value;
};

async function readBounded(response, maximum) {
  const reader = response.body?.getReader();
  if (!reader) throw Error('Empty response.');
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > maximum) throw Error('Response exceeds its limit.');
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally { reader.releaseLock(); }
  const output = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.length; }
  return output;
}

export class OwnerApi {
  constructor(fetcher = globalThis.fetch.bind(globalThis)) {
    this.fetcher = fetcher;
    this.identity = null;
    this.generation = 0;
  }
  clear() { this.identity = null; this.generation++; }

  async request(path, { method = 'GET', body, headers = {}, binary = false } = {}) {
    if (method !== 'GET') {
      if (!this.identity) throw Error('Sign in again.');
      headers = { ...headers, 'X-CSRF-Token': this.identity.csrf_token };
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
      const response = await this.fetcher(path, { method, body, headers, credentials: 'same-origin',
        mode: 'same-origin', redirect: 'error', cache: 'no-store', signal: controller.signal });
      if (response.status === 401) { this.clear(); this.onExpired?.(); }
      if (!response.ok) {
        await response.body?.cancel();
        throw Object.assign(Error('Request failed. Retry only the same pending operation.'), { status: response.status });
      }
      if (response.status === 204) return { status: 204, body: null };
      const bytes = await readBounded(response, binary ? 10 * 1024 * 1024 + 16 : 65536);
      if (binary) return bytes;
      if (!response.headers.get('Content-Type')?.startsWith('application/json')) throw Error('Invalid response type.');
      return { status: response.status, body: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) };
    } finally { clearTimeout(timer); }
  }

  async session() {
    const { body } = await this.request('/auth/session');
    identifier(body.id);
    if (typeof body.csrf_token !== 'string' || !body.csrf_token || body.csrf_token.length > 256) throw Error('Invalid session.');
    if (this.identity?.id !== body.id) this.generation++;
    this.identity = body;
    return body;
  }
  async json(path, body) {
    const value = JSON.stringify(body);
    if (new TextEncoder().encode(value).length > 16384) throw Error('Request exceeds its limit.');
    return (await this.request(path, { method: 'POST', body: value, headers: { 'Content-Type': 'application/json' } })).body;
  }
  challenge(body) { return this.json('/auth/keys/challenge', body); }
  register(body) { return this.json('/auth/keys', body); }
  async key(id) { return (await this.request('/auth/keys/' + identifier(id))).body; }
  async list() { return (await this.request('/files')).body; }
  async metadata(id) { return (await this.request('/files/' + identifier(id))).body; }
  content(id) { return this.request('/files/' + identifier(id) + '/content', { binary: true }); }
  async status(id) { return (await this.request('/uploads/' + identifier(id))).body; }
  upload(id, form) { return this.request('/files', { method: 'POST', body: form, headers: { 'Idempotency-Key': identifier(id) } }); }
  async logout() { try { await this.request('/auth/logout', { method: 'POST' }); } finally { this.clear(); } }
}
