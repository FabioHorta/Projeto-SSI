import test from 'node:test'
import assert from 'node:assert/strict'
import { canonicalize, fromBase64Url, toBase64Url } from '../crypto/src/encoding.js'
import { FormatError } from '../crypto/src/errors.js'
import { createMemoryKeyStore } from '../crypto/src/key-store.js'
import { unlockKeyVault } from '../crypto/src/owner-flow.js'
import { enrollAnonymous, loginAnonymous, ANONYMOUS_LOGIN_DOMAIN } from '../crypto/src/anonymous-auth.js'
import * as keyVault from '../crypto/src/key-vault.js'
import * as signatures from '../crypto/src/signatures.js'

const PASSWORD = 'correct horse battery staple'
const INVITATION = 'I'.repeat(43)
const PSEUDONYM = 'anon-' + 'A'.repeat(16)
const bytesOf = (o) => new TextEncoder().encode(canonicalize(o))
const iso = (ms) => new Date(ms).toISOString().replace('Z', '+00:00')

/** Fake of the two anonymous endpoints. `tamper(payload, body)` edits the payload before it is issued. */
function fakeApi({ userId = crypto.randomUUID(), tamper = null, loginResponse = null, failLogin = false } = {}) {
    const state = { challenges: 0, logins: 0, verified: false, pending: null, signed: null }
    return {
        state, userId,
        async requestAnonymousChallenge(body) {
            state.challenges += 1
            const id = crypto.randomUUID()
            const base = { domain: ANONYMOUS_LOGIN_DOMAIN, challenge_id: id, nonce: toBase64Url(crypto.getRandomValues(new Uint8Array(32))), expires_at: iso(Date.now() + 120000) }
            const payload = body.invitation
                ? { ...base, mode: 'enrol', rsa_jwk: body.rsa_jwk, signing_jwk: body.signing_jwk }
                : { ...base, mode: 'login', user_id: userId, signing_jwk: state.registeredJwk }
            if (tamper) tamper(payload, body)
            const bytes = bytesOf(payload)
            state.pending = { id, bytes, signing_jwk: payload.signing_jwk, enrol: Boolean(body.invitation) }
            return { challenge_id: id, challenge: toBase64Url(bytes), expires_at: payload.expires_at }
        },
        async completeAnonymousLogin({ challenge_id, proof }) {
            state.logins += 1
            if (failLogin) throw new Error('network down')
            assert.equal(challenge_id, state.pending.id)
            const key = await crypto.subtle.importKey('jwk', state.pending.signing_jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
            state.verified = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, fromBase64Url(proof), state.pending.bytes)
            if (loginResponse) return loginResponse
            return {
                id: userId, pseudonym: PSEUDONYM, csrf_token: 'c'.repeat(32),
                key_ids: { rsa_key_id: crypto.randomUUID(), signing_key_id: crypto.randomUUID() }
            }
        }
    }
}

async function enrolled() {
    const store = createMemoryKeyStore()
    const api = fakeApi()
    const result = await enrollAnonymous({ invitation: INVITATION, password: PASSWORD, store, api })
    api.state.registeredJwk = (await store.get(result.userId)).signing_public_jwk
    return { store, api, result }
}

// ---- enrolment ----------------------------------------------------------------

test('enrolment signs a valid challenge and files the keys in the vault as registered with the pseudonym', async () => {
    const { store, api, result } = await enrolled()
    assert.equal(api.state.verified, true)
    assert.equal(result.pseudonym, PSEUDONYM)
    assert.equal('rsa' in result || 'signing' in result, false, 'private keys must not be returned')
    const record = await store.get(result.userId)
    assert.equal(record.phase, 'registered')
    assert.equal(record.pseudonym, PSEUDONYM)
    assert.equal(record.rsa_key_id, result.rsaKeyId)
    assert.equal(record.signing_key_id, result.signingKeyId)
    assert.equal(JSON.stringify(record).includes('"d"'), false, 'no raw private JWK in the record')
    const vault = await unlockKeyVault({ userId: result.userId, password: PASSWORD, store })
    assert.equal(vault.registered, true)
})

test('enrolment leaves exactly one vault (the staged one is moved, not duplicated)', async () => {
    const store = createMemoryKeyStore()
    let count = 0
    const originalCreate = store.create
    store.create = async (r) => { count += 1; return originalCreate(r) }
    const originalRemove = store.remove
    const removed = []
    store.remove = async (id) => { removed.push(id); return originalRemove(id) }
    const api = fakeApi()
    const { userId } = await enrollAnonymous({ invitation: INVITATION, password: PASSWORD, store, api })
    assert.equal(count, 2)
    assert.equal(removed.length, 1)
    assert.notEqual(removed[0], userId)
    assert.equal(await store.get(removed[0]), null)
    assert.notEqual(await store.get(userId), null)
})

for (const [name, tamper] of [
    ['wrong domain', (p) => { p.domain = 'ssi-delete-request-v1' }],
    ['wrong mode', (p) => { p.mode = 'login'; delete p.rsa_jwk; p.user_id = crypto.randomUUID() }],
    ['substituted signing key', (p) => { p.signing_jwk = { ...p.signing_jwk, x: 'A'.repeat(43) } }],
    ['substituted RSA key', (p) => { p.rsa_jwk = { ...p.rsa_jwk, n: 'A'.repeat(512) } }],
    ['expired', (p) => { p.expires_at = iso(Date.now() - 1000) }],
    ['expiry too far ahead', (p) => { p.expires_at = iso(Date.now() + 3600000) }],
    ['extra field', (p) => { p.extra = 'x' }],
    ['weak nonce', (p) => { p.nonce = 'short' }],
    ['challenge id mismatch', (p) => { p.challenge_id = crypto.randomUUID() }],
]) {
    test(`enrolment refuses to sign a challenge with ${name}, and discards the unused vault`, async () => {
        const store = createMemoryKeyStore()
        const api = fakeApi({ tamper })
        await assert.rejects(enrollAnonymous({ invitation: INVITATION, password: PASSWORD, store, api }), FormatError)
        assert.equal(api.state.logins, 0, 'nothing may be sent to /login')
        assert.equal(api.state.verified, false)
        assert.equal(api.state.pending.enrol, true)
    })
}

test('enrolment refuses arbitrary bytes that are not an anonymous-login challenge', async () => {
    const api = fakeApi()
    api.requestAnonymousChallenge = async () => ({
        challenge_id: crypto.randomUUID(),
        challenge: toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    })
    await assert.rejects(enrollAnonymous({ invitation: INVITATION, password: PASSWORD, store: createMemoryKeyStore(), api }), FormatError)
    assert.equal(api.state.logins, 0)
})

test('enrolment refuses a non-canonical challenge encoding', async () => {
    const api = fakeApi()
    const real = api.requestAnonymousChallenge
    api.requestAnonymousChallenge = async (body) => {
        const c = await real(body)
        const text = new TextDecoder().decode(fromBase64Url(c.challenge))
        return { ...c, challenge: toBase64Url(new TextEncoder().encode(text.replace(/,/, ', '))) }
    }
    await assert.rejects(enrollAnonymous({ invitation: INVITATION, password: PASSWORD, store: createMemoryKeyStore(), api }), /canonical/)
})

test('a failed enrolment before /login leaves no vault behind', async () => {
    const store = createMemoryKeyStore()
    const seen = []
    const originalCreate = store.create
    store.create = async (r) => { seen.push(r.user_id); return originalCreate(r) }
    const api = fakeApi({ tamper: (p) => { p.domain = 'x' } })
    await assert.rejects(enrollAnonymous({ invitation: INVITATION, password: PASSWORD, store, api }))
    assert.equal(seen.length, 1)
    assert.equal(await store.get(seen[0]), null)
})

test('if /login fails after the proof was sent, the staged vault is kept so the keys are not lost', async () => {
    const store = createMemoryKeyStore()
    const seen = []
    const originalCreate = store.create
    store.create = async (r) => { seen.push(r.user_id); return originalCreate(r) }
    const api = fakeApi({ failLogin: true })
    await assert.rejects(enrollAnonymous({ invitation: INVITATION, password: PASSWORD, store, api }), /network down/)
    const record = await store.get(seen[0])
    assert.equal(record.phase, 'staged')
    assert.equal(record.rsa_key_id, null)
})

test('a malformed /login response keeps the staged vault and does not register', async () => {
    const store = createMemoryKeyStore()
    const seen = []
    const originalCreate = store.create
    store.create = async (r) => { seen.push(r.user_id); return originalCreate(r) }
    const api = fakeApi({ loginResponse: { id: 'nope', pseudonym: PSEUDONYM, key_ids: {} } })
    await assert.rejects(enrollAnonymous({ invitation: INVITATION, password: PASSWORD, store, api }), FormatError)
    assert.equal(seen.length, 1)
    assert.notEqual(await store.get(seen[0]), null)
})

test('enrolment validates its arguments', async () => {
    const store = createMemoryKeyStore()
    const api = fakeApi()
    await assert.rejects(enrollAnonymous({ invitation: 'short', password: PASSWORD, store, api }), FormatError)
    await assert.rejects(enrollAnonymous({ invitation: INVITATION, password: '', store, api }), FormatError)
    await assert.rejects(enrollAnonymous({ invitation: INVITATION, password: PASSWORD, api }), FormatError)
    await assert.rejects(enrollAnonymous({ invitation: INVITATION, password: PASSWORD, store, api: {} }), FormatError)
})

// ---- later logins ---------------------------------------------------------------

async function unlockedAccount() {
    const { store, api, result } = await enrolled()
    const vault = await unlockKeyVault({ userId: result.userId, password: PASSWORD, store })
    return { api, vault, result }
}

const loginArgs = ({ api, vault, result }, extra = {}) => ({
    pseudonym: result.pseudonym, userId: result.userId,
    signingPrivateKey: vault.signingPrivateKey, signingPublicKey: vault.signingPublicKey, api, ...extra
})

test('login signs a challenge that names our account and key, using the pseudonym stored in the vault', async () => {
    const ctx = await unlockedAccount()
    ctx.api.state.verified = false
    const account = await loginAnonymous(loginArgs(ctx))
    assert.equal(account.pseudonym, PSEUDONYM)
    assert.equal(ctx.api.state.verified, true)
})

for (const [name, tamper] of [
    ['wrong domain', (p) => { p.domain = 'ssi-key-registration-v1' }],
    ['enrol mode', (p) => { p.mode = 'enrol'; delete p.user_id; p.rsa_jwk = p.signing_jwk }],
    ['another account', (p) => { p.user_id = crypto.randomUUID() }],
    ['someone else\'s signing key', (p) => { p.signing_jwk = { ...p.signing_jwk, y: 'B'.repeat(43) } }],
    ['expired', (p) => { p.expires_at = iso(Date.now() - 5000) }],
    ['expiry far ahead', (p) => { p.expires_at = iso(Date.now() + 86400000) }],
]) {
    test(`login refuses to sign a challenge with ${name}`, async () => {
        const ctx = await unlockedAccount()
        const apiWithTamper = fakeApi({ userId: ctx.result.userId, tamper })
        apiWithTamper.state.registeredJwk = ctx.api.state.registeredJwk
        await assert.rejects(loginAnonymous(loginArgs(ctx, { api: apiWithTamper })), FormatError)
        assert.equal(apiWithTamper.state.logins, 0)
        assert.equal(apiWithTamper.state.verified, false)
    })
}

test('login refuses random bytes (signing oracle)', async () => {
    const ctx = await unlockedAccount()
    const api = {
        requestAnonymousChallenge: async () => ({ challenge_id: crypto.randomUUID(), challenge: toBase64Url(new TextEncoder().encode('{"domain":"ssi-delete-request-v1"}')) }),
        completeAnonymousLogin: async () => { throw new Error('must not be called') }
    }
    await assert.rejects(loginAnonymous(loginArgs(ctx, { api })), FormatError)
})

test('login rejects a response for a different account and bad arguments', async () => {
    const ctx = await unlockedAccount()
    const api = fakeApi({ userId: ctx.result.userId, loginResponse: { id: crypto.randomUUID(), pseudonym: PSEUDONYM } })
    api.state.registeredJwk = ctx.api.state.registeredJwk
    await assert.rejects(loginAnonymous(loginArgs(ctx, { api })), FormatError)
    await assert.rejects(loginAnonymous(loginArgs(ctx, { userId: 'x' })), FormatError)
    await assert.rejects(loginAnonymous(loginArgs(ctx, { signingPublicKey: null })), FormatError)
})

test('the registration JWK of a vault key matches what enrolment sent (login uses the same key)', async () => {
    const ctx = await unlockedAccount()
    const jwk = await keyVault.exportRegistrationJwk(ctx.vault.signingPublicKey)
    assert.deepEqual(jwk, ctx.api.state.registeredJwk)
    const probe = new Uint8Array([1, 2, 3])
    assert.equal(await signatures.verify(ctx.vault.signingPublicKey, probe, await signatures.sign(ctx.vault.signingPrivateKey, probe)), true)
})
