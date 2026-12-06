import assert from 'node:assert/strict'
import test from 'node:test'
import * as shared from '../shared-flow.js'
import * as api from '../api/client.js'
import { uiHarness, nodes } from './fixtures/ui-harness.mjs'

test('sharing resolves names and pseudonyms and includes each account once', async () => {
    const calls = []
    const owner = { id: 'owner', name: 'alice' }
    const bob = { id: 'bob-id', name: 'bob' }
    const anon = { id: 'anon-id', pseudonym: 'anon-AbC' }
    const directory = {
        keyDirectory: async id => { assert.equal(id, 'owner'); return owner },
        keyDirectoryByName: async name => {
            calls.push(name)
            return { alice: owner, bob, BOB: bob, 'anon-AbC': anon }[name]
        }
    }
    const result = await shared.resolveParticipants('owner', ' bob\nBOB\n anon-AbC \n alice\n', directory)
    assert.deepEqual(result, [owner, bob, anon])
    assert.deepEqual(calls, ['bob', 'BOB', 'anon-AbC', 'alice'])
})

test('unknown participants abort sharing', async () => {
    await assert.rejects(() => shared.resolveParticipants('owner', 'missing', {
        keyDirectory: async () => ({ id: 'owner' }),
        keyDirectoryByName: async () => { throw new Error('Unknown account.') }
    }), /Unknown account/)
})

test('sharing UI blocks encryption and upload before independently verifying a contact', async () => {
    let prepared = false, uploaded = false
    const { run } = uiHarness({
        api: { ApiError: api.ApiError, listSharedFiles: async () => [], uploadShared: async () => { uploaded = true } },
        shared: { resolveParticipants: async () => [{ id: 'owner' }, { id: 'unverified' }],
            prepareDirectUpload: async () => { prepared = true; return { body: {} } } },
        verifyContactForUse: async entry => {
            if (entry.id === 'unverified') throw new Error('Contact is not independently verified.')
            return entry
        }
    })
    run("session = { id: 'owner', name: 'owner' }; statusLine = { style: {} }")
    const section = await run("sharedFilesPanel('direct')")
    const all = nodes(section)
    all.find(n => n.attrs['aria-label'] === 'File to share directly').files = [{}]
    await all.find(n => n.textContent === 'Encrypt and share directly').listeners.click()
    assert.equal(prepared, false)
    assert.equal(uploaded, false)
    assert.match(run('statusLine.textContent'), /not independently verified/)
})

test('name directory uses an encoded query and preserves pseudonym casing', async t => {
    const savedStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
    const pins = new Map()
    Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: {
        getItem: key => pins.get(key) ?? null, setItem: (key, value) => pins.set(key, value)
    } })
    t.after(() => {
        if (savedStorage) Object.defineProperty(globalThis, 'localStorage', savedStorage)
        else delete globalThis.localStorage
    })
    const entry = { id: 'person', name: 'a+b@example.test',
        rsa: { public_jwk: { kty: 'RSA', n: 'synthetic-modulus', e: 'AQAB' } },
        signing: { public_jwk: { kty: 'EC', crv: 'P-256', x: 'synthetic-x', y: 'synthetic-y' } } }
    t.mock.method(globalThis, 'fetch', async (url, options) => {
        assert.equal(url, '/auth/keys/directory?name=a%2Bb%40example.test')
        assert.equal(options.credentials, 'same-origin')
        return Response.json(entry)
    })
    assert.deepEqual(await api.keyDirectoryByName(entry.name), entry)
})

for (const mode of ['threshold', 'direct']) {
test(`${mode} screen resolves names and keeps the two sharing workflows separate`, async () => {
    let uploaded = false
    const directory = {
        ApiError: api.ApiError,
        listSharedFiles: async () => [{ sharing_mode: 'direct', file_id: 'direct-file' },
            { sharing_mode: 'threshold', file_id: 'collective-file', threshold_k: 3, total_n: 3, share_index: 1 }],
        listOpenRequests: async () => [{ request_id: 'request-id', initiator_name: 'benedita',
            initiator_id: 'opaque-id', file_id: 'file', approval_count: 1, required: 3,
            state: 'PENDING', expires_at: '2026-12-01T22:00:00Z' }],
        keyDirectory: async () => ({ id: 'owner', rsa: { fingerprint: 'owner-fingerprint' } }),
        keyDirectoryByName: async name => ({ id: name, name, rsa: { fingerprint: 'fingerprint' } }),
        uploadShared: async () => { uploaded = true; return { status: 201 } }
    }
    const prepare = async ({ participants, k }) => {
        assert.deepEqual(Array.from(participants, p => p.id), ['owner', 'benedita', 'anon-AbC'])
        if (mode === 'threshold') assert.equal(k, 3)
        return { body: {} }
    }
    const { run } = uiHarness({
        api: directory,
        shared: { ...shared, prepareThresholdUpload: prepare, prepareDirectUpload: prepare },
        fileToUploadInput: async () => ({ bytes: new Uint8Array(), filename: 'file.txt', mime: 'text/plain' })
    })
    run("session = { id: 'owner', name: 'fabio' }; statusLine = { style: {} }")
    const section = await run(`sharedFilesPanel('${mode}')`)
    const all = nodes(section)
    assert.match(all.find(n => n.attrs['data-testid'] === (mode === 'direct' ? 'direct-sharing-name' : 'sharing-name')).textContent, /fabio$/)
    assert.equal(all.some(n => n.textContent?.includes('by benedita for file')), mode === 'threshold')
    assert.equal(all.some(n => n.textContent === 'Request opening'), mode === 'threshold')
    assert.equal(all.some(n => n.textContent === 'Open direct file'), mode === 'direct')
    all.find(n => n.attrs['aria-label'] === (mode === 'direct' ? 'Direct recipient names' : 'Participant names')).value = 'benedita\nanon-AbC'
    if (mode === 'threshold') all.find(n => n.attrs['aria-label'] === 'Threshold k').value = '3'
    else assert.equal(all.some(n => n.attrs['aria-label'] === 'Threshold k'), false)
    all.find(n => n.attrs['aria-label'] === (mode === 'direct' ? 'File to share directly' : 'File to share collectively')).files = [{}]
    await all.find(n => n.textContent === (mode === 'direct' ? 'Encrypt and share directly' : 'Encrypt and share with threshold')).listeners.click()
    assert.equal(uploaded, true)
    assert.match(run('statusLine.textContent'), mode === 'direct' ? /Shared directly/ : /Shared 3-of-3/)
})
}
