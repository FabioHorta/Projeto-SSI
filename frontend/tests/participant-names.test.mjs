import assert from 'node:assert/strict'
import test from 'node:test'
import * as shared from '../shared-flow.js'
import * as api from '../api/client.js'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'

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

test('name directory uses an encoded query and preserves pseudonym casing', async t => {
    const entry = { id: 'person', name: 'a+b@example.test' }
    t.mock.method(globalThis, 'fetch', async (url, options) => {
        assert.equal(url, '/auth/keys/directory?name=a%2Bb%40example.test')
        assert.equal(options.credentials, 'same-origin')
        return Response.json(entry)
    })
    assert.deepEqual(await api.keyDirectoryByName(entry.name), entry)
})

test('collective screen shows sharing names and resolves entered names before upload', async () => {
    class Element {
        children = []; attrs = {}; listeners = {}; value = ''; files = []
        constructor(tag) { this.tag = tag }
        setAttribute(key, value) { this.attrs[key] = value; if (key === 'value') this.value = value }
        append(...nodes) { this.children.push(...nodes) }
        replaceChildren(...nodes) { this.children = nodes }
        addEventListener(event, callback) { this.listeners[event] = callback }
    }
    let uploaded = false
    const directory = {
        listSharedFiles: async () => [],
        listOpenRequests: async () => [{ request_id: 'request-id', initiator_name: 'benedita',
            initiator_id: 'opaque-id', file_id: 'file', approval_count: 1, required: 3,
            state: 'PENDING', expires_at: '2026-12-01T22:00:00Z' }],
        keyDirectory: async () => ({ id: 'owner', rsa: { fingerprint: 'owner-fingerprint' } }),
        keyDirectoryByName: async name => ({ id: name, name, rsa: { fingerprint: 'fingerprint' } }),
        uploadShared: async () => { uploaded = true; return { status: 201 } }
    }
    const context = vm.createContext({
        document: { getElementById: () => new Element('main'), createElement: tag => new Element(tag) },
        createIndexedDbKeyStore: () => ({}), api: directory,
        shared: { ...shared, prepareThresholdUpload: async ({ participants, k }) => {
            assert.deepEqual(Array.from(participants, p => p.id), ['owner', 'benedita', 'anon-AbC'])
            assert.equal(k, 3)
            return { body: {} }
        } },
        fileToUploadInput: async () => ({ bytes: new Uint8Array(), filename: 'file.txt', mime: 'text/plain' })
    })
    const source = readFileSync(new URL('../main.js', import.meta.url), 'utf8')
        .replace(/^import[\s\S]*?from '[^']+'\r?$/gm, '').replace(/start\(\)\s*$/, '')
    vm.runInContext(source, context)
    vm.runInContext("session = { id: 'owner', name: 'fabio' }; statusLine = { style: {} }", context)
    const section = await vm.runInContext('collectivePanel()', context)
    const nodes = node => [node, ...node.children.flatMap(nodes)]
    const all = nodes(section)
    assert.match(all.find(n => n.attrs['data-testid'] === 'sharing-name').textContent, /fabio$/)
    assert.ok(all.some(n => n.textContent?.includes('by benedita for file')))
    all.find(n => n.attrs['aria-label'] === 'Participant names').value = 'benedita\nanon-AbC'
    all.find(n => n.attrs['aria-label'] === 'Threshold k').value = '3'
    all.find(n => n.attrs['aria-label'] === 'File to share collectively').files = [{}]
    await all.find(n => n.textContent === 'Encrypt and share with threshold').listeners.click()
    assert.equal(uploaded, true)
    assert.match(vm.runInContext('statusLine.textContent', context), /Shared 3-of-3/)
})
