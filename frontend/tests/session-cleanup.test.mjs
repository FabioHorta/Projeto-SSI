import assert from 'node:assert/strict'
import test from 'node:test'
import * as api from '../api/client.js'
import { uiHarness, nodes } from './fixtures/ui-harness.mjs'

test('session expiry locks the vault and drops ephemeral request keys before returning to login', () => {
    let locks = 0
    const { run } = uiHarness({ locked: () => { locks++ }, error: new api.ApiError(401) })
    run("session = { id: 'old' }; vault = { lock: locked }; myRequests.set('request', { ephemeralPrivateKey: {} })")
    assert.match(run('describe(error)'), /Session expired/)
    assert.equal(locks, 1)
    assert.equal(run('vault'), null)
    assert.equal(run('session'), null)
    assert.equal(run('myRequests.size'), 0)
})

test('switching accounts never reuses the previous account vault or open requests', async () => {
    let locks = 0
    const { run } = uiHarness({ locked: () => { locks++ },
        api: { ...api, getSession: async () => ({ id: 'new', name: 'New user' }) }, hasKeyVault: async () => false })
    run("session = { id: 'old' }; vault = { ownerId: 'old', lock: locked }; myRequests.set('request', {})")
    await run('start()')
    assert.equal(locks, 1)
    assert.equal(run('session.id'), 'new')
    assert.equal(run('vault'), null)
    assert.equal(run('myRequests.size'), 0)
})

test('logout drops key references even if the server is unreachable', async () => {
    let locks = 0
    const { run, root } = uiHarness({ locked: () => { locks++ }, localStorage: { getItem: () => null },
        api: { ...api, logout: async () => { throw new Error('Offline') } }, hasKeyVault: async () => false })
    run("session = { id: 'old' }; myRequests.set('request', {})")
    await run('mainScreen()')
    run('vault = { lock: locked }')
    await nodes(root).find(node => node.textContent === 'Log out').listeners.click()
    assert.equal(locks, 1)
    assert.equal(run('session'), null)
    assert.equal(run('myRequests.size'), 0)
})
