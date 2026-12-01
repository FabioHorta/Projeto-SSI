import assert from 'node:assert/strict'
import test from 'node:test'
import * as api from '../api/client.js'
import { uiHarness, nodes } from './fixtures/ui-harness.mjs'

for (const role of ['USER', 'ADMIN', 'AUDITOR']) {
    test(`audit visibility for ${role} does not require file keys`, async () => {
        let reads = 0
        const { run, root } = uiHarness({ api: { ...api, listAuditEvents: async () => {
            reads++; return { events: [], next_before_id: null }
        } }, hasKeyVault: async () => false })
        run(`session = { id: 'account', role: '${role}' }`)
        await run('mainScreen()')
        assert.equal(nodes(root).some(n => n.textContent === 'Audit events'), role !== 'USER')
        assert.equal(reads, role === 'USER' ? 0 : 1)
    })
}

test('audit renders hostile labels as text and paginates without mixing refreshed pages', async () => {
    const calls = []
    const hostile = '<img src=x onerror=alert(1)>'
    const event = id => ({ id, timestamp: '2026-12-01T10:00:00Z', actor: hostile,
        action: 'file.read', resource_type: 'file', resource_id: 'file-id', outcome: 'SUCCESS' })
    const { run } = uiHarness({ api: { ...api, listAuditEvents: async before => {
        calls.push(before)
        return before ? { events: [event(1)], next_before_id: null }
            : { events: [event(3)], next_before_id: 3 }
    } } })
    const panel = await run('auditPanel()')
    const labels = () => nodes(panel).filter(n => n.attrs['data-testid'] === 'audit-event')
    assert.match(labels()[0].textContent, /<img src=x onerror=alert\(1\)>/)
    await nodes(panel).find(n => n.textContent === 'Older events').listeners.click()
    assert.equal(labels().length, 2)
    assert.deepEqual(calls, [undefined, 3])
    await nodes(panel).find(n => n.textContent === 'Refresh audit').listeners.click()
    assert.equal(labels().length, 1)
})

test('audit client encodes a cursor and keeps session cookies', async t => {
    t.mock.method(globalThis, 'fetch', async (url, options) => {
        assert.equal(url, '/audit/events?limit=50&before_id=3')
        assert.equal(options.credentials, 'same-origin')
        return Response.json({ events: [], next_before_id: null })
    })
    assert.deepEqual(await api.listAuditEvents(3), { events: [], next_before_id: null })
})

test('audit load failures remain visible and refresh can recover', async () => {
    let fail = true
    const { run } = uiHarness({ api: { ...api, listAuditEvents: async () => {
        if (fail) throw new api.ApiError(503, 'UNAVAILABLE', 'Audit unavailable')
        return { events: [], next_before_id: null }
    } } })
    const panel = await run('auditPanel()')
    assert.ok(nodes(panel).some(n => n.textContent?.includes('Audit unavailable')))
    fail = false
    await nodes(panel).find(n => n.textContent === 'Refresh audit').listeners.click()
    assert.ok(nodes(panel).some(n => n.textContent === 'No audit events.'))
    assert.equal(nodes(panel).find(n => n.textContent === 'Older events').hidden, true)
})
