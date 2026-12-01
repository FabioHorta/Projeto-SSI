import assert from 'node:assert/strict'
import test from 'node:test'
import { uploadUntilActive } from '../api/upload.js'

test('upload activation returns only after pending becomes active', async () => {
    let submissions = 0, waits = 0
    const active = { status: 201 }
    const result = await uploadUntilActive(async () => ++submissions < 3 ? { status: 202 } : active,
        { wait: async () => { waits++ } })
    assert.equal(result, active)
    assert.equal(submissions, 3)
    assert.equal(waits, 2)
})

test('an already-active idempotent shared upload returns HTTP 200 without retrying', async () => {
    let submissions = 0
    const active = { status: 200, body: { status: 'ACTIVE' } }
    const result = await uploadUntilActive(async () => { submissions++; return active })
    assert.equal(result, active)
    assert.equal(submissions, 1)
})

test('exhausted pending uploads fail instead of reporting success', async () => {
    let submissions = 0
    await assert.rejects(() => uploadUntilActive(async () => { submissions++; return { status: 202 } },
        { wait: async () => {} }), /still pending/)
    assert.equal(submissions, 15)
})

test('unexpected success statuses and failed submissions are not retried', async () => {
    await assert.rejects(() => uploadUntilActive(async () => ({ status: 204 })), /Unexpected upload status/)
    let calls = 0
    await assert.rejects(() => uploadUntilActive(async () => { calls++; throw new Error('Rejected') }), /Rejected/)
    assert.equal(calls, 1)
})
