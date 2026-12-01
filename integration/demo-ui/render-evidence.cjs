/** Render existing captured evidence to report PNGs; never execute tests or change source logs. */
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const assert = require('node:assert/strict')
const { chromium } = require(path.join(process.cwd(), '.tools/browser-tests/node_modules/playwright'))

const directory = path.resolve(process.argv[2] || 'docs/deliverables/04-validation-plan/evidence/2026-12-01-complete-demo')
const escape = text => String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
function source(filename) {
    const raw = fs.readFileSync(path.join(directory, filename))
    return { filename, text: raw.toString('utf8').replace(/\r\n/g, '\n'), hash: crypto.createHash('sha256').update(raw).digest('hex') }
}
function fromMarker(text, marker, last = false) {
    const index = last ? text.lastIndexOf(marker) : text.indexOf(marker)
    assert.ok(index >= 0, `Captured section missing: ${marker}`)
    return text.slice(index).trim()
}
function plans() {
    const controls = source('controls-results.json')
    const cases = JSON.parse(controls.text)
    assert.ok(Array.isArray(cases) && cases.length > 0)
    const controlsText = cases.flatMap(item => {
        assert.equal(typeof item.passed, 'boolean')
        return [`[passed=${item.passed}] ${item.name}`, `  detail: ${JSON.stringify(item.detail)}`]
    }).join('\n')
    const chain = source('86-live-audit-chain.txt')
    const finalChain = fromMarker(chain.text, 'FINAL RECHECK AFTER ENVELOPE AND WORM SCENARIOS COMPLETED')
    const chainLines = finalChain.split('\n').filter(line => !line.startsWith('COMMAND (from backend):'))
    const tamper = source('84-audit-tamper-disposable.txt')
    const kms = source('85-kms-envelopes-worm.txt')
    const kmsText = fromMarker(kms.text, 'COMMAND: .venv/Scripts/python.exe infra/file-demo.py scenario envelopes', true)
    const attacks = source('87-adversarial-crypto.txt')
    const divider = attacks.text.indexOf('COMMAND: npm.cmd test --prefix frontend')
    assert.ok(divider > 0)
    const fullSummary = attacks.text.slice(divider).split('\n').filter(line => /(?:tests |pass |fail |skipped |FULL_FRONTEND_EXIT_CODE:)/.test(line) && !line.includes('✔'))
    return [
        { name: '61-audit-controls.png', source: controls, text: controlsText,
            note: `Captured JSON fields: ${cases.length} checks. Values come directly from the saved results.` },
        { name: '70-audit-chain.png', source: chain, text: chainLines.join('\n'),
            note: 'Final recorded recheck after the envelope and WORM scenarios; full command remains in the source log.' },
        { name: '71-audit-tampering-detected.png', source: tamper, text: tamper.text.trim(),
            note: 'Expected detection: verifier FAIL lines below concern intentionally modified or deleted audit records.' },
        { name: '72-kms-worm.png', source: kms, text: kmsText,
            note: 'Final authorized retry excerpt. The original source also preserves the earlier sandbox failure.' },
        { name: '73-bitflips-oldkeys-attacks.png', source: attacks,
            text: attacks.text.slice(0, divider).trim() + '\n\nFull frontend suite summary from the same source:\n' + fullSummary.join('\n'),
            note: 'Adversarial failures are expected rejection checks. Older authorized keys still open their matching original files.' }
    ]
}
async function render(browser, plan) {
    const lines = plan.text.split('\n')
    assert.ok(lines.length <= 45, `Excerpt too long (${lines.length} lines): ${plan.name}`)
    const page = await browser.newPage({ viewport: { width: 1440, height: 200 }, deviceScaleFactor: 1 })
    const marked = lines.map(line => {
        const style = /^(?:FAIL:|TAMPER DETECTION ASSERTION:)/.test(line) ? 'detection' :
            /(?:^OK:|ASSERTION: PASS|EXIT_CODE: 0|EXIT CODE: 0|passed=true)/.test(line) ? 'success' : ''
        return `<span class="${style}">${escape(line) || ' '}</span>`
    }).join('\n')
    await page.setContent(`<!doctype html><html><head><meta charset="utf-8"><style>
      * { box-sizing: border-box } body { margin: 0; background: #0c171c; color: #e2edf0; }
      header { padding: 22px 30px 18px; background: #15303a; border-bottom: 2px solid #47717d; }
      h1 { margin: 0 0 10px; font: 600 21px Arial, sans-serif; }
      p { margin: 0; font: 16px/1.5 Arial, sans-serif; color: #c8dce2; }
      pre { margin: 0; padding: 22px 30px; white-space: pre-wrap; overflow-wrap: anywhere;
        font: 15px/1.55 Consolas, monospace; }
      .success { color: #9ce8bf } .detection { color: #ffd28b; font-weight: bold; }
      footer { padding: 14px 30px; border-top: 1px solid #34515b; color: #b6cbd2; font: 13px/1.5 Consolas, monospace; }
      </style></head><body><header><h1>Captured test output / excerpt — ${escape(plan.source.filename)}</h1>
      <p>${escape(plan.note)}</p></header><pre>${marked}</pre>
      <footer>Source: ${escape(plan.source.filename)} · SHA-256: ${plan.source.hash}<br>Original file preserved alongside this image; this renderer did not run tests.</footer></body></html>`)
    await page.screenshot({ path: path.join(directory, plan.name), fullPage: true })
    console.log(`Rendered ${plan.name}: ${lines.length} excerpt lines from ${plan.source.filename}`)
    await page.close()
}
;(async () => {
    const selected = plans()
    const browser = await chromium.launch({ headless: true })
    try { for (const plan of selected) await render(browser, plan) }
    finally { await browser.close() }
})().catch(error => { console.error(error.message); process.exitCode = 1 })
