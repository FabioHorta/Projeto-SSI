import { readFileSync } from 'node:fs'
import vm from 'node:vm'
import * as api from '../../api/client.js'
import { uploadUntilActive } from '../../api/upload.js'

export class Element {
    children = []; attrs = {}; listeners = {}; value = ''; files = []; style = {}
    constructor(tag) { this.tag = tag }
    setAttribute(key, value) { this.attrs[key] = value; if (key === 'value') this.value = value }
    append(...nodes) { this.children.push(...nodes) }
    replaceChildren(...nodes) { this.children = nodes }
    addEventListener(event, callback) { this.listeners[event] = callback }
}

export const nodes = node => [node, ...node.children.filter(child => child instanceof Element).flatMap(nodes)]

export function uiHarness(overrides = {}) {
    const root = new Element('main')
    const context = vm.createContext({
        document: { getElementById: () => root, createElement: tag => new Element(tag) },
        createIndexedDbKeyStore: () => ({}), api, uploadUntilActive, setTimeout: () => {},
        verifyContactForUse: async entry => entry,
        ...overrides
    })
    const source = readFileSync(new URL('../../main.js', import.meta.url), 'utf8')
        .replace(/^import[\s\S]*?from '[^']+'\r?$/gm, '').replace(/start\(\)\s*$/, '')
    vm.runInContext(source, context)
    return { root, run: source => vm.runInContext(source, context) }
}
