/** Check prototype safety boundaries; these tests do not validate real authentication or storage. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.listeners = {};
    this.value = '';
    this.files = [];
  }
  set innerHTML(value) {
    assert.equal(value, '', 'Prototype must not interpret dynamic HTML.');
    this.children = [];
  }
  appendChild(child) { this.children.push(child); }
  addEventListener(event, action) { this.listeners[event] = action; }
  click() { this.listeners.click(); }
}

function start() {
  const root = new Element('main');
  const alerts = [];
  const context = vm.createContext({
    document: { getElementById: () => root, createElement: tag => new Element(tag) },
    alert: message => alerts.push(message),
    crypto: { randomUUID: () => 'synthetic-pseudonym' },
    console: { log() {} },
  });
  vm.runInContext(readFileSync(new URL('../app.js', import.meta.url), 'utf8'), context);
  const nodes = element => [element, ...element.children.flatMap(nodes)];
  return { root, context, alerts, nodes: () => nodes(root) };
}

test('empty mock SSO identifier does not enter the file screen', () => {
  const app = start();
  app.nodes().find(node => node.textContent === 'SSO connection').click();
  assert.equal(app.alerts.length, 1);
  assert.equal(vm.runInContext('session.userId', app.context), null);
  assert.equal(app.nodes().some(node => node.type === 'file'), false);
});

test('untrusted uploaded filename stays literal text in the prototype', () => {
  const app = start();
  app.nodes().find(node => node.textContent === 'Anonymous connection').click();
  const filename = '<img src=x onerror="globalThis.executed=true">';
  app.nodes().find(node => node.type === 'file').files = [{ name: filename }];
  app.nodes().find(node => node.textContent === 'upload').click();
  assert.equal(app.nodes().filter(node => node.tag === 'h4' && node.textContent === filename).length, 1);
  assert.equal(vm.runInContext('globalThis.executed', app.context), undefined);
});

test('mock logout clears local identity and returns to the login screen', () => {
  const app = start();
  app.nodes().find(node => node.textContent === 'Anonymous connection').click();
  app.nodes().find(node => node.textContent === 'log out').click();
  assert.equal(vm.runInContext('session.userId', app.context), null);
  assert.equal(vm.runInContext('session.mode', app.context), null);
  assert.equal(app.nodes().some(node => node.type === 'file'), false);
});
