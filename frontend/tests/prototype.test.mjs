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
    File,
  });
  vm.runInContext(readFileSync(new URL('../app.js', import.meta.url), 'utf8'), context);
  const nodes = element => [element, ...element.children.flatMap(nodes)];
  return { root, context, alerts, nodes: () => nodes(root) };
}

const ssoButton = app => app.nodes().find(node => node.className === 'button_sso');
const anonymousButton = app => app.nodes().find(node => node.tag === 'button' && node.className === 'button'
  && node.textContent === 'Log in');

test('empty mock SSO identifier does not enter the file screen', () => {
  const app = start();
  ssoButton(app).click();
  assert.equal(app.alerts.length, 1);
  assert.equal(vm.runInContext('session.userId', app.context), null);
  assert.equal(app.nodes().some(node => node.type === 'file'), false);
});

test('untrusted uploaded filename stays literal text in the prototype', () => {
  const app = start();
  anonymousButton(app).click();
  const filename = '<img src=x onerror="globalThis.executed=true">';
  const input = app.nodes().find(node => node.type === 'file');
  input.files = [{ name: filename, size: 10 }];
  input.listeners.change();
  assert.equal(app.nodes().filter(node => node.className === 'label' && node.textContent === filename).length, 1);
  assert.equal(vm.runInContext('globalThis.executed', app.context), undefined);
});

test('mock logout clears local identity and returns to the login screen', () => {
  const app = start();
  anonymousButton(app).click();
  app.nodes().find(node => node.textContent === 'Log out').click();
  assert.equal(vm.runInContext('session.userId', app.context), null);
  assert.equal(vm.runInContext('session.mode', app.context), null);
  assert.equal(app.nodes().some(node => node.type === 'file'), false);
});
