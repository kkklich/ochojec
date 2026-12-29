import assert from 'node:assert/strict';
import {createCipheriv, createHash, pbkdf2Sync, randomBytes, webcrypto} from 'node:crypto';
import {readFileSync, readdirSync} from 'node:fs';
import {test} from 'node:test';
import {runInNewContext} from 'node:vm';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const code = html.match(/<script>([\s\S]+?)<\/script>/)[1];
const payload = html.match(/id="payload">([^<]+)</)[1];
const folder = new URL('../dane/', import.meta.url);
const names = readdirSync(folder).filter(name => name.endsWith('.js'));

// Dane testowe mają własne poświadczenia i nie otwierają właściwej mapy.
const salt = Buffer.from('Po65Tnx/8K1KYGwWQF9RsA==', 'base64');
const login = 'użytkownik testowy', password = randomBytes(24).toString('base64');
const key = pbkdf2Sync(JSON.stringify([login, password]), salt, 600000, 32, 'sha256');
function encrypt(name, text) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(name));
  return Buffer.concat([iv, cipher.update(text), cipher.final(), cipher.getAuthTag()]).toString('base64');
}
const testMap = encrypt('map', JSON.stringify({html: '<body><script></script></body>', pdf: 'YQ==', network: 'e30='}));
const tile = 'document.currentScript.tile="' + encrypt('b00', 'test image') + '";';

test('CSP odpowiada skryptowi, a formularz nie może przesłać danych', () => {
  const hash = 'sha256-' + createHash('sha256').update(code).digest('base64');
  assert.ok(html.includes("script-src '" + hash + "' blob:;"), 'Oczekiwany skrót CSP ' + hash);
  assert.ok(html.includes("form-action 'none'"));
  assert.ok(!/<input[^>]*\bname=/i.test(html));
});

test('pakiet zawiera 72 kafelki w formacie danych i 73 różne IV', () => {
  assert.equal(names.length, 72);
  const ivs = new Set([payload.slice(0, 16)]);
  for (const name of names) {
    assert.match(name, /^(b[0-5][0-2]|o[0-5][0-8])\.js$/);
    const text = readFileSync(new URL(name, folder), 'utf8');
    const data = /^document\.currentScript\.tile="([A-Za-z0-9+/]+={0,2})";$/.exec(text)?.[1];
    assert.ok(data && data.length % 4 === 0 && data.length > 40, name);
    ivs.add(data.slice(0, 16)); // 16 znaków Base64 koduje pierwsze 12 bajtów.
  }
  assert.equal(ivs.size, 73);
});

// Minimalne API przeglądarki do sprawdzenia kodu strony z rzeczywistym Web Crypto.
function page({local = false, secure = true, embedded = false, data = testMap} = {}) {
  const events = {}, urls = new Set(), requests = [], filesRead = [];
  let now = 0, timer;
  const element = () => ({disabled: true, setAttribute() {}, addEventListener() {}, focus() {}});
  const fields = Object.fromEntries([...html.matchAll(/ id="(\w+)"/g)].map(([, id]) => [id, element()]));
  const {gate, viewer, tiles} = fields;
  fields.payload.textContent = data;
  fields.password.type = 'password';
  fields.login.value = login;
  fields.password.value = password;
  tiles.files = local ? names.map(name => ({
    name, webkitRelativePath: 'dane/' + name,
    async text() { filesRead.push(name); return tile; }
  })) : [];
  gate.reset = () => { fields.login.value = fields.password.value = ''; tiles.files = []; };
  viewer.hidden = true;
  viewer.append = frame => { viewer.frame = frame; };
  const doc = {
    getElementById: id => fields[id],
    addEventListener(name, fn) { events[name] = fn; },
    documentElement: {},
    querySelector: () => ({textContent: '', replaceWith(script) { script.onload(); }}),
    createElement(tag) {
      if (tag === 'script') return {};
      assert.equal(tag, 'iframe');
      return {contentWindow: element(), contentDocument: doc, remove() { delete viewer.frame; }};
    }
  };
  const win = {crypto: webcrypto, isSecureContext: secure, addEventListener: doc.addEventListener};
  win.self = win;
  win.top = embedded ? {} : win;
  runInNewContext(code, {
    window: win, document: doc, location: {protocol: local ? 'file:' : 'https:'},
    TextEncoder, TextDecoder, crypto: webcrypto, atob, Blob,
    Date: {now: () => now},
    setTimeout(fn, delay) { timer = {fn, delay}; }, clearTimeout() { timer = null; },
    URL: {createObjectURL(blob) { urls.add(blob); return blob; }, revokeObjectURL(url) { urls.delete(url); }},
    async fetch(path, options) {
      requests.push({path, ...options});
      return {ok: true, text: async () => path.endsWith('o00.js') ? tile + ' /* extra */' : tile};
    }
  });
  return {
    ...fields, events, urls, requests, filesRead,
    submit: () => gate.onsubmit({preventDefault() {}}),
    advance(ms) { now += ms; },
    timeout: () => timer,
    async load(id) {
      const img = {addEventListener() {}, onerror() { this.failed = true; }};
      await viewer.frame.contentWindow.loadTile(id, img);
      return img;
    }
  };
}

test('formularz nie działa w ramce ani poza bezpiecznym kontekstem', () => {
  for (const p of [page({secure: false}), page({embedded: true})]) {
    assert.ok(p.enter.disabled && p.password.disabled);
    assert.equal(p.gate.onsubmit, undefined);
  }
});

test('błędne hasło i zmieniony pakiet dają ten sam komunikat i nie otwierają mapy', async () => {
  const wrong = page(), altered = page({data: (testMap[0] === 'A' ? 'B' : 'A') + testMap.slice(1)});
  wrong.password.value += '!';
  for (const p of [wrong, altered]) {
    p.show.onclick();
    await p.submit();
    assert.equal(p.message.textContent, 'Nieprawidłowy login lub hasło.');
    assert.equal(p.password.value, '');
    assert.equal(p.password.type, 'password');
    assert.ok(p.viewer.hidden && !p.enter.disabled);
    assert.equal(p.urls.size, 0);
    assert.equal(p.requests.length, 0);
  }
});

test('odczyt przez HTTPS sprawdza identyfikator, format i przypisanie kafelka do jego nazwy', async () => {
  const p = page();
  await p.submit();
  assert.equal(p.viewer.hidden, false);
  assert.equal(p.password.value, '');
  assert.equal((await p.load('../b00')).failed, true);
  assert.equal(p.requests.length, 0);
  const img = await p.load('b00');
  assert.equal(await img.src.text(), 'test image');
  assert.deepEqual(p.requests[0], {path: 'dane/b00.js', mode: 'same-origin', redirect: 'error'});
  assert.equal((await p.load('b01')).failed, true);
  assert.equal((await p.load('o00')).failed, true);
  p.lock.onclick();
  assert.ok(p.viewer.hidden && !p.viewer.frame && !p.enter.disabled);
  assert.equal(p.urls.size, 0);
});

test('z dysku strona odczytuje wyłącznie wybrany plik, bez żądań sieciowych', async () => {
  const p = page({local: true});
  const last = p.tiles.files.pop();
  await p.submit();
  assert.match(p.message.textContent, /folder/);
  p.tiles.files.push(last);
  await p.submit();
  assert.equal(await (await p.load('b00')).src.text(), 'test image');
  assert.deepEqual(p.filesRead, ['b00.js']);
  assert.equal(p.requests.length, 0);
  p.events.pagehide();
  assert.equal(p.urls.size, 0);
  assert.ok(p.viewer.hidden);
});

test('upływ 15 minut bezczynności usuwa mapę i zwalnia wszystkie adresy plików', async () => {
  const p = page();
  await p.submit();
  const {delay, fn} = p.timeout();
  assert.equal(delay, 15 * 60 * 1000);
  p.advance(delay);
  fn();
  assert.ok(p.viewer.hidden && !p.viewer.frame && !p.enter.disabled);
  assert.equal(p.urls.size, 0);
});

test('blokada uwzględnia aktywność i upływ czasu w uśpionej karcie', async () => {
  const p = page();
  const limit = 15 * 60 * 1000;
  await p.submit();
  assert.equal(p.timeout().delay, limit);
  p.advance(1000);
  p.events.keydown({isTrusted: true, type: 'keydown'});
  p.advance(limit - 500);
  p.events.visibilitychange({isTrusted: true, type: 'visibilitychange'});
  assert.equal(p.timeout().delay, 500);
  p.advance(501);
  p.events.visibilitychange({isTrusted: true, type: 'visibilitychange'});
  assert.ok(p.viewer.hidden && !p.viewer.frame);
  assert.equal(p.urls.size, 0);
});

test('opuszczenie strony podczas logowania anuluje otwarcie mapy', async () => {
  const p = page();
  const pending = p.submit();
  p.events.pagehide();
  await pending;
  assert.ok(p.viewer.hidden && !p.viewer.frame);
  assert.equal(p.urls.size, 0);
  p.events.pageshow({persisted: true});
  assert.ok(p.viewer.hidden && !p.viewer.frame && !p.enter.disabled);
  assert.equal(p.urls.size, 0);
});
