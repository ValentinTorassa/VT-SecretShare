// The create page carries its Spanish text in the HTML, so it reads without
// JavaScript and a crawler sees what a person sees. i18n.js writes the same
// strings again when it loads. These tests fail when the page and the Spanish
// dictionary drift apart, or when a translated element is left empty.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const read = (name) => readFileSync(new URL('../web/' + name, import.meta.url), 'utf8');
const page = read('index.html');

const document = {querySelectorAll: () => [], documentElement: {}};
const ctx = {document, location: {search: ''}, localStorage: {getItem: () => null, setItem() {}}, window: {}, URLSearchParams};
const {DICT, RICH} = runInNewContext(read('i18n.js') + ';({DICT, RICH})', ctx);

const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const unescape = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
const count = (re) => (page.match(re) || []).length;

test('the create page is written in Spanish', () => {
  assert.match(page, /<html lang="es">/);
});

test('every data-i18n element holds its Spanish string', () => {
  const found = [...page.matchAll(/<([a-z0-9]+)\b[^>]*\sdata-i18n="([a-z0-9_]+)"[^>]*>([^<]*)<\/\1>/g)];
  assert.equal(found.length, count(/\sdata-i18n="/g), 'a data-i18n element has markup inside or is not closed');
  assert.ok(found.length > 40);
  for (const [, , key, text] of found) assert.equal(unescape(text), DICT.es[key], key);
});

// What i18n.js builds for a rich string: text, and b, span or br elements,
// the span with its fixed class.
const richHTML = (parts) => parts.map((part) => {
  if (typeof part === 'string') return escape(part);
  const [tag, text] = part;
  if (tag === 'br') return '<br>';
  return `<${tag}${tag === 'span' ? ' class="c"' : ''}>${escape(text ?? '')}</${tag}>`;
}).join('');

test('every data-i18n-rich element holds its Spanish markup', () => {
  const keys = [...page.matchAll(/\sdata-i18n-rich="([a-z0-9_]+)"/g)].map((m) => m[1]);
  assert.equal(keys.length, 4);
  for (const key of keys) {
    const want = `data-i18n-rich="${key}">${richHTML(RICH.es[key])}</`;
    assert.ok(page.includes(want), `${key}: the page should have ${want}`);
  }
});

test('placeholders and aria-labels hold their Spanish string', () => {
  for (const [attribute, htmlAttribute] of [['data-i18n-ph', 'placeholder'], ['data-i18n-aria', 'aria-label']]) {
    const tags = [...page.matchAll(new RegExp(`<[a-z0-9]+\\b[^>]*\\s${attribute}="([a-z0-9_]+)"[^>]*>`, 'g'))];
    assert.equal(tags.length, count(new RegExp(`\\s${attribute}="`, 'g')));
    assert.ok(tags.length > 0);
    for (const [tag, key] of tags) {
      const value = tag.match(new RegExp(`\\s${htmlAttribute}="([^"]*)"`));
      assert.ok(value, `${key}: no ${htmlAttribute} on ${tag}`);
      assert.equal(unescape(value[1]), DICT.es[key], key);
    }
  }
});

// The FAQPage structured data says the four questions of the page a third
// time, as JSON inside a <script> that i18n.js never touches. Hold it to the
// dictionary as well, question by question, in the order the page shows them.
test('the FAQPage JSON-LD holds the questions and answers of the page', () => {
  const blocks = [...page.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1]));
  const faq = blocks.filter((block) => block['@type'] === 'FAQPage');
  assert.equal(faq.length, 1);
  const shown = [...page.matchAll(/\sdata-i18n="(faq\d+)_q"/g)].map((m) => m[1]);
  assert.equal(shown.length, 4);
  assert.deepEqual(
    faq[0].mainEntity.map((q) => [q['@type'], q.name, q.acceptedAnswer['@type'], q.acceptedAnswer.text]),
    shown.map((key) => ['Question', DICT.es[key + '_q'], 'Answer', DICT.es[key + '_a']]),
  );
});
