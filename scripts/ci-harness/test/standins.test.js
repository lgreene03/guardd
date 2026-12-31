'use strict';

// Stand-in values, and finding them as they are and in base64.

const test = require('node:test');
const assert = require('node:assert/strict');
const { PREFIX, makeValue, base64Forms, formsOf, maskText } = require('../lib/standins');

test('a stand-in is made at run time, from the spike prefix, the name and random bytes', () => {
  const a = makeValue('DEPLOY_TOKEN');
  const b = makeValue('DEPLOY_TOKEN');
  assert.notEqual(a, b);
  assert.ok(a.startsWith(`${PREFIX}deploy-token-`));
  assert.match(a.slice(PREFIX.length), /^deploy-token-[0-9a-f]{24}$/);
  assert.equal(makeValue('x', (n) => Buffer.alloc(n, 1)), `${PREFIX}x-${'01'.repeat(12)}`);
});

test("a stand-in is found inside checkout's header, in base64 at any alignment", () => {
  const value = makeValue('GITHUB_TOKEN');
  const forms = formsOf([value]);
  for (const prefix of ['', 'x', 'xy', 'x-access-token:']) {
    const header = `AUTHORIZATION: basic ${Buffer.from(`${prefix}${value}`).toString('base64')}`;
    const r = maskText(header, forms);
    assert.ok(r.count >= 1, prefix);
    assert.equal(r.text.includes(value), false);
  }
  assert.equal(maskText('nothing here', forms).count, 0);
  assert.equal(base64Forms('ab').length, 0);
});

test('masking replaces every form and counts them', () => {
  const v = makeValue('S');
  const r = maskText(`a ${v} b ${v}`, formsOf([v]));
  assert.equal(r.count, 2);
  assert.equal(r.text, 'a *** b ***');
});
