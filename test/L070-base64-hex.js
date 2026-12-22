// L070-base64-hex: base64, base64url and hex builtins (Go's encoding/base64 and encoding/hex).
// Expected outcomes are OPA v1.23.0's.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;

function builtinError(query, message) {
  assert.throws(() => run(query, { strict: true }), (err) => {
    assert.deepEqual([err.name, err.code, err.message], ['RegoError', 'eval_builtin_error', message]);
    return true;
  });
}

test('base64.encode pads, over UTF-8 bytes', () => {
  assert.equal(value('x := base64.encode("")'), '');
  assert.equal(value('x := base64.encode("f")'), 'Zg==');
  assert.equal(value('x := base64.encode("fo")'), 'Zm8=');
  assert.equal(value('x := base64.encode("hello")'), 'aGVsbG8=');
  assert.equal(value('x := base64.encode("subjects?_d")'), 'c3ViamVjdHM/X2Q=');
  assert.equal(value('x := base64.encode("✓")'), '4pyT');
});

test('base64.decode skips CR and LF and reads invalid UTF-8 as U+FFFD', () => {
  assert.equal(value('x := base64.decode("aGVsbG8=")'), 'hello');
  assert.equal(value('x := base64.decode("aGVs\\nbG8=")'), 'hello');
  assert.equal(value('x := base64.decode("ab=\\n=")'), 'i');
  assert.equal(value('x := base64.decode("77+9")'), '�');
  assert.equal(value('x := count(base64.decode("2E84ZuPUd7zfvCZSNEchVpDEIj6PL7JfLpIqyxVG16k="))'), 30);
});

test('base64.decode faults name the input byte, as Go does', () => {
  builtinError('x := base64.decode("aGVsbG8")', 'base64.decode: illegal base64 data at input byte 4');
  builtinError('x := base64.decode("====")', 'base64.decode: illegal base64 data at input byte 0');
  builtinError('x := base64.decode("a===")', 'base64.decode: illegal base64 data at input byte 1');
  builtinError('x := base64.decode("ab=c")', 'base64.decode: illegal base64 data at input byte 2');
  builtinError('x := base64.decode("ab==cd")', 'base64.decode: illegal base64 data at input byte 4');
  builtinError('x := base64.decode("ab=")', 'base64.decode: illegal base64 data at input byte 3');
  builtinError('x := base64.decode("abé=")', 'base64.decode: illegal base64 data at input byte 2');
});

test('base64.is_valid answers false rather than throwing', () => {
  assert.equal(value('x := base64.is_valid("aGVsbG8=")'), true);
  assert.equal(value('x := base64.is_valid("")'), true);
  assert.equal(value('x := base64.is_valid("abc")'), false);
  assert.equal(value('x := base64.is_valid("{\'not\':\'base64\'}")'), false);
});

test('base64url uses the URL alphabet, with and without padding', () => {
  assert.equal(value('x := base64url.encode("subjects?_d")'), 'c3ViamVjdHM_X2Q=');
  assert.equal(value('x := base64url.encode_no_pad("hello")'), 'aGVsbG8');
  assert.equal(value('x := base64url.decode("aGVsbG8=")'), 'hello');
  assert.equal(value('x := base64url.decode("aGVsbG8")'), 'hello');
  builtinError('x := base64url.decode("abcde")', 'base64url.decode: illegal base64url string: abcde');
  builtinError('x := base64url.decode("ab=c")', 'base64url.decode: illegal base64 data at input byte 2');
});

test('hex.encode and hex.decode, faults in Go words', () => {
  assert.equal(value('x := hex.encode("lorem ipsum")'), '6c6f72656d20697073756d');
  assert.equal(value('x := hex.encode("✓")'), 'e29c93');
  assert.equal(value('x := hex.decode("6c6f72656d20697073756d")'), 'lorem ipsum');
  assert.equal(value('x := hex.decode("ABCDEF")'), '���');
  builtinError('x := hex.decode("fghijkl")', "hex.decode: encoding/hex: invalid byte: U+0067 'g'");
  builtinError('x := hex.decode("abc")', 'hex.decode: encoding/hex: odd length hex string');
  builtinError('x := hex.decode("abg")', "hex.decode: encoding/hex: invalid byte: U+0067 'g'");
});
