// L086-hashes: crypto.md5, crypto.sha1, crypto.sha256 (DESIGN.md "Leaves").
// Expected digests are the RFC 1321 / FIPS 180-4 test vectors and OPA v1.23.0's answers for the rest.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { rego } from '../src/index.js';
import { digest } from '../src/builtins/hashes.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const EXAMPLES = JSON.parse(readFileSync(join(HERE, '..', 'examples', 'L086-hashes.json'), 'utf8'));

const run = (query, options = {}) => rego({ query, input: '{}', ...options });
const value = (query, options) => JSON.parse(run(query, options))[0].bindings.x;
const hexOf = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');

test('all examples/L086-hashes.json cases pass (3 OPA conformance cases)', () => {
  assert.equal(EXAMPLES.length, 3);
  for (const c of EXAMPLES) {
    const options = { modules: c.modules ?? [], query: c.query, strict: c.strict === true };
    if (c.data !== undefined) options.data = c.data;
    if (c.input !== undefined) options.input = c.input;
    assert.deepEqual(JSON.parse(rego(options)).map((row) => row.bindings), c.expect.result);
  }
});

test('the empty string and "abc" hash to the published vectors', () => {
  assert.equal(value('x := crypto.md5("")'), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(value('x := crypto.sha1("")'), 'da39a3ee5e6b4b0d3255bfef95601890afd80709');
  assert.equal(value('x := crypto.sha256("")'), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(value('x := crypto.md5("abc")'), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(value('x := crypto.sha1("abc")'), 'a9993e364706816aba3e25717850c26c9cd0d89d');
  assert.equal(value('x := crypto.sha256("abc")'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('a 56-byte message, whose padding spills into a second block', () => {
  const message = 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq';
  const input = JSON.stringify({ s: message });
  assert.equal(value('x := crypto.md5(input.s)', { input }), '8215ef0796a20bcaaae116d3876c664a');
  assert.equal(value('x := crypto.sha1(input.s)', { input }), '84983e441c3bd26ebaae4aa1f95129e5e54670f1');
  assert.equal(value('x := crypto.sha256(input.s)', { input }), '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
});

test('the string is hashed as its UTF-8 bytes, and a long one across many blocks', () => {
  assert.equal(value('x := crypto.md5("åß😀")'), 'c6071654f33292eb3b2f97b05ae971fa');
  assert.equal(value('x := crypto.sha1("中文")'), '7be2d2d20c106eee0836c9bc2b939890a78e8fb3');
  assert.equal(value('x := crypto.sha256("中文")'), '72726d8818f693066ceb69afa364218b692e62ea92b385782363780f47529c21');
  const input = JSON.stringify({ s: 'a'.repeat(1000) });
  assert.equal(value('x := crypto.md5(input.s)', { input }), 'cabe45dcc9ae5b66ba86600cca6b8ba8');
  assert.equal(value('x := crypto.sha1(input.s)', { input }), '291e9a6c66994949b57ba5e650361e98fc36b1ba');
  assert.equal(value('x := crypto.sha256(input.s)', { input }), '41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3');
});

test('digest() hashes raw bytes for the HMAC and JWT leaves, without mutating them', () => {
  const bytes = new Uint8Array([0, 1, 2, 253, 254, 255]);
  assert.equal(hexOf(digest('md5', bytes)), 'e72b86456c191c3275e3d55c0ab2e756');
  assert.equal(hexOf(digest('sha1', bytes)), '32713938ca950df84f78d08a5970acfe13a47896');
  assert.equal(hexOf(digest('sha256', bytes)), '3f2d1552cdc7483f40dd720c80b900225dfecfd5cae7cd168d79ab6ee5959885');
  assert.deepEqual([...bytes], [0, 1, 2, 253, 254, 255]);
  assert.equal(digest('sha256', []).length, 32);
  assert.equal(digest('sha1', []).length, 20);
  assert.equal(digest('md5', []).length, 16);
});

test('a non-string operand is a builtin error, undefined without strict', () => {
  assert.equal(run('x := crypto.md5(input.missing)'), '[]');
  assert.equal(run('x := crypto.sha256(input.n)', { input: '{"n":1}' }), '[]');
  assert.throws(() => run('x := crypto.md5(input.n)', { input: '{"n":1}', strict: true }), (err) => {
    assert.deepEqual(
      [err.name, err.code, err.message],
      ['RegoError', 'eval_type_error', 'crypto.md5: operand 1 must be string but got number'],
    );
    return true;
  });
  assert.throws(() => run('x := crypto.sha1(input.a)', { input: '{"a":[1]}', strict: true }), (err) => {
    assert.deepEqual(
      [err.name, err.code, err.message],
      ['RegoError', 'eval_type_error', 'crypto.sha1: operand 1 must be string but got array'],
    );
    return true;
  });
});
