// L086-hashes: crypto.md5, crypto.sha1, crypto.sha256 in plain JavaScript. Its row is in DESIGN.md "Leaves".
//
// OPA's three hash the string's bytes (Go's crypto/md5, crypto/sha1 and crypto/sha256 over []byte(s)) and answer
// the digest in lower-case hex (encoding/hex). A string here is well-formed (DESIGN.md "Values"), so its bytes are
// its UTF-8 encoding; a lone surrogate, which no Go string holds, is read as U+FFFD, as elsewhere in this tree.
// The algorithms are RFC 1321 (MD5) and FIPS 180-4 (SHA-1, SHA-256): 64-byte blocks, a 0x80 byte, zeros, then the
// message's bit length in 64 bits -- little-endian for MD5, big-endian for the SHAs, whose words and digest are
// big-endian where MD5's are little-endian. Arithmetic is modulo 2^32: sums stay under 2^35, exact in a double,
// and `>>> 0` folds them back. digest() is exported for the HMAC and JWT leaves, which hash bytes, not text.

import { InternalError } from '../core/errors.js';
import { operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

/** `x` rotated left by `n` bits (1..31), as an unsigned 32-bit word. */
const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

/** `x` rotated right by `n` bits (1..31), as an unsigned 32-bit word. */
const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

/** The sum of its words modulo 2^32. */
const add = (...words) => words.reduce((sum, word) => sum + word, 0) >>> 0;

/** The UTF-8 bytes of `s` as a plain array; a lone surrogate encodes as U+FFFD. */
function utf8Bytes(s) {
  const bytes = [];
  for (const ch of s) {
    let cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else {
      bytes.push(
        0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f),
      );
    }
  }
  return bytes;
}

/**
 * `bytes` padded to whole 64-byte blocks: a 0x80 byte, zeros up to 56 mod 64, then the bit length in 64 bits,
 * little-endian when `little` (MD5), big-endian otherwise (SHA-1, SHA-256).
 */
function padded(bytes, little) {
  const out = [...bytes, 0x80];
  while (out.length % 64 !== 56) out.push(0);
  const low = (bytes.length << 3) >>> 0;
  const high = Math.floor(bytes.length / 0x20000000);
  for (const word of little ? [low, high] : [high, low]) {
    for (const shift of little ? [0, 8, 16, 24] : [24, 16, 8, 0]) out.push((word >>> shift) & 0xff);
  }
  return out;
}

/** The sixteen words of the block of `bytes` at `offset`, little-endian when `little`, else big-endian. */
function blockWords(bytes, offset, little) {
  const words = [];
  for (let i = 0; i < 16; i += 1) {
    const b = bytes.slice(offset + i * 4, offset + i * 4 + 4);
    words.push((little
      ? b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)
      : (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0);
  }
  return words;
}

/** The digest bytes of the state `words`, each word little-endian when `little`, else big-endian. */
function stateBytes(words, little) {
  const out = [];
  for (const word of words) {
    for (const shift of little ? [0, 8, 16, 24] : [24, 16, 8, 0]) out.push((word >>> shift) & 0xff);
  }
  return new Uint8Array(out);
}

const MD5_K = [
  0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
  0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
  0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
  0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
  0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
  0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
  0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
  0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
  0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
  0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
  0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
  0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
  0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
  0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
  0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
  0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

const SHA256_H = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
  0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
  0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/** MD5's per-step left rotations, four rounds of sixteen. */
const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/** One MD5 step's round function and message index for step `i`, over the working words b, c, d. */
function md5Round(i, b, c, d) {
  if (i < 16) return [(b & c) | (~b & d), i];
  if (i < 32) return [(d & b) | (~d & c), (5 * i + 1) % 16];
  if (i < 48) return [b ^ c ^ d, (3 * i + 5) % 16];
  return [c ^ (b | ~d), (7 * i) % 16];
}

/** The MD5 digest of `bytes` (RFC 1321). */
function md5(bytes) {
  const state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  const data = padded(bytes, true);
  for (let offset = 0; offset < data.length; offset += 64) {
    const words = blockWords(data, offset, true);
    let [a, b, c, d] = state;
    for (let i = 0; i < 64; i += 1) {
      const [f, g] = md5Round(i, b, c, d);
      const next = add(b, rotl(add(a, f, MD5_K[i], words[g]), MD5_S[i]));
      [a, b, c, d] = [d, next, b, c];
    }
    state[0] = add(state[0], a);
    state[1] = add(state[1], b);
    state[2] = add(state[2], c);
    state[3] = add(state[3], d);
  }
  return stateBytes(state, true);
}

/** The SHA-1 digest of `bytes` (FIPS 180-4). */
function sha1(bytes) {
  const state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  const data = padded(bytes, false);
  for (let offset = 0; offset < data.length; offset += 64) {
    const w = blockWords(data, offset, false);
    for (let i = 16; i < 80; i += 1) w.push(rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1));
    let [a, b, c, d, e] = state;
    for (let i = 0; i < 80; i += 1) {
      const [f, k] = i < 20
        ? [(b & c) | (~b & d), 0x5a827999]
        : i < 40
          ? [b ^ c ^ d, 0x6ed9eba1]
          : i < 60
            ? [(b & c) | (b & d) | (c & d), 0x8f1bbcdc]
            : [b ^ c ^ d, 0xca62c1d6];
      const next = add(rotl(a, 5), f, e, k, w[i]);
      [a, b, c, d, e] = [next, a, rotl(b, 30), c, d];
    }
    const worked = [a, b, c, d, e];
    for (let i = 0; i < 5; i += 1) state[i] = add(state[i], worked[i]);
  }
  return stateBytes(state, false);
}

/** The SHA-256 digest of `bytes` (FIPS 180-4). */
function sha256(bytes) {
  const state = [...SHA256_H];
  const data = padded(bytes, false);
  for (let offset = 0; offset < data.length; offset += 64) {
    const w = blockWords(data, offset, false);
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w.push(add(w[i - 16], s0, w[i - 7], s1));
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let i = 0; i < 64; i += 1) {
      const bigS1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const choose = (e & f) ^ (~e & g);
      const temp1 = add(h, bigS1, choose, SHA256_K[i], w[i]);
      const bigS0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = add(bigS0, majority);
      [a, b, c, d, e, f, g, h] = [add(temp1, temp2), a, b, c, add(d, temp1), e, f, g];
    }
    const worked = [a, b, c, d, e, f, g, h];
    for (let i = 0; i < 8; i += 1) state[i] = add(state[i], worked[i]);
  }
  return stateBytes(state, false);
}

/**
 * The digest (a Uint8Array) of `bytes` under 'md5', 'sha1' or 'sha256', for the HMAC and JWT leaves.
 * `bytes` is any iterable of byte values; it is copied, never mutated.
 */
export function digest(algorithm, bytes) {
  const data = [...bytes];
  if (algorithm === 'md5') return md5(data);
  if (algorithm === 'sha1') return sha1(data);
  if (algorithm === 'sha256') return sha256(data);
  throw new InternalError(`digest: no algorithm ${algorithm}`);
}

/** `bytes` in lower-case hex, two digits a byte (Go's encoding/hex). */
const hexOf = (bytes) => [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');

/** One of the three builtins: the hex digest of the string operand's UTF-8 bytes. */
const hashBuiltin = (name, algorithm) => (args) => hexOf(
  digest(algorithm, utf8Bytes(operandOf(name, 1, args[0], 'string'))),
);

defineBuiltin('crypto.md5', { fn: hashBuiltin('crypto.md5', 'md5') });
defineBuiltin('crypto.sha1', { fn: hashBuiltin('crypto.sha1', 'sha1') });
defineBuiltin('crypto.sha256', { fn: hashBuiltin('crypto.sha256', 'sha256') });
