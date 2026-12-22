// L070-base64-hex: base64.encode, .decode, .is_valid, base64url.encode, .encode_no_pad, .decode, hex.encode,
// .decode (UTF-8 bytes in strings). Its row is in DESIGN.md "Leaves".
//
// OPA's eight are Go's encoding/base64 (StdEncoding, URLEncoding, RawURLEncoding) and encoding/hex over the
// string's UTF-8 bytes (topdown/encoding.go). Decoding answers a Go string of the decoded bytes, which need not
// be UTF-8: read back here, each byte that starts no well-formed sequence is U+FFFD, as Go's utf8.DecodeRune
// reads it and OPA's JSON output writes it. base64.is_valid is the odd one: a wrong-typed operand answers false
// rather than throwing, as OPA's builtin returns false on the operand error. base64url.decode first restores
// omitted padding by length (RFC 7515 appendix C, as OPA does), refusing a length of 1 mod 4 outright with
// `illegal base64url string: <s>`; a string already ending in `=` is decoded as it stands.
//
// Go's decoder skips CR and LF anywhere, takes padding only as the last quantum's `xx==` or `xxx=`, ignores the
// spare bits of a padded quantum (the encodings are not strict), and names every other fault by the byte offset
// in the input text: `illegal base64 data at input byte <n>`. The offsets below are Go's decodeQuantum's, over
// the input's UTF-8 bytes, so a non-ASCII character faults at its first byte. Hex faults are Go's
// `encoding/hex: invalid byte: %#U` for the first bad byte (checked pair by pair, the odd trailing byte last)
// and `encoding/hex: odd length hex string`.

import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { typeName } from '../core/value.js';

const REPLACEMENT = String.fromCodePoint(0xfffd);

// A string as its UTF-8 bytes. Well-formed input only (DESIGN.md "Values"), so no surrogate handling arises:
// each code point is split into 6-bit groups behind a length-marked lead byte.
function utf8Of(s) {
  const bytes = [];
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp < 0x80) {
      bytes.push(cp);
    } else if (cp < 0x800) {
      bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(
        0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f),
      );
    }
  }
  return bytes;
}

// Go's utf8 accept ranges, by lead byte class: [size, low second byte, high second byte]. The narrowed second
// byte of E0, ED, F0 and F4 is what refuses overlong forms, surrogates and values past U+10FFFF.
function acceptRange(b) {
  if (b >= 0xc2 && b <= 0xdf) return [2, 0x80, 0xbf];
  if (b === 0xe0) return [3, 0xa0, 0xbf];
  if (b >= 0xe1 && b <= 0xec) return [3, 0x80, 0xbf];
  if (b === 0xed) return [3, 0x80, 0x9f];
  if (b >= 0xee && b <= 0xef) return [3, 0x80, 0xbf];
  if (b === 0xf0) return [4, 0x90, 0xbf];
  if (b >= 0xf1 && b <= 0xf3) return [4, 0x80, 0xbf];
  if (b === 0xf4) return [4, 0x80, 0x8f];
  return null;
}

// Decoded bytes as text, Go's utf8.DecodeRune reading: a well-formed sequence is its code point; anything else
// (a stray continuation, a refused second byte, a sequence cut short) is one U+FFFD per byte consumed, and
// DecodeRune consumes exactly one byte on a fault.
function decoded(bytes) {
  const chars = [];
  let i = 0;
  while (i < bytes.length) {
    const b = bytes[i];
    if (b < 0x80) {
      chars.push(String.fromCharCode(b));
      i += 1;
      continue;
    }
    const range = acceptRange(b);
    const second = bytes[i + 1];
    const rest = range === null ? [] : bytes.slice(i + 2, i + range[0]);
    const whole = range !== null && second >= range[1] && second <= range[2]
      && rest.length === range[0] - 2 && rest.every((t) => t >= 0x80 && t <= 0xbf);
    if (!whole) {
      chars.push(REPLACEMENT);
      i += 1;
      continue;
    }
    let cp = b & (0x7f >> range[0]);
    for (const t of bytes.slice(i + 1, i + range[0])) cp = (cp << 6) | (t & 0x3f);
    chars.push(String.fromCodePoint(cp));
    i += range[0];
  }
  return chars.join('');
}

const STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

// The base64 text of `bytes` in `alphabet`, padded with `=` to a multiple of four when `pad`.
function encode64(bytes, alphabet, pad) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const [a, b, c] = [bytes[i], bytes[i + 1], bytes[i + 2]];
    const val = (a << 16) | ((b ?? 0) << 8) | (c ?? 0);
    out += alphabet[val >> 18] + alphabet[(val >> 12) & 63];
    out += b === undefined ? (pad ? '==' : '') : alphabet[(val >> 6) & 63];
    out += b === undefined || c === undefined ? (b !== undefined && pad ? '=' : '') : alphabet[val & 63];
  }
  return out;
}

// One quantum of Go's decoder at `si` in `src` (bytes): {si, bytes} past it, or {fault} the CorruptInputError
// offset. Padding ends the input: after it only CR and LF may follow.
function quantum(src, si, table) {
  const dbuf = [0, 0, 0, 0];
  let dlen = 4;
  let fault = null;
  for (let j = 0; j < 4; j += 1) {
    if (si === src.length) {
      if (j === 0) return { si, bytes: [] };
      return { fault: si - j };
    }
    const input = src[si];
    si += 1;
    const out = table[input];
    if (out !== undefined) {
      dbuf[j] = out;
      continue;
    }
    if (input === 0x0a || input === 0x0d) {
      j -= 1;
      continue;
    }
    if (input !== 0x3d || j < 2) return { fault: si - 1 };
    if (j === 2) {
      while (si < src.length && (src[si] === 0x0a || src[si] === 0x0d)) si += 1;
      if (si === src.length) return { fault: src.length };
      if (src[si] !== 0x3d) return { fault: si - 1 };
      si += 1;
    }
    while (si < src.length && (src[si] === 0x0a || src[si] === 0x0d)) si += 1;
    if (si < src.length) fault = si;
    dlen = j;
    break;
  }
  const val = (dbuf[0] << 18) | (dbuf[1] << 12) | (dbuf[2] << 6) | dbuf[3];
  const bytes = [val >> 16, (val >> 8) & 0xff, val & 0xff].slice(0, dlen - 1);
  return fault === null ? { si, bytes } : { fault };
}

// The bytes `text` decodes to in `alphabet`, or {fault} Go's CorruptInputError offset.
function decode64(text, alphabet) {
  const table = {};
  [...alphabet].forEach((ch, i) => {
    table[ch.charCodeAt(0)] = i;
  });
  const src = utf8Of(text);
  const out = [];
  let si = 0;
  while (si < src.length) {
    const step = quantum(src, si, table);
    if (step.fault !== undefined) return step;
    out.push(...step.bytes);
    si = step.si;
  }
  return { bytes: out };
}

// `text` with omitted base64url padding restored (OPA's rule), or null for a length of 1 mod 4.
function repadded(text) {
  if (text.endsWith('=')) return text;
  const rest = utf8Of(text).length % 4;
  if (rest === 1) return null;
  return rest === 0 ? text : text + '='.repeat(4 - rest);
}

// base64UrlDecode(text): the bytes of the base64url `text`, padded or not, or null.
export function base64UrlDecode(text) {
  const padded = repadded(text);
  if (padded === null) return null;
  const result = decode64(padded, URL);
  return result.fault === undefined ? Uint8Array.from(result.bytes) : null;
}

function encoder(name, alphabet, pad) {
  return (args) => encode64(utf8Of(operandOf(name, 1, args[0], 'string')), alphabet, pad);
}

function decoder(name, alphabet) {
  return (args) => {
    const result = decode64(operandOf(name, 1, args[0], 'string'), alphabet);
    if (result.fault !== undefined) throw builtinError(name, `illegal base64 data at input byte ${result.fault}`);
    return decoded(result.bytes);
  };
}

defineBuiltin('base64.encode', { fn: encoder('base64.encode', STD, true) });
defineBuiltin('base64.decode', { fn: decoder('base64.decode', STD) });
defineBuiltin('base64.is_valid', {
  fn: (args) => typeName(args[0]) === 'string' && decode64(args[0], STD).fault === undefined,
});
defineBuiltin('base64url.encode', { fn: encoder('base64url.encode', URL, true) });
defineBuiltin('base64url.encode_no_pad', { fn: encoder('base64url.encode_no_pad', URL, false) });
defineBuiltin('base64url.decode', {
  fn: (args) => {
    const text = operandOf('base64url.decode', 1, args[0], 'string');
    const padded = repadded(text);
    if (padded === null) throw builtinError('base64url.decode', `illegal base64url string: ${text}`);
    const result = decode64(padded, URL);
    if (result.fault !== undefined) {
      throw builtinError('base64url.decode', `illegal base64 data at input byte ${result.fault}`);
    }
    return decoded(result.bytes);
  },
});

const HEX = '0123456789abcdef';

defineBuiltin('hex.encode', {
  fn: (args) => utf8Of(operandOf('hex.encode', 1, args[0], 'string'))
    .map((b) => HEX[b >> 4] + HEX[b & 15])
    .join(''),
});

// Go's %#U of a byte: `U+0067 'g'` for a printable rune, the bare `U+0000` form otherwise. Of the Latin-1
// range the controls, U+00A0 and U+00AD are not printable (unicode.IsPrint); `'` and `\` are quoted escaped.
function byteName(b) {
  const printable = (b >= 0x20 && b < 0x7f) || (b >= 0xa1 && b !== 0xad);
  const shown = b === 0x27 || b === 0x5c ? `\\${String.fromCharCode(b)}` : String.fromCharCode(b);
  return `U+${b.toString(16).toUpperCase().padStart(4, '0')}${printable ? ` '${shown}'` : ''}`;
}

defineBuiltin('hex.decode', {
  fn: (args) => {
    const src = utf8Of(operandOf('hex.decode', 1, args[0], 'string'));
    const nibble = (b) => {
      if (b >= 0x30 && b <= 0x39) return b - 0x30;
      if (b >= 0x61 && b <= 0x66) return b - 0x61 + 10;
      if (b >= 0x41 && b <= 0x46) return b - 0x41 + 10;
      return -1;
    };
    const out = [];
    let j = 1;
    for (; j < src.length; j += 2) {
      const [a, b] = [nibble(src[j - 1]), nibble(src[j])];
      const bad = a < 0 ? src[j - 1] : b < 0 ? src[j] : null;
      if (bad !== null) throw builtinError('hex.decode', `encoding/hex: invalid byte: ${byteName(bad)}`);
      out.push((a << 4) | b);
    }
    if (src.length % 2 === 1) {
      if (nibble(src[j - 1]) < 0) {
        throw builtinError('hex.decode', `encoding/hex: invalid byte: ${byteName(src[j - 1])}`);
      }
      throw builtinError('hex.decode', 'encoding/hex: odd length hex string');
    }
    return decoded(out);
  },
});
