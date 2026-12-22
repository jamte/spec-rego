# L070-base64-hex

`base64.encode`, `base64.decode`, `base64.is_valid`, `base64url.encode`, `base64url.encode_no_pad`,
`base64url.decode`, `hex.encode` and `hex.decode`, as OPA v1.23.0 has them: Go's `encoding/base64`
(StdEncoding, URLEncoding, RawURLEncoding) and `encoding/hex` over the string's UTF-8 bytes.

Notes on the edges:

- Decoding answers the decoded bytes as a string. Bytes that are not well-formed UTF-8 read back one U+FFFD
  per faulting byte (Go's `utf8.DecodeRune`), so `count` of a decoded binary string counts replacement
  characters, as OPA's own bad-UTF-8 aggregate case expects.
- Go's base64 decoder skips CR and LF anywhere, accepts padding only as the final `xx==` or `xxx=`, ignores
  the spare bits of a padded quantum, and faults with `illegal base64 data at input byte <n>` at Go's
  `decodeQuantum` offset over the input's UTF-8 bytes.
- `base64url.decode` restores omitted padding by length first (a length of 1 mod 4 is
  `illegal base64url string: <s>`); a string already ending in `=` is decoded as it stands.
- `base64.is_valid` answers `false` for a wrong-typed operand instead of throwing, as OPA's builtin does.
- Hex faults are Go's `encoding/hex: invalid byte: %#U` (first bad byte, pair by pair, an odd trailing byte
  checked last) and `encoding/hex: odd length hex string`.
- `base64UrlDecode(text)` is exported for the JWT leaves: the decoded bytes, padded or not, or `null`.
