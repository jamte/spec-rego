# L086-hashes

`crypto.md5`, `crypto.sha1` and `crypto.sha256`, in plain JavaScript, plus the exported
`digest(algorithm, bytes)` the HMAC and JWT leaves build on.

OPA hashes the operand string's bytes and answers the digest in lower-case hex, so the string is
encoded as UTF-8 first (a lone surrogate, which no Go string holds, reads as U+FFFD). The three
algorithms share the Merkle–Damgård frame — 64-byte blocks, a `0x80` byte, zeros, and the 64-bit
bit length — and differ where the standards differ: MD5 (RFC 1321) is little-endian in its words,
its length and its digest, while SHA-1 and SHA-256 (FIPS 180-4) are big-endian throughout.
SHA-256's round constants and initial state are the fractional parts of the cube roots and square
roots of the first primes, as the standard defines them. All word arithmetic is modulo 2^32.

A non-string operand is the usual `eval_type_error` naming the builtin, so without `strict` the
call is simply undefined, as in OPA.

Checked against the published empty-string and `"abc"` vectors, the 56-byte FIPS message whose
padding spills into a second block, multi-byte UTF-8 text, a 1000-byte message, and the three
public examples for the leaf.
