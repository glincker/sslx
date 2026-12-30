# Changelog

## Unreleased
- IPv6 addresses now parse correctly: `::1`, `[::1]` and `[::1]:443` work with host commands

## 0.5.0
- `generate` and `csr` no longer overwrite an existing `key.pem` unless `--force` is given
- `connect`, `grade` and `expiry` fail with an error when the TLS handshake fails (untrusted certificate without `--insecure`, or a non-TLS peer) instead of reporting an empty chain
- `grade` reports chain trust and gives an F to chains that do not lead to a public root
- `grade` wildcard matching covers only the left-most label, ignores case, and rejects `*.com` style names
- `inspect --verbose` prints policy constraint and inhibit any policy values as decimal numbers
- A certificate expired for less than a day now reports -1 days remaining instead of 0
- Security: `verify` now checks signatures and the full certificate chain against the `--ca` bundle. Earlier versions only compared issuer names and accepted any self-signed certificate, so re-run past checks.

## 0.4.0
- Stdin support for inspect and decode (`cat cert.pem | sslx inspect -`)
- 40 unit tests for parser, grade scoring, and date logic
- 11 new integration tests
- Security audit (cargo-audit) in CI pipeline
- Bumped x509-parser, rcgen, clap_mangen, webpki-roots

## 0.3.1
- Published to crates.io
- Added benchmarks and shell completions

## 0.3.0
- Added `grade` and `expiry` commands

## 0.2.0
- Added `convert`, `match`, `extract`, `csr`, `decode` commands

## 0.1.0
- Initial release: `inspect`, `connect`, `verify`, `generate`
