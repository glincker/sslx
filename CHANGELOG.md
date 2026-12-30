# Changelog

## Unreleased
- Security (affects 0.5.0 and earlier): private keys written by `generate`, `csr` and `convert` (from PEM or DER input) were readable by other local users under the usual umask. They are now created with mode 0600 on Unix. Run `chmod 600` on existing keys
- Security (affects 0.5.0 and earlier): `convert`, `extract`, and the certificate and CSR outputs of `generate` and `csr` overwrote existing files without asking. No command does so now without `--force`, which `convert` and `extract` gain. Scripts that rerun them need the flag
- Security: with `--force` the file is replaced, not written through, so a symlink is swapped for a regular file and its target is left alone. A dangling symlink is always refused
- `mcp` refuses file tools when `SSLX_MCP_ROOT` is unset and the working directory is `/`, the home directory or a parent of it
- Security: `scan`, and `expiry --ca`, now fail a certificate that does not match the host name
- Security: `grade` with `--cert` and `--key` verifies the server first, so the client certificate is never sent to an untrusted one. It now fails on such a server instead of grading it
- Security: the address block also refuses `64:ff9b:1::/48` and IPv4-translated (`::ffff:0:a.b.c.d`) forms of blocked addresses
- `connect --insecure` says what was wrong with the certificate, as a warning in text and `trust_error` under `--json`
- A server leaf certificate that cannot be parsed, or no certificate at all, is an error instead of being skipped
- The timeout of `connect`, `grade`, `expiry`, `scan` and `fetch` is one deadline that includes STARTTLS, so a server trickling bytes cannot extend it
- New `report <scan.json> --out <file.html> [--previous <old.json>]` writes a self-contained HTML fleet report with what changed since an earlier scan
- New `openssl <args>` prints the `sslx` command for common `openssl` invocations without running anything. Exit code 1 if there is no equivalent
- New `jwt <token> --key <pem|jwks>` verifies a signature and `exp`/`nbf` (RS256, RS384, RS512, PS256, ES256, ES384, EdDSA). `none` and HMAC are refused. Exit code 1 outside the validity period, 3 if not authentic. `SSLX_JWT_LEEWAY_SECS` allows clock skew
- New `diff <a> <b>` compares the certificate chains of two hosts or files field by field. Exit code 1 if they differ. `SSLX_DIFF_TIMEOUT` sets the timeout in seconds (default 10)
- Security: the `mcp` address block is now enforced on the address actually dialled, so a name that resolves differently the second time (DNS rebinding) cannot get past it. `SSLX_DIAL_GUARD=metadata|private` applies the same rule to any command
- New `fetch <host> [--out file]` saves the certificate chain a server presents, trusted or not, and never overwrites a file. `SSLX_FETCH_TIMEOUT` sets the timeout in seconds (default 10)
- New `asn1 <file>` prints the DER structure without showing key material, bounded by `SSLX_ASN1_MAX_BYTES`, `SSLX_ASN1_MAX_DEPTH` and `SSLX_ASN1_MAX_NODES`
- New `doctor <host>` diagnoses a TLS server stage by stage and says how to fix each problem. Exit code 1 if a stage fails. Tunable with `SSLX_DOCTOR_TIMEOUT_SECS`, `SSLX_DOCTOR_WARN_DAYS` and `SSLX_DOCTOR_MIN_RSA_BITS`
- `check` and `scan` take `--format text|sarif|junit|ndjson` for CI reports. It cannot be combined with `--json`
- Security: when the chain is not enforced (`--insecure`, `grade`, `expiry`), the server must still prove it holds the key of the certificate it presents. Handshake signatures were accepted unchecked before
- IPv6 addresses now parse correctly: `::1`, `[::1]` and `[::1]:443` work with host commands
- `connect`, `grade` and `expiry` take `--starttls smtp|imap|pop3|postgres`, tunable with `SSLX_STARTTLS_MAX_LINE` and `SSLX_STARTTLS_MAX_LINES`
- `connect`, `grade` and `expiry` take `--ca <file>` to trust a private CA instead of the public roots. `connect` and `grade` take `--cert` and `--key` for mutual TLS
- `extract` and `convert` read OpenSSL 3 default PKCS12 files as well as legacy ones, and verify the MAC
- New `check <files> --policy <file>` tests certificate files against a JSON policy, exit code 1 on violations
- New `scan <hosts> [--from file] [--policy file]` checks many hosts in parallel (`--concurrency` or `SSLX_SCAN_CONCURRENCY`, default 8), exit code 1 if any host is not ok
- Added a GitHub Action that installs a checksum-verified release binary, a non-root Dockerfile, and examples (see `docs/integrations.md`)
- New `mcp` runs a read-only Model Context Protocol server over stdio with `inspect`, `verify`, `connect`, `grade` and `expiry` tools
- `mcp` adds a `doctor` tool and limits what a model can reach: files must be under `SSLX_MCP_ROOT` (default: the working directory), link-local and cloud metadata addresses are always refused, internal ranges too with `SSLX_MCP_BLOCK_PRIVATE`, and calls are bounded by the `SSLX_MCP_MAX_*` limits
- New `explain [code]` describes error and policy codes, and `schema [command]` describes commands, flags and JSON output shapes
- RSA key size is now read from the modulus, so weak keys are no longer reported as larger than they are
- Every `--json` output carries `schema_version`, with JSON Schemas published in `schema/v1`
- Under `--json`, failures print `{schema_version, error: {code, message, hint}}` on stdout instead of text on stderr, including command line usage errors. Exit codes are unchanged
- `verify`, `expiry` and `decode` add `error_code` and `hint` to their negative results
- `decode` recognises CSR files instead of failing to parse them as certificates
- Library: certificate parsing, TLS, chain and PKCS12 functions return the typed `sslx::error::Error` instead of `anyhow::Error`, and `VerifyResult` has a new `code` field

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
