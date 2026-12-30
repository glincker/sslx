# `--json` contract

Every `--json` output carries `schema_version` (currently `1`). The JSON Schema (draft 2020-12) for each command is in [`v1/`](v1/).

- New fields may be added within a version, so ignore fields you do not know.
- Removing, renaming or retyping a field raises `schema_version`.
- `expiry` prints an array, so each row carries `schema_version`. With no hosts the array is empty.
- `completions`, `manpage` and `mcp` do not produce this JSON.
- `check` exits `1` when `passed` is false. `scan` exits `1` when any row has a `status` other than `ok` (`expired`, `untrusted`, `violations` or `error`). A failed row carries `error`, `error_code` and `hint`.
- `explain` also lists policy violation codes and the `doctor` stage codes.

## Failures

A command that cannot produce its result prints this on stdout, and nothing on stderr:

```json
{ "schema_version": 1, "error": { "code": "file_not_found", "message": "...", "hint": "..." } }
```

Match on `code`. The wording of `message` and `hint` may change.

Exit codes: `2` for `usage`, `10` for every other envelope.

Three commands report a negative result in their normal shape, where `error` stays a string and `error_code` and `hint` sit beside it: `verify` (exit 3), `expiry` rows with status `Error` (exit 1) and `decode` with `detected: "unknown"` (exit 5).

## Error codes

| Code | Meaning |
|------|---------|
| `usage` | The command line could not be parsed |
| `invalid_argument` | An argument value is not acceptable |
| `unsupported` | The requested operation is not supported |
| `file_not_found` | An input file does not exist |
| `read_failed` | An input could not be read |
| `write_failed` | An output could not be written |
| `key_exists` | A private key already exists at the output path |
| `invalid_input` | The input is not a readable certificate, key or token |
| `pkcs12_failed` | A PKCS12 file could not be parsed, decrypted or used |
| `dns_failed` | The host name could not be resolved |
| `connect_failed` | The TCP connection failed |
| `timeout` | The connection timed out |
| `tls_handshake_failed` | The TLS handshake failed |
| `certificate_untrusted` | The server certificate was rejected |
| `cert_expired` | A certificate in the chain has expired |
| `cert_not_yet_valid` | A certificate in the chain is not yet valid |
| `untrusted_issuer` | No chain leads to a root in the CA bundle |
| `bad_signature` | A certificate signature does not verify |
| `invalid_chain` | The chain breaks a certificate constraint |
| `unknown_format` | `decode` could not detect the format |
| `internal` | An unexpected failure |
