# Integrations

## GitHub Actions

The action at the repository root downloads a release binary, checks it against the release `SHA256SUMS`, adds `sslx` to `PATH` and, if `args` is set, runs it.

```yaml
- uses: glincker/sslx@v0.6.0 # prefer a release tag or commit SHA
  with:
    args: |
      check
      certs/server.pem
      --policy
      policy.json
```

| Input | Default | Meaning |
| --- | --- | --- |
| `version` | `latest` | Release to install, such as `0.5.0` |
| `args` | empty | One argument per line. Shell globs and variables are not expanded |
| `sha256` | empty | Expected digest of the binary for your runner's platform |
| `working-directory` | `.` | Where `sslx` runs |

Outputs: `path` and `version`.

The release must include `SHA256SUMS`, and the version you pick must have the commands you call. `SHA256SUMS` comes from the same release as the binary, so it catches corrupt downloads, not a tampered release. Set `version` and `sha256` to pin an exact binary.

A full workflow is in [`examples/ci-workflow.yml`](../examples/ci-workflow.yml).

## Policy files

`sslx check <files> --policy policy.json` and `sslx scan <hosts> --policy policy.json` take a JSON policy. See [`examples/policy.json`](../examples/policy.json). Every field is optional and unknown fields are rejected.

| Field | Rule |
| --- | --- |
| `min_days_remaining` | Applies to every certificate in the chain |
| `allowed_keys` | List of `{ "type": "rsa" \| "ecdsa" \| "ed25519", "min_bits": n }`. Must not be empty |
| `forbid_self_signed` | Applies to the leaf and other non-CA certificates |
| `required_san_patterns` | Each must match a leaf SAN. `*` matches within one DNS label |
| `max_validity_days` | Applies to the leaf and other non-CA certificates |

## CI reports

`check` and `scan` take `--format text|sarif|junit|ndjson` (default `text`). Exit codes are the same in every format, and `--format` cannot be combined with `--json`.

```bash
sslx check certs/*.pem --policy policy.json --format sarif > sslx.sarif
sslx scan --from hosts.txt --format junit > sslx.xml
sslx scan --from hosts.txt --format ndjson   # one JSON object per line
```

## Doctor

`sslx doctor host[:port] --json` reports a `status` (`pass`, `warn`, `fail`, `skip`), a stable `code` and a `fix` for each stage. It exits 1 if any stage fails. `sslx explain <code>` describes a code. Limits: `SSLX_DOCTOR_TIMEOUT_SECS` (10), `SSLX_DOCTOR_WARN_DAYS` (30), `SSLX_DOCTOR_MIN_RSA_BITS` (2048).

## Fetch and ASN.1

`sslx fetch host[:port] --out chain.pem` saves the presented chain, leaf first. An untrusted chain is still saved, with a warning on stderr (`trusted` and `trust_error` under `--json`). `SSLX_FETCH_TIMEOUT` is in seconds (default 10).

`sslx asn1 file` prints offsets, lengths and tags. Octet strings, bit strings and large integers are never shown. Limits: `SSLX_ASN1_MAX_BYTES` (1048576), `SSLX_ASN1_MAX_DEPTH` (32, at most 256), `SSLX_ASN1_MAX_NODES` (10000).

## Docker

The image is built locally; none is published.

```bash
docker build -t sslx .
docker run --rm sslx grade github.com
docker run --rm -v "$PWD:/work:ro" sslx check server.pem --policy policy.json
```

It runs as a non-root user (uid 65532), so mounted files must be readable by that user.

## MCP

`sslx mcp` serves the Model Context Protocol over stdio. Add [`examples/mcp-client.json`](../examples/mcp-client.json) to your client's MCP configuration, with `sslx` on the client's `PATH`.

File arguments must resolve under `SSLX_MCP_ROOT`, by default the working directory. If that default is `/`, your home directory or a parent of it, file tools are refused, so set `SSLX_MCP_ROOT` to a project directory. Link-local and cloud metadata addresses are always refused; set `SSLX_MCP_BLOCK_PRIVATE=1` to refuse internal ranges too. The rule is checked again on the address each tool actually connects to (`SSLX_DIAL_GUARD`, set by `mcp` for its child commands), so DNS rebinding does not get past it.

To use the Docker image instead:

```json
{
  "mcpServers": {
    "sslx": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "sslx", "mcp"]
    }
  }
}
```
