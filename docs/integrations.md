# Integrations

## GitHub Actions

The action at the repository root downloads a release binary, checks it against the release `SHA256SUMS`, adds `sslx` to `PATH` and, if `args` is set, runs it.

```yaml
- uses: glincker/sslx@main # prefer a release tag or commit SHA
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
