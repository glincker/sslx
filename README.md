# sslx

**openssl, but you don't have to google the flags.**

A single binary that handles certs, TLS connections, and all the stuff you normally need three different openssl invocations for. Built with Rust and [rustls](https://github.com/rustls/rustls), no system OpenSSL required.

[![crates.io](https://img.shields.io/crates/v/sslx.svg)](https://crates.io/crates/sslx)
[![CI](https://github.com/glincker/sslx/actions/workflows/ci.yml/badge.svg)](https://github.com/glincker/sslx/actions)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/glincker/sslx/blob/main/LICENSE)
[![Discord](https://img.shields.io/discord/829168897080557579?logo=discord&logoColor=white&label=discord&color=5865F2)](https://discord.gg/Ar5pcaZB99)

![sslx demo](demo.gif)

## Install

```bash
cargo install sslx
```

Prebuilt binaries for Linux (x86_64, aarch64), macOS (Intel, Apple Silicon) and Windows (x86_64) are on the [releases page](https://github.com/glincker/sslx/releases).

Homebrew (the tap formula can lag behind the latest release):
```bash
brew install glincker/tap/sslx
```

Or download directly:
```bash
# macOS (Apple Silicon)
curl -fsSL https://github.com/glincker/sslx/releases/latest/download/sslx-macos-aarch64 -o sslx && chmod +x sslx

# Linux (x86_64)
curl -fsSL https://github.com/glincker/sslx/releases/latest/download/sslx-linux-x86_64 -o sslx && chmod +x sslx
```

## TLS grade

Get a quick grade for a host's TLS setup from your terminal. It looks at one handshake, so it is not a full server scan:

```
$ sslx grade github.com

  ╭──────────────────────────────────────────╮
  │  github.com:443                  Grade: A+  │
  ╰──────────────────────────────────────────╯

  ✓ Protocol      TLS 1.3
  ✓ Cipher        TLS13_AES_128_GCM_SHA256 (AEAD)
  ✓ Certificate   Valid, 49 days remaining
  ✓ Key           ECDSA P-256 (256 bit)
  ✓ Hostname      github.com in SANs
  ✓ Chain         Complete (3 certs)
  ✓ ALPN          HTTP/2 supported
```

Checks protocol version, cipher strength, cert validity, key type, hostname matching, chain completeness, chain trust (public roots), and ALPN. Gives you a letter grade from A+ to F.

## Expiry check

Check cert expiry on a bunch of hosts at once:

```
$ sslx expiry google.com github.com cloudflare.com stripe.com

  Host                           Expires          Days  Status
  ────────────────────────────────────────────────────────────────
  ✓ google.com:443                 2026-06-15         61  OK
  ✓ github.com:443                 2026-06-03         49  OK
  ✓ cloudflare.com:443             2026-06-10         56  OK
  ✓ stripe.com:443                 2026-09-01        139  OK
```

Exit code 1 if anything expires within 7 days. Useful in cron jobs or CI pipelines.

## Inspect certificates

Read a PEM or DER cert file with colored output:

```
$ sslx inspect cert.pem

╭─ Certificate 1 of 1 ──────────────────────────────────╮
│  Subject:  CN=*.example.com                             │
│  Issuer:   CN=Let's Encrypt Authority X3                │
│  Serial:   0A:1B:2C:3D...                               │
│                                                         │
│  Valid:    2026-01-15 → 2026-04-15                      │
│  Expires:  ██░░░░░░░░  12 days remaining [!]            │
│                                                         │
│  Key:      ECDSA P-256 (256 bit)                        │
│  SANs:     *.example.com, example.com                   │
│  SHA-256:  AB:CD:EF:12:34...                            │
╰──────────────────────────────────────────────────────────╯
```

Handles multi-cert bundles too. Auto-detects PEM vs DER.

## Connect to a host

See the full TLS handshake details and cert chain for any host:

```
$ sslx connect example.com

Connection to example.com:443

  TLS 1.3 · TLS13_AES_256_GCM_SHA384
  ALPN: h2

  Chain:
  ╭─ Certificate 1 of 3 ─────────────────────────╮
  │  Subject:  CN=*.example.com                    │
  │  Valid:    61 days remaining ✓                 │
  │  Key:      ECDSA P-256 (256 bit)              │
  ╰────────────────────────────────────────────────╯
    ↓ signed by
  ╭─ Certificate 2 of 3 (CA) ────────────────────╮
  │  ...                                          │
  ╰────────────────────────────────────────────────╯
```

With `--insecure` the connection goes ahead and the reason it is not trusted is still shown (`trust_error` under `--json`).

## CI and containers

A GitHub Action, a Dockerfile and MCP client configuration are described in [docs/integrations.md](docs/integrations.md).

## Diagnose a server

```bash
sslx doctor example.com          # dns, tcp, tls, trust, hostname, expiry, key, with fixes
```

`SSLX_DOCTOR_TIMEOUT_SECS` (10), `SSLX_DOCTOR_WARN_DAYS` (30) and `SSLX_DOCTOR_MIN_RSA_BITS` (2048) set the limits. Exit code 1 if any stage fails.

## Fetch a chain and dump ASN.1

```bash
sslx fetch example.com --out chain.pem   # never overwrites; stdout without --out
sslx asn1 chain.pem                      # DER tree of a PEM or DER file
```

`SSLX_FETCH_TIMEOUT` (10 seconds) bounds `fetch`. `SSLX_ASN1_MAX_BYTES` (1048576), `SSLX_ASN1_MAX_DEPTH` (32) and `SSLX_ASN1_MAX_NODES` (10000) bound `asn1`.

## Compare two chains

```bash
sslx diff old.pem new.pem
sslx diff example.com staging.example.com:8443
```

Exit code 1 if they differ. Trust is not enforced, so untrusted chains can be compared. `SSLX_DIFF_TIMEOUT` (10 seconds) bounds each connection.

## Verify a JWT

```bash
sslx jwt "$TOKEN" --key public.pem
echo "$TOKEN" | sslx jwt - --key jwks.json
```

Accepts RS256, RS384, RS512, PS256, ES256, ES384 and EdDSA. `none` and HMAC are refused, and keys embedded in the token are ignored. Exit code 0 valid, 1 expired or not yet valid, 3 not authentic. A token without `exp` does not expire. Issuer and audience are not checked. `SSLX_JWT_LEEWAY_SECS` (0) allows clock skew.

## Translate openssl commands

```bash
sslx openssl x509 -in cert.pem -noout -text   # sslx inspect cert.pem
```

Only prints, nothing is run. Covers `x509`, `s_client`, `verify`, `req`, `pkcs12` and `asn1parse`. Flags without an equivalent are refused with exit code 1.

## HTML fleet report

```bash
sslx scan --from hosts.txt --json > today.json
sslx report today.json --out report.html --previous yesterday.json
```

The page is self-contained and runs no script. `--out` is overwritten.

## Private CAs, mutual TLS and STARTTLS

```bash
sslx connect internal.example:443 --ca ca.pem                            # trust only this CA
sslx connect internal.example:443 --cert client.pem --key client.key     # mutual TLS
sslx grade mail.example.com:587 --starttls smtp                          # smtp, imap, pop3, postgres
sslx expiry db.example.com:5432 --starttls postgres --ca ca.pem
```

`--ca` replaces the public roots, it does not add to them. With `--starttls`, give the port as `host:port`. `SSLX_STARTTLS_MAX_LINE` (default 4096) and `SSLX_STARTTLS_MAX_LINES` (default 256) bound what the server may send before TLS starts. The timeout covers the whole connection, STARTTLS included.

With `--ca`, `expiry` also checks that the certificate matches the host name. With `--cert` and `--key`, `grade` only grades a server it can verify, so the client certificate never reaches an untrusted one.

## Policy checks and scanning

```bash
sslx check server.pem --policy policy.json              # exit 1 on any violation
sslx scan example.com api.example.com --policy policy.json
sslx scan --from hosts.txt --concurrency 16 --json      # one host per line, # comments
sslx check server.pem --policy policy.json --format sarif > sslx.sarif
sslx explain certificate_untrusted                      # omit the code to list all
sslx schema check                                       # flags and JSON shape
```

`scan` reports a host as `untrusted` if the chain is not trusted or the certificate does not match the host name.

See [docs/integrations.md](docs/integrations.md#policy-files) for the policy format. `SSLX_SCAN_CONCURRENCY` sets the default parallelism (8).

## MCP server

`sslx mcp` serves the Model Context Protocol over stdio, with read-only `inspect`, `verify`, `connect`, `grade`, `doctor` and `expiry` tools. See [docs/integrations.md](docs/integrations.md#mcp) for client setup.

| Env var | Default | Limit |
|---|---|---|
| `SSLX_DIAL_GUARD` | unset | Any command: `metadata` or `private` refuses those addresses when dialling. `mcp` sets it for the commands it runs |
| `SSLX_MCP_ROOT` | working directory, unless that is `/`, the home directory or above it | File arguments must resolve under it |
| `SSLX_MCP_BLOCK_PRIVATE` | off | Also refuse loopback, private and other internal addresses |
| `SSLX_MCP_TIMEOUT_SECS` | 30 | Time per tool call |
| `SSLX_MCP_MAX_OUTPUT_BYTES` | 1048576 | Output of a tool call |
| `SSLX_MCP_MAX_REQUEST_BYTES` | 1048576 | Size of one request |
| `SSLX_MCP_MAX_FILE_BYTES` | 10485760 | Size of a certificate file |
| `SSLX_MCP_MAX_HOSTS` | 20 | Hosts in one `expiry` call |
| `SSLX_MCP_MAX_ARG_BYTES` | 4096 | Length of one argument |

## Generate certs

Self-signed cert for local dev in one command:

```bash
sslx generate --cn localhost --san "*.local,127.0.0.1"
```

Creates `cert.pem` and `key.pem` with EC P-256 by default. Also supports `ec384` and `ed25519`. Existing files are only overwritten with `--force`, and `key.pem` is readable by its owner only (Unix).

## Generate a CSR

```bash
sslx csr --cn example.com --san "*.example.com,api.example.com"
```

Creates `csr.pem` and `key.pem`. Submit the CSR to your CA. Existing files are only overwritten with `--force`, and `key.pem` is readable by its owner only (Unix).

## Convert between formats

```bash
sslx convert cert.pem --to der           # PEM to DER
sslx convert cert.der --to pem           # DER to PEM
sslx convert bundle.p12 --to pem         # PKCS12 to PEM
```

Auto-detects input format. An existing output file is only overwritten with `--force`.

## Check cert+key match

```
$ sslx match cert.pem key.pem

  ✓ Certificate and key match (ECDSA P-256 (256 bit))
```

No more comparing modulus hashes manually.

## Extract from PKCS12

```bash
sslx extract bundle.p12 --password mypass --out ./certs
```

Writes the leaf cert and intermediates to separate PEM files, and only overwrites them with `--force`. It reports whether a private key is present but does not extract it yet. PKCS12 reading handles both the OpenSSL 3 default (AES, SHA-256 MAC) and legacy encryption.

## Decode anything

Throw a file or a JWT token at it and sslx figures out what it is:

```
$ sslx decode eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...

  ✓ Detected: JSON Web Token (JWT)

    Header:   {"alg":"HS256","typ":"JWT"}
    Payload:  {"sub":"1234567890","name":"John","iat":1516239022}
    Expires:  in 3 hours
```

Also detects PEM certs, DER files, private keys, public keys, and CSRs.

## Verify a chain

```bash
sslx verify cert.pem --ca ca-bundle.pem
```

```
  ✓ Certificate is valid
    Chain:    complete (3 certs)
    Expiry:   328 days remaining
```

Tells you exactly what's wrong if it fails, with hints on how to fix it.

## openssl vs sslx

| What you're doing | openssl | sslx |
|---|---|---|
| Look at a cert | `openssl x509 -in cert.pem -text -noout` | `sslx inspect cert.pem` |
| TLS handshake | `openssl s_client -connect host:443 2>/dev/null \| openssl x509 -text` | `sslx connect host` |
| Verify chain | `openssl verify -CAfile ca.pem cert.pem` | `sslx verify cert.pem --ca ca.pem` |
| Self-signed cert | `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout key.pem -out cert.pem -days 365 -nodes -batch -subj "/CN=localhost"` | `sslx generate --cn localhost` |
| Create CSR | `openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout key.pem -out csr.pem -batch -subj "/CN=example.com"` | `sslx csr --cn example.com` |
| PEM to DER | `openssl x509 -in cert.pem -outform DER -out cert.der` | `sslx convert cert.pem --to der` |
| Check expiry | `echo \| openssl s_client -connect host:443 2>/dev/null \| openssl x509 -noout -enddate` | `sslx expiry host` |
| Cert+key match | `diff <(openssl x509 -noout -modulus -in cert.pem) <(openssl rsa -noout -modulus -in key.pem)` | `sslx match cert.pem key.pem` |
| TLS grade | (go to ssllabs.com) | `sslx grade host` |
| Decode JWT | (go to jwt.io) | `sslx decode <token>` |
| Verify JWT | (go to jwt.io) | `sslx jwt <token> --key public.pem` |

## JSON output

Every command supports `--json` for scripting and CI:

```bash
# check days until expiry
sslx connect example.com --json | jq '.chain.certificates[0].days_remaining'

# get the grade
sslx grade example.com --json | jq '.grade'

# list all SANs
sslx inspect cert.pem --json | jq '.certificates[0].sans'
```

### Stable contract

Each output carries `schema_version`, and the [JSON Schemas](schema/) are published per command. Under `--json`, failures are JSON too:

```bash
sslx inspect missing.pem --json | jq -r '.error.code'   # file_not_found
```

See [schema/README.md](schema/README.md) for every error code.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | cert expired or expiring, a `check` violation, or a `scan` host that is not ok |
| 2 | invalid command line arguments |
| 3 | chain untrusted |
| 5 | `decode` could not identify the input |
| 10 | other errors, such as a failed connection or an unreadable file |

## Benchmarks

Median of 10 runs on macOS M2:

| | sslx | openssl |
|---|---|---|
| inspect cert | 2.1ms | 9.4ms |
| generate cert | 1.7ms | 4.5ms |
| startup | 1.3ms | |

## Shell completions

```bash
sslx completions bash > /etc/bash_completion.d/sslx
sslx completions zsh > ~/.zsh/completions/_sslx
sslx completions fish > ~/.config/fish/completions/sslx.fish
```

## Community

Ask questions in [Discussions](https://github.com/glincker/sslx/discussions/categories/q-a), or join the GLINR Discord to share feedback or talk to other users. This project has its own forum channel, #sslx.

<a href="https://discord.gg/Ar5pcaZB99"><img src="https://discord.com/api/guilds/829168897080557579/widget.png?style=banner2" alt="Join the GLINR Discord" /></a>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bugs and feature requests go in [issues](https://github.com/glincker/sslx/issues), questions in [Discussions](https://github.com/glincker/sslx/discussions/categories/q-a).

## Security

Please [report vulnerabilities privately](https://github.com/glincker/sslx/security/advisories/new), not in a public issue. See [SECURITY.md](SECURITY.md).

## License

MIT
