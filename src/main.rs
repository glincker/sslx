use clap::{Args, CommandFactory, Parser, Subcommand};
use std::process;

use sslx::cert::starttls::Protocol;
use sslx::cert::tls::TlsOptions;
use sslx::error::{ErrorCode, ErrorReport};
use sslx::output::util::parse_host_port;
use sslx::{commands, output};

#[derive(Parser)]
#[command(
    name = "sslx",
    about = "The modern way to work with certificates and TLS",
    version,
    after_help = "Examples:\n  \
        sslx inspect cert.pem          Read a certificate file\n  \
        sslx inspect -                 Read a certificate from stdin\n  \
        sslx connect google.com        Test TLS connection\n  \
        sslx verify cert.pem --ca ca   Validate certificate chain\n  \
        sslx generate --cn localhost   Create a self-signed cert"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Output as JSON
    #[arg(long, global = true)]
    json: bool,

    /// Verbose output
    #[arg(long, global = true)]
    verbose: bool,

    /// Disable colored output
    #[arg(long, global = true)]
    no_color: bool,
}

#[derive(Args)]
struct ClientCert {
    /// Client certificate chain for mutual TLS (PEM or DER)
    #[arg(long, requires = "key")]
    cert: Option<String>,

    /// Private key for --cert (unencrypted PEM or DER)
    #[arg(long, requires = "cert")]
    key: Option<String>,
}

impl ClientCert {
    fn paths(&self) -> Option<(&str, &str)> {
        self.cert.as_deref().zip(self.key.as_deref())
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Read and display certificate file details
    Inspect {
        /// Path to certificate file (PEM or DER), or - to read from stdin
        file: String,
    },

    /// Test TLS connection and show certificate chain
    Connect {
        /// Hostname or host:port to connect to
        host: String,

        /// Override SNI hostname
        #[arg(long)]
        sni: Option<String>,

        /// ALPN protocols (comma-separated)
        #[arg(long)]
        alpn: Option<String>,

        /// Connection timeout in seconds
        #[arg(long, default_value = "10")]
        timeout: u64,

        /// Skip certificate verification (still shows issues)
        #[arg(long)]
        insecure: bool,

        /// Trust only the CAs in this file, instead of the public roots
        #[arg(long, conflicts_with = "insecure")]
        ca: Option<String>,

        #[command(flatten)]
        client: ClientCert,

        /// Upgrade a plaintext connection first (give the port as host:port)
        #[arg(long, value_enum)]
        starttls: Option<Protocol>,
    },

    /// Validate certificate against CA bundle
    Verify {
        /// Path to certificate to verify
        cert: String,

        /// Path to CA bundle or certificate
        #[arg(long)]
        ca: String,
    },

    /// Generate a self-signed certificate for local development
    Generate {
        /// Common Name
        #[arg(long, default_value = "localhost")]
        cn: String,

        /// Subject Alternative Names (comma-separated)
        #[arg(long, value_delimiter = ',')]
        san: Vec<String>,

        /// Validity period in days
        #[arg(long, default_value = "365")]
        days: u32,

        /// Key type: ec256 (default), ec384, ed25519
        #[arg(long, default_value = "ec256")]
        key_type: String,

        /// Output directory
        #[arg(short, long, default_value = ".")]
        out: String,

        /// Overwrite existing output files, including the private key
        #[arg(long)]
        force: bool,
    },

    /// Convert between certificate formats (PEM, DER, PKCS12)
    Convert {
        /// Input file path
        input: String,

        /// Target format: pem, der, pkcs12
        #[arg(long)]
        to: String,

        /// Private key file (required for PKCS12 export)
        #[arg(long)]
        key: Option<String>,

        /// Password for PKCS12
        #[arg(long)]
        password: Option<String>,

        /// Output file path (auto-generated if omitted)
        #[arg(short, long)]
        out: Option<String>,

        /// Overwrite an existing output file
        #[arg(long)]
        force: bool,
    },

    /// Check if a certificate and private key match
    #[command(name = "match")]
    Match {
        /// Path to certificate file
        cert: String,

        /// Path to private key file
        key: String,
    },

    /// Extract cert, key, and chain from a PKCS12 file
    Extract {
        /// Path to .p12/.pfx file
        input: String,

        /// PKCS12 password
        #[arg(long)]
        password: Option<String>,

        /// Output directory
        #[arg(short, long, default_value = ".")]
        out: String,

        /// Overwrite existing output files
        #[arg(long)]
        force: bool,
    },

    /// Generate a Certificate Signing Request (CSR)
    Csr {
        /// Common Name
        #[arg(long)]
        cn: String,

        /// Subject Alternative Names (comma-separated)
        #[arg(long, value_delimiter = ',')]
        san: Vec<String>,

        /// Key type: ec256 (default), ec384, ed25519
        #[arg(long, default_value = "ec256")]
        key_type: String,

        /// Output directory
        #[arg(short, long, default_value = ".")]
        out: String,

        /// Overwrite existing output files, including the private key
        #[arg(long)]
        force: bool,
    },

    /// Auto-detect and decode any crypto file (cert, key, CSR, JWT)
    Decode {
        /// File path, inline string (e.g., JWT token), or - to read from stdin
        input: String,
    },

    /// TLS security grade (A+ to F) like SSL Labs
    Grade {
        /// Hostname or host:port
        host: String,

        /// Judge trust against the CAs in this file, instead of the public roots
        #[arg(long)]
        ca: Option<String>,

        #[command(flatten)]
        client: ClientCert,

        /// Upgrade a plaintext connection first (give the port as host:port)
        #[arg(long, value_enum)]
        starttls: Option<Protocol>,
    },

    /// Check certificate expiry across multiple hosts
    Expiry {
        /// One or more hostnames (or host:port)
        hosts: Vec<String>,

        /// Also fail hosts whose chain does not lead to a CA in this file
        #[arg(long)]
        ca: Option<String>,

        /// Upgrade a plaintext connection first (give the port as host:port)
        #[arg(long, value_enum)]
        starttls: Option<Protocol>,
    },

    /// Generate shell completions
    #[command(hide = true)]
    Completions {
        /// Shell type: bash, zsh, fish, powershell
        shell: clap_complete::Shell,
    },

    /// Explain an error or finding code
    Explain {
        /// Code such as usage or dns_failed; omit to list all
        code: Option<String>,
    },

    /// Describe commands, flags and JSON output shapes
    Schema {
        /// Limit to one command
        command: Option<String>,
    },

    /// Check certificate files against a policy
    Check {
        /// Certificate files
        #[arg(required = true)]
        files: Vec<String>,

        /// Policy file (JSON)
        #[arg(long)]
        policy: String,

        /// Report format: text, sarif, junit or ndjson
        #[arg(long, default_value = "text")]
        format: String,
    },

    /// Check many hosts in parallel
    Scan {
        /// Hosts or host:port
        targets: Vec<String>,

        /// File with one target per line
        #[arg(long)]
        from: Option<String>,

        /// Parallel connections
        #[arg(long)]
        concurrency: Option<usize>,

        /// Policy file (JSON) applied to each chain
        #[arg(long)]
        policy: Option<String>,

        /// Report format: text, sarif, junit or ndjson
        #[arg(long, default_value = "text")]
        format: String,
    },

    /// Run as an MCP server over stdio, for AI agents
    Mcp,

    /// Diagnose what is wrong with a host and how to fix it
    Doctor {
        /// Hostname or host:port
        host: String,
    },

    /// Save the certificate chain a server presents
    Fetch {
        /// Hostname or host:port
        host: String,

        /// Output PEM file, stdout when omitted
        #[arg(short, long)]
        out: Option<String>,
    },

    /// Show the ASN.1 structure of a PEM or DER file
    Asn1 {
        /// Input file
        file: String,
    },

    /// Compare the certificates of two hosts or files
    Diff {
        /// First host, host:port or certificate file
        left: String,

        /// Second host, host:port or certificate file
        right: String,
    },

    /// Verify a JWT signature
    Jwt {
        /// Token, or - to read stdin
        token: String,

        /// Public key (PEM) or JWKS file
        #[arg(long)]
        key: String,
    },

    /// Translate an openssl command into the sslx one
    Openssl {
        /// The openssl arguments
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Turn scan JSON into a self-contained HTML report
    Report {
        /// File from `sslx scan --json`
        input: String,

        /// Output HTML file
        #[arg(short, long)]
        out: String,

        /// Earlier scan to show changes against
        #[arg(long)]
        previous: Option<String>,
    },

    /// Generate man page
    #[command(hide = true)]
    Manpage,
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => usage_error(e),
    };
    let json = cli.json;

    let exit_code = match run(cli) {
        Ok(code) => code,
        Err(e) if json => {
            output::json::print_error(&ErrorReport::from_chain(e.as_ref()));
            10
        }
        Err(e) => {
            let use_color = output::colors::should_color();
            if use_color {
                eprintln!(
                    "\n  {}{}error:{} {}",
                    output::colors::BOLD_RED,
                    output::box_chars::CROSS,
                    output::colors::RESET,
                    e
                );
            } else {
                eprintln!("\n  error: {}", e);
            }

            // Print cause chain
            let mut source: Option<&dyn std::error::Error> = e.source();
            while let Some(cause) = source {
                if use_color {
                    eprintln!(
                        "    {}{}{}",
                        output::colors::DIM,
                        cause,
                        output::colors::RESET
                    );
                } else {
                    eprintln!("    {}", cause);
                }
                source = cause.source();
            }
            eprintln!();

            10 // usage/general error
        }
    };

    process::exit(exit_code);
}

/// clap failed before `--json` was parsed, so look for the flag by hand.
fn usage_error(e: clap::Error) -> ! {
    let wants_json = std::env::args_os()
        .skip(1)
        .take_while(|a| a != "--")
        .any(|a| a == "--json");
    // --help and --version are not failures
    if !wants_json || !e.use_stderr() {
        e.exit();
    }

    let rendered = e.render().to_string();
    let message = if e.kind() == clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        "missing command or argument".to_string()
    } else {
        let first = rendered.split("\n\n").next().unwrap_or_default();
        first.trim_start_matches("error: ").trim().to_string()
    };
    output::json::print_error(&ErrorReport {
        code: ErrorCode::Usage,
        message,
        hint: ErrorCode::Usage.hint().to_string(),
    });
    process::exit(e.exit_code());
}

fn run(cli: Cli) -> anyhow::Result<i32> {
    match cli.command {
        Commands::Inspect { file } => {
            commands::inspect::run(&file, cli.json, cli.verbose, cli.no_color)
        }
        Commands::Connect {
            host,
            sni,
            alpn,
            timeout,
            insecure,
            ca,
            client,
            starttls,
        } => {
            let tls = TlsOptions::load(ca.as_deref(), client.paths(), starttls)?;
            let (host, port) = parse_host_port(&host);
            let alpn_protos: Option<Vec<String>> =
                alpn.map(|a| a.split(',').map(|s| s.trim().to_string()).collect());
            commands::connect::run(commands::connect::ConnectOptions {
                host: &host,
                port,
                sni: sni.as_deref(),
                alpn: alpn_protos.as_deref(),
                timeout,
                insecure,
                tls: &tls,
                json: cli.json,
                no_color: cli.no_color,
            })
        }
        Commands::Verify { cert, ca } => commands::verify::run(&cert, &ca, cli.json, cli.no_color),
        Commands::Generate {
            cn,
            san,
            days,
            key_type,
            out,
            force,
        } => commands::generate::run(
            &cn,
            &san,
            days,
            &key_type,
            &out,
            force,
            cli.json,
            cli.no_color,
        ),
        Commands::Convert {
            input,
            to,
            key,
            password,
            out,
            force,
        } => commands::convert::run(
            &input,
            &to,
            key.as_deref(),
            password.as_deref(),
            out.as_deref(),
            force,
            cli.json,
            cli.no_color,
        ),
        Commands::Match { cert, key } => {
            commands::match_cmd::run(&cert, &key, cli.json, cli.no_color)
        }
        Commands::Extract {
            input,
            password,
            out,
            force,
        } => commands::extract::run(
            &input,
            password.as_deref(),
            &out,
            force,
            cli.json,
            cli.no_color,
        ),
        Commands::Csr {
            cn,
            san,
            key_type,
            out,
            force,
        } => commands::csr::run(&cn, &san, &key_type, &out, force, cli.json, cli.no_color),
        Commands::Decode { input } => commands::decode::run(&input, cli.json, cli.no_color),
        Commands::Grade {
            host,
            ca,
            client,
            starttls,
        } => {
            let tls = TlsOptions::load(ca.as_deref(), client.paths(), starttls)?;
            let (host, port) = parse_host_port(&host);
            commands::grade::run(&host, port, &tls, cli.json, cli.no_color)
        }
        Commands::Expiry {
            hosts,
            ca,
            starttls,
        } => {
            let tls = TlsOptions::load(ca.as_deref(), None, starttls)?;
            commands::expiry::run(&hosts, &tls, cli.json, cli.no_color)
        }
        Commands::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "sslx", &mut std::io::stdout());
            Ok(0)
        }
        Commands::Explain { code } => {
            commands::explain::run(code.as_deref(), cli.json, cli.no_color)
        }
        Commands::Schema { command } => commands::schema::run(command.as_deref(), cli.json),
        Commands::Check {
            files,
            policy,
            format,
        } => commands::check::run(&files, &policy, &format, cli.json, cli.no_color),
        Commands::Scan {
            targets,
            from,
            concurrency,
            policy,
            format,
        } => commands::scan::run(
            &targets,
            from.as_deref(),
            concurrency,
            policy.as_deref(),
            &format,
            cli.json,
            cli.no_color,
        ),
        Commands::Mcp => commands::mcp::run(),
        Commands::Diff { left, right } => {
            commands::diff::run(&left, &right, cli.json, cli.no_color)
        }
        Commands::Jwt { token, key } => commands::jwt::run(&token, &key, cli.json),
        Commands::Openssl { args } => commands::openssl::run(&args, cli.json),
        Commands::Report {
            input,
            out,
            previous,
        } => commands::report::run(&input, &out, previous.as_deref(), cli.json),
        Commands::Doctor { host } => {
            let (host, port) = parse_host_port(&host);
            commands::doctor::run(&host, port, cli.json, cli.no_color)
        }
        Commands::Fetch { host, out } => {
            let (host, port) = parse_host_port(&host);
            commands::fetch::run(&host, port, out.as_deref(), cli.json)
        }
        Commands::Asn1 { file } => commands::asn1::run(&file, cli.json),
        Commands::Manpage => {
            let cmd = Cli::command();
            let man = clap_mangen::Man::new(cmd);
            man.render(&mut std::io::stdout())?;
            Ok(0)
        }
    }
}
