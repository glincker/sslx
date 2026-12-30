//! Translates `openssl` invocations into `sslx` ones. It only prints: nothing is
//! executed and no file or host named in the arguments is touched.

use anyhow::Result;
use serde_json::{json, Value};

use crate::error::{Error, ErrorCode};

/// An sslx invocation (without the program name) and what differs from openssl.
struct Translation {
    args: Vec<String>,
    notes: Vec<String>,
}

impl Translation {
    fn new(command: &str) -> Self {
        Translation {
            args: vec![command.to_string()],
            notes: Vec::new(),
        }
    }

    fn arg(&mut self, value: impl Into<String>) {
        self.args.push(value.into());
    }

    fn note(&mut self, text: impl Into<String>) {
        self.notes.push(text.into());
    }

    /// A positional path or host that must not be read back as a flag.
    fn positional(&mut self, value: &str) {
        if value.len() > 1 && value.starts_with('-') {
            self.arg(format!("./{value}"));
        } else {
            self.arg(value);
        }
    }

    fn option(&mut self, flag: &str, value: &str) {
        if value.starts_with('-') {
            self.arg(format!("{flag}={value}"));
        } else {
            self.arg(flag);
            self.arg(value);
        }
    }
}

struct Options<'a> {
    found: Vec<(&'a str, &'a str)>,
}

impl<'a> Options<'a> {
    /// Anything outside `valued` and `bare` is refused, so no meaning is dropped silently.
    fn parse(
        args: &'a [String],
        valued: &[&str],
        bare: &[&str],
        positionals: &mut Vec<&'a str>,
    ) -> Result<Self, String> {
        let mut found = Vec::new();
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            if !arg.starts_with('-') || arg.len() == 1 {
                positionals.push(arg.as_str());
                continue;
            }
            // openssl accepts both -flag and --flag
            let name = arg.strip_prefix("--").unwrap_or(&arg[1..]);
            if valued.contains(&name) {
                let value = rest.next().ok_or(format!("`{arg}` needs a value"))?;
                found.push((name, value.as_str()));
            } else if bare.contains(&name) {
                found.push((name, ""));
            } else {
                return Err(format!("`{arg}` has no sslx equivalent"));
            }
        }
        Ok(Options { found })
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        self.found
            .iter()
            .rev()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| *v)
    }

    fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    fn all<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'a str> + 's {
        self.found
            .iter()
            .filter(move |(n, _)| *n == name)
            .map(|(_, v)| *v)
    }
}

fn no_positionals(positionals: &[&str]) -> Result<(), String> {
    match positionals.first() {
        Some(extra) => Err(format!("unexpected argument `{extra}`")),
        None => Ok(()),
    }
}

fn is_der(format: Option<&str>) -> Result<bool, String> {
    match format.map(str::to_ascii_lowercase).as_deref() {
        None | Some("pem") => Ok(false),
        Some("der") => Ok(true),
        Some(other) => Err(format!("format `{other}` is not supported")),
    }
}

fn x509(args: &[String]) -> Result<Translation, String> {
    const PRINT: &[&str] = &[
        "text",
        "subject",
        "issuer",
        "dates",
        "startdate",
        "enddate",
        "serial",
        "fingerprint",
        "sha256",
    ];
    let mut bare = PRINT.to_vec();
    bare.push("noout");
    let mut positionals = Vec::new();
    let opts = Options::parse(
        args,
        &["in", "out", "inform", "outform"],
        &bare,
        &mut positionals,
    )?;
    no_positionals(&positionals)?;

    let from_der = is_der(opts.get("inform"))?;
    let to_der = is_der(opts.get("outform"))?;
    let prints = PRINT.iter().any(|flag| opts.has(flag));

    if !opts.has("noout") && (from_der != to_der || opts.has("out")) {
        if prints {
            return Err("sslx cannot print fields and write a file in one command".into());
        }
        if from_der == to_der {
            return Err("sslx convert does not copy a file into the same format".into());
        }
        let input = opts.get("in").ok_or("sslx convert needs an -in file")?;
        let mut t = Translation::new("convert");
        t.positional(input);
        t.option("--to", if to_der { "der" } else { "pem" });
        match opts.get("out") {
            Some(out) => t.option("--out", out),
            None => t.note("sslx writes a file named after the input, not to stdout"),
        }
        return Ok(t);
    }

    let mut t = Translation::new("inspect");
    t.positional(opts.get("in").unwrap_or("-"));
    if prints {
        t.note("sslx inspect prints all certificate details, not only the requested fields");
    }
    Ok(t)
}

fn s_client(args: &[String]) -> Result<Translation, String> {
    let mut positionals = Vec::new();
    let opts = Options::parse(
        args,
        &[
            "connect",
            "servername",
            "alpn",
            "starttls",
            "CAfile",
            "cert",
            "key",
        ],
        &["showcerts", "brief", "quiet"],
        &mut positionals,
    )?;
    if positionals.len() > 1 {
        return Err(format!("unexpected argument `{}`", positionals[1]));
    }
    let target = opts
        .get("connect")
        .or(positionals.first().copied())
        .ok_or("s_client without -connect has no sslx equivalent")?;
    if target.starts_with('-') {
        return Err(format!("`{target}` is not a host"));
    }

    let mut t = Translation::new("connect");
    t.arg(target);
    if let Some(name) = opts.get("servername") {
        t.option("--sni", name);
    }
    if let Some(alpn) = opts.get("alpn") {
        t.option("--alpn", alpn);
    }
    if let Some(protocol) = opts.get("starttls") {
        if !["smtp", "imap", "pop3", "postgres"].contains(&protocol) {
            return Err(format!("STARTTLS for `{protocol}` is not supported"));
        }
        t.option("--starttls", protocol);
    }
    if let Some(ca) = opts.get("CAfile") {
        t.option("--ca", ca);
    }
    match (opts.get("cert"), opts.get("key")) {
        (Some(cert), Some(key)) => {
            t.option("--cert", cert);
            t.option("--key", key);
        }
        (None, None) => {}
        _ => return Err("sslx needs --cert and --key together, in separate files".into()),
    }
    if opts.has("showcerts") {
        t.note("to save the presented chain as PEM, use `sslx fetch HOST`");
    }
    t.note("sslx connect reports and exits, it does not open an interactive session");
    Ok(t)
}

fn verify(args: &[String]) -> Result<Translation, String> {
    let mut certs = Vec::new();
    let opts = Options::parse(args, &["CAfile"], &[], &mut certs)?;
    let ca = opts
        .get("CAfile")
        .ok_or("sslx verify needs -CAfile, it does not use the system store")?;
    let [cert] = certs[..] else {
        return Err("sslx verify checks exactly one certificate file".into());
    };
    let mut t = Translation::new("verify");
    t.positional(cert);
    t.option("--ca", ca);
    Ok(t)
}

fn key_type(opts: &Options) -> Result<&'static str, String> {
    let newkey = opts
        .get("newkey")
        .ok_or("only requests that create a new key (-newkey) can be translated")?;
    match newkey.to_ascii_lowercase().as_str() {
        "ed25519" => Ok("ed25519"),
        "ec" => {
            let curve = opts
                .all("pkeyopt")
                .find_map(|o| o.strip_prefix("ec_paramgen_curve:"));
            match curve {
                Some("prime256v1" | "P-256" | "secp256r1") => Ok("ec256"),
                Some("secp384r1" | "P-384") => Ok("ec384"),
                _ => Err("sslx generates EC keys on P-256 or P-384 only".into()),
            }
        }
        _ => Err(format!("sslx does not generate `{newkey}` keys")),
    }
}

fn common_name(subject: &str) -> Result<(String, bool), String> {
    let mut cn = None;
    let mut dropped = false;
    for part in subject.split('/').filter(|p| !p.is_empty()) {
        match part.split_once('=') {
            Some(("CN", value)) => cn = Some(value.to_string()),
            _ => dropped = true,
        }
    }
    cn.map(|cn| (cn, dropped))
        .ok_or_else(|| "-subj has no CN, which sslx requires".into())
}

fn alt_names(extension: &str) -> Result<Vec<&str>, String> {
    let list = extension
        .strip_prefix("subjectAltName=")
        .ok_or(format!("extension `{extension}` cannot be set with sslx"))?;
    list.split(',')
        .map(|entry| {
            let entry = entry.trim();
            entry
                .strip_prefix("DNS:")
                .or_else(|| entry.strip_prefix("IP:"))
                .ok_or(format!("SAN `{entry}` is not a DNS name or IP address"))
        })
        .collect()
}

fn req(args: &[String]) -> Result<Translation, String> {
    let mut positionals = Vec::new();
    let opts = Options::parse(
        args,
        &[
            "newkey", "pkeyopt", "keyout", "out", "subj", "addext", "days", "in", "inform",
        ],
        &[
            "new", "x509", "nodes", "noenc", "sha256", "text", "noout", "verify",
        ],
        &mut positionals,
    )?;
    no_positionals(&positionals)?;

    if let Some(input) = opts.get("in") {
        if opts.has("new") || opts.has("newkey") || opts.has("x509") || opts.has("out") {
            return Err("sslx cannot sign or rewrite an existing request".into());
        }
        let mut t = Translation::new("asn1");
        t.positional(input);
        t.note("sslx shows the raw ASN.1 structure and does not verify the CSR signature");
        return Ok(t);
    }

    let key_type = key_type(&opts)?;
    let subject = opts
        .get("subj")
        .ok_or("sslx does not prompt for a subject, pass -subj /CN=name")?;
    let (cn, dropped) = common_name(subject)?;
    let mut san = Vec::new();
    for extension in opts.all("addext") {
        san.extend(alt_names(extension)?);
    }

    let self_signed = opts.has("x509");
    let mut t = Translation::new(if self_signed { "generate" } else { "csr" });
    t.option("--cn", &cn);
    if !san.is_empty() {
        t.option("--san", &san.join(","));
    }
    if self_signed {
        // openssl req -x509 defaults to 30 days, sslx generate to 365
        t.option("--days", opts.get("days").unwrap_or("30"));
    }
    t.option("--key-type", key_type);

    if dropped {
        t.note("only CN is kept from -subj");
    }
    let written = if self_signed { "cert.pem" } else { "csr.pem" };
    if opts.has("out") || opts.has("keyout") {
        t.note(format!(
            "file names are fixed: sslx writes {written} and key.pem (--out sets the directory)"
        ));
    }
    if !opts.has("nodes") && !opts.has("noenc") {
        t.note("sslx writes the private key unencrypted");
    }
    Ok(t)
}

fn pkcs12(args: &[String]) -> Result<Translation, String> {
    let mut positionals = Vec::new();
    let opts = Options::parse(
        args,
        &["in", "out", "passin", "password"],
        &["nodes", "noenc"],
        &mut positionals,
    )?;
    no_positionals(&positionals)?;

    let input = opts.get("in").ok_or("sslx extract needs an -in file")?;
    let mut t = Translation::new("extract");
    t.positional(input);
    match opts.get("passin").map(|p| p.strip_prefix("pass:")) {
        Some(Some(password)) => t.option("--password", password),
        Some(None) => return Err("sslx takes the password only as -passin pass:VALUE".into()),
        None => t.note("add --password if the file is protected, sslx does not prompt"),
    }
    t.note("sslx writes separate cert, key and chain files (--out sets the directory)");
    Ok(t)
}

fn asn1parse(args: &[String]) -> Result<Translation, String> {
    let mut positionals = Vec::new();
    let opts = Options::parse(args, &["in", "inform"], &["i"], &mut positionals)?;
    no_positionals(&positionals)?;
    is_der(opts.get("inform"))?;
    let input = opts.get("in").ok_or("sslx asn1 needs an -in file")?;
    let mut t = Translation::new("asn1");
    t.positional(input);
    Ok(t)
}

fn translate(args: &[&String]) -> Result<Translation, String> {
    let rest: Vec<String> = args.iter().skip(1).map(|a| a.to_string()).collect();
    if args.iter().any(|a| a.chars().any(char::is_control)) {
        return Err("arguments contain control characters".into());
    }
    match args[0].as_str() {
        "x509" => x509(&rest),
        "s_client" => s_client(&rest),
        "verify" => verify(&rest),
        "req" => req(&rest),
        "pkcs12" => pkcs12(&rest),
        "asn1parse" => asn1parse(&rest),
        other => Err(format!("`openssl {other}` has no sslx equivalent")),
    }
}

/// POSIX shell quoting.
fn quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:,=@+".contains(c));
    if plain {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

pub fn run(args: &[String], json: bool) -> Result<i32> {
    // Trailing args swallow a late --json, and openssl has no such flag
    let json = json || args.iter().any(|a| a == "--json");
    let input: Vec<&String> = args
        .iter()
        .filter(|a| *a != "--json")
        .skip_while(|a| *a == "openssl")
        .collect();
    if input.is_empty() {
        return Err(
            Error::new(ErrorCode::InvalidArgument, "no openssl arguments given")
                .with_hint("Try `sslx openssl x509 -in cert.pem -noout -text`.")
                .into(),
        );
    }

    let result = translate(&input);
    let command = result.as_ref().ok().map(|t| {
        let words: Vec<String> = t.args.iter().map(|a| quote(a)).collect();
        format!("sslx {}", words.join(" "))
    });

    if json {
        let mut output = json!({ "openssl": input, "translated": result.is_ok() });
        match &result {
            Ok(t) => {
                output["command"] = json!(command);
                output["args"] = json!(t.args);
                output["notes"] = json!(t.notes);
            }
            Err(reason) => output["reason"] = Value::String(reason.clone()),
        }
        crate::output::json::print(&output)?;
    } else {
        match &result {
            Ok(t) => {
                // Only the command goes to stdout, so it can be captured
                println!("{}", command.unwrap_or_default());
                for note in &t.notes {
                    eprintln!("note: {note}");
                }
            }
            Err(reason) => eprintln!("no sslx equivalent: {reason}"),
        }
    }

    Ok(if result.is_ok() { 0 } else { 1 })
}
