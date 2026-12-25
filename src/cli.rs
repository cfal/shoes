use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::{Engine as _, general_purpose::STANDARD};
use log::debug;
use std::sync::Arc;
use std::time::Instant;
use tokio::runtime::Builder;

use crate::reality::generate_keypair;
use crate::shadowsocks::ShadowsocksCipher;
use crate::thread_util::set_num_threads;
use crate::{logging, process, uuid_util};

pub(crate) mod tendns_generator;

fn usage(arg0: &str) -> String {
    #[cfg(target_os = "linux")]
    let linux_commands = "    cleanup-tun                                    Recover owned managed-TUN state in this network namespace\n";
    #[cfg(not(target_os = "linux"))]
    let linux_commands = "";
    #[cfg(unix)]
    let signals = "    SIGHUP reloads configuration even with --no-reload.
    SIGINT/SIGTERM stop listeners and exit without waiting for TCP reload drains.";
    #[cfg(not(unix))]
    let signals = "    Ctrl-C stops listeners and exits without waiting for TCP reload drains.";
    format!(
        r#"{arg0} [OPTIONS] <config.yaml> [config.yaml...]

OPTIONS:
    -t, --threads NUM    Set the number of worker threads (default: CPU count)
    -l, --log-file PATH  Log to file (repeatable; "-" means stderr; default: stderr)
    -d, --dry-run        Validate config and certificates without starting listeners
    --no-reload          Disable automatic config reloading on file changes
    global_settings.reload_grace_secs sets the TCP reload drain deadline (default: 300)
    QUIC connections disconnect immediately on reload.
    -V                   Print the short version and exit
    --version            Print version, target, and compiler and exit
    -h, --help           Print this usage and exit

RESOURCE LIMITS:
    Optional YAML entry: - global_settings: {{ max_connections: 1024 }}
    Admission is unlimited unless configured. Only one global_settings entry is allowed.

COMMANDS:
    check <config.yaml>                            Validate configuration and exit
    version                                        Print version information
{linux_commands}{signals}
    generate-reality-keypair                       Generate a new Reality X25519 keypair
    generate-shadowsocks-2022-password <cipher>    Generate a Shadowsocks password
    generate-reality-mldsa65-keypair                Generate optional REALITY ML-DSA-65 keys
    generate-vless-user-id                         Generate a random VLESS/VMESS user ID (UUID v4)
    generate-vless-encryption [options]             Generate matched VLESS encryption credentials
      --auth x25519|mlkem768 (repeatable), --mode native|xorpub|random
      --rtt 0rtt|1rtt, --lifetime 600s|N-Ms|0s
    generate-tendns-txt [options]                  Generate an encrypted tendns TXT value
      --name OWNER, --entry LABEL:TYPE:VALUE (repeatable), --valid-for-secs N
      Reads the discovery key from TENDNS_KEY; default validity: 86400 seconds
"#
    )
}

fn print_usage_and_exit(arg0: &str) -> ! {
    eprint!("{}", usage(arg0));
    std::process::exit(1);
}

#[derive(Debug, PartialEq, Eq, Default)]
struct CliOptions {
    num_threads: usize,
    dry_run: bool,
    no_reload: bool,
    log_files: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    ShortVersion,
    Version,
    CleanupTun,
    GenerateTendnsTxt(Vec<String>),
    GenerateVlessEncryption(Vec<String>),
    GenerateRealityMldsa65Keypair,
    GenerateRealityKeypair,
    GenerateShadowsocks2022Password(Option<String>),
    GenerateVlessUserId,
    Run(Vec<String>),
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedArgs {
    options: CliOptions,
    command: Command,
}

fn parse_option_prefix(
    args: &mut std::vec::IntoIter<String>,
    options: &mut CliOptions,
) -> Result<Option<Command>, String> {
    while args
        .as_slice()
        .first()
        .is_some_and(|arg| arg.starts_with('-'))
    {
        match args.next().unwrap().as_str() {
            "--threads" | "-t" => {
                options.num_threads = match args
                    .next()
                    .ok_or("Missing threads argument.")?
                    .parse::<usize>()
                {
                    Ok(n) => n,
                    Err(e) => return Err(format!("Invalid thread count: {e}")),
                };
            }
            "--log-file" | "-l" => {
                options
                    .log_files
                    .push(args.next().ok_or("Missing log-file argument.")?);
            }
            "--dry-run" | "-d" => options.dry_run = true,
            "--no-reload" => options.no_reload = true,
            "-V" => return Ok(Some(Command::ShortVersion)),
            "--version" => return Ok(Some(Command::Version)),
            "--help" | "-h" => return Ok(Some(Command::Help)),
            other => return Err(format!("Invalid argument: {other}")),
        }
    }
    Ok(None)
}

fn parse_args(args: Vec<String>) -> Result<ParsedArgs, String> {
    let mut args = args.into_iter();
    let mut options = CliOptions::default();
    if let Some(command) = parse_option_prefix(&mut args, &mut options)? {
        return Ok(ParsedArgs { options, command });
    }

    // After check, options still apply but every other argument is a config path.
    if args.as_slice().first().is_some_and(|arg| arg == "check") {
        args.next();
        options.dry_run = true;
        if let Some(command) = parse_option_prefix(&mut args, &mut options)? {
            return Ok(ParsedArgs { options, command });
        }
        return Ok(ParsedArgs {
            options,
            command: Command::Run(args.collect()),
        });
    }

    let command = match args.as_slice().first().map(String::as_str) {
        Some("version") => Command::Version,
        Some("generate-tendns-txt") => Command::GenerateTendnsTxt(args.skip(1).collect()),
        Some("generate-vless-encryption") => {
            Command::GenerateVlessEncryption(args.skip(1).collect())
        }
        Some("generate-reality-mldsa65-keypair") => Command::GenerateRealityMldsa65Keypair,
        Some("generate-reality-keypair") => Command::GenerateRealityKeypair,
        Some("generate-shadowsocks-2022-password") => {
            Command::GenerateShadowsocks2022Password(args.nth(1))
        }
        Some("generate-vless-user-id") => Command::GenerateVlessUserId,
        Some("cleanup-tun") if cfg!(target_os = "linux") && !options.dry_run && args.len() == 1 => {
            Command::CleanupTun
        }
        _ => Command::Run(args.collect()),
    };
    Ok(ParsedArgs { options, command })
}

pub fn main() {
    std::process::exit(run());
}

struct FileLogShutdownGuard {
    writers: Vec<Arc<logging::FileLogWriter>>,
}

impl Drop for FileLogShutdownGuard {
    fn drop(&mut self) {
        let deadline = Instant::now() + logging::FILE_LOG_FLUSH_TIMEOUT;
        for writer in &self.writers {
            let _ = writer.shutdown_timeout(deadline.saturating_duration_since(Instant::now()));
        }
    }
}

fn run() -> i32 {
    let mut raw_args = std::env::args();
    let arg0 = raw_args.next().unwrap();
    let ParsedArgs { options, command } = match parse_args(raw_args.collect()) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("{error}");
            print_usage_and_exit(&arg0);
        }
    };

    match &command {
        Command::Help => {
            print!("{}", usage(&arg0));
            return 0;
        }
        Command::ShortVersion => {
            println!("shoes {}", env!("SHOES_VERSION"));
            return 0;
        }
        Command::Version => {
            println!("shoes {}", env!("SHOES_VERSION"));
            println!("target: {}", env!("SHOES_TARGET"));
            println!("compiler: {}", env!("SHOES_COMPILER"));
            return 0;
        }
        _ => {}
    }

    let CliOptions {
        mut num_threads,
        dry_run,
        no_reload,
        log_files,
    } = options;

    let directives = logging::resolve_directives();
    let mut writers: Vec<Box<dyn logging::LogWriter>> = Vec::new();
    let mut file_log_guard = FileLogShutdownGuard {
        writers: Vec::new(),
    };
    writers.push(Box::new(crate::control::logs::Writer));

    if log_files.is_empty() || log_files.iter().any(|p| p == "-") {
        writers.push(Box::new(logging::StderrWriter));
    }
    for path in &log_files {
        if path == "-" {
            continue;
        }
        match logging::FileLogWriter::new(path) {
            Ok(writer) => {
                let writer = Arc::new(writer);
                file_log_guard.writers.push(writer.clone());
                writers.push(Box::new(writer));
            }
            Err(e) => {
                eprintln!("Failed to open log file {path}: {e}");
                return 1;
            }
        }
    }

    if let Err(error) = logging::init_multi_logger(writers, directives) {
        eprintln!("Failed to initialize logger: {error}");
        return 1;
    }

    let run_configs = match command {
        Command::GenerateTendnsTxt(sub_args) => {
            match tendns_generator::generate(&sub_args) {
                Ok(txt) => println!("{txt}"),
                Err(error) => {
                    eprintln!("Tendns TXT generation failed: {error:#}");
                    return 1;
                }
            }
            return 0;
        }
        Command::GenerateVlessEncryption(sub_args) => {
            match crate::vless::encryption::generator::generate(&sub_args) {
                Ok((encryption, decryption)) => {
                    println!("encryption: {encryption}");
                    println!("decryption: {}", *decryption);
                }
                Err(error) => {
                    eprintln!("VLESS encryption generation failed: {error}");
                    return 1;
                }
            }
            return 0;
        }
        Command::GenerateRealityMldsa65Keypair => {
            match crate::reality::generate_mldsa65_keypair() {
                Ok((seed, verify)) => {
                    println!("mldsa65_seed: {seed}");
                    println!("mldsa65_verify: {verify}");
                }
                Err(error) => {
                    eprintln!("ML-DSA-65 key generation failed: {error}");
                    return 1;
                }
            }
            return 0;
        }
        Command::GenerateRealityKeypair => {
            let (private_key, public_key) = generate_keypair().unwrap();
            println!(
                "--------------------------------------------------------------------------------"
            );
            println!("REALITY private key: {}", private_key);
            println!("REALITY public key: {}", public_key);
            println!(
                "--------------------------------------------------------------------------------"
            );
            return 0;
        }
        Command::GenerateShadowsocks2022Password(cipher) => {
            match cipher.as_deref() {
                Some(c) => {
                    // Strip 2022-blake3- prefix if present for cipher lookup
                    let base_cipher = match c.strip_prefix("2022-blake3-") {
                        Some(b) => b,
                        None => {
                            eprintln!(
                                "Password generation is only necessary for shadowsocks 2022 ciphers."
                            );
                            return 1;
                        }
                    };
                    match base_cipher.parse::<ShadowsocksCipher>() {
                        Ok(cipher) => {
                            let rng = SystemRandom::new();
                            let mut key_bytes = vec![0u8; cipher.key_len()];
                            rng.fill(&mut key_bytes).expect("RNG failed");
                            let password = STANDARD.encode(&key_bytes);
                            println!(
                                "--------------------------------------------------------------------------------"
                            );
                            println!("Cipher: {}", c);
                            println!("Password: {}", password);
                            println!(
                                "--------------------------------------------------------------------------------"
                            );
                        }
                        Err(_) => {
                            eprintln!("Unknown cipher: {}", c);
                            eprintln!("Supported shadowsocks 2022 ciphers:");
                            eprintln!("  2022-blake3-aes-128-gcm");
                            eprintln!("  2022-blake3-aes-256-gcm");
                            eprintln!("  2022-blake3-chacha20-poly1305");
                            return 1;
                        }
                    }
                }
                None => {
                    eprintln!(
                        "Usage: {} generate-shadowsocks-2022-password <cipher>",
                        arg0
                    );
                    eprintln!("Supported shadowsocks 2022 ciphers:");
                    eprintln!("  2022-blake3-aes-128-gcm");
                    eprintln!("  2022-blake3-aes-256-gcm");
                    eprintln!("  2022-blake3-chacha20-poly1305");
                    return 1;
                }
            }
            return 0;
        }
        Command::GenerateVlessUserId => {
            let uuid = uuid_util::generate_uuid();
            println!(
                "--------------------------------------------------------------------------------"
            );
            println!("VLESS/VMESS User ID: {}", uuid);
            println!(
                "--------------------------------------------------------------------------------"
            );
            return 0;
        }
        Command::CleanupTun => None,
        Command::Run(configs) => Some(configs),
        Command::Help | Command::ShortVersion | Command::Version => unreachable!(),
    };
    let cleanup_tun = run_configs.is_none();
    let mut args = run_configs.unwrap_or_default();

    if args.is_empty() && !cleanup_tun {
        println!("No config specified, assuming loading from file config.shoes.yaml");
        args.push("config.shoes.yaml".to_string())
    }

    if dry_run {
        println!("Starting dry run.");
    }

    if num_threads == 0 {
        num_threads = std::cmp::max(
            2,
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
        );
        debug!("Runtime threads: {num_threads}");
    } else {
        println!("Using custom thread count ({num_threads})");
    }

    // Used by QUIC to figure out the number of endpoints.
    // TODO: can we pass it in instead?
    set_num_threads(num_threads);

    let mut builder = if num_threads == 1 {
        Builder::new_current_thread()
    } else {
        let mut mt = Builder::new_multi_thread();
        mt.worker_threads(num_threads);
        mt
    };

    let runtime = builder
        .enable_io()
        .enable_time()
        .build()
        .expect("Could not build tokio runtime");

    let result = runtime.block_on(async {
        #[cfg(target_os = "linux")]
        if cleanup_tun {
            return crate::desktop::cleanup().await;
        }
        process::run(args, dry_run, no_reload).await
    });
    let code = match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("shoes: {error}");
            1
        }
    };
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn run_case(dry_run: bool, num_threads: usize, configs: &[&str]) -> Result<ParsedArgs, String> {
        Ok(ParsedArgs {
            options: CliOptions {
                dry_run,
                num_threads,
                ..CliOptions::default()
            },
            command: Command::Run(strings(configs)),
        })
    }

    #[test]
    fn argument_lists_map_to_expected_actions() {
        let cases: Vec<(&str, Vec<&str>, Result<ParsedArgs, String>)> = vec![
            (
                "long help",
                vec!["--help"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::Help,
                }),
            ),
            (
                "short help",
                vec!["-h"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::Help,
                }),
            ),
            (
                "help ignores trailing invalid flag",
                vec!["--help", "--bogus"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::Help,
                }),
            ),
            (
                "unknown option",
                vec!["--bogus"],
                Err("Invalid argument: --bogus".into()),
            ),
            (
                "missing threads",
                vec!["--threads"],
                Err("Missing threads argument.".into()),
            ),
            (
                "missing log file",
                vec!["-l"],
                Err("Missing log-file argument.".into()),
            ),
            (
                "short version",
                vec!["-V"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::ShortVersion,
                }),
            ),
            (
                "long version",
                vec!["--version"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::Version,
                }),
            ),
            (
                "version subcommand",
                vec!["version"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::Version,
                }),
            ),
            (
                "version subcommand after options",
                vec!["-l", "out.log", "version"],
                Ok(ParsedArgs {
                    options: CliOptions {
                        log_files: strings(&["out.log"]),
                        ..CliOptions::default()
                    },
                    command: Command::Version,
                }),
            ),
            (
                "version as second config",
                vec!["a.yaml", "version"],
                run_case(false, 0, &["a.yaml", "version"]),
            ),
            (
                "check version treats version as config",
                vec!["check", "version"],
                run_case(true, 0, &["version"]),
            ),
            (
                "check check treats check as config",
                vec!["check", "check"],
                run_case(true, 0, &["check"]),
            ),
            (
                "check generate-reality-keypair treats it as config",
                vec!["check", "generate-reality-keypair"],
                run_case(true, 0, &["generate-reality-keypair"]),
            ),
            (
                "check options then subcommand-named config",
                vec!["check", "-t", "1", "version"],
                run_case(true, 1, &["version"]),
            ),
            (
                "check options then generator-named config",
                vec!["check", "-l", "out.log", "generate-vless-user-id"],
                Ok(ParsedArgs {
                    options: CliOptions {
                        dry_run: true,
                        log_files: strings(&["out.log"]),
                        ..CliOptions::default()
                    },
                    command: Command::Run(strings(&["generate-vless-user-id"])),
                }),
            ),
            ("dry run flag alone", vec!["-d"], run_case(true, 0, &[])),
            (
                "check alias with following option",
                vec!["check", "-t", "1", "a.yaml"],
                run_case(true, 1, &["a.yaml"]),
            ),
            (
                "check subcommand after options",
                vec!["-t", "1", "check", "a.yaml"],
                run_case(true, 1, &["a.yaml"]),
            ),
            (
                "check as second config",
                vec!["a.yaml", "check"],
                run_case(false, 0, &["a.yaml", "check"]),
            ),
            (
                "reality keypair after log option",
                vec!["-l", "out.log", "generate-reality-keypair"],
                Ok(ParsedArgs {
                    options: CliOptions {
                        log_files: strings(&["out.log"]),
                        ..CliOptions::default()
                    },
                    command: Command::GenerateRealityKeypair,
                }),
            ),
            (
                "reality keypair after dry run option",
                vec!["-d", "generate-reality-keypair"],
                Ok(ParsedArgs {
                    options: CliOptions {
                        dry_run: true,
                        ..CliOptions::default()
                    },
                    command: Command::GenerateRealityKeypair,
                }),
            ),
            (
                "config named reality keypair subcommand",
                vec!["a.yaml", "generate-reality-keypair"],
                run_case(false, 0, &["a.yaml", "generate-reality-keypair"]),
            ),
            (
                "config named mldsa keypair subcommand",
                vec!["a.yaml", "generate-reality-mldsa65-keypair"],
                run_case(false, 0, &["a.yaml", "generate-reality-mldsa65-keypair"]),
            ),
            (
                "config named vless user id subcommand",
                vec!["a.yaml", "generate-vless-user-id"],
                run_case(false, 0, &["a.yaml", "generate-vless-user-id"]),
            ),
            (
                "config named ss password subcommand",
                vec![
                    "a.yaml",
                    "generate-shadowsocks-2022-password",
                    "2022-blake3-aes-256-gcm",
                ],
                run_case(
                    false,
                    0,
                    &[
                        "a.yaml",
                        "generate-shadowsocks-2022-password",
                        "2022-blake3-aes-256-gcm",
                    ],
                ),
            ),
            (
                "mldsa keypair subcommand",
                vec!["generate-reality-mldsa65-keypair"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::GenerateRealityMldsa65Keypair,
                }),
            ),
            (
                "vless user id subcommand",
                vec!["generate-vless-user-id"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::GenerateVlessUserId,
                }),
            ),
            (
                "ss password with cipher",
                vec![
                    "generate-shadowsocks-2022-password",
                    "2022-blake3-aes-256-gcm",
                ],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::GenerateShadowsocks2022Password(Some(
                        "2022-blake3-aes-256-gcm".into(),
                    )),
                }),
            ),
            (
                "ss password without cipher",
                vec!["generate-shadowsocks-2022-password"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::GenerateShadowsocks2022Password(None),
                }),
            ),
            (
                "vless encryption forwards own flags",
                vec!["generate-vless-encryption", "--auth", "x25519"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::GenerateVlessEncryption(strings(&["--auth", "x25519"])),
                }),
            ),
            (
                "tendns txt forwards own flags",
                vec!["generate-tendns-txt", "--name", "example.com"],
                Ok(ParsedArgs {
                    options: CliOptions::default(),
                    command: Command::GenerateTendnsTxt(strings(&["--name", "example.com"])),
                }),
            ),
            (
                "vless encryption as second config",
                vec!["a.yaml", "generate-vless-encryption"],
                run_case(false, 0, &["a.yaml", "generate-vless-encryption"]),
            ),
            (
                "cleanup tun first after options",
                vec!["-l", "-", "cleanup-tun"],
                Ok(ParsedArgs {
                    options: CliOptions {
                        log_files: strings(&["-"]),
                        ..CliOptions::default()
                    },
                    command: if cfg!(target_os = "linux") {
                        Command::CleanupTun
                    } else {
                        Command::Run(strings(&["cleanup-tun"]))
                    },
                }),
            ),
            (
                "dry run cleanup tun is a config",
                vec!["--dry-run", "-t", "1", "cleanup-tun"],
                run_case(true, 1, &["cleanup-tun"]),
            ),
            (
                "check cleanup tun is a config",
                vec!["check", "-t", "1", "cleanup-tun"],
                run_case(true, 1, &["cleanup-tun"]),
            ),
            (
                "no config defaults to empty run configs",
                vec!["--no-reload"],
                Ok(ParsedArgs {
                    options: CliOptions {
                        no_reload: true,
                        ..CliOptions::default()
                    },
                    command: Command::Run(Vec::new()),
                }),
            ),
        ];

        for (name, args, expected) in cases {
            let actual = parse_args(strings(&args));
            assert_eq!(actual, expected, "case {name}: args {args:?}");
        }

        let invalid_threads = parse_args(strings(&["-t", "two"]));
        assert!(
            invalid_threads
                .as_ref()
                .is_err_and(|error| error.starts_with("Invalid thread count: ")),
            "unexpected result: {invalid_threads:?}"
        );
    }
}
