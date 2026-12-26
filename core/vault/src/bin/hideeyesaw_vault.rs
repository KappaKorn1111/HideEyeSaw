//! HideEyeSaw vault CLI — JSON-in / JSON-out command runner for local operators.

use hideeyesaw_domain::AuditLog;
use hideeyesaw_vault::{
    run_command, EncryptionConfig, KeyMaterial, MemoryKeyProvider, Vault, VaultCommand,
};
use std::env;
use std::io::{self, Read};
use std::process::ExitCode;
use std::sync::Arc;

fn main() -> ExitCode {
    let mut args = env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() {
        eprintln!(
            "usage: hideeyesaw-vault <vault-root> [--fixture-plaintext] <command-json-file|->"
        );
        eprintln!("reads a VaultCommand JSON document and prints CommandResult JSON");
        return ExitCode::from(2);
    }
    let root = args.remove(0);
    let mut fixture = false;
    if args.first().map(String::as_str) == Some("--fixture-plaintext") {
        fixture = true;
        args.remove(0);
    }
    let input_path = args.first().map_or("-", String::as_str);
    let mut raw = String::new();
    if input_path == "-" {
        if io::stdin().read_to_string(&mut raw).is_err() {
            eprintln!("failed to read stdin");
            return ExitCode::FAILURE;
        }
    } else if let Ok(text) = std::fs::read_to_string(input_path) {
        raw = text;
    } else {
        eprintln!("failed to read command file");
        return ExitCode::FAILURE;
    }

    let command: VaultCommand = match serde_json::from_str(&raw) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("invalid command JSON: {err}");
            return ExitCode::FAILURE;
        }
    };

    let audit = AuditLog::new();
    let keys = Arc::new(MemoryKeyProvider::new(
        "cli-memory-key-ref",
        KeyMaterial::random(),
        1,
    ));

    let result = match command {
        VaultCommand::InitializeVault { root: cmd_root } => {
            let enc = if fixture {
                EncryptionConfig::synthetic_fixture_plaintext()
            } else {
                EncryptionConfig::production_required("cli-memory-key-ref", "memory")
            };
            match Vault::initialize_vault(cmd_root, enc, keys, audit, 64 * 1024 * 1024) {
                Ok(vault) => {
                    let inspection = vault.inspect_vault().ok();
                    hideeyesaw_vault::command_result(
                        "initialize_vault",
                        Ok(serde_json::json!({
                            "initialized": true,
                            "inspection": inspection,
                        })),
                    )
                }
                Err(err) => hideeyesaw_vault::command_result("initialize_vault", Err(err)),
            }
        }
        other => match Vault::open(&root, keys, audit, 64 * 1024 * 1024) {
            // `--fixture-plaintext` only affects initialize; open uses persisted config.
            Ok(mut vault) => run_command(&mut vault, other),
            Err(err) => hideeyesaw_vault::command_result("open_vault", Err(err)),
        },
    };

    match serde_json::to_string_pretty(&result) {
        Ok(text) => {
            println!("{text}");
            if result.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(_) => ExitCode::FAILURE,
    }
}
