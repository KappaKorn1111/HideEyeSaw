//! HideEyeSaw policy engine CLI.
//!
//! Usage: `hideeyesaw-policy <authorization-db> <command-json-file|->`

use hideeyesaw_policy::{run_command, AuthorizationServices, PolicyCommand};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let (Some(database), Some(path)) = (args.next(), args.next()) else {
        eprintln!("usage: hideeyesaw-policy <authorization-db> <command-json-file|->");
        return ExitCode::from(2);
    };

    let raw = if path == "-" {
        let mut buf = String::new();
        if let Err(err) = io::stdin().read_to_string(&mut buf) {
            eprintln!("failed to read stdin: {err}");
            return ExitCode::from(2);
        }
        buf
    } else {
        match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("failed to read {path}: {err}");
                return ExitCode::from(2);
            }
        }
    };

    let command: PolicyCommand = match serde_json::from_str(&raw) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("invalid command JSON: {err}");
            return ExitCode::from(2);
        }
    };

    let services = match AuthorizationServices::open(&database) {
        Ok(services) => services,
        Err(err) => {
            eprintln!("failed to open authorization database: {err}");
            return ExitCode::from(2);
        }
    };
    let result = run_command(&services, command);
    match serde_json::to_string_pretty(&result) {
        Ok(text) => {
            println!("{text}");
            if result.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("failed to serialize result: {err}");
            ExitCode::from(2)
        }
    }
}
