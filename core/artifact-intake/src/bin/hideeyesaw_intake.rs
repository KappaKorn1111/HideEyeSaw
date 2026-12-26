//! HideEyeSaw intake CLI — JSON-in / JSON-out command runner.

use hideeyesaw_artifact_intake::{run_command, IntakeCommand};
use std::env;
use std::io::{self, Read};
use std::process::ExitCode;

fn main() -> ExitCode {
    // The default hook prints the panic message, which could quote evidence content.
    std::panic::set_hook(Box::new(|info| {
        eprintln!(
            "internal error at {}",
            info.location()
                .map_or_else(String::new, ToString::to_string)
        );
    }));
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: hideeyesaw-intake <command-json-file|->");
        eprintln!("reads an IntakeCommand JSON document and prints CommandResult JSON");
        return ExitCode::from(2);
    }
    let input_path = args[0].as_str();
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

    let command: IntakeCommand = match serde_json::from_str(&raw) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("invalid command JSON: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = run_command(command);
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
