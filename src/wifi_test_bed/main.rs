// SPDX-License-Identifier: Apache-2.0

mod cases;
mod cli;
mod platform;
mod protocol;
mod server;
mod station;

use std::{
    env,
    os::unix::process::CommandExt,
    process::{Command, ExitCode},
};

use nix::unistd::geteuid;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let command = match cli::parse(args.iter().skip(1).cloned()) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("wifi_test_bed: {error}\n");
            eprint!("{}", cli::help());
            return ExitCode::from(2);
        }
    };
    if matches!(command, cli::Command::Help) {
        print!("{}", cli::help());
        return ExitCode::SUCCESS;
    }
    if matches!(command, cli::Command::List) {
        cases::print_list();
        return ExitCode::SUCCESS;
    }
    if !geteuid().is_root() {
        return elevate(&args);
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("wifi_test_bed: failed to start async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        tokio::task::LocalSet::new()
            .run_until(async {
                match command {
                    cli::Command::Ap(options) => server::run(*options).await,
                    cli::Command::St(options) => station::run(options).await,
                    cli::Command::Help | cli::Command::List => {
                        unreachable!()
                    }
                }
            })
            .await
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("wifi_test_bed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn elevate(args: &[String]) -> ExitCode {
    let executable = match env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            eprintln!(
                "wifi_test_bed: cannot locate current executable: {error}"
            );
            return ExitCode::FAILURE;
        }
    };
    let mut command = Command::new("sudo");
    command.arg("env");
    for name in ["PATH", "HOME", "RUST_LOG", "RUST_BACKTRACE"] {
        if let Ok(value) = env::var(name) {
            command.arg(format!("{name}={value}"));
        }
    }
    let error = command.arg(executable).args(&args[1..]).exec();
    eprintln!(
        "wifi_test_bed: root privileges are required and `sudo` failed: \
         {error}"
    );
    ExitCode::FAILURE
}
