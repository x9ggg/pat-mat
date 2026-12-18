//! `patmat-rs`: single executable serving the resident per-user daemon (`patmat daemon run`),
//! native MCP stdio server (`patmat mcp`), and thin CLI client commands.

mod cli;
mod client;
mod daemon;
mod doctor;
mod install;
#[cfg(unix)]
mod linux_auth;
mod manage;
mod mcp;
mod paths;
mod selftest;
mod service;
#[cfg(unix)]
mod service_linux;
mod service_macos;
mod sys;
#[cfg(unix)]
mod sys_linux;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = cli::run(&args);
    std::process::exit(code);
}
