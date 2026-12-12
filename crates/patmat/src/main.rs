//! `patmat-rs`: single executable serving both the resident per-user daemon (`patmat daemon run`)
//! and thin client invocations (`who`, `daemon status|stop|restart`, MCP bridge helpers).

mod cli;
mod client;
mod daemon;
mod doctor;
mod paths;
mod sys;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = cli::run(&args);
    std::process::exit(code);
}
