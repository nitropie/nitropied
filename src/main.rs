//! `nitropied`: the appliance daemon.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(nitropied::run_daemon(args));
}
