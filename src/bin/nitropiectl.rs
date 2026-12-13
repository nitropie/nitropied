//! `nitropiectl`: the operator CLI, a strict client of the nitropied socket.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(nitropied::ctl::run(args));
}
