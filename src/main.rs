use clap::Parser;

mod cli;

fn main() {
    let cli = cli::Cli::parse();
    if let Err(error) = cli::run(cli) {
        eprintln!("rampart: {error}");
        std::process::exit(1);
    }
}
