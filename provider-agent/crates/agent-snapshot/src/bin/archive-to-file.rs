//! Test bridge: archive a volume to an ARCHIVE_V1 stream file.
//! Usage: archive-to-file <volume dir> <output file>

use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: archive-to-file <volume dir> <output file>");
        std::process::exit(2);
    }
    let out = File::create(&args[2]).expect("create output");
    let mut w = BufWriter::new(out);
    if let Err(e) = agent_snapshot::archive::archive_to(Path::new(&args[1]), &mut w) {
        eprintln!("archive: {e}");
        std::process::exit(1);
    }
    use std::io::Write;
    w.flush().expect("flush");
}
