#![forbid(unsafe_code)]

use std::io;
use std::path::Path;

fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let (Some(dir), None) = (args.next(), args.next()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected STATE_DIR",
        ));
    };
    let host = orditela_headless::HeadlessHost::open(Path::new(&dir)).map_err(io::Error::other)?;
    orditela_sdk::runtime::serve(host)
}
