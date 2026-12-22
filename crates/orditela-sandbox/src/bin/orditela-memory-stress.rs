//! Deterministic multi-process memory-pressure fixture used by the sandbox
//! integration tests. Each process touches real anonymous pages and retains
//! them while supervising the next generation.
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::thread::sleep;
use std::time::Duration;

const MIB: usize = 1024 * 1024;

fn allocate_mib(mib: usize) -> Vec<Vec<u8>> {
    let mut retained = Vec::with_capacity(mib);
    for index in 0..mib {
        let mut chunk = vec![0u8; MIB];
        // Fill every page with non-compressible xorshift bytes: a sparse or
        // repeating pattern could be compressed away and would not measure as
        // real physical footprint on Darwin.
        let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ ((index as u64 + 1) << 8);
        for byte in chunk.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        std::hint::black_box(chunk[0]);
        retained.push(chunk);
    }
    retained
}

fn spawn_child(
    child_mib: usize,
    grandchild_mib: usize,
    announce: bool,
) -> Option<std::process::Child> {
    if child_mib == 0 {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let mut command = std::process::Command::new(exe);
    command.args([
        child_mib.to_string(),
        grandchild_mib.to_string(),
        "0".to_owned(),
    ]);
    if announce {
        command.arg("--announce-pids");
    }
    Some(command.spawn().expect("start memory fixture child"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mib = args
        .first()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let child_mib = args
        .get(1)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let grandchild_mib = args
        .get(2)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let announce = args.get(3).is_some_and(|s| s == "--announce-pids");
    if announce {
        println!("{}", std::process::id());
    }
    let mut child = spawn_child(child_mib, grandchild_mib, announce);
    let retained = allocate_mib(mib);
    std::hint::black_box(&retained);
    if let Some(child) = child.as_mut() {
        let _ = child.wait();
    }
    loop {
        std::hint::black_box(&retained);
        sleep(Duration::from_secs(3600));
    }
}
