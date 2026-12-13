//! `orditela-shim`: the detached execution daemon. `run` serves one
//! domain over a durable Unix socket plus a WAL event log; `host-sim`
//! is a synthetic host that spawns a detached daemon and exits
//! immediately, used to prove the daemon outlives a real host exit.
#![deny(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use orditela_core::EffectId;
mod memory_scope;

use orditela_shim::{
    Descriptor, Event, EventKind, MemoryGovernanceContract, Wal, encode_event, endpoint,
    spawn_detached,
};

#[cfg(unix)]
use std::os::unix::net::UnixListener;

/// The Windows named-pipe listener: `CreateNamedPipeW` instances bound
/// at `\\.\pipe\orditela-<id>` and connected one client at a time, each
/// handed to [`serve`] as an owned `File`. The only `unsafe` in this
/// crate is the three-function Win32 boundary below.
#[cfg(windows)]
#[allow(unsafe_code)]
mod pipe {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::FromRawHandle as _;

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;
    const ERROR_PIPE_CONNECTED: u32 = 535;

    unsafe extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buffer_size: u32,
            in_buffer_size: u32,
            default_timeout: u32,
            security_attributes: *const core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn ConnectNamedPipe(
            pipe: *mut core::ffi::c_void,
            overlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn GetLastError() -> u32;
    }

    fn wide(name: &OsStr) -> Vec<u16> {
        name.encode_wide().chain(Some(0)).collect()
    }

    /// Bind one instance of the named pipe and block until a client
    /// connects; the connected pipe is returned as an owned `File`.
    pub(crate) fn accept(name: &OsStr) -> io::Result<File> {
        let handle = unsafe {
            CreateNamedPipeW(
                wide(name).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                0, // PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT
                PIPE_UNLIMITED_INSTANCES,
                8192,
                8192,
                0,
                std::ptr::null(),
            )
        };
        if handle.is_null() || handle == (-1isize) as *mut core::ffi::c_void {
            return Err(io::Error::last_os_error());
        }
        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
        if connected == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            let error = io::Error::last_os_error();
            unsafe { File::from_raw_handle(handle) }; // closes the pipe
            return Err(error);
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    }
}

const USAGE: &str = "\
orditela-shim: detached execution daemon with durable reattach

  orditela-shim run --dir DIR [--id ID] [--domain NAME] [--events N]
      serve one domain: bind DIR/ID.sock, append events.wal, register ID.desc
  orditela-shim host-sim --dir DIR --shim BIN [--domain NAME] [--events N]
      synthetic host: spawn a detached daemon then exit immediately
  orditela-shim exec [--memory-soft BYTES] [--memory-hard BYTES]
      [--memory-priority-weight N] [--host-headroom BYTES] [--receipt PATH] -- PROGRAM [ARGS...]
      delegate one process tree under declarative memory governance
";

const OUTCOME_LOG: &str = "outcome.log";

/// The execution-plane state every attached host serializes through:
/// the WAL is written before broadcast, replay serves only events past
/// the host's cursor, and watchers see every later event in order.
struct Hub {
    state: Mutex<State>,
    done: AtomicBool,
}

struct State {
    wal: Wal,
    history: Vec<Event>,
    seq: u64,
    watchers: Vec<Sender<Event>>,
}

impl Hub {
    /// Persist then broadcast one event under the next sequence number.
    fn emit(&self, effect: &EffectId, kind: EventKind, payload: Vec<u8>) {
        let mut state = self.state.lock().unwrap();
        state.seq += 1;
        let event = Event {
            seq: state.seq,
            effect: effect.clone(),
            kind,
            payload,
        };
        if state.wal.append(&event).is_err() {
            return;
        }
        state.history.push(event.clone());
        state
            .watchers
            .retain(|sink| sink.send(event.clone()).is_ok());
    }

    /// Reattach a host at `last_seq`: the backlog is exactly the events
    /// past the cursor, plus a live subscription unless the workload
    /// already finished.
    fn attach(&self, last_seq: u64) -> (Vec<Event>, Option<Receiver<Event>>) {
        let mut state = self.state.lock().unwrap();
        let backlog: Vec<Event> = state
            .history
            .iter()
            .filter(|event| event.seq > last_seq)
            .cloned()
            .collect();
        if self.done.load(Ordering::SeqCst) {
            (backlog, None)
        } else {
            let (sender, receiver) = channel();
            state.watchers.push(sender);
            (backlog, Some(receiver))
        }
    }

    /// Mark the workload finished; attached readers see the stream end
    /// and future attaches replay the WAL backlog then `END`.
    fn finish(&self) {
        self.done.store(true, Ordering::SeqCst);
        self.state.lock().unwrap().watchers.clear();
    }
}

/// The synthetic workload: `count` output events at a steady pace, with
/// one non-idempotent external effect in the middle — the write commits
/// to `outcome.log` (the external oracle), its reply is "lost" into an
/// `indoubt` event, and the read-only receipt lookup settles it exactly
/// once under the original `EffectId`.
fn workload(hub: &Hub, dir: &Path, domain: &str, count: u64) {
    let run_effect = EffectId {
        domain: domain.to_owned(),
        run: 1,
        attempt: 1,
        ordinal: 1,
    };
    let run_output = EffectId {
        domain: domain.to_owned(),
        run: 1,
        attempt: 1,
        ordinal: 0,
    };
    let middle = count / 2 + 1;
    for index in 1..=count {
        if index == middle {
            // The external side effect commits before its reply is lost.
            if let Ok(mut oracle) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(OUTCOME_LOG))
            {
                let _ = oracle.write_all(b"1\n");
                let _ = oracle.sync_data();
            }
            hub.emit(&run_effect, EventKind::InDoubt, b"reply lost".to_vec());
            // Receipt lookup by the original identity settles it once.
            let committed = std::fs::read_to_string(dir.join(OUTCOME_LOG))
                .map(|text| text.lines().count() == 1)
                .unwrap_or(false);
            if committed {
                hub.emit(&run_effect, EventKind::Settled, b"committed".to_vec());
            }
        }
        hub.emit(
            &run_output,
            EventKind::Output,
            format!("tick-{index}").into_bytes(),
        );
        thread::sleep(Duration::from_millis(35));
    }
    hub.emit(&run_output, EventKind::Finished, Vec::new());
    hub.finish();
}

fn serve<S: Read + Write>(mut stream: S, hub: Arc<Hub>) {
    let mut request = String::new();
    let cursor = {
        let mut reader = BufReader::new(&mut stream);
        if reader.read_line(&mut request).is_err() {
            return;
        }
        let parts: Vec<&str> = request.split_whitespace().collect();
        match parts.as_slice() {
            ["ATTACH", cursor] | ["REATTACH", cursor] => cursor.parse::<u64>().unwrap_or(0),
            _ => return,
        }
    };
    let (backlog, live) = hub.attach(cursor);
    for event in &backlog {
        if stream
            .write_all(encode_event(event).as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .is_err()
        {
            return;
        }
    }
    if let Some(live) = live {
        while let Ok(event) = live.recv() {
            if stream
                .write_all(encode_event(&event).as_bytes())
                .and_then(|()| stream.write_all(b"\n"))
                .is_err()
            {
                return;
            }
        }
    }
    let _ = stream.write_all(b"END\n");
    let _ = stream.flush();
}

#[cfg(unix)]
fn run_daemon(dir: &Path, id: &str, domain: &str, count: u64) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let socket = endpoint(dir, id);
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    let (wal, history) = Wal::open(dir)?;
    let seq = history.iter().map(|event| event.seq).max().unwrap_or(0);
    let hub = Arc::new(Hub {
        state: Mutex::new(State {
            wal,
            history,
            seq,
            watchers: Vec::new(),
        }),
        done: AtomicBool::new(false),
    });
    Descriptor::register(dir, id, std::process::id(), &socket)?;

    let worker = {
        let hub = hub.clone();
        let dir = dir.to_path_buf();
        let domain = domain.to_owned();
        thread::spawn(move || workload(&hub, &dir, &domain, count))
    };
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let hub = hub.clone();
                thread::spawn(move || serve(stream, hub));
            }
            Err(_) => break,
        }
    }
    Descriptor::unregister(dir, id);
    let _ = std::fs::remove_file(&socket);
    let _ = worker.join();
    Ok(())
}

/// The Windows daemon: identical hub, WAL and workload, with the
/// endpoint bound as `\\.\pipe\orditela-<id>` instead of a Unix socket.
#[cfg(windows)]
fn run_daemon(dir: &Path, id: &str, domain: &str, count: u64) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let socket = endpoint(dir, id);
    let (wal, history) = Wal::open(dir)?;
    let seq = history.iter().map(|event| event.seq).max().unwrap_or(0);
    let hub = Arc::new(Hub {
        state: Mutex::new(State {
            wal,
            history,
            seq,
            watchers: Vec::new(),
        }),
        done: AtomicBool::new(false),
    });
    Descriptor::register(dir, id, std::process::id(), &socket)?;

    let worker = {
        let hub = hub.clone();
        let dir = dir.to_path_buf();
        let domain = domain.to_owned();
        thread::spawn(move || workload(&hub, &dir, &domain, count))
    };
    while let Ok(stream) = pipe::accept(socket.as_os_str()) {
        let hub = hub.clone();
        thread::spawn(move || serve(stream, hub));
    }
    Descriptor::unregister(dir, id);
    let _ = worker.join();
    Ok(())
}

fn parse_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn memory_contract(args: &[String]) -> Result<MemoryGovernanceContract, String> {
    let weight = MemoryGovernanceContract::bytes(
        arg(args, "--memory-priority-weight"),
        parse_env("ORDITELA_MEMORY_PRIORITY_WEIGHT"),
        1,
    )?;
    if weight == 0 {
        return Err("memory priority weight must be non-zero".to_owned());
    }
    Ok(MemoryGovernanceContract {
        priority_weight: weight,
        host_headroom_bytes: MemoryGovernanceContract::bytes(
            arg(args, "--host-headroom"),
            parse_env("ORDITELA_HOST_HEADROOM_BYTES"),
            4 * 1024 * 1024 * 1024,
        )?,
        soft_cap_bytes: MemoryGovernanceContract::bytes(
            arg(args, "--memory-soft"),
            parse_env("ORDITELA_MEMORY_SOFT_CAP_BYTES"),
            64 * 1024 * 1024,
        )?,
        hard_cap_bytes: MemoryGovernanceContract::bytes(
            arg(args, "--memory-hard"),
            parse_env("ORDITELA_MEMORY_HARD_CAP_BYTES"),
            96 * 1024 * 1024,
        )?,
    })
}

fn write_budget_receipt(
    receipt: Option<&Path>,
    contract: MemoryGovernanceContract,
    resident_bytes: u64,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let json = contract.receipt_json(resident_bytes, reason);
    if let Some(path) = receipt {
        std::fs::write(path, format!("{json}\n"))
            .map_err(|error| format!("failed to write the requested budget receipt: {error}"))?;
    }
    println!("{json}");
    Ok(())
}

fn managed_exec(args: &[String]) -> Result<u8, Box<dyn std::error::Error>> {
    let Some(separator) = args.iter().position(|part| part == "--") else {
        return Err("exec requires -- followed by the delegated program".into());
    };
    let shim_args = &args[..separator];
    let contract = memory_contract(shim_args)?;
    if contract.soft_cap_bytes > contract.hard_cap_bytes {
        return Err("memory soft cap must not exceed the hard cap".into());
    }
    let program = args
        .get(separator + 1)
        .ok_or("exec requires a delegated program after --")?;
    let receipt = arg(shim_args, "--receipt").map(PathBuf::from);

    #[cfg(any(unix, windows))]
    {
        let exit = memory_scope::exec_in_shared_scope(contract, program, &args[separator + 2..])?;
        if let Some((resident_bytes, reason)) = exit.budget {
            write_budget_receipt(receipt.as_deref(), contract, resident_bytes, &reason)?;
            return Ok(75);
        }
        Ok(exit.code)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let mut command = std::process::Command::new(program);
        command.args(&args[separator + 2..]);

        let adapter = orditela_sandbox::platform()?;
        let manifest = orditela_shell::CapManifest {
            name: "orditela-shim-exec".to_owned(),
            brokers: Default::default(),
            ceiling: 0,
            handlers: Default::default(),
            floor: Default::default(),
            bindings: Default::default(),
        };
        // Keep the session binding alive for the execution even though the
        // governor only needs its shared observability state.
        let session = orditela_shell::Session::admit(manifest, 1);
        let mut governor = orditela_shell::MemoryGovernor::new(
            adapter,
            session.shared(),
            Duration::from_millis(50),
        );
        governor.set_host_headroom_bytes(contract.host_headroom_bytes);
        let output = governor.admit_process(
            1,
            orditela_shell::ProcessMemoryContract {
                priority_weight: contract.priority_weight,
                min_floor_bytes: 0,
                soft_cap_bytes: contract.soft_cap_bytes,
                hard_cap_bytes: contract.hard_cap_bytes,
                reclaim_policy: orditela_core::ReclaimPolicy::YieldThenEvict,
            },
            &command,
        )?;
        // The data plane is independently forwarded while the governor samples
        // only scalar sideband controls. Neither plane can starve the other.
        let forwarding = output.forward();
        let interval = governor.interval();
        let mut terminal_evidence = None;
        loop {
            // A partial control failure does not erase actions the platform already
            // accepted. In particular, an eviction accepted after a failed cap retry
            // must still become the resource receipt requested by the orchestrator.
            let actions = match governor.control_cycle() {
                Ok(actions) => actions,
                Err(failure) => failure.into_parts().1,
            };
            if let Some(eviction) = actions.iter().find_map(|action| match action {
                orditela_core::MemoryControlAction::EvictTree(receipt) if receipt.frame == 1 => {
                    Some(*receipt)
                }
                _ => None,
            }) {
                terminal_evidence =
                    Some((eviction.resident_bytes, format!("{:?}", eviction.reason)));
            }
            if terminal_evidence.is_none()
                && let Ok(measured) = governor.memory_measurement(1)
                && let Some(reason) = measured.exceeded
            {
                terminal_evidence = Some((measured.resident_bytes, format!("{reason:?}")));
            }
            if terminal_evidence.is_some() {
                break;
            }
            if !governor.process_alive(1)? {
                // `try_wait` finalizes the platform leaf and may have consumed the
                // terminal measurement after the last successful control sample.
                // Read that cached evidence instead of reducing the death to the
                // root process's generic signal status.
                if let Ok(measured) = governor.memory_measurement(1)
                    && let Some(reason) = measured.exceeded
                {
                    terminal_evidence = Some((measured.resident_bytes, format!("{reason:?}")));
                }
                break;
            }
            thread::sleep(interval);
        }

        if let Some((resident_bytes, reason)) = terminal_evidence {
            // Terminal OOM evidence can describe a descendant while the root is
            // still alive. Kill the remaining tree before waiting so receipt
            // finalization cannot hang behind an innocent survivor.
            let terminated = governor.terminate_process_tree(1).is_ok();
            if terminated {
                let _ = governor.wait_process(1);
                let _ = forwarding.wait();
            }
            write_budget_receipt(receipt.as_deref(), contract, resident_bytes, &reason)?;
            return Ok(75);
        }

        let status = governor.wait_process(1)?;
        if let Ok(measured) = governor.memory_measurement(1)
            && let Some(reason) = measured.exceeded
        {
            let terminated = governor.terminate_process_tree(1).is_ok();
            if terminated {
                let _ = forwarding.wait();
            }
            write_budget_receipt(
                receipt.as_deref(),
                contract,
                measured.resident_bytes,
                &format!("{reason:?}"),
            )?;
            return Ok(75);
        }
        forwarding.wait()?;
        Ok(status.code().unwrap_or(1).min(255) as u8)
    }
}

fn host_sim(dir: &Path, shim: &Path, domain: &str, count: u64) -> std::io::Result<()> {
    let args = vec![
        "run".to_owned(),
        "--dir".to_owned(),
        dir.to_string_lossy().into_owned(),
        "--domain".to_owned(),
        domain.to_owned(),
        "--events".to_owned(),
        count.to_string(),
    ];
    // The child enters its own process group; this synthetic host exits
    // right after the spawn, so only a truly detached daemon survives.
    spawn_detached(shim, &args, dir)?;
    Ok(())
}

fn arg<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|arg| arg == flag)
        .and_then(|at| args.get(at + 1))
        .map(String::as_str)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => {
            let dir = PathBuf::from(arg(&args, "--dir").ok_or("--dir required")?);
            let id = arg(&args, "--id").unwrap_or("shim");
            let domain = arg(&args, "--domain").unwrap_or("shim-domain");
            let count = arg(&args, "--events")
                .map(|value| value.parse::<u64>())
                .transpose()?
                .unwrap_or(20);
            #[cfg(any(unix, windows))]
            {
                run_daemon(&dir, id, domain, count)?;
                Ok(())
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (dir, id, domain, count);
                Err("orditela-shim: no daemon transport on this OS".into())
            }
        }
        Some("exec") => {
            let code = managed_exec(&args)?;
            std::process::exit(code.into());
        }
        Some("memory-scope") => {
            let dir = PathBuf::from(arg(&args, "--dir").ok_or("--dir required")?);
            memory_scope::run_memory_scope_daemon(&dir)
        }
        Some("host-sim") => {
            let dir = PathBuf::from(arg(&args, "--dir").ok_or("--dir required")?);
            let shim = PathBuf::from(arg(&args, "--shim").ok_or("--shim required")?);
            let domain = arg(&args, "--domain").unwrap_or("shim-domain");
            let count = arg(&args, "--events")
                .map(|value| value.parse::<u64>())
                .transpose()?
                .unwrap_or(20);
            Ok(host_sim(&dir, &shim, domain, count)?)
        }
        _ => {
            eprint!("{USAGE}");
            std::process::exit(64)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("orditela-shim: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_shim_options_stop_at_the_delegation_separator() {
        let args = vec![
            "exec".to_owned(),
            "--memory-soft".to_owned(),
            "33554432".to_owned(),
            "--".to_owned(),
            "/bin/echo".to_owned(),
            "--memory-hard".to_owned(),
            "not-a-number".to_owned(),
            "--receipt".to_owned(),
            "delegated.json".to_owned(),
        ];
        let separator = args.iter().position(|arg| arg == "--").unwrap();
        let shim_args = &args[..separator];

        let contract = memory_contract(shim_args).unwrap();
        assert_eq!(contract.soft_cap_bytes, 33_554_432);
        assert_eq!(contract.hard_cap_bytes, 96 * 1024 * 1024);
        assert!(arg(shim_args, "--receipt").is_none());
    }
}
