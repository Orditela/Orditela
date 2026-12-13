//! The relay's Win32 boundary: named-pipe server instances plus a
//! byte-pump between a public client pipe and the host's upstream
//! pipe. All `unsafe` is confined to this module.
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::FromRawHandle as _;
use std::path::PathBuf;
use std::process::ExitCode;

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const ERROR_PIPE_CONNECTED: u32 = 535;

#[link(name = "kernel32")]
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
    fn ConnectNamedPipe(pipe: *mut core::ffi::c_void, overlapped: *mut core::ffi::c_void) -> i32;
    fn GetLastError() -> u32;
}

fn wide(name: &OsStr) -> Vec<u16> {
    name.encode_wide().chain(Some(0)).collect()
}

/// Create one instance of `name` and block until a peer connects;
/// the connected pipe is returned as an owned `File`.
fn accept(name: &OsStr) -> io::Result<File> {
    let handle = unsafe {
        CreateNamedPipeW(
            wide(name).as_ptr(),
            PIPE_ACCESS_DUPLEX,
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
        drop(unsafe { File::from_raw_handle(handle) }); // closes the pipe
        return Err(error);
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Pump bytes both ways between `left` and `right` until either side
/// closes; each direction gets its own handle via `try_clone`.
fn pump(left: File, right: File) {
    let (mut left_read, mut left_write) = match (left.try_clone(), left.try_clone()) {
        (Ok(read), Ok(write)) => (read, write),
        _ => return,
    };
    let (mut right_read, mut right_write) = match (right.try_clone(), right.try_clone()) {
        (Ok(read), Ok(write)) => (read, write),
        _ => return,
    };
    let forward = std::thread::spawn(move || {
        let _ = io::copy(&mut left_read, &mut right_write);
    });
    let _ = io::copy(&mut right_read, &mut left_write);
    let _ = forward.join();
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(public), Some(upstream)) = (args.first(), args.get(1)) else {
        eprintln!("usage: orditela-adp-relay <public-pipe> <upstream-pipe>");
        return ExitCode::from(64);
    };
    let public = PathBuf::from(public);
    let upstream = PathBuf::from(upstream);
    // One client at a time binds: each accepted public connection is
    // paired with a fresh upstream instance the host's AdpServer is
    // waiting to open, then pumped in its own thread.
    loop {
        let client = match accept(public.as_os_str()) {
            Ok(client) => client,
            Err(error) => {
                eprintln!("orditela-adp-relay: public accept failed: {error}");
                return ExitCode::from(70);
            }
        };
        let host = match accept(upstream.as_os_str()) {
            Ok(host) => host,
            Err(error) => {
                eprintln!("orditela-adp-relay: upstream accept failed: {error}");
                return ExitCode::from(70);
            }
        };
        std::thread::spawn(move || pump(client, host));
    }
}
