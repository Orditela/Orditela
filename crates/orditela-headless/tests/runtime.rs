use orditela_headless::HeadlessHost as Host;

const BINARY: &str = env!("CARGO_BIN_EXE_orditela-headless-runtime");

#[path = "../../../conformance/hosts.rs"]
mod hosts;

#[test]
fn torn_tail_is_discarded_but_complete_out_of_order_record_is_corruption() {
    let _serial = hosts::serialize_process_spawns();
    use orditela_sdk::runtime::Store;
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::open(dir.path()).unwrap();
    assert!(host.compare_exchange("a", 0, b"saved").unwrap());
    drop(host);
    let path = dir.path().join("journal.log");
    let mut log = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    log.write_all(b"sdk1 61 2 0").unwrap();
    let host = Host::open(dir.path()).unwrap();
    assert_eq!(host.load("a").unwrap(), (1, b"saved".to_vec()));
    drop(host);
    log.write_all(b"sdk1 61 3 00\n").unwrap();
    assert!(matches!(
        Host::open(dir.path()),
        Err(orditela_headless::Error::Store)
    ));
}
