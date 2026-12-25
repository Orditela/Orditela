use orditela_local::LocalHost as Host;

const BINARY: &str = env!("CARGO_BIN_EXE_orditela-local-runtime");

#[path = "../../../conformance/hosts.rs"]
mod hosts;

#[test]
fn malformed_sql_cell_is_not_a_new_task() {
    let _serial = hosts::serialize_process_spawns();
    use orditela_sdk::runtime::Store;
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::open(dir.path()).unwrap();
    assert!(host.compare_exchange("catalog", 0, b"config").unwrap());
    drop(host);
    let conn = rusqlite::Connection::open(dir.path().join("journal.sqlite3")).unwrap();
    conn.execute_batch(
        "PRAGMA ignore_check_constraints = ON;
         UPDATE runtime_cells SET revision = x'01' WHERE key = 'catalog';",
    )
    .unwrap();
    drop(conn);
    let host = Host::open(dir.path()).unwrap();
    assert!(host.load("catalog").is_err());
}
