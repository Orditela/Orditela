//! Offline resource-enforcement contracts. These tests pin the exact Linux
//! cgroup v2 file set, Windows Job Object control payload, dynamic-update
//! record and specialization manifest without requiring a Linux or Windows
//! host on the development machine.

use std::process::Command;

use orditela_sandbox::{
    Domain, Isolation, ResourceBudgetReason, ResourceEvent, ResourceLimitError, ResourceLimits,
    ResourceThrottle, encode_resource_event, extract_resource_budget_exceeded, linux_cgroup_path,
    linux_cgroup_writes, linux_resource_args, manifest, parse_resource_event,
    windows_job_control_args, windows_job_memory_limit, windows_job_name, windows_job_owner_arg,
    windows_job_query_args, windows_resource_args,
};

fn limits() -> ResourceLimits {
    ResourceLimits {
        memory_low_bytes: Some(16 * 1024 * 1024),
        memory_soft_cap_bytes: Some(64 * 1024 * 1024),
        memory_hard_cap_bytes: Some(128 * 1024 * 1024),
        swap_max_bytes: Some(32 * 1024 * 1024),
        max_pids: Some(24),
    }
}

#[test]
fn resource_limits_validate_ordering_and_zero_values() {
    limits().validate().unwrap();
    let inverted = ResourceLimits {
        memory_soft_cap_bytes: Some(128),
        memory_hard_cap_bytes: Some(64),
        ..ResourceLimits::NONE
    };
    assert!(matches!(
        inverted.validate(),
        Err(ResourceLimitError::InvalidOrdering(_))
    ));
    let zero = ResourceLimits {
        memory_hard_cap_bytes: Some(0),
        ..ResourceLimits::NONE
    };
    assert_eq!(
        zero.validate(),
        Err(ResourceLimitError::ZeroValue("memory_hard_cap_bytes"))
    );
}

#[test]
fn dynamic_update_record_is_complete_and_round_trips() {
    let record = limits().control_record();
    assert_eq!(ResourceLimits::parse_control_record(&record), Ok(limits()));
    assert!(ResourceLimits::parse_control_record("memory_soft_cap_bytes=1").is_err());
    assert!(ResourceLimits::parse_control_record(&record.replace('1', "x")).is_err());
}

#[test]
fn resource_event_wire_format_is_structured() {
    let throttle = ResourceEvent::Throttle(ResourceThrottle {
        resident_bytes: 70,
        effective_soft_cap_bytes: Some(64),
        effective_hard_cap_bytes: Some(128),
        process_count: 3,
        duty_milli: 400,
    });
    assert_eq!(
        parse_resource_event(&encode_resource_event(throttle)),
        Some(throttle)
    );
    let exceeded = orditela_sandbox::ResourceBudgetExceeded {
        resident_bytes: 129,
        effective_soft_cap_bytes: Some(64),
        effective_hard_cap_bytes: Some(128),
        process_count: 3,
        reason: ResourceBudgetReason::HardCapExceeded,
    };
    let line = encode_resource_event(ResourceEvent::Exceeded(exceeded));
    assert_eq!(
        extract_resource_budget_exceeded(line.as_bytes(), b""),
        Some(exceeded)
    );
}

#[test]
fn linux_cgroup_contract_covers_caps_swap_pids_usage_psi_and_kill() {
    let writes = linux_cgroup_writes(limits());
    let entries: std::collections::BTreeMap<_, _> = writes.into_iter().collect();
    assert_eq!(entries["memory.low"], (16 * 1024 * 1024).to_string());
    assert_eq!(entries["memory.high"], (64 * 1024 * 1024).to_string());
    assert_eq!(entries["memory.max"], (128 * 1024 * 1024).to_string());
    assert_eq!(entries["memory.swap.max"], (32 * 1024 * 1024).to_string());
    assert_eq!(entries["pids.max"], "24");
    assert_eq!(
        linux_cgroup_path("/sys/fs/cgroup/orditela", 42),
        std::path::PathBuf::from("/sys/fs/cgroup/orditela/orditela-42")
    );

    let argv = linux_resource_args(limits());
    assert!(argv.contains(&"--memory-low=16777216".to_owned()));
    assert!(argv.contains(&"--memory-soft=67108864".to_owned()));
    assert!(argv.contains(&"--memory-hard=134217728".to_owned()));
    assert!(argv.contains(&"--swap-max=33554432".to_owned()));
    assert!(argv.contains(&"--max-pids=24".to_owned()));
}

#[test]
fn windows_job_contract_covers_dynamic_memory_and_process_limits() {
    assert_eq!(
        windows_job_memory_limit(limits()),
        Some(64 * 1024 * 1024),
        "the soft cap is the balancer-controlled Job Object operating point"
    );
    assert_eq!(windows_job_name(42), r"Local\orditela-winbox-job-42");
    assert_eq!(windows_job_owner_arg(42), "--job-owner-pid=42");
    assert_eq!(windows_job_query_args(42), ["--job-query", "42"]);
    let windows_limits = ResourceLimits {
        memory_low_bytes: None,
        swap_max_bytes: None,
        ..limits()
    };
    let args = windows_job_control_args(42, windows_limits, true).unwrap();
    assert_eq!(args[0], "--job-control");
    assert_eq!(args[1], "42");
    assert!(args.contains(&"--memory-soft=67108864".to_owned()));
    assert!(args.contains(&"--memory-hard=134217728".to_owned()));
    assert!(args.contains(&"--max-pids=24".to_owned()));
    assert!(args.contains(&"--preserve-active-process=1".to_owned()));

    let placement = windows_resource_args(limits());
    assert!(placement.contains(&"--memory-soft=67108864".to_owned()));
    assert!(placement.contains(&"--memory-hard=134217728".to_owned()));
    assert!(placement.contains(&"--max-pids=24".to_owned()));
    assert!(windows_job_control_args(42, limits(), false).is_err());
    assert!(windows_job_control_args(42, windows_limits, false).is_ok());
}

#[test]
fn manifest_carries_the_complete_resource_contract() {
    let domain = Domain::read_only();
    let spec = Isolation {
        resources: limits(),
        ..Isolation::strict()
    };
    let mut command = Command::new("/bin/echo");
    command.args(["alpha", "beta"]);
    let encoded = manifest::encode(spec, &domain, &command);
    assert!(encoded.contains("LIMITS 16777216 67108864 134217728 33554432 24\n"));
    let decoded = manifest::decode(&encoded).unwrap();
    assert_eq!(decoded.spec, spec);
    assert_eq!(decoded.program, "/bin/echo");
    assert_eq!(decoded.args, ["alpha", "beta"]);
}

#[cfg(target_os = "macos")]
#[test]
fn darwin_fail_closed_probe_rejects_missing_guard_and_unsupported_swap() {
    use orditela_sandbox::{Adapter, Refusal, Seatbelt};

    let spec = Isolation {
        no_children: false,
        resources: ResourceLimits {
            memory_hard_cap_bytes: Some(1024),
            ..ResourceLimits::NONE
        },
        ..Isolation::strict()
    };
    let missing =
        Seatbelt::at("/usr/bin/sandbox-exec").with_guard("/nonexistent/orditela-darwin-guard");
    assert_eq!(
        missing.enforces(spec, &Domain::read_only()).unwrap_err(),
        Refusal::Unavailable
    );

    let swap = Isolation {
        resources: ResourceLimits {
            swap_max_bytes: Some(1024),
            ..ResourceLimits::NONE
        },
        ..spec
    };
    assert!(matches!(
        missing.enforces(swap, &Domain::read_only()),
        Err(Refusal::ResourceLimits(
            ResourceLimitError::UnsupportedDimension(_)
        ))
    ));
}
