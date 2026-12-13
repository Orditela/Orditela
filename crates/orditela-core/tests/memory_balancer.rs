use orditela_core::{
    HostMemoryBudget, HostMemorySample, MemoryAllocation, MemoryBalancer, MemoryControlAction,
    MemoryControlDecision, MemoryControlReason, MemoryHysteresis, MemoryPressure, MemoryUsage,
    MemoryWorkload, ReclaimPolicy, os_memory_reserve_bytes,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

fn sample(
    physical_total_bytes: u64,
    swap_used_bytes: u64,
    pressure: MemoryPressure,
) -> HostMemorySample {
    HostMemorySample {
        physical_total_bytes,
        swap_used_bytes,
        pressure,
    }
}

fn workload(
    frame: u64,
    priority_weight: u64,
    min_floor_bytes: u64,
    soft_cap_bytes: u64,
    hard_cap_bytes: u64,
) -> MemoryWorkload {
    MemoryWorkload {
        frame,
        priority_weight,
        min_floor_bytes,
        soft_cap_bytes,
        hard_cap_bytes,
        reclaim_policy: ReclaimPolicy::YieldThenEvict,
    }
}

fn allocation(decision: &MemoryControlDecision, frame: u64) -> MemoryAllocation {
    decision
        .allocations
        .iter()
        .copied()
        .find(|allocation| allocation.frame == frame)
        .unwrap()
}

fn control_sequence(decision: &MemoryControlDecision) -> Vec<(&'static str, u64)> {
    decision
        .actions
        .iter()
        .filter_map(|action| match action {
            MemoryControlAction::RebalanceCap(_) => None,
            MemoryControlAction::Throttle(receipt) => Some(("throttle", receipt.frame)),
            MemoryControlAction::YieldForMemory(receipt) => Some(("yield", receipt.frame)),
            MemoryControlAction::EvictTree(receipt) => Some(("evict", receipt.frame)),
            _ => None,
        })
        .collect()
}

#[test]
fn host_budget_preserves_the_os_floor_and_smooths_pressure_contraction() {
    assert_eq!(os_memory_reserve_bytes(8 * GIB), 4 * GIB);
    assert_eq!(os_memory_reserve_bytes(16 * GIB), 4 * GIB);
    assert!(os_memory_reserve_bytes(32 * GIB) > 6 * GIB);

    let mut budget = HostMemoryBudget::new();
    let normal = budget.observe(sample(8 * GIB, 0, MemoryPressure::Normal));
    assert_eq!(normal.os_reserve_bytes, 4 * GIB);
    assert_eq!(normal.allocatable_bytes, 4 * GIB);

    let first_elevated = budget.observe(sample(8 * GIB, 0, MemoryPressure::Elevated));
    assert_eq!(first_elevated.pressure_target_bytes, 3 * GIB);
    assert_eq!(first_elevated.allocatable_bytes, 3 * GIB + 512 * MIB);
    assert!(first_elevated.allocatable_bytes < normal.allocatable_bytes);
    assert!(first_elevated.allocatable_bytes > first_elevated.pressure_target_bytes);

    let settled_elevated = budget.observe(sample(8 * GIB, 0, MemoryPressure::Elevated));
    assert_eq!(settled_elevated.allocatable_bytes, 3 * GIB);

    let first_critical = budget.observe(sample(8 * GIB, 0, MemoryPressure::Critical));
    assert_eq!(first_critical.pressure_target_bytes, 2 * GIB);
    assert_eq!(first_critical.allocatable_bytes, 2 * GIB + 512 * MIB);
    assert!(first_critical.allocatable_bytes < settled_elevated.allocatable_bytes);

    let settled_critical = budget.observe(sample(8 * GIB, 0, MemoryPressure::Critical));
    assert_eq!(settled_critical.allocatable_bytes, 2 * GIB);

    let mut swap_budget = HostMemoryBudget::new();
    let swapped = swap_budget.observe(sample(8 * GIB, GIB, MemoryPressure::Normal));
    assert_eq!(swapped.allocatable_bytes, 3 * GIB);
}

#[test]
fn elastic_borrowing_converges_to_weighted_max_min_shares_within_the_host_cap() {
    let physical = 20 * GIB;
    let host_pool = physical - os_memory_reserve_bytes(physical);
    assert_eq!(host_pool, 16 * GIB);

    let mut balancer = MemoryBalancer::new();
    balancer
        .admit(workload(1, 4, 0, 4 * GIB, 12 * GIB))
        .unwrap();
    let idle = balancer.observe(sample(physical, 0, MemoryPressure::Normal), &[]);
    let alone = allocation(&idle, 1);
    assert_eq!(alone.effective_soft_cap_bytes, 4 * GIB);
    assert_eq!(alone.effective_hard_cap_bytes, 12 * GIB);
    assert!(alone.effective_hard_cap_bytes < host_pool);

    balancer
        .admit(workload(2, 1, 0, host_pool, host_pool))
        .unwrap();
    balancer
        .admit(workload(3, 1, 0, host_pool, host_pool))
        .unwrap();
    balancer
        .admit(workload(4, 2, 0, host_pool, host_pool))
        .unwrap();
    let contested = balancer.observe(sample(physical, 0, MemoryPressure::Normal), &[]);

    assert_eq!(allocation(&contested, 1).effective_soft_cap_bytes, 4 * GIB);
    assert_eq!(allocation(&contested, 2).effective_soft_cap_bytes, 3 * GIB);
    assert_eq!(allocation(&contested, 3).effective_soft_cap_bytes, 3 * GIB);
    assert_eq!(allocation(&contested, 4).effective_soft_cap_bytes, 6 * GIB);

    let soft_sum: u64 = contested
        .allocations
        .iter()
        .map(|allocation| allocation.effective_soft_cap_bytes)
        .sum();
    let hard_sum: u64 = contested
        .allocations
        .iter()
        .map(|allocation| allocation.effective_hard_cap_bytes)
        .sum();
    assert_eq!(soft_sum, host_pool);
    assert_eq!(hard_sum, host_pool);
    assert!(hard_sum <= host_pool);
    for allocation in &contested.allocations {
        assert!(allocation.effective_soft_cap_bytes <= allocation.effective_hard_cap_bytes);
    }
    assert_eq!(allocation(&contested, 1).effective_hard_cap_bytes, 4 * GIB);
}

#[test]
fn idle_budget_is_elastically_shared_by_weight_above_soft_entitlements() {
    let physical = 20 * GIB;
    let host_pool = physical - os_memory_reserve_bytes(physical);
    let mut balancer = MemoryBalancer::new();
    balancer.admit(workload(1, 1, 0, GIB, host_pool)).unwrap();
    balancer.admit(workload(2, 3, 0, GIB, host_pool)).unwrap();
    let decision = balancer.observe(sample(physical, 0, MemoryPressure::Normal), &[]);

    assert_eq!(allocation(&decision, 1).effective_soft_cap_bytes, GIB);
    assert_eq!(allocation(&decision, 2).effective_soft_cap_bytes, GIB);
    assert_eq!(
        allocation(&decision, 1).effective_hard_cap_bytes,
        4 * GIB + 512 * MIB
    );
    assert_eq!(
        allocation(&decision, 2).effective_hard_cap_bytes,
        11 * GIB + 512 * MIB
    );
    let hard_sum: u64 = decision
        .allocations
        .iter()
        .map(|allocation| allocation.effective_hard_cap_bytes)
        .sum();
    assert_eq!(hard_sum, host_pool);
}

#[test]
fn many_workloads_keep_hard_caps_monotonic_and_within_the_host_cap() {
    let physical = 20 * GIB;
    let host_pool = physical - os_memory_reserve_bytes(physical);
    let mut balancer = MemoryBalancer::new();
    for frame in 1..=256u64 {
        balancer
            .admit(workload(frame, frame % 5 + 1, MIB, 32 * MIB, 256 * MIB))
            .unwrap();
    }
    let decision = balancer.observe(sample(physical, 0, MemoryPressure::Normal), &[]);
    let soft_sum: u64 = decision
        .allocations
        .iter()
        .map(|allocation| allocation.effective_soft_cap_bytes)
        .sum();
    let hard_sum: u64 = decision
        .allocations
        .iter()
        .map(|allocation| allocation.effective_hard_cap_bytes)
        .sum();
    assert!(soft_sum <= host_pool);
    assert!(hard_sum <= host_pool);
    for allocation in &decision.allocations {
        assert!(allocation.effective_soft_cap_bytes <= allocation.effective_hard_cap_bytes);
    }
}

#[test]
fn insufficient_pool_shares_unsatisfiable_floors_without_exceeding_the_pool() {
    let physical = 8 * GIB;
    let host_pool = physical - os_memory_reserve_bytes(physical);
    let mut balancer = MemoryBalancer::new();
    balancer
        .admit(workload(1, 1, 3 * GIB, 4 * GIB, 4 * GIB))
        .unwrap();
    balancer
        .admit(workload(2, 2, 3 * GIB, 4 * GIB, 4 * GIB))
        .unwrap();
    let decision = balancer.observe(sample(physical, 0, MemoryPressure::Normal), &[]);
    let hard_sum: u64 = decision
        .allocations
        .iter()
        .map(|allocation| allocation.effective_hard_cap_bytes)
        .sum();
    assert_eq!(hard_sum, host_pool);
    for allocation in &decision.allocations {
        assert!(allocation.effective_hard_cap_bytes <= 3 * GIB);
    }
}

fn immediate_hysteresis() -> MemoryHysteresis {
    MemoryHysteresis {
        band_milli: 50,
        throttle_windows: 1,
        yield_windows: 2,
        evict_windows: 3,
        release_windows: 2,
    }
}

fn throttled_frame(workloads: &[MemoryWorkload], usage: &[MemoryUsage]) -> u64 {
    let mut balancer = MemoryBalancer::with_hysteresis(immediate_hysteresis()).unwrap();
    for workload in workloads {
        balancer.admit(workload.clone()).unwrap();
    }
    let host = sample(8 * GIB, 0, MemoryPressure::Normal);
    balancer.observe(host, &[]);
    let decision = balancer.observe(host, usage);
    decision
        .actions
        .iter()
        .find_map(|action| match action {
            MemoryControlAction::Throttle(throttle) => Some(throttle.frame),
            _ => None,
        })
        .unwrap()
}

#[test]
fn victim_selection_uses_priority_then_overcommit_ratio_then_growth() {
    let low_priority = workload(1, 1, 0, 100 * MIB, 150 * MIB);
    let high_priority = workload(2, 8, 0, 100 * MIB, 150 * MIB);
    let usage = [
        MemoryUsage {
            frame: 1,
            resident_bytes: 180 * MIB,
            growth_bytes_per_second: MIB as i64,
        },
        MemoryUsage {
            frame: 2,
            resident_bytes: 180 * MIB,
            growth_bytes_per_second: 1024 * MIB as i64,
        },
    ];
    assert_eq!(
        throttled_frame(&[low_priority.clone(), high_priority], &usage),
        1
    );

    let shallow = workload(3, 1, 0, 100 * MIB, 300 * MIB);
    let deep = workload(4, 1, 0, 200 * MIB, 300 * MIB);
    let ratio_usage = [
        MemoryUsage {
            frame: 3,
            resident_bytes: 330 * MIB,
            growth_bytes_per_second: 0,
        },
        MemoryUsage {
            frame: 4,
            resident_bytes: 330 * MIB,
            growth_bytes_per_second: 0,
        },
    ];
    assert_eq!(throttled_frame(&[shallow, deep], &ratio_usage), 3);

    let slow = workload(5, 1, 0, 100 * MIB, 300 * MIB);
    let fast = workload(6, 1, 0, 100 * MIB, 300 * MIB);
    let growth_usage = [
        MemoryUsage {
            frame: 5,
            resident_bytes: 330 * MIB,
            growth_bytes_per_second: MIB as i64,
        },
        MemoryUsage {
            frame: 6,
            resident_bytes: 330 * MIB,
            growth_bytes_per_second: 32 * MIB as i64,
        },
    ];
    assert_eq!(throttled_frame(&[slow, fast], &growth_usage), 6);
}

#[test]
fn pressure_escalation_is_hysteretic_and_produces_structured_receipts() {
    let mut balancer = MemoryBalancer::new();
    balancer
        .admit(workload(10, 1, 0, 100 * MIB, 150 * MIB))
        .unwrap();
    balancer
        .admit(workload(11, 8, 0, 100 * MIB, 150 * MIB))
        .unwrap();
    let critical = sample(8 * GIB, 0, MemoryPressure::Critical);
    let initial = balancer.observe(critical, &[]);
    assert_eq!(initial.pool.pressure, MemoryPressure::Critical);
    assert_eq!(initial.pool.allocatable_bytes, 2 * GIB);
    assert_eq!(allocation(&initial, 10).effective_hard_cap_bytes, 150 * MIB);

    let runaway = [
        MemoryUsage {
            frame: 10,
            resident_bytes: 180 * MIB,
            growth_bytes_per_second: 64 * MIB as i64,
        },
        MemoryUsage {
            frame: 11,
            resident_bytes: 0,
            growth_bytes_per_second: 0,
        },
    ];

    let first = balancer.observe(critical, &runaway);
    assert!(
        !first
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::Throttle(_)))
    );

    let second = balancer.observe(critical, &runaway);
    let throttle = second
        .actions
        .iter()
        .find_map(|action| match action {
            MemoryControlAction::Throttle(throttle) => Some(*throttle),
            _ => None,
        })
        .unwrap();
    assert_eq!(throttle.frame, 10);
    assert_eq!(throttle.reason, MemoryControlReason::HardCapExceeded);
    assert_eq!(throttle.pressure, MemoryPressure::Critical);

    let third = balancer.observe(critical, &runaway);
    let yielded = third
        .actions
        .iter()
        .find_map(|action| match action {
            MemoryControlAction::YieldForMemory(receipt) => Some(*receipt),
            _ => None,
        })
        .unwrap();
    assert_eq!(yielded.frame, 10);
    assert_eq!(yielded.reason, MemoryControlReason::HardCapExceeded);
    assert_eq!(yielded.pressure, MemoryPressure::Critical);
    assert_eq!(yielded.growth_bytes_per_second, 64 * MIB as i64);

    let fourth = balancer.observe(critical, &runaway);
    let evicted = fourth
        .actions
        .iter()
        .find_map(|action| match action {
            MemoryControlAction::EvictTree(receipt) => Some(*receipt),
            _ => None,
        })
        .unwrap();
    assert_eq!(evicted.frame, 10);
    assert_eq!(evicted.reason, MemoryControlReason::HardCapExceeded);
    assert_eq!(evicted.pressure, MemoryPressure::Critical);
    assert_eq!(evicted.effective_hard_cap_bytes, 150 * MIB);
    assert_eq!(evicted.resident_bytes, 180 * MIB);
}

#[test]
fn simultaneous_breaching_workloads_receive_actuated_graded_escalation() {
    let mut balancer = MemoryBalancer::new();
    balancer
        .admit(workload(1, 1, 0, 100 * MIB, 150 * MIB))
        .unwrap();
    balancer
        .admit(workload(2, 2, 0, 100 * MIB, 150 * MIB))
        .unwrap();
    let critical = sample(8 * GIB, 0, MemoryPressure::Critical);
    balancer.observe(critical, &[]);
    let runaway = [
        MemoryUsage {
            frame: 1,
            resident_bytes: 180 * MIB,
            growth_bytes_per_second: 0,
        },
        MemoryUsage {
            frame: 2,
            resident_bytes: 180 * MIB,
            growth_bytes_per_second: 0,
        },
    ];

    assert!(control_sequence(&balancer.observe(critical, &runaway)).is_empty());
    assert_eq!(
        control_sequence(&balancer.observe(critical, &runaway)),
        vec![("throttle", 1)]
    );
    assert_eq!(
        control_sequence(&balancer.observe(critical, &runaway)),
        vec![("yield", 1)]
    );
    assert_eq!(
        control_sequence(&balancer.observe(critical, &runaway)),
        vec![("evict", 1)]
    );

    balancer.remove(1);
    assert_eq!(
        control_sequence(&balancer.observe(critical, &runaway)),
        vec![("throttle", 2)]
    );
    assert_eq!(
        control_sequence(&balancer.observe(critical, &runaway)),
        vec![("yield", 2)]
    );
    assert_eq!(
        control_sequence(&balancer.observe(critical, &runaway)),
        vec![("evict", 2)]
    );
}

#[test]
fn one_clear_window_does_not_reset_escalation_but_a_sustained_clear_does() {
    let hysteresis = MemoryHysteresis {
        band_milli: 50,
        throttle_windows: 2,
        yield_windows: 3,
        evict_windows: 4,
        release_windows: 2,
    };
    let mut balancer = MemoryBalancer::with_hysteresis(hysteresis).unwrap();
    balancer
        .admit(workload(1, 1, 0, 100 * MIB, 150 * MIB))
        .unwrap();
    let host = sample(8 * GIB, 0, MemoryPressure::Normal);
    balancer.observe(host, &[]);
    let breach = [MemoryUsage {
        frame: 1,
        resident_bytes: 180 * MIB,
        growth_bytes_per_second: 0,
    }];
    let clear = [MemoryUsage {
        frame: 1,
        resident_bytes: 100 * MIB,
        growth_bytes_per_second: 0,
    }];

    assert!(
        !balancer
            .observe(host, &breach)
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::Throttle(_)))
    );
    balancer.observe(host, &clear);
    assert!(
        balancer
            .observe(host, &breach)
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::Throttle(_)))
    );

    balancer.observe(host, &clear);
    balancer.observe(host, &clear);
    assert!(
        !balancer
            .observe(host, &breach)
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::Throttle(_)))
    );
}

#[test]
fn immediate_eviction_policy_skips_the_intermediate_yield_action() {
    let mut balancer = MemoryBalancer::with_hysteresis(immediate_hysteresis()).unwrap();
    let mut runaway = workload(1, 1, 0, 100 * MIB, 150 * MIB);
    runaway.reclaim_policy = ReclaimPolicy::EvictImmediately;
    balancer.admit(runaway).unwrap();
    let host = sample(8 * GIB, 0, MemoryPressure::Normal);
    balancer.observe(host, &[]);
    let breach = [MemoryUsage {
        frame: 1,
        resident_bytes: 180 * MIB,
        growth_bytes_per_second: 0,
    }];

    assert!(
        balancer
            .observe(host, &breach)
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::Throttle(_)))
    );
    let second = balancer.observe(host, &breach);
    assert!(
        !second
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::YieldForMemory(_)))
    );
    let eviction = second
        .actions
        .iter()
        .find_map(|action| match action {
            MemoryControlAction::EvictTree(receipt) => Some(*receipt),
            _ => None,
        })
        .unwrap();
    assert_eq!(eviction.frame, 1);
}

#[test]
fn extreme_weighted_contracts_do_not_overflow_or_exceed_the_host_pool() {
    let physical = 16 * GIB;
    let host_pool = physical - os_memory_reserve_bytes(physical);
    assert_eq!(host_pool, 12 * GIB);
    let mut balancer = MemoryBalancer::new();
    balancer
        .admit(workload(1, u64::MAX, 0, u64::MAX, u64::MAX))
        .unwrap();
    balancer
        .admit(workload(2, u64::MAX, 0, u64::MAX, u64::MAX))
        .unwrap();

    let decision = balancer.observe(sample(physical, 0, MemoryPressure::Normal), &[]);
    let soft_sum: u64 = decision
        .allocations
        .iter()
        .map(|allocation| allocation.effective_soft_cap_bytes)
        .sum();
    let hard_sum: u64 = decision
        .allocations
        .iter()
        .map(|allocation| allocation.effective_hard_cap_bytes)
        .sum();
    assert_eq!(soft_sum, host_pool);
    assert_eq!(hard_sum, host_pool);
    for allocation in &decision.allocations {
        assert_eq!(allocation.effective_soft_cap_bytes, 6 * GIB);
        assert_eq!(allocation.effective_hard_cap_bytes, 6 * GIB);
    }
}

#[test]
fn sustained_clear_after_yield_emits_exactly_one_resume_action() {
    let hysteresis = MemoryHysteresis {
        band_milli: 50,
        throttle_windows: 1,
        yield_windows: 2,
        evict_windows: 4,
        release_windows: 2,
    };
    let mut balancer = MemoryBalancer::with_hysteresis(hysteresis).unwrap();
    balancer
        .admit(workload(1, 1, 0, 100 * MIB, 150 * MIB))
        .unwrap();
    let host = sample(8 * GIB, 0, MemoryPressure::Normal);
    balancer.observe(host, &[]);
    let breach = [MemoryUsage {
        frame: 1,
        resident_bytes: 180 * MIB,
        growth_bytes_per_second: 0,
    }];
    balancer.observe(host, &breach);
    assert!(
        balancer
            .observe(host, &breach)
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::YieldForMemory(_)))
    );

    let clear = [MemoryUsage {
        frame: 1,
        resident_bytes: 100 * MIB,
        growth_bytes_per_second: 0,
    }];
    assert!(
        !balancer
            .observe(host, &clear)
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::Resume(_)))
    );
    let resumed = balancer.observe(host, &clear);
    let resume = resumed
        .actions
        .iter()
        .find_map(|action| match action {
            MemoryControlAction::Resume(resume) => Some(*resume),
            _ => None,
        })
        .unwrap();
    assert_eq!(resume.frame, 1);
    assert_eq!(resume.resident_bytes, 100 * MIB);
    assert!(
        !balancer
            .observe(host, &clear)
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::Resume(_)))
    );
}

#[test]
fn unacknowledged_cap_allocation_is_retried_until_platform_success() {
    let mut balancer = MemoryBalancer::new();
    balancer.admit(workload(1, 1, 0, 2 * GIB, 4 * GIB)).unwrap();
    let host = sample(6 * GIB, 0, MemoryPressure::Normal);
    let usage = [MemoryUsage {
        frame: 1,
        resident_bytes: 0,
        growth_bytes_per_second: 0,
    }];
    let first = balancer.observe(host, &usage);
    let allocation = first
        .actions
        .iter()
        .find_map(|action| match action {
            MemoryControlAction::RebalanceCap(allocation) => Some(*allocation),
            _ => None,
        })
        .expect("initial host-sized allocation");
    let retry = balancer.observe(host, &usage);
    assert!(
        retry.actions.iter().any(|action| matches!(
            action,
            MemoryControlAction::RebalanceCap(candidate) if *candidate == allocation
        )),
        "unacknowledged allocation was not retried"
    );
    assert!(balancer.note_cap_applied(allocation));
    let settled = balancer.observe(host, &usage);
    assert!(
        !settled
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::RebalanceCap(_))),
        "acknowledged allocation should not be retried"
    );
}

#[test]
fn unacknowledged_resume_is_reissued_until_platform_acceptance() {
    let hysteresis = MemoryHysteresis {
        band_milli: 50,
        throttle_windows: 1,
        yield_windows: 2,
        evict_windows: 4,
        release_windows: 1,
    };
    let mut balancer = MemoryBalancer::with_hysteresis(hysteresis).unwrap();
    balancer
        .admit(workload(1, 1, 0, 100 * MIB, 150 * MIB))
        .unwrap();
    let host = sample(8 * GIB, 0, MemoryPressure::Normal);
    balancer.observe(host, &[]);
    let breach = [MemoryUsage {
        frame: 1,
        resident_bytes: 180 * MIB,
        growth_bytes_per_second: 0,
    }];
    balancer.observe(host, &breach);
    assert!(
        balancer
            .observe(host, &breach)
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::YieldForMemory(_)))
    );

    let clear = [MemoryUsage {
        frame: 1,
        resident_bytes: 100 * MIB,
        growth_bytes_per_second: 0,
    }];
    for attempt in 0..2 {
        let retry = balancer.observe(host, &clear);
        assert!(
            retry
                .actions
                .iter()
                .any(|action| matches!(action, MemoryControlAction::Resume(_))),
            "unacknowledged resume was not reissued on attempt {attempt}"
        );
    }
    assert!(balancer.note_resume_applied(1));
    let settled = balancer.observe(host, &clear);
    assert!(
        !settled
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::Resume(_))),
        "acknowledged resume should not be reissued"
    );
}

#[test]
fn eviction_is_retried_while_the_surviving_tree_is_still_measured() {
    let hysteresis = MemoryHysteresis {
        band_milli: 50,
        throttle_windows: 1,
        yield_windows: 1,
        evict_windows: 1,
        release_windows: 1,
    };
    let mut balancer = MemoryBalancer::with_hysteresis(hysteresis).unwrap();
    let mut frame = workload(1, 1, 0, 100 * MIB, 150 * MIB);
    frame.reclaim_policy = ReclaimPolicy::EvictImmediately;
    balancer.admit(frame).unwrap();
    let host = sample(8 * GIB, 0, MemoryPressure::Normal);
    balancer.observe(host, &[]);
    let breach = [MemoryUsage {
        frame: 1,
        resident_bytes: 180 * MIB,
        growth_bytes_per_second: 0,
    }];
    balancer.observe(host, &breach);
    assert!(
        balancer
            .observe(host, &breach)
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::EvictTree(_))),
        "the sustained breach did not select eviction"
    );
    for attempt in 0..2 {
        assert!(
            balancer
                .observe(host, &breach)
                .actions
                .iter()
                .any(|action| matches!(action, MemoryControlAction::EvictTree(_))),
            "a surviving tree was not retried after failed eviction attempt {attempt}"
        );
    }
}

#[test]
fn zero_host_budget_evicts_without_submitting_unenforceable_zero_caps() {
    let mut balancer = MemoryBalancer::new();
    balancer.admit(workload(1, 1, 0, 2 * GIB, 4 * GIB)).unwrap();
    let usage = [MemoryUsage {
        frame: 1,
        resident_bytes: 16 * MIB,
        growth_bytes_per_second: 0,
    }];
    let decision = balancer.observe(sample(4 * GIB, 0, MemoryPressure::Normal), &usage);
    assert_eq!(decision.pool.allocatable_bytes, 0);
    assert!(
        !decision
            .actions
            .iter()
            .any(|action| matches!(action, MemoryControlAction::RebalanceCap(_))),
        "zero caps must not be submitted to platform validation"
    );
    let eviction = decision
        .actions
        .iter()
        .find_map(|action| match action {
            MemoryControlAction::EvictTree(receipt) => Some(*receipt),
            _ => None,
        })
        .expect("zero host budget must stop the workload");
    assert_eq!(eviction.reason, MemoryControlReason::ZeroHostBudget);
    assert_eq!(eviction.effective_soft_cap_bytes, 0);
    assert_eq!(eviction.effective_hard_cap_bytes, 0);
}

#[test]
fn simultaneous_pressure_hard_reductions_do_not_arm_platform_eviction() {
    let mut balancer = MemoryBalancer::new();
    balancer.admit(workload(1, 1, 0, 4 * GIB, 8 * GIB)).unwrap();
    balancer.admit(workload(2, 1, 0, 4 * GIB, 8 * GIB)).unwrap();
    let usage = [
        MemoryUsage {
            frame: 1,
            resident_bytes: 3 * GIB,
            growth_bytes_per_second: 0,
        },
        MemoryUsage {
            frame: 2,
            resident_bytes: 3 * GIB,
            growth_bytes_per_second: 0,
        },
    ];
    let decision = balancer.observe(sample(8 * GIB, 0, MemoryPressure::Critical), &usage);
    assert_eq!(decision.pool.allocatable_bytes, 2 * GIB);
    let updates: Vec<MemoryAllocation> = decision
        .actions
        .iter()
        .filter_map(|action| match action {
            MemoryControlAction::RebalanceCap(allocation) => Some(*allocation),
            _ => None,
        })
        .collect();
    assert_eq!(updates.len(), 2);
    for update in updates {
        assert!(
            update.effective_hard_cap_bytes >= 3 * GIB,
            "pressure reduction armed a lethal hard cap before victim selection: {update:?}"
        );
    }
}
