mod common;

use common::*;
use ezk_ice::{Component, IceAgent};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

/// Maximum number of candidate pairs of an agent
const MAX_PAIRS: usize = 100;

/// Remote host candidates with decreasing priority
fn remote_candidates(n: usize) -> Vec<sdp_types::IceCandidate> {
    (0..n)
        .map(|i| {
            let addr: SocketAddr = format!("10.1.{}.{}:{}", i / 256, i % 256, 2000 + i % 1000)
                .parse()
                .unwrap();

            candidate("host", addr, 2130706431 - i as u32)
        })
        .collect()
}

#[test]
fn many_remote_candidates_are_paired_quickly() {
    let mut agent = IceAgent::new_for_offer(local_credentials(), true, true);

    for i in 0..8 {
        agent.add_host_addr(Component::Rtp, format!("10.0.{i}.1:1000").parse().unwrap());
    }

    // Pairing used to walk all local and remote candidates for every remote candidate, which took minutes here
    let start = Instant::now();
    agent.set_remote_data(peer_credentials(), &remote_candidates(5000), true);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn checks_are_limited_to_max_pairs() {
    let mut now = Instant::now();
    let mut agent = agent_with_hosts(&[LOCAL_ADDR, "10.0.1.1:1000"]);

    for candidate in remote_candidates(1000) {
        agent.add_remote_candidate(&candidate);
    }

    let checks = checks(&mut agent, &mut now, Duration::from_secs(30));

    assert_eq!(checks.len(), MAX_PAIRS);
}

#[test]
fn pruned_pairs_are_not_checked_again() {
    let mut now = Instant::now();
    let mut agent = agent_with_hosts(&[LOCAL_ADDR, "10.0.1.1:1000"]);

    for candidate in remote_candidates(MAX_PAIRS / 2) {
        agent.add_remote_candidate(&candidate);
    }

    let top_priority_candidate = |addr: &str| candidate("host", addr.parse().unwrap(), 2130706500);

    // None of the checks are answered. The first pairs have failed, while lower priority pairs are still in progress
    // when a new candidate requires pairs to be pruned.
    let mut checks = Checks::default();
    checks.run(&mut agent, &mut now, Duration::from_millis(16_300));
    agent.add_remote_candidate(&top_priority_candidate("10.2.0.1:2000"));

    // Once all checks have failed, another candidate requires pruning again
    checks.run(&mut agent, &mut now, Duration::from_secs(9));
    agent.add_remote_candidate(&top_priority_candidate("10.2.0.2:2000"));
    checks.run(&mut agent, &mut now, Duration::from_secs(20));

    // No pair was created again after it had been pruned
    for (pair, transactions) in checks.iter() {
        assert_eq!(transactions.len(), 1, "{pair:?} was checked repeatedly");
    }
}

#[test]
fn peer_reflexive_candidates_are_limited() {
    let mut now = Instant::now();
    let mut agent = agent_with_hosts(&[LOCAL_ADDR]);

    let mut checks = Checks::default();
    let mut responses = 0;

    // Authenticated checks from many different addresses
    for i in 0..2000u32 {
        let source: SocketAddr = format!("198.51.{}.{}:{}", i / 256, i % 256, 3000 + i % 1000)
            .parse()
            .unwrap();

        deliver_from(
            &mut agent,
            now,
            source,
            peer_request(Role::Controlling(u64::MAX), false),
        );
        responses += checks.collect(&mut agent);

        if i % 10 == 0 {
            agent.poll(now);
            responses += checks.collect(&mut agent);
            now += Duration::from_millis(50);
        }
    }

    checks.run(&mut agent, &mut now, Duration::from_secs(60));

    // Every check is answered, but only a limited number of addresses is checked
    assert_eq!(responses, 2000);
    assert!(
        checks.targets().len() <= MAX_PAIRS,
        "{}",
        checks.targets().len()
    );
}
