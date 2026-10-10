mod common;

use common::*;
use ezk_ice::{Component, IceAgent, IceConnectionState, IceEvent};
use std::time::{Duration, Instant};

/// Take all events, returning the connection state changes
fn state_changes(agent: &mut IceAgent) -> Vec<IceConnectionState> {
    let mut changes = vec![];

    while let Some(event) = agent.pop_event() {
        if let IceEvent::ConnectionStateChanged { new, .. } = event {
            changes.push(new);
        }
    }

    changes
}

fn states(changes: Vec<(Instant, IceConnectionState)>) -> Vec<IceConnectionState> {
    changes.into_iter().map(|(_, state)| state).collect()
}

#[test]
fn no_remote_candidates_fails_after_pac_timer() {
    let mut now = Instant::now();
    let mut agent = agent_with_hosts(&[LOCAL_ADDR]);

    // No pairs to check, but the peer may still reach the agent (RFC 8863)
    let (_, changes) = run(&mut agent, &mut now, Duration::from_secs(39), no_response);
    assert!(changes.is_empty(), "{changes:?}");
    assert_eq!(agent.connection_state(), IceConnectionState::New);

    let (_, changes) = run(&mut agent, &mut now, Duration::from_secs(1), no_response);
    assert_eq!(states(changes), [IceConnectionState::Failed]);
}

#[test]
fn failed_checks_fail_after_pac_timer() {
    let mut now = Instant::now();
    let mut agent = agent(false);

    // All checks have timed out after ~16s
    let (_, changes) = run(&mut agent, &mut now, Duration::from_secs(39), no_response);
    assert_eq!(states(changes), [IceConnectionState::Checking]);

    let (_, changes) = run(&mut agent, &mut now, Duration::from_secs(1), no_response);
    assert_eq!(states(changes), [IceConnectionState::Failed]);

    assert_eq!(agent.timeout(now), None);
}

#[test]
fn peer_reflexive_pair_without_remote_candidates() {
    let start = Instant::now();
    let mut now = start;
    let mut agent = agent_with_hosts(&[LOCAL_ADDR]);

    agent.poll(now);
    assert!(state_changes(&mut agent).is_empty());

    // The peer's check creates a peer-reflexive candidate, which is checked
    now += Duration::from_secs(1);
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), true),
    );
    assert_eq!(state_changes(&mut agent), [IceConnectionState::Checking]);

    agent.poll(now);
    let requests = requests(&mut agent);
    assert_eq!(requests.len(), 1);

    deliver(
        &mut agent,
        now,
        peer_response(requests[0].msg.transaction_id(), false),
    );
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
}

#[test]
fn late_poll_does_not_cause_retransmit_burst() {
    let start = Instant::now();

    let mut stun_agent = IceAgent::new_for_offer(local_credentials(), true, true);
    stun_agent.add_host_addr(Component::Rtp, LOCAL_ADDR.parse().unwrap());
    stun_agent.add_stun_server("192.0.2.1:3478".parse().unwrap());

    for mut agent in [stun_agent, agent(true)] {
        agent.poll(start);
        assert_eq!(sent(&mut agent).len(), 1);

        // Poll long after the first retransmit was due
        let late = start + Duration::from_secs(2);
        agent.poll(late);
        assert_eq!(sent(&mut agent).len(), 1);

        let timeout = agent.timeout(late).unwrap();
        assert!(timeout > Duration::ZERO);

        // The next retransmit is due after the full retransmit interval
        agent.poll(late + timeout - Duration::from_millis(1));
        assert!(sent(&mut agent).is_empty());
    }
}

#[test]
fn controlled_agent_waiting_for_nomination_is_not_woken_up_every_ta() {
    let now = Instant::now();
    let mut agent = agent(false);

    // The pair succeeds, but the peer never nominates it
    agent.poll(now);
    let requests = requests(&mut agent);
    deliver(
        &mut agent,
        now,
        peer_response(requests[0].msg.transaction_id(), false),
    );

    agent.poll(now);
    assert!(agent.timeout(now).unwrap() > Duration::from_secs(1));
}

#[test]
fn idle_poll_does_not_delay_the_next_check() {
    let start = Instant::now();
    let mut agent = agent_with_hosts(&[LOCAL_ADDR]);

    // Nothing to check yet
    agent.poll(start);
    assert!(requests(&mut agent).is_empty());

    // A candidate arrives shortly after, it's checked right away
    let now = start + Duration::from_millis(10);
    agent.add_remote_candidate(&host_candidate(PEER_ADDR.parse().unwrap()));
    assert_eq!(agent.timeout(now), Some(Duration::ZERO));

    agent.poll(now);
    assert_eq!(requests(&mut agent).len(), 1);
}
