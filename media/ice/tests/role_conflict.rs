mod common;

use common::*;
use ezk_ice::IceConnectionState;
use std::time::{Duration, Instant};
use stun_types::{Class, attributes::Username};

#[test]
fn role_error_is_authenticated_with_local_password() {
    let mut agent = agent(true);

    // The agent's tie-breaker is always >= 0, so it keeps its role
    deliver(
        &mut agent,
        Instant::now(),
        peer_request(Role::Controlling(0), false),
    );

    let mut response = single_response(&mut agent);
    assert_eq!(response.msg.class(), Class::Error);
    assert_eq!(response.error_code(), Some(487));
    assert!(response.msg.attribute::<Username>().is_none());
    assert!(is_signed_with(&mut response.msg, &local_credentials().pwd));
}

#[test]
fn controlling_agent_switches_on_larger_tie_breaker() {
    let now = Instant::now();
    let mut agent = agent(true);

    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), false),
    );
    assert_eq!(single_response(&mut agent).msg.class(), Class::Success);

    agent.poll(now);
    let mut requests = requests(&mut agent);
    assert!(!requests.is_empty());
    for request in &mut requests {
        assert!(request.controlled().is_some() && request.controlling().is_none());
    }
}

#[test]
fn controlled_agent_switches_on_smaller_tie_breaker() {
    let now = Instant::now();
    let mut agent = agent(false);

    // RFC 8445 Section 7.3.1.1: tie-breaker >= ICE-CONTROLLED -> switch to the controlling role
    deliver(&mut agent, now, peer_request(Role::Controlled(0), false));
    assert_eq!(single_response(&mut agent).msg.class(), Class::Success);

    agent.poll(now);
    let mut requests = requests(&mut agent);
    assert!(!requests.is_empty());
    for request in &mut requests {
        assert!(request.controlling().is_some() && request.controlled().is_none());
    }
}

#[test]
fn controlled_agent_keeps_role_on_larger_tie_breaker() {
    let now = Instant::now();
    let mut agent = agent(false);

    // RFC 8445 Section 7.3.1.1: tie-breaker < ICE-CONTROLLED -> 487, retain the controlled role
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlled(u64::MAX), false),
    );
    assert_eq!(single_response(&mut agent).error_code(), Some(487));

    agent.poll(now);
    let mut requests = requests(&mut agent);
    assert!(!requests.is_empty());
    for request in &mut requests {
        assert!(request.controlled().is_some() && request.controlling().is_none());
    }
}

#[test]
fn role_error_response_switches_role_and_tie_breaker() {
    let mut now = Instant::now();
    let mut agent = agent(true);

    agent.poll(now);
    let mut requests1 = requests(&mut agent);
    assert_eq!(requests1.len(), 1);
    let tie_breaker = requests1[0].controlling().unwrap();

    deliver(
        &mut agent,
        now,
        peer_response(requests1[0].msg.transaction_id(), true),
    );

    // RFC 8445 Section 7.2.5.1: switch to the controlled role, change the tie-breaker and retry the pair
    now += Duration::from_millis(50);
    agent.poll(now);
    let mut requests2 = requests(&mut agent);
    assert_eq!(requests2.len(), 1);
    assert!(requests2[0].controlling().is_none());
    assert_ne!(requests2[0].controlled(), None);
    assert_ne!(requests2[0].controlled(), Some(tie_breaker));

    // A late 487 to a request carrying the previous role must not switch the role back
    deliver(
        &mut agent,
        now,
        peer_response(requests1[0].msg.transaction_id(), true),
    );
    deliver(
        &mut agent,
        now,
        peer_response(requests2[0].msg.transaction_id(), false),
    );

    now += Duration::from_millis(50);
    agent.poll(now);
    for request in &mut self::requests(&mut agent) {
        assert!(request.controlling().is_none());
    }
}

#[test]
fn role_switch_cancels_pending_nomination() {
    let mut now = Instant::now();
    let mut agent = agent(true);

    agent.poll(now);
    let requests1 = requests(&mut agent);
    assert_eq!(requests1.len(), 1);

    // Check succeeds, the next poll nominates the pair
    deliver(
        &mut agent,
        now,
        peer_response(requests1[0].msg.transaction_id(), false),
    );
    agent.poll(now);

    // Peer wins the role conflict before the nomination has been sent
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), false),
    );
    let _ = sent(&mut agent);

    // The pair has already succeeded, now it's up to the peer to nominate it
    for _ in 0..10 {
        now += Duration::from_millis(50);
        agent.poll(now);

        for request in &mut requests(&mut agent) {
            assert!(request.controlled().is_some());
            assert!(!request.use_candidate());
        }
    }

    assert_ne!(agent.connection_state(), IceConnectionState::Connected);

    // Once the peer nominates the pair it is used
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), true),
    );

    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
}

#[test]
fn both_controlling() {
    let mut network = Network::with_candidates(
        true,
        true,
        &["192.168.178.10", "10.10.10.10"],
        &["192.168.178.10", "10.10.10.10"],
    );
    network.run(Duration::from_secs(30));
    network.assert_connected();
}

#[test]
fn both_controlled() {
    let mut network = Network::with_candidates(false, false, &["10.10.10.10"], &["10.10.10.10"]);
    network.run(Duration::from_secs(30));
    network.assert_connected();
}
