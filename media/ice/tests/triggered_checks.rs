//! Triggered checks and nomination by the controlling peer (RFC 8445 Section 7.3.1.4 & 7.3.1.5)

mod common;

use common::*;
use ezk_ice::{Component, IceAgent, IceConnectionState, IceCredentials};
use std::{
    collections::HashSet,
    net::SocketAddr,
    time::{Duration, Instant},
};

#[test]
fn failed_pair_is_revived_by_peer_check() {
    let mut now = Instant::now();
    let mut agent = agent(false);

    // None of the agent's checks reach the peer, ICE fails once the PAC timer expired
    run(&mut agent, &mut now, Duration::from_secs(40), no_response);
    assert_eq!(agent.connection_state(), IceConnectionState::Failed);

    // The controlling peer reaches the agent and nominates the pair
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), true),
    );
    assert_eq!(
        single_response(&mut agent).msg.class(),
        stun_types::Class::Success
    );
    assert_eq!(agent.connection_state(), IceConnectionState::Checking);

    // The agent checks the pair again right away
    now += Duration::from_millis(50);
    agent.poll(now);
    let requests = requests(&mut agent);
    assert_eq!(requests.len(), 1);

    deliver(
        &mut agent,
        now,
        peer_response(requests[0].msg.transaction_id(), false),
    );

    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
    assert_eq!(
        agent.discovered_addr(Component::Rtp),
        Some((LOCAL_ADDR.parse().unwrap(), PEER_ADDR.parse().unwrap()))
    );
}

#[test]
fn in_progress_pair_is_checked_again_on_peer_check() {
    let start = Instant::now();
    let mut agent = agent(false);

    agent.poll(start);
    let requests1 = requests(&mut agent);
    assert_eq!(requests1.len(), 1);

    // The check is lost, but the peer's check arrives before the first retransmit
    let now = start + Duration::from_millis(100);
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), false),
    );
    assert_eq!(agent.timeout(now), Some(Duration::ZERO));

    agent.poll(now);
    let requests2 = requests(&mut agent);
    assert_eq!(requests2.len(), 1);
    assert_ne!(
        requests2[0].msg.transaction_id(),
        requests1[0].msg.transaction_id()
    );

    // A late response to the cancelled check is still accepted
    deliver(
        &mut agent,
        now,
        peer_response(requests1[0].msg.transaction_id(), false),
    );

    // The peer's nomination concludes ICE without another check
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), true),
    );
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);

    let pair_in_use = Some((LOCAL_ADDR.parse().unwrap(), PEER_ADDR.parse().unwrap()));
    assert_eq!(agent.discovered_addr(Component::Rtp), pair_in_use);

    // The response to the newer check doesn't change anything
    deliver(
        &mut agent,
        now,
        peer_response(requests2[0].msg.transaction_id(), false),
    );
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
    assert_eq!(agent.discovered_addr(Component::Rtp), pair_in_use);
}

#[test]
fn checks_on_selected_pair_trigger_no_checks() {
    let mut now = Instant::now();
    let mut agent = agent(false);

    agent.poll(now);
    let requests1 = requests(&mut agent);
    deliver(
        &mut agent,
        now,
        peer_response(requests1[0].msg.transaction_id(), false),
    );
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), true),
    );
    let _ = sent(&mut agent);
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);

    // Consent checks of the peer are answered, but don't cause any checks from the agent. It only sends its own
    // consent checks every 4-6 seconds.
    let mut sent_requests = 0;

    for _ in 0..10 {
        now += Duration::from_secs(1);

        deliver(
            &mut agent,
            now,
            peer_request(Role::Controlling(u64::MAX), true),
        );
        assert_eq!(
            single_response(&mut agent).msg.class(),
            stun_types::Class::Success
        );

        agent.poll(now);

        for mut request in requests(&mut agent) {
            assert!(!request.use_candidate());
            sent_requests += 1;

            deliver(
                &mut agent,
                now,
                peer_response(request.msg.transaction_id(), false),
            );
        }
    }

    assert!(sent_requests <= 2, "{sent_requests} checks sent");
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
}

/// Offerer `a` and answerer `b`, the answer reaches `a` late
fn late_answer_network() -> (Network, IceCredentials) {
    let a_credentials = IceCredentials::random();
    let b_credentials = IceCredentials::random();

    let mut a = IceAgent::new_for_offer(a_credentials.clone(), true, true);
    a.add_host_addr(Component::Rtp, "10.0.0.1:5555".parse().unwrap());

    let mut b = IceAgent::new_from_answer(b_credentials.clone(), a_credentials, false, true);
    b.add_host_addr(Component::Rtp, "10.0.0.2:4444".parse().unwrap());

    for c in a.ice_candidates() {
        b.add_remote_candidate(&c);
    }

    (Network::new(a, b, 5555, 4444), b_credentials)
}

fn receive_answer(network: &mut Network, b_credentials: IceCredentials) {
    let candidates = network.b.ice_candidates();
    network.a.set_remote_data(b_credentials, &candidates, true);
}

#[test]
fn answerer_connects_after_its_checks_timed_out() {
    let (mut network, b_credentials) = late_answer_network();

    // All checks of the answerer time out before the offerer receives the answer, the PAC timer keeps it from failing
    network.run(Duration::from_secs(20));
    assert_eq!(network.b.connection_state(), IceConnectionState::Checking);

    receive_answer(&mut network, b_credentials);
    network.run(Duration::from_secs(30));
    network.assert_connected();
}

#[test]
fn answerer_connects_to_offerer_behind_filtering_nat() {
    let (mut network, b_credentials) = late_answer_network();

    // Address dependent filtering in front of the offerer: packets are only let in from addresses
    // the offerer has sent to before
    let mut contacted = HashSet::<SocketAddr>::new();
    network.filter = Box::new(move |packet| {
        if packet.source.port() == 5555 {
            contacted.insert(packet.destination);
            true
        } else {
            contacted.contains(&packet.source)
        }
    });

    network.run(Duration::from_secs(13));
    assert_eq!(network.b.connection_state(), IceConnectionState::Checking);

    // Both sides connect as soon as the offerer's first check has opened the filter
    receive_answer(&mut network, b_credentials);
    network.run(Duration::from_secs(14));
    network.assert_connected();
}
