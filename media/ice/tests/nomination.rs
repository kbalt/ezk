mod common;

use common::*;
use ezk_ice::{Component, IceAgent, IceConnectionState};
use std::{
    collections::HashSet,
    net::SocketAddr,
    time::{Duration, Instant},
};

/// Address of the peer's second, lower priority host candidate
const OTHER_PEER_ADDR: &str = "10.0.0.3:3000";

fn peer_addr() -> SocketAddr {
    PEER_ADDR.parse().unwrap()
}

fn other_peer_addr() -> SocketAddr {
    OTHER_PEER_ADDR.parse().unwrap()
}

/// Agent with a high priority pair towards `PEER_ADDR` and a low priority pair towards `OTHER_PEER_ADDR`
fn agent_with_two_pairs(is_controlling: bool) -> IceAgent {
    let mut agent = agent(is_controlling);
    agent.add_remote_candidate(&candidate("host", other_peer_addr(), 1694498815));
    agent
}

fn unless_to_peer_addr(request: &mut Sent) -> Option<Vec<u8>> {
    if request.target == peer_addr() {
        None
    } else {
        success(request)
    }
}

fn nominations(requests: &[Request]) -> Vec<&Request> {
    requests.iter().filter(|r| r.use_candidate).collect()
}

#[test]
fn better_pair_is_nominated_when_its_retransmit_succeeds() {
    let mut now = Instant::now();
    let mut agent = agent_with_two_pairs(true);

    // The first check of the better pair is lost
    let mut lost_first = false;
    let (requests, _) = run(&mut agent, &mut now, Duration::from_secs(1), |request| {
        if request.target == peer_addr() && !lost_first {
            lost_first = true;
            return None;
        }

        success(request)
    });

    let nominated: HashSet<SocketAddr> = nominations(&requests).iter().map(|r| r.target).collect();
    assert_eq!(nominated, HashSet::from([peer_addr()]));

    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
    assert_eq!(
        agent.discovered_addr(Component::Rtp),
        Some((LOCAL_ADDR.parse().unwrap(), peer_addr()))
    );
}

#[test]
fn nomination_waits_at_most_the_nomination_delay() {
    let mut now = Instant::now();
    let mut agent = agent_with_two_pairs(true);

    // The better pair is unreachable
    let (requests, _) = run(
        &mut agent,
        &mut now,
        Duration::from_secs(1),
        unless_to_peer_addr,
    );

    let first_success = requests
        .iter()
        .find(|r| r.target == other_peer_addr())
        .unwrap()
        .at;

    let nominations = nominations(&requests);
    assert_eq!(nominations.len(), 1);
    assert_eq!(nominations[0].target, other_peer_addr());

    let delay = nominations[0].at - first_success;
    assert!(
        delay >= Duration::from_millis(300) && delay < Duration::from_millis(350),
        "nominated {delay:?} after the first success"
    );

    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
}

#[test]
fn best_pair_is_nominated_without_delay() {
    let start = Instant::now();
    let mut now = start;
    let mut agent = agent_with_two_pairs(true);

    let (requests, _) = run(&mut agent, &mut now, Duration::from_secs(1), success);

    // The better pair is checked and succeeds first, there's nothing to wait for
    let nominations = nominations(&requests);
    assert_eq!(nominations.len(), 1);
    assert_eq!(nominations[0].target, peer_addr());
    assert!(nominations[0].at - start < Duration::from_millis(100));
}

#[test]
fn only_one_pair_is_nominated_while_the_nomination_is_in_flight() {
    let mut now = Instant::now();
    let mut agent = agent_with_two_pairs(true);

    // Both pairs succeed, but the nomination isn't answered
    let (requests, _) = run(&mut agent, &mut now, Duration::from_secs(2), |request| {
        if request.use_candidate() {
            None
        } else {
            success(request)
        }
    });

    let nominated: HashSet<SocketAddr> = nominations(&requests).iter().map(|r| r.target).collect();
    assert_eq!(nominated, HashSet::from([peer_addr()]));
}

#[test]
fn other_pairs_are_not_checked_once_selected_as_controlling() {
    let mut now = Instant::now();
    let mut agent = agent_with_two_pairs(true);

    // The better pair is unreachable, the other one is selected after the nomination delay
    let (requests, _) = run(
        &mut agent,
        &mut now,
        Duration::from_secs(20),
        unless_to_peer_addr,
    );

    let selected_at = nominations(&requests)[0].at;

    // The check of the unreachable pair isn't retransmitted anymore, only consent checks are sent
    assert!(
        requests
            .iter()
            .filter(|r| r.at > selected_at)
            .all(|r| r.target == other_peer_addr())
    );
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
}

#[test]
fn other_pairs_are_not_checked_once_selected_as_controlled() {
    let mut now = Instant::now();
    let mut agent = agent_with_two_pairs(false);

    // The better pair is unreachable
    let (requests, _) = run(
        &mut agent,
        &mut now,
        Duration::from_millis(200),
        unless_to_peer_addr,
    );
    assert!(requests.iter().any(|r| r.target == peer_addr()));

    // The peer nominates the other pair
    deliver_from(
        &mut agent,
        now,
        other_peer_addr(),
        peer_request(Role::Controlling(u64::MAX), true),
    );
    let _ = sent(&mut agent);

    assert_eq!(agent.connection_state(), IceConnectionState::Connected);

    let (requests, _) = run(
        &mut agent,
        &mut now,
        Duration::from_secs(20),
        unless_to_peer_addr,
    );

    assert!(requests.iter().all(|r| r.target == other_peer_addr()));
}
