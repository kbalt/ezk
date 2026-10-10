mod common;

use common::*;
use ezk_ice::{Component, IceConnectionState};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

#[test]
fn relayed_candidate_is_used() {
    let mut now = Instant::now();
    let relay: SocketAddr = "198.51.100.5:3478".parse().unwrap();

    let mut agent = agent_with_hosts(&[LOCAL_ADDR]);
    agent.add_remote_candidate(&candidate("relay", relay, 16777215));

    agent.poll(now);
    let requests = requests(&mut agent);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].target, relay);

    // The peer answers through its relay and nominates the pair
    deliver_from(
        &mut agent,
        now,
        relay,
        peer_response(requests[0].msg.transaction_id(), false),
    );

    now += Duration::from_millis(10);
    deliver_from(
        &mut agent,
        now,
        relay,
        peer_request(Role::Controlling(u64::MAX), true),
    );

    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
    assert_eq!(
        agent.discovered_addr(Component::Rtp),
        Some((LOCAL_ADDR.parse().unwrap(), relay))
    );
}

#[test]
fn signalled_peer_reflexive_candidate_is_checked_once_peer_checks_arrive() {
    let mut now = Instant::now();
    let prflx: SocketAddr = "203.0.113.7:4000".parse().unwrap();

    let mut agent = agent_with_hosts(&[LOCAL_ADDR]);
    agent.add_remote_candidate(&candidate("prflx", prflx, 1845501695));

    // Like learned peer-reflexive candidates it's only paired with the local candidate a check was received on
    let checks1 = checks(&mut agent, &mut now, Duration::from_millis(100));
    assert!(checks1.is_empty());

    deliver_from(
        &mut agent,
        now,
        prflx,
        peer_request(Role::Controlling(u64::MAX), false),
    );
    assert_eq!(single_response(&mut agent).target, prflx);

    let checks2 = checks(&mut agent, &mut now, Duration::from_millis(100));
    let local_ip = LOCAL_ADDR.parse::<SocketAddr>().unwrap().ip();
    assert_eq!(
        checks2.keys().copied().collect::<Vec<_>>(),
        [(local_ip, prflx)]
    );
}

#[test]
fn candidate_type_is_case_insensitive() {
    let mut now = Instant::now();
    let host: SocketAddr = "10.0.0.2:2000".parse().unwrap();
    let relay: SocketAddr = "198.51.100.5:3478".parse().unwrap();

    let mut agent = agent_with_hosts(&[LOCAL_ADDR]);
    agent.add_remote_candidate(&candidate("HOST", host, 2130706431));
    agent.add_remote_candidate(&candidate("Relay", relay, 16777215));

    let checks = checks(&mut agent, &mut now, Duration::from_millis(200));
    assert_eq!(checks.targets(), HashSet::from([host, relay]));
}

#[test]
fn duplicate_candidate_is_checked_once() {
    let mut now = Instant::now();
    let host: SocketAddr = "10.0.0.2:2000".parse().unwrap();

    let mut agent = agent_with_hosts(&[LOCAL_ADDR]);
    agent.add_remote_candidate(&candidate("host", host, 2130706431));
    agent.add_remote_candidate(&candidate("host", host, 2130706431));

    let checks = checks(&mut agent, &mut now, Duration::from_millis(200));
    assert_eq!(checks.len(), 1);
    assert_eq!(checks.values().next().unwrap().len(), 1);
}

#[test]
fn signalled_candidate_replaces_learned_peer_reflexive_candidate() {
    let mut now = Instant::now();
    let other_local: SocketAddr = "10.0.1.1:1000".parse().unwrap();
    let relay: SocketAddr = "198.51.100.5:3478".parse().unwrap();

    let mut agent = agent_with_hosts(&[LOCAL_ADDR, &other_local.to_string()]);

    // A check from an unknown address creates a peer-reflexive candidate, which is only paired with the local
    // candidate the check was received on
    deliver_from(
        &mut agent,
        now,
        relay,
        peer_request(Role::Controlling(u64::MAX), false),
    );

    let local_ip = LOCAL_ADDR.parse::<SocketAddr>().unwrap().ip();
    let checks1 = checks(&mut agent, &mut now, Duration::from_millis(100));
    assert_eq!(
        checks1.keys().copied().collect::<Vec<_>>(),
        [(local_ip, relay)]
    );

    // The same address is signalled later, it is now paired with all local candidates
    agent.add_remote_candidate(&candidate("relay", relay, 16777215));

    let checks2 = checks(&mut agent, &mut now, Duration::from_millis(500));
    assert_eq!(
        checks2.keys().copied().collect::<HashSet<_>>(),
        HashSet::from([(local_ip, relay), (other_local.ip(), relay)])
    );

    // The existing pair only retransmits its check, no duplicate pair was created
    assert_eq!(checks2[&(local_ip, relay)], checks1[&(local_ip, relay)]);
    assert_eq!(checks2[&(other_local.ip(), relay)].len(), 1);
}

#[test]
fn invalid_remote_addresses_are_not_checked() {
    let mut now = Instant::now();
    let mut agent = agent_with_hosts(&[LOCAL_ADDR, "[2001:db8::1]:1000"]);

    for addr in [
        "0.0.0.0:9",
        "224.0.0.251:5353",
        "255.255.255.255:9",
        "10.0.0.2:0",
        "[::]:9",
        "[ff02::fb]:5353",
        "[::ffff:10.0.0.2]:2000",
    ] {
        agent.add_remote_candidate(&candidate("host", addr.parse().unwrap(), 2130706431));
    }

    agent.add_remote_candidate(&candidate("host", PEER_ADDR.parse().unwrap(), 2130706431));

    let checks = checks(&mut agent, &mut now, Duration::from_secs(1));
    assert_eq!(
        checks.targets(),
        HashSet::from([PEER_ADDR.parse().unwrap()])
    );
}

#[test]
fn loopback_is_only_paired_with_loopback() {
    let mut now = Instant::now();
    let mut agent = agent_with_hosts(&[LOCAL_ADDR, "127.0.0.1:1000"]);

    let peer_loopback: SocketAddr = "127.0.0.1:2000".parse().unwrap();

    agent.add_remote_candidate(&candidate("host", PEER_ADDR.parse().unwrap(), 2130706431));
    agent.add_remote_candidate(&candidate("host", peer_loopback, 2130706430));

    let checks = checks(&mut agent, &mut now, Duration::from_secs(1));
    let pairs: HashSet<(IpAddr, SocketAddr)> = checks.keys().copied().collect();

    assert_eq!(
        pairs,
        HashSet::from([
            ("10.0.0.1".parse().unwrap(), PEER_ADDR.parse().unwrap()),
            ("127.0.0.1".parse().unwrap(), peer_loopback),
        ])
    );
}
