mod common;

use common::*;
use ezk_ice::{Component, IceAgent};
use sdp_types::UntaggedAddress;
use std::{
    collections::HashSet,
    net::{SocketAddr, SocketAddrV6},
    time::{Duration, Instant},
};
use stun_types::{
    Class, MessageBuilder, Method, TransactionId,
    attributes::{Fingerprint, XorMappedAddress},
};

const STUN_SERVER: &str = "192.0.2.1:3478";

fn stun_server_response(transaction_id: TransactionId, mapped: SocketAddr) -> Vec<u8> {
    let mut builder = MessageBuilder::new(Class::Success, Method::Binding, transaction_id);
    builder.add_attr(XorMappedAddress(mapped));
    builder.add_attr(Fingerprint);
    builder.finish()
}

/// Agent with a host candidate, a STUN server and a remote candidate. Returns the agent and the STUN server
/// request's transaction id.
fn agent_with_stun_server(now: Instant) -> (IceAgent, TransactionId, Vec<Sent>) {
    let mut agent = agent(true);
    agent.add_stun_server(STUN_SERVER.parse().unwrap());

    agent.poll(now);

    let (to_server, checks): (Vec<_>, Vec<_>) = requests(&mut agent)
        .into_iter()
        .partition(|r| r.target == STUN_SERVER.parse().unwrap());

    assert_eq!(to_server.len(), 1);

    (agent, to_server[0].msg.transaction_id(), checks)
}

#[test]
fn server_reflexive_candidate_is_not_paired() {
    let start = Instant::now();
    let mut now = start;
    let (mut agent, server_transaction, checks) = agent_with_stun_server(now);

    let mut transactions: HashSet<_> = checks.iter().map(|r| r.msg.transaction_id()).collect();

    // The server-reflexive candidate is learned after the checks started
    now += Duration::from_millis(10);
    let public: SocketAddr = "203.0.113.5:6000".parse().unwrap();
    deliver_from(
        &mut agent,
        now,
        STUN_SERVER.parse().unwrap(),
        stun_server_response(server_transaction, public),
    );

    let srflx = agent.ice_candidates();
    assert!(srflx.iter().any(|c| c.typ == "srflx" && c.port == 6000));

    // It sends from the same base as the host candidate, so there is nothing new to check
    while now - start < Duration::from_millis(200) {
        agent.poll(now);
        transactions.extend(requests(&mut agent).iter().map(|r| r.msg.transaction_id()));
        now += Duration::from_millis(10);
    }

    assert_eq!(transactions.len(), 1);
}

#[test]
fn server_reflexive_candidate_equal_to_host_is_not_advertised() {
    let now = Instant::now();
    let (mut agent, server_transaction, _) = agent_with_stun_server(now);

    // A host with a public address, the STUN server sees the host candidate's address
    deliver_from(
        &mut agent,
        now,
        STUN_SERVER.parse().unwrap(),
        stun_server_response(server_transaction, LOCAL_ADDR.parse().unwrap()),
    );

    let candidates = agent.ice_candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].typ, "host");

    assert_eq!(
        agent.discovered_addr(Component::Rtp),
        None,
        "nothing has been checked yet"
    );
}

#[test]
fn only_valid_host_addresses_are_used() {
    let mut agent = IceAgent::new_for_offer(local_credentials(), true, true);

    let link_local_with_scope =
        SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 1000, 0, 2));

    let valid: Vec<SocketAddr> = [
        "10.0.0.1:1000",
        "169.254.1.1:1000",
        "127.0.0.1:1000",
        "[2001:db8::1]:1000",
        "[::1]:1000",
    ]
    .iter()
    .map(|addr| addr.parse().unwrap())
    .chain([link_local_with_scope])
    .collect();

    let invalid = [
        "0.0.0.0:1000",
        "10.0.0.2:0",
        "224.0.0.1:1000",
        "255.255.255.255:1000",
        "[::]:1000",
        "[ff02::1]:1000",
        "[fec0::1]:1000",
        "[fe80::2]:1000",
        "[::ffff:10.0.0.3]:1000",
        "[::10.0.0.4]:1000",
    ];

    for addr in invalid {
        agent.add_host_addr(Component::Rtp, addr.parse().unwrap());
    }

    for addr in &valid {
        agent.add_host_addr(Component::Rtp, *addr);
    }

    let candidates: HashSet<SocketAddr> = agent
        .ice_candidates()
        .into_iter()
        .map(|candidate| {
            let UntaggedAddress::IpAddress(ip) = candidate.address else {
                panic!("unexpected address {}", candidate.address);
            };

            SocketAddr::new(ip, candidate.port)
        })
        .collect();

    let expected: HashSet<SocketAddr> = valid
        .iter()
        .map(|addr| SocketAddr::new(addr.ip(), addr.port()))
        .collect();

    assert_eq!(candidates, expected);
}

/// Host candidates in the order the host addresses are typically listed: IPv4 first, physical before virtual interfaces
fn agent_with_dual_stack_hosts() -> IceAgent {
    agent_with_hosts(&[
        "192.168.1.10:1000",
        "172.17.0.1:1000",
        "[2001:db8::1]:1000",
        "[fd00::1]:1000",
    ])
}

#[test]
fn host_candidates_prefer_earlier_addresses_and_alternate_families() {
    let agent = agent_with_dual_stack_hosts();

    let mut candidates = agent.ice_candidates();
    candidates.sort_by_key(|c| std::cmp::Reverse(c.priority));

    let by_priority: Vec<String> = candidates.iter().map(|c| c.address.to_string()).collect();
    assert_eq!(
        by_priority,
        ["2001:db8::1", "192.168.1.10", "fd00::1", "172.17.0.1"]
    );

    // Priorities stay unique and of the host type
    let priorities: HashSet<u64> = candidates.iter().map(|c| c.priority).collect();
    assert_eq!(priorities.len(), candidates.len());
    assert!(candidates.iter().all(|c| c.priority >> 24 == 126));
}

#[test]
fn checks_alternate_address_families() {
    let mut now = Instant::now();
    let mut agent = agent_with_dual_stack_hosts();

    agent.add_remote_candidate(&host_candidate("10.0.0.2:2000".parse().unwrap()));
    agent.add_remote_candidate(&host_candidate("[2001:db8::2]:2000".parse().unwrap()));

    let mut checked_families = vec![];

    while checked_families.len() < 4 {
        agent.poll(now);

        for request in requests(&mut agent) {
            checked_families.push(request.target.is_ipv6());
        }

        now += Duration::from_millis(50);
    }

    assert_eq!(checked_families, [true, false, true, false]);
}
