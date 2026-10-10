mod common;

use common::*;
use ezk_ice::{Component, IceAgent, IceConnectionState, ReceivedPkt};
use sdp_types::IceCandidate;
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

const LOCAL_RTCP_ADDR: &str = "10.0.0.1:1001";
const PEER_RTCP_ADDR: &str = "10.0.0.2:2001";

fn rtcp_candidate(addr: &str) -> IceCandidate {
    let mut candidate = host_candidate(addr.parse().unwrap());
    candidate.component = 2;
    candidate.priority = 2130706430u32.into();
    candidate
}

/// Agent without rtcp-mux, with host candidates for RTP and RTCP
fn agent_without_rtcp_mux() -> IceAgent {
    let mut agent =
        IceAgent::new_from_answer(local_credentials(), peer_credentials(), false, false);
    agent.add_host_addr(Component::Rtp, LOCAL_ADDR.parse().unwrap());
    agent.add_host_addr(Component::Rtcp, LOCAL_RTCP_ADDR.parse().unwrap());
    agent
}

/// Deliver a message of the mocked peer for the given component
fn deliver_to(agent: &mut IceAgent, now: Instant, component: Component, data: Vec<u8>) {
    let (source, destination) = match component {
        Component::Rtp => (PEER_ADDR, LOCAL_ADDR),
        Component::Rtcp => (PEER_RTCP_ADDR, LOCAL_RTCP_ADDR),
    };

    agent.receive(
        now,
        ReceivedPkt {
            data,
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
            component,
        },
    );
}

/// The mocked peer answers all checks and nominates the pairs of the given components
fn connect(agent: &mut IceAgent, now: &mut Instant, components: &[Component]) {
    for _ in 0..10 {
        agent.poll(*now);

        for request in requests(agent) {
            let component = if request.target == PEER_ADDR.parse::<SocketAddr>().unwrap() {
                Component::Rtp
            } else {
                Component::Rtcp
            };

            deliver_to(
                agent,
                *now,
                component,
                peer_response(request.msg.transaction_id(), false),
            );
        }

        *now += Duration::from_millis(50);
    }

    for &component in components {
        deliver_to(
            agent,
            *now,
            component,
            peer_request(Role::Controlling(u64::MAX), true),
        );
    }

    let _ = sent(agent);
}

#[test]
fn rtcp_is_not_connected_without_remote_rtcp_candidates() {
    let mut now = Instant::now();

    let mut agent = agent_without_rtcp_mux();
    agent.add_remote_candidate(&host_candidate(PEER_ADDR.parse().unwrap()));
    assert_eq!(agent.components(), [Component::Rtp]);

    agent.poll(now);
    assert_eq!(agent.connection_state(), IceConnectionState::Checking);

    connect(&mut agent, &mut now, &[Component::Rtp]);

    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
    assert_eq!(
        agent.discovered_addr(Component::Rtp),
        Some((LOCAL_ADDR.parse().unwrap(), PEER_ADDR.parse().unwrap()))
    );
    assert_eq!(agent.discovered_addr(Component::Rtcp), None);
}

#[test]
fn rtcp_is_connected_with_remote_rtcp_candidates() {
    let mut now = Instant::now();

    let mut agent = agent_without_rtcp_mux();
    agent.add_remote_candidate(&host_candidate(PEER_ADDR.parse().unwrap()));
    agent.add_remote_candidate(&rtcp_candidate(PEER_RTCP_ADDR));
    assert_eq!(agent.components(), [Component::Rtp, Component::Rtcp]);

    // Both components are required
    connect(&mut agent, &mut now, &[Component::Rtp]);
    assert_eq!(agent.connection_state(), IceConnectionState::Checking);

    connect(&mut agent, &mut now, &[Component::Rtcp]);
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
    assert_eq!(
        agent.discovered_addr(Component::Rtcp),
        Some((
            LOCAL_RTCP_ADDR.parse().unwrap(),
            PEER_RTCP_ADDR.parse().unwrap()
        ))
    );
}

#[test]
fn enabling_rtcp_mux_removes_the_rtcp_component() {
    let mut now = Instant::now();

    let mut agent = agent_without_rtcp_mux();
    agent.add_remote_candidate(&host_candidate(PEER_ADDR.parse().unwrap()));
    agent.add_remote_candidate(&rtcp_candidate(PEER_RTCP_ADDR));

    // Checks of both components are in progress
    for _ in 0..4 {
        agent.poll(now);
        let _ = sent(&mut agent);
        now += Duration::from_millis(50);
    }

    agent.set_remote_data(peer_credentials(), &[], true);
    assert_eq!(agent.components(), [Component::Rtp]);

    let (_, states) = run(&mut agent, &mut now, Duration::from_secs(2), |request| {
        assert_eq!(request.target, PEER_ADDR.parse().unwrap());
        None
    });
    assert!(states.is_empty(), "{states:?}");
}

#[test]
fn rtcp_mux_is_not_disabled_again() {
    let mut now = Instant::now();

    let mut agent = agent(false);
    agent.set_remote_data(peer_credentials(), &[rtcp_candidate(PEER_RTCP_ADDR)], false);
    assert_eq!(agent.components(), [Component::Rtp]);

    connect(&mut agent, &mut now, &[Component::Rtp]);
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);

    // RTCP is sent on the RTP pair
    assert_eq!(
        agent.discovered_addr(Component::Rtcp),
        agent.discovered_addr(Component::Rtp)
    );
}

#[test]
fn rtp_is_not_checked_anymore_once_selected() {
    let mut now = Instant::now();
    let peer_addr: SocketAddr = PEER_ADDR.parse().unwrap();

    let mut agent = agent_without_rtcp_mux();
    agent.add_remote_candidate(&host_candidate(peer_addr));
    agent.add_remote_candidate(&candidate(
        "host",
        "10.0.0.3:3000".parse().unwrap(),
        1694498815,
    ));
    agent.add_remote_candidate(&rtcp_candidate(PEER_RTCP_ADDR));

    // The peer nominates an RTP pair right away, only that pair is reachable
    deliver_to(
        &mut agent,
        now,
        Component::Rtp,
        peer_request(Role::Controlling(u64::MAX), true),
    );
    let _ = sent(&mut agent);

    let mut targets_after_selection = vec![];

    for _ in 0..200 {
        let selected = agent.discovered_addr(Component::Rtp).is_some();

        agent.poll(now);

        for request in requests(&mut agent) {
            if selected {
                targets_after_selection.push(request.target);
            }

            if request.target == peer_addr {
                deliver_to(
                    &mut agent,
                    now,
                    Component::Rtp,
                    peer_response(request.msg.transaction_id(), false),
                );
            }
        }

        now += Duration::from_millis(10);
    }

    // RTCP is still being checked, RTP isn't
    assert!(!targets_after_selection.is_empty());
    assert!(
        targets_after_selection
            .iter()
            .all(|target| *target == PEER_RTCP_ADDR.parse::<SocketAddr>().unwrap()),
        "{targets_after_selection:?}"
    );
}
