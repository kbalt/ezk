mod common;

use common::*;
use ezk_ice::{Component, IceAgent, IceConnectionState};
use std::time::{Duration, Instant};
use stun_types::{Class, attributes::XorMappedAddress};

/// Offering agent, which doesn't know the remote credentials until it receives the answer
fn offering_agent() -> IceAgent {
    let mut agent = IceAgent::new_for_offer(local_credentials(), true, true);
    agent.add_host_addr(Component::Rtp, LOCAL_ADDR.parse().unwrap());
    agent
}

#[test]
fn check_before_answer_is_answered_immediately() {
    let now = Instant::now();
    let mut agent = offering_agent();

    deliver(&mut agent, now, peer_request(Role::Controlled(1), false));

    let mut response = single_response(&mut agent);
    assert_eq!(response.msg.class(), Class::Success);
    assert_eq!(response.target, PEER_ADDR.parse().unwrap());
    assert_eq!(
        response
            .msg
            .attribute::<XorMappedAddress>()
            .unwrap()
            .unwrap()
            .0,
        PEER_ADDR.parse().unwrap()
    );
    assert!(is_signed_with(&mut response.msg, &local_credentials().pwd));

    // Without the remote credentials no checks can be sent
    agent.poll(now);
    assert!(requests(&mut agent).is_empty());
}

#[test]
fn check_before_answer_is_processed_after_answer() {
    let mut now = Instant::now();
    let mut agent = offering_agent();

    deliver(&mut agent, now, peer_request(Role::Controlled(1), false));
    let _ = sent(&mut agent);

    // The answer contains no candidates, the early check created a peer-reflexive candidate
    now += Duration::from_secs(1);
    agent.set_remote_data(peer_credentials(), &[], true);

    agent.poll(now);
    let mut requests1 = requests(&mut agent);
    assert_eq!(requests1.len(), 1);
    assert_eq!(requests1[0].target, PEER_ADDR.parse().unwrap());
    assert_eq!(username(&mut requests1[0].msg), "PUFRAG:LUFRAG");

    deliver(
        &mut agent,
        now,
        peer_response(requests1[0].msg.transaction_id(), false),
    );

    // Nominate the pair
    now += Duration::from_millis(50);
    agent.poll(now);
    let mut requests2 = requests(&mut agent);
    assert_eq!(requests2.len(), 1);
    assert!(requests2[0].use_candidate());

    deliver(
        &mut agent,
        now,
        peer_response(requests2[0].msg.transaction_id(), false),
    );
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
}

#[test]
fn check_with_other_username_fragment_is_not_processed() {
    let mut now = Instant::now();
    let mut agent = offering_agent();

    // e.g. a forked call, whose answer this agent never receives
    deliver(
        &mut agent,
        now,
        peer_request_with_ufrag("OTHER", Role::Controlled(1), false),
    );
    assert_eq!(single_response(&mut agent).msg.class(), Class::Success);

    agent.set_remote_data(peer_credentials(), &[], true);

    for _ in 0..10 {
        agent.poll(now);
        assert!(requests(&mut agent).is_empty());
        now += Duration::from_millis(50);
    }

    // Still answered after the remote credentials are known, but not used
    deliver(
        &mut agent,
        now,
        peer_request_with_ufrag("OTHER", Role::Controlled(1), false),
    );
    assert_eq!(single_response(&mut agent).msg.class(), Class::Success);

    agent.poll(now);
    assert!(requests(&mut agent).is_empty());
}
