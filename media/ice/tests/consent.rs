mod common;

use common::*;
use ezk_ice::{Component, IceConnectionState};
use std::time::{Duration, Instant};
use stun_types::{Class, attributes::ErrorCode};

#[test]
fn consent_checks_keep_connection_alive() {
    let start = Instant::now();
    let mut now = start;
    let mut agent = connected_agent(now);

    let (checks, states) = run(&mut agent, &mut now, Duration::from_secs(60), success);

    // Every 4 to 6 seconds (RFC 7675 Section 5.1)
    assert!((10..=15).contains(&checks.len()), "{} checks", checks.len());

    for interval in checks.windows(2).map(|w| w[1].at - w[0].at) {
        assert!(
            interval >= Duration::from_secs(4) && interval <= Duration::from_secs(6),
            "{interval:?}"
        );
    }

    assert!(states.is_empty(), "{states:?}");
}

#[test]
fn unanswered_consent_checks_disconnect_until_answered() {
    let start = Instant::now();
    let mut now = start;
    let mut agent = connected_agent(now);

    // The fourth consent check is sent after three went unanswered, at most 24s after the last response, before
    // consent expires
    let mut checks = vec![];
    let mut states = vec![];

    while states.is_empty() && now - start < Duration::from_secs(25) {
        let (c, s) = run(
            &mut agent,
            &mut now,
            Duration::from_millis(100),
            no_response,
        );
        checks.extend(c);
        states.extend(s);
    }

    assert_eq!(checks.len(), 4);
    assert_eq!(states, [(checks[3].at, IceConnectionState::Disconnected)]);

    // Consent is still valid, data may still be sent
    assert!(agent.discovered_addr(Component::Rtp).is_some());

    // The next answered consent check reconnects
    let (_, states) = run(&mut agent, &mut now, Duration::from_secs(7), success);
    assert_eq!(
        states.iter().map(|(_, s)| *s).collect::<Vec<_>>(),
        [IceConnectionState::Connected]
    );
}

#[test]
fn consent_expires_after_30_seconds() {
    let start = Instant::now();
    let mut now = start;
    let mut agent = connected_agent(now);

    let (_, states) = run(&mut agent, &mut now, Duration::from_secs(31), no_response);

    let (failed_at, state) = *states.last().unwrap();
    assert_eq!(state, IceConnectionState::Failed);
    assert!(failed_at - start >= Duration::from_secs(30));

    // Nothing may be sent anymore, the application can no longer use the pair
    assert_eq!(agent.discovered_addr(Component::Rtp), None);

    let (checks, _) = run(&mut agent, &mut now, Duration::from_secs(30), success);
    assert!(checks.is_empty());

    // Checks of the peer are still answered, but don't revive the pair
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), true),
    );
    assert_eq!(single_response(&mut agent).msg.class(), Class::Success);

    agent.poll(now);
    assert!(requests(&mut agent).is_empty());
    assert_eq!(agent.connection_state(), IceConnectionState::Failed);
}

#[test]
fn forbidden_response_revokes_consent() {
    let start = Instant::now();
    let mut now = start;
    let mut agent = connected_agent(now);

    let forbidden = |request: &mut Sent| {
        Some(response(
            Class::Error,
            request.msg.transaction_id(),
            &peer_credentials().pwd,
            |builder| {
                builder.add_attr(ErrorCode {
                    number: 403,
                    reason: "Forbidden",
                })
            },
        ))
    };

    let (checks, states) = run(&mut agent, &mut now, Duration::from_secs(7), forbidden);

    assert_eq!(checks.len(), 1);
    assert_eq!(states, [(checks[0].at, IceConnectionState::Failed)]);
    assert_eq!(agent.discovered_addr(Component::Rtp), None);
}

#[test]
fn agents_stay_connected() {
    let mut network = Network::with_candidates(true, false, &["10.0.0.1"], &["10.0.0.2"]);

    network.run(Duration::from_secs(5));
    network.assert_connected();

    network.run_for(Duration::from_secs(60));
    network.assert_connected();
}
