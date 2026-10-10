mod common;

use common::*;
use ezk_ice::{Component, IceConnectionState, IceCredentials};
use std::{
    cell::RefCell,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    time::{Duration, Instant},
};
use stun_types::{
    Class, Message, Method,
    attributes::{IceControlling, Priority, UseCandidate, XorMappedAddress},
};

fn new_local_credentials() -> IceCredentials {
    IceCredentials {
        ufrag: "LUFRAG2".into(),
        pwd: "local-password-local-password-22".into(),
    }
}

fn new_peer_credentials() -> IceCredentials {
    IceCredentials {
        ufrag: "PUFRAG2".into(),
        pwd: "peer-password-peer-password-2222".into(),
    }
}

#[derive(Default)]
struct Traffic {
    /// Username and destination of every request sent
    requests: Vec<(String, SocketAddr)>,
    /// Packets from or to these addresses are dropped
    blocked: Vec<IpAddr>,
}

fn observe(network: &mut Network) -> Rc<RefCell<Traffic>> {
    let traffic = Rc::new(RefCell::new(Traffic::default()));
    let observed = traffic.clone();

    network.filter = Box::new(move |packet| {
        let mut traffic = observed.borrow_mut();

        let mut msg = Message::parse(packet.data.clone()).unwrap();
        if msg.class() == Class::Request {
            traffic
                .requests
                .push((username(&mut msg), packet.destination));
        }

        !traffic.blocked.contains(&packet.source.ip())
            && !traffic.blocked.contains(&packet.destination.ip())
    });

    traffic
}

/// `a` restarts ICE for an offer, returns its new credentials
fn offer_restart(network: &mut Network) -> IceCredentials {
    let credentials = IceCredentials::random();
    network.a.restart(credentials.clone());
    credentials
}

/// `b` receives the restart offer of `a` and answers it, `a` receives the answer. Returns the new credentials of `b`.
fn answer_restart(network: &mut Network, a_credentials: IceCredentials) -> IceCredentials {
    let b_credentials = IceCredentials::random();

    network.b.restart(b_credentials.clone());
    network
        .b
        .set_remote_data(a_credentials, &network.a.ice_candidates(), true);

    network
        .a
        .set_remote_data(b_credentials.clone(), &network.b.ice_candidates(), true);

    b_credentials
}

/// Run for `duration` and assert that both agents stay connected
fn run_connected(network: &mut Network, duration: Duration) {
    let until = network.now + duration;

    while network.now < until {
        network.exchange();
        network.assert_connected();
        network.advance(until);
    }
}

#[test]
fn restart_selects_new_pairs_using_new_credentials() {
    let mut network = Network::with_candidates(true, false, &["10.0.0.1"], &["10.0.0.2"]);
    network.run(Duration::from_secs(5));
    network.assert_connected();

    let pair_in_use = network.a.discovered_addr(Component::Rtp);
    let traffic = observe(&mut network);

    let a_credentials = offer_restart(&mut network);
    let b_credentials = answer_restart(&mut network, a_credentials.clone());

    // Data can be sent all the time
    run_connected(&mut network, Duration::from_secs(30));

    // The new pair has the same addresses
    assert_eq!(network.a.discovered_addr(Component::Rtp), pair_in_use);

    // All checks of both agents use the new credentials, including the consent checks after the restart concluded
    let a_username = format!("{}:{}", b_credentials.ufrag, a_credentials.ufrag);
    let b_username = format!("{}:{}", a_credentials.ufrag, b_credentials.ufrag);

    let traffic = traffic.borrow();
    assert!(traffic.requests.len() > 10, "{}", traffic.requests.len());

    for (username, _) in &traffic.requests {
        assert!(
            *username == a_username || *username == b_username,
            "{username}"
        );
    }
}

#[test]
fn restart_moves_to_a_working_path() {
    let mut network =
        Network::with_candidates(true, false, &["10.0.0.1", "10.1.0.1"], &["10.0.0.2"]);
    network.run(Duration::from_secs(5));
    network.assert_connected();

    // The path in use breaks, consent checks go unanswered
    let (old_local, _) = network.a.discovered_addr(Component::Rtp).unwrap();
    let traffic = observe(&mut network);
    traffic.borrow_mut().blocked.push(old_local.ip());

    network.run_for(Duration::from_secs(25));
    assert_eq!(
        network.a.connection_state(),
        IceConnectionState::Disconnected
    );
    assert_eq!(
        network.b.connection_state(),
        IceConnectionState::Disconnected
    );

    let a_credentials = offer_restart(&mut network);
    answer_restart(&mut network, a_credentials);

    network.run_for(Duration::from_secs(2));
    network.assert_connected();

    let (new_local, _) = network.a.discovered_addr(Component::Rtp).unwrap();
    assert_ne!(new_local.ip(), old_local.ip());
}

#[test]
fn restart_recovers_after_consent_was_lost() {
    let mut network = Network::with_candidates(true, false, &["10.0.0.1"], &["10.0.0.2"]);
    network.run(Duration::from_secs(5));
    network.assert_connected();

    let traffic = observe(&mut network);
    traffic
        .borrow_mut()
        .blocked
        .push("10.0.0.1".parse().unwrap());

    network.run_for(Duration::from_secs(35));
    assert_eq!(network.a.connection_state(), IceConnectionState::Failed);
    assert_eq!(network.b.connection_state(), IceConnectionState::Failed);
    assert_eq!(network.a.discovered_addr(Component::Rtp), None);

    traffic.borrow_mut().blocked.clear();

    let a_credentials = offer_restart(&mut network);
    assert_eq!(network.a.connection_state(), IceConnectionState::Checking);

    answer_restart(&mut network, a_credentials);

    network.run_for(Duration::from_secs(2));
    network.assert_connected();
}

#[test]
fn previous_pairs_keep_consent_until_the_restart_concludes() {
    let mut network = Network::with_candidates(true, false, &["10.0.0.1"], &["10.0.0.2"]);
    network.run(Duration::from_secs(5));
    network.assert_connected();

    let a_previous = network.a.credentials().clone();
    let b_previous = network.b.credentials().clone();

    let traffic = observe(&mut network);

    // The answer to the restart offer takes a minute, meanwhile both agents keep consent using the previous credentials
    let a_credentials = offer_restart(&mut network);
    run_connected(&mut network, Duration::from_secs(60));

    {
        let traffic = traffic.borrow();

        let a_checks = format!("{}:{}", b_previous.ufrag, a_previous.ufrag);
        let b_checks = format!("{}:{}", a_previous.ufrag, b_previous.ufrag);

        let count = |username: &str| {
            traffic
                .requests
                .iter()
                .filter(|(u, _)| u == username)
                .count()
        };

        assert!(count(&a_checks) >= 10, "{}", count(&a_checks));
        assert!(count(&b_checks) >= 10, "{}", count(&b_checks));
        assert_eq!(count(&a_checks) + count(&b_checks), traffic.requests.len());
    }

    answer_restart(&mut network, a_credentials);
    run_connected(&mut network, Duration::from_secs(1));
}

#[test]
fn previous_pair_is_used_until_its_consent_expires() {
    let start = Instant::now();
    let mut now = start;
    let mut agent = connected_agent(now);

    agent.restart(new_local_credentials());
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);

    // The peer never answers
    let (checks, states) = run(&mut agent, &mut now, Duration::from_secs(31), |request| {
        // Consent checks on the previous pair use its credentials
        assert_eq!(username(&mut request.msg), "PUFRAG:LUFRAG");
        assert!(is_signed_with(&mut request.msg, &peer_credentials().pwd));
        assert_eq!(request.target, PEER_ADDR.parse().unwrap());
        None
    });

    // Disconnected after the checks went unanswered, until consent expires 30s after the last response
    assert_eq!(states.len(), 2, "{states:?}");
    assert_eq!(states[0], (checks[3].at, IceConnectionState::Disconnected));
    assert_eq!(states[1].1, IceConnectionState::Checking);
    assert!(states[1].0 - start >= Duration::from_secs(30));

    assert_eq!(agent.discovered_addr(Component::Rtp), None);
}

#[test]
fn checks_using_previous_credentials_are_answered_during_restart() {
    let now = Instant::now();
    let mut agent = connected_agent(now);

    agent.restart(new_local_credentials());

    // The peer hasn't received the restart offer yet
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), false),
    );

    let mut response = single_response(&mut agent);
    assert_eq!(response.msg.class(), Class::Success);
    assert!(is_signed_with(&mut response.msg, &local_credentials().pwd));

    // The check has no other effect
    agent.poll(now);
    assert!(requests(&mut agent).is_empty());
    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
}

#[test]
fn checks_using_previous_credentials_are_ignored_without_previous_pairs() {
    let now = Instant::now();

    let mut agent = agent(false);
    agent.poll(now);
    let _ = sent(&mut agent);

    agent.restart(new_local_credentials());

    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), false),
    );
    assert!(sent(&mut agent).is_empty());
}

#[test]
fn restart_keeps_role_and_discards_remote_candidates() {
    let mut now = Instant::now();

    let mut agent = agent(true);
    agent.poll(now);
    let tie_breaker = requests(&mut agent)[0].controlling().unwrap();

    agent.restart(new_local_credentials());

    let new_peer: SocketAddr = "10.0.0.3:3000".parse().unwrap();
    agent.set_remote_data(new_peer_credentials(), &[host_candidate(new_peer)], true);

    let (checks, _) = run(&mut agent, &mut now, Duration::from_secs(5), |check| {
        assert_eq!(check.target, new_peer);
        assert_eq!(username(&mut check.msg), "PUFRAG2:LUFRAG2");
        assert_eq!(check.controlling(), Some(tie_breaker));
        None
    });

    assert!(!checks.is_empty());
    assert!(agent.is_controlling());
}

#[test]
fn restart_concludes_with_the_nomination_of_the_peer() {
    let mut now = Instant::now();
    let mut agent = connected_agent(now);

    agent.restart(new_local_credentials());

    // The peer received the restart offer, its nomination arrives before the answer
    deliver(
        &mut agent,
        now,
        request(
            Method::Binding,
            "LUFRAG2:PUFRAG2",
            &new_local_credentials().pwd,
            |builder| {
                builder.add_attr(Priority(1845501695));
                builder.add_attr(IceControlling(u64::MAX));
                builder.add_attr(UseCandidate);
            },
        ),
    );

    let mut answer = single_response(&mut agent);
    assert_eq!(answer.msg.class(), Class::Success);
    assert!(is_signed_with(
        &mut answer.msg,
        &new_local_credentials().pwd
    ));

    agent.set_remote_data(
        new_peer_credentials(),
        &[host_candidate(PEER_ADDR.parse().unwrap())],
        true,
    );

    let (checks, states) = run(&mut agent, &mut now, Duration::from_secs(1), |request| {
        assert_eq!(username(&mut request.msg), "PUFRAG2:LUFRAG2");

        Some(response(
            Class::Success,
            request.msg.transaction_id(),
            &new_peer_credentials().pwd,
            |builder| builder.add_attr(XorMappedAddress(LOCAL_ADDR.parse().unwrap())),
        ))
    });

    assert!(!checks.is_empty());
    assert!(states.is_empty(), "{states:?}");
    assert_eq!(
        agent.discovered_addr(Component::Rtp),
        Some((LOCAL_ADDR.parse().unwrap(), PEER_ADDR.parse().unwrap()))
    );

    // The previous pair isn't used anymore, its credentials are no longer answered
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), false),
    );
    assert!(sent(&mut agent).is_empty());
}
