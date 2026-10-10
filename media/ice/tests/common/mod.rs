#![allow(dead_code)]

use ezk_ice::{Component, IceAgent, IceConnectionState, IceCredentials, IceEvent, ReceivedPkt};
use sdp_types::{IceCandidate, UntaggedAddress};
use std::{
    cmp::{max, min},
    collections::{HashMap, HashSet},
    mem::take,
    net::{IpAddr, SocketAddr},
    ops::Deref,
    time::{Duration, Instant},
};
use stun_types::{
    Class, Message, MessageBuilder, Method, TransactionId,
    attributes::{
        ErrorCode, Fingerprint, IceControlled, IceControlling, MessageIntegrity,
        MessageIntegrityKey, Priority, UseCandidate, Username, XorMappedAddress,
    },
};

pub(crate) const LOCAL_ADDR: &str = "10.0.0.1:1000";
pub(crate) const PEER_ADDR: &str = "10.0.0.2:2000";

pub(crate) fn local_credentials() -> IceCredentials {
    IceCredentials {
        ufrag: "LUFRAG".into(),
        pwd: "local-password-local-password-xx".into(),
    }
}

pub(crate) fn peer_credentials() -> IceCredentials {
    IceCredentials {
        ufrag: "PUFRAG".into(),
        pwd: "peer-password-peer-password-xxxx".into(),
    }
}

pub(crate) fn candidate(typ: &str, addr: SocketAddr, priority: u32) -> IceCandidate {
    IceCandidate {
        foundation: "1".to_string().into(),
        component: 1,
        transport: "UDP".into(),
        priority: priority.into(),
        address: UntaggedAddress::IpAddress(addr.ip()),
        port: addr.port(),
        typ: typ.into(),
        rel_addr: None,
        rel_port: None,
        unknown: vec![],
    }
}

pub(crate) fn host_candidate(addr: SocketAddr) -> IceCandidate {
    candidate("host", addr, 2130706431)
}

/// Agent with remote credentials but without any remote candidates
pub(crate) fn agent_with_hosts(hosts: &[&str]) -> IceAgent {
    let mut agent = IceAgent::new_from_answer(local_credentials(), peer_credentials(), false, true);

    for host in hosts {
        agent.add_host_addr(Component::Rtp, host.parse().unwrap());
    }

    agent
}

/// Agent under test with a single candidate pair towards a mocked peer
pub(crate) fn agent(is_controlling: bool) -> IceAgent {
    let mut agent = IceAgent::new_from_answer(
        local_credentials(),
        peer_credentials(),
        is_controlling,
        true,
    );
    agent.add_host_addr(Component::Rtp, LOCAL_ADDR.parse().unwrap());
    agent.add_remote_candidate(&host_candidate(PEER_ADDR.parse().unwrap()));
    agent
}

pub(crate) fn request(
    method: Method,
    username: &str,
    pwd: &str,
    build: impl FnOnce(&mut MessageBuilder),
) -> Vec<u8> {
    let mut builder = MessageBuilder::new(Class::Request, method, TransactionId::random());
    builder.add_attr(Username::new(username));
    build(&mut builder);
    builder.add_attr_with(MessageIntegrity, MessageIntegrityKey::new(pwd));
    builder.add_attr(Fingerprint);
    builder.finish()
}

pub(crate) fn response(
    class: Class,
    transaction_id: TransactionId,
    pwd: &str,
    build: impl FnOnce(&mut MessageBuilder),
) -> Vec<u8> {
    let mut builder = MessageBuilder::new(class, Method::Binding, transaction_id);
    build(&mut builder);
    builder.add_attr_with(MessageIntegrity, MessageIntegrityKey::new(pwd));
    builder.add_attr(Fingerprint);
    builder.finish()
}

pub(crate) enum Role {
    Controlling(u64),
    Controlled(u64),
}

/// Connectivity check as the mocked peer sends it
pub(crate) fn peer_request(role: Role, use_candidate: bool) -> Vec<u8> {
    peer_request_with_ufrag(&peer_credentials().ufrag, role, use_candidate)
}

/// Connectivity check of a peer using the given username fragment
pub(crate) fn peer_request_with_ufrag(
    remote_ufrag: &str,
    role: Role,
    use_candidate: bool,
) -> Vec<u8> {
    let username = format!("{}:{remote_ufrag}", local_credentials().ufrag);

    request(
        Method::Binding,
        &username,
        &local_credentials().pwd,
        |builder| {
            builder.add_attr(Priority(1845501695));
            match role {
                Role::Controlling(tie_breaker) => builder.add_attr(IceControlling(tie_breaker)),
                Role::Controlled(tie_breaker) => builder.add_attr(IceControlled(tie_breaker)),
            }
            if use_candidate {
                builder.add_attr(UseCandidate);
            }
        },
    )
}

/// Response of the mocked peer, 487 responses contain no role attributes like the RFC specifies
pub(crate) fn peer_response(transaction_id: TransactionId, role_conflict: bool) -> Vec<u8> {
    let pwd = peer_credentials().pwd;

    if role_conflict {
        response(Class::Error, transaction_id, &pwd, |builder| {
            builder.add_attr(ErrorCode {
                number: 487,
                reason: "Role Conflict",
            })
        })
    } else {
        response(Class::Success, transaction_id, &pwd, |builder| {
            builder.add_attr(XorMappedAddress(LOCAL_ADDR.parse().unwrap()))
        })
    }
}

pub(crate) fn username(msg: &mut Message) -> String {
    msg.attribute::<Username>().unwrap().unwrap().0.to_owned()
}

pub(crate) fn is_signed_with(msg: &mut Message, pwd: &str) -> bool {
    msg.attribute_with::<MessageIntegrity>(MessageIntegrityKey::new(pwd))
        .is_some_and(|r| r.is_ok())
}

/// Deliver a message from the mocked peer
pub(crate) fn deliver(agent: &mut IceAgent, now: Instant, data: Vec<u8>) {
    deliver_from(agent, now, PEER_ADDR.parse().unwrap(), data);
}

/// Deliver a message from the given address of the mocked peer
pub(crate) fn deliver_from(agent: &mut IceAgent, now: Instant, source: SocketAddr, data: Vec<u8>) {
    agent.receive(
        now,
        ReceivedPkt {
            data,
            source,
            destination: LOCAL_ADDR.parse().unwrap(),
            component: Component::Rtp,
        },
    );
}

/// STUN message sent by the agent
pub(crate) struct Sent {
    pub(crate) msg: Message,
    pub(crate) data: Vec<u8>,
    pub(crate) source: Option<IpAddr>,
    pub(crate) target: SocketAddr,
}

impl Sent {
    pub(crate) fn controlling(&mut self) -> Option<u64> {
        self.msg
            .attribute::<IceControlling>()
            .and_then(|r| r.ok())
            .map(|a| a.0)
    }

    pub(crate) fn controlled(&mut self) -> Option<u64> {
        self.msg
            .attribute::<IceControlled>()
            .and_then(|r| r.ok())
            .map(|a| a.0)
    }

    pub(crate) fn use_candidate(&mut self) -> bool {
        self.msg.attribute::<UseCandidate>().is_some()
    }

    pub(crate) fn error_code(&mut self) -> Option<u32> {
        self.msg
            .attribute::<ErrorCode>()
            .and_then(|r| r.ok())
            .map(|e| e.number)
    }
}

/// Take all messages the agent has sent
pub(crate) fn sent(agent: &mut IceAgent) -> Vec<Sent> {
    let mut sent = vec![];

    while let Some(event) = agent.pop_event() {
        if let IceEvent::SendData {
            data,
            source,
            target,
            ..
        } = event
        {
            sent.push(Sent {
                msg: Message::parse(data.clone()).unwrap(),
                data,
                source,
                target,
            });
        }
    }

    sent
}

pub(crate) fn requests(agent: &mut IceAgent) -> Vec<Sent> {
    sent(agent)
        .into_iter()
        .filter(|s| s.msg.class() == Class::Request)
        .collect()
}

pub(crate) fn single_response(agent: &mut IceAgent) -> Sent {
    let mut responses: Vec<_> = sent(agent)
        .into_iter()
        .filter(|s| s.msg.class() != Class::Request)
        .collect();

    assert_eq!(responses.len(), 1);
    responses.remove(0)
}

/// Controlled agent whose single pair has been nominated by the mocked peer
pub(crate) fn connected_agent(now: Instant) -> IceAgent {
    let mut agent = agent(false);

    agent.poll(now);
    let requests = requests(&mut agent);
    deliver(
        &mut agent,
        now,
        peer_response(requests[0].msg.transaction_id(), false),
    );
    deliver(
        &mut agent,
        now,
        peer_request(Role::Controlling(u64::MAX), true),
    );
    let _ = sent(&mut agent);

    assert_eq!(agent.connection_state(), IceConnectionState::Connected);
    agent
}

/// Request sent by the agent
pub(crate) struct Request {
    pub(crate) at: Instant,
    pub(crate) target: SocketAddr,
    pub(crate) use_candidate: bool,
}

/// Drive the agent by its timeout for `duration`, the peer answers a request with the message `answer` returns.
/// Returns the requests sent and the connection state changes.
pub(crate) fn run(
    agent: &mut IceAgent,
    now: &mut Instant,
    duration: Duration,
    mut answer: impl FnMut(&mut Sent) -> Option<Vec<u8>>,
) -> (Vec<Request>, Vec<(Instant, IceConnectionState)>) {
    let until = *now + duration;
    let mut sent_requests = vec![];
    let mut states = vec![];
    let mut state = agent.connection_state();

    while *now < until {
        agent.poll(*now);

        for mut request in requests(agent) {
            sent_requests.push(Request {
                at: *now,
                target: request.target,
                use_candidate: request.use_candidate(),
            });

            if let Some(response) = answer(&mut request) {
                deliver_from(agent, *now, request.target, response);
            }
        }

        if agent.connection_state() != state {
            state = agent.connection_state();
            states.push((*now, state));
        }

        let timeout = agent.timeout(*now).unwrap_or(until - *now);
        *now = (*now + timeout.max(Duration::from_millis(1))).min(until);
    }

    (sent_requests, states)
}

pub(crate) fn success(request: &mut Sent) -> Option<Vec<u8>> {
    Some(peer_response(request.msg.transaction_id(), false))
}

pub(crate) fn no_response(_: &mut Sent) -> Option<Vec<u8>> {
    None
}

/// Checks sent per (source, target), without answering any of them
#[derive(Default)]
pub(crate) struct Checks(pub(crate) HashMap<(IpAddr, SocketAddr), HashSet<TransactionId>>);

impl Checks {
    pub(crate) fn collect(&mut self, agent: &mut IceAgent) -> usize {
        let mut responses = 0;

        for sent in sent(agent) {
            if sent.msg.class() == Class::Request {
                self.0
                    .entry((sent.source.unwrap(), sent.target))
                    .or_default()
                    .insert(sent.msg.transaction_id());
            } else {
                responses += 1;
            }
        }

        responses
    }

    pub(crate) fn run(&mut self, agent: &mut IceAgent, now: &mut Instant, duration: Duration) {
        let until = *now + duration;

        while *now < until {
            agent.poll(*now);
            self.collect(agent);
            *now += Duration::from_millis(10);
        }
    }

    pub(crate) fn targets(&self) -> HashSet<SocketAddr> {
        self.0.keys().map(|(_, target)| *target).collect()
    }
}

impl Deref for Checks {
    type Target = HashMap<(IpAddr, SocketAddr), HashSet<TransactionId>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub(crate) fn checks(agent: &mut IceAgent, now: &mut Instant, duration: Duration) -> Checks {
    let mut checks = Checks::default();
    checks.run(agent, now, duration);
    checks
}

/// UDP datagram on the simulated network
pub(crate) struct Packet {
    pub(crate) data: Vec<u8>,
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
}

/// Two agents connected by a simulated network without latency
pub(crate) struct Network {
    pub(crate) a: IceAgent,
    pub(crate) b: IceAgent,
    a_port: u16,
    b_port: u16,
    pub(crate) start: Instant,
    pub(crate) now: Instant,
    /// Decides if a packet is delivered
    pub(crate) filter: Box<dyn FnMut(&Packet) -> bool>,
}

impl Network {
    pub(crate) fn new(a: IceAgent, b: IceAgent, a_port: u16, b_port: u16) -> Self {
        let start = Instant::now();

        Self {
            a,
            b,
            a_port,
            b_port,
            start,
            now: start,
            filter: Box::new(|_| true),
        }
    }

    /// Create two agents with the given host addresses (one per IP) and exchange their candidates
    pub(crate) fn with_candidates(
        a_controlling: bool,
        b_controlling: bool,
        a_ips: &[&str],
        b_ips: &[&str],
    ) -> Self {
        let a_credentials = IceCredentials::random();
        let b_credentials = IceCredentials::random();

        let mut a = IceAgent::new_from_answer(
            a_credentials.clone(),
            b_credentials.clone(),
            a_controlling,
            true,
        );
        let mut b = IceAgent::new_from_answer(b_credentials, a_credentials, b_controlling, true);

        for ip in a_ips {
            a.add_host_addr(Component::Rtp, format!("{ip}:5555").parse().unwrap());
        }

        for ip in b_ips {
            b.add_host_addr(Component::Rtp, format!("{ip}:4444").parse().unwrap());
        }

        for c in a.ice_candidates() {
            b.add_remote_candidate(&c);
        }

        for c in b.ice_candidates() {
            a.add_remote_candidate(&c);
        }

        Self::new(a, b, 5555, 4444)
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    pub(crate) fn both_connected(&self) -> bool {
        self.a.connection_state() == IceConnectionState::Connected
            && self.b.connection_state() == IceConnectionState::Connected
    }

    /// Poll both agents and exchange packets until there are none left to deliver
    pub(crate) fn exchange(&mut self) {
        let mut to_a = Vec::new();
        let mut to_b = Vec::new();

        loop {
            self.a.poll(self.now);
            self.b.poll(self.now);

            Self::take_sent(&mut self.a, self.a_port, &mut to_b, &mut self.filter);
            Self::take_sent(&mut self.b, self.b_port, &mut to_a, &mut self.filter);

            if to_a.is_empty() && to_b.is_empty() {
                break;
            }

            Self::deliver_all(self.now, &mut self.a, take(&mut to_a));
            Self::deliver_all(self.now, &mut self.b, take(&mut to_b));
        }

        // Both agents have just been polled, they must not ask to be polled again right away
        assert_ne!(self.a.timeout(self.now), Some(Duration::ZERO));
        assert_ne!(self.b.timeout(self.now), Some(Duration::ZERO));
    }

    /// Advance the time to the next timeout of either agent, but not beyond `until`
    pub(crate) fn advance(&mut self, until: Instant) {
        let timeout = match (self.a.timeout(self.now), self.b.timeout(self.now)) {
            (Some(a), Some(b)) => Some(min(a, b)),
            (Some(t), None) | (None, Some(t)) => Some(t),
            (None, None) => None,
        };

        let next = timeout.map_or(until, |t| self.now + max(t, Duration::from_millis(1)));
        self.now = min(next, until);
    }

    /// Run until both agents are connected or `limit` has passed
    pub(crate) fn run(&mut self, limit: Duration) {
        let until = self.start + limit;

        while self.now < until {
            self.exchange();

            if self.both_connected() {
                return;
            }

            self.advance(until);
        }
    }

    /// Run for the given duration, regardless of the connection state
    pub(crate) fn run_for(&mut self, duration: Duration) {
        let until = self.now + duration;

        while self.now < until {
            self.exchange();
            self.advance(until);
        }
    }

    /// Assert that both agents are connected and use the same candidate pair
    pub(crate) fn assert_connected(&self) {
        assert_eq!(self.a.connection_state(), IceConnectionState::Connected);
        assert_eq!(self.b.connection_state(), IceConnectionState::Connected);

        let (a_local, a_remote) = self.a.discovered_addr(Component::Rtp).unwrap();
        let (b_local, b_remote) = self.b.discovered_addr(Component::Rtp).unwrap();
        assert_eq!(a_local, b_remote);
        assert_eq!(b_local, a_remote);
    }

    fn take_sent(
        agent: &mut IceAgent,
        port: u16,
        to_peer: &mut Vec<Packet>,
        filter: &mut dyn FnMut(&Packet) -> bool,
    ) {
        while let Some(event) = agent.pop_event() {
            if let IceEvent::SendData {
                data,
                source,
                target,
                ..
            } = event
            {
                let packet = Packet {
                    data,
                    source: SocketAddr::new(source.unwrap(), port),
                    destination: target,
                };

                if filter(&packet) {
                    to_peer.push(packet);
                }
            }
        }
    }

    fn deliver_all(now: Instant, agent: &mut IceAgent, packets: Vec<Packet>) {
        for packet in packets {
            agent.receive(
                now,
                ReceivedPkt {
                    data: packet.data,
                    source: packet.source,
                    destination: packet.destination,
                    component: Component::Rtp,
                },
            );
        }
    }
}
