mod common;

use common::*;
use std::time::Instant;
use stun_types::{
    AttrSpan, Class, Error, Message, MessageBuilder, Method,
    attributes::{Attribute, IceControlling, Priority, Software, UnknownAttributes},
};

/// Attribute with an arbitrary type and an empty value
struct AnyAttribute<const TYPE: u16>;

impl<const TYPE: u16> Attribute<'_> for AnyAttribute<TYPE> {
    type Context = ();
    const TYPE: u16 = TYPE;

    fn decode(_: Self::Context, _: &mut Message, _: AttrSpan) -> Result<Self, Error> {
        Ok(Self)
    }

    fn encode(&self, _: Self::Context, _: &mut MessageBuilder) {}

    fn encode_len(&self) -> Result<u16, Error> {
        Ok(0)
    }
}

/// Authenticated request of the mocked peer, `build` adds attributes between USERNAME and MESSAGE-INTEGRITY
fn peer_request_with(method: Method, build: impl FnOnce(&mut MessageBuilder)) -> Vec<u8> {
    request(
        method,
        "LUFRAG:PUFRAG",
        &local_credentials().pwd,
        |builder| {
            builder.add_attr(IceControlling(u64::MAX));
            build(builder);
        },
    )
}

fn with_priority(builder: &mut MessageBuilder) {
    builder.add_attr(Priority(1845501695));
}

#[test]
fn priority_attribute_uses_peer_reflexive_type_preference() {
    let mut agent = agent(true);
    let host_priority = agent.ice_candidates()[0].priority as u32;

    agent.poll(Instant::now());
    let mut checks = requests(&mut agent);
    let priority = checks[0].msg.attribute::<Priority>().unwrap().unwrap().0;

    assert_eq!(priority >> 24, 110);
    assert_eq!(priority & 0x00FF_FFFF, host_priority & 0x00FF_FFFF);
}

#[test]
fn valid_request_is_answered() {
    let mut agent = agent(false);

    deliver(
        &mut agent,
        Instant::now(),
        peer_request_with(Method::Binding, with_priority),
    );

    let mut response = single_response(&mut agent);
    assert_eq!(response.msg.class(), Class::Success);
    assert!(is_signed_with(&mut response.msg, &local_credentials().pwd));
}

#[test]
fn request_without_priority_is_rejected() {
    let mut agent = agent(false);

    deliver(
        &mut agent,
        Instant::now(),
        peer_request_with(Method::Binding, |_| {}),
    );

    let mut response = single_response(&mut agent);
    assert_eq!(response.msg.class(), Class::Error);
    assert_eq!(response.error_code(), Some(400));
    assert!(is_signed_with(&mut response.msg, &local_credentials().pwd));
}

#[test]
fn unknown_comprehension_required_attribute_is_rejected() {
    let mut agent = agent(false);

    deliver(
        &mut agent,
        Instant::now(),
        peer_request_with(Method::Binding, |builder| {
            with_priority(builder);
            builder.add_attr(AnyAttribute::<0x0030>);
        }),
    );

    let mut response = single_response(&mut agent);
    assert_eq!(response.msg.class(), Class::Error);
    assert_eq!(response.error_code(), Some(420));

    let unknown = response
        .msg
        .attribute::<UnknownAttributes>()
        .unwrap()
        .unwrap();
    assert_eq!(unknown.0, [0x0030]);

    assert!(is_signed_with(&mut response.msg, &local_credentials().pwd));
}

#[test]
fn unknown_comprehension_optional_attribute_is_ignored() {
    let mut agent = agent(false);

    deliver(
        &mut agent,
        Instant::now(),
        peer_request_with(Method::Binding, |builder| {
            with_priority(builder);
            builder.add_attr(AnyAttribute::<0xC0FF>);
        }),
    );

    assert_eq!(single_response(&mut agent).msg.class(), Class::Success);
}

#[test]
fn requests_of_other_methods_are_ignored() {
    let mut agent = agent(false);

    deliver(
        &mut agent,
        Instant::now(),
        peer_request_with(Method::Allocate, with_priority),
    );

    assert!(sent(&mut agent).is_empty());
}

#[test]
fn unauthenticated_requests_are_ignored() {
    let local_pwd = local_credentials().pwd;

    for request in [
        // Wrong password
        request(
            Method::Binding,
            "LUFRAG:PUFRAG",
            &peer_credentials().pwd,
            with_priority,
        ),
        // Username fragment of another agent
        request(Method::Binding, "OTHER:PUFRAG", &local_pwd, with_priority),
        // Invalid username
        request(Method::Binding, "LUFRAG", &local_pwd, with_priority),
    ] {
        let mut agent = agent(false);
        deliver(&mut agent, Instant::now(), request);
        assert!(sent(&mut agent).is_empty());
    }
}

#[test]
fn oversized_stun_messages_are_discarded() {
    let now = Instant::now();
    let mut agent = agent(false);

    let padded_request = |padding: usize| {
        peer_request_with(Method::Binding, |builder| {
            with_priority(builder);
            builder.add_attr(Software::new(&"x".repeat(padding)));
        })
    };

    // Checksum and integrity of large messages aren't even verified
    deliver(&mut agent, now, padded_request(1500));
    assert!(sent(&mut agent).is_empty());

    deliver(&mut agent, now, padded_request(100));
    assert_eq!(single_response(&mut agent).msg.class(), Class::Success);
}
