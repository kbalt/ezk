//! Cancelling an outbound call.

mod raw_peer;

use ezk_sip_ua::{
    dialog::{Dialog, DialogLayer},
    invite::{
        InviteLayer,
        acceptor::InviteAcceptor,
        initiator::{InviteInitiator, Response},
    },
};
use raw_peer::{
    CaptureInvites, Peer, SDP, TestResult, branch, cseq, endpoint, header, headers, make_call,
    peer_invite, peer_invite_request, recv_udp, uri,
};
use sip_core::Endpoint;
use sip_types::{StatusCode, header::typed::Contact, uri::NameAddr};
use std::{collections::HashMap, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

#[tokio::test(flavor = "current_thread")]
async fn cancel_matches_the_invite() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "180 Ringing", Some("a"), None).await;

            let cancel = peer.recv("CANCEL").await;
            assert_eq!(uri(&cancel), uri(&invite));
            for name in ["Via", "From", "To", "Call-ID"] {
                assert_eq!(headers(&cancel, name), headers(&invite, name), "{name}");
            }
            assert_eq!(cseq(&cancel, "CANCEL"), cseq(&invite, "INVITE"));
            for name in ["Contact", "Require", "Proxy-Require"] {
                assert!(headers(&cancel, name).is_empty(), "{name} in {cancel}");
            }

            peer.respond(&cancel, "200 OK", None, None).await;
            peer.respond(&invite, "487 Request Terminated", Some("a"), None)
                .await;

            let ack = peer.recv("ACK").await;
            assert_eq!(branch(&ack), branch(&invite));
            assert_eq!(peer.try_recv_any(Duration::from_millis(300)).await, None);
        };

        let local_side = async {
            let call = make_call(&target).await?;
            call.cancel().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn success_crossing_the_cancel_is_acknowledged_before_the_bye() -> TestResult {
    success_crossing_the_cancel("b").await
}

#[tokio::test(flavor = "current_thread")]
async fn success_of_the_ringing_dialog_crossing_the_cancel_is_acknowledged_before_the_bye()
-> TestResult {
    success_crossing_the_cancel("a").await
}

/// The peer rings with tag `a`, then answers the INVITE with `to_tag` after the CANCEL
async fn success_crossing_the_cancel(to_tag: &str) -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "180 Ringing", Some("a"), None).await;

            let cancel = peer.recv("CANCEL").await;
            peer.respond(&cancel, "200 OK", None, None).await;
            peer.respond(&invite, "200 OK", Some(to_tag), Some(SDP))
                .await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, to_tag);
            assert_eq!(header(&ack, "Content-Length"), "0");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, to_tag);
            peer.respond(&bye, "200 OK", None, None).await;

            peer.respond(&invite, "200 OK", Some(to_tag), Some(SDP))
                .await;
            assert_eq!(peer.recv("ACK").await, ack);
        };

        let local_side = async {
            let call = make_call(&target).await?;
            call.cancel().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn new_early_dialog_during_the_cancel_does_not_stop_it() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "180 Ringing", Some("a"), None).await;

            let cancel = peer.recv("CANCEL").await;
            peer.respond(&cancel, "200 OK", None, None).await;
            peer.respond(&invite, "180 Ringing", Some("c"), None).await;
            peer.respond(&invite, "487 Request Terminated", Some("c"), None)
                .await;

            let ack = peer.recv("ACK").await;
            assert_eq!(branch(&ack), branch(&invite));
            assert_eq!(peer.try_recv_any(Duration::from_millis(300)).await, None);
        };

        let local_side = async {
            let call = make_call(&target).await?;
            call.cancel().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn provisional_response_without_tag_is_returned_and_allows_the_cancel() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let (endpoint, contact) = endpoint().await?;

        let mut initiator = InviteInitiator::new(
            endpoint,
            "<sip:alice@example.org>".parse()?,
            contact,
            peer.uri().parse()?,
        );
        let invite = initiator.create_invite();
        initiator.send_invite(invite).await?;

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "180 Ringing", None, None).await;

            let cancel = peer.recv("CANCEL").await;
            peer.respond(&cancel, "200 OK", None, None).await;
            peer.respond(&invite, "487 Request Terminated", Some("a"), None)
                .await;

            peer.recv("ACK").await;
        };

        let local_side = async {
            let response = initiator.receive().await?;
            assert!(
                matches!(&response, Response::Provisional(response) if response.line.code == StatusCode::RINGING),
                "{response:?}"
            );

            initiator.cancel().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn ringing_ezk_uas_is_cancelled() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (sender, mut invites) = mpsc::unbounded_channel();
        let mut builder = Endpoint::builder();
        builder.add_layer(CaptureInvites(sender));
        builder.add_layer(DialogLayer::default());
        builder.add_layer(InviteLayer::default());
        let addr = builder.bind_udp("127.0.0.1:0".parse()?).await?.bound();
        let uas = builder.build();
        let target = format!("sip:bob@{addr}");

        let uas_side = async {
            let invite = invites.recv().await.expect("endpoint dropped");
            let contact = Contact::new(NameAddr::uri(target.parse()?));
            let dialog = Dialog::new_server(uas.clone(), &invite, contact)?;
            let mut acceptor = InviteAcceptor::new(dialog, invite);

            let ringing = acceptor.create_response(StatusCode::RINGING, None).await?;
            acceptor.respond_provisional(ringing).await?;

            acceptor.cancelled().await;
            TestResult::Ok(())
        };

        let uac_side = async {
            let call = make_call(&target).await?;
            call.cancel().await?;
            TestResult::Ok(())
        };

        tokio::try_join!(uas_side, uac_side)?;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn cancel_from_another_sent_by_does_not_cancel_the_invite() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (sender, mut invites) = mpsc::unbounded_channel();
        let mut builder = Endpoint::builder();
        builder.add_layer(CaptureInvites(sender));
        builder.add_layer(DialogLayer::default());
        builder.add_layer(InviteLayer::default());
        let addr = builder.bind_udp("127.0.0.1:0".parse()?).await?.bound();
        let uas = builder.build();
        let target = format!("sip:bob@{addr}");
        let caller = UdpSocket::bind("127.0.0.1:0").await?;
        let attacker = UdpSocket::bind("127.0.0.1:0").await?;

        let peer_side = async {
            let via = |socket: &UdpSocket| {
                format!(
                    "SIP/2.0/UDP {};branch=z9hG4bK-invite",
                    socket.local_addr().unwrap()
                )
            };
            let contact = format!("<sip:alice@{}>", caller.local_addr().unwrap());
            let invite = peer_invite(&target, &via(&caller), &contact, "another-sent-by");
            caller.send_to(invite.as_bytes(), addr).await.unwrap();
            let ringing = recv_udp(&caller).await;
            assert!(ringing.starts_with("SIP/2.0 180 "), "{ringing}");

            let forged = peer_invite_request(&invite, &invite, "CANCEL", &via(&attacker));
            attacker.send_to(forged.as_bytes(), addr).await.unwrap();
            let rejection = recv_udp(&attacker).await;
            assert!(rejection.starts_with("SIP/2.0 481 "), "{rejection}");

            let cancel = peer_invite_request(&invite, &invite, "CANCEL", &via(&caller));
            caller.send_to(cancel.as_bytes(), addr).await.unwrap();

            let mut responses = HashMap::new();
            while responses.len() < 2 {
                let response = recv_udp(&caller).await;
                responses.insert(header(&response, "CSeq").to_owned(), response);
            }
            assert!(responses["1 CANCEL"].starts_with("SIP/2.0 200 "));
            assert!(responses["1 INVITE"].starts_with("SIP/2.0 487 "));

            let terminated = &responses["1 INVITE"];
            let ack = peer_invite_request(&invite, terminated, "ACK", &via(&caller));
            caller.send_to(ack.as_bytes(), addr).await.unwrap();
        };

        let uas_side = async {
            let invite = invites.recv().await.expect("endpoint dropped");
            let contact = Contact::new(NameAddr::uri(target.parse()?));
            let dialog = Dialog::new_server(uas.clone(), &invite, contact)?;
            let mut acceptor = InviteAcceptor::new(dialog, invite);

            let ringing = acceptor.create_response(StatusCode::RINGING, None).await?;
            acceptor.respond_provisional(ringing).await?;

            acceptor.cancelled().await;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(uas_side, peer_side);
        result
    })
    .await?
}
