//! Reliable provisional responses received by the UAC are acknowledged with a PRACK.

mod raw_peer;

use ezk_sip_ua::{
    MakeCallCompletionError,
    dialog::{Dialog, DialogLayer},
    invite::{
        InviteLayer,
        acceptor::InviteAcceptor,
        initiator::{EarlyResponse, InviteInitiator, PrackError, Response},
    },
};
use raw_peer::{
    CaptureInvites, Peer, RefusingMedia, TestResult, cseq, endpoint, header, headers, make_call,
    make_call_with_media, tag, uri,
};
use sip_core::Endpoint;
use sip_types::{Method, StatusCode, header::typed::Contact, uri::NameAddr};
use std::time::Duration;
use tokio::{sync::mpsc, time::timeout};

/// Send an INVITE without body to `target`
async fn send_invite(target: &str) -> TestResult<InviteInitiator> {
    let (endpoint, contact) = endpoint().await?;
    let mut initiator = InviteInitiator::new(
        endpoint,
        "<sip:alice@example.org>".parse()?,
        contact,
        target.parse()?,
    );

    let invite = initiator.create_invite();
    initiator.send_invite(invite).await?;

    Ok(initiator)
}

fn supports_100rel(invite: &str) -> bool {
    headers(invite, "Supported")
        .iter()
        .flat_map(|value| value.split(','))
        .any(|option| option.trim() == "100rel")
}

/// Send `status` to `invite` reliably with `rseq`, from the early dialog with the To tag `to_tag`
async fn respond_reliably(peer: &Peer, invite: &str, status: &str, to_tag: &str, rseq: u32) {
    peer.respond_with_headers(
        invite,
        status,
        Some(to_tag),
        None,
        &[("Require", "100rel"), ("RSeq", &rseq.to_string())],
    )
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn reliable_provisional_response_is_acknowledged_once_with_a_prack() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            assert!(supports_100rel(&invite), "{invite}");
            respond_reliably(&peer, &invite, "183 Session Progress", "a", 7).await;

            let prack = peer.recv("PRACK").await;
            assert_eq!(uri(&prack), peer.uri());
            assert_eq!(cseq(&prack, "PRACK"), cseq(&invite, "INVITE") + 1);
            assert_eq!(
                header(&prack, "RAck"),
                format!("7 {} INVITE", cseq(&invite, "INVITE"))
            );
            assert_eq!(header(&prack, "Call-ID"), header(&invite, "Call-ID"));
            assert_eq!(tag(header(&prack, "To")), Some("a"));
            peer.respond(&prack, "200 OK", None, None).await;

            respond_reliably(&peer, &invite, "183 Session Progress", "a", 7).await;
            peer.respond(&invite, "200 OK", Some("a"), None).await;

            let ack = peer.recv_any().await;
            peer.assert_ack(&ack, &invite, "a");

            let bye = peer.recv("BYE").await;
            assert_eq!(cseq(&bye, "BYE"), cseq(&invite, "INVITE") + 2);
            peer.respond(&bye, "200 OK", None, None).await;
        };

        let local_side = async {
            let mut initiator = send_invite(&target).await?;

            let Response::Early(mut early, _, rseq) = initiator.receive().await? else {
                panic!("expected an early dialog");
            };
            assert_eq!(rseq.map(|rseq| rseq.0), Some(7));

            assert!(matches!(initiator.receive().await?, Response::EarlyEvent));
            let EarlyResponse::Success(mut session, _) = early.receive().await? else {
                panic!("the retransmitted 183 must be discarded");
            };

            let ack = initiator.create_ack(&session).await?;
            initiator.acknowledge(&session, ack).await?;
            session.terminate().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn reliable_provisional_response_out_of_order_is_discarded() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            respond_reliably(&peer, &invite, "183 Session Progress", "a", 7).await;
            let prack = peer.recv("PRACK").await;
            peer.respond(&prack, "200 OK", None, None).await;

            respond_reliably(&peer, &invite, "180 Ringing", "a", 9).await;
            respond_reliably(&peer, &invite, "180 Ringing", "a", 8).await;

            let prack = peer.recv("PRACK").await;
            assert_eq!(
                header(&prack, "RAck"),
                format!("8 {} INVITE", cseq(&invite, "INVITE"))
            );
            assert_eq!(cseq(&prack, "PRACK"), cseq(&invite, "INVITE") + 2);
            peer.respond(&prack, "200 OK", None, None).await;
        };

        let local_side = async {
            let mut initiator = send_invite(&target).await?;

            let Response::Early(mut early, ..) = initiator.receive().await? else {
                panic!("expected an early dialog");
            };

            assert!(matches!(initiator.receive().await?, Response::EarlyEvent));
            let EarlyResponse::Provisional(_, rseq) = early.receive().await? else {
                panic!("expected a provisional response");
            };
            assert_eq!(rseq.map(|rseq| rseq.0), Some(8));
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn rejected_prack_is_reported() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            respond_reliably(&peer, &invite, "180 Ringing", "a", 1).await;
            let prack = peer.recv("PRACK").await;
            peer.respond(&prack, "481 Call/Transaction Does Not Exist", None, None)
                .await;
        };

        let local_side = async {
            let mut initiator = send_invite(&target).await?;

            assert!(matches!(initiator.receive().await?, Response::Early(..)));

            let response = initiator.receive().await?;
            assert!(
                matches!(
                    response,
                    Response::PrackFailed(PrackError::UnexpectedStatus(
                        StatusCode::CALL_OR_TRANSACTION_DOES_NOT_EXIST
                    ))
                ),
                "{response:?}"
            );
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn outbound_call_returns_a_rejected_prack() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            assert!(supports_100rel(&invite), "{invite}");
            respond_reliably(&peer, &invite, "180 Ringing", "a", 1).await;
            let prack = peer.recv("PRACK").await;
            peer.respond(&prack, "481 Call/Transaction Does Not Exist", None, None)
                .await;
        };

        let local_side = async {
            let mut call = make_call_with_media(&target, RefusingMedia { offer: true }).await?;
            let result = call.wait_for_completion().await;
            assert!(
                matches!(
                    result,
                    Err(MakeCallCompletionError::Prack(
                        PrackError::UnexpectedStatus(
                            StatusCode::CALL_OR_TRANSACTION_DOES_NOT_EXIST
                        )
                    ))
                ),
                "{:?}",
                result.err()
            );
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn outbound_call_without_offer_does_not_support_100rel() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            assert!(!supports_100rel(&invite), "{invite}");
            peer.respond(&invite, "486 Busy Here", Some("a"), None)
                .await;
        };

        let (result, ()) = tokio::join!(make_call(&target), peer_side);
        assert!(result.is_err());
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn reliable_provisional_response_of_an_ezk_uas_is_acknowledged() -> TestResult {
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
            assert!(acceptor.peer_supports_100rel());

            let response = acceptor
                .create_response(StatusCode::SESSION_PROGRESS, None)
                .await?;
            let prack = acceptor.respond_provisional_reliable(response).await?;
            assert_eq!(prack.line.method, Method::PRACK);

            let response = acceptor.create_response(StatusCode::OK, None).await?;
            acceptor.respond_success(response).await?;
            TestResult::Ok(())
        };

        let uac_side = async {
            let mut initiator = send_invite(&target).await?;

            let Response::Early(mut early, _, rseq) = initiator.receive().await? else {
                panic!("expected an early dialog");
            };
            assert!(rseq.is_some());

            assert!(matches!(initiator.receive().await?, Response::EarlyEvent));
            let EarlyResponse::Success(session, _) = early.receive().await? else {
                panic!("expected the session");
            };

            let ack = initiator.create_ack(&session).await?;
            initiator.acknowledge(&session, ack).await?;
            TestResult::Ok(())
        };

        tokio::try_join!(uas_side, uac_side)?;
        Ok(())
    })
    .await?
}
