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
use raw_peer::{Peer, SDP, TestResult, branch, cseq, endpoint, header, headers, make_call, uri};
use sip_core::{Endpoint, IncomingRequest, Layer, MayTake};
use sip_types::{Method, StatusCode, header::typed::Contact, uri::NameAddr};
use std::time::Duration;
use tokio::{sync::mpsc, time::timeout};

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

struct CaptureInvites(mpsc::UnboundedSender<IncomingRequest>);

#[async_trait::async_trait]
impl Layer for CaptureInvites {
    fn name(&self) -> &'static str {
        "capture-invites"
    }

    async fn receive(&self, _: &Endpoint, request: MayTake<'_, IncomingRequest>) {
        if request.line.method == Method::INVITE && request.base_headers.to.tag.is_none() {
            let _ = self.0.send(request.take());
        }
    }
}
