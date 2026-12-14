//! Responses and requests refreshing the remote target and the route set of a dialog.

mod raw_peer;

use ezk_sip_ua::{
    dialog::{Dialog, DialogLayer},
    invite::{
        InviteLayer,
        acceptor::InviteAcceptor,
        initiator::{EarlyResponse, Response},
        session::InviteSessionEvent,
    },
};
use raw_peer::{CaptureInvites, Peer, TestResult, header, headers, send_invite, uri};
use sip_core::Endpoint;
use sip_types::{StatusCode, header::typed::Contact, uri::NameAddr};
use std::{net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

/// URIs of all Route rows of a message
fn routes(message: &str) -> Vec<&str> {
    headers(message, "Route")
        .into_iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn reliable_provisional_responses_and_the_2xx_refresh_the_early_dialog() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            let contact = format!("<{}>", peer.uri());
            peer.respond_with_headers(
                &invite,
                "183 Session Progress",
                Some("a"),
                None,
                &[
                    ("Contact", &contact),
                    ("Record-Route", "<sip:192.0.2.1;lr>"),
                    ("Require", "100rel"),
                    ("RSeq", "1"),
                ],
            )
            .await;
            let prack = peer.recv("PRACK").await;
            assert_eq!(uri(&prack), peer.uri());
            assert_eq!(routes(&prack), ["<sip:192.0.2.1;lr>"]);
            peer.respond(&prack, "200 OK", None, None).await;

            peer.respond_with_headers(
                &invite,
                "180 Ringing",
                Some("a"),
                None,
                &[
                    ("Contact", "<sip:bob@192.0.2.10:5060>"),
                    ("Record-Route", "<sip:192.0.2.9;lr>"),
                    ("Require", "100rel"),
                    ("RSeq", "2"),
                ],
            )
            .await;
            let prack = peer.recv("PRACK").await;
            assert_eq!(uri(&prack), "sip:bob@192.0.2.10:5060");
            assert_eq!(routes(&prack), ["<sip:192.0.2.1;lr>"]);
            peer.respond(&prack, "200 OK", None, None).await;

            // Unreliable provisional responses and those without Contact keep the remote target
            peer.respond_with_headers(
                &invite,
                "183 Session Progress",
                Some("a"),
                None,
                &[("Contact", "<sip:bob@192.0.2.11:5060>")],
            )
            .await;
            peer.respond_with_headers(
                &invite,
                "180 Ringing",
                Some("a"),
                None,
                &[("Require", "100rel"), ("RSeq", "3")],
            )
            .await;
            let prack = peer.recv("PRACK").await;
            assert_eq!(uri(&prack), "sip:bob@192.0.2.10:5060");
            peer.respond(&prack, "200 OK", None, None).await;

            peer.respond_with_headers(
                &invite,
                "200 OK",
                Some("a"),
                None,
                &[
                    ("Contact", "<sip:bob@192.0.2.12:5060>"),
                    ("Record-Route", "<sip:192.0.2.2;lr>, <sip:192.0.2.3;lr>"),
                ],
            )
            .await;

            let ack = peer.recv("ACK").await;
            let bye = peer.recv("BYE").await;
            for request in [&ack, &bye] {
                assert_eq!(uri(request), "sip:bob@192.0.2.12:5060");
                assert_eq!(
                    routes(request),
                    ["<sip:192.0.2.3;lr>", "<sip:192.0.2.2;lr>"]
                );
            }
            peer.respond(&bye, "200 OK", None, None).await;
        };

        let local_side = async {
            let mut initiator = send_invite(&target).await?;

            let Response::Early(mut early, ..) = initiator.receive().await? else {
                panic!("expected an early dialog");
            };

            for _ in 0..4 {
                assert!(matches!(initiator.receive().await?, Response::EarlyEvent));
            }

            for _ in 0..3 {
                assert!(matches!(
                    early.receive().await?,
                    EarlyResponse::Provisional(..)
                ));
            }

            let EarlyResponse::Success(mut session, _) = early.receive().await? else {
                panic!("expected the session");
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
async fn route_set_of_the_early_dialog_is_replaced_by_the_2xx_even_if_empty() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            let contact = format!("<{}>", peer.uri());
            peer.respond_with_headers(
                &invite,
                "180 Ringing",
                Some("a"),
                None,
                &[
                    ("Contact", &contact),
                    ("Record-Route", "<sip:192.0.2.1;lr>"),
                ],
            )
            .await;
            peer.respond(&invite, "200 OK", Some("a"), None).await;

            let ack = peer.recv("ACK").await;
            assert!(routes(&ack).is_empty(), "{ack}");
        };

        let local_side = async {
            let mut initiator = send_invite(&target).await?;

            let Response::Early(mut early, ..) = initiator.receive().await? else {
                panic!("expected an early dialog");
            };
            assert!(matches!(initiator.receive().await?, Response::EarlyEvent));
            let EarlyResponse::Success(session, _) = early.receive().await? else {
                panic!("expected the session");
            };

            let ack = initiator.create_ack(&session).await?;
            initiator.acknowledge(&session, ack).await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn refresh_takes_the_remote_target_but_not_the_route_set_of_the_2xx() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            let contact = format!("<{}>", peer.uri());
            peer.respond_with_headers(
                &invite,
                "200 OK",
                Some("a"),
                None,
                &[
                    ("Contact", &contact),
                    ("Record-Route", "<sip:192.0.2.1;lr>"),
                ],
            )
            .await;
            peer.recv("ACK").await;

            let reinvite = peer.recv("INVITE").await;
            assert_eq!(uri(&reinvite), peer.uri());
            peer.respond_with_headers(
                &reinvite,
                "200 OK",
                None,
                None,
                &[
                    ("Contact", "<sip:bob@192.0.2.10:5060>"),
                    ("Record-Route", "<sip:192.0.2.9;lr>"),
                ],
            )
            .await;

            let ack = peer.recv("ACK").await;
            let bye = peer.recv("BYE").await;
            for request in [&ack, &bye] {
                assert_eq!(uri(request), "sip:bob@192.0.2.10:5060");
                assert_eq!(routes(request), ["<sip:192.0.2.1;lr>"]);
            }
            peer.respond(&bye, "200 OK", None, None).await;
        };

        let local_side = async {
            let mut initiator = send_invite(&target).await?;

            let Response::Session(mut session, _) = initiator.receive().await? else {
                panic!("expected the session");
            };
            let ack = initiator.create_ack(&session).await?;
            initiator.acknowledge(&session, ack).await?;

            session.refresh().await?;
            session.terminate().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn accepted_reinvite_takes_the_remote_target_of_the_reinvite() -> TestResult {
    let bye = reinvite_moved_uac(StatusCode::OK).await?;
    assert_eq!(uri(&bye), "sip:alice@192.0.2.20:5060");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn rejected_reinvite_keeps_the_remote_target() -> TestResult {
    let bye = reinvite_moved_uac(StatusCode::NOT_ACCEPTABLE_HERE).await?;
    assert_ne!(uri(&bye), "sip:alice@192.0.2.20:5060");
    assert!(uri(&bye).starts_with("sip:alice@127.0.0.1:"), "{bye}");
    Ok(())
}

/// Call an ezk UAS from a raw UAC, which sends a re-INVITE with a new Contact that is answered with `status`.
/// Returns the BYE the UAS sends afterwards.
async fn reinvite_moved_uac(status: StatusCode) -> TestResult<String> {
    timeout(Duration::from_secs(10), async {
        let (sender, mut invites) = mpsc::unbounded_channel();
        let mut builder = Endpoint::builder();
        builder.add_layer(CaptureInvites(sender));
        builder.add_layer(DialogLayer::default());
        builder.add_layer(InviteLayer::default());
        let uas_addr = builder.bind_udp("127.0.0.1:0".parse()?).await?.bound();
        let uas = builder.build();

        let uac = UdpSocket::bind("127.0.0.1:0").await?;
        let uac_addr = uac.local_addr()?;

        let uac_side = async {
            let uac = &uac;
            let request = |method: &str, branch: &str, to: &str, cseq: u32, contact: &str| {
                format!(
                    "{method} sip:bob@{uas_addr} SIP/2.0\r\n\
                     Via: SIP/2.0/UDP {uac_addr};branch=z9hG4bK-{branch}\r\n\
                     Max-Forwards: 70\r\n\
                     From: <sip:alice@example.org>;tag=alice\r\n\
                     To: {to}\r\n\
                     Call-ID: target-refresh\r\n\
                     CSeq: {cseq} {method}\r\n\
                     {contact}\
                     Content-Length: 0\r\n\r\n"
                )
            };
            let send = |message: String| async move {
                uac.send_to(message.as_bytes(), uas_addr).await.unwrap();
            };

            let contact = format!("Contact: <sip:alice@{uac_addr}>\r\n");
            send(request("INVITE", "1", "<sip:bob@example.org>", 1, &contact)).await;
            let ok = recv_until(uac, |message| {
                message.starts_with("SIP/2.0 200 ") && header(message, "CSeq") == "1 INVITE"
            })
            .await;
            let to = header(&ok, "To").to_owned();
            send(request("ACK", "2", &to, 1, "")).await;

            let moved = "Contact: <sip:alice@192.0.2.20:5060>\r\n";
            send(request("INVITE", "3", &to, 2, moved)).await;
            let response = recv_until(uac, |message| {
                message.starts_with("SIP/2.0 ") && header(message, "CSeq") == "2 INVITE"
            })
            .await;
            assert!(
                response.starts_with(&format!("SIP/2.0 {} ", status.into_u16())),
                "{response}"
            );
            // The ACK of a 2xx is a new transaction, the ACK of a failure is part of the INVITE transaction
            let branch = if status == StatusCode::OK { "4" } else { "3" };
            send(request("ACK", branch, &to, 2, "")).await;

            let bye = recv_until(uac, |message| message.starts_with("BYE ")).await;
            respond(uac, uas_addr, &bye, "200 OK").await;
            bye
        };

        let uas_side = async {
            let invite = invites.recv().await.expect("endpoint dropped");
            let contact = Contact::new(NameAddr::uri(format!("sip:bob@{uas_addr}").parse()?));
            let dialog = Dialog::new_server(uas.clone(), &invite, contact)?;
            let acceptor = InviteAcceptor::new(dialog, invite);
            let response = acceptor.create_response(StatusCode::OK, None).await?;
            let (mut session, _) = acceptor.respond_success(response).await?;

            let InviteSessionEvent::ReInviteReceived(event) = session.run().await? else {
                panic!("expected a re-INVITE");
            };
            let response = session
                .dialog
                .create_response(&event.invite, status, None)?;
            if status == StatusCode::OK {
                session.handle_reinvite_success(event, response).await?;
            } else {
                event.transaction.respond_failure(response).await?;
            }

            session.terminate().await?;
            TestResult::Ok(())
        };

        let (bye, result) = tokio::join!(uac_side, uas_side);
        result?;
        TestResult::Ok(bye)
    })
    .await?
}

/// Receive messages until one matches `matches`
async fn recv_until(socket: &UdpSocket, matches: impl Fn(&str) -> bool) -> String {
    loop {
        let mut buffer = [0; 8192];
        let (length, _) = socket.recv_from(&mut buffer).await.unwrap();
        let message = String::from_utf8(buffer[..length].to_vec()).unwrap();

        if matches(&message) {
            return message;
        }
    }
}

async fn respond(socket: &UdpSocket, target: SocketAddr, request: &str, status: &str) {
    let mut response = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
        response.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    response.push_str("Content-Length: 0\r\n\r\n");

    socket.send_to(response.as_bytes(), target).await.unwrap();
}
