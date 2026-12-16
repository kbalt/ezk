//! Dialogs created over TLS only take messages over TLS, dialogs created with a SIPS Request-URI only SIPS Contacts.

mod raw_peer;

use ezk_sip_ua::{
    dialog::{Dialog, DialogLayer, DialogSecurity},
    invite::{
        InviteLayer,
        acceptor::InviteAcceptor,
        initiator::{InviteInitiator, Response},
        session::{InviteSession, InviteSessionEvent},
    },
};
use raw_peer::{
    CaptureInvites, TestResult, header, peer_invite, peer_invite_request, recv_udp, response,
    tls::{Certificate, TlsPeer, listen_tls},
    uri,
};
use sip_core::{Endpoint, IncomingRequest};
use sip_types::{StatusCode, header::typed::Contact};
use std::{collections::HashMap, net::SocketAddr, time::Duration};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};

/// Time a forged message gets to reach the endpoint before the genuine one is sent
const FORGED_DELAY: Duration = Duration::from_millis(200);

/// Contact of the TLS peer in dialogs created with a SIP Request-URI
const PEER_CONTACT: &str = "sip:bob@192.0.2.10;transport=tls";

/// Contact of the TLS peer in dialogs created with a SIPS Request-URI
const PEER_SIPS_CONTACT: &str = "sips:bob@192.0.2.10";

/// UAC endpoint connecting over TLS with `certificate`, returned with the address of its UDP transport
async fn uac_endpoint(certificate: &Certificate) -> TestResult<(Endpoint, SocketAddr)> {
    let mut builder = Endpoint::builder();
    let udp = builder.bind_udp("127.0.0.1:0".parse()?).await?.bound();
    builder.use_rustls_connector(certificate.connector());
    builder.add_layer(DialogLayer::default());
    builder.add_layer(InviteLayer::default());

    Ok((builder.build(), udp))
}

/// Send an INVITE without body from `endpoint` to `target`
async fn send_invite(endpoint: Endpoint, target: &str) -> TestResult<InviteInitiator> {
    let mut initiator = InviteInitiator::new(
        endpoint,
        "<sip:alice@example.org>".parse()?,
        Contact::new("<sips:alice@127.0.0.1:5061>".parse()?),
        target.parse()?,
    );

    let invite = initiator.create_invite();
    initiator.send_invite(invite).await?;

    Ok(initiator)
}

/// Wait for the session of `initiator` and acknowledge it
async fn establish(initiator: &mut InviteInitiator) -> TestResult<InviteSession> {
    let Response::Session(session, _) = initiator.receive().await? else {
        panic!("expected the session");
    };

    let ack = initiator.create_ack(&session).await?;
    initiator.acknowledge(&session, ack).await?;

    Ok(session)
}

/// Answer the INVITE with 200, the To-tag `a` and `contact`, returns the INVITE once it is acknowledged
async fn answer(peer: &mut TlsPeer, contact: &str) -> String {
    let invite = peer.recv("INVITE").await;
    let contact = format!("<{contact}>");
    peer.respond_with_headers(&invite, "200 OK", Some("a"), &[("Contact", &contact)])
        .await;
    peer.recv("ACK").await;
    invite
}

/// Request of the peer in the dialog it created by answering `invite` with the To-tag `a`
fn peer_request(invite: &str, method: &str, cseq: u32, via: &str, extra_headers: &str) -> String {
    let local_contact = header(invite, "Contact")
        .trim_start_matches('<')
        .trim_end_matches('>');

    format!(
        "{method} {local_contact} SIP/2.0\r\n\
         Via: {via}\r\n\
         Max-Forwards: 70\r\n\
         From: {};tag=a\r\n\
         To: {}\r\n\
         Call-ID: {}\r\n\
         CSeq: {cseq} {method}\r\n\
         {extra_headers}\
         Content-Length: 0\r\n\r\n",
        header(invite, "To"),
        header(invite, "From"),
        header(invite, "Call-ID"),
    )
}

/// Receive the response of `socket` within two seconds
async fn recv_udp_response(socket: &UdpSocket) -> String {
    timeout(Duration::from_secs(2), recv_udp(socket))
        .await
        .expect("no response received")
}

#[tokio::test(flavor = "current_thread")]
async fn forged_udp_2xx_does_not_create_the_session() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("sip:bob@{};transport=tls", listener.local_addr()?);
        let (endpoint, udp) = uac_endpoint(&certificate).await?;
        let attacker = UdpSocket::bind("127.0.0.1:0").await?;

        let peer_side = async {
            let mut peer = TlsPeer::accept(&listener, &certificate).await;
            let invite = peer.recv("INVITE").await;

            let forged = response(
                &invite,
                "200 OK",
                Some("forged"),
                None,
                &[("Contact", "<sip:mallory@192.0.2.66>")],
            );
            attacker.send_to(forged.as_bytes(), udp).await.unwrap();
            sleep(FORGED_DELAY).await;

            let contact = format!("<{PEER_CONTACT}>");
            peer.respond_with_headers(&invite, "200 OK", Some("a"), &[("Contact", &contact)])
                .await;
            peer.recv("ACK").await;
        };

        let local_side = async {
            let mut initiator = send_invite(endpoint, &target).await?;
            let session = establish(&mut initiator).await?;

            assert_eq!(session.dialog.peer_fromto.tag.as_deref(), Some("a"));
            assert_eq!(session.dialog.security, DialogSecurity::Tls);
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn forged_udp_response_to_an_in_dialog_request_is_ignored() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("sip:bob@{};transport=tls", listener.local_addr()?);
        let (endpoint, udp) = uac_endpoint(&certificate).await?;
        let attacker = UdpSocket::bind("127.0.0.1:0").await?;

        let peer_side = async {
            let mut peer = TlsPeer::accept(&listener, &certificate).await;
            answer(&mut peer, PEER_CONTACT).await;

            let bye = peer.recv("BYE").await;
            let forged = response(&bye, "481 Forged", None, None, &[]);
            attacker.send_to(forged.as_bytes(), udp).await.unwrap();
            sleep(FORGED_DELAY).await;

            peer.respond_with_headers(&bye, "200 OK", None, &[]).await;
        };

        let local_side = async {
            let mut initiator = send_invite(endpoint, &target).await?;
            let mut session = establish(&mut initiator).await?;

            let response = session.terminate().await?.expect("BYE must be sent");
            assert_eq!(response.line.code, StatusCode::OK);
            assert!(response.tp_info.transport.is_tls());
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn udp_request_in_a_tls_dialog_is_rejected_with_403() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("sip:bob@{};transport=tls", listener.local_addr()?);
        let (endpoint, udp) = uac_endpoint(&certificate).await?;
        let attacker = UdpSocket::bind("127.0.0.1:0").await?;
        let (rejected, rejection_seen) = oneshot::channel();

        let peer_side = async {
            let mut peer = TlsPeer::accept(&listener, &certificate).await;
            let invite = answer(&mut peer, PEER_CONTACT).await;

            let via = format!(
                "SIP/2.0/UDP {};branch=z9hG4bK-forged",
                attacker.local_addr().unwrap()
            );
            let reinvite = peer_request(
                &invite,
                "INVITE",
                1,
                &via,
                "Contact: <sip:mallory@192.0.2.66>\r\n",
            );
            attacker.send_to(reinvite.as_bytes(), udp).await.unwrap();

            let rejection = recv_udp_response(&attacker).await;
            assert!(
                rejection.starts_with("SIP/2.0 403 Dialog requires TLS\r\n"),
                "{rejection}"
            );
            rejected.send(()).unwrap();

            let bye = peer.recv("BYE").await;
            assert_eq!(uri(&bye), PEER_CONTACT);
            peer.respond_with_headers(&bye, "200 OK", None, &[]).await;
        };

        let local_side = async {
            let mut initiator = send_invite(endpoint, &target).await?;
            let mut session = establish(&mut initiator).await?;

            rejection_seen.await?;
            session.terminate().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn rejected_udp_request_leaves_the_cseq_of_the_dialog_untouched() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("sip:bob@{};transport=tls", listener.local_addr()?);
        let (endpoint, udp) = uac_endpoint(&certificate).await?;
        let attacker = UdpSocket::bind("127.0.0.1:0").await?;

        let peer_side = async {
            let mut peer = TlsPeer::accept(&listener, &certificate).await;
            let invite = answer(&mut peer, PEER_CONTACT).await;

            let via = format!(
                "SIP/2.0/UDP {};branch=z9hG4bK-forged",
                attacker.local_addr().unwrap()
            );
            let forged = peer_request(&invite, "BYE", 1, &via, "");
            attacker.send_to(forged.as_bytes(), udp).await.unwrap();
            let rejection = recv_udp_response(&attacker).await;
            assert!(rejection.starts_with("SIP/2.0 403 "), "{rejection}");

            let via = format!("SIP/2.0/TLS {};branch=z9hG4bK-bye", peer.local_addr());
            peer.send(&peer_request(&invite, "BYE", 5, &via, "")).await;
            let ok = peer
                .try_recv_any(Duration::from_secs(2))
                .await
                .expect("BYE was not answered");
            assert!(ok.starts_with("SIP/2.0 200 "), "{ok}");
        };

        let local_side = async {
            let mut initiator = send_invite(endpoint, &target).await?;
            let mut session = establish(&mut initiator).await?;

            let InviteSessionEvent::Bye(bye) = session.run().await? else {
                panic!("expected the BYE");
            };
            assert!(bye.tp_info.transport.is_tls());
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn sips_dialog_rejects_udp_requests_and_sip_contacts() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("sips:bob@{};transport=tls", listener.local_addr()?);
        let (endpoint, udp) = uac_endpoint(&certificate).await?;
        let attacker = UdpSocket::bind("127.0.0.1:0").await?;
        let (rejected, rejection_seen) = oneshot::channel();

        let peer_side = async {
            let mut peer = TlsPeer::accept(&listener, &certificate).await;
            let invite = answer(&mut peer, PEER_SIPS_CONTACT).await;

            let via = format!(
                "SIP/2.0/UDP {};branch=z9hG4bK-forged",
                attacker.local_addr().unwrap()
            );
            let forged = peer_request(&invite, "BYE", 1, &via, "");
            attacker.send_to(forged.as_bytes(), udp).await.unwrap();
            let rejection = recv_udp_response(&attacker).await;
            assert!(rejection.starts_with("SIP/2.0 403 "), "{rejection}");

            let via = format!("SIP/2.0/TLS {};branch=z9hG4bK-reinvite", peer.local_addr());
            let reinvite = peer_request(
                &invite,
                "INVITE",
                2,
                &via,
                "Contact: <sip:bob@192.0.2.20>\r\n",
            );
            peer.send(&reinvite).await;
            let rejection = peer
                .try_recv_any(Duration::from_secs(2))
                .await
                .expect("re-INVITE was not answered");
            assert!(
                rejection.starts_with("SIP/2.0 400 Non-SIPS Contact in secure dialog\r\n"),
                "{rejection}"
            );
            peer.send(&peer_request(&invite, "ACK", 2, &via, "")).await;
            rejected.send(()).unwrap();

            let bye = peer.recv("BYE").await;
            assert_eq!(uri(&bye), PEER_SIPS_CONTACT);
            peer.respond_with_headers(&bye, "200 OK", None, &[]).await;
        };

        let local_side = async {
            let mut initiator = send_invite(endpoint, &target).await?;
            let mut session = establish(&mut initiator).await?;
            assert_eq!(session.dialog.security, DialogSecurity::Sips);

            rejection_seen.await?;
            session.terminate().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn sip_contact_in_the_2xx_of_a_sips_invite_fails_the_call() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("sips:bob@{};transport=tls", listener.local_addr()?);
        let (endpoint, _) = uac_endpoint(&certificate).await?;

        let peer_side = async {
            let mut peer = TlsPeer::accept(&listener, &certificate).await;
            let invite = peer.recv("INVITE").await;
            peer.respond_with_headers(
                &invite,
                "200 OK",
                Some("a"),
                &[("Contact", "<sip:bob@192.0.2.10>")],
            )
            .await;
        };

        let local_side = async {
            let mut initiator = send_invite(endpoint, &target).await?;

            let Err(error) = initiator.receive().await else {
                panic!("expected the 2xx to be refused");
            };
            assert!(
                error
                    .to_string()
                    .contains("non-SIPS Contact in secure dialog"),
                "{error}"
            );
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn sip_contact_in_a_refresh_2xx_of_a_sips_dialog_keeps_the_remote_target() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let target = format!("sips:bob@{};transport=tls", listener.local_addr()?);
        let (endpoint, _) = uac_endpoint(&certificate).await?;

        let peer_side = async {
            let mut peer = TlsPeer::accept(&listener, &certificate).await;
            answer(&mut peer, PEER_SIPS_CONTACT).await;

            let reinvite = peer.recv("INVITE").await;
            peer.respond_with_headers(
                &reinvite,
                "200 OK",
                None,
                &[("Contact", "<sip:bob@192.0.2.20>")],
            )
            .await;

            let bye = peer.recv("BYE").await;
            assert_eq!(uri(&bye), PEER_SIPS_CONTACT);
            peer.respond_with_headers(&bye, "200 OK", None, &[]).await;
        };

        let local_side = async {
            let mut initiator = send_invite(endpoint, &target).await?;
            let mut session = establish(&mut initiator).await?;

            let error = session.refresh().await.expect_err("refresh must fail");
            assert!(
                error
                    .to_string()
                    .contains("non-SIPS Contact in secure dialog"),
                "{error}"
            );

            session.terminate().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

/// UAS endpoint with a UDP transport and a TLS listener using `certificate`
struct Uas {
    endpoint: Endpoint,
    invites: mpsc::UnboundedReceiver<IncomingRequest>,
    udp: SocketAddr,
    tls: SocketAddr,
}

impl Uas {
    async fn new(certificate: &Certificate) -> TestResult<Self> {
        let (sender, invites) = mpsc::unbounded_channel();
        let mut builder = Endpoint::builder();
        builder.add_layer(CaptureInvites(sender));
        builder.add_layer(DialogLayer::default());
        builder.add_layer(InviteLayer::default());
        let udp = builder.bind_udp("127.0.0.1:0".parse()?).await?.bound();
        let tls = listen_tls(&mut builder, certificate).await?;

        Ok(Self {
            endpoint: builder.build(),
            invites,
            udp,
            tls,
        })
    }
}

/// Receive messages of `peer` until the response with `status`, skipping provisional responses
async fn recv_response(peer: &mut TlsPeer, status: &str) -> String {
    loop {
        let message = peer.recv_any().await;

        if message.starts_with("SIP/2.0 1") && !status.starts_with('1') {
            continue;
        }

        assert!(
            message.starts_with(&format!("SIP/2.0 {status}")),
            "{message}"
        );
        return message;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn udp_ack_does_not_complete_a_tls_session() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let Uas {
            endpoint,
            mut invites,
            udp,
            tls,
        } = Uas::new(&certificate).await?;
        let attacker = UdpSocket::bind("127.0.0.1:0").await?;
        let request_uri = format!("sip:bob@{tls};transport=tls");

        let peer_side = async {
            let mut peer = TlsPeer::connect(tls, &certificate).await;
            let via = format!("SIP/2.0/TLS {};branch=z9hG4bK-invite", peer.local_addr());
            let contact = format!("<sip:alice@{};transport=tls>", peer.local_addr());
            let invite = peer_invite(&request_uri, &via, &contact, "udp-ack");
            peer.send(&invite).await;
            let ok = recv_response(&mut peer, "200").await;

            let via = format!(
                "SIP/2.0/UDP {};branch=z9hG4bK-forged",
                attacker.local_addr().unwrap()
            );
            let forged = peer_invite_request(&invite, &ok, "ACK", &via);
            attacker.send_to(forged.as_bytes(), udp).await.unwrap();
            sleep(FORGED_DELAY).await;

            let via = format!("SIP/2.0/TLS {};branch=z9hG4bK-ack", peer.local_addr());
            peer.send(&peer_invite_request(&invite, &ok, "ACK", &via))
                .await;

            let bye = peer.recv("BYE").await;
            peer.respond_with_headers(&bye, "200 OK", None, &[]).await;
        };

        let uas_side = async {
            let invite = invites.recv().await.expect("endpoint dropped");
            let contact = Contact::new(format!("<sip:bob@{tls};transport=tls>").parse()?);
            let dialog = Dialog::new_server(endpoint.clone(), &invite, contact)?;
            assert_eq!(dialog.security, DialogSecurity::Tls);

            let acceptor = InviteAcceptor::new(dialog, invite);
            let response = acceptor.create_response(StatusCode::OK, None).await?;
            let (mut session, ack) = acceptor.respond_success(response).await?;
            assert!(ack.tp_info.transport.is_tls());

            session.terminate().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(uas_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn ack_with_a_sip_contact_completes_a_sips_session() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let Uas {
            endpoint,
            mut invites,
            tls,
            ..
        } = Uas::new(&certificate).await?;
        let request_uri = format!("sips:bob@{tls}");

        let peer_side = async {
            let mut peer = TlsPeer::connect(tls, &certificate).await;
            let via = format!("SIP/2.0/TLS {};branch=z9hG4bK-invite", peer.local_addr());
            let contact = format!("<sips:alice@{}>", peer.local_addr());
            let invite = peer_invite(&request_uri, &via, &contact, "sip-contact-ack");
            peer.send(&invite).await;
            let ok = recv_response(&mut peer, "200").await;

            let via = format!("SIP/2.0/TLS {};branch=z9hG4bK-ack", peer.local_addr());
            let ack = peer_invite_request(&invite, &ok, "ACK", &via).replace(
                "Content-Length: 0\r\n",
                &format!(
                    "Contact: <sip:alice@{}>\r\nContent-Length: 0\r\n",
                    peer.local_addr()
                ),
            );
            peer.send(&ack).await;

            let bye = peer.recv("BYE").await;
            assert_eq!(uri(&bye), format!("sips:alice@{}", peer.local_addr()));
            peer.respond_with_headers(&bye, "200 OK", None, &[]).await;
        };

        let uas_side = async {
            let invite = invites.recv().await.expect("endpoint dropped");
            let contact = Contact::new(format!("<sips:bob@{tls}>").parse()?);
            let dialog = Dialog::new_server(endpoint.clone(), &invite, contact)?;
            assert_eq!(dialog.security, DialogSecurity::Sips);

            let acceptor = InviteAcceptor::new(dialog, invite);
            let response = acceptor.create_response(StatusCode::OK, None).await?;
            let (mut session, _) = acceptor.respond_success(response).await?;

            session.terminate().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(uas_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn udp_cancel_does_not_cancel_a_tls_invite() -> TestResult {
    udp_cancel_of_a_tls_invite(|_, attacker| {
        format!("SIP/2.0/UDP {attacker};branch=z9hG4bK-invite")
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_cancel_with_the_callers_via_does_not_cancel_a_tls_invite() -> TestResult {
    udp_cancel_of_a_tls_invite(|caller_via, _| caller_via.to_owned()).await
}

/// TLS INVITE that receives a UDP CANCEL with the Via `forged_via(caller's Via, attacker's address)` before the
/// caller's own CANCEL
async fn udp_cancel_of_a_tls_invite(forged_via: impl Fn(&str, SocketAddr) -> String) -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let Uas {
            endpoint,
            mut invites,
            udp,
            tls,
        } = Uas::new(&certificate).await?;
        let attacker = UdpSocket::bind("127.0.0.1:0").await?;
        let request_uri = format!("sip:bob@{tls};transport=tls");

        let peer_side = async {
            let mut peer = TlsPeer::connect(tls, &certificate).await;
            let via = format!("SIP/2.0/TLS {};branch=z9hG4bK-invite", peer.local_addr());
            let contact = format!("<sip:alice@{};transport=tls>", peer.local_addr());
            let invite = peer_invite(&request_uri, &via, &contact, "udp-cancel");
            peer.send(&invite).await;
            recv_response(&mut peer, "180").await;

            let forged_via = forged_via(&via, attacker.local_addr().unwrap());
            let forged = peer_invite_request(&invite, &invite, "CANCEL", &forged_via);
            attacker.send_to(forged.as_bytes(), udp).await.unwrap();
            let rejection = recv_udp_response(&attacker).await;
            assert!(rejection.starts_with("SIP/2.0 481 "), "{rejection}");

            peer.send(&peer_invite_request(&invite, &invite, "CANCEL", &via))
                .await;

            let mut responses = HashMap::new();
            for _ in 0..2 {
                let response = peer.recv_any().await;
                responses.insert(header(&response, "CSeq").to_owned(), response);
            }
            assert!(responses["1 CANCEL"].starts_with("SIP/2.0 200 "));
            assert!(responses["1 INVITE"].starts_with("SIP/2.0 487 "));

            let terminated = &responses["1 INVITE"];
            peer.send(&peer_invite_request(&invite, terminated, "ACK", &via))
                .await;
        };

        let uas_side = async {
            let invite = invites.recv().await.expect("endpoint dropped");
            let contact = Contact::new(format!("<sip:bob@{tls};transport=tls>").parse()?);
            let dialog = Dialog::new_server(endpoint.clone(), &invite, contact)?;

            let mut acceptor = InviteAcceptor::new(dialog, invite);
            let response = acceptor.create_response(StatusCode::RINGING, None).await?;
            acceptor.respond_provisional(response).await?;

            acceptor.cancelled().await;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(uas_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn dialog_security_follows_the_transport_and_scheme_of_the_invite() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let Uas {
            endpoint,
            mut invites,
            udp,
            tls,
        } = Uas::new(&certificate).await?;
        let udp_peer = UdpSocket::bind("127.0.0.1:0").await?;

        let mut peer = TlsPeer::connect(tls, &certificate).await;
        let peer_addr = peer.local_addr();
        let via = |branch: &str| format!("SIP/2.0/TLS {peer_addr};branch=z9hG4bK-{branch}");
        let sips_uri = format!("sips:bob@{tls}");

        peer.send(&peer_invite(
            &sips_uri,
            &via("1"),
            "<sip:alice@192.0.2.1>",
            "sips-with-sip-contact",
        ))
        .await;
        peer.send(&peer_invite(
            &sips_uri,
            &via("2"),
            "<sips:alice@192.0.2.1>",
            "sips",
        ))
        .await;
        peer.send(&peer_invite(
            &format!("sip:bob@{tls};transport=tls"),
            &via("3"),
            "<sip:alice@192.0.2.1>",
            "tls",
        ))
        .await;

        let udp_via = format!("SIP/2.0/UDP {};branch=z9hG4bK-4", udp_peer.local_addr()?);
        let udp_invite = peer_invite(
            &format!("sips:bob@{udp}"),
            &udp_via,
            "<sip:alice@192.0.2.1>",
            "udp",
        );
        udp_peer.send_to(udp_invite.as_bytes(), udp).await?;

        let mut received = HashMap::new();
        for _ in 0..4 {
            let invite = invites.recv().await.expect("endpoint dropped");
            received.insert(invite.base_headers.call_id.0.to_string(), invite);
        }

        let contact =
            || -> TestResult<Contact> { Ok(Contact::new(format!("<sips:bob@{tls}>").parse()?)) };

        let error = Dialog::new_server(
            endpoint.clone(),
            &received["sips-with-sip-contact"],
            contact()?,
        )
        .expect_err("SIP Contact in a SIPS dialog");
        assert!(
            error
                .to_string()
                .contains("non-SIPS Contact in secure dialog"),
            "{error}"
        );

        let dialog = Dialog::new_server(endpoint.clone(), &received["sips"], contact()?)?;
        assert_eq!(dialog.security, DialogSecurity::Sips);

        let dialog = Dialog::new_server(endpoint.clone(), &received["tls"], contact()?)?;
        assert_eq!(dialog.security, DialogSecurity::Tls);

        let dialog = Dialog::new_server(endpoint.clone(), &received["udp"], contact()?)?;
        assert_eq!(dialog.security, DialogSecurity::Insecure);

        TestResult::Ok(())
    })
    .await?
}
