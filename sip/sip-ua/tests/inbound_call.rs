//! Incoming calls whose media negotiation fails are terminated.

mod raw_peer;

use ezk_sip_ua::{AcceptCallError, InboundCall, dialog::DialogLayer, invite::InviteLayer};
use raw_peer::{Refused, RefusingMedia, SDP, TestResult, header, tag};
use sip_core::{Endpoint, IncomingRequest, Layer, MayTake};
use sip_types::{Method, header::typed::Contact, uri::NameAddr};
use std::{net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

#[tokio::test(flavor = "current_thread")]
async fn refused_sdp_answer_in_the_ack_terminates_the_call() -> TestResult {
    let error = accept_and_reject_the_bye(Some(SDP)).await?;
    assert!(
        matches!(error, AcceptCallError::Media(Refused)),
        "{error:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn ack_without_sdp_terminates_the_call() -> TestResult {
    let error = accept_and_reject_the_bye(None).await?;
    assert!(matches!(error, AcceptCallError::MissingSdp), "{error:?}");
    Ok(())
}

/// Accept an INVITE without SDP, whose 2xx offer is acknowledged with `ack_sdp`, and reject the BYE that follows.
/// Returns the error of the accept.
async fn accept_and_reject_the_bye(ack_sdp: Option<&str>) -> TestResult<AcceptCallError<Refused>> {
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
            let invite = format!(
                "INVITE sip:bob@{uas_addr} SIP/2.0\r\n\
                 Via: SIP/2.0/UDP {uac_addr};branch=z9hG4bK-invite\r\n\
                 Max-Forwards: 70\r\n\
                 From: <sip:alice@example.org>;tag=alice\r\n\
                 To: <sip:bob@example.org>\r\n\
                 Call-ID: refused-answer\r\n\
                 CSeq: 1 INVITE\r\n\
                 Contact: <sip:alice@{uac_addr}>\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            uac.send_to(invite.as_bytes(), uas_addr).await.unwrap();

            let ok = recv_until(&uac, "SIP/2.0 200 ").await;
            assert_eq!(header(&ok, "Content-Type"), "application/sdp");
            let to = header(&ok, "To").to_owned();

            let mut ack = format!(
                "ACK sip:bob@{uas_addr} SIP/2.0\r\n\
                 Via: SIP/2.0/UDP {uac_addr};branch=z9hG4bK-ack\r\n\
                 Max-Forwards: 70\r\n\
                 From: <sip:alice@example.org>;tag=alice\r\n\
                 To: {to}\r\n\
                 Call-ID: refused-answer\r\n\
                 CSeq: 1 ACK\r\n"
            );
            if ack_sdp.is_some() {
                ack.push_str("Content-Type: application/sdp\r\n");
            }
            let body = ack_sdp.unwrap_or_default();
            ack.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
            uac.send_to(ack.as_bytes(), uas_addr).await.unwrap();

            let bye = recv_until(&uac, "BYE ").await;
            assert_eq!(header(&bye, "Call-ID"), "refused-answer");
            assert_eq!(tag(header(&bye, "To")), Some("alice"));
            assert_eq!(tag(header(&bye, "From")), tag(&to));

            // A failing BYE does not replace the error of the accept
            respond(&uac, uas_addr, &bye, "401 Unauthorized").await;
        };

        let uas_side = async {
            let invite = invites.recv().await.expect("endpoint dropped");
            let contact = Contact::new(NameAddr::uri(format!("sip:bob@{uas_addr}").parse()?));
            let result = InboundCall::from_invite(uas.clone(), invite, contact)
                .map_err(|error| error.1)?
                .with_media(RefusingMedia { offer: true })
                .accept()
                .await;

            match result {
                Ok(_) => Err("the call was accepted".into()),
                Err(error) => TestResult::Ok(error),
            }
        };

        let ((), result) = tokio::join!(uac_side, uas_side);
        result
    })
    .await?
}

/// Receive messages until one starts with `prefix`
async fn recv_until(socket: &UdpSocket, prefix: &str) -> String {
    loop {
        let mut buffer = [0; 8192];
        let (length, _) = socket.recv_from(&mut buffer).await.unwrap();
        let message = String::from_utf8(buffer[..length].to_vec()).unwrap();

        if message.starts_with(prefix) {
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

/// Hands initial INVITEs to the test instead of the invite layer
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
