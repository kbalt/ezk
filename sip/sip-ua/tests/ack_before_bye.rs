//! Sessions the UAC does not continue are acknowledged before they are terminated.

use ezk_sip_ua::{
    MakeCallCompletionError, MediaBackend, OutboundCall, dialog::DialogLayer, invite::InviteLayer,
};
use sdp_types::SessionDescription;
use sip_auth::NoopAuthenticator;
use sip_core::Endpoint;
use sip_types::header::typed::Contact;
use std::{convert::Infallible, net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";

#[tokio::test(flavor = "current_thread")]
async fn terminate_acknowledges_the_session_before_the_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "200 OK", Some("a"), Some(SDP)).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "a");
            assert_eq!(header(&ack, "Content-Length"), "0");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, "a");
            peer.respond(&bye, "200 OK", None, None).await;
        };

        let local_side = async {
            let mut call = make_call(&target).await?;
            call.wait_for_completion().await?.terminate().await?;
            TestResult::Ok(())
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn success_without_sdp_is_acknowledged_before_the_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "200 OK", Some("a"), None).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "a");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, "a");
            peer.respond(&bye, "200 OK", None, None).await;
        };

        let local_side = async {
            let mut call = make_call(&target).await?;
            let result = call.wait_for_completion().await?.finish().await;
            assert!(
                matches!(result, Err(MakeCallCompletionError::MissingSdpInResponse)),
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
async fn forked_success_after_the_call_is_acknowledged_before_the_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "200 OK", Some("a"), Some(SDP)).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "a");

            peer.respond(&invite, "200 OK", Some("b"), Some(SDP)).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "b");
            assert_eq!(header(&ack, "Content-Length"), "0");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, "b");
            peer.respond(&bye, "200 OK", None, None).await;

            peer.respond(&invite, "200 OK", Some("b"), Some(SDP)).await;
            assert_eq!(peer.recv("ACK").await, ack);
        };

        let local_side = async {
            let mut call = make_call(&target).await?;
            TestResult::Ok(call.wait_for_completion().await?.finish().await?)
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result?;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn success_crossing_the_cancel_of_the_call_is_acknowledged_before_the_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "180 Ringing", Some("a"), None).await;

            let cancel = peer.recv("CANCEL").await;
            peer.respond(&cancel, "200 OK", None, None).await;
            peer.respond(&invite, "200 OK", Some("b"), None).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "b");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, "b");
            peer.respond(&bye, "200 OK", None, None).await;
        };

        let local_side = async {
            let call = make_call(&target).await?;
            call.cancel().await?;
            TestResult::Ok(())
        };

        // cancel() only returns once the INVITE transaction timed out, long after the exchange
        tokio::select! {
            result = local_side => panic!("cancel returned before the exchange was done: {result:?}"),
            () = peer_side => Ok(()),
        }
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn success_crossing_the_cancel_of_an_early_dialog_is_acknowledged_before_the_bye()
-> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "180 Ringing", Some("a"), None).await;
            peer.respond(&invite, "200 OK", Some("b"), Some(SDP)).await;

            let mut requests = [peer.recv_any().await, peer.recv_any().await];
            requests.sort();
            let [ack, cancel] = requests;
            peer.assert_ack(&ack, &invite, "b");
            assert!(cancel.starts_with("CANCEL "), "{cancel}");

            peer.respond(&cancel, "200 OK", None, None).await;
            peer.respond(&invite, "200 OK", Some("a"), Some(SDP)).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "a");
            assert_eq!(header(&ack, "Content-Length"), "0");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, "a");
            peer.respond(&bye, "200 OK", None, None).await;
        };

        let local_side = async {
            let mut call = make_call(&target).await?;
            TestResult::Ok(call.wait_for_completion().await?.finish().await?)
        };

        let (result, ()) = tokio::join!(local_side, peer_side);
        result?;
        Ok(())
    })
    .await?
}

async fn make_call(target: &str) -> TestResult<OutboundCall<EchoMedia>> {
    let mut builder = Endpoint::builder();
    let transport = builder.bind_udp("127.0.0.1:0".parse()?).await?;
    builder.add_layer(DialogLayer::default());
    builder.add_layer(InviteLayer::default());
    let endpoint = builder.build();

    let contact = Contact::new(format!("<sip:alice@{}>", transport.bound()).parse()?);

    Ok(OutboundCall::make(
        endpoint,
        NoopAuthenticator,
        "<sip:alice@example.org>".parse()?,
        contact,
        target.parse()?,
        EchoMedia,
    )
    .await?)
}

/// Scripted UAS on a raw UDP socket
struct Peer {
    socket: UdpSocket,
    client: Option<SocketAddr>,
    invite: Option<String>,
}

impl Peer {
    async fn new() -> Self {
        Self {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            client: None,
            invite: None,
        }
    }

    fn uri(&self) -> String {
        format!("sip:bob@{}", self.socket.local_addr().unwrap())
    }

    /// Receive the next request, skipping retransmissions of the INVITE
    async fn recv_any(&mut self) -> String {
        loop {
            let mut buffer = [0; 8192];
            let (length, source) = self.socket.recv_from(&mut buffer).await.unwrap();
            let request = String::from_utf8(buffer[..length].to_vec()).unwrap();

            if self.invite.as_ref() == Some(&request) {
                continue;
            }

            if request.starts_with("INVITE ") {
                self.invite = Some(request.clone());
            }

            self.client = Some(source);
            return request;
        }
    }

    async fn recv(&mut self, method: &str) -> String {
        let request = self.recv_any().await;
        assert!(request.starts_with(&format!("{method} ")), "{request}");
        request
    }

    /// Respond to `request`, a `to_tag` adds the tag and the Contact of this peer
    async fn respond(&self, request: &str, status: &str, to_tag: Option<&str>, sdp: Option<&str>) {
        let mut response = format!("SIP/2.0 {status}\r\n");
        for name in ["Via", "From", "Call-ID", "CSeq"] {
            response.push_str(&format!("{name}: {}\r\n", header(request, name)));
        }

        if let Some(to_tag) = to_tag {
            response.push_str(&format!("To: {};tag={to_tag}\r\n", header(request, "To")));
            response.push_str(&format!("Contact: <{}>\r\n", self.uri()));
        } else {
            response.push_str(&format!("To: {}\r\n", header(request, "To")));
        }

        let body = sdp.unwrap_or_default();
        if sdp.is_some() {
            response.push_str("Content-Type: application/sdp\r\n");
        }
        response.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));

        self.socket
            .send_to(response.as_bytes(), self.client.unwrap())
            .await
            .unwrap();
    }

    fn assert_ack(&self, ack: &str, invite: &str, to_tag: &str) {
        assert!(ack.starts_with("ACK "), "{ack}");
        assert_eq!(uri(ack), self.uri());
        assert_ne!(branch(ack), branch(invite));
        assert_eq!(cseq(ack, "ACK"), cseq(invite, "INVITE"));
        assert_eq!(header(ack, "Call-ID"), header(invite, "Call-ID"));
        assert_eq!(tag(header(ack, "To")), Some(to_tag));
    }

    fn assert_bye(&self, bye: &str, invite: &str, to_tag: &str) {
        assert_eq!(uri(bye), self.uri());
        assert_eq!(cseq(bye, "BYE"), cseq(invite, "INVITE") + 1);
        assert_eq!(header(bye, "Call-ID"), header(invite, "Call-ID"));
        assert_eq!(tag(header(bye, "To")), Some(to_tag));
    }
}

fn header<'a>(message: &'a str, name: &str) -> &'a str {
    message
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .unwrap_or_else(|| panic!("missing {name} header in {message}"))
}

fn uri(request: &str) -> &str {
    request.split_whitespace().nth(1).unwrap()
}

fn branch(request: &str) -> &str {
    header(request, "Via")
        .split(';')
        .find_map(|parameter| parameter.strip_prefix("branch="))
        .expect("Via must contain branch")
}

fn tag(value: &str) -> Option<&str> {
    value
        .split(';')
        .find_map(|parameter| parameter.trim().strip_prefix("tag="))
}

fn cseq(request: &str, method: &str) -> u32 {
    let (number, actual_method) = header(request, "CSeq").split_once(' ').unwrap();
    assert_eq!(actual_method, method);
    number.parse().unwrap()
}

struct EchoMedia;

impl MediaBackend for EchoMedia {
    type Error = Infallible;
    type Event = Infallible;

    fn has_media(&self) -> bool {
        false
    }

    async fn create_sdp_offer(&mut self) -> Result<SessionDescription, Self::Error> {
        unreachable!("no offer is created")
    }

    async fn receive_sdp_answer(&mut self, _: SessionDescription) -> Result<(), Self::Error> {
        unreachable!("no offer is created")
    }

    async fn receive_sdp_offer(
        &mut self,
        offer: SessionDescription,
    ) -> Result<SessionDescription, Self::Error> {
        Ok(offer)
    }

    async fn run(&mut self) -> Result<Self::Event, Self::Error> {
        std::future::pending().await
    }
}
