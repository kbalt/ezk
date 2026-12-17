//! Scripted UAS on a raw UDP socket and the UAC side of the calls it answers.
#![allow(dead_code)]

use ezk_sip_ua::{
    MediaBackend, OutboundCall,
    dialog::DialogLayer,
    invite::{InviteLayer, initiator::InviteInitiator},
};
use sdp_types::SessionDescription;
use sip_auth::NoopAuthenticator;
use sip_core::{Endpoint, IncomingRequest, Layer, MayTake};
use sip_types::{Method, header::typed::Contact};
use std::{convert::Infallible, fmt, net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

pub(crate) mod tls;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(crate) const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";

/// Endpoint of the UAC and its Contact
pub(crate) async fn endpoint() -> TestResult<(Endpoint, Contact)> {
    let mut builder = Endpoint::builder();
    let transport = builder.bind_udp("127.0.0.1:0".parse()?).await?;
    builder.add_layer(DialogLayer::default());
    builder.add_layer(InviteLayer::default());

    let contact = Contact::new(format!("<sip:alice@{}>", transport.bound()).parse()?);

    Ok((builder.build(), contact))
}

/// Send an INVITE without body to `target`
pub(crate) async fn send_invite(target: &str) -> TestResult<InviteInitiator> {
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

pub(crate) async fn make_call(target: &str) -> TestResult<OutboundCall<EchoMedia>> {
    make_call_with_media(target, EchoMedia).await
}

pub(crate) async fn make_call_with_media<M>(target: &str, media: M) -> TestResult<OutboundCall<M>>
where
    M: MediaBackend,
    M::Error: Send + Sync + 'static,
{
    let (endpoint, contact) = endpoint().await?;

    Ok(OutboundCall::make(
        endpoint,
        NoopAuthenticator,
        "<sip:alice@example.org>".parse()?,
        contact,
        target.parse()?,
        media,
    )
    .await?)
}

/// Scripted UAS on a raw UDP socket
pub(crate) struct Peer {
    socket: UdpSocket,
    client: Option<SocketAddr>,
    invite: Option<String>,
}

impl Peer {
    pub(crate) async fn new() -> Self {
        Self {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            client: None,
            invite: None,
        }
    }

    pub(crate) fn uri(&self) -> String {
        format!("sip:bob@{}", self.socket.local_addr().unwrap())
    }

    /// Receive the next request, skipping retransmissions of the INVITE
    pub(crate) async fn recv_any(&mut self) -> String {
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

    /// Receive the next request within `duration`, skipping retransmissions of the INVITE
    pub(crate) async fn try_recv_any(&mut self, duration: Duration) -> Option<String> {
        timeout(duration, self.recv_any()).await.ok()
    }

    pub(crate) async fn recv(&mut self, method: &str) -> String {
        let request = self.recv_any().await;
        assert!(request.starts_with(&format!("{method} ")), "{request}");
        request
    }

    /// Respond to `request`, a `to_tag` adds the tag and the Contact of this peer
    pub(crate) async fn respond(
        &self,
        request: &str,
        status: &str,
        to_tag: Option<&str>,
        sdp: Option<&str>,
    ) {
        let contact = format!("<{}>", self.uri());
        let contact = [("Contact", contact.as_str())];
        let headers = if to_tag.is_some() { &contact[..] } else { &[] };

        self.respond_with_headers(request, status, to_tag, sdp, headers)
            .await;
    }

    /// Respond to `request` with the additional `headers`, a `to_tag` adds the tag
    pub(crate) async fn respond_with_headers(
        &self,
        request: &str,
        status: &str,
        to_tag: Option<&str>,
        sdp: Option<&str>,
        headers: &[(&str, &str)],
    ) {
        let response = response(request, status, to_tag, sdp, headers);

        self.socket
            .send_to(response.as_bytes(), self.client.unwrap())
            .await
            .unwrap();
    }

    /// Send a BYE inside the dialog of `invite`, answered with the To tag `to_tag`
    pub(crate) async fn send_bye(&self, invite: &str, to_tag: &str) {
        let contact = header(invite, "Contact");
        let target = contact.trim_start_matches('<').split('>').next().unwrap();
        let bye = format!(
            "BYE {target} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {};branch=z9hG4bK-peer-bye\r\n\
             Max-Forwards: 70\r\n\
             From: {};tag={to_tag}\r\n\
             To: {}\r\n\
             Call-ID: {}\r\n\
             CSeq: 1 BYE\r\n\
             Content-Length: 0\r\n\r\n",
            self.socket.local_addr().unwrap(),
            header(invite, "To"),
            header(invite, "From"),
            header(invite, "Call-ID"),
        );

        self.socket
            .send_to(bye.as_bytes(), self.client.unwrap())
            .await
            .unwrap();
    }

    pub(crate) fn assert_ack(&self, ack: &str, invite: &str, to_tag: &str) {
        assert!(ack.starts_with("ACK "), "{ack}");
        assert_eq!(uri(ack), self.uri());
        assert_ne!(branch(ack), branch(invite));
        assert_eq!(cseq(ack, "ACK"), cseq(invite, "INVITE"));
        assert_eq!(header(ack, "Call-ID"), header(invite, "Call-ID"));
        assert_eq!(tag(header(ack, "To")), Some(to_tag));
    }

    pub(crate) fn assert_bye(&self, bye: &str, invite: &str, to_tag: &str) {
        assert_eq!(uri(bye), self.uri());
        assert_eq!(cseq(bye, "BYE"), cseq(invite, "INVITE") + 1);
        assert_eq!(header(bye, "Call-ID"), header(invite, "Call-ID"));
        assert_eq!(tag(header(bye, "To")), Some(to_tag));
    }
}

/// Response to `request` with the additional `headers`, a `to_tag` adds the tag
pub(crate) fn response(
    request: &str,
    status: &str,
    to_tag: Option<&str>,
    sdp: Option<&str>,
    headers: &[(&str, &str)],
) -> String {
    let mut response = format!("SIP/2.0 {status}\r\n");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        response.push_str(&format!("{name}: {}\r\n", header(request, name)));
    }
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }

    if let Some(to_tag) = to_tag {
        response.push_str(&format!("To: {};tag={to_tag}\r\n", header(request, "To")));
    } else {
        response.push_str(&format!("To: {}\r\n", header(request, "To")));
    }

    let body = sdp.unwrap_or_default();
    if sdp.is_some() {
        response.push_str("Content-Type: application/sdp\r\n");
    }
    response.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    response
}

/// INVITE without body from the peer at `via` to `request_uri`
pub(crate) fn peer_invite(request_uri: &str, via: &str, contact: &str, call_id: &str) -> String {
    format!(
        "INVITE {request_uri} SIP/2.0\r\n\
         Via: {via}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.org>;tag=alice\r\n\
         To: <sip:bob@example.org>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: {contact}\r\n\
         Content-Length: 0\r\n\r\n"
    )
}

/// `method` request of the peer sent from `via` with the CSeq number of `invite`, `response` to the INVITE
/// provides the To header
pub(crate) fn peer_invite_request(invite: &str, response: &str, method: &str, via: &str) -> String {
    format!(
        "{method} {} SIP/2.0\r\n\
         Via: {via}\r\n\
         Max-Forwards: 70\r\n\
         From: {}\r\n\
         To: {}\r\n\
         Call-ID: {}\r\n\
         CSeq: 1 {method}\r\n\
         Content-Length: 0\r\n\r\n",
        uri(invite),
        header(invite, "From"),
        header(response, "To"),
        header(invite, "Call-ID"),
    )
}

/// Receive the next message on `socket`
pub(crate) async fn recv_udp(socket: &UdpSocket) -> String {
    let mut buffer = [0; 8192];
    let (length, _) = socket.recv_from(&mut buffer).await.unwrap();
    String::from_utf8(buffer[..length].to_vec()).unwrap()
}

/// Values of all `name` rows of a message
pub(crate) fn headers<'a>(message: &'a str, name: &str) -> Vec<&'a str> {
    message
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .collect()
}

pub(crate) fn header<'a>(message: &'a str, name: &str) -> &'a str {
    headers(message, name)
        .first()
        .unwrap_or_else(|| panic!("missing {name} header in {message}"))
}

pub(crate) fn uri(request: &str) -> &str {
    request.split_whitespace().nth(1).unwrap()
}

pub(crate) fn branch(request: &str) -> &str {
    header(request, "Via")
        .split(';')
        .find_map(|parameter| parameter.strip_prefix("branch="))
        .expect("Via must contain branch")
}

pub(crate) fn tag(value: &str) -> Option<&str> {
    value
        .split(';')
        .find_map(|parameter| parameter.trim().strip_prefix("tag="))
}

pub(crate) fn cseq(request: &str, method: &str) -> u32 {
    let (number, actual_method) = header(request, "CSeq").split_once(' ').unwrap();
    assert_eq!(actual_method, method);
    number.parse().unwrap()
}

pub(crate) struct EchoMedia;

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

/// Media backend which refuses every SDP it receives, it sends an offer if `offer` is set
pub(crate) struct RefusingMedia {
    pub(crate) offer: bool,
}

#[derive(Debug)]
pub(crate) struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("refused")
    }
}

impl std::error::Error for Refused {}

impl MediaBackend for RefusingMedia {
    type Error = Refused;
    type Event = Infallible;

    fn has_media(&self) -> bool {
        self.offer
    }

    async fn create_sdp_offer(&mut self) -> Result<SessionDescription, Self::Error> {
        Ok(SessionDescription::parse(&SDP.into()).unwrap())
    }

    async fn receive_sdp_answer(&mut self, _: SessionDescription) -> Result<(), Self::Error> {
        Err(Refused)
    }

    async fn receive_sdp_offer(
        &mut self,
        _: SessionDescription,
    ) -> Result<SessionDescription, Self::Error> {
        Err(Refused)
    }

    async fn run(&mut self) -> Result<Self::Event, Self::Error> {
        std::future::pending().await
    }
}

/// Hands initial INVITEs to the test instead of the invite layer
pub(crate) struct CaptureInvites(pub(crate) mpsc::UnboundedSender<IncomingRequest>);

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
