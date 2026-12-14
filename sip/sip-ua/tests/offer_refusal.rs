//! Responses to SDP offers the media backend fails to accept.

mod raw_peer;

use ezk_sip_ua::{
    AcceptCallError, CallError, CallEvent, InboundCall, MediaBackend, dialog::DialogLayer,
    invite::InviteLayer,
};
use raw_peer::{CaptureInvites, SDP, TestResult, header, headers};
use sdp_types::SessionDescription;
use sip_core::{Endpoint, IncomingRequest};
use sip_types::{
    header::typed::{Contact, WarnCode},
    uri::NameAddr,
};
use std::{convert::Infallible, fmt, future::Future, net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};

#[tokio::test(flavor = "current_thread")]
async fn refused_offer_in_the_invite_is_answered_with_488_and_a_warning() -> TestResult {
    let refusal = Some(WarnCode::INCOMPATIBLE_TRANSPORT_PROTOCOL);
    let (response, uas_addr, error) =
        reject_invite_offer(OfferRefusingMedia { refusal }, SDP).await?;

    assert!(response.starts_with("SIP/2.0 488 "), "{response}");
    assert_eq!(
        headers(&response, "Warning"),
        [format!(
            "302 {uas_addr} \"Incompatible transport protocol\""
        )]
    );
    assert!(
        matches!(error, AcceptCallError::Media(Refusal(code)) if code == refusal),
        "{error:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn failed_offer_in_the_invite_is_answered_with_500() -> TestResult {
    let (response, _, error) =
        reject_invite_offer(OfferRefusingMedia { refusal: None }, SDP).await?;

    assert!(response.starts_with("SIP/2.0 500 "), "{response}");
    assert!(headers(&response, "Warning").is_empty(), "{response}");
    assert!(
        matches!(error, AcceptCallError::Media(Refusal(None))),
        "{error:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn refused_offer_in_a_reinvite_is_answered_with_488_and_a_warning() -> TestResult {
    let refusal = Some(WarnCode::MEDIA_TYPE_NOT_AVAILABLE);
    let (response, uas_addr) = reject_reinvite_offer(refusal).await?;

    assert!(response.starts_with("SIP/2.0 488 "), "{response}");
    assert_eq!(
        headers(&response, "Warning"),
        [format!("304 {uas_addr} \"Media type not available\"")]
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn failed_offer_in_a_reinvite_is_answered_with_500() -> TestResult {
    let (response, _) = reject_reinvite_offer(None).await?;

    assert!(response.starts_with("SIP/2.0 500 "), "{response}");
    assert!(headers(&response, "Warning").is_empty(), "{response}");
    Ok(())
}

#[cfg(feature = "rtc")]
mod rtc_backend {
    use super::*;
    use ezk_sip_ua::{RtcMediaBackend, RtcMediaBackendError};
    use rtc::sdp::{
        Codec, Codecs, Direction, MediaType, SdpError, SdpSession, SdpSessionConfig,
        TransportCreateError,
    };
    use std::io;

    const SDES_WITHOUT_CRYPTO: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/SAVP 0\r\n";

    fn backend() -> RtcMediaBackend {
        let mut sdp_session =
            SdpSession::new("127.0.0.1".parse().unwrap(), SdpSessionConfig::default());
        sdp_session
            .add_local_media(
                Codecs::new(MediaType::Audio).with_codec(Codec::PCMU),
                Direction::SendRecv,
            )
            .unwrap();

        RtcMediaBackend::new(sdp_session)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn offers_without_a_usable_transport_are_refused() -> TestResult {
        let session = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n";
        let connection = "c=IN IP4 127.0.0.1\r\n";
        let cases = [
            (
                format!("{connection}m=audio 4000 RTP/SAVP 0\r\n"),
                WarnCode::ATTRIBUTE_NOT_UNDERSTOOD,
            ),
            (
                format!("{connection}m=audio 4000 UDP/TLS/RTP/SAVP 0\r\n"),
                WarnCode::ATTRIBUTE_NOT_UNDERSTOOD,
            ),
            (
                format!("{connection}m=audio 4000 UDP/TLS/RTP/SAVP 0\r\na=setup:active\r\n"),
                WarnCode::ATTRIBUTE_NOT_UNDERSTOOD,
            ),
            (
                "m=audio 4000 RTP/AVP 0\r\n".to_owned(),
                WarnCode::SESSION_DESCRIPTION_PARAMETER_NOT_UNDERSTOOD,
            ),
            (
                "c=IN IP4 media.example.org\r\nm=audio 4000 RTP/AVP 0\r\n".to_owned(),
                WarnCode::INCOMPATIBLE_NETWORK_ADDRESS_FORMATS,
            ),
            (
                format!("{connection}m=audio 4000 TCP/RTP/AVP 0\r\n"),
                WarnCode::INCOMPATIBLE_TRANSPORT_PROTOCOL,
            ),
        ];

        for (media, code) in cases {
            let offer = SessionDescription::parse(&format!("{session}{media}").into())?;
            let Err(error) = backend().receive_sdp_offer(offer).await else {
                panic!("offer was accepted: {media}");
            };

            assert_eq!(
                RtcMediaBackend::offer_refusal(&error),
                Some(code),
                "{media}: {error:?}"
            );
        }

        let offer = SessionDescription::parse(
            &format!("{session}{connection}m=audio 4000 RTP/AVP 0\r\n").into(),
        )?;
        backend().receive_sdp_offer(offer).await?;
        Ok(())
    }

    #[test]
    fn errors_unrelated_to_the_offer_are_no_refusal() {
        let errors = [
            RtcMediaBackendError::Io(io::Error::other("socket")),
            RtcMediaBackendError::Sdp(SdpError::AnswerHasNoValidCodecs),
        ];

        for error in errors {
            assert_eq!(RtcMediaBackend::offer_refusal(&error), None, "{error:?}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invite_offer_without_crypto_is_answered_with_488_and_a_warning() -> TestResult {
        let (response, uas_addr, error) =
            reject_invite_offer(backend(), SDES_WITHOUT_CRYPTO).await?;

        assert!(response.starts_with("SIP/2.0 488 "), "{response}");
        assert_eq!(
            headers(&response, "Warning"),
            [format!("306 {uas_addr} \"Attribute not understood\"")]
        );
        assert!(
            matches!(
                error,
                AcceptCallError::Media(RtcMediaBackendError::Sdp(SdpError::CreateTransport(
                    TransportCreateError::FailedSdesSrtp(_)
                )))
            ),
            "{error:?}"
        );
        Ok(())
    }
}

/// Media backend refusing every offer it receives with the Warning code `refusal`
struct OfferRefusingMedia {
    refusal: Option<WarnCode>,
}

#[derive(Debug)]
struct Refusal(Option<WarnCode>);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused with {:?}", self.0)
    }
}

impl std::error::Error for Refusal {}

impl MediaBackend for OfferRefusingMedia {
    type Error = Refusal;
    type Event = Infallible;

    fn has_media(&self) -> bool {
        true
    }

    async fn create_sdp_offer(&mut self) -> Result<SessionDescription, Self::Error> {
        Ok(SessionDescription::parse(&SDP.into()).unwrap())
    }

    async fn receive_sdp_answer(&mut self, _: SessionDescription) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn receive_sdp_offer(
        &mut self,
        _: SessionDescription,
    ) -> Result<SessionDescription, Self::Error> {
        Err(Refusal(self.refusal))
    }

    fn offer_refusal(error: &Self::Error) -> Option<WarnCode> {
        error.0
    }

    async fn run(&mut self) -> Result<Self::Event, Self::Error> {
        std::future::pending().await
    }
}

/// UAS endpoint handing initial INVITEs to the test
struct Uas {
    endpoint: Endpoint,
    addr: SocketAddr,
    invites: mpsc::UnboundedReceiver<IncomingRequest>,
}

impl Uas {
    async fn new() -> TestResult<Self> {
        let (sender, invites) = mpsc::unbounded_channel();
        let mut builder = Endpoint::builder();
        builder.add_layer(CaptureInvites(sender));
        builder.add_layer(DialogLayer::default());
        builder.add_layer(InviteLayer::default());
        let addr = builder.bind_udp("127.0.0.1:0".parse()?).await?.bound();

        Ok(Self {
            endpoint: builder.build(),
            addr,
            invites,
        })
    }

    /// Wait for the next INVITE and create an incoming call from it
    async fn incoming_call<M: MediaBackend>(&mut self, media: M) -> TestResult<InboundCall<M>> {
        let invite = self.invites.recv().await.expect("endpoint dropped");
        let contact = Contact::new(NameAddr::uri(format!("sip:bob@{}", self.addr).parse()?));

        Ok(
            InboundCall::from_invite(self.endpoint.clone(), invite, contact)
                .map_err(|error| error.1)?
                .with_media(media),
        )
    }
}

/// Raw UAC on a UDP socket calling `uas`
struct Uac {
    socket: UdpSocket,
    uas: SocketAddr,
}

impl Uac {
    async fn new(uas: SocketAddr) -> TestResult<Self> {
        Ok(Self {
            socket: UdpSocket::bind("127.0.0.1:0").await?,
            uas,
        })
    }

    async fn send(&self, method: &str, branch: &str, to: &str, cseq: u32, sdp: Option<&str>) {
        let uac = self.socket.local_addr().unwrap();
        let uas = self.uas;
        let mut request = format!(
            "{method} sip:bob@{uas} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {uac};branch=z9hG4bK-{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@example.org>;tag=alice\r\n\
             To: {to}\r\n\
             Call-ID: offer-refusal\r\n\
             CSeq: {cseq} {method}\r\n\
             Contact: <sip:alice@{uac}>\r\n"
        );
        if sdp.is_some() {
            request.push_str("Content-Type: application/sdp\r\n");
        }
        let body = sdp.unwrap_or_default();
        request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));

        self.socket
            .send_to(request.as_bytes(), self.uas)
            .await
            .unwrap();
    }

    /// Receive messages until one matches `matches`
    async fn recv_until(&self, matches: impl Fn(&str) -> bool) -> String {
        loop {
            let mut buffer = [0; 8192];
            let (length, _) = self.socket.recv_from(&mut buffer).await.unwrap();
            let message = String::from_utf8(buffer[..length].to_vec()).unwrap();

            if matches(&message) {
                return message;
            }
        }
    }

    /// Receive the final response to the INVITE with `cseq`
    async fn recv_final(&self, cseq: u32) -> String {
        self.recv_until(|message| {
            message.starts_with("SIP/2.0 ")
                && !message.starts_with("SIP/2.0 1")
                && header(message, "CSeq") == format!("{cseq} INVITE")
        })
        .await
    }

    async fn respond(&self, request: &str, status: &str) {
        let mut response = format!("SIP/2.0 {status}\r\n");
        for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
            response.push_str(&format!("{name}: {}\r\n", header(request, name)));
        }
        response.push_str("Content-Length: 0\r\n\r\n");

        self.socket
            .send_to(response.as_bytes(), self.uas)
            .await
            .unwrap();
    }
}

/// Send an INVITE with `sdp` to an incoming call using `media`, and ACK its failure response.
/// Returns the failure response, the UAS address and the error of the accept.
async fn reject_invite_offer<M>(
    media: M,
    sdp: &str,
) -> TestResult<(String, SocketAddr, AcceptCallError<M::Error>)>
where
    M: MediaBackend,
{
    within_10s(async {
        let mut uas = Uas::new().await?;
        let uac = Uac::new(uas.addr).await?;

        let uac_side = async {
            uac.send("INVITE", "1", "<sip:bob@example.org>", 1, Some(sdp))
                .await;
            let response = uac.recv_final(1).await;
            uac.send("ACK", "1", header(&response, "To"), 1, None).await;
            response
        };

        let uas_side = async {
            let call = uas.incoming_call(media).await?;
            match call.accept().await {
                Ok(_) => Err("the call was accepted".into()),
                Err(error) => TestResult::Ok(error),
            }
        };

        let (response, error) = tokio::join!(uac_side, uas_side);
        Ok((response, uas.addr, error?))
    })
    .await
}

/// Establish a call with an offer in the 2xx, then send a re-INVITE with an offer that is refused with
/// `refusal`, and end the call.
/// Returns the failure response to the re-INVITE and the UAS address.
async fn reject_reinvite_offer(refusal: Option<WarnCode>) -> TestResult<(String, SocketAddr)> {
    within_10s(async {
        let mut uas = Uas::new().await?;
        let uac = Uac::new(uas.addr).await?;

        let uac_side = async {
            uac.send("INVITE", "1", "<sip:bob@example.org>", 1, None)
                .await;
            let ok = uac.recv_final(1).await;
            assert!(ok.starts_with("SIP/2.0 200 "), "{ok}");
            let to = header(&ok, "To").to_owned();
            uac.send("ACK", "2", &to, 1, Some(SDP)).await;

            uac.send("INVITE", "3", &to, 2, Some(SDP)).await;
            let response = uac.recv_final(2).await;
            uac.send("ACK", "3", &to, 2, None).await;

            let bye = uac.recv_until(|message| message.starts_with("BYE ")).await;
            uac.respond(&bye, "200 OK").await;
            response
        };

        let uas_side = async {
            let mut call = uas
                .incoming_call(OfferRefusingMedia { refusal })
                .await?
                .accept()
                .await?;

            let CallEvent::Internal(event) = call.run().await? else {
                panic!("expected the re-INVITE");
            };
            let result = call.handle_internal_event(event).await;
            assert!(
                matches!(result, Err(CallError::Media(Refusal(code))) if code == refusal),
                "{:?}",
                result.err()
            );

            call.terminate().await?;
            TestResult::Ok(())
        };

        let (response, result) = tokio::join!(uac_side, uas_side);
        result?;
        Ok((response, uas.addr))
    })
    .await
}

async fn within_10s<T>(future: impl Future<Output = TestResult<T>>) -> TestResult<T> {
    timeout(Duration::from_secs(10), future).await?
}
