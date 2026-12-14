//! Sessions the UAC does not continue are acknowledged before they are terminated.

mod raw_peer;

use ezk_sip_ua::MakeCallCompletionError;
use raw_peer::{
    Peer, Refused, RefusingMedia, SDP, TestResult, header, make_call, make_call_with_media,
};
use sdp_types::SessionDescription;
use std::time::Duration;
use tokio::time::timeout;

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

            peer.respond(&invite, "200 OK", Some("a"), Some(SDP)).await;
            assert_eq!(peer.recv("ACK").await, ack);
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
            // A failing BYE does not replace the error
            peer.respond(&bye, "401 Unauthorized", None, None).await;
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
async fn success_of_an_abandoned_early_dialog_is_acknowledged_before_the_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "180 Ringing", Some("a"), None).await;
            peer.respond(&invite, "200 OK", Some("b"), Some(SDP)).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "b");

            peer.respond(&invite, "200 OK", Some("a"), Some(SDP)).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "a");
            assert_eq!(header(&ack, "Content-Length"), "0");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, "a");
            peer.respond(&bye, "200 OK", None, None).await;

            assert_eq!(peer.try_recv_any(Duration::from_millis(300)).await, None);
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
async fn refused_sdp_answer_is_acknowledged_before_the_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            assert_eq!(header(&invite, "Content-Type"), "application/sdp");
            peer.respond(&invite, "200 OK", Some("a"), Some(SDP)).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "a");
            assert_eq!(header(&ack, "Content-Length"), "0");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, "a");
            // A failing BYE does not replace the media error
            peer.respond(&bye, "401 Unauthorized", None, None).await;

            peer.respond(&invite, "200 OK", Some("a"), Some(SDP)).await;
            assert_eq!(peer.recv("ACK").await, ack);

            peer.respond(&invite, "200 OK", Some("b"), Some(SDP)).await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "b");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, "b");
            peer.respond(&bye, "200 OK", None, None).await;
        };

        let local_side = async {
            let mut call = make_call_with_media(&target, RefusingMedia { offer: true }).await?;
            let result = call.wait_for_completion().await?.finish().await;
            assert!(
                matches!(result, Err(MakeCallCompletionError::Media(Refused))),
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
async fn refused_sdp_offer_is_answered_with_rejected_media_before_the_bye() -> TestResult {
    const OFFER: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
        m=audio 4000 RTP/AVP 0 8\r\na=mid:a0\r\n\
        m=video 4002 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";

    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            assert_eq!(header(&invite, "Content-Length"), "0");
            peer.respond(&invite, "200 OK", Some("a"), Some(OFFER))
                .await;

            let ack = peer.recv("ACK").await;
            peer.assert_ack(&ack, &invite, "a");
            assert_eq!(header(&ack, "Content-Type"), "application/sdp");

            let (_, answer) = ack.split_once("\r\n\r\n").unwrap();
            SessionDescription::parse(&answer.into()).unwrap();
            let lines: Vec<&str> = answer.lines().collect();
            let media: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|line| line.starts_with("m="))
                .collect();
            assert_eq!(
                media,
                ["m=audio 0 RTP/AVP 0 8", "m=video 0 RTP/AVP 96"],
                "{answer}"
            );
            assert!(lines.contains(&"a=mid:a0"), "{answer}");
            assert!(lines.contains(&"c=IN IP4 0.0.0.0"), "{answer}");

            let bye = peer.recv("BYE").await;
            peer.assert_bye(&bye, &invite, "a");
            peer.respond(&bye, "200 OK", None, None).await;
        };

        let local_side = async {
            let mut call = make_call_with_media(&target, RefusingMedia { offer: false }).await?;
            let result = call.wait_for_completion().await?.finish().await;
            assert!(
                matches!(result, Err(MakeCallCompletionError::Media(Refused))),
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
