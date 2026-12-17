//! A call is terminated with exactly one BYE.

mod raw_peer;

use ezk_sip_ua::{Call, CallError, CallEvent, ReferError};
use raw_peer::{EchoMedia, Peer, SDP, TestResult, make_call};
use std::time::Duration;
use tokio::time::timeout;

/// Establish a call with `peer` as the refresher of a one second session timer
async fn establish_expiring_call(peer: &mut Peer) -> TestResult<Call<EchoMedia>> {
    let (call, _invite) = establish_call_with_session_expires(peer, "1;refresher=uas").await?;
    Ok(call)
}

/// Establish a call with the Session-Expires `session_expires`, returns the call and its INVITE
async fn establish_call_with_session_expires(
    peer: &mut Peer,
    session_expires: &str,
) -> TestResult<(Call<EchoMedia>, String)> {
    let target = peer.uri();

    let peer_side = async {
        let invite = peer.recv("INVITE").await;
        let contact = format!("<{}>", peer.uri());
        peer.respond_with_headers(
            &invite,
            "200 OK",
            Some("a"),
            Some(SDP),
            &[
                ("Contact", &contact),
                ("Require", "timer"),
                ("Session-Expires", session_expires),
            ],
        )
        .await;
        peer.recv("ACK").await;
        invite
    };

    let local_side = async {
        let call = make_call(&target).await?.wait_for_completion().await?;
        TestResult::Ok(call.finish().await?)
    };

    let (call, invite) = tokio::join!(local_side, peer_side);
    Ok((call?, invite))
}

/// Let the session timer of `call` expire and reject its BYE with a challenge nobody can answer
async fn expire_with_failing_bye(peer: &mut Peer, call: &mut Call<EchoMedia>) {
    let peer_side = async {
        let bye = peer.recv("BYE").await;
        peer.respond_with_headers(
            &bye,
            "401 Unauthorized",
            None,
            None,
            &[(
                "WWW-Authenticate",
                "Digest realm=\"example.org\", nonce=\"1\"",
            )],
        )
        .await;
    };

    let (result, ()) = tokio::join!(call.run(), peer_side);
    assert!(
        matches!(result, Err(CallError::Auth(..))),
        "{:?}",
        result.err()
    );
}

/// Panic if the peer receives a request within 500 ms
async fn assert_no_request(peer: &mut Peer) {
    if let Some(request) = peer.try_recv_any(Duration::from_millis(500)).await {
        panic!("unexpected request {request}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_the_call_after_a_failed_bye_sends_no_second_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let mut call = establish_expiring_call(&mut peer).await?;
        expire_with_failing_bye(&mut peer, &mut call).await;

        drop(call);
        assert_no_request(&mut peer).await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn running_the_call_after_a_failed_bye_reports_its_termination() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let mut call = establish_expiring_call(&mut peer).await?;
        expire_with_failing_bye(&mut peer, &mut call).await;

        let local_side = async {
            loop {
                match call.run().await? {
                    CallEvent::Internal(event) => call.handle_internal_event(event).await?,
                    CallEvent::Media(event) => match event {},
                    CallEvent::Terminated => return TestResult::Ok(()),
                }
            }
        };

        let (result, ()) = tokio::join!(local_side, assert_no_request(&mut peer));
        result
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn terminating_the_call_after_a_failed_bye_sends_no_second_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let mut call = establish_expiring_call(&mut peer).await?;
        expire_with_failing_bye(&mut peer, &mut call).await;

        let (result, ()) = tokio::join!(call.terminate(), assert_no_request(&mut peer));
        Ok(result?)
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_an_established_call_sends_a_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let call = establish_expiring_call(&mut peer).await?;

        drop(call);
        let bye = peer.recv("BYE").await;
        peer.respond(&bye, "200 OK", None, None).await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn refer_after_the_bye_of_the_call_is_refused() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let mut call = establish_expiring_call(&mut peer).await?;
        expire_with_failing_bye(&mut peer, &mut call).await;

        let target = format!("<{}>", peer.uri()).parse()?;
        let result = call.refer(target).await;
        assert!(
            matches!(result, Err(ReferError::Terminated(_))),
            "{:?}",
            result.err()
        );
        assert_no_request(&mut peer).await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn refer_after_the_bye_of_the_peer_to_a_call_from_an_early_dialog_is_refused() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let target = peer.uri();

        let peer_side = async {
            let invite = peer.recv("INVITE").await;
            peer.respond(&invite, "180 Ringing", Some("a"), None).await;
            peer.respond(&invite, "200 OK", Some("a"), Some(SDP)).await;
            peer.recv("ACK").await;
            invite
        };

        let local_side = async {
            let call = make_call(&target).await?.wait_for_completion().await?;
            TestResult::Ok(call.finish().await?)
        };

        let (call, invite) = tokio::join!(local_side, peer_side);
        let mut call = call?;
        peer.send_bye(&invite, "a").await;
        let response = peer.recv_any().await;
        assert!(response.starts_with("SIP/2.0 200 "), "{response}");

        let target = format!("<{}>", peer.uri()).parse()?;
        let (result, ()) = tokio::join!(call.refer(target), assert_no_request(&mut peer));
        assert!(
            matches!(result, Err(ReferError::Terminated(_))),
            "{:?}",
            result.err()
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn refresh_after_the_bye_of_the_peer_reports_the_termination() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let mut peer = Peer::new().await;
        let (mut call, invite) =
            establish_call_with_session_expires(&mut peer, "2;refresher=uac").await?;

        let CallEvent::Internal(refresh) = call.run().await? else {
            panic!("expected the refresh of the session");
        };
        peer.send_bye(&invite, "a").await;
        let response = peer.recv_any().await;
        assert!(response.starts_with("SIP/2.0 200 "), "{response}");

        call.handle_internal_event(refresh).await?;
        loop {
            match call.run().await? {
                CallEvent::Internal(event) => call.handle_internal_event(event).await?,
                CallEvent::Media(event) => match event {},
                CallEvent::Terminated => break,
            }
        }
        assert_no_request(&mut peer).await;
        Ok(())
    })
    .await?
}
