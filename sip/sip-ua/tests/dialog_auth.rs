//! Authentication of the requests sent inside a dialog.

use ezk_sip_ua::{
    InboundCall, MediaBackend, OutboundCall,
    auth::{AuthError, SharedAuthenticator},
    dialog::{Dialog, DialogLayer, DialogTerminated},
    invite::{
        InviteLayer,
        acceptor::InviteAcceptor,
        create_ack,
        initiator::{InviteInitiator, Response},
        session::{InviteSession, SessionRefreshError},
    },
};
use sdp_types::SessionDescription;
use sip_auth::{DigestAuthenticator, DigestCredentials, DigestError, DigestUser};
use sip_core::{Endpoint, IncomingRequest, Layer, MayTake, transaction::TsxResponse};
use sip_types::{
    Method, Name, StatusCode,
    header::typed::Contact,
    uri::{NameAddr, SipUri},
};
use std::{collections::HashMap, convert::Infallible, time::Duration};
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const REALM: &str = "example.org";
const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";

fn authenticator() -> DigestAuthenticator {
    let mut credentials = DigestCredentials::new();
    credentials.add_for_realm(REALM, DigestUser::new("alice", "secret"));
    DigestAuthenticator::new(credentials)
}

#[tokio::test(flavor = "current_thread")]
async fn challenged_bye_is_sent_again_with_credentials() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;

        let peer_side = async {
            let bye = peer.recv(Method::BYE).await;
            assert!(!bye.headers.contains(&Name::PROXY_AUTHORIZATION));
            let cseq = bye.base_headers.cseq.cseq;
            reject(&peer.endpoint, bye, "nonce-1").await?;

            let bye = peer.recv(Method::BYE).await;
            assert_eq!(bye.base_headers.cseq.cseq, cseq + 1);
            assert_credentials(&bye, "nonce-1", 1);
            accept(&peer.endpoint, bye).await
        };

        let (result, peer_result) = tokio::join!(session.terminate(), peer_side);
        peer_result?;
        assert_eq!(
            result?.map(|response| response.line.code),
            Some(StatusCode::OK)
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn bye_with_rejected_credentials_fails_and_releases_the_dialog() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;

        let peer_side = async {
            let bye = peer.recv(Method::BYE).await;
            reject(&peer.endpoint, bye, "nonce-1").await?;

            let bye = peer.recv(Method::BYE).await;
            assert_credentials(&bye, "nonce-1", 1);
            reject(&peer.endpoint, bye, "nonce-1").await
        };

        let (result, peer_result) = tokio::join!(session.terminate(), peer_side);
        peer_result?;

        let Err(AuthError::Auth(error)) = &result else {
            panic!("{result:?}");
        };
        assert!(
            matches!(
                error.0.downcast_ref::<DigestError>(),
                Some(DigestError::FailedToAuthenticate(failed))
                    if matches!(failed.as_slice(), [(realm, DigestError::RejectedCredentials)] if realm == REALM)
            ),
            "{error:?}"
        );

        drop(session);
        assert_eq!(
            peer.send_bye().await?.line.code,
            StatusCode::CALL_OR_TRANSACTION_DOES_NOT_EXIST
        );
        assert!(peer.requests.try_recv().is_err());
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn challenged_refresh_is_sent_again_with_credentials() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;

        let peer_side = async {
            let invite = peer.recv(Method::INVITE).await;
            assert!(!invite.headers.contains(&Name::PROXY_AUTHORIZATION));
            let cseq = invite.base_headers.cseq.cseq;
            reject(&peer.endpoint, invite, "nonce-1").await?;

            let mut invite = peer.recv(Method::INVITE).await;
            assert_eq!(invite.base_headers.cseq.cseq, cseq + 1);
            assert_eq!(raw_values(&invite, Name::REQUIRE), ["timer"]);
            assert_credentials(&invite, "nonce-1", 1);
            let response = peer.dialog.create_response(&invite, StatusCode::OK, None)?;
            let _ = peer
                .endpoint
                .create_server_inv_tsx(&mut invite)
                .respond_success(response)
                .await?;

            let ack = peer.recv(Method::ACK).await;
            assert_eq!(ack.base_headers.cseq.cseq, cseq + 1);
            assert_eq!(
                raw_values(&ack, Name::PROXY_AUTHORIZATION),
                raw_values(&invite, Name::PROXY_AUTHORIZATION)
            );
            TestResult::Ok(())
        };

        let (result, peer_result) = tokio::join!(session.refresh(), peer_side);
        peer_result?;
        result?;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn refresh_returns_after_the_ack_and_acknowledges_retransmissions() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;

        let peer_side = async {
            let mut invite = peer.recv(Method::INVITE).await;
            let response = peer.dialog.create_response(&invite, StatusCode::OK, None)?;
            let _ = peer
                .endpoint
                .create_server_inv_tsx(&mut invite)
                .respond_success(response)
                .await?;

            // A received request that is kept alive absorbs its own retransmissions
            let ack = peer.recv(Method::ACK).await;
            let ack_rows = [raw_values(&ack, Name::VIA), raw_values(&ack, Name::CSEQ)];
            TestResult::Ok((invite, ack_rows))
        };

        let (result, peer_result) = tokio::join!(session.refresh(), peer_side);
        result?;
        let (invite, ack_rows) = peer_result?;

        for _ in 0..2 {
            let mut response = peer.dialog.create_response(&invite, StatusCode::OK, None)?;
            peer.endpoint.send_outgoing_response(&mut response).await?;

            let ack = peer.recv(Method::ACK).await;
            assert_eq!(
                [raw_values(&ack, Name::VIA), raw_values(&ack, Name::CSEQ)],
                ack_rows
            );
        }
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn challenge_after_the_refresh_succeeded_is_not_answered() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;

        let peer_side = async {
            let mut invite = peer.recv(Method::INVITE).await;
            let response = peer.dialog.create_response(&invite, StatusCode::OK, None)?;
            let _accepted = peer
                .endpoint
                .create_server_inv_tsx(&mut invite)
                .respond_success(response)
                .await?;
            peer.recv(Method::ACK).await;

            let mut response = peer.endpoint.create_response(
                &invite,
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                None,
            );
            response
                .msg
                .headers
                .insert(Name::PROXY_AUTHENTICATE, challenge("nonce-1"));
            peer.endpoint.send_outgoing_response(&mut response).await?;
            TestResult::Ok(())
        };

        let (result, peer_result) = tokio::join!(session.refresh(), peer_side);
        peer_result?;
        result?;

        assert!(
            timeout(Duration::from_millis(300), peer.requests.recv())
                .await
                .is_err()
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn bye_of_an_outbound_call_continues_the_credentials_of_its_invite() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (sender, mut requests) = mpsc::unbounded_channel();
        let (peer, peer_uri) = endpoint("bob", Some(CaptureRequests::all(sender))).await?;
        let (local, local_uri) = endpoint("alice", None).await?;

        let peer_side = async {
            let invite = recv(&mut requests, Method::INVITE).await;
            reject(&peer, invite, "nonce-1").await?;

            let mut invite = recv(&mut requests, Method::INVITE).await;
            assert_credentials(&invite, "nonce-1", 1);
            let contact = Contact::new(NameAddr::uri(peer_uri.clone()));
            let dialog = Dialog::new_server(peer.clone(), &invite, contact)?;
            let response = dialog.create_response(&invite, StatusCode::OK, None)?;
            let _ = peer
                .create_server_inv_tsx(&mut invite)
                .respond_success(response)
                .await?;

            let ack = recv(&mut requests, Method::ACK).await;
            assert_eq!(
                raw_values(&ack, Name::PROXY_AUTHORIZATION),
                raw_values(&invite, Name::PROXY_AUTHORIZATION)
            );

            let bye = recv(&mut requests, Method::BYE).await;
            assert_credentials(&bye, "nonce-1", 2);
            accept(&peer, bye).await?;
            TestResult::Ok(dialog)
        };

        let local_side = async {
            let call = OutboundCall::make(
                local,
                authenticator(),
                NameAddr::uri(local_uri.clone()),
                Contact::new(NameAddr::uri(local_uri)),
                peer_uri.clone(),
                NoMedia,
            )
            .await?;
            call.cancel().await?;
            TestResult::Ok(())
        };

        tokio::try_join!(local_side, peer_side)?;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn ack_of_an_outbound_call_carries_the_credentials_of_its_invite() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (sender, mut requests) = mpsc::unbounded_channel();
        let (peer, peer_uri) = endpoint("bob", Some(CaptureRequests::all(sender))).await?;
        let (local, local_uri) = endpoint("alice", None).await?;

        let peer_side = async {
            let invite = recv(&mut requests, Method::INVITE).await;
            reject(&peer, invite, "nonce-1").await?;

            let invite = recv(&mut requests, Method::INVITE).await;
            reject_with(&peer, invite, StatusCode::UNAUTHORIZED, "nonce-2").await?;

            let mut invite = recv(&mut requests, Method::INVITE).await;
            assert_credentials(&invite, "nonce-1", 2);
            assert_credentials_in(&invite, Name::AUTHORIZATION, "nonce-2", 1);
            let contact = Contact::new(NameAddr::uri(peer_uri.clone()));
            let dialog = Dialog::new_server(peer.clone(), &invite, contact)?;
            let mut response = dialog.create_response(&invite, StatusCode::OK, None)?;
            response
                .msg
                .headers
                .insert(Name::CONTENT_TYPE, "application/sdp");
            response.msg.body = SDP.into();
            let _ = peer
                .create_server_inv_tsx(&mut invite)
                .respond_success(response)
                .await?;

            let ack = recv(&mut requests, Method::ACK).await;
            for name in [Name::AUTHORIZATION, Name::PROXY_AUTHORIZATION] {
                assert_eq!(raw_values(&ack, name.clone()), raw_values(&invite, name));
            }
            TestResult::Ok(dialog)
        };

        let local_side = async {
            let mut call = OutboundCall::make(
                local,
                authenticator(),
                NameAddr::uri(local_uri.clone()),
                Contact::new(NameAddr::uri(local_uri)),
                peer_uri.clone(),
                EchoMedia,
            )
            .await?;
            TestResult::Ok(call.wait_for_completion().await?.finish().await?)
        };

        let (_call, _peer_dialog) = tokio::try_join!(local_side, peer_side)?;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn bye_of_an_accepted_call_is_sent_again_with_credentials() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (sender, mut invites) = mpsc::unbounded_channel();
        let (local, local_uri) =
            endpoint("alice", Some(CaptureRequests::initial_invites(sender))).await?;
        let (sender, mut requests) = mpsc::unbounded_channel();
        let (peer, peer_uri) = endpoint("bob", Some(CaptureRequests::all(sender))).await?;

        let peer_side =
            call_and_challenge_the_bye(&peer, peer_uri, local_uri.clone(), &mut requests);

        let local_side = async {
            let invite = invites.recv().await.expect("expected INVITE");
            let contact = Contact::new(NameAddr::uri(local_uri.clone()));
            let dialog = Dialog::new_server(local.clone(), &invite, contact)?;
            let mut acceptor = InviteAcceptor::new(dialog, invite);
            acceptor.set_authenticator(SharedAuthenticator::new(authenticator()));
            let response = acceptor.create_response(StatusCode::OK, None).await?;
            let (mut session, _ack) = acceptor.respond_success(response).await?;
            TestResult::Ok(session.terminate().await?)
        };

        let (response, _peer_session) = tokio::try_join!(local_side, peer_side)?;
        assert_eq!(
            response.map(|response| response.line.code),
            Some(StatusCode::OK)
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn bye_of_an_accepted_call_uses_the_authenticator_of_its_dialog() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (sender, mut invites) = mpsc::unbounded_channel();
        let (local, local_uri) =
            endpoint("alice", Some(CaptureRequests::initial_invites(sender))).await?;
        let (sender, mut requests) = mpsc::unbounded_channel();
        let (peer, peer_uri) = endpoint("bob", Some(CaptureRequests::all(sender))).await?;

        let peer_side =
            call_and_challenge_the_bye(&peer, peer_uri, local_uri.clone(), &mut requests);

        let local_side = async {
            let invite = invites.recv().await.expect("expected INVITE");
            let contact = Contact::new(NameAddr::uri(local_uri.clone()));
            let mut dialog = Dialog::new_server(local.clone(), &invite, contact)?;
            dialog.authenticator = SharedAuthenticator::new(authenticator());
            let acceptor = InviteAcceptor::new(dialog, invite);
            let response = acceptor.create_response(StatusCode::OK, None).await?;
            let (mut session, _ack) = acceptor.respond_success(response).await?;
            TestResult::Ok(session.terminate().await?)
        };

        let (response, _peer_session) = tokio::try_join!(local_side, peer_side)?;
        assert_eq!(
            response.map(|response| response.line.code),
            Some(StatusCode::OK)
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn bye_of_an_inbound_call_is_sent_again_with_credentials() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (sender, mut invites) = mpsc::unbounded_channel();
        let (local, local_uri) =
            endpoint("alice", Some(CaptureRequests::initial_invites(sender))).await?;
        let (sender, mut requests) = mpsc::unbounded_channel();
        let (peer, peer_uri) = endpoint("bob", Some(CaptureRequests::all(sender))).await?;

        let peer_side =
            call_and_challenge_the_bye(&peer, peer_uri, local_uri.clone(), &mut requests);

        let local_side = async {
            let invite = invites.recv().await.expect("expected INVITE");
            let contact = Contact::new(NameAddr::uri(local_uri.clone()));
            let call = InboundCall::from_invite(local.clone(), invite, contact)
                .map_err(|error| error.1)?
                .with_authenticator(authenticator())
                .with_media(EchoMedia)
                .accept()
                .await?;
            call.terminate().await?;
            TestResult::Ok(())
        };

        tokio::try_join!(local_side, peer_side)?;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn bye_challenged_for_two_realms_is_sent_again_for_the_known_realm() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;

        let peer_side = async {
            let bye = peer.recv(Method::BYE).await;
            let realms = [("other.org", "nonce-0"), (REALM, "nonce-1")];
            reject_realms(&peer.endpoint, bye, &realms).await?;

            let bye = peer.recv(Method::BYE).await;
            assert_credentials(&bye, "nonce-1", 1);
            accept(&peer.endpoint, bye).await
        };

        let (result, peer_result) = tokio::join!(session.terminate(), peer_side);
        peer_result?;
        assert_eq!(
            result?.map(|response| response.line.code),
            Some(StatusCode::OK)
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn bye_challenged_again_by_the_skipped_realm_fails() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;

        let peer_side = async {
            let bye = peer.recv(Method::BYE).await;
            let realms = [(REALM, "nonce-1"), ("other.org", "nonce-2")];
            reject_realms(&peer.endpoint, bye, &realms).await?;

            let bye = peer.recv(Method::BYE).await;
            assert_credentials(&bye, "nonce-1", 1);
            reject_realms(&peer.endpoint, bye, &[("other.org", "nonce-3")]).await
        };

        let (result, peer_result) = tokio::join!(session.terminate(), peer_side);
        peer_result?;

        let Err(AuthError::Auth(error)) = &result else {
            panic!("{result:?}");
        };
        assert!(
            matches!(
                error.0.downcast_ref::<DigestError>(),
                Some(DigestError::FailedToAuthenticate(failed))
                    if matches!(failed.as_slice(), [(realm, DigestError::MissingCredentials)] if realm == "other.org")
            ),
            "{error:?}"
        );
        assert!(peer.requests.try_recv().is_err());
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn no_request_is_created_after_terminate() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;
        terminate_answered(&mut session, &mut peer).await?;

        assert!(session.dialog.is_terminated());
        let error = send_info(&session.dialog)
            .await
            .expect_err("INFO after the BYE");
        assert!(
            error.downcast_ref::<DialogTerminated>().is_some(),
            "{error:?}"
        );
        assert_no_request(&mut peer).await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn request_challenged_before_terminate_is_not_sent_again() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;
        let dialog = session.dialog.clone();
        let (info_received, info_received_rx) = oneshot::channel();

        let peer_side = async {
            let mut info = peer.recv(Method::INFO).await;
            let info_transaction = peer.endpoint.create_server_tsx(&mut info);
            let _ = info_received.send(());

            let bye = peer.recv(Method::BYE).await;
            accept(&peer.endpoint, bye).await?;

            let mut response = peer.endpoint.create_response(
                &info,
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                None,
            );
            response
                .msg
                .headers
                .insert(Name::PROXY_AUTHENTICATE, challenge("nonce-1"));
            info_transaction.respond(response).await?;
            TestResult::Ok(())
        };

        let local_side = async {
            info_received_rx.await?;
            TestResult::Ok(session.terminate().await?)
        };

        let (info_result, terminate_result, peer_result) =
            tokio::join!(send_info(&dialog), local_side, peer_side);
        peer_result?;
        terminate_result?;
        let error = info_result.expect_err("INFO challenged after the BYE");
        assert!(
            error.downcast_ref::<DialogTerminated>().is_some(),
            "{error:?}"
        );
        assert_no_request(&mut peer).await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn request_refused_after_terminate_takes_no_cseq() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;
        let dialog = session.dialog.clone();
        let (bye_received, bye_received_rx) = oneshot::channel();
        let (info_refused, info_refused_rx) = oneshot::channel();

        let peer_side = async {
            let bye = peer.recv(Method::BYE).await;
            let cseq = bye.base_headers.cseq.cseq;
            let _ = bye_received.send(());
            info_refused_rx.await?;
            reject(&peer.endpoint, bye, "nonce-1").await?;

            let bye = peer.recv(Method::BYE).await;
            assert_eq!(bye.base_headers.cseq.cseq, cseq + 1);
            assert_credentials(&bye, "nonce-1", 1);
            accept(&peer.endpoint, bye).await
        };

        let info_side = async {
            bye_received_rx.await?;
            let error = send_info(&dialog).await.expect_err("INFO after the BYE");
            assert!(
                error.downcast_ref::<DialogTerminated>().is_some(),
                "{error:?}"
            );
            let _ = info_refused.send(());
            TestResult::Ok(())
        };

        let (terminate_result, info_result, peer_result) =
            tokio::join!(session.terminate(), info_side, peer_side);
        peer_result?;
        info_result?;
        assert_eq!(
            terminate_result?.map(|response| response.line.code),
            Some(StatusCode::OK)
        );
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn no_request_is_created_after_an_answered_incoming_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (session, mut peer) = establish_call(SharedAuthenticator::new(authenticator())).await?;
        assert_eq!(peer.send_bye().await?.line.code, StatusCode::OK);

        assert!(session.dialog.is_terminated());
        let error = send_info(&session.dialog)
            .await
            .expect_err("INFO after the BYE");
        assert!(
            error.downcast_ref::<DialogTerminated>().is_some(),
            "{error:?}"
        );
        assert_no_request(&mut peer).await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn no_request_of_an_accepted_call_is_created_after_an_incoming_bye() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (sender, mut invites) = mpsc::unbounded_channel();
        let (local, local_uri) =
            endpoint("alice", Some(CaptureRequests::initial_invites(sender))).await?;
        let (sender, mut requests) = mpsc::unbounded_channel();
        let (peer, peer_uri) = endpoint("bob", Some(CaptureRequests::all(sender))).await?;

        let peer_side = async {
            let contact = Contact::new(NameAddr::uri(peer_uri.clone()));
            let mut initiator = InviteInitiator::new(
                peer.clone(),
                NameAddr::uri(peer_uri.clone()),
                contact,
                local_uri.clone(),
            );
            let invite = initiator.create_invite();
            initiator.send_invite(invite).await?;
            let (session, _) = receive_session(&mut initiator).await?;
            let invite = &initiator
                .transaction()
                .expect("INVITE was sent")
                .request()
                .msg;
            let mut ack = create_ack(&session.dialog, invite).await?;
            peer.send_outgoing_request(&mut ack).await?;
            TestResult::Ok(session)
        };

        let local_side = async {
            let invite = invites.recv().await.expect("expected INVITE");
            let contact = Contact::new(NameAddr::uri(local_uri.clone()));
            let dialog = Dialog::new_server(local.clone(), &invite, contact)?;
            let acceptor = InviteAcceptor::new(dialog, invite);
            let response = acceptor.create_response(StatusCode::OK, None).await?;
            let (session, _ack) = acceptor.respond_success(response).await?;
            TestResult::Ok(session)
        };

        let (session, mut peer_session) = tokio::try_join!(local_side, peer_side)?;
        let response = peer_session.terminate().await?;
        assert_eq!(
            response.map(|response| response.line.code),
            Some(StatusCode::OK)
        );

        assert!(session.dialog.is_terminated());
        let error = send_info(&session.dialog)
            .await
            .expect_err("INFO after the BYE");
        assert!(
            error.downcast_ref::<DialogTerminated>().is_some(),
            "{error:?}"
        );
        let request = timeout(Duration::from_millis(300), requests.recv()).await;
        assert!(request.is_err(), "{request:?}");
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn no_request_is_created_after_the_session_is_dropped() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (session, mut peer) = establish_call(SharedAuthenticator::new(authenticator())).await?;
        let dialog = session.dialog.clone();
        drop(session);

        assert!(dialog.is_terminated());
        let error = send_info(&dialog).await.expect_err("INFO after the drop");
        assert!(
            error.downcast_ref::<DialogTerminated>().is_some(),
            "{error:?}"
        );
        assert_no_request(&mut peer).await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn refresh_challenged_before_an_incoming_bye_is_not_sent_again() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;

        let peer_side = async {
            let invite = peer.recv(Method::INVITE).await;
            assert_eq!(peer.send_bye().await?.line.code, StatusCode::OK);
            reject(&peer.endpoint, invite, "nonce-1").await
        };

        let (result, peer_result) = tokio::join!(session.refresh(), peer_side);
        peer_result?;
        assert!(
            matches!(result, Err(SessionRefreshError::Terminated(_))),
            "{result:?}"
        );
        assert_no_request(&mut peer).await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn refresh_answered_after_an_incoming_bye_is_acknowledged() -> TestResult {
    timeout(Duration::from_secs(10), async {
        let (mut session, mut peer) =
            establish_call(SharedAuthenticator::new(authenticator())).await?;

        let peer_side = async {
            let mut invite = peer.recv(Method::INVITE).await;
            assert_eq!(peer.send_bye().await?.line.code, StatusCode::OK);
            let response = peer.dialog.create_response(&invite, StatusCode::OK, None)?;
            let _accepted = peer
                .endpoint
                .create_server_inv_tsx(&mut invite)
                .respond_success(response)
                .await?;

            let ack = peer.recv(Method::ACK).await;
            assert_eq!(ack.base_headers.cseq.cseq, invite.base_headers.cseq.cseq);
            TestResult::Ok(())
        };

        let (result, peer_result) = tokio::join!(session.refresh(), peer_side);
        peer_result?;
        result?;
        Ok(())
    })
    .await?
}

fn challenge(nonce: &str) -> String {
    format!("Digest realm=\"{REALM}\", nonce=\"{nonce}\", algorithm=MD5, qop=\"auth\"")
}

/// Rejects `request` with a 407 challenging the credentials for `nonce`
async fn reject(endpoint: &Endpoint, request: IncomingRequest, nonce: &str) -> TestResult {
    reject_with(
        endpoint,
        request,
        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        nonce,
    )
    .await
}

/// Rejects `request` with `code` (401 or 407) challenging the credentials for `nonce`
async fn reject_with(
    endpoint: &Endpoint,
    mut request: IncomingRequest,
    code: StatusCode,
    nonce: &str,
) -> TestResult {
    let mut response = endpoint.create_response(&request, code, None);
    let name = if code == StatusCode::UNAUTHORIZED {
        Name::WWW_AUTHENTICATE
    } else {
        Name::PROXY_AUTHENTICATE
    };
    response.msg.headers.insert(name, challenge(nonce));

    if request.line.method == Method::INVITE {
        endpoint
            .create_server_inv_tsx(&mut request)
            .respond_failure(response)
            .await?;
    } else {
        endpoint
            .create_server_tsx(&mut request)
            .respond(response)
            .await?;
    }

    Ok(())
}

/// Rejects `request` with a 407 challenging the credentials for every `(realm, nonce)`
async fn reject_realms(
    endpoint: &Endpoint,
    mut request: IncomingRequest,
    realms: &[(&str, &str)],
) -> TestResult {
    let mut response =
        endpoint.create_response(&request, StatusCode::PROXY_AUTHENTICATION_REQUIRED, None);
    for (realm, nonce) in realms {
        response.msg.headers.insert(
            Name::PROXY_AUTHENTICATE,
            format!("Digest realm=\"{realm}\", nonce=\"{nonce}\", algorithm=MD5, qop=\"auth\""),
        );
    }
    endpoint
        .create_server_tsx(&mut request)
        .respond(response)
        .await?;
    Ok(())
}

async fn accept(endpoint: &Endpoint, mut request: IncomingRequest) -> TestResult {
    let response = endpoint.create_response(&request, StatusCode::OK, None);
    endpoint
        .create_server_tsx(&mut request)
        .respond(response)
        .await?;
    Ok(())
}

fn raw_values(request: &IncomingRequest, name: Name) -> Vec<String> {
    request
        .headers
        .get_raw(&name)
        .map(|value| value.to_string())
        .collect()
}

/// Asserts that `request` carries alice's credentials for `nonce` with the nonce count `nc` in Proxy-Authorization
fn assert_credentials(request: &IncomingRequest, nonce: &str, nc: u32) {
    assert_credentials_in(request, Name::PROXY_AUTHORIZATION, nonce, nc);
}

/// Asserts that `request` carries alice's credentials for `nonce` with the nonce count `nc` in `name`
fn assert_credentials_in(request: &IncomingRequest, name: Name, nonce: &str, nc: u32) {
    let rows = raw_values(request, name);
    assert_eq!(rows.len(), 1, "{rows:?}");

    let fields: HashMap<_, _> = rows[0]
        .strip_prefix("Digest ")
        .expect("must use Digest authentication")
        .split(',')
        .map(|field| {
            let (name, value) = field.trim().split_once('=').unwrap();
            (name, value.trim_matches('"'))
        })
        .collect();

    let buffer = String::from_utf8_lossy(&request.tp_info.buffer);
    let request_uri = buffer.split_whitespace().nth(1).unwrap();
    let nc = format!("{nc:08x}");

    assert_eq!(fields["username"], "alice");
    assert_eq!(fields["realm"], REALM);
    assert_eq!(fields["nonce"], nonce);
    assert_eq!(fields["uri"], request_uri);
    assert_eq!(fields["qop"], "auth");
    assert_eq!(fields["nc"], nc);

    // RFC 2617 qop=auth calculation, independent of DigestAuthenticator
    let ha1 = format!("{:x}", md5::compute(format!("alice:{REALM}:secret")));
    let ha2 = format!(
        "{:x}",
        md5::compute(format!("{}:{request_uri}", request.line.method))
    );
    let expected = format!(
        "{:x}",
        md5::compute(format!(
            "{ha1}:{nonce}:{nc}:{}:auth:{ha2}",
            fields["cnonce"]
        ))
    );
    assert_eq!(fields["response"], expected);
}

/// Hands incoming requests to the test instead of dialog dispatch
struct CaptureRequests {
    sender: mpsc::UnboundedSender<IncomingRequest>,
    initial_invites_only: bool,
}

impl CaptureRequests {
    fn all(sender: mpsc::UnboundedSender<IncomingRequest>) -> Self {
        Self {
            sender,
            initial_invites_only: false,
        }
    }

    fn initial_invites(sender: mpsc::UnboundedSender<IncomingRequest>) -> Self {
        Self {
            sender,
            initial_invites_only: true,
        }
    }
}

#[async_trait::async_trait]
impl Layer for CaptureRequests {
    fn name(&self) -> &'static str {
        "capture-requests"
    }

    async fn receive(&self, _: &Endpoint, request: MayTake<'_, IncomingRequest>) {
        let initial_invite =
            request.line.method == Method::INVITE && request.base_headers.to.tag.is_none();

        if self.initial_invites_only && !initial_invite {
            return;
        }

        let _ = self.sender.send(request.take());
    }
}

async fn recv(
    requests: &mut mpsc::UnboundedReceiver<IncomingRequest>,
    method: Method,
) -> IncomingRequest {
    let request = requests.recv().await.expect("peer endpoint dropped");
    assert_eq!(request.line.method, method);
    request
}

/// Scripted UAS side of an established dialog
struct Peer {
    endpoint: Endpoint,
    dialog: Dialog,
    requests: mpsc::UnboundedReceiver<IncomingRequest>,
}

impl Peer {
    async fn recv(&mut self, method: Method) -> IncomingRequest {
        recv(&mut self.requests, method).await
    }

    async fn send_bye(&self) -> TestResult<TsxResponse> {
        let mut target = self.dialog.target_tp_info.lock().await;
        let bye = self.dialog.create_request(Method::BYE)?;
        let mut transaction = self.endpoint.send_request(bye, &mut target).await?;
        drop(target);
        Ok(transaction.receive_final().await?)
    }
}

/// Sends an INFO inside `dialog` and returns its final response
async fn send_info(dialog: &Dialog) -> TestResult<TsxResponse> {
    dialog
        .send_request(|| TestResult::Ok(dialog.create_request(Method::INFO)?))
        .await
}

/// Terminates `session`, the peer answers the BYE with 200
async fn terminate_answered(session: &mut InviteSession, peer: &mut Peer) -> TestResult {
    let peer_side = async {
        let bye = peer.recv(Method::BYE).await;
        accept(&peer.endpoint, bye).await
    };

    let (result, peer_result) = tokio::join!(session.terminate(), peer_side);
    peer_result?;
    assert_eq!(
        result?.map(|response| response.line.code),
        Some(StatusCode::OK)
    );
    Ok(())
}

/// Asserts that the peer receives no further request
async fn assert_no_request(peer: &mut Peer) {
    let request = timeout(Duration::from_millis(300), peer.requests.recv()).await;
    assert!(request.is_err(), "{request:?}");
}

async fn endpoint(user: &str, capture: Option<CaptureRequests>) -> TestResult<(Endpoint, SipUri)> {
    let mut builder = Endpoint::builder();
    if let Some(capture) = capture {
        builder.add_layer(capture);
    }
    builder.add_layer(DialogLayer::default());
    builder.add_layer(InviteLayer::default());
    let addr = builder.bind_udp("127.0.0.1:0".parse()?).await?.bound();
    Ok((builder.build(), format!("sip:{user}@{addr}").parse()?))
}

async fn receive_session(
    initiator: &mut InviteInitiator,
) -> Result<(InviteSession, TsxResponse), sip_core::Error> {
    loop {
        match initiator.receive().await? {
            Response::Session(session, response) => return Ok((session, response)),
            Response::Provisional(_) => continue,
            other => panic!("unexpected INVITE response: {other:?}"),
        }
    }
}

/// Calls `local_uri` from the scripted peer with an SDP offer, rejects the first BYE of the call with a 401 and
/// accepts the BYE sent again with credentials
async fn call_and_challenge_the_bye(
    peer: &Endpoint,
    peer_uri: SipUri,
    local_uri: SipUri,
    requests: &mut mpsc::UnboundedReceiver<IncomingRequest>,
) -> TestResult<InviteSession> {
    let contact = Contact::new(NameAddr::uri(peer_uri.clone()));
    let mut initiator =
        InviteInitiator::new(peer.clone(), NameAddr::uri(peer_uri), contact, local_uri);
    let mut invite = initiator.create_invite();
    invite.headers.insert(Name::CONTENT_TYPE, "application/sdp");
    invite.body = SDP.into();
    initiator.send_invite(invite).await?;
    let (session, _) = receive_session(&mut initiator).await?;
    let invite = &initiator
        .transaction()
        .expect("INVITE was sent")
        .request()
        .msg;
    let mut ack = create_ack(&session.dialog, invite).await?;
    peer.send_outgoing_request(&mut ack).await?;

    let bye = recv(requests, Method::BYE).await;
    assert!(!bye.headers.contains(&Name::AUTHORIZATION));
    let cseq = bye.base_headers.cseq.cseq;
    reject_with(peer, bye, StatusCode::UNAUTHORIZED, "nonce-1").await?;

    let bye = recv(requests, Method::BYE).await;
    assert_eq!(bye.base_headers.cseq.cseq, cseq + 1);
    assert_credentials_in(&bye, Name::AUTHORIZATION, "nonce-1", 1);
    accept(peer, bye).await?;
    Ok(session)
}

/// Establishes a dialog from a local `InviteInitiator` using `authenticator` to a scripted peer with an active
/// session timer
async fn establish_call(authenticator: SharedAuthenticator) -> TestResult<(InviteSession, Peer)> {
    let (sender, mut requests) = mpsc::unbounded_channel();
    let (peer, peer_uri) = endpoint("bob", Some(CaptureRequests::all(sender))).await?;
    let (local, local_uri) = endpoint("alice", None).await?;

    let peer_side = async {
        let mut invite = recv(&mut requests, Method::INVITE).await;
        let contact = Contact::new(NameAddr::uri(peer_uri.clone()));
        let dialog = Dialog::new_server(peer.clone(), &invite, contact)?;
        let mut response = dialog.create_response(&invite, StatusCode::OK, None)?;
        response
            .msg
            .headers
            .insert(Name::SESSION_EXPIRES, "1800;refresher=uac");
        let _ = peer
            .create_server_inv_tsx(&mut invite)
            .respond_success(response)
            .await?;
        recv(&mut requests, Method::ACK).await;
        Ok::<_, sip_core::Error>(dialog)
    };

    let local_side = async {
        let contact = Contact::new(NameAddr::uri(local_uri.clone()));
        let mut initiator = InviteInitiator::new(
            local.clone(),
            NameAddr::uri(local_uri),
            contact,
            peer_uri.clone(),
        );
        initiator.set_authenticator(authenticator);
        let invite = initiator.create_invite();
        initiator.send_invite(invite).await?;
        let (session, _) = receive_session(&mut initiator).await?;
        let invite = &initiator
            .transaction()
            .expect("INVITE was sent")
            .request()
            .msg;
        let mut ack = create_ack(&session.dialog, invite).await?;
        local.send_outgoing_request(&mut ack).await?;
        Ok::<_, sip_core::Error>(session)
    };

    let (session, dialog) = tokio::try_join!(local_side, peer_side)?;
    Ok((
        session,
        Peer {
            endpoint: peer,
            dialog,
            requests,
        },
    ))
}

struct NoMedia;

impl MediaBackend for NoMedia {
    type Error = Infallible;
    type Event = Infallible;

    fn has_media(&self) -> bool {
        false
    }

    async fn create_sdp_offer(&mut self) -> Result<SessionDescription, Self::Error> {
        unreachable!("no media is negotiated")
    }

    async fn receive_sdp_answer(&mut self, _: SessionDescription) -> Result<(), Self::Error> {
        unreachable!("no media is negotiated")
    }

    async fn receive_sdp_offer(
        &mut self,
        _: SessionDescription,
    ) -> Result<SessionDescription, Self::Error> {
        unreachable!("no media is negotiated")
    }

    async fn run(&mut self) -> Result<Self::Event, Self::Error> {
        std::future::pending().await
    }
}

/// Answers an SDP offer with the offer itself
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
