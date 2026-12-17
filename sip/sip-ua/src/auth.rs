//! Authentication of outgoing requests using a [`ClientAuthenticator`]

use parking_lot::Mutex;
use sip_auth::{ClientAuthenticator, RequestParts, RequestPartsMut, ResponseParts};
use sip_core::transaction::TsxResponse;
use sip_core::transport::TargetTransportInfo;
use sip_core::{Endpoint, Request};
use sip_types::StatusCode;
use std::error::Error;
use std::fmt;
use std::sync::Arc;

/// Rejections of one request that are answered before giving up
const MAX_REJECTIONS: u32 = 3;

/// Any errors that might be encountered while sending an authenticated request
#[derive(Debug, thiserror::Error)]
pub enum AuthError<A> {
    #[error(transparent)]
    Core(#[from] sip_core::Error),
    #[error("Authentication of request failed")]
    Auth(#[source] A),
    #[error("Authentication of request was rejected too often")]
    TooManyRejections,
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct AuthenticatorError(pub Box<dyn Error + Send + Sync>);

#[derive(Clone)]
pub struct SharedAuthenticator {
    erased: Arc<Mutex<dyn ClientAuthenticator<Error = AuthenticatorError> + Send>>,
}

impl fmt::Debug for SharedAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedAuthenticator").finish()
    }
}

impl SharedAuthenticator {
    pub fn new<A>(authenticator: A) -> Self
    where
        A: ClientAuthenticator + Send + 'static,
        A::Error: Send + Sync + 'static,
    {
        SharedAuthenticator {
            erased: Arc::new(Mutex::new(Erased { authenticator })),
        }
    }
}

impl ClientAuthenticator for SharedAuthenticator {
    type Error = AuthenticatorError;

    fn authorize_request(&mut self, request: RequestPartsMut<'_>) {
        self.erased.lock().authorize_request(request);
    }

    fn handle_rejection(
        &mut self,
        rejected_request: RequestParts<'_>,
        reject_response: ResponseParts<'_>,
    ) -> Result<(), Self::Error> {
        self.erased
            .lock()
            .handle_rejection(rejected_request, reject_response)
    }
}

#[derive(Debug)]
struct Erased<A> {
    authenticator: A,
}

impl<A> ClientAuthenticator for Erased<A>
where
    A: ClientAuthenticator,
    A::Error: Send + Sync + 'static,
{
    type Error = AuthenticatorError;

    fn authorize_request(&mut self, request: RequestPartsMut<'_>) {
        self.authenticator.authorize_request(request);
    }

    fn handle_rejection(
        &mut self,
        rejected_request: RequestParts<'_>,
        reject_response: ResponseParts<'_>,
    ) -> Result<(), Self::Error> {
        self.authenticator
            .handle_rejection(rejected_request, reject_response)
            .map_err(|err| AuthenticatorError(Box::new(err)))
    }
}

/// Authentication of one request across its rejections
#[derive(Debug, Default)]
pub struct RequestAuth {
    rejections: u32,
}

impl RequestAuth {
    /// Add the authorization of `authenticator` to `request`
    pub fn authorize<A>(&self, authenticator: &mut A, request: &mut Request)
    where
        A: ClientAuthenticator,
    {
        authenticator.authorize_request(RequestPartsMut {
            line: &request.line,
            headers: &mut request.headers,
            body: &request.body,
        });
    }

    /// Returns true if `response` rejected `request`, which must then be created and sent again
    pub fn handle_response<A>(
        &mut self,
        authenticator: &mut A,
        request: &Request,
        response: &TsxResponse,
    ) -> Result<bool, AuthError<A::Error>>
    where
        A: ClientAuthenticator,
    {
        if !is_authentication_challenge(response.line.code) {
            return Ok(false);
        }

        authenticator
            .handle_rejection(
                RequestParts {
                    line: &request.line,
                    headers: &request.headers,
                    body: &request.body,
                },
                ResponseParts {
                    line: &response.line,
                    headers: &response.headers,
                    body: &response.body,
                },
            )
            .map_err(AuthError::Auth)?;

        if self.rejections == MAX_REJECTIONS {
            return Err(AuthError::TooManyRejections);
        }

        self.rejections += 1;

        Ok(true)
    }
}

/// Send a non-INVITE request and return its final response, rejections are answered using `authenticator`
pub async fn send_request<A: ClientAuthenticator>(
    endpoint: &Endpoint,
    target: &mut TargetTransportInfo,
    authenticator: &mut A,
    mut create_request: impl FnMut() -> Request,
) -> Result<TsxResponse, AuthError<A::Error>> {
    let mut auth = RequestAuth::default();

    loop {
        let mut request = create_request();
        auth.authorize(authenticator, &mut request);

        let mut transaction = endpoint.send_request(request, target).await?;
        let response = transaction.receive_final().await?;

        if !auth.handle_response(authenticator, &transaction.request().msg, &response)? {
            return Ok(response);
        }
    }
}

fn is_authentication_challenge(code: StatusCode) -> bool {
    matches!(
        code,
        StatusCode::UNAUTHORIZED | StatusCode::PROXY_AUTHENTICATION_REQUIRED
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialog::{Dialog, DialogLayer, DialogSecurity};
    use crate::register::Registration;
    use sip_auth::{NoopAuthenticator, NoopAuthenticatorError};
    use sip_core::{IncomingRequest, Layer, MayTake};
    use sip_types::Name;
    use sip_types::header::typed::{CallID, Contact, FromTo};
    use sip_types::uri::{NameAddr, SipUri};
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::pin::pin;
    use std::time::Duration;
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    /// Answers with the queued status codes, then with 401
    struct Peer {
        responses: parking_lot::Mutex<VecDeque<StatusCode>>,
        received: mpsc::UnboundedSender<Received>,
    }

    #[derive(Debug, PartialEq)]
    struct Received {
        cseq: u32,
        authorization: Vec<String>,
    }

    #[async_trait::async_trait]
    impl Layer for Peer {
        fn name(&self) -> &'static str {
            "test-peer"
        }

        async fn receive(&self, endpoint: &Endpoint, request: MayTake<'_, IncomingRequest>) {
            let mut request = request.take();

            let code = self
                .responses
                .lock()
                .pop_front()
                .unwrap_or(StatusCode::UNAUTHORIZED);

            self.received
                .send(Received {
                    cseq: request.base_headers.cseq.cseq,
                    authorization: request
                        .headers
                        .get_raw(&Name::AUTHORIZATION)
                        .map(|value| value.to_string())
                        .collect(),
                })
                .unwrap();

            let response = endpoint.create_response(&request, code, None);
            endpoint
                .create_server_tsx(&mut request)
                .respond(response)
                .await
                .unwrap();
        }
    }

    #[derive(Debug, thiserror::Error)]
    #[error("gave up")]
    struct GaveUp;

    /// Authorizes with the number of rejections it handled, gives up at rejection number `give_up_at`
    #[derive(Default)]
    struct TestAuthenticator {
        rejections: u32,
        give_up_at: Option<u32>,
    }

    impl ClientAuthenticator for TestAuthenticator {
        type Error = GaveUp;

        fn authorize_request(&mut self, request: RequestPartsMut<'_>) {
            request
                .headers
                .insert(Name::AUTHORIZATION, self.rejections.to_string());
        }

        fn handle_rejection(
            &mut self,
            rejected_request: RequestParts<'_>,
            _: ResponseParts<'_>,
        ) -> Result<(), GaveUp> {
            assert_eq!(
                rejected_request
                    .headers
                    .get_raw(&Name::AUTHORIZATION)
                    .map(|value| value.to_string())
                    .collect::<Vec<_>>(),
                [self.rejections.to_string()]
            );

            self.rejections += 1;

            if self.give_up_at == Some(self.rejections) {
                return Err(GaveUp);
            }

            Ok(())
        }
    }

    /// Starts a [`Peer`] answering with `responses`, returns its endpoint, its URI and what it receives
    async fn start_peer(
        responses: &[StatusCode],
    ) -> Result<(Endpoint, SipUri, mpsc::UnboundedReceiver<Received>), Box<dyn Error>> {
        let (received, receiver) = mpsc::unbounded_channel();

        let mut builder = Endpoint::builder();
        let transport = builder.bind_udp("127.0.0.1:0".parse()?).await?;
        builder.add_layer(Peer {
            responses: parking_lot::Mutex::new(responses.iter().copied().collect()),
            received,
        });

        Ok((
            builder.build(),
            SipUri::new(transport.bound().into()),
            receiver,
        ))
    }

    fn drain(receiver: &mut mpsc::UnboundedReceiver<Received>) -> Vec<Received> {
        let mut requests = vec![];
        while let Ok(request) = receiver.try_recv() {
            requests.push(request);
        }
        requests
    }

    /// Sends REGISTER requests to a [`Peer`] answering with `responses`, returns the result and what the peer received
    async fn send(
        authenticator: &mut TestAuthenticator,
        responses: &[StatusCode],
    ) -> Result<(Result<TsxResponse, AuthError<GaveUp>>, Vec<Received>), Box<dyn Error>> {
        timeout(Duration::from_secs(5), async {
            let (_peer, peer_uri, mut received) = start_peer(responses).await?;

            let mut endpoint_builder = Endpoint::builder();
            endpoint_builder.bind_udp("127.0.0.1:0".parse()?).await?;
            let endpoint = endpoint_builder.build();

            let mut registration = Registration::new(
                NameAddr::uri("sip:alice@example.com".parse()?),
                Contact::new(NameAddr::uri("sip:alice@127.0.0.1".parse()?)),
                peer_uri,
                Duration::from_secs(300),
            );
            let mut target = TargetTransportInfo::default();

            let result = send_request(&endpoint, &mut target, authenticator, || {
                registration.create_register(false)
            })
            .await;

            Ok((result, drain(&mut received)))
        })
        .await?
    }

    /// Dialog with the peer at `peer_uri`
    async fn dialog(
        peer_uri: SipUri,
        authenticator: SharedAuthenticator,
    ) -> Result<Dialog, Box<dyn Error>> {
        let mut builder = Endpoint::builder();
        builder.bind_udp("127.0.0.1:0".parse()?).await?;
        builder.add_layer(DialogLayer::default());

        Ok(Dialog {
            endpoint: builder.build(),
            local_cseq: 1.into(),
            local_fromto: FromTo::new(
                NameAddr::uri("sip:alice@example.com".parse()?),
                Some("local-tag".into()),
            ),
            peer_fromto: FromTo::new(
                NameAddr::uri("sip:bob@example.com".parse()?),
                Some("peer-tag".into()),
            ),
            local_contact: Contact::new(NameAddr::uri("sip:alice@127.0.0.1".parse()?)),
            peer_contact: Mutex::new(Contact::new(NameAddr::uri(peer_uri))),
            call_id: CallID::new("call-id"),
            route_set: Mutex::new(vec![]),
            security: DialogSecurity::Insecure,
            target_tp_info: Default::default(),
            authenticator,
            terminated: Default::default(),
        })
    }

    /// Sends BYE requests inside a dialog to a [`Peer`] answering with `responses`, returns the result and what the
    /// peer received
    async fn send_in_dialog(
        authenticator: SharedAuthenticator,
        responses: &[StatusCode],
    ) -> Result<
        (
            Result<TsxResponse, AuthError<AuthenticatorError>>,
            Vec<Received>,
        ),
        Box<dyn Error>,
    > {
        timeout(Duration::from_secs(5), async {
            let (_peer, peer_uri, mut received) = start_peer(responses).await?;
            let dialog = dialog(peer_uri, authenticator).await?;

            let result = dialog.send_request(|| Ok(dialog.create_bye())).await;

            Ok((result, drain(&mut received)))
        })
        .await?
    }

    fn assert_requests(requests: &[Received], count: u32) {
        assert_eq!(requests.len(), count as usize, "{requests:?}");

        let first_cseq = requests[0].cseq;

        for (i, request) in (0..).zip(requests) {
            assert_eq!(
                request,
                &Received {
                    cseq: first_cseq + i,
                    authorization: vec![i.to_string()],
                }
            );
        }
    }

    #[test]
    fn recognizes_authentication_challenges() {
        assert!(is_authentication_challenge(StatusCode::UNAUTHORIZED));
        assert!(is_authentication_challenge(
            StatusCode::PROXY_AUTHENTICATION_REQUIRED
        ));
        assert!(!is_authentication_challenge(StatusCode::FORBIDDEN));
    }

    #[tokio::test]
    async fn rejected_request_is_created_and_sent_again() -> Result<(), Box<dyn Error>> {
        let mut authenticator = TestAuthenticator::default();

        let (result, requests) = send(
            &mut authenticator,
            &[
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                StatusCode::UNAUTHORIZED,
                StatusCode::OK,
            ],
        )
        .await?;

        assert_eq!(result?.line.code, StatusCode::OK);
        assert_requests(&requests, 3);
        assert_eq!(authenticator.rejections, 2);

        Ok(())
    }

    #[tokio::test]
    async fn other_responses_are_returned() -> Result<(), Box<dyn Error>> {
        let mut authenticator = TestAuthenticator::default();

        let (result, requests) = send(&mut authenticator, &[StatusCode::FORBIDDEN]).await?;

        assert_eq!(result?.line.code, StatusCode::FORBIDDEN);
        assert_requests(&requests, 1);
        assert_eq!(authenticator.rejections, 0);

        Ok(())
    }

    #[tokio::test]
    async fn rejections_are_capped() -> Result<(), Box<dyn Error>> {
        let mut authenticator = TestAuthenticator::default();

        let (result, requests) = send(&mut authenticator, &[]).await?;

        assert!(
            matches!(result, Err(AuthError::TooManyRejections)),
            "{result:?}"
        );
        assert_requests(&requests, MAX_REJECTIONS + 1);
        assert_eq!(authenticator.rejections, MAX_REJECTIONS + 1);

        Ok(())
    }

    #[tokio::test]
    async fn authenticator_error_ends_the_request() -> Result<(), Box<dyn Error>> {
        for give_up_at in [1, MAX_REJECTIONS + 1] {
            let mut authenticator = TestAuthenticator {
                rejections: 0,
                give_up_at: Some(give_up_at),
            };

            let (result, requests) = send(&mut authenticator, &[]).await?;

            assert!(matches!(result, Err(AuthError::Auth(GaveUp))), "{result:?}");
            assert_requests(&requests, give_up_at);
        }

        Ok(())
    }

    #[tokio::test]
    async fn rejected_dialog_request_is_created_and_sent_again() -> Result<(), Box<dyn Error>> {
        let authenticator = SharedAuthenticator::new(TestAuthenticator::default());

        let (result, requests) = send_in_dialog(
            authenticator,
            &[
                StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                StatusCode::UNAUTHORIZED,
                StatusCode::OK,
            ],
        )
        .await?;

        assert_eq!(result?.line.code, StatusCode::OK);
        assert_requests(&requests, 3);

        Ok(())
    }

    #[tokio::test]
    async fn dialog_authenticator_error_can_be_downcast() -> Result<(), Box<dyn Error>> {
        let authenticator = SharedAuthenticator::new(TestAuthenticator {
            rejections: 0,
            give_up_at: Some(1),
        });

        let (result, requests) = send_in_dialog(authenticator, &[]).await?;

        let Err(AuthError::Auth(error)) = &result else {
            panic!("{result:?}");
        };
        assert!(error.0.downcast_ref::<GaveUp>().is_some(), "{error:?}");
        assert_requests(&requests, 1);

        Ok(())
    }

    #[tokio::test]
    async fn dialog_with_noop_authenticator_fails_on_a_challenge() -> Result<(), Box<dyn Error>> {
        let (result, requests) = send_in_dialog(
            SharedAuthenticator::new(NoopAuthenticator),
            &[StatusCode::UNAUTHORIZED],
        )
        .await?;

        let Err(AuthError::Auth(error)) = &result else {
            panic!("{result:?}");
        };
        assert!(
            error.0.downcast_ref::<NoopAuthenticatorError>().is_some(),
            "{error:?}"
        );
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(requests[0].authorization.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn dialog_request_is_created_once_the_target_is_free() -> Result<(), Box<dyn Error>> {
        timeout(Duration::from_secs(5), async {
            let (_peer, peer_uri, _received) = start_peer(&[StatusCode::OK]).await?;
            let dialog = dialog(peer_uri, SharedAuthenticator::new(NoopAuthenticator)).await?;
            let created = Cell::new(0);

            let target = dialog.target_tp_info.lock().await;

            let mut send = pin!(dialog.send_request(|| {
                created.set(created.get() + 1);
                Ok::<_, AuthError<AuthenticatorError>>(dialog.create_bye())
            }));

            assert!(timeout(Duration::from_millis(50), &mut send).await.is_err());
            assert_eq!(created.get(), 0);

            drop(target);

            assert_eq!(send.await?.line.code, StatusCode::OK);
            assert_eq!(created.get(), 1);

            Ok(())
        })
        .await?
    }
}
