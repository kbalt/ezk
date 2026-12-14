use crate::auth::{AuthError, AuthenticatorError, SharedAuthenticator};
use crate::media_backend::{CONTENT_TYPE_SDP, offer_failure};
use crate::{Call, MediaBackend};
use crate::{dialog::Dialog, invite::acceptor::InviteAcceptor};
use bytesstr::BytesStr;
use sdp_types::{ParseSessionDescriptionError, SessionDescription};
use sip_auth::ClientAuthenticator;
use sip_core::{Endpoint, IncomingRequest};
use sip_types::CodeKind;
use sip_types::{
    StatusCode,
    header::{
        HeaderError,
        typed::{Contact, ContentType, Warning},
    },
};
use std::str::Utf8Error;

/// Error returned by [`InboundCall::from_invite`]
#[derive(Debug, thiserror::Error)]
pub enum InboundCallFromInviteError {
    #[error("INVITE body contains invalid UTF8")]
    InvalidUtf8Body(#[source] Utf8Error),
    #[error("Failed to parse SDP in INVITE body")]
    InvalidSDP(#[source] ParseSessionDescriptionError),
    #[error("Failed to create dialog from INVITE")]
    CreateDialog(#[source] HeaderError),
}

/// Marks an incoming call that has no media backend
pub struct NoMedia;

/// A incoming call that can be accepted or declined
pub struct InboundCall<M> {
    acceptor: InviteAcceptor,
    sdp_offer: Option<SessionDescription>,
    media: M,
}

impl InboundCall<NoMedia> {
    /// Create an `InboundCall` from an INVITE request
    pub fn from_invite(
        endpoint: Endpoint,
        invite: IncomingRequest,
        contact: Contact,
    ) -> Result<Self, Box<(IncomingRequest, InboundCallFromInviteError)>> {
        let sdp_offer = if invite
            .headers
            .get_named::<ContentType>()
            .is_ok_and(|content_type| content_type == CONTENT_TYPE_SDP)
        {
            let utf8_body = match BytesStr::from_utf8_bytes(invite.body.clone()) {
                Ok(utf8_body) => utf8_body,
                Err(e) => {
                    return Err(Box::new((
                        invite,
                        InboundCallFromInviteError::InvalidUtf8Body(e),
                    )));
                }
            };

            let sdp_offer = match SessionDescription::parse(&utf8_body) {
                Ok(sdp_offer) => sdp_offer,
                Err(e) => {
                    return Err(Box::new((
                        invite,
                        InboundCallFromInviteError::InvalidSDP(e),
                    )));
                }
            };

            Some(sdp_offer)
        } else {
            None
        };

        let dialog = match Dialog::new_server(endpoint.clone(), &invite, contact) {
            Ok(dialog) => dialog,
            Err(e) => {
                return Err(Box::new((
                    invite,
                    InboundCallFromInviteError::CreateDialog(e),
                )));
            }
        };

        let acceptor = InviteAcceptor::new(dialog, invite);

        Ok(Self {
            acceptor,
            sdp_offer,
            media: NoMedia,
        })
    }

    /// Set the media backend to use for this incoming call
    pub fn with_media<M: MediaBackend>(self, media: M) -> InboundCall<M> {
        InboundCall {
            acceptor: self.acceptor,
            sdp_offer: self.sdp_offer,
            media,
        }
    }
}

impl<M> InboundCall<M> {
    /// Set the authenticator of the requests sent inside the call's dialog
    pub fn with_authenticator<A>(mut self, authenticator: A) -> Self
    where
        A: ClientAuthenticator + Send + 'static,
        A::Error: Send + Sync + 'static,
    {
        self.acceptor
            .set_authenticator(SharedAuthenticator::new(authenticator));
        self
    }

    /// Send a 100 TRYING response
    pub async fn respond_provisional(
        &mut self,
        code: StatusCode,
    ) -> Result<(), crate::invite::acceptor::Error> {
        assert_eq!(
            code.kind(),
            CodeKind::Provisional,
            "Called send_provisional with invalid status code {code:?}"
        );

        let response = self.acceptor.create_response(code, None).await?;

        self.acceptor.respond_provisional(response).await
    }

    /// Returns if the initial invite contains an SDP offer
    pub fn has_sdp_offer(&self) -> bool {
        self.sdp_offer.is_some()
    }

    /// Returns when the call has been cancelled
    pub async fn cancelled(&mut self) {
        self.acceptor.cancelled().await
    }

    /// Decline the call with the given status code and reason
    pub async fn decline(
        self,
        code: StatusCode,
        reason: Option<BytesStr>,
    ) -> Result<(), crate::invite::acceptor::Error> {
        let response = self.acceptor.create_response(code, reason).await?;
        self.acceptor.respond_failure(response).await?;
        Ok(())
    }
}

/// Error returned by [`InboundCall::accept`]
#[derive(Debug, thiserror::Error)]
pub enum AcceptCallError<M> {
    #[error(transparent)]
    Core(#[from] sip_core::Error),
    #[error("Authentication of BYE request failed")]
    Auth(#[source] AuthenticatorError),
    #[error("Authentication of BYE request was rejected too often")]
    TooManyRejections,
    #[error("Media backend failed SDP negotiation")]
    Media(#[source] M),
    #[error("Missing SDP in ACK")]
    MissingSdp,
    #[error("Failed to parse body as UTF-8, {0}")]
    InvalidUtf8Body(#[source] Utf8Error),
    #[error("Failed to parse body as SDP, {0}")]
    InvalidSdp(#[source] ParseSessionDescriptionError),
    #[error("Call was canceled by the peer")]
    Cancelled,
}

impl<M> From<AuthError<AuthenticatorError>> for AcceptCallError<M> {
    fn from(error: AuthError<AuthenticatorError>) -> Self {
        match error {
            AuthError::Core(error) => Self::Core(error),
            AuthError::Auth(error) => Self::Auth(error),
            AuthError::TooManyRejections => Self::TooManyRejections,
        }
    }
}

impl<M> From<crate::invite::acceptor::Error> for AcceptCallError<M> {
    fn from(e: crate::invite::acceptor::Error) -> Self {
        match e {
            crate::invite::acceptor::Error::Core(e) => AcceptCallError::Core(e),
            crate::invite::acceptor::Error::RequestTerminated => AcceptCallError::Cancelled,
        }
    }
}

impl<M: MediaBackend> InboundCall<M> {
    /// Accept the call and negotiate the media session
    pub async fn accept(mut self) -> Result<Call<M>, AcceptCallError<M::Error>> {
        let mut response = self.acceptor.create_response(StatusCode::OK, None).await?;

        response.msg.headers.insert_named(&CONTENT_TYPE_SDP);

        let invite_session = if let Some(sdp_offer) = self.sdp_offer {
            let sdp_response = match self.media.receive_sdp_offer(sdp_offer).await {
                Ok(sdp_response) => sdp_response,
                Err(e) => {
                    let local_contact = self.acceptor.local_contact().await?;
                    let (code, warning) = offer_failure::<M>(&e, &local_contact);
                    Self::reject(self.acceptor, code, warning).await?;
                    return Err(AcceptCallError::Media(e));
                }
            };

            response.msg.body = sdp_response.to_string().into();

            let (session, _ack) = self.acceptor.respond_success(response).await?;

            session
        } else {
            let sdp_offer = match self.media.create_sdp_offer().await {
                Ok(sdp_offer) => sdp_offer,
                Err(e) => {
                    Self::reject(self.acceptor, StatusCode::SERVER_INTERNAL_ERROR, None).await?;
                    return Err(AcceptCallError::Media(e));
                }
            };

            response.msg.body = sdp_offer.to_string().into();

            let (mut session, ack) = self.acceptor.respond_success(response).await?;

            let ack_contains_sdp = ack
                .headers
                .get_named::<ContentType>()
                .is_ok_and(|content_type| content_type == CONTENT_TYPE_SDP);

            let sdp_answer = if ack_contains_sdp {
                BytesStr::from_utf8_bytes(ack.body.clone())
                    .map_err(AcceptCallError::<M::Error>::InvalidUtf8Body)
                    .and_then(|utf8_body| {
                        SessionDescription::parse(&utf8_body).map_err(AcceptCallError::InvalidSdp)
                    })
            } else {
                Err(AcceptCallError::MissingSdp)
            };

            let result = match sdp_answer {
                Ok(sdp_answer) => self
                    .media
                    .receive_sdp_answer(sdp_answer)
                    .await
                    .map_err(AcceptCallError::Media),
                Err(e) => Err(e),
            };

            if let Err(e) = result {
                let _ = session.terminate().await;
                return Err(e);
            }

            session
        };

        Ok(Call::new(invite_session, self.media))
    }

    /// Respond to the INVITE with the failure `code` and `warning`
    async fn reject(
        acceptor: InviteAcceptor,
        code: StatusCode,
        warning: Option<Warning>,
    ) -> Result<(), AcceptCallError<M::Error>> {
        let mut response = acceptor.create_response(code, None).await?;

        if let Some(warning) = warning {
            response.msg.headers.insert_named(&warning);
        }

        acceptor.respond_failure(response).await?;
        Ok(())
    }
}
