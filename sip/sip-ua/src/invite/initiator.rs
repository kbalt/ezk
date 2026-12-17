// TODO: remove clippy allow
#![allow(clippy::large_enum_variant)]

use super::prack::{create_prack, get_rseq};
use super::session::{InviteSession, Role};
use super::timer::InitiatorTimerConfig;
use super::{Inner, InviteSessionState, InviteUsage};
use crate::auth::{AuthError, AuthenticatorError, SharedAuthenticator};
use crate::dialog::{ClientDialogBuilder, Dialog, DialogTerminated};
use bytesstr::BytesStr;
use parking_lot as pl;
use sip_core::transaction::{ClientInvTsx, TsxResponse};
use sip_core::transport::OutgoingRequest;
use sip_core::{Endpoint, Error, Request};
use sip_types::header::HeaderError;
use sip_types::header::typed::{Contact, RSeq, Refresher, Supported};
use sip_types::uri::{NameAddr, SipUri};
use sip_types::{CodeKind, Method, Name, StatusCode};
use std::collections::HashMap;
use std::future::poll_fn;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};
use tokio::sync::mpsc::error::SendError;
use tokio::sync::{Mutex, mpsc};

#[derive(Debug)]
pub enum Response {
    Provisional(TsxResponse),
    Failure(TsxResponse),
    Early(Early, TsxResponse, Option<RSeq>),
    Session(InviteSession, TsxResponse),
    EarlyEvent,
    /// The PRACK of the reliable provisional response returned before failed
    PrackFailed(PrackError),
    Finished,
}

#[derive(Debug, thiserror::Error)]
pub enum PrackError {
    #[error(transparent)]
    Core(#[from] sip_core::Error),
    #[error("Authentication of PRACK request failed")]
    Auth(#[source] AuthenticatorError),
    #[error("Authentication of PRACK request was rejected too often")]
    TooManyRejections,
    #[error("Unexpected status code {0:?}")]
    UnexpectedStatus(StatusCode),
    #[error(transparent)]
    Terminated(#[from] DialogTerminated),
}

impl From<AuthError<AuthenticatorError>> for PrackError {
    fn from(error: AuthError<AuthenticatorError>) -> Self {
        match error {
            AuthError::Core(error) => Self::Core(error),
            AuthError::Auth(error) => Self::Auth(error),
            AuthError::TooManyRejections => Self::TooManyRejections,
        }
    }
}

#[derive(Debug)]
pub struct InviteInitiator {
    dialog_builder: ClientDialogBuilder,

    transaction: Option<ClientInvTsx>,

    /// Mapping of to-tags to early dialogs created
    ///
    /// Early dialogs are created by provisional responses with a to-tag.
    /// They still need to be able to receive their respective responses
    /// from the main INVITE transaction. Responses inside an early dialog
    /// will be forwarded using the channel.
    early_list: Vec<(BytesStr, mpsc::Sender<EarlyEvent>, Weak<Dialog>)>,

    /// Map of crated sessions and the ACK reques for retransmits if another 200 OK is received
    created_sessions: HashMap<BytesStr, OutgoingRequest>,

    /// RSeq of the last in-order reliable provisional response of each early dialog
    rseqs: HashMap<BytesStr, u32>,

    /// Failure of the last PRACK, returned by the next call to [`InviteInitiator::receive`]
    prack_failure: Option<PrackError>,

    pub support_timer: bool,
    pub support_100rel: bool,

    pub timer_config: InitiatorTimerConfig,
}

impl InviteInitiator {
    pub fn new(
        endpoint: Endpoint,
        local_addr: NameAddr,
        local_contact: Contact,
        target: SipUri,
    ) -> Self {
        let dialog = ClientDialogBuilder::new(endpoint, local_addr, local_contact, target);

        Self {
            dialog_builder: dialog,
            transaction: None,
            early_list: vec![],
            created_sessions: HashMap::new(),
            rseqs: HashMap::new(),
            prack_failure: None,
            support_timer: true,
            support_100rel: true,
            timer_config: InitiatorTimerConfig {
                expires_secs: None,
                refresher: Refresher::Unspecified,
                expires_secs_min: 90,
            },
        }
    }

    /// Set the authenticator of the requests sent inside the dialogs created by this initiator
    pub fn set_authenticator(&mut self, authenticator: SharedAuthenticator) {
        self.dialog_builder.authenticator = authenticator;
    }

    pub fn create_invite(&mut self) -> Request {
        let mut request = self.dialog_builder.create_request(Method::INVITE, None);

        if self.support_100rel {
            let prov_rel_str = BytesStr::from_static("100rel");
            request.headers.insert_named(&Supported(prov_rel_str));
        }

        if self.support_timer {
            self.timer_config.populate_request(&mut request);
        }

        request
    }

    pub async fn send_invite(&mut self, request: Request) -> Result<(), sip_core::Error> {
        let transaction = self
            .dialog_builder
            .endpoint
            .send_invite(request, &mut self.dialog_builder.target_tp_info)
            .await?;

        self.transaction = Some(transaction);

        Ok(())
    }

    /// Cancel the INVITE and wait for its final response, a session it creates is acknowledged and terminated
    pub async fn cancel(mut self) -> Result<(), AuthError<AuthenticatorError>> {
        self.transaction
            .as_mut()
            .expect("must send invite before calling cancel")
            .cancel()
            .await?;

        loop {
            match self.receive().await? {
                Response::Provisional(..)
                | Response::Early(..)
                | Response::EarlyEvent
                | Response::PrackFailed(..) => {}
                Response::Session(mut session, ..) => {
                    let ack = self.create_ack(&session).await?;
                    self.acknowledge(&session, ack).await?;

                    tokio::spawn(self.terminate_remaining_sessions());

                    session.terminate().await?;
                    return Ok(());
                }
                Response::Failure(..) | Response::Finished => return Ok(()),
            }
        }
    }

    /// Acknowledge and terminate every further session of the INVITE until its transaction is finished
    pub async fn terminate_remaining_sessions(mut self) {
        while let Ok(response) = self.receive().await {
            match response {
                Response::Provisional(..)
                | Response::Early(..)
                | Response::EarlyEvent
                | Response::PrackFailed(..) => {}
                Response::Session(mut session, ..) => {
                    if let Ok(ack) = self.create_ack(&session).await
                        && self.acknowledge(&session, ack).await.is_ok()
                    {
                        tokio::spawn(async move { session.terminate().await });
                    }
                }
                Response::Failure(..) | Response::Finished => return,
            }
        }
    }

    pub fn transaction(&self) -> Option<&ClientInvTsx> {
        self.transaction.as_ref()
    }

    /// Set the ACK request for a session this initiator returned. This ACK will be retransmitted if a response is received again for the session
    pub fn set_acknowledge(&mut self, session: &InviteSession, ack: OutgoingRequest) {
        self.created_sessions.insert(
            session
                .dialog
                .peer_fromto
                .tag
                .clone()
                .expect("peer From/To header has to have a tag"),
            ack,
        );
    }

    /// Create the ACK of the 2xx response that created `session`
    pub async fn create_ack(&self, session: &InviteSession) -> Result<OutgoingRequest, Error> {
        let transaction = self
            .transaction
            .as_ref()
            .expect("must send invite before calling create_ack");

        super::create_ack(&session.dialog, &transaction.request().msg).await
    }

    /// Send `ack` for `session`, it is sent again for every retransmission of the session's 2xx response
    pub async fn acknowledge(
        &mut self,
        session: &InviteSession,
        mut ack: OutgoingRequest,
    ) -> Result<(), Error> {
        self.dialog_builder
            .endpoint
            .send_outgoing_request(&mut ack)
            .await?;

        self.set_acknowledge(session, ack);

        Ok(())
    }

    pub async fn receive(&mut self) -> Result<Response, Error> {
        if let Some(error) = self.prack_failure.take() {
            return Ok(Response::PrackFailed(error));
        }

        let transaction = self
            .transaction
            .as_mut()
            .expect("must send invite before calling receive");

        loop {
            let response = match transaction.receive().await? {
                Some(response) => response,
                None => return Ok(Response::Finished),
            };

            let code = response.line.code.into_u16();

            if code <= 100 {
                // 100 Trying, cannot create dialog - just return
                return Ok(Response::Provisional(response));
            }

            if code >= 300 {
                for (_, early, _) in self.early_list.drain(..) {
                    if early.send(EarlyEvent::Terminate).await.is_err() {
                        log::warn!(
                            "failed to forward termination event, receiver of early dropped"
                        );
                    }
                }

                return Ok(Response::Failure(response));
            }

            // Verify that there's a to-tag set
            let Some(to_tag) = response.base_headers.to.tag.as_ref() else {
                if code < 200 {
                    // Cannot create an early dialog without a to-tag
                    return Ok(Response::Provisional(response));
                }

                log::warn!("Cannot handle success response without To-tag, ignoring");
                continue;
            };

            // Retransmit ACK if we already created a session with that to-tag
            if let Some(ack) = self.created_sessions.get_mut(to_tag) {
                self.dialog_builder
                    .endpoint
                    .send_outgoing_request(ack)
                    .await?;
                continue;
            }

            let rseq = match code {
                101..=199 => get_rseq(&response),
                _ => None,
            };

            if let Some(rseq) = &rseq {
                // https://www.rfc-editor.org/rfc/rfc3262.html#section-4
                if self
                    .rseqs
                    .get(to_tag)
                    .is_some_and(|last| rseq.0 != last.wrapping_add(1))
                {
                    // Retransmitted or out of order
                    continue;
                }

                self.rseqs.insert(to_tag.clone(), rseq.0);
            }

            let mut unacknowledged_rseq = rseq.clone();

            // Forward the response to the early dialog of its tag, unless that early dialog was dropped
            let response = match self.early_list.iter().position(|(tag, ..)| tag == to_tag) {
                Some(index) => {
                    if let Some(rseq) = &unacknowledged_rseq
                        && let Some(dialog) = self.early_list[index].2.upgrade()
                    {
                        // https://www.rfc-editor.org/rfc/rfc6141.html#section-4.9
                        dialog.update_peer_contact(&response.headers)?;

                        self.prack_failure = send_prack(&dialog, &response, rseq).await.err();
                        unacknowledged_rseq = None;
                    }

                    match self.early_list[index]
                        .1
                        .send(EarlyEvent::Response(response))
                        .await
                    {
                        Ok(()) => return Ok(Response::EarlyEvent),
                        Err(SendError(EarlyEvent::Response(response))) => {
                            self.early_list.swap_remove(index);
                            response
                        }
                        Err(SendError(EarlyEvent::Terminate)) => unreachable!(),
                    }
                }
                None => response,
            };

            match code {
                101..=199 => {
                    if !response.headers.contains(&Name::CONTACT) {
                        // Cannot create an early dialog when the contact is missing
                        return Ok(Response::Provisional(response));
                    }

                    let early = self.create_early_dialog(&response)?;

                    if let Some(rseq) = &unacknowledged_rseq {
                        let dialog = early.dialog.as_ref().expect("early dialog has a dialog");
                        self.prack_failure = send_prack(dialog, &response, rseq).await.err();
                    }

                    return Ok(Response::Early(early, response, rseq));
                }
                200..=299 => {
                    let session = self.create_session(&response)?;

                    return Ok(Response::Session(session, response));
                }
                _ => unreachable!(),
            }
        }
    }

    fn create_early_dialog(&mut self, response: &TsxResponse) -> Result<Early, HeaderError> {
        let dialog = Arc::new(self.dialog_builder.create_dialog_from_response(response)?);
        let to_tag = dialog.peer_fromto.tag.clone().unwrap();

        let (tx, response_rx) = mpsc::channel(4);

        self.early_list.push((to_tag, tx, Arc::downgrade(&dialog)));

        Ok(Early {
            endpoint: self.dialog_builder.endpoint.clone(),
            dialog: Some(dialog),
            response_rx,
            timer_config: self.timer_config,
        })
    }

    fn create_session(&mut self, response: &TsxResponse) -> Result<InviteSession, HeaderError> {
        let dialog = self.dialog_builder.create_dialog_from_response(response)?;

        let (evt_sink, usage_events) = mpsc::channel(4);

        let supported = response
            .headers
            .get_named::<Vec<Supported>>()
            .unwrap_or_default();

        let peer_supports_timer = supported.iter().any(|ext| ext.0 == "timer");
        let peer_supports_100rel = supported.iter().any(|ext| ext.0 == "100rel");

        let inner = Arc::new(Inner {
            state: Mutex::new(InviteSessionState::Established { evt_sink }),
            terminated: dialog.terminated.clone(),
            peer_supports_timer,
            peer_supports_100rel,
            awaited_ack: pl::Mutex::new(None),
            awaited_prack: pl::Mutex::new(None),
        });

        let usage_guard = dialog.register_usage(InviteUsage {
            inner: inner.clone(),
        });

        let session_timer = self.timer_config.create_timer_from_response(response)?;

        Ok(InviteSession::new(
            self.dialog_builder.endpoint.clone(),
            inner,
            Role::Uac,
            usage_events,
            session_timer,
            usage_guard,
            Arc::new(dialog),
        ))
    }
}

/// Send the PRACK of the reliable provisional `response` and wait for its final response
async fn send_prack(
    dialog: &Dialog,
    response: &TsxResponse,
    rseq: &RSeq,
) -> Result<(), PrackError> {
    let prack_response = dialog
        .send_request(|| Ok::<_, PrackError>(create_prack(dialog, response, rseq.0)?))
        .await?;

    match prack_response.line.code.kind() {
        CodeKind::Success => Ok(()),
        _ => Err(PrackError::UnexpectedStatus(prack_response.line.code)),
    }
}

#[derive(Debug)]
enum EarlyEvent {
    Response(TsxResponse),
    Terminate,
}

#[derive(Debug)]
pub struct Early {
    endpoint: Endpoint,
    dialog: Option<Arc<Dialog>>,

    response_rx: mpsc::Receiver<EarlyEvent>,

    timer_config: InitiatorTimerConfig,
}

#[derive(Debug)]
pub enum EarlyResponse {
    Provisional(TsxResponse, Option<RSeq>),
    Success(InviteSession, TsxResponse),
    Terminated,
}

impl Early {
    pub fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<Result<EarlyResponse, Error>> {
        match ready!(self.response_rx.poll_recv(cx)).expect("dropped initiator") {
            EarlyEvent::Response(response) => match response.line.code.into_u16() {
                101..=199 => {
                    let rseq = get_rseq(&response);

                    Poll::Ready(Ok(EarlyResponse::Provisional(response, rseq)))
                }
                200..=299 => {
                    let session = self.create_session(&response)?;

                    Poll::Ready(Ok(EarlyResponse::Success(session, response)))
                }
                _ => unreachable!("initiator only forwards messages with 101..=299 status"),
            },
            EarlyEvent::Terminate => Poll::Ready(Ok(EarlyResponse::Terminated)),
        }
    }

    fn create_session(&mut self, response: &TsxResponse) -> Result<InviteSession, Error> {
        let dialog = self.dialog.as_ref().unwrap();

        // https://www.rfc-editor.org/rfc/rfc6141.html#section-4.9
        dialog.update_peer_contact(&response.headers)?;
        dialog.update_route_set(&response.headers);

        let (evt_sink, usage_events) = mpsc::channel(4);

        let supported = response
            .headers
            .get_named::<Vec<Supported>>()
            .unwrap_or_default();

        let peer_supports_timer = supported.iter().any(|ext| ext.0 == "timer");
        let peer_supports_100rel = supported.iter().any(|ext| ext.0 == "100rel");

        let inner = Arc::new(Inner {
            state: Mutex::new(InviteSessionState::Established { evt_sink }),
            terminated: dialog.terminated.clone(),
            peer_supports_timer,
            peer_supports_100rel,
            awaited_ack: pl::Mutex::new(None),
            awaited_prack: pl::Mutex::new(None),
        });

        let usage_guard = dialog.register_usage(InviteUsage {
            inner: inner.clone(),
        });

        let session_timer = self.timer_config.create_timer_from_response(response)?;

        Ok(InviteSession::new(
            self.endpoint.clone(),
            inner,
            Role::Uac,
            usage_events,
            session_timer,
            usage_guard,
            self.dialog.take().unwrap(),
        ))
    }

    pub async fn receive(&mut self) -> Result<EarlyResponse, Error> {
        poll_fn(|cx| self.poll_receive(cx)).await
    }
}
