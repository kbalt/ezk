use super::timer::SessionTimer;
use super::{Inner, InviteSessionState};
use crate::auth::{AuthError, AuthenticatorError, RequestAuth};
use crate::dialog::{Dialog, DialogTerminated, UsageGuard};
use crate::invite::AwaitedAck;
use sip_core::transaction::consts::T4;
use sip_core::transaction::{ClientInvTsx, ServerInvTsx, TsxResponse};
use sip_core::transport::{OutgoingRequest, OutgoingResponse};
use sip_core::{Endpoint, IncomingRequest, Result};
use sip_types::header::typed::Refresher;
use sip_types::{CodeKind, Method, StatusCode};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::select;
use tokio::sync::mpsc::{self, Receiver};
use tokio::sync::oneshot;

#[derive(Debug, Clone, Copy)]
pub enum Role {
    Uac,
    Uas,
}

#[derive(Debug)]
pub struct InviteSession {
    pub endpoint: Endpoint,
    inner: Arc<Inner>,

    pub role: Role,

    /// Receiver side of dialog-usage events
    usage_events: Receiver<UsageEvent>,

    pub session_timer: SessionTimer,

    // drop usage before dialog
    //
    // Shared so `terminate()` can keep the usage registered after the session
    // is dropped (see `linger_after_bye`).
    usage_guard: Arc<UsageGuard>,
    pub dialog: Arc<Dialog>,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionRefreshError {
    #[error(transparent)]
    Core(#[from] sip_core::Error),
    #[error("Authentication of INVITE request failed")]
    Auth(#[source] AuthenticatorError),
    #[error("Authentication of INVITE request was rejected too often")]
    TooManyRejections,
    #[error("Unexpected status code {0:?}")]
    UnexpectedStatus(StatusCode),
    #[error(transparent)]
    Terminated(#[from] DialogTerminated),
}

impl From<AuthError<AuthenticatorError>> for SessionRefreshError {
    fn from(error: AuthError<AuthenticatorError>) -> Self {
        match error {
            AuthError::Core(error) => Self::Core(error),
            AuthError::Auth(error) => Self::Auth(error),
            AuthError::TooManyRejections => Self::TooManyRejections,
        }
    }
}

#[allow(clippy::large_enum_variant)] // TODO address this
pub enum InviteSessionEvent {
    RefreshNeeded,
    Notify(IncomingRequest),
    ReInviteReceived(ReInviteReceived),
    /// The BYE has already been answered with 200 OK,
    /// the request is provided for inspection only.
    Bye(IncomingRequest),
    Terminated,
}

pub struct ReInviteReceived {
    pub invite: IncomingRequest,
    pub transaction: ServerInvTsx,
}

impl ReInviteReceived {
    /// Respond with a successful response, returns the received ACK request
    pub async fn respond_success(
        self,
        invite_session: &mut InviteSession,
        response: OutgoingResponse,
    ) -> Result<IncomingRequest> {
        // https://www.rfc-editor.org/rfc/rfc6141.html#section-4.6
        invite_session
            .dialog
            .update_peer_contact(&self.invite.headers)?;

        let (ack_sender, ack_recv) = oneshot::channel();

        *invite_session.inner.awaited_ack.lock() = Some(AwaitedAck {
            cseq: self.invite.base_headers.cseq.cseq,
            ack_sender,
        });

        let accepted = self.transaction.respond_success(response).await?;

        super::receive_ack(accepted, ack_recv).await
    }
}

impl InviteSession {
    pub(super) fn new(
        endpoint: Endpoint,
        inner: Arc<Inner>,
        role: Role,
        usage_events: mpsc::Receiver<UsageEvent>,
        session_timer: SessionTimer,
        usage_guard: UsageGuard,
        dialog: Arc<Dialog>,
    ) -> Self {
        Self {
            endpoint,
            inner,
            role,
            usage_events,
            session_timer,
            usage_guard: Arc::new(usage_guard),
            dialog,
        }
    }

    pub async fn run(&mut self) -> Result<InviteSessionEvent, AuthError<AuthenticatorError>> {
        select! {
            _ = self.session_timer.wait() => {
               self.handle_session_timer().await
            }
            event = self.usage_events.recv() => {
                Ok(self.handle_usage_event(event).await?)
            }
        }
    }

    /// Send a BYE and return its final response, `None` if the session was already terminated
    pub async fn terminate(
        &mut self,
    ) -> Result<Option<TsxResponse>, AuthError<AuthenticatorError>> {
        let state = self.inner.set_terminated().await;

        // https://www.rfc-editor.org/rfc/rfc3261.html#section-15.1.1
        if !matches!(state, InviteSessionState::Established { .. }) {
            return Ok(None);
        }

        let response = self
            .dialog
            .send_request(|| Ok::<_, AuthError<AuthenticatorError>>(self.dialog.create_bye()))
            .await?;

        let sent_over_udp = response.tp_info.transport.is_udp();

        if sent_over_udp {
            self.linger_after_bye();
        }

        Ok(Some(response))
    }

    /// Keep the dialog and INVITE usage alive after our BYE transaction completed.
    ///
    /// Over unreliable transports the BYE client transaction stays in its
    /// Completed state for T4 (RFC 3261 §17.1.2.2, Timer K). RFC 5407 §2 calls
    /// this the Mortal state, in which a BYE "can be accepted".
    /// We keep the dialog until then so a crossed BYE gets that 200 OK even if
    /// the application drops the session right after `terminate()` returns.
    /// Otherwise it would get a 481, or a 404 if the application still holds
    /// the dialog.
    fn linger_after_bye(&self) {
        let usage_guard = self.usage_guard.clone();
        let dialog = self.dialog.clone();

        tokio::spawn(async move {
            tokio::time::sleep(T4).await;

            // drop usage before dialog
            drop(usage_guard);
            drop(dialog);
        });
    }

    async fn handle_usage_event(&mut self, evt: Option<UsageEvent>) -> Result<InviteSessionEvent> {
        let evt = if let Some(evt) = evt {
            evt
        } else {
            // Usage events channel has been dropped,
            // because the state was set to Terminated.
            return Ok(InviteSessionEvent::Terminated);
        };

        match evt {
            UsageEvent::Notify(mut incoming_request) => {
                // Always respond with 200 OK
                let transaction = self.endpoint.create_server_tsx(&mut incoming_request);
                let response =
                    self.dialog
                        .create_response(&incoming_request, StatusCode::OK, None)?;
                transaction.respond(response).await?;

                Ok(InviteSessionEvent::Notify(incoming_request))
            }
            UsageEvent::Bye(request) => Ok(InviteSessionEvent::Bye(request)),
            UsageEvent::ReInvite(mut invite) => {
                self.session_timer.reset();

                let transaction = self.endpoint.create_server_inv_tsx(&mut invite);

                Ok(InviteSessionEvent::ReInviteReceived(ReInviteReceived {
                    invite,
                    transaction,
                }))
            }
        }
    }

    async fn handle_session_timer(
        &mut self,
    ) -> Result<InviteSessionEvent, AuthError<AuthenticatorError>> {
        match (self.role, self.session_timer.refresher) {
            (_, Refresher::Unspecified) => unreachable!(),
            (Role::Uac, Refresher::Uac) | (Role::Uas, Refresher::Uas) => {
                // We are responsible for the refresh
                // Timer expired meaning we are responsible for refresh now
                self.session_timer.reset();

                Ok(InviteSessionEvent::RefreshNeeded)
            }
            (Role::Uac, Refresher::Uas) | (Role::Uas, Refresher::Uac) => {
                // Peer is responsible for refresh
                // Timer expired meaning we didn't get a RE-INVITE
                self.terminate().await?;
                Ok(InviteSessionEvent::Terminated)
            }
        }
    }

    pub async fn refresh(&mut self) -> Result<(), SessionRefreshError> {
        self.session_timer.reset();

        let mut authenticator = self.dialog.authenticator.clone();
        let mut auth = RequestAuth::default();

        'authorize: loop {
            let mut transaction = {
                let mut target_tp_info = self.dialog.target_tp_info.lock().await;

                let mut invite = self.dialog.create_request(Method::INVITE)?;
                self.session_timer.populate_refresh(&mut invite);

                auth.authorize(&mut authenticator, &mut invite);

                self.endpoint
                    .send_invite(invite, &mut target_tp_info)
                    .await?
            };

            while let Some(response) = transaction.receive().await? {
                match response.line.code.kind() {
                    CodeKind::Provisional => { /* ignore */ }
                    CodeKind::Success => {
                        // https://www.rfc-editor.org/rfc/rfc6141.html#section-4.7
                        self.dialog
                            .update_peer_contact(&response.headers)
                            .map_err(sip_core::Error::from)?;

                        let mut ack =
                            super::create_ack(&self.dialog, &transaction.request().msg).await?;

                        self.endpoint
                            .send_outgoing_request(&mut ack)
                            .await
                            .map_err(sip_core::Error::from)?;

                        tokio::spawn(acknowledge_retransmissions(
                            self.endpoint.clone(),
                            transaction,
                            ack,
                        ));

                        return Ok(());
                    }
                    _ => {
                        if auth.handle_response(
                            &mut authenticator,
                            &transaction.request().msg,
                            &response,
                        )? {
                            continue 'authorize;
                        }

                        return Err(SessionRefreshError::UnexpectedStatus(response.line.code));
                    }
                }
            }

            return Ok(());
        }
    }

    pub async fn handle_reinvite_success(
        &mut self,
        event: ReInviteReceived,
        response: OutgoingResponse,
    ) -> Result<IncomingRequest> {
        event.respond_success(self, response).await
    }
}

impl Drop for InviteSession {
    fn drop(&mut self) {
        self.dialog.terminated.store(true, Ordering::SeqCst);
    }
}

async fn acknowledge_retransmissions(
    endpoint: Endpoint,
    mut transaction: ClientInvTsx,
    mut ack: OutgoingRequest,
) {
    while let Ok(Some(response)) = transaction.receive().await {
        if let CodeKind::Success = response.line.code.kind() {
            let _ = endpoint.send_outgoing_request(&mut ack).await;
        }
    }
}

pub(super) enum UsageEvent {
    Notify(IncomingRequest),
    ReInvite(IncomingRequest),
    Bye(IncomingRequest),
}
