use super::consts::{T1, T2};
use super::key::TsxKey;
use super::{TsxRegistration, TsxResponse};
use crate::error::Error;
use crate::transaction::consts::T4;
use crate::transport::{OutgoingRequest, TargetTransportInfo};
use crate::{Endpoint, Request, Result};
use sip_types::{CodeKind, Method};
use std::time::{Duration, Instant};
use tokio::time::timeout_at;

/// Client non-INVITE transaction. Used to receive responses to a sent request.
///
/// Dropping it prematurely may result in an invalid transaction and it cannot be guaranteed
/// that the peer has received the request, as the transaction is also responsible
/// for retransmitting the original request until a final response is received or the
/// timeout is triggered.
#[must_use]
#[derive(Debug)]
pub struct ClientTsx {
    registration: Option<TsxRegistration>,
    request: OutgoingRequest,
    timeout: Instant,
    /// Timer E, retransmits the request over unreliable transports
    retransmit_at: Instant,
    retransmit_interval: Duration,
    state: State,
}

#[derive(Debug)]
enum State {
    Init,
    Proceeding,
    Completed,
    Terminated,
}

impl ClientTsx {
    /// Internal: Used by [Endpoint::send_request]
    pub(crate) async fn send(
        endpoint: Endpoint,
        request: Request,
        target: &mut TargetTransportInfo,
    ) -> Result<Self> {
        let method = request.line.method.clone();

        assert!(
            !matches!(method, Method::INVITE | Method::ACK),
            "tried to create client transaction from {method} request"
        );

        let mut request = endpoint.create_outgoing(request, target).await?;

        let registration =
            TsxRegistration::create(endpoint, TsxKey::client(&method, &request.parts.transport));

        let via = registration.endpoint.create_via(
            &request.parts.transport,
            &registration.tsx_key,
            target.via_host_port.clone(),
        );

        request.msg.headers.insert_named_front(&via);

        Self::send_registered(registration, request).await
    }

    /// Internal: Send `request`, which already carries the Via of `registration`
    pub(crate) async fn send_registered(
        registration: TsxRegistration,
        mut request: OutgoingRequest,
    ) -> Result<Self> {
        registration
            .endpoint
            .send_outgoing_request(&mut request)
            .await?;

        let now = Instant::now();

        Ok(Self {
            registration: Some(registration),
            request,
            timeout: now + T1 * 64,
            retransmit_at: now + T1,
            retransmit_interval: T1,
            state: State::Init,
        })
    }

    /// Returns the request the transaction was created from
    pub fn request(&self) -> &OutgoingRequest {
        &self.request
    }

    /// Receive one or more responses
    ///
    /// Must be called until a final response or error is returned.
    ///
    /// # Panics
    /// After receiving the final response this function will panic if called again.
    /// This is due to it needing to move out some internal state to a new task.
    pub async fn receive(&mut self) -> Result<TsxResponse> {
        let registration = if let Some(registration) = &mut self.registration {
            registration
        } else {
            // TODO: This is not a nice API :/
            panic!("transaction already received a final response");
        };

        match self.state {
            State::Init | State::Proceeding if !self.request.parts.transport.is_reliable() => {
                loop {
                    let receive =
                        timeout_at(self.retransmit_at.into(), registration.receive_response());

                    match timeout_at(self.timeout.into(), receive).await {
                        Ok(Ok(msg)) => return self.handle_msg(msg),
                        Ok(Err(_)) => {
                            // retransmit
                            registration
                                .endpoint
                                .send_outgoing_request(&mut self.request)
                                .await?;

                            self.retransmit_interval = match self.state {
                                State::Proceeding => T2,
                                _ => (self.retransmit_interval * 2).min(T2),
                            };
                            self.retransmit_at = Instant::now() + self.retransmit_interval;
                        }
                        Err(_) => return Err(Error::RequestTimedOut),
                    }
                }
            }
            State::Init | State::Proceeding => {
                match timeout_at(self.timeout.into(), registration.receive_response()).await {
                    Ok(msg) => self.handle_msg(msg),
                    Err(_) => Err(Error::RequestTimedOut),
                }
            }
            State::Completed | State::Terminated => {
                panic!("transaction already received a final response");
            }
        }
    }

    /// Calls [`ClientTsx::receive`] and discards all provisional responses
    /// until it receives the final one, returning it.
    pub async fn receive_final(&mut self) -> Result<TsxResponse> {
        loop {
            let response = self.receive().await?;

            if let CodeKind::Provisional = response.line.code.kind() {
                // ignore
                continue;
            }

            return Ok(response);
        }
    }

    fn handle_msg(&mut self, response: TsxResponse) -> Result<TsxResponse> {
        match response.line.code.kind() {
            CodeKind::Provisional => {
                self.state = State::Proceeding;
            }
            _ => {
                let mut registration = self.registration.take().expect("already checked");

                if self.request.parts.transport.is_reliable() {
                    self.state = State::Terminated;
                } else {
                    self.state = State::Completed;

                    // TODO can this be handled via tsx-registration instead of spawning a new task
                    tokio::spawn(async move {
                        let timeout = Instant::now() + T4;

                        while timeout_at(timeout.into(), registration.receive())
                            .await
                            .is_ok()
                        {
                            // toss incoming messages, just keep registration alive
                        }
                    });
                }
            }
        }

        Ok(response)
    }
}
