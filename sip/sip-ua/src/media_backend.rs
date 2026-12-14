use bytesstr::BytesStr;
use sdp_types::SessionDescription;
use sip_types::StatusCode;
use sip_types::header::typed::{Contact, ContentType, WarnCode, Warning};
use sip_types::print::AppendCtx;
use std::{error::Error, fmt::Debug, future::Future};

pub(crate) const CONTENT_TYPE_SDP: ContentType =
    ContentType(BytesStr::from_static("application/sdp"));

/// SDP based media backend used by [`Call`](crate::Call), [`OutboundCall`](crate::OutboundCall) and [`InboundCall`](crate::InboundCall)
pub trait MediaBackend {
    type Error: Debug + Error;
    type Event;

    /// Returns if any media is already configured. This information is used to determine if
    /// an SDP offer is sent or requested when sending an INVITE.
    fn has_media(&self) -> bool;

    fn create_sdp_offer(
        &mut self,
    ) -> impl Future<Output = Result<SessionDescription, Self::Error>> + Send;
    fn receive_sdp_answer(
        &mut self,
        sdp: SessionDescription,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn receive_sdp_offer(
        &mut self,
        sdp: SessionDescription,
    ) -> impl Future<Output = Result<SessionDescription, Self::Error>> + Send;

    /// Warning code if the [`receive_sdp_offer`](MediaBackend::receive_sdp_offer) error refuses the offer
    fn offer_refusal(_error: &Self::Error) -> Option<WarnCode> {
        None
    }

    /// Run until a media event is received
    fn run(&mut self) -> impl Future<Output = Result<Self::Event, Self::Error>> + Send;
}

/// Status code and Warning of the response to an offer that [`MediaBackend::receive_sdp_offer`] failed with
pub(crate) fn offer_failure<M: MediaBackend>(
    error: &M::Error,
    local_contact: &Contact,
) -> (StatusCode, Option<Warning>) {
    // https://www.rfc-editor.org/rfc/rfc3261.html#section-13.3.1.3
    match M::offer_refusal(error) {
        Some(code) => {
            let agent = local_contact
                .uri
                .uri
                .host_port
                .default_print_ctx()
                .to_string();

            (
                StatusCode::NOT_ACCEPTABLE_HERE,
                Some(Warning::new(code, agent)),
            )
        }
        None => (StatusCode::SERVER_INTERNAL_ERROR, None),
    }
}
