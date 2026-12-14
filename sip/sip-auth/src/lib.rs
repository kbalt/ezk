use sip_types::Headers;
use sip_types::msg::{RequestLine, StatusLine};
use std::error::Error;
use std::fmt::Debug;

mod digest;

pub use digest::{DigestAuthenticator, DigestCredentials, DigestError, DigestUser};

/// SIP request authenticator
pub trait ClientAuthenticator {
    type Error: Error + Debug;

    /// Add the authorization for this request, must be called for every request sent
    ///
    /// Implementations like Digest will do nothing here before receiving a rejection response
    fn authorize_request(&mut self, request: RequestPartsMut<'_>);

    /// Handle a rejection request
    ///
    /// Must return an error when no more requests should be sent
    fn handle_rejection(
        &mut self,
        rejected_request: RequestParts<'_>,
        reject_response: ResponseParts<'_>,
    ) -> Result<(), Self::Error>;
}

/// Information about the request that has to be authenticated
#[derive(Debug, Clone, Copy)]
pub struct RequestParts<'s> {
    pub line: &'s RequestLine,
    pub headers: &'s Headers,
    pub body: &'s [u8],
}

/// Request that gets authorized
pub struct RequestPartsMut<'s> {
    pub line: &'s RequestLine,
    pub headers: &'s mut Headers,
    pub body: &'s [u8],
}

/// Information about the response that rejection the authentication
pub struct ResponseParts<'s> {
    pub line: &'s StatusLine,
    pub headers: &'s Headers,
    pub body: &'s [u8],
}

#[derive(Debug, Clone, Copy)]
pub struct NoopAuthenticator;

#[derive(Debug, thiserror::Error)]
#[error("Request was rejected and no authenticator was set")]
pub struct NoopAuthenticatorError;

impl ClientAuthenticator for NoopAuthenticator {
    type Error = NoopAuthenticatorError;

    fn authorize_request(&mut self, _request: RequestPartsMut<'_>) {}

    fn handle_rejection(
        &mut self,
        _rejected_request: RequestParts<'_>,
        _reject_response: ResponseParts<'_>,
    ) -> Result<(), Self::Error> {
        Err(NoopAuthenticatorError)
    }
}
