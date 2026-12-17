use self::layer::DialogEntry;
use crate::auth::{AuthError, AuthenticatorError, RequestAuth, SharedAuthenticator};
use crate::util::{random_sequence_number, random_string};
use bytesstr::BytesStr;
use parking_lot as pl;
use sip_auth::NoopAuthenticator;
use sip_core::transaction::TsxResponse;
use sip_core::transport::{OutgoingResponse, TargetTransportInfo, TpHandle};
use sip_core::{Endpoint, IncomingRequest, Request, Result};
use sip_types::header::HeaderError;
use sip_types::header::typed::{CSeq, CallID, Contact, FromTo, MaxForwards, Routing};
use sip_types::uri::SipUri;
use sip_types::{Headers, Method, Name, StatusCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use tokio::sync::Mutex;

mod client_builder;
mod key;
mod layer;

pub use client_builder::ClientDialogBuilder;
pub use key::DialogKey;
pub use layer::{DialogLayer, Usage, UsageGuard, register_usage};

#[derive(Debug)]
pub struct Dialog {
    pub endpoint: Endpoint,

    /// Local CSeq number, increments with every request constructed using this dialog
    pub(crate) local_cseq: AtomicU32,

    /// From header used to construct requests inside the dialog
    ///
    /// All dialog code assumes that the tag is some
    pub local_fromto: FromTo,

    /// To header used to construct requests inside the dialog
    ///
    /// Tag may be `None` to provide backwards compatibility
    pub peer_fromto: FromTo,

    /// Local Contact header, used to construct requests inside the dialog
    pub local_contact: Contact,

    /// Remote Contact header, used to construct requests inside the dialog
    /// as its the target URI.
    pub peer_contact: pl::Mutex<Contact>,

    /// CallID of the Dialog which is part of the dialog key
    pub call_id: CallID,

    /// Dialog's Route set, must be set with every request
    pub route_set: pl::Mutex<Vec<Routing>>,

    /// Transport security the dialog was created with
    pub security: DialogSecurity,

    /// Target of the dialog peer
    pub target_tp_info: Mutex<TargetTransportInfo>,

    /// Authenticator of the requests sent inside the dialog
    pub authenticator: SharedAuthenticator,

    /// Set once the invite usage of the dialog has ended
    pub(crate) terminated: Arc<AtomicBool>,
}

/// The invite usage of the dialog has ended
#[derive(Debug, thiserror::Error)]
#[error("the invite usage of the dialog has ended")]
pub struct DialogTerminated;

impl Dialog {
    /// Create a dialog from an incoming request (may be early)
    pub fn new_server(
        endpoint: Endpoint,
        request: &IncomingRequest,
        local_contact: Contact,
    ) -> Result<Self, HeaderError> {
        if request.base_headers.from.tag.is_none() {
            return Err(HeaderError::malformed_adhoc(
                Name::FROM,
                "missing tag parameter",
            ));
        }

        let route_set: Vec<Routing> = request.headers.get(Name::RECORD_ROUTE).unwrap_or_default();

        // https://www.rfc-editor.org/rfc/rfc3261.html#section-12.1.1
        let security = DialogSecurity::new(request.tp_info.transport.is_tls(), &request.line.uri);

        let peer_contact = request.headers.get_named()?;
        security.check_contact(&peer_contact)?;

        let mut dialog = Self {
            endpoint,
            local_cseq: random_sequence_number().into(),
            local_fromto: request.base_headers.to.clone(),
            peer_fromto: request.base_headers.from.clone(),
            local_contact,
            peer_contact: pl::Mutex::new(peer_contact),
            call_id: request.base_headers.call_id.clone(),
            route_set: pl::Mutex::new(route_set),
            security,
            target_tp_info: Default::default(),
            authenticator: SharedAuthenticator::new(NoopAuthenticator),
            terminated: Default::default(),
        };

        dialog.local_fromto.tag = Some(random_string());

        let entry = DialogEntry::new(Some(request.base_headers.cseq.cseq), security);
        dialog
            .endpoint
            .layer::<DialogLayer>()
            .dialogs
            .lock()
            .insert(dialog.key(), entry);

        Ok(dialog)
    }

    pub fn register_usage<U: Usage>(&self, usage: U) -> UsageGuard {
        register_usage(self.endpoint.clone(), self.key(), usage).expect("called by the dialog")
    }

    /// Create a key that the dialog can be identified with
    pub fn key(&self) -> DialogKey {
        DialogKey {
            call_id: self.call_id.0.clone(),
            peer_tag: self.peer_fromto.tag.clone(),
            local_tag: self.local_fromto.tag.clone().unwrap(),
        }
    }

    /// Replace the remote target with the Contact in `headers`, if present
    pub fn update_peer_contact(&self, headers: &Headers) -> Result<(), HeaderError> {
        if let Some(contact) = headers.try_get_named::<Contact>() {
            let contact = contact?;
            self.security.check_contact(&contact)?;
            *self.peer_contact.lock() = contact;
        }

        Ok(())
    }

    /// Replace the route set with the Record-Route of the response `headers`, in reverse order
    pub fn update_route_set(&self, headers: &Headers) {
        *self.route_set.lock() = client_builder::client_route_set(headers);
    }

    /// Returns true once the invite usage of the dialog has ended
    pub fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::SeqCst)
    }

    /// Create a request with the next CSeq number, create and send it while `target_tp_info` is locked
    pub fn create_request(&self, method: Method) -> Result<Request, DialogTerminated> {
        if self.is_terminated() {
            return Err(DialogTerminated);
        }

        Ok(self.create_request_with_cseq(method, self.next_cseq()))
    }

    /// Create the BYE that ends the invite usage
    pub(crate) fn create_bye(&self) -> Request {
        self.create_request_with_cseq(Method::BYE, self.next_cseq())
    }

    fn next_cseq(&self) -> u32 {
        self.local_cseq
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    pub(crate) fn create_request_with_cseq(&self, method: Method, cseq: u32) -> Request {
        let mut request = Request::new(method.clone(), self.peer_contact.lock().uri.uri.clone());

        let cseq = CSeq::new(cseq, method.clone());

        request.headers.insert_type(Name::FROM, &self.local_fromto);
        request.headers.insert_type(Name::TO, &self.peer_fromto);
        request.headers.insert_named(&MaxForwards(70));
        request.headers.insert_named(&self.call_id);
        request.headers.insert_named(&cseq);

        if matches!(method, Method::INVITE | Method::REFER) {
            request.headers.insert_named(&self.local_contact);
        }

        let route_set = self.route_set.lock();

        if !route_set.is_empty() {
            request.headers.insert_type(Name::ROUTE, &*route_set);
        }

        request
    }

    /// Send a non-INVITE request and return its final response, rejections are answered using the dialog's authenticator
    pub async fn send_request<E>(
        &self,
        mut create_request: impl FnMut() -> Result<Request, E>,
    ) -> Result<TsxResponse, E>
    where
        E: From<AuthError<AuthenticatorError>>,
    {
        let mut authenticator = self.authenticator.clone();
        let mut auth = RequestAuth::default();

        loop {
            let mut transaction = {
                let mut target_tp_info = self.target_tp_info.lock().await;

                let mut request = create_request()?;

                auth.authorize(&mut authenticator, &mut request);

                self.endpoint
                    .send_request(request, &mut target_tp_info)
                    .await
                    .map_err(AuthError::from)?
            };

            let response = transaction.receive_final().await.map_err(AuthError::from)?;

            if !auth.handle_response(&mut authenticator, &transaction.request().msg, &response)? {
                return Ok(response);
            }
        }
    }

    pub fn create_response(
        &self,
        request: &IncomingRequest,
        code: StatusCode,
        reason: Option<BytesStr>,
    ) -> Result<OutgoingResponse> {
        let mut response = self.endpoint.create_response(request, code, reason);

        if request.line.method == Method::INVITE || request.line.method == Method::SUBSCRIBE {
            let _ = request
                .headers
                .clone_into(&mut response.msg.headers, Name::RECORD_ROUTE);

            let code = code.into_u16();

            if let 101..=399 | 485 = code
                && !response.msg.headers.contains(&Name::CONTACT)
            {
                response.msg.headers.insert_named(&self.local_contact);
            }

            if let 180..=189 | 200..=299 | 405 = code {
                response.msg.headers.insert_named(self.endpoint.allowed());
            }

            if let 101..=299 = code
                && request.base_headers.to.tag.is_none()
            {
                // https://www.rfc-editor.org/rfc/rfc3261.html#section-8.2.6.2
                response.msg.headers.edit(Name::TO, |to: &mut FromTo| {
                    to.tag.clone_from(&self.local_fromto.tag);
                })?;
            }

            if let 200..=299 = code {
                response.msg.headers.insert_named(self.endpoint.supported());
            }
        }

        Ok(response)
    }
}

impl Drop for Dialog {
    fn drop(&mut self) {
        self.endpoint
            .layer::<DialogLayer>()
            .dialogs
            .lock()
            .remove(&self.key());
    }
}

/// Transport security a dialog was created with
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogSecurity {
    /// Created over UDP or TCP
    Insecure,
    /// Created over TLS, messages of the dialog must arrive over TLS
    Tls,
    /// Created over TLS with a SIPS Request-URI, the peer's Contacts must be SIPS URIs as well
    Sips,
}

impl DialogSecurity {
    /// Security of a dialog created by a request to `request_uri`, which was sent or received over TLS if `tls`
    fn new(tls: bool, request_uri: &SipUri) -> Self {
        match (tls, request_uri.sips) {
            (false, _) => Self::Insecure,
            (true, false) => Self::Tls,
            (true, true) => Self::Sips,
        }
    }

    /// Returns if a message received over `transport` may belong to the dialog
    pub fn allows_transport(self, transport: &TpHandle) -> bool {
        self == Self::Insecure || transport.is_tls()
    }

    /// Returns an error if `contact` cannot be the remote target of the dialog
    fn check_contact(self, contact: &Contact) -> Result<(), HeaderError> {
        if self == Self::Sips && !contact.uri.uri.sips {
            return Err(HeaderError::malformed_adhoc(
                Name::CONTACT,
                "non-SIPS Contact in secure dialog",
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sip_auth::NoopAuthenticator;
    use sip_types::uri::{NameAddr, SipUri};

    fn test_dialog() -> Dialog {
        let local_uri: SipUri = "sip:alice@example.com".parse().unwrap();
        let local_contact_uri: SipUri = "sip:alice@192.0.2.1:5060".parse().unwrap();
        let peer_uri: SipUri = "sip:bob@example.net".parse().unwrap();
        let peer_contact_uri: SipUri = "sip:bob@192.0.2.2:5060".parse().unwrap();
        let mut endpoint_builder = Endpoint::builder();
        endpoint_builder.add_layer(DialogLayer::default());

        Dialog {
            endpoint: endpoint_builder.build(),
            local_cseq: 1.into(),
            local_fromto: FromTo::new(NameAddr::uri(local_uri), Some("local-tag".into())),
            peer_fromto: FromTo::new(NameAddr::uri(peer_uri), Some("peer-tag".into())),
            local_contact: Contact::new(NameAddr::uri(local_contact_uri)),
            peer_contact: pl::Mutex::new(Contact::new(NameAddr::uri(peer_contact_uri))),
            call_id: CallID::new("call-id"),
            route_set: pl::Mutex::new(Vec::new()),
            security: DialogSecurity::Insecure,
            target_tp_info: Mutex::new(TargetTransportInfo::default()),
            authenticator: SharedAuthenticator::new(NoopAuthenticator),
            terminated: Default::default(),
        }
    }

    #[test]
    fn refer_request_contains_local_contact() {
        let dialog = test_dialog();

        let request = dialog.create_request(Method::REFER).unwrap();

        assert!(request.headers.contains(&Name::CONTACT));
    }

    #[test]
    fn bye_request_does_not_contain_local_contact() {
        let dialog = test_dialog();

        let request = dialog.create_bye();

        assert!(!request.headers.contains(&Name::CONTACT));
    }
}
