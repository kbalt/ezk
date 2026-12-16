use super::consts::RFC3261_BRANCH_PREFIX;
use super::generate_branch;
use crate::BaseHeaders;
use crate::transport::TpHandle;
use bytesstr::BytesStr;
use sip_types::header::HeaderError;
use sip_types::header::typed::CSeq;
use sip_types::host::HostPort;
use sip_types::msg::MessageLine;
use sip_types::print::AppendCtx;
use sip_types::{Method, Name};
use std::fmt;

static EMPTY: BytesStr = BytesStr::empty();

/// Transaction key, used to match a message to an ongoing transaction
///
/// Can be generated new or created from an incoming message.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct TsxKey(Repr);

impl fmt::Display for TsxKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let method = match &self.0 {
            Repr::RFC3261(repr) => repr.method.as_ref().unwrap_or(&Method::INVITE),
            Repr::RFC2543(repr) => repr.method.as_ref().unwrap_or(&Method::INVITE),
        };

        match self.role() {
            Role::Server { sent_by } => write!(
                f,
                "server:{}:{method} ({} {})",
                self.branch(),
                self.transport(),
                sent_by.default_print_ctx()
            ),
            Role::Client => write!(
                f,
                "client:{}:{method} ({})",
                self.branch(),
                self.transport()
            ),
        }
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
enum Repr {
    RFC3261(Rfc3261),
    RFC2543(Box<Rfc2543>),
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct Rfc2543 {
    role: Role,
    method: Option<Method>,
    cseq: u32,
    from_tag: BytesStr,
    call_id: BytesStr,
    transport: &'static str,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct Rfc3261 {
    role: Role,
    branch: BytesStr,
    method: Option<Method>,
    transport: &'static str,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
enum Role {
    /// Request with the top Via `sent_by`
    Server {
        sent_by: HostPort,
    },
    Client,
}

// invite and ack are represented as None
// to match transaction-level ACK-requests to invite transactions
fn filter_method(method: &Method) -> Option<Method> {
    Some(method)
        .filter(|&m| !(matches!(m, &Method::INVITE | &Method::ACK)))
        .cloned()
}

impl TsxKey {
    #[inline]
    pub fn is_server(&self) -> bool {
        matches!(self.role(), Role::Server { .. })
    }

    #[inline]
    pub fn is_invite(&self) -> bool {
        match &self.0 {
            Repr::RFC3261(rfc) => rfc.method.is_none(),
            Repr::RFC2543(rfc) => rfc.method.is_none(),
        }
    }

    /// Client key with a new branch, of a request sent over `transport`
    #[inline]
    pub fn client(method: &Method, transport: &TpHandle) -> Self {
        Self::client_with_branch(generate_branch(), method, transport)
    }

    /// Client key of a request sent over `transport` that uses the Via `branch` of another request
    #[inline]
    pub(crate) fn client_with_branch(
        branch: BytesStr,
        method: &Method,
        transport: &TpHandle,
    ) -> Self {
        TsxKey(Repr::RFC3261(Rfc3261 {
            role: Role::Client,
            branch,
            method: filter_method(method),
            transport: transport.name(),
        }))
    }

    #[inline]
    pub fn branch(&self) -> &BytesStr {
        match &self.0 {
            Repr::RFC3261(v) => &v.branch,
            Repr::RFC2543(_) => &EMPTY,
        }
    }

    /// This key with the request method replaced by `method`
    pub fn with_method(&self, method: &Method) -> Self {
        let mut key = self.clone();

        match &mut key.0 {
            Repr::RFC3261(rfc) => rfc.method = filter_method(method),
            Repr::RFC2543(rfc) => rfc.method = filter_method(method),
        }

        key
    }

    fn role(&self) -> &Role {
        match &self.0 {
            Repr::RFC3261(rfc) => &rfc.role,
            Repr::RFC2543(rfc) => &rfc.role,
        }
    }

    fn transport(&self) -> &'static str {
        match &self.0 {
            Repr::RFC3261(rfc) => rfc.transport,
            Repr::RFC2543(rfc) => rfc.transport,
        }
    }

    fn from_headers(
        headers: &BaseHeaders,
        role: Role,
        transport: &'static str,
    ) -> Result<Self, HeaderError> {
        let branch = headers.via[0]
            .params
            .get_val_ignore_ascii_case("branch")
            .unwrap_or(&EMPTY);

        let CSeq { method, cseq } = &headers.cseq;
        let method = filter_method(method);

        let repr = if branch.starts_with(RFC3261_BRANCH_PREFIX) {
            Repr::RFC3261(Rfc3261 {
                role,
                branch: branch.clone(),
                method,
                transport,
            })
        } else {
            Repr::RFC2543(Box::new(Rfc2543 {
                role,
                method,
                cseq: *cseq,
                from_tag: headers
                    .from
                    .tag
                    .as_ref()
                    .ok_or_else(|| HeaderError::malformed_adhoc(Name::FROM, "Missing Tag"))?
                    .clone(),
                call_id: headers.call_id.0.clone(),
                transport,
            }))
        };

        Ok(TsxKey(repr))
    }

    /// Create a [`TsxKey`] from the line and headers of any message, received over `transport`
    #[inline]
    pub fn from_message_parts(
        line: &MessageLine,
        headers: &BaseHeaders,
        transport: &TpHandle,
    ) -> Result<Self, HeaderError> {
        let role = match line {
            // https://www.rfc-editor.org/rfc/rfc3261.html#section-17.2.3
            MessageLine::Request(_) => Role::Server {
                sent_by: headers.via[0].sent_by.clone(),
            },
            MessageLine::Response(_) => Role::Client,
        };

        Self::from_headers(headers, role, transport.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sip_types::Headers;

    fn base_headers(via: &str, cseq: &str) -> BaseHeaders {
        let mut headers = Headers::new();
        headers.insert(Name::VIA, via.to_owned());
        headers.insert(Name::FROM, "<sip:alice@example.com>;tag=abc");
        headers.insert(Name::TO, "<sip:bob@example.com>");
        headers.insert(Name::CALL_ID, "CallID");
        headers.insert(Name::CSEQ, cseq.to_owned());
        BaseHeaders::extract_from(&headers).unwrap()
    }

    /// Server key of a request with the top `via` and `cseq`, received over the transport named `transport`
    fn request_key(via: &str, cseq: &str, transport: &'static str) -> TsxKey {
        let headers = base_headers(via, cseq);
        let role = Role::Server {
            sent_by: headers.via[0].sent_by.clone(),
        };
        TsxKey::from_headers(&headers, role, transport).unwrap()
    }

    /// Client key of a response with the top `via` and `cseq`, received over the transport named `transport`
    fn response_key(via: &str, cseq: &str, transport: &'static str) -> TsxKey {
        TsxKey::from_headers(&base_headers(via, cseq), Role::Client, transport).unwrap()
    }

    #[test]
    fn branch_name_ignores_case_but_branch_value_does_not() {
        let key = |name: &str, value: &str| {
            let mut headers = Headers::new();
            headers.insert(Name::VIA, format!("SIP/2.0/UDP 127.0.0.1;{name}={value}"));
            headers.insert(Name::FROM, "<sip:alice@example.com>;TaG=AbC");
            headers.insert(Name::TO, "<sip:bob@example.com>");
            headers.insert(Name::CALL_ID, "CallID");
            headers.insert(Name::CSEQ, "1 INVITE");
            let headers = BaseHeaders::extract_from(&headers).unwrap();
            let role = Role::Server {
                sent_by: headers.via[0].sent_by.clone(),
            };
            TsxKey::from_headers(&headers, role, "UDP").unwrap()
        };
        let lower = key("branch", "z9hG4bK-AbC");
        let mixed = key("BrAnCh", "z9hG4bK-AbC");
        assert_eq!(lower, mixed);
        assert_eq!(mixed.branch(), "z9hG4bK-AbC");
        assert_ne!(lower, key("BRANCH", "z9hG4bK-abc"));
    }

    #[test]
    fn server_key_contains_the_sent_by_and_the_arrival_transport() {
        for branch in [";branch=z9hG4bK-1", ""] {
            let key = |sent_by: &str, transport| {
                request_key(
                    &format!("SIP/2.0/UDP {sent_by}{branch}"),
                    "1 INVITE",
                    transport,
                )
            };
            let original = key("192.0.2.1:5060", "UDP");

            assert_eq!(original, key("192.0.2.1:5060;received=192.0.2.9", "UDP"));
            assert_ne!(original, key("192.0.2.2:5060", "UDP"));
            assert_ne!(original, key("192.0.2.1:5070", "UDP"));
            assert_ne!(original, key("192.0.2.1", "UDP"));
            assert_ne!(original, key("192.0.2.1:5060", "TCP"));
            assert_ne!(original, key("192.0.2.1:5060", "TLS"));
        }
    }

    #[test]
    fn client_key_contains_the_arrival_transport_but_not_the_sent_by() {
        let key = |sent_by: &str, transport| {
            response_key(
                &format!("SIP/2.0/UDP {sent_by};branch=z9hG4bK-1"),
                "1 INVITE",
                transport,
            )
        };
        let original = key("192.0.2.1:5060", "UDP");

        assert_eq!(original, key("192.0.2.2:5070", "UDP"));
        assert_ne!(original, key("192.0.2.1:5060", "TCP"));
        assert_ne!(original, key("192.0.2.1:5060", "TLS"));
    }

    #[test]
    fn server_key_ignores_the_transport_named_in_the_via() {
        let udp = request_key(
            "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-1",
            "1 INVITE",
            "UDP",
        );
        let tls = request_key(
            "SIP/2.0/TLS 192.0.2.1:5060;branch=z9hG4bK-1",
            "1 INVITE",
            "UDP",
        );
        assert_eq!(udp, tls);
    }

    #[test]
    fn ack_and_cancel_find_the_invite_of_the_same_sender_and_transport() {
        for branch in [";branch=z9hG4bK-1", ""] {
            let via = format!("SIP/2.0/UDP 192.0.2.1:5060{branch}");
            let other_via = format!("SIP/2.0/UDP 192.0.2.2:5060{branch}");
            let invite = request_key(&via, "1 INVITE", "UDP");

            assert_eq!(invite, request_key(&via, "1 ACK", "UDP"));
            assert_ne!(invite, request_key(&via, "1 ACK", "TCP"));

            let cancel = request_key(&via, "1 CANCEL", "UDP");
            assert_ne!(invite, cancel);
            assert_eq!(invite, cancel.with_method(&Method::INVITE));
            assert_ne!(
                invite,
                request_key(&via, "1 CANCEL", "TLS").with_method(&Method::INVITE)
            );
            assert_ne!(
                invite,
                request_key(&other_via, "1 CANCEL", "UDP").with_method(&Method::INVITE)
            );
        }
    }
}
