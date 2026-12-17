use crate::{ClientAuthenticator, RequestParts, RequestPartsMut, ResponseParts};
use bytesstr::BytesStr;
use sha2::Digest;
use sip_types::header::HeaderError;
use sip_types::header::typed::{
    Authorization, DigestAlgorithm, DigestAlgorithmValue, DigestAuthorization, DigestQopOption,
    DigestQopResponse, DigestUsername, DigestWWWAuthenticate, WWWAuthenticate,
};
use sip_types::print::{AppendCtx, PrintCtx, UriContext};
use sip_types::{Headers, Name};
use std::collections::HashMap;

#[derive(Debug, thiserror::Error)]
pub enum DigestError {
    #[error("failed to authenticate: {}", format_failed_realms(.0))]
    FailedToAuthenticate(Vec<(BytesStr, DigestError)>),
    #[error("encountered unsupported algorithm {0}")]
    UnsupportedAlgorithm(BytesStr),
    #[error("unsupported qop")]
    UnsupportedQop,
    #[error("missing credentials")]
    MissingCredentials,
    #[error("credentials rejected")]
    RejectedCredentials,
    #[error("response contains no challenges to solve")]
    NoChallenges,
    #[error(transparent)]
    Header(HeaderError),
}

impl DigestError {
    /// Errors of a realm that cannot be answered
    fn is_skippable(&self) -> bool {
        matches!(
            self,
            Self::MissingCredentials | Self::UnsupportedAlgorithm(_) | Self::UnsupportedQop
        )
    }
}

fn format_failed_realms(failed: &[(BytesStr, DigestError)]) -> String {
    failed
        .iter()
        .map(|(realm, error)| format!("{realm} ({error})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A HashMap wrapper that holds credentials mapped to their respective realm
///
/// Default credentials can be set to attempt authentication for unknown realms
#[derive(Default, Clone)]
pub struct DigestCredentials {
    default: Option<DigestUser>,
    map: HashMap<String, DigestUser>,
}

impl DigestCredentials {
    pub fn new() -> Self {
        Self {
            default: None,
            map: HashMap::new(),
        }
    }

    /// Set default `credentials` to authenticate on unknown realms
    pub fn set_default(&mut self, credentials: DigestUser) {
        self.default = Some(credentials)
    }

    /// Add `credentials` that will be used when authenticating for `realm`
    pub fn add_for_realm<R>(&mut self, realm: R, credentials: DigestUser)
    where
        R: Into<String>,
    {
        self.map.insert(realm.into(), credentials);
    }

    /// Get credentials for the specified `realm`
    ///
    /// Returns the default credentials when no credentials where set for the
    /// requested `realm`
    pub fn get_for_realm(&self, realm: &str) -> Option<&DigestUser> {
        self.map.get(realm).or(self.default.as_ref())
    }

    /// Remove credentials for the specified `realm`
    pub fn remove_for_realm(&mut self, realm: &str) {
        self.map.remove(realm);
    }
}

#[derive(Clone)]
pub struct DigestUser {
    user: String,
    password: Vec<u8>,
}

impl DigestUser {
    pub fn new<U, P>(user: U, password: P) -> Self
    where
        U: Into<String>,
        P: Into<Vec<u8>>,
    {
        Self {
            user: user.into(),
            password: password.into(),
        }
    }
}

/// Used to solve Digest authenticate challenges in 401 / 407 SIP responses
pub struct DigestAuthenticator {
    pub credentials: DigestCredentials,
    responses: Vec<ResponseEntry>,

    /// Respond with qop `Auth` when a challenge does not contain qop field (RFC8760 Section 2.6). Is false by default
    pub enforce_qop: bool,
    /// Reject challenges with MD5 algorithm. Is false by default
    pub reject_md5: bool,
}

/// Digest challenges of one header kind for one realm, only the topmost supported one is answered
///
/// https://www.rfc-editor.org/rfc/rfc8760.html#section-2.4
struct ChallengedRealm {
    is_proxy: bool,
    realm: BytesStr,
    challenges: Vec<DigestWWWAuthenticate>,
}

/// Digest credentials a request was sent with
struct SentCredentials {
    is_proxy: bool,
    realm: BytesStr,
    nonce: BytesStr,
}

/// Solved challenge of a realm, used to authorize every following request
struct ResponseEntry {
    realm: BytesStr,
    is_proxy: bool,
    hash: HashFn,
    ha1: String,
    username: DigestUsername,
    nonce: BytesStr,
    algorithm: DigestAlgorithm,
    opaque: Option<BytesStr>,
    /// `nc` counts how often the nonce has been used
    qop_response: Option<DigestQopResponse>,
    userhash: bool,
}

impl ClientAuthenticator for DigestAuthenticator {
    type Error = DigestError;

    fn authorize_request(&mut self, request: RequestPartsMut<'_>) {
        let ctx = PrintCtx {
            method: Some(&request.line.method),
            uri: Some(UriContext::ReqUri),
        };

        let uri = request.line.uri.print_ctx(ctx).to_string();

        for entry in &mut self.responses {
            let name = if entry.is_proxy {
                Name::PROXY_AUTHORIZATION
            } else {
                Name::AUTHORIZATION
            };

            let hash = entry.hash;

            let response = if let Some(qop_response) = &mut entry.qop_response {
                qop_response.nc += 1;

                let ha2 = if qop_response.qop == DigestQopOption::AuthInt {
                    hash(
                        format!("{}:{}:{}", request.line.method, uri, hash(request.body))
                            .as_bytes(),
                    )
                } else {
                    hash(format!("{}:{}", request.line.method, uri).as_bytes())
                };

                hash(
                    format!(
                        "{}:{}:{:08x}:{}:{}:{}",
                        entry.ha1,
                        entry.nonce,
                        qop_response.nc,
                        qop_response.cnonce,
                        qop_response.qop,
                        ha2
                    )
                    .as_bytes(),
                )
            } else {
                let ha2 = hash(format!("{}:{}", request.line.method, uri).as_bytes());

                hash(format!("{}:{}:{}", entry.ha1, entry.nonce, ha2).as_bytes())
            };

            let header = DigestAuthorization {
                username: entry.username.clone(),
                realm: entry.realm.clone(),
                nonce: entry.nonce.clone(),
                uri: uri.clone().into(),
                response: response.into(),
                algorithm: entry.algorithm.clone(),
                opaque: entry.opaque.clone(),
                qop_response: entry.qop_response.clone(),
                userhash: entry.userhash,
                other: vec![],
            };

            request.headers.insert_type(name, &header);
        }
    }

    fn handle_rejection(
        &mut self,
        rejected_request: RequestParts<'_>,
        reject_response: ResponseParts<'_>,
    ) -> Result<(), DigestError> {
        let mut challenged_realms = vec![];

        self.read_challenges(false, reject_response.headers, &mut challenged_realms)?;
        self.read_challenges(true, reject_response.headers, &mut challenged_realms)?;

        if challenged_realms.is_empty() {
            return Err(DigestError::NoChallenges);
        }

        let mut sent_credentials = vec![];

        Self::read_credentials(false, rejected_request.headers, &mut sent_credentials)?;
        Self::read_credentials(true, rejected_request.headers, &mut sent_credentials)?;

        let mut answered = false;
        let mut must_fail = false;
        let mut failed_realms: Vec<(BytesStr, DigestError)> = vec![];

        for challenged_realm in challenged_realms {
            let ChallengedRealm {
                is_proxy,
                realm,
                challenges,
            } = challenged_realm;

            match self.handle_challenged_realm(is_proxy, challenges, &sent_credentials) {
                Ok(()) => answered = true,
                Err(error) => {
                    // A realm that cannot be answered is skipped if another realm is answered
                    // https://www.rfc-editor.org/rfc/rfc8760.html#section-2.4
                    let skippable = error.is_skippable();
                    must_fail |= !skippable;

                    // The stored response of a skipped realm is for a nonce the server replaced
                    if skippable {
                        self.responses.retain(|response| {
                            response.is_proxy != is_proxy || response.realm != realm
                        });
                    }

                    match failed_realms
                        .iter_mut()
                        .find(|(failed, _)| failed == &realm)
                    {
                        Some((_, listed)) if listed.is_skippable() && !skippable => *listed = error,
                        Some(_) => {}
                        None => failed_realms.push((realm, error)),
                    }
                }
            }
        }

        if must_fail || !answered {
            return Err(DigestError::FailedToAuthenticate(failed_realms));
        }

        Ok(())
    }
}

impl DigestAuthenticator {
    pub fn new(credentials: DigestCredentials) -> Self {
        Self {
            credentials,
            responses: vec![],
            enforce_qop: false,
            reject_md5: false,
        }
    }

    /// Read all authentication headers and group them by realm
    fn read_challenges(
        &mut self,
        is_proxy: bool,
        headers: &Headers,
        dst: &mut Vec<ChallengedRealm>,
    ) -> Result<(), DigestError> {
        let challenge_name = if is_proxy {
            Name::PROXY_AUTHENTICATE
        } else {
            Name::WWW_AUTHENTICATE
        };

        let challenges = headers
            .try_get::<Vec<WWWAuthenticate>>(challenge_name)
            .map(|val| val.map_err(DigestError::Header))
            .transpose()?
            .unwrap_or_default();

        for challenge in challenges {
            let WWWAuthenticate::Digest(challenge) = challenge else {
                continue;
            };

            if let Some(challenged_realm) = dst.iter_mut().find(|challenged_realm| {
                challenged_realm.is_proxy == is_proxy && challenged_realm.realm == challenge.realm
            }) {
                challenged_realm.challenges.push(challenge);
            } else {
                dst.push(ChallengedRealm {
                    is_proxy,
                    realm: challenge.realm.clone(),
                    challenges: vec![challenge],
                });
            }
        }

        Ok(())
    }

    /// Read the digest credentials of all authorization headers, other schemes are skipped
    fn read_credentials(
        is_proxy: bool,
        headers: &Headers,
        dst: &mut Vec<SentCredentials>,
    ) -> Result<(), DigestError> {
        let name = if is_proxy {
            Name::PROXY_AUTHORIZATION
        } else {
            Name::AUTHORIZATION
        };

        let credentials = headers
            .try_get::<Vec<Authorization>>(name)
            .map(|val| val.map_err(DigestError::Header))
            .transpose()?
            .unwrap_or_default();

        for credentials in credentials {
            let Authorization::Digest(credentials) = credentials else {
                continue;
            };

            dst.push(SentCredentials {
                is_proxy,
                realm: credentials.realm,
                nonce: credentials.nonce,
            });
        }

        Ok(())
    }

    /// Answer the topmost supported challenge of a realm, unsupported ones are skipped
    fn handle_challenged_realm(
        &mut self,
        is_proxy: bool,
        challenges: Vec<DigestWWWAuthenticate>,
        sent_credentials: &[SentCredentials],
    ) -> Result<(), DigestError> {
        let mut unsupported = None;

        for challenge in challenges {
            match self.handle_challenge(is_proxy, challenge, sent_credentials) {
                Err(
                    error @ (DigestError::UnsupportedAlgorithm(_) | DigestError::UnsupportedQop),
                ) => {
                    unsupported = Some(error);
                }
                result => return result,
            }
        }

        Err(unsupported.unwrap_or(DigestError::NoChallenges))
    }

    fn handle_challenge(
        &mut self,
        is_proxy: bool,
        challenge: DigestWWWAuthenticate,
        sent_credentials: &[SentCredentials],
    ) -> Result<(), DigestError> {
        let sent_with_nonce = sent_credentials.iter().any(|sent| {
            sent.is_proxy == is_proxy
                && sent.realm == challenge.realm
                && sent.nonce == challenge.nonce
        });

        // A challenge with the nonce the request was sent with rejects its credentials, also with
        // stale=true, as it offers no new nonce. Another nonce is treated like stale=true, many
        // servers change the nonce on every challenge without setting stale
        if sent_with_nonce {
            // A response another request already moved to a new nonce is kept
            self.responses.retain(|response| {
                response.is_proxy != is_proxy
                    || response.realm != challenge.realm
                    || response.nonce != challenge.nonce
            });

            return Err(DigestError::RejectedCredentials);
        }

        let previous = self.responses.iter().position(|response| {
            response.is_proxy == is_proxy && response.realm == challenge.realm
        });

        match previous {
            Some(i) if self.responses[i].nonce == challenge.nonce => {}
            Some(i) => self.responses[i] = self.handle_digest_challenge(challenge, is_proxy)?,
            None => {
                let entry = self.handle_digest_challenge(challenge, is_proxy)?;
                self.responses.push(entry);
            }
        }

        Ok(())
    }

    fn handle_digest_challenge(
        &self,
        digest_challenge: DigestWWWAuthenticate,
        is_proxy: bool,
    ) -> Result<ResponseEntry, DigestError> {
        let algorithm_value = match digest_challenge.algorithm.clone() {
            DigestAlgorithm::AkaNamespace(version, av) => {
                return Err(DigestError::UnsupportedAlgorithm(
                    format!("{version} {av}").into(),
                ));
            }
            DigestAlgorithm::AlgorithmValue(av) => av,
        };

        let (hash, is_session): (HashFn, bool) = match algorithm_value {
            DigestAlgorithmValue::MD5 => {
                if self.reject_md5 {
                    return Err(DigestError::UnsupportedAlgorithm(BytesStr::from_static(
                        "MD5",
                    )));
                } else {
                    (hash_md5, false)
                }
            }
            DigestAlgorithmValue::MD5Sess => {
                if self.reject_md5 {
                    return Err(DigestError::UnsupportedAlgorithm(BytesStr::from_static(
                        "MD5-sess",
                    )));
                } else {
                    (hash_md5, true)
                }
            }
            DigestAlgorithmValue::SHA256 => (hash_sha256, false),
            DigestAlgorithmValue::SHA256Sess => (hash_sha256, true),
            DigestAlgorithmValue::SHA512256 => (hash_sha512_trunc256, false),
            DigestAlgorithmValue::SHA512256Sess => (hash_sha512_trunc256, true),
            DigestAlgorithmValue::Other(other) => {
                return Err(DigestError::UnsupportedAlgorithm(other));
            }
        };

        self.digest_respond(digest_challenge, is_proxy, is_session, hash)
    }

    fn digest_respond(
        &self,
        mut challenge: DigestWWWAuthenticate,
        is_proxy: bool,
        is_session: bool,
        hash: HashFn,
    ) -> Result<ResponseEntry, DigestError> {
        let digest_user = self
            .credentials
            .get_for_realm(&challenge.realm)
            .ok_or(DigestError::MissingCredentials)?;

        let cnonce = BytesStr::from(uuid::Uuid::new_v4().simple().to_string());

        let mut ha1 = hash(
            [
                format!("{}:{}:", digest_user.user, challenge.realm).as_bytes(),
                &digest_user.password,
            ]
            .concat()
            .as_slice(),
        );

        if is_session {
            ha1 = hash(format!("{}:{}:{}", ha1, challenge.nonce, cnonce).as_bytes());
        }

        // enforce qop when enabled (See RFC8760 Section 2.6)
        // session algorithms always need it, the cnonce in HA1 is only sent along with a qop
        if challenge.qop.is_empty() && (self.enforce_qop || is_session) {
            challenge.qop.push(DigestQopOption::Auth)
        }

        let qop = if challenge.qop.is_empty() {
            None
        } else if challenge.qop.contains(&DigestQopOption::Auth) {
            Some(DigestQopOption::Auth)
        } else if challenge.qop.contains(&DigestQopOption::AuthInt) {
            Some(DigestQopOption::AuthInt)
        } else {
            return Err(DigestError::UnsupportedQop);
        };

        let qop_response = qop.map(|qop| DigestQopResponse { qop, cnonce, nc: 0 });

        let username = if challenge.userhash {
            // Hash the username when the challenge sets `userhash` (RFC7616 Section 3.4.4)
            let username_hash =
                hash(format!("{}:{}", digest_user.user, challenge.realm).as_bytes())
                    .as_str()
                    .into();

            DigestUsername::Username(username_hash)
        } else {
            DigestUsername::new(digest_user.user.as_str().into())
        };

        Ok(ResponseEntry {
            realm: challenge.realm,
            is_proxy,
            hash,
            ha1,
            username,
            nonce: challenge.nonce,
            algorithm: challenge.algorithm,
            opaque: challenge.opaque,
            qop_response,
            userhash: challenge.userhash,
        })
    }
}

fn hash_md5(i: &[u8]) -> String {
    format!("{:x}", md5::compute(i))
}

fn hash_sha256(i: &[u8]) -> String {
    array_to_string(&sha2::Sha256::digest(i))
}

fn hash_sha512_trunc256(i: &[u8]) -> String {
    array_to_string(&sha2::Sha512_256::digest(i))
}

fn array_to_string(i: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(i.len().saturating_mul(2));
    for value in i {
        write!(&mut out, "{:02x}", value).expect("Write to string should not fail");
    }
    out
}

type HashFn = fn(&[u8]) -> String;

#[cfg(test)]
mod test {
    use super::*;
    use sip_types::{
        Headers, Method, Name, StatusCode,
        msg::{RequestLine, StatusLine},
        uri::SipUri,
    };

    const NONCE: &str = "YWmh5GFpoLjiTDCA1hTSSygkgdj99aHE";

    fn test_authenticator() -> DigestAuthenticator {
        let mut credentials = DigestCredentials::new();

        credentials.add_for_realm("example.org", DigestUser::new("user123", "password123"));

        DigestAuthenticator::new(credentials)
    }

    fn challenge(
        algorithm: DigestAlgorithmValue,
        qop: Vec<DigestQopOption>,
    ) -> DigestWWWAuthenticate {
        DigestWWWAuthenticate {
            realm: "example.org".into(),
            domain: None,
            nonce: NONCE.into(),
            opaque: None,
            stale: false,
            algorithm: DigestAlgorithm::AlgorithmValue(algorithm),
            qop,
            userhash: false,
            other: vec![],
        }
    }

    fn www_authenticate(challenge: DigestWWWAuthenticate) -> Headers {
        let mut headers = Headers::new();
        headers.insert_type(Name::WWW_AUTHENTICATE, &WWWAuthenticate::Digest(challenge));

        headers
    }

    /// Reject a request that was sent without credentials
    fn reject(
        authenticator: &mut DigestAuthenticator,
        challenge: DigestWWWAuthenticate,
    ) -> Result<(), DigestError> {
        reject_with_headers(authenticator, &www_authenticate(challenge))
    }

    /// Reject a request that was sent without credentials
    fn reject_with_headers(
        authenticator: &mut DigestAuthenticator,
        headers: &Headers,
    ) -> Result<(), DigestError> {
        reject_request_with_headers(authenticator, &Headers::new(), headers)
    }

    fn reject_request(
        authenticator: &mut DigestAuthenticator,
        request: &Headers,
        challenge: DigestWWWAuthenticate,
    ) -> Result<(), DigestError> {
        reject_request_with_headers(authenticator, request, &www_authenticate(challenge))
    }

    fn reject_request_with_headers(
        authenticator: &mut DigestAuthenticator,
        request: &Headers,
        headers: &Headers,
    ) -> Result<(), DigestError> {
        let line = RequestLine {
            method: Method::REGISTER,
            uri: "sip:example.org".parse::<SipUri>().unwrap(),
        };

        authenticator.handle_rejection(
            RequestParts {
                line: &line,
                headers: request,
                body: &[],
            },
            ResponseParts {
                line: &StatusLine {
                    code: StatusCode::UNAUTHORIZED,
                    reason: None,
                },
                headers,
                body: &[],
            },
        )
    }

    fn authorize_headers(
        authenticator: &mut DigestAuthenticator,
        method: Method,
        uri: &str,
        body: &[u8],
    ) -> Headers {
        let line = RequestLine {
            method,
            uri: uri.parse::<SipUri>().unwrap(),
        };

        let mut headers = Headers::new();

        authenticator.authorize_request(RequestPartsMut {
            line: &line,
            headers: &mut headers,
            body,
        });

        headers
    }

    fn authorize(
        authenticator: &mut DigestAuthenticator,
        method: Method,
        uri: &str,
        body: &[u8],
    ) -> DigestAuthorization {
        let headers = authorize_headers(authenticator, method, uri, body);

        digest_response(&headers, Name::AUTHORIZATION)
    }

    fn digest_response(headers: &Headers, name: Name) -> DigestAuthorization {
        match headers.get::<Authorization>(name).unwrap() {
            Authorization::Digest(response) => response,
            _ => panic!("expected digest"),
        }
    }

    fn md5_hex(input: &str) -> BytesStr {
        format!("{:x}", md5::compute(input)).into()
    }

    fn sha256_hex(input: &str) -> BytesStr {
        sha2::Sha256::digest(input.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into()
    }

    #[test]
    fn digest_challenge() {
        let mut authenticator = test_authenticator();

        reject(
            &mut authenticator,
            challenge(DigestAlgorithmValue::MD5, vec![]),
        )
        .unwrap();

        let DigestAuthorization {
            username,
            realm,
            nonce,
            uri,
            response,
            algorithm,
            opaque,
            qop_response,
            userhash,
            other,
        } = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        assert_eq!(username, DigestUsername::Username("user123".into()));
        assert_eq!(realm, "example.org");
        assert_eq!(nonce, NONCE);
        assert_eq!(uri, "sip:example.org");
        assert_eq!(response, "bc185e4893f17f12dc53153d2a62e6a6");
        assert_eq!(
            algorithm,
            DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5)
        );
        assert_eq!(opaque, None);
        assert_eq!(qop_response, None);
        assert!(!userhash);
        assert_eq!(other, vec![]);
    }

    #[test]
    fn reuse_across_requests_no_qop() {
        let mut authenticator = test_authenticator();

        reject(
            &mut authenticator,
            challenge(DigestAlgorithmValue::MD5, vec![]),
        )
        .unwrap();

        let first = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(first.response, "bc185e4893f17f12dc53153d2a62e6a6");

        let second = authorize(
            &mut authenticator,
            Method::INVITE,
            "sip:bob@example.org",
            &[],
        );
        assert_eq!(second.uri, "sip:bob@example.org");
        assert_eq!(second.qop_response, None);

        let ha1 = md5_hex("user123:example.org:password123");
        let ha2 = md5_hex("INVITE:sip:bob@example.org");
        assert_eq!(second.response, md5_hex(&format!("{ha1}:{NONCE}:{ha2}")));
    }

    #[test]
    fn reuse_across_requests_qop_auth() {
        let mut authenticator = test_authenticator();

        reject(
            &mut authenticator,
            challenge(DigestAlgorithmValue::MD5, vec![DigestQopOption::Auth]),
        )
        .unwrap();

        let ha1 = md5_hex("user123:example.org:password123");

        let first = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        let qop = first.qop_response.unwrap();
        assert_eq!(qop.qop, DigestQopOption::Auth);
        assert_eq!(qop.nc, 1);

        let ha2 = md5_hex("REGISTER:sip:example.org");
        assert_eq!(
            first.response,
            md5_hex(&format!("{ha1}:{NONCE}:00000001:{}:auth:{ha2}", qop.cnonce))
        );

        let second = authorize(
            &mut authenticator,
            Method::INVITE,
            "sip:bob@example.org",
            &[],
        );
        assert_eq!(second.uri, "sip:bob@example.org");

        let second_qop = second.qop_response.unwrap();
        assert_eq!(second_qop.qop, DigestQopOption::Auth);
        assert_eq!(second_qop.nc, 2);
        assert_eq!(second_qop.cnonce, qop.cnonce);

        let ha2 = md5_hex("INVITE:sip:bob@example.org");
        assert_eq!(
            second.response,
            md5_hex(&format!("{ha1}:{NONCE}:00000002:{}:auth:{ha2}", qop.cnonce))
        );
    }

    #[test]
    fn proxy_and_uas_with_same_realm_are_both_answered() {
        let mut authenticator = test_authenticator();
        let ha1 = md5_hex("user123:example.org:password123");
        let ha2 = md5_hex("REGISTER:sip:example.org");

        let mut headers = Headers::new();
        headers.insert_type(
            Name::PROXY_AUTHENTICATE,
            &WWWAuthenticate::Digest(stale_challenge("p1", false)),
        );
        reject_with_headers(&mut authenticator, &headers).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert!(!request.contains(&Name::AUTHORIZATION));
        assert_eq!(
            digest_response(&request, Name::PROXY_AUTHORIZATION).nonce,
            "p1"
        );

        // the registrar behind the proxy challenges with the same realm
        reject_request(&mut authenticator, &request, stale_challenge("u1", false)).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        let proxy = digest_response(&request, Name::PROXY_AUTHORIZATION);
        let proxy_qop = proxy.qop_response.unwrap();
        assert_eq!(proxy.nonce, "p1");
        assert_eq!(proxy_qop.nc, 2);
        assert_eq!(
            proxy.response,
            md5_hex(&format!(
                "{ha1}:p1:00000002:{}:auth:{ha2}",
                proxy_qop.cnonce
            ))
        );

        let uas = digest_response(&request, Name::AUTHORIZATION);
        let uas_qop = uas.qop_response.unwrap();
        assert_eq!(uas.nonce, "u1");
        assert_eq!(uas_qop.nc, 1);
        assert_eq!(
            uas.response,
            md5_hex(&format!("{ha1}:u1:00000001:{}:auth:{ha2}", uas_qop.cnonce))
        );

        // a rejection by the registrar leaves the proxy credentials in place
        let (realm, cause) = failed_realm(reject_request(
            &mut authenticator,
            &request,
            stale_challenge("u1", false),
        ));
        assert_eq!(realm, "example.org");
        assert!(
            matches!(cause, DigestError::RejectedCredentials),
            "{cause:?}"
        );
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(
            digest_response(&request, Name::PROXY_AUTHORIZATION).nonce,
            "p1"
        );
    }

    #[test]
    fn both_header_kinds_with_same_realm_in_one_response_are_answered() {
        let mut authenticator = test_authenticator();

        let mut headers = Headers::new();
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &WWWAuthenticate::Digest(stale_challenge("u1", false)),
        );
        headers.insert_type(
            Name::PROXY_AUTHENTICATE,
            &WWWAuthenticate::Digest(stale_challenge("p1", false)),
        );
        reject_with_headers(&mut authenticator, &headers).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(digest_response(&request, Name::AUTHORIZATION).nonce, "u1");
        assert_eq!(
            digest_response(&request, Name::PROXY_AUTHORIZATION).nonce,
            "p1"
        );
    }

    #[test]
    fn unanswerable_realm_is_reported_once() {
        let mut authenticator = test_authenticator();

        let challenge = DigestWWWAuthenticate {
            realm: "other.org".into(),
            ..stale_challenge("n1", false)
        };
        let mut headers = Headers::new();
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &WWWAuthenticate::Digest(challenge.clone()),
        );
        headers.insert_type(
            Name::PROXY_AUTHENTICATE,
            &WWWAuthenticate::Digest(challenge),
        );

        let (realm, cause) = failed_realm(reject_with_headers(&mut authenticator, &headers));
        assert_eq!(realm, "other.org");
        assert!(
            matches!(cause, DigestError::MissingCredentials),
            "{cause:?}"
        );
    }

    #[test]
    fn unsupported_algorithm_is_reported() {
        let mut authenticator = test_authenticator();

        let result = reject(
            &mut authenticator,
            challenge(DigestAlgorithmValue::Other("SHA-3".into()), vec![]),
        );

        let (realm, cause) = failed_realm(result);
        assert_eq!(realm, "example.org");
        assert!(
            matches!(&cause, DigestError::UnsupportedAlgorithm(algorithm) if algorithm == "SHA-3"),
            "{cause:?}"
        );
    }

    #[test]
    fn unsupported_challenge_is_skipped_for_the_next_supported_one() {
        let mut authenticator = test_authenticator();

        let mut headers = Headers::new();
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &WWWAuthenticate::Digest(DigestWWWAuthenticate {
                nonce: "x1".into(),
                ..challenge(DigestAlgorithmValue::Other("SHA-3".into()), vec![])
            }),
        );
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &WWWAuthenticate::Digest(stale_challenge("m1", false)),
        );

        reject_with_headers(&mut authenticator, &headers).unwrap();
        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(response.nonce, "m1");
    }

    #[test]
    fn rejected_credentials_are_not_retried_with_a_fallback_challenge() {
        let mut authenticator = test_authenticator();

        let mut headers = Headers::new();
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &WWWAuthenticate::Digest(DigestWWWAuthenticate {
                nonce: "s1".into(),
                ..challenge(DigestAlgorithmValue::SHA256, vec![DigestQopOption::Auth])
            }),
        );
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &WWWAuthenticate::Digest(stale_challenge("m1", false)),
        );

        reject_with_headers(&mut authenticator, &headers).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(digest_response(&request, Name::AUTHORIZATION).nonce, "s1");

        let (realm, cause) = failed_realm(reject_request_with_headers(
            &mut authenticator,
            &request,
            &headers,
        ));
        assert_eq!(realm, "example.org");
        assert!(
            matches!(cause, DigestError::RejectedCredentials),
            "{cause:?}"
        );
    }

    #[test]
    fn failed_realms_are_reported_with_their_cause() {
        let mut authenticator = test_authenticator();

        let mut headers = Headers::new();
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm: "other.org".into(),
                ..stale_challenge("o1", false)
            }),
        );
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &WWWAuthenticate::Digest(challenge(
                DigestAlgorithmValue::Other("SHA-3".into()),
                vec![],
            )),
        );

        let result = reject_with_headers(&mut authenticator, &headers);
        assert_eq!(
            result.as_ref().unwrap_err().to_string(),
            "failed to authenticate: other.org (missing credentials), example.org (encountered unsupported algorithm SHA-3)"
        );

        let failed = failed_realms(result);
        assert!(
            matches!(
                failed.as_slice(),
                [
                    (other, DigestError::MissingCredentials),
                    (example, DigestError::UnsupportedAlgorithm(algorithm))
                ] if other == "other.org" && example == "example.org" && algorithm == "SHA-3"
            ),
            "{failed:?}"
        );
    }

    fn stale_challenge(nonce: &str, stale: bool) -> DigestWWWAuthenticate {
        DigestWWWAuthenticate {
            nonce: nonce.into(),
            stale,
            ..challenge(DigestAlgorithmValue::MD5, vec![DigestQopOption::Auth])
        }
    }

    fn failed_realms(result: Result<(), DigestError>) -> Vec<(BytesStr, DigestError)> {
        match result {
            Err(DigestError::FailedToAuthenticate(failed)) => failed,
            other => panic!("expected FailedToAuthenticate, got {other:?}"),
        }
    }

    fn failed_realm(result: Result<(), DigestError>) -> (BytesStr, DigestError) {
        let mut failed = failed_realms(result);
        assert_eq!(failed.len(), 1, "{failed:?}");
        failed.remove(0)
    }

    #[test]
    fn rejected_credentials_are_not_resent() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        let (realm, cause) = failed_realm(reject_request(
            &mut authenticator,
            &request,
            stale_challenge("n1", false),
        ));
        assert_eq!(realm, "example.org");
        assert!(
            matches!(cause, DigestError::RejectedCredentials),
            "{cause:?}"
        );
    }

    #[test]
    fn challenge_of_an_unsigned_request_is_not_a_rejection() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();

        // a second request was sent before the challenge of the first one was answered
        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();

        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(response.nonce, "n1");
        assert_eq!(response.qop_response.unwrap().nc, 1);
    }

    #[test]
    fn unsigned_request_adopts_the_nonce_of_its_challenge() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        reject(&mut authenticator, stale_challenge("n2", false)).unwrap();

        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(response.nonce, "n2");
        assert_eq!(response.qop_response.unwrap().nc, 1);
    }

    #[test]
    fn request_signed_with_a_replaced_nonce_keeps_the_current_one() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(digest_response(&request, Name::AUTHORIZATION).nonce, "n1");

        // another request is challenged with a new nonce while the first one is pending
        reject(&mut authenticator, stale_challenge("n2", false)).unwrap();
        let other = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        let other_qop = other.qop_response.unwrap();
        assert_eq!(other.nonce, "n2");
        assert_eq!(other_qop.nc, 1);

        reject_request(&mut authenticator, &request, stale_challenge("n2", false)).unwrap();
        let retry = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        let retry_qop = retry.qop_response.unwrap();
        assert_eq!(retry.nonce, "n2");
        assert_eq!(retry_qop.nc, 2);
        assert_eq!(retry_qop.cnonce, other_qop.cnonce);
    }

    #[test]
    fn proxy_credentials_are_not_rejected_by_a_uas_challenge() {
        let mut authenticator = test_authenticator();

        let mut headers = Headers::new();
        headers.insert_type(
            Name::PROXY_AUTHENTICATE,
            &WWWAuthenticate::Digest(stale_challenge("n1", false)),
        );
        reject_with_headers(&mut authenticator, &headers).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert!(!request.contains(&Name::AUTHORIZATION));

        reject_request(&mut authenticator, &request, stale_challenge("n1", false)).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(digest_response(&request, Name::AUTHORIZATION).nonce, "n1");
        assert_eq!(
            digest_response(&request, Name::PROXY_AUTHORIZATION).nonce,
            "n1"
        );
    }

    #[test]
    fn credentials_of_another_realm_are_not_rejected() {
        let mut authenticator = test_authenticator();
        authenticator
            .credentials
            .add_for_realm("other.org", DigestUser::new("user456", "password456"));

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        let challenge = DigestWWWAuthenticate {
            realm: "other.org".into(),
            ..stale_challenge("n1", false)
        };
        reject_request(&mut authenticator, &request, challenge).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(request.get_raw(&Name::AUTHORIZATION).count(), 2);
    }

    #[test]
    fn scheme_of_the_rejected_credentials_is_case_insensitive() {
        let mut authenticator = test_authenticator();

        let mut request = Headers::new();
        request.insert(
            Name::AUTHORIZATION,
            r#"digest username="user123", realm="example.org", nonce="n1", uri="sip:example.org", response="00""#,
        );

        let (realm, cause) = failed_realm(reject_request(
            &mut authenticator,
            &request,
            stale_challenge("n1", false),
        ));
        assert_eq!(realm, "example.org");
        assert!(
            matches!(cause, DigestError::RejectedCredentials),
            "{cause:?}"
        );
    }

    #[test]
    fn unreadable_authorization_of_the_rejected_request_is_an_error() {
        let mut authenticator = test_authenticator();

        let mut request = Headers::new();
        request.insert(Name::AUTHORIZATION, r#"Digest realm="example.org""#);

        let result = reject_request(&mut authenticator, &request, stale_challenge("n1", false));
        assert!(matches!(result, Err(DigestError::Header(_))), "{result:?}");

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        let mut request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        request.insert(Name::AUTHORIZATION, r#"Digest realm="other.org""#);

        let result = reject_request(&mut authenticator, &request, stale_challenge("n2", false));
        assert!(matches!(result, Err(DigestError::Header(_))), "{result:?}");
    }

    #[test]
    fn authorization_of_other_schemes_is_ignored() {
        let mut authenticator = test_authenticator();

        let mut request = Headers::new();
        request.insert(Name::AUTHORIZATION, "Bearer eyJhbGciOiJub25lIn0.e30.");
        request.insert(
            Name::PROXY_AUTHORIZATION,
            "Basic dXNlcjEyMzpwYXNzd29yZDEyMw==",
        );

        reject_request(&mut authenticator, &request, stale_challenge("n1", false)).unwrap();

        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(response.nonce, "n1");
    }

    #[test]
    fn stale_challenge_is_answered_again() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        // a new nonce with stale=true starts a new nonce count
        reject_request(&mut authenticator, &request, stale_challenge("n2", true)).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        let retry = digest_response(&request, Name::AUTHORIZATION);
        assert_eq!(retry.nonce, "n2");
        let retry_qop = retry.qop_response.unwrap();
        assert_eq!(retry_qop.nc, 1);

        let ha1 = md5_hex("user123:example.org:password123");
        let ha2 = md5_hex("REGISTER:sip:example.org");
        assert_eq!(
            retry.response,
            md5_hex(&format!(
                "{ha1}:n2:00000001:{}:auth:{ha2}",
                retry_qop.cnonce
            ))
        );

        // a changed nonce without stale=true is answered with the new nonce
        reject_request(&mut authenticator, &request, stale_challenge("n3", false)).unwrap();
        let retry = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(retry.nonce, "n3");
        assert_eq!(retry.qop_response.unwrap().nc, 1);
    }

    #[test]
    fn stale_challenge_with_the_sent_nonce_is_rejected() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        let (realm, cause) = failed_realm(reject_request(
            &mut authenticator,
            &request,
            stale_challenge("n1", true),
        ));
        assert_eq!(realm, "example.org");
        assert!(
            matches!(cause, DigestError::RejectedCredentials),
            "{cause:?}"
        );

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert!(!request.contains(&Name::AUTHORIZATION));
    }

    #[test]
    fn rejected_credentials_are_not_sent_with_the_next_request() {
        let mut authenticator = test_authenticator();
        authenticator
            .credentials
            .add_for_realm("other.org", DigestUser::new("user456", "password456"));

        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, stale_challenge("n1", false)),
            (Name::WWW_AUTHENTICATE, realm_challenge("other.org", "n1")),
            (Name::PROXY_AUTHENTICATE, stale_challenge("n1", false)),
        ]);
        reject_with_headers(&mut authenticator, &headers).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        reject_request(&mut authenticator, &request, stale_challenge("n1", false)).unwrap_err();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(
            credential_realms(&request, Name::AUTHORIZATION),
            ["other.org"]
        );
        assert_eq!(
            credential_realms(&request, Name::PROXY_AUTHORIZATION),
            ["example.org"]
        );
    }

    #[test]
    fn rejection_of_a_replaced_nonce_keeps_the_current_one() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        // another request is challenged with a new nonce while the first one is pending
        reject(&mut authenticator, stale_challenge("n2", false)).unwrap();

        reject_request(&mut authenticator, &request, stale_challenge("n1", false)).unwrap_err();

        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(response.nonce, "n2");
    }

    #[test]
    fn digest_challenge_and_response() {
        let mut authenticator = test_authenticator();

        reject(
            &mut authenticator,
            challenge(
                DigestAlgorithmValue::MD5,
                vec![DigestQopOption::Auth, DigestQopOption::AuthInt],
            ),
        )
        .unwrap();

        let ha1 = md5_hex("user123:example.org:password123");

        let first = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(first.username, DigestUsername::Username("user123".into()));
        assert_eq!(first.realm, "example.org");
        assert_eq!(first.nonce, NONCE);
        assert_eq!(first.uri, "sip:example.org");
        assert_eq!(
            first.algorithm,
            DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5)
        );
        assert_eq!(first.opaque, None);
        assert!(!first.userhash);
        assert_eq!(first.other, vec![]);

        let qop = first.qop_response.unwrap();
        assert_eq!(qop.qop, DigestQopOption::Auth);
        assert_eq!(qop.nc, 1);

        let ha2 = md5_hex("REGISTER:sip:example.org");
        assert_eq!(
            first.response,
            md5_hex(&format!("{ha1}:{NONCE}:00000001:{}:auth:{ha2}", qop.cnonce))
        );

        let second = authorize(
            &mut authenticator,
            Method::INVITE,
            "sip:bob@example.org",
            b"v=0\r\n",
        );
        assert_eq!(second.uri, "sip:bob@example.org");
        assert_eq!(second.qop_response.unwrap().nc, 2);

        let ha2 = md5_hex("INVITE:sip:bob@example.org");
        assert_eq!(
            second.response,
            md5_hex(&format!("{ha1}:{NONCE}:00000002:{}:auth:{ha2}", qop.cnonce))
        );

        let third = authorize(
            &mut authenticator,
            Method::INVITE,
            "sip:bob@example.org",
            b"v=0\r\ns=-\r\n",
        );
        assert_eq!(third.qop_response.unwrap().nc, 3);
        assert_ne!(third.response, second.response);

        let ha2 = md5_hex("INVITE:sip:bob@example.org");
        assert_eq!(
            third.response,
            md5_hex(&format!("{ha1}:{NONCE}:00000003:{}:auth:{ha2}", qop.cnonce))
        );
    }

    #[test]
    fn digest_uri_is_the_request_uri_as_printed() {
        let mut authenticator = test_authenticator();

        reject(
            &mut authenticator,
            challenge(DigestAlgorithmValue::MD5, vec![DigestQopOption::Auth]),
        )
        .unwrap();

        let uri = "sip:bob@example.org;transport=tcp?Subject=hello";
        let response = authorize(&mut authenticator, Method::INVITE, uri, &[]);

        let line = RequestLine {
            method: Method::INVITE,
            uri: uri.parse().unwrap(),
        };
        let ctx = PrintCtx {
            method: Some(&line.method),
            uri: None,
        };

        assert_eq!(response.uri, "sip:bob@example.org;transport=tcp");
        assert_eq!(
            line.print_ctx(ctx).to_string(),
            format!("INVITE {} SIP/2.0", response.uri)
        );
    }

    #[test]
    fn auth_int_is_used_when_it_is_the_only_qop() {
        let mut authenticator = test_authenticator();

        reject(
            &mut authenticator,
            challenge(DigestAlgorithmValue::MD5, vec![DigestQopOption::AuthInt]),
        )
        .unwrap();

        let response = authorize(
            &mut authenticator,
            Method::INVITE,
            "sip:bob@example.org",
            b"v=0\r\n",
        );

        let qop = response.qop_response.unwrap();
        assert_eq!(qop.qop, DigestQopOption::AuthInt);
        assert_eq!(qop.nc, 1);

        let ha1 = md5_hex("user123:example.org:password123");
        let ha2 = md5_hex(&format!(
            "INVITE:sip:bob@example.org:{}",
            md5_hex("v=0\r\n")
        ));
        assert_eq!(
            response.response,
            md5_hex(&format!(
                "{ha1}:{NONCE}:00000001:{}:auth-int:{ha2}",
                qop.cnonce
            ))
        );
    }

    #[test]
    fn session_algorithm() {
        let mut authenticator = test_authenticator();

        reject(
            &mut authenticator,
            challenge(
                DigestAlgorithmValue::SHA256Sess,
                vec![DigestQopOption::Auth],
            ),
        )
        .unwrap();

        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(
            response.algorithm,
            DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::SHA256Sess)
        );

        let qop = response.qop_response.unwrap();
        assert_eq!(qop.qop, DigestQopOption::Auth);
        assert_eq!(qop.nc, 1);

        let ha1 = sha256_hex(&format!(
            "{}:{NONCE}:{}",
            sha256_hex("user123:example.org:password123"),
            qop.cnonce
        ));
        let ha2 = sha256_hex("REGISTER:sip:example.org");
        assert_eq!(
            response.response,
            sha256_hex(&format!("{ha1}:{NONCE}:00000001:{}:auth:{ha2}", qop.cnonce))
        );
    }

    #[test]
    fn session_algorithm_without_qop() {
        let mut authenticator = test_authenticator();

        reject(
            &mut authenticator,
            challenge(DigestAlgorithmValue::MD5Sess, vec![]),
        )
        .unwrap();

        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        let qop = response
            .qop_response
            .expect("session algorithms must send the cnonce");
        assert_eq!(qop.qop, DigestQopOption::Auth);
        assert_eq!(qop.nc, 1);

        let ha1 = md5_hex(&format!(
            "{}:{NONCE}:{}",
            md5_hex("user123:example.org:password123"),
            qop.cnonce
        ));
        let ha2 = md5_hex("REGISTER:sip:example.org");
        assert_eq!(
            response.response,
            md5_hex(&format!("{ha1}:{NONCE}:00000001:{}:auth:{ha2}", qop.cnonce))
        );
    }

    #[test]
    fn reject_md5_sess() {
        let mut authenticator = test_authenticator();
        authenticator.reject_md5 = true;

        let result = authenticator
            .handle_digest_challenge(challenge(DigestAlgorithmValue::MD5Sess, vec![]), false);

        match result {
            Err(DigestError::UnsupportedAlgorithm(algorithm)) => assert_eq!(algorithm, "MD5-sess"),
            _ => panic!("expected unsupported algorithm"),
        }
    }

    fn realm_challenge(realm: &str, nonce: &str) -> DigestWWWAuthenticate {
        DigestWWWAuthenticate {
            realm: realm.into(),
            ..stale_challenge(nonce, false)
        }
    }

    /// Headers holding every challenge under its header name
    fn challenges(challenges: &[(Name, DigestWWWAuthenticate)]) -> Headers {
        let mut headers = Headers::new();
        for (name, challenge) in challenges {
            headers.insert_type(name.clone(), &WWWAuthenticate::Digest(challenge.clone()));
        }
        headers
    }

    /// Realms of the digest credentials in the `name` headers
    fn credential_realms(headers: &Headers, name: Name) -> Vec<BytesStr> {
        headers
            .try_get::<Vec<Authorization>>(name)
            .map(Result::unwrap)
            .unwrap_or_default()
            .into_iter()
            .map(|credentials| match credentials {
                Authorization::Digest(credentials) => credentials.realm,
                _ => panic!("expected digest"),
            })
            .collect()
    }

    #[test]
    fn realm_without_credentials_is_skipped_if_another_realm_is_answered() {
        let known = (Name::WWW_AUTHENTICATE, stale_challenge("a1", false));
        let unknown = (Name::WWW_AUTHENTICATE, realm_challenge("other.org", "b1"));

        for headers in [
            challenges(&[known.clone(), unknown.clone()]),
            challenges(&[unknown, known]),
        ] {
            let mut authenticator = test_authenticator();
            reject_with_headers(&mut authenticator, &headers).unwrap();

            let request =
                authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
            assert_eq!(
                credential_realms(&request, Name::AUTHORIZATION),
                ["example.org"]
            );
            assert!(!request.contains(&Name::PROXY_AUTHORIZATION));
        }
    }

    #[test]
    fn proxy_realm_without_credentials_is_skipped_if_a_uas_realm_is_answered() {
        let mut authenticator = test_authenticator();

        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, stale_challenge("a1", false)),
            (Name::PROXY_AUTHENTICATE, realm_challenge("other.org", "b1")),
        ]);
        reject_with_headers(&mut authenticator, &headers).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(
            credential_realms(&request, Name::AUTHORIZATION),
            ["example.org"]
        );
        assert!(!request.contains(&Name::PROXY_AUTHORIZATION));
    }

    #[test]
    fn response_without_an_answerable_realm_fails_with_every_realm() {
        let mut authenticator = test_authenticator();

        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, realm_challenge("other.org", "b1")),
            (Name::PROXY_AUTHENTICATE, realm_challenge("third.org", "c1")),
        ]);
        let failed = failed_realms(reject_with_headers(&mut authenticator, &headers));
        assert!(
            matches!(
                failed.as_slice(),
                [
                    (other, DigestError::MissingCredentials),
                    (third, DigestError::MissingCredentials)
                ] if other == "other.org" && third == "third.org"
            ),
            "{failed:?}"
        );
    }

    #[test]
    fn skipped_realm_that_challenges_again_fails() {
        let mut authenticator = test_authenticator();

        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, stale_challenge("a1", false)),
            (Name::WWW_AUTHENTICATE, realm_challenge("other.org", "b1")),
        ]);
        reject_with_headers(&mut authenticator, &headers).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        // the realm with credentials accepted them, the other one challenges again
        let headers = challenges(&[(Name::WWW_AUTHENTICATE, realm_challenge("other.org", "b2"))]);
        let (realm, cause) = failed_realm(reject_request_with_headers(
            &mut authenticator,
            &request,
            &headers,
        ));
        assert_eq!(realm, "other.org");
        assert!(
            matches!(cause, DigestError::MissingCredentials),
            "{cause:?}"
        );
    }

    #[test]
    fn skipped_realm_does_not_hide_rejected_credentials() {
        let mut authenticator = test_authenticator();
        authenticator
            .credentials
            .add_for_realm("third.org", DigestUser::new("user789", "password789"));

        reject(&mut authenticator, stale_challenge("a1", false)).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, stale_challenge("a1", false)),
            (Name::WWW_AUTHENTICATE, realm_challenge("other.org", "b1")),
            (Name::WWW_AUTHENTICATE, realm_challenge("third.org", "c1")),
        ]);
        let failed = failed_realms(reject_request_with_headers(
            &mut authenticator,
            &request,
            &headers,
        ));
        assert!(
            matches!(
                failed.as_slice(),
                [
                    (example, DigestError::RejectedCredentials),
                    (other, DigestError::MissingCredentials)
                ] if example == "example.org" && other == "other.org"
            ),
            "{failed:?}"
        );
    }

    #[test]
    fn rejected_credentials_fail_even_if_another_realm_is_answered() {
        let rejected = (Name::WWW_AUTHENTICATE, stale_challenge("a1", false));
        let answered = (Name::WWW_AUTHENTICATE, realm_challenge("other.org", "b1"));

        for headers in [
            challenges(&[rejected.clone(), answered.clone()]),
            challenges(&[answered, rejected]),
        ] {
            let mut authenticator = test_authenticator();
            authenticator
                .credentials
                .add_for_realm("other.org", DigestUser::new("user456", "password456"));

            reject(&mut authenticator, stale_challenge("a1", false)).unwrap();
            let request =
                authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

            let (realm, cause) = failed_realm(reject_request_with_headers(
                &mut authenticator,
                &request,
                &headers,
            ));
            assert_eq!(realm, "example.org");
            assert!(
                matches!(cause, DigestError::RejectedCredentials),
                "{cause:?}"
            );
        }
    }

    #[test]
    fn realm_with_an_unsupported_algorithm_is_skipped_if_another_realm_is_answered() {
        let mut authenticator = test_authenticator();
        authenticator
            .credentials
            .add_for_realm("other.org", DigestUser::new("user456", "password456"));
        authenticator.reject_md5 = true;

        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, stale_challenge("a1", false)),
            (
                Name::WWW_AUTHENTICATE,
                DigestWWWAuthenticate {
                    realm: "other.org".into(),
                    nonce: "b1".into(),
                    ..challenge(DigestAlgorithmValue::SHA256, vec![DigestQopOption::Auth])
                },
            ),
        ]);
        reject_with_headers(&mut authenticator, &headers).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(
            credential_realms(&request, Name::AUTHORIZATION),
            ["other.org"]
        );
    }

    #[test]
    fn realm_with_an_unsupported_qop_is_skipped_if_another_realm_is_answered() {
        let mut authenticator = test_authenticator();
        authenticator
            .credentials
            .add_for_realm("other.org", DigestUser::new("user456", "password456"));

        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, stale_challenge("a1", false)),
            (
                Name::WWW_AUTHENTICATE,
                DigestWWWAuthenticate {
                    realm: "other.org".into(),
                    nonce: "b1".into(),
                    ..challenge(
                        DigestAlgorithmValue::MD5,
                        vec![DigestQopOption::Other("auth-conf".into())],
                    )
                },
            ),
        ]);
        reject_with_headers(&mut authenticator, &headers).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(
            credential_realms(&request, Name::AUTHORIZATION),
            ["example.org"]
        );
    }

    #[test]
    fn proxy_challenge_is_answered_if_the_uas_challenge_of_the_same_realm_is_skipped() {
        let mut authenticator = test_authenticator();

        let headers = challenges(&[
            (
                Name::WWW_AUTHENTICATE,
                DigestWWWAuthenticate {
                    nonce: "x1".into(),
                    ..challenge(DigestAlgorithmValue::Other("SHA-3".into()), vec![])
                },
            ),
            (Name::PROXY_AUTHENTICATE, stale_challenge("p1", false)),
        ]);
        reject_with_headers(&mut authenticator, &headers).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert!(!request.contains(&Name::AUTHORIZATION));
        assert_eq!(
            credential_realms(&request, Name::PROXY_AUTHORIZATION),
            ["example.org"]
        );
    }

    #[test]
    fn default_credentials_answer_every_realm() {
        let mut credentials = DigestCredentials::new();
        credentials.add_for_realm("example.org", DigestUser::new("user123", "password123"));
        credentials.set_default(DigestUser::new("default", "password"));
        let mut authenticator = DigestAuthenticator::new(credentials);

        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, stale_challenge("a1", false)),
            (Name::WWW_AUTHENTICATE, realm_challenge("other.org", "b1")),
        ]);
        reject_with_headers(&mut authenticator, &headers).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        let usernames: Vec<_> = request
            .get::<Vec<Authorization>>(Name::AUTHORIZATION)
            .unwrap()
            .into_iter()
            .map(|credentials| match credentials {
                Authorization::Digest(credentials) => (credentials.realm, credentials.username),
                _ => panic!("expected digest"),
            })
            .collect();
        assert!(
            matches!(
                usernames.as_slice(),
                [
                    (example, DigestUsername::Username(user123)),
                    (other, DigestUsername::Username(default))
                ] if example == "example.org" && user123 == "user123" && other == "other.org" && default == "default"
            ),
            "{usernames:?}"
        );
    }

    #[test]
    fn malformed_challenge_fails_the_whole_response() {
        let mut authenticator = test_authenticator();

        let mut headers = www_authenticate(stale_challenge("a1", false));
        headers.insert(Name::WWW_AUTHENTICATE, r#"Digest realm="other.org""#);

        let result = reject_with_headers(&mut authenticator, &headers);
        assert!(matches!(result, Err(DigestError::Header(_))), "{result:?}");
    }

    #[test]
    fn credentials_of_a_skipped_realm_are_not_sent_again() {
        let mut authenticator = test_authenticator();
        authenticator
            .credentials
            .add_for_realm("other.org", DigestUser::new("user456", "password456"));

        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, stale_challenge("a1", false)),
            (Name::WWW_AUTHENTICATE, realm_challenge("other.org", "b1")),
            (Name::PROXY_AUTHENTICATE, realm_challenge("other.org", "p1")),
        ]);
        reject_with_headers(&mut authenticator, &headers).unwrap();
        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        // other.org replaces its UAS nonce with a challenge that cannot be answered
        let headers = challenges(&[
            (Name::WWW_AUTHENTICATE, stale_challenge("a2", false)),
            (
                Name::WWW_AUTHENTICATE,
                DigestWWWAuthenticate {
                    realm: "other.org".into(),
                    nonce: "b2".into(),
                    ..challenge(DigestAlgorithmValue::Other("SHA-3".into()), vec![])
                },
            ),
        ]);
        reject_request_with_headers(&mut authenticator, &request, &headers).unwrap();

        let request =
            authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(
            credential_realms(&request, Name::AUTHORIZATION),
            ["example.org"]
        );
        assert_eq!(digest_response(&request, Name::AUTHORIZATION).nonce, "a2");
        assert_eq!(
            digest_response(&request, Name::PROXY_AUTHORIZATION).nonce,
            "p1"
        );
    }

    #[test]
    fn rejection_is_reported_over_a_skipped_challenge_of_the_same_realm() {
        for (rejected, skipped) in [
            (Name::PROXY_AUTHENTICATE, Name::WWW_AUTHENTICATE),
            (Name::WWW_AUTHENTICATE, Name::PROXY_AUTHENTICATE),
        ] {
            let mut authenticator = test_authenticator();
            authenticator
                .credentials
                .add_for_realm("other.org", DigestUser::new("user456", "password456"));

            let headers = challenges(&[(rejected.clone(), realm_challenge("other.org", "p1"))]);
            reject_with_headers(&mut authenticator, &headers).unwrap();
            let request =
                authorize_headers(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

            let unsupported = DigestWWWAuthenticate {
                realm: "other.org".into(),
                nonce: "x1".into(),
                ..challenge(DigestAlgorithmValue::Other("SHA-3".into()), vec![])
            };
            let headers = challenges(&[
                (Name::WWW_AUTHENTICATE, stale_challenge("a1", false)),
                (skipped, unsupported),
                (rejected, realm_challenge("other.org", "p1")),
            ]);
            let (realm, cause) = failed_realm(reject_request_with_headers(
                &mut authenticator,
                &request,
                &headers,
            ));
            assert_eq!(realm, "other.org");
            assert!(
                matches!(cause, DigestError::RejectedCredentials),
                "{cause:?}"
            );
        }
    }
}
