use crate::{ClientAuthenticator, RequestParts, RequestPartsMut, ResponseParts};
use bytesstr::BytesStr;
use sha2::Digest;
use sip_types::header::HeaderError;
use sip_types::header::typed::{
    Algorithm, AlgorithmValue, AuthChallenge, DigestChallenge, DigestResponse, QopOption,
    QopResponse, Username,
};
use sip_types::print::{AppendCtx, PrintCtx, UriContext};
use sip_types::{Headers, Name};
use std::collections::HashMap;

/// Stale rejections of one request, per realm, at which authentication is given up
const MAX_STALE_COUNT: u32 = 3;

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
    #[error("too many stale challenges")]
    TooManyStaleChallenges,
    #[error("response contains no challenges to solve")]
    NoChallenges,
    #[error(transparent)]
    Header(HeaderError),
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
    /// Set by a handled rejection until the retried request is authorized
    retrying: bool,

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
    challenges: Vec<DigestChallenge>,
}

/// Solved challenge of a realm, used to authorize every following request
struct ResponseEntry {
    realm: BytesStr,
    is_proxy: bool,
    hash: HashFn,
    ha1: String,
    username: Username,
    nonce: BytesStr,
    algorithm: Algorithm,
    opaque: Option<BytesStr>,
    /// `nc` counts how often the nonce has been used
    qop_response: Option<QopResponse>,
    userhash: bool,
    /// Stale rejections received for the current request
    stale_count: u32,
}

impl ClientAuthenticator for DigestAuthenticator {
    type Error = DigestError;

    fn authorize_request(&mut self, request: RequestPartsMut<'_>) {
        if !self.retrying {
            for entry in &mut self.responses {
                entry.stale_count = 0;
            }
        }

        self.retrying = false;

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

                let ha2 = if qop_response.qop == QopOption::AuthInt {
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

            let header = DigestResponse {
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
        _rejected_request: RequestParts<'_>,
        reject_response: ResponseParts<'_>,
    ) -> Result<(), DigestError> {
        let mut challenged_realms = vec![];

        self.read_challenges(false, reject_response.headers, &mut challenged_realms)?;
        self.read_challenges(true, reject_response.headers, &mut challenged_realms)?;

        if challenged_realms.is_empty() {
            return Err(DigestError::NoChallenges);
        }

        let mut failed_realms: Vec<(BytesStr, DigestError)> = vec![];

        for challenged_realm in challenged_realms {
            let ChallengedRealm {
                is_proxy,
                realm,
                challenges,
            } = challenged_realm;

            if let Err(error) = self.handle_challenged_realm(is_proxy, challenges)
                && !failed_realms.iter().any(|(failed, _)| failed == &realm)
            {
                failed_realms.push((realm, error));
            }
        }

        if !failed_realms.is_empty() {
            return Err(DigestError::FailedToAuthenticate(failed_realms));
        }

        self.retrying = true;

        Ok(())
    }
}

impl DigestAuthenticator {
    pub fn new(credentials: DigestCredentials) -> Self {
        Self {
            credentials,
            responses: vec![],
            retrying: false,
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
            .try_get::<Vec<AuthChallenge>>(challenge_name)
            .map(|val| val.map_err(DigestError::Header))
            .transpose()?
            .unwrap_or_default();

        for challenge in challenges {
            let AuthChallenge::Digest(challenge) = challenge else {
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

    /// Answer the topmost supported challenge of a realm, unsupported ones are skipped
    fn handle_challenged_realm(
        &mut self,
        is_proxy: bool,
        challenges: Vec<DigestChallenge>,
    ) -> Result<(), DigestError> {
        let mut unsupported = None;

        for challenge in challenges {
            match self.handle_challenge(is_proxy, challenge) {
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
        challenge: DigestChallenge,
    ) -> Result<(), DigestError> {
        let previous = self.responses.iter().position(|response| {
            response.is_proxy == is_proxy && response.realm == challenge.realm
        });

        let Some(i) = previous else {
            let entry = self.handle_digest_challenge(challenge, is_proxy)?;
            self.responses.push(entry);
            return Ok(());
        };

        // A changed nonce is treated like stale=true, many servers change the nonce on every
        // challenge without setting stale
        let nonce_changed = self.responses[i].nonce != challenge.nonce;

        if !challenge.stale && !nonce_changed {
            return Err(DigestError::RejectedCredentials);
        }

        let stale_count = self.responses[i].stale_count + 1;

        if stale_count >= MAX_STALE_COUNT {
            return Err(DigestError::TooManyStaleChallenges);
        }

        if nonce_changed {
            let entry = self.handle_digest_challenge(challenge, is_proxy)?;
            self.responses[i] = ResponseEntry {
                stale_count,
                ..entry
            };
        } else {
            self.responses[i].stale_count = stale_count;
        }

        Ok(())
    }

    fn handle_digest_challenge(
        &self,
        digest_challenge: DigestChallenge,
        is_proxy: bool,
    ) -> Result<ResponseEntry, DigestError> {
        let algorithm_value = match digest_challenge.algorithm.clone() {
            Algorithm::AkaNamespace(version, av) => {
                return Err(DigestError::UnsupportedAlgorithm(
                    format!("{version} {av}").into(),
                ));
            }
            Algorithm::AlgorithmValue(av) => av,
        };

        let (hash, is_session): (HashFn, bool) = match algorithm_value {
            AlgorithmValue::MD5 => {
                if self.reject_md5 {
                    return Err(DigestError::UnsupportedAlgorithm(BytesStr::from_static(
                        "MD5",
                    )));
                } else {
                    (hash_md5, false)
                }
            }
            AlgorithmValue::MD5Sess => {
                if self.reject_md5 {
                    return Err(DigestError::UnsupportedAlgorithm(BytesStr::from_static(
                        "MD5-sess",
                    )));
                } else {
                    (hash_md5, true)
                }
            }
            AlgorithmValue::SHA256 => (hash_sha256, false),
            AlgorithmValue::SHA256Sess => (hash_sha256, true),
            AlgorithmValue::SHA512256 => (hash_sha512_trunc256, false),
            AlgorithmValue::SHA512256Sess => (hash_sha512_trunc256, true),
            AlgorithmValue::Other(other) => return Err(DigestError::UnsupportedAlgorithm(other)),
        };

        self.digest_respond(digest_challenge, is_proxy, is_session, hash)
    }

    fn digest_respond(
        &self,
        mut challenge: DigestChallenge,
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
            challenge.qop.push(QopOption::Auth)
        }

        let qop = if challenge.qop.is_empty() {
            None
        } else if challenge.qop.contains(&QopOption::Auth) {
            Some(QopOption::Auth)
        } else if challenge.qop.contains(&QopOption::AuthInt) {
            Some(QopOption::AuthInt)
        } else {
            return Err(DigestError::UnsupportedQop);
        };

        let qop_response = qop.map(|qop| QopResponse { qop, cnonce, nc: 0 });

        let username = if challenge.userhash {
            // Hash the username when the challenge sets `userhash` (RFC7616 Section 3.4.4)
            let username_hash =
                hash(format!("{}:{}", digest_user.user, challenge.realm).as_bytes())
                    .as_str()
                    .into();

            Username::Username(username_hash)
        } else {
            Username::new(digest_user.user.as_str().into())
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
            stale_count: 0,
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
        header::typed::AuthResponse,
        msg::{RequestLine, StatusLine},
        uri::SipUri,
    };

    const NONCE: &str = "YWmh5GFpoLjiTDCA1hTSSygkgdj99aHE";

    fn test_authenticator() -> DigestAuthenticator {
        let mut credentials = DigestCredentials::new();

        credentials.add_for_realm("example.org", DigestUser::new("user123", "password123"));

        DigestAuthenticator::new(credentials)
    }

    fn challenge(algorithm: AlgorithmValue, qop: Vec<QopOption>) -> DigestChallenge {
        DigestChallenge {
            realm: "example.org".into(),
            domain: None,
            nonce: NONCE.into(),
            opaque: None,
            stale: false,
            algorithm: Algorithm::AlgorithmValue(algorithm),
            qop,
            userhash: false,
            other: vec![],
        }
    }

    fn reject(
        authenticator: &mut DigestAuthenticator,
        challenge: DigestChallenge,
    ) -> Result<(), DigestError> {
        let mut headers = Headers::new();
        headers.insert_type(Name::WWW_AUTHENTICATE, &AuthChallenge::Digest(challenge));

        reject_with_headers(authenticator, &headers)
    }

    fn reject_with_headers(
        authenticator: &mut DigestAuthenticator,
        headers: &Headers,
    ) -> Result<(), DigestError> {
        let line = RequestLine {
            method: Method::REGISTER,
            uri: "sip:example.org".parse::<SipUri>().unwrap(),
        };

        authenticator.handle_rejection(
            RequestParts {
                line: &line,
                headers: &Headers::new(),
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
    ) -> DigestResponse {
        let headers = authorize_headers(authenticator, method, uri, body);

        digest_response(&headers, Name::AUTHORIZATION)
    }

    fn digest_response(headers: &Headers, name: Name) -> DigestResponse {
        match headers.get::<AuthResponse>(name).unwrap() {
            AuthResponse::Digest(response) => response,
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

        reject(&mut authenticator, challenge(AlgorithmValue::MD5, vec![])).unwrap();

        let DigestResponse {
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

        assert_eq!(username, Username::Username("user123".into()));
        assert_eq!(realm, "example.org");
        assert_eq!(nonce, NONCE);
        assert_eq!(uri, "sip:example.org");
        assert_eq!(response, "bc185e4893f17f12dc53153d2a62e6a6");
        assert_eq!(algorithm, Algorithm::AlgorithmValue(AlgorithmValue::MD5));
        assert_eq!(opaque, None);
        assert_eq!(qop_response, None);
        assert!(!userhash);
        assert_eq!(other, vec![]);
    }

    #[test]
    fn reuse_across_requests_no_qop() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, challenge(AlgorithmValue::MD5, vec![])).unwrap();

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
            challenge(AlgorithmValue::MD5, vec![QopOption::Auth]),
        )
        .unwrap();

        let ha1 = md5_hex("user123:example.org:password123");

        let first = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        let qop = first.qop_response.unwrap();
        assert_eq!(qop.qop, QopOption::Auth);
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
        assert_eq!(second_qop.qop, QopOption::Auth);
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
            &AuthChallenge::Digest(stale_challenge("p1", false)),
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
        reject(&mut authenticator, stale_challenge("u1", false)).unwrap();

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
        let (realm, cause) = failed_realm(reject(&mut authenticator, stale_challenge("u1", false)));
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
            &AuthChallenge::Digest(stale_challenge("u1", false)),
        );
        headers.insert_type(
            Name::PROXY_AUTHENTICATE,
            &AuthChallenge::Digest(stale_challenge("p1", false)),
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

        let challenge = DigestChallenge {
            realm: "other.org".into(),
            ..stale_challenge("n1", false)
        };
        let mut headers = Headers::new();
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &AuthChallenge::Digest(challenge.clone()),
        );
        headers.insert_type(Name::PROXY_AUTHENTICATE, &AuthChallenge::Digest(challenge));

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
            challenge(AlgorithmValue::Other("SHA-3".into()), vec![]),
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
            &AuthChallenge::Digest(DigestChallenge {
                nonce: "x1".into(),
                ..challenge(AlgorithmValue::Other("SHA-3".into()), vec![])
            }),
        );
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &AuthChallenge::Digest(stale_challenge("m1", false)),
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
            &AuthChallenge::Digest(DigestChallenge {
                nonce: "s1".into(),
                ..challenge(AlgorithmValue::SHA256, vec![QopOption::Auth])
            }),
        );
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &AuthChallenge::Digest(stale_challenge("m1", false)),
        );

        reject_with_headers(&mut authenticator, &headers).unwrap();
        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(response.nonce, "s1");

        let (realm, cause) = failed_realm(reject_with_headers(&mut authenticator, &headers));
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
            &AuthChallenge::Digest(DigestChallenge {
                realm: "other.org".into(),
                ..stale_challenge("o1", false)
            }),
        );
        headers.insert_type(
            Name::WWW_AUTHENTICATE,
            &AuthChallenge::Digest(challenge(AlgorithmValue::Other("SHA-3".into()), vec![])),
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

    fn stale_challenge(nonce: &str, stale: bool) -> DigestChallenge {
        DigestChallenge {
            nonce: nonce.into(),
            stale,
            ..challenge(AlgorithmValue::MD5, vec![QopOption::Auth])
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
        authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        let (realm, cause) = failed_realm(reject(&mut authenticator, stale_challenge("n1", false)));
        assert_eq!(realm, "example.org");
        assert!(
            matches!(cause, DigestError::RejectedCredentials),
            "{cause:?}"
        );
    }

    #[test]
    fn stale_challenge_is_answered_again() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        let first = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        let first_qop = first.qop_response.unwrap();

        // same nonce with stale=true continues the nonce count
        reject(&mut authenticator, stale_challenge("n1", true)).unwrap();
        let retry = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(retry.nonce, "n1");
        let retry_qop = retry.qop_response.unwrap();
        assert_eq!(retry_qop.nc, 2);
        assert_eq!(retry_qop.cnonce, first_qop.cnonce);

        let ha1 = md5_hex("user123:example.org:password123");
        let ha2 = md5_hex("REGISTER:sip:example.org");
        assert_eq!(
            retry.response,
            md5_hex(&format!(
                "{ha1}:n1:00000002:{}:auth:{ha2}",
                first_qop.cnonce
            ))
        );

        // a changed nonce without stale=true is answered with the new nonce
        reject(&mut authenticator, stale_challenge("n2", false)).unwrap();
        let retry = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(retry.nonce, "n2");
        assert_eq!(retry.qop_response.unwrap().nc, 1);
    }

    #[test]
    fn stale_rejections_are_capped_per_request() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        for nonce in ["n2", "n3"] {
            reject(&mut authenticator, stale_challenge(nonce, true)).unwrap();
            let retry = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
            assert_eq!(retry.nonce, nonce);
        }

        let (realm, cause) = failed_realm(reject(&mut authenticator, stale_challenge("n4", true)));
        assert_eq!(realm, "example.org");
        assert!(
            matches!(cause, DigestError::TooManyStaleChallenges),
            "{cause:?}"
        );
    }

    #[test]
    fn stale_count_resets_with_a_new_request() {
        let mut authenticator = test_authenticator();

        reject(&mut authenticator, stale_challenge("n1", false)).unwrap();
        authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        for nonce in ["n2", "n3"] {
            reject(&mut authenticator, stale_challenge(nonce, true)).unwrap();
            authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        }

        // the request got through, the next one starts with a fresh stale count
        authorize(
            &mut authenticator,
            Method::INVITE,
            "sip:bob@example.org",
            &[],
        );

        for nonce in ["n4", "n5"] {
            reject(&mut authenticator, stale_challenge(nonce, true)).unwrap();
            authorize(
                &mut authenticator,
                Method::INVITE,
                "sip:bob@example.org",
                &[],
            );
        }

        let (realm, cause) = failed_realm(reject(&mut authenticator, stale_challenge("n6", true)));
        assert_eq!(realm, "example.org");
        assert!(
            matches!(cause, DigestError::TooManyStaleChallenges),
            "{cause:?}"
        );
    }

    #[test]
    fn digest_challenge_and_response() {
        let mut authenticator = test_authenticator();

        reject(
            &mut authenticator,
            challenge(
                AlgorithmValue::MD5,
                vec![QopOption::Auth, QopOption::AuthInt],
            ),
        )
        .unwrap();

        let ha1 = md5_hex("user123:example.org:password123");

        let first = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(first.username, Username::Username("user123".into()));
        assert_eq!(first.realm, "example.org");
        assert_eq!(first.nonce, NONCE);
        assert_eq!(first.uri, "sip:example.org");
        assert_eq!(
            first.algorithm,
            Algorithm::AlgorithmValue(AlgorithmValue::MD5)
        );
        assert_eq!(first.opaque, None);
        assert!(!first.userhash);
        assert_eq!(first.other, vec![]);

        let qop = first.qop_response.unwrap();
        assert_eq!(qop.qop, QopOption::Auth);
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
            challenge(AlgorithmValue::MD5, vec![QopOption::Auth]),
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
            challenge(AlgorithmValue::MD5, vec![QopOption::AuthInt]),
        )
        .unwrap();

        let response = authorize(
            &mut authenticator,
            Method::INVITE,
            "sip:bob@example.org",
            b"v=0\r\n",
        );

        let qop = response.qop_response.unwrap();
        assert_eq!(qop.qop, QopOption::AuthInt);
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
            challenge(AlgorithmValue::SHA256Sess, vec![QopOption::Auth]),
        )
        .unwrap();

        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);
        assert_eq!(
            response.algorithm,
            Algorithm::AlgorithmValue(AlgorithmValue::SHA256Sess)
        );

        let qop = response.qop_response.unwrap();
        assert_eq!(qop.qop, QopOption::Auth);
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
            challenge(AlgorithmValue::MD5Sess, vec![]),
        )
        .unwrap();

        let response = authorize(&mut authenticator, Method::REGISTER, "sip:example.org", &[]);

        let qop = response
            .qop_response
            .expect("session algorithms must send the cnonce");
        assert_eq!(qop.qop, QopOption::Auth);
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
            .handle_digest_challenge(challenge(AlgorithmValue::MD5Sess, vec![]), false);

        match result {
            Err(DigestError::UnsupportedAlgorithm(algorithm)) => assert_eq!(algorithm, "MD5-sess"),
            _ => panic!("expected unsupported algorithm"),
        }
    }
}
