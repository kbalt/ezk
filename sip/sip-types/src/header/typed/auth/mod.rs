use crate::{
    parse::{parse_quoted, token, unquote, whitespace},
    print::quoted,
};
use bytes::Bytes;
use bytesstr::BytesStr;
use internal::IResult;
use nom::{
    Parser,
    branch::alt,
    bytes::complete::{take_while, take_while1},
    character::complete::char,
    combinator::{eof, map},
    sequence::{preceded, separated_pair},
};
use nom_language::error::VerboseError;
use std::fmt;

mod authorization;
mod digest;
mod www_authenticate;

pub use authorization::*;
pub use digest::*;
pub use www_authenticate::*;

// TODO: auth info header (https://datatracker.ietf.org/doc/html/rfc2617#section-3.2.3)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthParam {
    pub name: BytesStr,
    pub value: BytesStr,
}

impl fmt::Display for AuthParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.name, quoted(&self.value))
    }
}

fn name_value_pair(
    src: &Bytes,
) -> impl Parser<&str, Output = (&str, BytesStr), Error = VerboseError<&str>> {
    separated_pair(
        take_while1(token),
        preceded(take_while(whitespace), char('=')),
        preceded(
            take_while(whitespace),
            alt((
                map(parse_quoted, |value| unquote(src, value)),
                map(take_while1(token), |value| BytesStr::from_parse(src, value)),
            )),
        ),
    )
}

fn end_of_row(i: &str) -> IResult<&str, &str> {
    preceded(take_while(|c| whitespace(c) || c == ','), eof).parse(i)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::header::HeaderParse;
    use crate::print::AppendCtx;
    use crate::{Headers, Name};

    #[test]
    fn digest_parameter_names_ignore_case_and_preserve_values() {
        let input = BytesStr::from_static(
            r#"Digest ReAlM="EXAMPLE.com", NONCE="AbC", Opaque="DeF", Stale=true, Algorithm=MD5, QOP="auth", UserHash=true"#,
        );
        let (_, auth) = WWWAuthenticate::parse(input.as_ref(), &input).unwrap();
        let WWWAuthenticate::Digest(challenge) = auth else {
            panic!("expected Digest")
        };
        assert_eq!(challenge.realm, "EXAMPLE.com");
        assert_eq!(challenge.nonce, "AbC");
        assert_eq!(challenge.opaque.as_deref(), Some("DeF"));
        assert!(challenge.stale && challenge.userhash);
        assert!(challenge.other.is_empty());
        assert_eq!(challenge.qop, vec![DigestQopOption::Auth]);

        let input = BytesStr::from_static(
            r#"Digest UserName="Alice", ReAlM="EXAMPLE.com", NONCE="AbC", URI="sip:bob@example.com", RESPONSE="DeF", Algorithm=MD5, QOP=auth, CNonce="GhI", NC=00000001, UserHash=true"#,
        );
        let (_, auth) = Authorization::parse(input.as_ref(), &input).unwrap();
        let Authorization::Digest(response) = auth else {
            panic!("expected Digest")
        };
        assert_eq!(response.realm, "EXAMPLE.com");
        assert_eq!(response.nonce, "AbC");
        assert_eq!(response.response, "DeF");
        assert!(response.userhash);
        assert!(response.other.is_empty());
    }

    #[test]
    fn parse_simple_digest_challenge() {
        let input = BytesStr::from_static(r#"Digest realm="example.com", nonce="abc123""#);

        let (rem, auth) = WWWAuthenticate::parse(input.as_ref(), &input).unwrap();

        match auth {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.com");
                assert_eq!(domain, None);
                assert_eq!(nonce, "abc123");
                assert_eq!(opaque, None);
                assert!(!stale);
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5)
                );
                assert_eq!(qop, vec![]);
                assert!(!userhash);
                assert!(other.is_empty())
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");
    }

    #[test]
    fn print_simple_digest_challenge() {
        let challenge = WWWAuthenticate::Digest(DigestWWWAuthenticate {
            realm: BytesStr::from_static("example.com"),
            domain: None,
            nonce: BytesStr::from_static("abc123"),
            opaque: None,
            stale: false,
            algorithm: DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5),
            qop: vec![],
            userhash: false,
            other: vec![],
        });

        let expected = r#"Digest realm="example.com", nonce="abc123", algorithm=MD5"#;

        assert_eq!(expected, challenge.default_print_ctx().to_string());
    }

    #[test]
    fn parse_digest_aka_challenge() {
        let input = BytesStr::from_static(
            r#"Digest realm="example.com", nonce="abc123", algorithm="AKAv1-MD5""#,
        );

        let (rem, auth) = WWWAuthenticate::parse(input.as_ref(), &input).unwrap();

        match auth {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.com");
                assert_eq!(domain, None);
                assert_eq!(nonce, "abc123");
                assert_eq!(opaque, None);
                assert!(!stale);
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AkaNamespace(
                        DigestAkaVersion::AKAv1,
                        DigestAlgorithmValue::MD5
                    )
                );
                assert_eq!(qop, vec![]);
                assert!(!userhash);
                assert!(other.is_empty())
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");

        let input = BytesStr::from_static(
            r#"Digest realm="example.com", nonce="abc123", algorithm="AKAv2-SHA-256""#,
        );

        let (rem, auth) = WWWAuthenticate::parse(input.as_ref(), &input).unwrap();

        match auth {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.com");
                assert_eq!(domain, None);
                assert_eq!(nonce, "abc123");
                assert_eq!(opaque, None);
                assert!(!stale);
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AkaNamespace(
                        DigestAkaVersion::AKAv2,
                        DigestAlgorithmValue::SHA256
                    )
                );
                assert_eq!(qop, vec![]);
                assert!(!userhash);
                assert!(other.is_empty())
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");

        let input = BytesStr::from_static(
            r#"Digest realm="example.com", nonce="abc123", algorithm="AKAv3-SHA-512-256-sess""#,
        );

        let (rem, auth) = WWWAuthenticate::parse(input.as_ref(), &input).unwrap();

        match auth {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.com");
                assert_eq!(domain, None);
                assert_eq!(nonce, "abc123");
                assert_eq!(opaque, None);
                assert!(!stale);
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AkaNamespace(
                        DigestAkaVersion::Other(BytesStr::from_static("AKAv3")),
                        DigestAlgorithmValue::SHA512256Sess
                    )
                );
                assert_eq!(qop, vec![]);
                assert!(!userhash);
                assert!(other.is_empty())
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");

        let input = BytesStr::from_static(
            r#"Digest realm="example.com", nonce="abc123", algorithm="AKA-ABC123""#,
        );

        let (rem, auth) = WWWAuthenticate::parse(input.as_ref(), &input).unwrap();

        match auth {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.com");
                assert_eq!(domain, None);
                assert_eq!(nonce, "abc123");
                assert_eq!(opaque, None);
                assert!(!stale);
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::Other(
                        BytesStr::from_static("AKA-ABC123")
                    ))
                );
                assert_eq!(qop, vec![]);
                assert!(!userhash);
                assert!(other.is_empty())
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");

        let input = BytesStr::from_static(
            r#"Digest realm="example.com", nonce="abc123", algorithm="AKAvX-ABC123""#,
        );

        let (rem, auth) = WWWAuthenticate::parse(input.as_ref(), &input).unwrap();

        match auth {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.com");
                assert_eq!(domain, None);
                assert_eq!(nonce, "abc123");
                assert_eq!(opaque, None);
                assert!(!stale);
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::Other(
                        BytesStr::from_static("AKAvX-ABC123")
                    ))
                );
                assert_eq!(qop, vec![]);
                assert!(!userhash);
                assert!(other.is_empty())
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");
    }

    #[test]
    fn all_fields_digest_challenge() {
        let input = BytesStr::from_static(
            r#"Digest realm="example.com", domain="TODO", nonce="abc123", opaque="opaque_value", stale=true, algorithm=SHA-256, qop="auth,auth-int,a_token", another-field="some_extension""#,
        );

        let (rem, auth) = WWWAuthenticate::parse(input.as_ref(), &input).unwrap();

        match auth {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.com");
                assert_eq!(domain, Some(BytesStr::from_static("TODO")));
                assert_eq!(nonce, "abc123");
                assert_eq!(opaque, Some(BytesStr::from_static("opaque_value")));
                assert!(stale);
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::SHA256)
                );
                assert_eq!(
                    qop,
                    vec![
                        DigestQopOption::Auth,
                        DigestQopOption::AuthInt,
                        DigestQopOption::Other(BytesStr::from_static("a_token"))
                    ]
                );
                assert!(!userhash);
                assert_eq!(other.len(), 1);
                assert_eq!(
                    other[0],
                    AuthParam {
                        name: BytesStr::from_static("another-field"),
                        value: BytesStr::from_static("some_extension")
                    }
                );
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");
    }

    #[test]
    fn print_all_fields_digest_challenge() {
        let challenge = WWWAuthenticate::Digest(DigestWWWAuthenticate {
            realm: BytesStr::from_static("example.com"),
            domain: Some(BytesStr::from_static("TODO")),
            nonce: BytesStr::from_static("abc123"),
            opaque: Some(BytesStr::from_static("opaque_value")),
            stale: true,
            algorithm: DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::SHA256),
            qop: vec![
                DigestQopOption::Auth,
                DigestQopOption::AuthInt,
                DigestQopOption::Other(BytesStr::from_static("a_token")),
            ],
            userhash: false,
            other: vec![AuthParam {
                name: BytesStr::from_static("another-field"),
                value: BytesStr::from_static("some_extension"),
            }],
        });

        let expected = r#"Digest realm="example.com", nonce="abc123", domain="TODO", opaque="opaque_value", stale=true, algorithm=SHA-256, qop="auth,auth-int,a_token", another-field="some_extension""#;

        assert_eq!(expected, challenge.default_print_ctx().to_string());
    }

    #[test]
    fn parse_multiple_digest_challenge() {
        let mut headers = Headers::new();
        headers.insert(
            Name::WWW_AUTHENTICATE,
            "Digest realm=\"example.com\", nonce=\"abc123\"",
        );
        headers.insert(
            Name::WWW_AUTHENTICATE,
            "Digest realm=\"example.org\", nonce=\"123abc\"",
        );
        headers.insert(Name::WWW_AUTHENTICATE, "OAuth some-field=\"oauth_field\"");
        headers.insert(
            Name::WWW_AUTHENTICATE,
            "Digest realm=\"example.net\", nonce=\"xyz987\", algorithm=\"SHA-256\"",
        );

        let www_vec = headers
            .get::<Vec<WWWAuthenticate>>(Name::WWW_AUTHENTICATE)
            .unwrap();

        match &www_vec[0] {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.com");
                assert_eq!(domain, &None);
                assert_eq!(
                    algorithm,
                    &DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5)
                );
                assert_eq!(nonce, "abc123");
                assert_eq!(opaque, &None);
                assert_eq!(stale, &false);
                assert_eq!(qop, &vec![]);
                assert_eq!(userhash, &false);
                assert!(other.is_empty());
            }
            _ => panic!(),
        }

        match &www_vec[1] {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.org");
                assert_eq!(domain, &None);
                assert_eq!(
                    algorithm,
                    &DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5)
                );
                assert_eq!(nonce, "123abc");
                assert_eq!(opaque, &None);
                assert_eq!(stale, &false);
                assert_eq!(qop, &vec![]);
                assert_eq!(userhash, &false);
                assert!(other.is_empty());
            }
            _ => panic!(),
        }

        match &www_vec[2] {
            WWWAuthenticate::Other { scheme, params } => {
                assert_eq!(scheme, "OAuth");
                assert_eq!(params.len(), 1);
                assert_eq!(
                    params[0],
                    AuthParam {
                        name: BytesStr::from_static("some-field"),
                        value: BytesStr::from_static("oauth_field")
                    }
                );
            }
            _ => panic!(),
        }

        match &www_vec[3] {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.net");
                assert_eq!(domain, &None);
                assert_eq!(nonce, "xyz987");
                assert_eq!(opaque, &None);
                assert_eq!(stale, &false);
                assert_eq!(
                    algorithm,
                    &DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::SHA256)
                );
                assert_eq!(qop, &vec![]);
                assert_eq!(userhash, &false);
                assert!(other.is_empty());
            }
            _ => panic!(),
        }
    }

    #[test]
    fn parse_qop_digest_challenge_with_whitespace() {
        let input = BytesStr::from_static(
            "Digest realm=\"example.com\", nonce=\"abc123\", qop=\"auth, auth-int  , AuTh-Int\"",
        );

        let (rem, auth) = WWWAuthenticate::parse(input.as_ref(), &input).unwrap();

        match auth {
            WWWAuthenticate::Digest(DigestWWWAuthenticate {
                realm,
                domain,
                nonce,
                opaque,
                stale,
                algorithm,
                qop,
                userhash,
                other,
            }) => {
                assert_eq!(realm, "example.com");
                assert_eq!(domain, None);
                assert_eq!(nonce, "abc123");
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5)
                );
                assert_eq!(opaque, None);
                assert!(!stale);
                assert_eq!(
                    qop,
                    vec![
                        DigestQopOption::Auth,
                        DigestQopOption::AuthInt,
                        DigestQopOption::AuthInt,
                    ]
                );
                assert!(!userhash);
                assert!(other.is_empty());
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");
    }

    #[test]
    fn parse_simple_digest_response() {
        let input = BytesStr::from_static(
            r#"Digest username="alice", realm="example.com", nonce="abc123", uri="sip:bob@example.com", response="00000000000000000000000000000000""#,
        );

        let (rem, auth) = Authorization::parse(input.as_ref(), &input).unwrap();

        assert!(rem.is_empty());

        match auth {
            Authorization::Digest(DigestAuthorization {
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
            }) => {
                assert_eq!(username, DigestUsername::Username("alice".into()));
                assert_eq!(realm, "example.com");
                assert_eq!(nonce, "abc123");
                assert_eq!(uri, "sip:bob@example.com");
                assert_eq!(response, "00000000000000000000000000000000");
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5)
                );
                assert_eq!(opaque, None);
                assert_eq!(qop_response, None);
                assert!(!userhash);
                assert!(other.is_empty());
            }
            _ => panic!(),
        }
    }

    #[test]
    fn print_simple_digest_response() {
        let digest = Authorization::Digest(DigestAuthorization {
            username: DigestUsername::new("alice".into()),
            realm: BytesStr::from_static("example.com"),
            nonce: BytesStr::from_static("abc123"),
            uri: BytesStr::from_static("sip:bob@example.com"),
            response: BytesStr::from_static("00000000000000000000000000000000"),
            algorithm: DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5),
            opaque: None,
            qop_response: None,
            userhash: false,
            other: vec![],
        });

        let expected = r#"Digest username="alice", realm="example.com", nonce="abc123", uri="sip:bob@example.com", response="00000000000000000000000000000000", algorithm=MD5"#;

        assert_eq!(expected, digest.default_print_ctx().to_string());
    }

    #[test]
    fn parse_all_fields_digest_response() {
        let input = BytesStr::from_static(
            r#"Digest username="alice", realm="example.com", nonce="abc123", uri="sip:bob@example.com", response="00000000000000000000000000000000", algorithm=SHA-256, opaque="opaque_value", qop="auth", cnonce="def456", nc=00000001, another-field="some_extension""#,
        );

        let (rem, auth) = Authorization::parse(input.as_ref(), &input).unwrap();

        match auth {
            Authorization::Digest(DigestAuthorization {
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
            }) => {
                assert_eq!(username, DigestUsername::Username("alice".into()));
                assert_eq!(realm, "example.com");
                assert_eq!(nonce, "abc123");
                assert_eq!(uri, "sip:bob@example.com");
                assert_eq!(response, "00000000000000000000000000000000");
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::SHA256)
                );
                assert_eq!(opaque, Some(BytesStr::from_static("opaque_value")));
                assert_eq!(
                    qop_response,
                    Some(DigestQopResponse {
                        qop: DigestQopOption::Auth,
                        cnonce: BytesStr::from_static("def456"),
                        nc: 1
                    })
                );
                assert!(!userhash);
                assert_eq!(
                    other[0],
                    AuthParam {
                        name: BytesStr::from_static("another-field"),
                        value: BytesStr::from_static("some_extension"),
                    }
                );
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");
    }

    #[test]
    fn print_all_fields_digest_response() {
        let digest = Authorization::Digest(DigestAuthorization {
            username: DigestUsername::new("alice".into()),
            realm: BytesStr::from_static("example.com"),
            nonce: BytesStr::from_static("abc123"),
            uri: BytesStr::from_static("sip:bob@example.com"),
            response: BytesStr::from_static("00000000000000000000000000000000"),
            algorithm: DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::SHA256),
            opaque: Some(BytesStr::from_static("opaque_value")),
            qop_response: Some(DigestQopResponse {
                qop: DigestQopOption::Auth,
                cnonce: BytesStr::from_static("def456"),
                nc: 1,
            }),
            userhash: false,
            other: vec![AuthParam {
                name: BytesStr::from_static("another-field"),
                value: BytesStr::from_static("some_extension"),
            }],
        });

        let expected = r#"Digest username="alice", realm="example.com", nonce="abc123", uri="sip:bob@example.com", response="00000000000000000000000000000000", algorithm=SHA-256, opaque="opaque_value", qop=auth, cnonce="def456", nc=00000001, another-field="some_extension""#;

        assert_eq!(expected, digest.default_print_ctx().to_string());
    }

    #[test]
    fn print_digest_response_nonce_count_lowercase_hex() {
        let digest = Authorization::Digest(DigestAuthorization {
            username: DigestUsername::new("alice".into()),
            realm: BytesStr::from_static("example.com"),
            nonce: BytesStr::from_static("abc123"),
            uri: BytesStr::from_static("sip:bob@example.com"),
            response: BytesStr::from_static("00000000000000000000000000000000"),
            algorithm: DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5),
            opaque: None,
            qop_response: Some(DigestQopResponse {
                qop: DigestQopOption::Auth,
                cnonce: BytesStr::from_static("def456"),
                nc: 0xabc,
            }),
            userhash: false,
            other: vec![],
        });

        let expected = r#"Digest username="alice", realm="example.com", nonce="abc123", uri="sip:bob@example.com", response="00000000000000000000000000000000", algorithm=MD5, qop=auth, cnonce="def456", nc=00000abc"#;

        assert_eq!(expected, digest.default_print_ctx().to_string());
    }

    #[test]
    fn parse_qop_auth_int_digest_response() {
        let input = BytesStr::from_static(
            r#"Digest username="alice", realm="example.com", nonce="abc123", uri="sip:bob@example.com", response="00000000000000000000000000000000", qop="auth-int", cnonce="def456", nc=00000001"#,
        );

        let (rem, auth) = Authorization::parse(input.as_ref(), &input).unwrap();

        match auth {
            Authorization::Digest(DigestAuthorization {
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
            }) => {
                assert_eq!(username, DigestUsername::Username("alice".into()));
                assert_eq!(realm, "example.com");
                assert_eq!(nonce, "abc123");
                assert_eq!(uri, "sip:bob@example.com");
                assert_eq!(response, "00000000000000000000000000000000");
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5)
                );
                assert_eq!(opaque, None);
                assert_eq!(
                    qop_response,
                    Some(DigestQopResponse {
                        qop: DigestQopOption::AuthInt,
                        cnonce: BytesStr::from_static("def456"),
                        nc: 1,
                    })
                );
                assert!(!userhash);
                assert!(other.is_empty());
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");
    }

    #[test]
    fn parse_qop_auth_token_digest_response() {
        let input = BytesStr::from_static(
            r#"Digest username="alice", realm="example.com", nonce="abc123", uri="sip:bob@example.com", response="00000000000000000000000000000000", qop="a_token", cnonce="def456", nc=00000001"#,
        );

        let (rem, auth) = Authorization::parse(input.as_ref(), &input).unwrap();

        match auth {
            Authorization::Digest(DigestAuthorization {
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
            }) => {
                assert_eq!(username, DigestUsername::Username("alice".into()));
                assert_eq!(realm, "example.com");
                assert_eq!(nonce, "abc123");
                assert_eq!(uri, "sip:bob@example.com");
                assert_eq!(response, "00000000000000000000000000000000");
                assert_eq!(
                    algorithm,
                    DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5)
                );
                assert_eq!(opaque, None);
                assert_eq!(
                    qop_response,
                    Some(DigestQopResponse {
                        qop: DigestQopOption::Other(BytesStr::from_static("a_token")),
                        cnonce: BytesStr::from_static("def456"),
                        nc: 1,
                    })
                );
                assert!(!userhash);
                assert!(other.is_empty());
            }
            _ => panic!(),
        }

        assert_eq!(rem, "");
    }

    #[test]
    fn test_username_encoding_alphanumeric() {
        let name_str = "1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

        let username = DigestUsername::new(name_str.into()).to_string();

        assert_eq!(
            username,
            r#"username="1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ""#
        )
    }

    #[test]
    fn test_username_encoding_allowed_special_chars() {
        let name_str = "!#$&+-.^_`|~";

        let username = DigestUsername::new(name_str.into()).to_string();

        assert_eq!(username, r#"username="!#$&+-.^_`|~""#)
    }

    fn challenges(rows: &[&str]) -> Result<Vec<WWWAuthenticate>, crate::header::HeaderError> {
        let mut headers = Headers::new();

        for row in rows {
            headers.insert(Name::WWW_AUTHENTICATE, *row);
        }

        headers.get::<Vec<WWWAuthenticate>>(Name::WWW_AUTHENTICATE)
    }

    fn digest_challenge(row: &str) -> DigestWWWAuthenticate {
        match challenges(&[row]).unwrap().remove(0) {
            WWWAuthenticate::Digest(challenge) => challenge,
            other => panic!("expected a digest challenge, got {other:?}"),
        }
    }

    #[test]
    fn scheme_is_case_insensitive() {
        for row in [
            r#"digest realm="example.org", nonce="abc""#,
            r#"DIGEST realm="example.org", nonce="abc""#,
        ] {
            assert_eq!(digest_challenge(row).nonce, "abc");
        }

        let mut headers = Headers::new();
        headers.insert(
            Name::AUTHORIZATION,
            r#"digest username="alice", realm="r", nonce="n", uri="sip:r", response="00""#,
        );
        let response = headers.get::<Authorization>(Name::AUTHORIZATION).unwrap();
        assert!(matches!(response, Authorization::Digest(_)));
    }

    #[test]
    fn quoted_pairs_are_unquoted() {
        let challenge = digest_challenge(r#"Digest realm="a\"b", nonce="n\\", qop="auth""#);
        assert_eq!(challenge.realm, "a\"b");
        assert_eq!(challenge.nonce, "n\\");
        assert_eq!(challenge.qop, vec![DigestQopOption::Auth]);
    }

    #[test]
    fn quoted_values_are_escaped_when_printed() {
        let challenge = WWWAuthenticate::Digest(DigestWWWAuthenticate {
            realm: "a\"b".into(),
            domain: None,
            nonce: "n\\".into(),
            opaque: None,
            stale: false,
            algorithm: DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5),
            qop: vec![],
            userhash: false,
            other: vec![AuthParam {
                name: "ext".into(),
                value: "x\\y".into(),
            }],
        });

        let printed = challenge.default_print_ctx().to_string();
        assert_eq!(
            printed,
            r#"Digest realm="a\"b", nonce="n\\", algorithm=MD5, ext="x\\y""#
        );

        let parsed = digest_challenge(&printed);
        assert_eq!(parsed.realm, "a\"b");
        assert_eq!(parsed.nonce, "n\\");
        assert_eq!(parsed.other[0].value, "x\\y");

        let response = Authorization::Digest(DigestAuthorization {
            username: DigestUsername::new("al\"ice".into()),
            realm: "r".into(),
            nonce: "n".into(),
            uri: "sip:r".into(),
            response: "00".into(),
            algorithm: DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5),
            opaque: None,
            qop_response: Some(DigestQopResponse {
                qop: DigestQopOption::Auth,
                cnonce: "c\\".into(),
                nc: 1,
            }),
            userhash: false,
            other: vec![],
        });

        let printed = response.default_print_ctx().to_string();
        assert_eq!(
            printed,
            r#"Digest username="al\"ice", realm="r", nonce="n", uri="sip:r", response="00", algorithm=MD5, qop=auth, cnonce="c\\", nc=00000001"#
        );

        let mut headers = Headers::new();
        headers.insert(Name::AUTHORIZATION, printed);
        let Authorization::Digest(parsed) =
            headers.get::<Authorization>(Name::AUTHORIZATION).unwrap()
        else {
            panic!()
        };
        assert_eq!(parsed.username, DigestUsername::new("al\"ice".into()));
        assert_eq!(parsed.qop_response.unwrap().cnonce, "c\\");
    }

    #[test]
    fn empty_quoted_strings_are_accepted() {
        let challenge = digest_challenge(
            r#"Digest realm="", nonce="n", opaque="", qop="auth", algorithm=SHA-256"#,
        );
        assert_eq!(challenge.realm, "");
        assert_eq!(challenge.opaque.as_deref(), Some(""));
        assert_eq!(challenge.qop, vec![DigestQopOption::Auth]);
        assert_eq!(
            challenge.algorithm,
            DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::SHA256)
        );

        let challenge = digest_challenge(r#"Digest realm="r", nonce="n", qop="", algorithm=MD5"#);
        assert!(challenge.qop.is_empty());
    }

    #[test]
    fn malformed_challenge_row_is_an_error() {
        // a stray word is not a scheme, so the row is malformed as a whole
        assert!(challenges(&[r#"Digest realm="r", nonce="n", stale, qop="auth""#]).is_err());
        assert!(challenges(&[r#"Digest realm="r""#]).is_err());
        assert!(challenges(&[r#"Digest realm="r"; nonce="n""#]).is_err());
    }

    #[test]
    fn empty_list_elements_are_skipped() {
        // https://www.rfc-editor.org/rfc/rfc7230.html#section-7
        let challenge =
            digest_challenge(r#"Digest realm="r", nonce="n", , qop="auth", algorithm=SHA-256,"#);
        assert_eq!(challenge.qop, vec![DigestQopOption::Auth]);
        assert_eq!(
            challenge.algorithm,
            DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::SHA256)
        );
    }

    #[test]
    fn bearer_token_is_not_digest() {
        let mut headers = Headers::new();

        headers.insert(
            Name::AUTHORIZATION,
            r#"Bearer eyJhbGciOiJIUzI1NiJ9.e30.abc"#,
        );

        match headers.get::<Authorization>(Name::AUTHORIZATION).unwrap() {
            Authorization::Digest(..) => todo!(),
            Authorization::Other { .. } => todo!(),
            Authorization::Unknown(value) => {
                assert_eq!(value, "Bearer eyJhbGciOiJIUzI1NiJ9.e30.abc")
            }
        }
    }

    #[test]
    fn single_value_is_parsed_from_the_whole_row() {
        let mut headers = Headers::new();
        headers.insert(
            Name::WWW_AUTHENTICATE,
            r#"Digest realm="r", nonce="n", stale, qop="auth""#,
        );
        assert!(
            headers
                .get::<WWWAuthenticate>(Name::WWW_AUTHENTICATE)
                .is_err()
        );

        let mut headers = Headers::new();
        headers.insert(
            Name::AUTHORIZATION,
            r#"Digest username="a", realm="r", nonce="n", uri="sip:r", response="00" stray"#,
        );
        assert!(headers.get::<Authorization>(Name::AUTHORIZATION).is_err());

        let mut headers = Headers::new();
        headers.insert(Name::AUTHORIZATION, r#"Bearer realm="r", garbage"#);
        assert!(matches!(
            headers.get::<Authorization>(Name::AUTHORIZATION).unwrap(),
            Authorization::Unknown(value) if value == r#"Bearer realm="r", garbage"#
        ));

        let mut headers = Headers::new();
        headers.insert(Name::WWW_AUTHENTICATE, r#"Bearer realm="r" garbage"#);
        assert!(matches!(
            headers.get::<WWWAuthenticate>(Name::WWW_AUTHENTICATE).unwrap(),
            WWWAuthenticate::Unknown(value) if value == r#"Bearer realm="r" garbage"#
        ));

        assert!(challenges(&[r#"Digest realm="r", nonce="n", qop="#]).is_err());
    }

    #[test]
    fn padded_tokens_are_unknown() {
        // https://www.rfc-editor.org/rfc/rfc7235.html#section-2.1
        for row in [
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
            "NTLM TlRMTVNTUAABAAAAB4IIog==",
        ] {
            let mut headers = Headers::new();
            headers.insert(Name::AUTHORIZATION, row);
            headers.insert(
                Name::AUTHORIZATION,
                r#"Digest username="a", realm="r", nonce="n", uri="sip:r", response="00""#,
            );

            let credentials = headers
                .get::<Vec<Authorization>>(Name::AUTHORIZATION)
                .unwrap();
            assert!(matches!(
                credentials.as_slice(),
                [Authorization::Unknown(value), Authorization::Digest(_)] if value == row
            ));
        }
    }
}
