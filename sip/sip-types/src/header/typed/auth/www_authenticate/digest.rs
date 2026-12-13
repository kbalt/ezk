use std::fmt::{self, Write};

use anyhow::Context;
use bytes::Bytes;
use bytesstr::BytesStr;
use internal::{IResult, separated_fold1};
use nom::{
    Parser, bytes::complete::take_while, character::complete::char, combinator::map_res,
    multi::many1,
};

use crate::{
    header::{
        ExtendValues,
        headers::OneOrMore,
        typed::auth::{
            AuthParam,
            digest::{DigestAlgorithm, DigestAlgorithmValue, DigestQopOption},
            name_value_pair,
        },
    },
    parse::whitespace,
    print::{AppendCtx, Print, PrintCtx, quoted},
};

#[derive(Debug, Clone)]
pub struct DigestWWWAuthenticate {
    pub realm: BytesStr,
    pub domain: Option<BytesStr>, // TODO: this may be a vec. See (https://datatracker.ietf.org/doc/html/rfc2617#section-3.2.1, https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/WWW-Authenticate)
    pub nonce: BytesStr,
    pub opaque: Option<BytesStr>,
    pub stale: bool,
    pub algorithm: DigestAlgorithm,
    pub qop: Vec<DigestQopOption>,
    pub userhash: bool,
    // TODO: add charset? https://datatracker.ietf.org/doc/html/rfc7616#section-4
    /// Remaining fields
    pub other: Vec<AuthParam>,
}

impl DigestWWWAuthenticate {
    pub(super) fn parse<'i>(
        src: &'i Bytes,
    ) -> impl Fn(&'i str) -> IResult<&'i str, DigestWWWAuthenticate> {
        move |i| {
            struct Builder {
                realm: Option<BytesStr>,
                domain: Option<BytesStr>,
                nonce: Option<BytesStr>,
                opaque: Option<BytesStr>,
                stale: bool,
                algorithm: DigestAlgorithm,
                qop: Vec<DigestQopOption>,
                userhash: bool,
                other: Vec<AuthParam>,
            }

            map_res(
                separated_fold1(
                    // consume multiple empty elements
                    many1((take_while(whitespace), char(','), take_while(whitespace))),
                    name_value_pair(src),
                    || Builder {
                        realm: None,
                        domain: None,
                        nonce: None,
                        opaque: None,
                        stale: false,
                        algorithm: DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5),
                        qop: Vec::new(),
                        userhash: false,
                        other: Vec::new(),
                    },
                    |mut builder, (name, value)| {
                        if name.eq_ignore_ascii_case("realm") {
                            builder.realm = Some(value);
                        } else if name.eq_ignore_ascii_case("domain") {
                            builder.domain = Some(value);
                        } else if name.eq_ignore_ascii_case("nonce") {
                            builder.nonce = Some(value);
                        } else if name.eq_ignore_ascii_case("opaque") {
                            builder.opaque = Some(value);
                        } else if name.eq_ignore_ascii_case("stale") {
                            builder.stale = value.eq_ignore_ascii_case("true");
                        } else if name.eq_ignore_ascii_case("algorithm") {
                            builder.algorithm = DigestAlgorithm::from(value);
                        } else if name.eq_ignore_ascii_case("qop") {
                            builder.qop.extend(
                                value
                                    .split(',')
                                    .map(str::trim)
                                    .filter(|v| !v.is_empty())
                                    .map(|v| DigestQopOption::from(value.slice_ref(v))),
                            )
                        } else if name.eq_ignore_ascii_case("userhash") {
                            builder.userhash = value.eq_ignore_ascii_case("true");
                        } else {
                            builder.other.push(AuthParam {
                                name: BytesStr::from_parse(src, name),
                                value,
                            });
                        }

                        builder
                    },
                ),
                |builder| -> anyhow::Result<_> {
                    Ok(DigestWWWAuthenticate {
                        realm: builder
                            .realm
                            .context("Missing realm in authenticate header")?,
                        domain: builder.domain,
                        nonce: builder
                            .nonce
                            .context("Missing nonce in authenticate header")?,
                        opaque: builder.opaque,
                        stale: builder.stale,
                        algorithm: builder.algorithm,
                        qop: builder.qop,
                        userhash: builder.userhash,
                        other: builder.other,
                    })
                },
            )
            .parse(i)
        }
    }
}

impl ExtendValues for DigestWWWAuthenticate {
    fn extend_values(&self, ctx: PrintCtx<'_>, values: &mut OneOrMore) {
        values.push(self.print_ctx(ctx).to_string().into());
    }

    fn create_values(&self, ctx: PrintCtx<'_>) -> OneOrMore {
        OneOrMore::One(self.print_ctx(ctx).to_string().into())
    }
}

impl Print for DigestWWWAuthenticate {
    fn print(&self, f: &mut fmt::Formatter<'_>, _ctx: PrintCtx<'_>) -> fmt::Result {
        write!(
            f,
            "Digest realm={}, nonce={}",
            quoted(&self.realm),
            quoted(&self.nonce),
        )?;

        if let Some(domain) = &self.domain {
            write!(f, ", domain={}", quoted(domain))?;
        }

        if let Some(opaque) = &self.opaque {
            write!(f, ", opaque={}", quoted(opaque))?;
        }

        if self.stale {
            f.write_str(", stale=true")?;
        }

        write!(f, ", algorithm={}", self.algorithm)?;

        let mut qop_iter = self.qop.iter();

        if let Some(first) = qop_iter.next() {
            write!(f, r#", qop="{first}"#)?;

            for qop_option in qop_iter {
                write!(f, ",{qop_option}")?;
            }

            f.write_char('"')?;
        }

        if self.userhash {
            f.write_str(", userhash=true")?;
        }

        for param in &self.other {
            write!(f, ", {param}")?;
        }

        Ok(())
    }
}
