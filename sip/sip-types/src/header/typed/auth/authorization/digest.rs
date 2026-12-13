use std::fmt;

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
        typed::{
            AuthParam,
            auth::{
                digest::{DigestAlgorithm, DigestAlgorithmValue, DigestQopOption, DigestUsername},
                name_value_pair,
            },
        },
    },
    parse::whitespace,
    print::{AppendCtx, Print, PrintCtx, quoted},
};

#[derive(Debug, Clone)]
pub struct DigestAuthorization {
    pub username: DigestUsername,
    pub realm: BytesStr,
    pub nonce: BytesStr,
    pub uri: BytesStr,
    pub response: BytesStr,
    pub algorithm: DigestAlgorithm,
    pub opaque: Option<BytesStr>,
    pub qop_response: Option<DigestQopResponse>,
    pub userhash: bool,
    /// Remaining fields
    pub other: Vec<AuthParam>,
}

impl DigestAuthorization {
    pub(super) fn parse<'i>(
        src: &'i Bytes,
    ) -> impl Fn(&'i str) -> IResult<&'i str, DigestAuthorization> {
        move |i| {
            struct Builder {
                username: Option<DigestUsername>,
                realm: Option<BytesStr>,
                nonce: Option<BytesStr>,
                uri: Option<BytesStr>,
                response: Option<BytesStr>,
                algorithm: DigestAlgorithm,
                opaque: Option<BytesStr>,

                qop: Option<DigestQopOption>,
                cnonce: Option<BytesStr>,
                nc: Option<Result<u32, std::num::ParseIntError>>,

                userhash: bool,

                other: Vec<AuthParam>,
            }

            map_res(
                separated_fold1(
                    // consume multiple empty elements
                    many1((take_while(whitespace), char(','), take_while(whitespace))),
                    name_value_pair(src),
                    || Builder {
                        username: None,
                        realm: None,
                        nonce: None,
                        uri: None,
                        response: None,
                        algorithm: DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::MD5),
                        opaque: None,
                        qop: None,
                        cnonce: None,
                        nc: None,
                        userhash: false,
                        other: Vec::new(),
                    },
                    |mut builder, (name, value)| {
                        if name.eq_ignore_ascii_case("username") {
                            builder.username = Some(DigestUsername::Username(value));
                        } else if name.eq_ignore_ascii_case("username*") {
                            builder.username = Some(DigestUsername::UsernameNonASCII(value));
                        } else if name.eq_ignore_ascii_case("realm") {
                            builder.realm = Some(value);
                        } else if name.eq_ignore_ascii_case("nonce") {
                            builder.nonce = Some(value);
                        } else if name.eq_ignore_ascii_case("uri") {
                            builder.uri = Some(value);
                        } else if name.eq_ignore_ascii_case("response") {
                            builder.response = Some(value);
                        } else if name.eq_ignore_ascii_case("algorithm") {
                            builder.algorithm = DigestAlgorithm::from(value);
                        } else if name.eq_ignore_ascii_case("opaque") {
                            builder.opaque = Some(value);
                        } else if name.eq_ignore_ascii_case("qop") {
                            builder.qop = Some(DigestQopOption::from(value));
                        } else if name.eq_ignore_ascii_case("cnonce") {
                            builder.cnonce = Some(value);
                        } else if name.eq_ignore_ascii_case("nc") {
                            builder.nc = Some(u32::from_str_radix(value.as_ref(), 16));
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
                    let qop_response = if let Some(qop) = builder.qop {
                        Some(DigestQopResponse {
                            qop,
                            cnonce: builder
                                .cnonce
                                .context("Missing cnonce in authorization header")?,
                            nc: builder
                                .nc
                                .context("Missing nc in authorization header")?
                                .context("Failed to parse nc value")?,
                        })
                    } else {
                        None
                    };

                    Ok(Self {
                        username: builder
                            .username
                            .context("Missing username in authorization header")?,
                        realm: builder
                            .realm
                            .context("Missing realm in authorization header")?,
                        nonce: builder
                            .nonce
                            .context("Missing nonce in authorization header")?,
                        uri: builder.uri.context("Missing uri in authorization header")?,
                        response: builder
                            .response
                            .context("Missing response in authorization header")?,
                        algorithm: builder.algorithm,
                        opaque: builder.opaque,
                        qop_response,
                        userhash: builder.userhash,
                        other: builder.other,
                    })
                },
            )
            .parse(i)
        }
    }
}

impl ExtendValues for DigestAuthorization {
    fn extend_values(&self, ctx: PrintCtx<'_>, values: &mut OneOrMore) {
        values.push(self.print_ctx(ctx).to_string().into());
    }

    fn create_values(&self, ctx: PrintCtx<'_>) -> OneOrMore {
        OneOrMore::One(self.print_ctx(ctx).to_string().into())
    }
}

impl Print for DigestAuthorization {
    fn print(&self, f: &mut fmt::Formatter<'_>, _ctx: PrintCtx<'_>) -> fmt::Result {
        write!(
            f,
            "Digest {}, realm={}, nonce={}, uri={}, response={}",
            self.username,
            quoted(&self.realm),
            quoted(&self.nonce),
            quoted(&self.uri),
            quoted(&self.response)
        )?;

        write!(f, ", algorithm={}", self.algorithm)?;

        if let Some(opaque) = &self.opaque {
            write!(f, ", opaque={}", quoted(opaque))?;
        }

        if let Some(qop_response) = &self.qop_response {
            write!(
                f,
                ", qop={}, cnonce={}, nc={:08x}",
                qop_response.qop,
                quoted(&qop_response.cnonce),
                qop_response.nc
            )?;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestQopResponse {
    pub qop: DigestQopOption,
    pub cnonce: BytesStr,
    pub nc: u32,
}
