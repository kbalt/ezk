use std::fmt;

use bytes::Bytes;
use bytesstr::BytesStr;
use internal::{IResult, identity};
use nom::{
    Parser,
    branch::alt,
    bytes::complete::{tag_no_case, take_while, take_while1},
    character::complete::char,
    combinator::{cut, map},
    multi::{many1, separated_list1},
    sequence::{preceded, separated_pair, terminated},
};

use crate::{
    header::{
        ExtendValues, HeaderParse,
        headers::OneOrMore,
        typed::{
            AuthParam,
            auth::{end_of_row, name_value_pair},
        },
    },
    parse::{token, whitespace},
    print::{AppendCtx, Print, PrintCtx},
};

mod digest;

pub use digest::DigestWWWAuthenticate;

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum WWWAuthenticate {
    Digest(DigestWWWAuthenticate),
    Other {
        scheme: BytesStr,
        params: Vec<AuthParam>,
    },
    Unknown(BytesStr),
}

impl HeaderParse for WWWAuthenticate {
    const ALLOW_MULTIPLE_VALUES_PER_ENTRY: bool = false;

    fn parse<'i>(src: &'i Bytes, i: &'i str) -> IResult<&'i str, Self> {
        alt((
            map(
                preceded(
                    (tag_no_case("Digest"), take_while1(whitespace)),
                    cut(terminated(DigestWWWAuthenticate::parse(src), end_of_row)),
                ),
                WWWAuthenticate::Digest,
            ),
            map(
                terminated(
                    separated_pair(
                        take_while1(token),
                        take_while1(whitespace),
                        separated_list1(
                            many1((take_while(whitespace), char(','), take_while(whitespace))),
                            map(name_value_pair(src), |(name, value)| AuthParam {
                                name: BytesStr::from_parse(src, name),
                                value,
                            }),
                        ),
                    ),
                    end_of_row,
                ),
                |(scheme, params)| WWWAuthenticate::Other {
                    scheme: BytesStr::from_parse(src, scheme),
                    params,
                },
            ),
            map(identity(), |i| {
                WWWAuthenticate::Unknown(BytesStr::from_parse(src, i))
            }),
        ))
        .parse(i)
    }
}

impl ExtendValues for WWWAuthenticate {
    fn extend_values(&self, ctx: PrintCtx<'_>, values: &mut OneOrMore) {
        values.push(self.print_ctx(ctx).to_string().into());
    }

    fn create_values(&self, ctx: PrintCtx<'_>) -> OneOrMore {
        OneOrMore::One(self.print_ctx(ctx).to_string().into())
    }
}

impl Print for WWWAuthenticate {
    fn print(&self, f: &mut fmt::Formatter<'_>, ctx: PrintCtx<'_>) -> fmt::Result {
        match self {
            WWWAuthenticate::Digest(digest) => digest.print(f, ctx),
            WWWAuthenticate::Other { scheme, params } => {
                write!(f, "{} ", scheme)?;

                let mut params = params.iter();

                if let Some(param) = params.next() {
                    write!(f, "{param}")?;

                    for param in params {
                        write!(f, ", {param}")?;
                    }
                }

                Ok(())
            }
            WWWAuthenticate::Unknown(value) => f.write_str(value),
        }
    }
}
