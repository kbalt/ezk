//! Parsing utilities for SIP message components

use std::str::FromStr;

use bytes::Bytes;
use bytesstr::BytesStr;
use internal::IResult;
use nom::Finish;
use nom::Parser;
use nom::branch::alt;
use nom::bytes::complete::is_not;
use nom::character::complete::{char, none_of};
use nom::combinator::recognize;
use nom::multi::many0_count;
use nom::sequence::{delimited, preceded};
use nom_language::error::{VerboseError, VerboseErrorKind};

/// Parse a quoted-string, yielding its content with the quoting backslashes still in place
///
/// https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1
pub(crate) fn parse_quoted(i: &str) -> IResult<&str, &str> {
    delimited(
        char('"'),
        recognize(many0_count(alt((
            is_not("\"\\"),
            recognize(preceded(char('\\'), none_of("\r\n"))),
        )))),
        char('"'),
    )
    .parse(i)
}

/// Content of a quoted-string with the quoting backslashes removed
pub(crate) fn unquote(src: &Bytes, quoted: &str) -> BytesStr {
    if !quoted.contains('\\') {
        return BytesStr::from_parse(src, quoted);
    }

    let mut value = String::with_capacity(quoted.len());
    let mut chars = quoted.chars();

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(escaped) = chars.next() {
                    value.push(escaped);
                }
            }
            c => value.push(c),
        }
    }

    BytesStr::from(value)
}

pub(crate) fn whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

#[rustfmt::skip]
pub(crate) fn token(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '-' | '.' | '!' | '%' | '*' | '_' | '`' | '\'' | '~' | '+')
}

/// Parsable type using nom
pub trait Parse: Sized + FromStr {
    /// Create a parser which references the given buffer
    fn parse(src: &Bytes) -> impl Fn(&str) -> IResult<&str, Self> + '_;

    /// Parse from str
    fn parse_str(i: &str) -> Result<Self, VerboseError<String>> {
        let src = BytesStr::from(i);

        let (remaining, parsed) = Self::parse(src.as_ref())(&src)
            .finish()
            .map_err(internal::verbose_error_to_owned)?;

        if remaining.is_empty() {
            Ok(parsed)
        } else {
            Err(VerboseError {
                errors: vec![(
                    remaining.into(),
                    VerboseErrorKind::Context("Input was not completely consumed"),
                )],
            })
        }
    }
}

macro_rules! impl_from_str {
    ($ty:ty) => {
        impl std::str::FromStr for $ty {
            type Err = $crate::_private_reexport::nom_language::error::VerboseError<String>;

            fn from_str(i: &str) -> Result<Self, Self::Err> {
                <Self as Parse>::parse_str(i)
            }
        }
    };
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn quoted_string_content() {
        assert_eq!(parse_quoted(r#""abc" rest"#), Ok((" rest", "abc")));
        assert_eq!(parse_quoted(r#""""#), Ok(("", "")));
        assert_eq!(parse_quoted(r#""a\"b\\c""#), Ok(("", r#"a\"b\\c"#)));
        assert_eq!(parse_quoted("\"a\r\n b\""), Ok(("", "a\r\n b")));
        assert_eq!(parse_quoted(r#""Zürich""#), Ok(("", "Zürich")));
        assert!(parse_quoted(r#""unterminated"#).is_err());
        assert!(parse_quoted("\"a\\\r\nb\"").is_err());
        assert!(parse_quoted("abc").is_err());
    }

    #[test]
    fn unquote_removes_quoting_backslashes() {
        let src = BytesStr::from_static(r#"a\"b\\c"#);
        assert_eq!(unquote(src.as_ref(), &src), "a\"b\\c");

        let src = BytesStr::from_static("plain");
        let value = unquote(src.as_ref(), &src);
        assert_eq!(value, "plain");
        assert_eq!(value.as_ptr(), src.as_ptr());
    }
}
