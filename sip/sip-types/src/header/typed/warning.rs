use crate::Name;
use crate::header::headers::OneOrMore;
use crate::header::{ConstNamed, ExtendValues, HeaderParse};
use crate::parse::{parse_quoted, unquote, whitespace};
use crate::print::{PrintCtx, quoted};
use bytes::Bytes;
use bytesstr::BytesStr;
use internal::IResult;
use nom::Parser;
use nom::bytes::complete::{take_while_m_n, take_while1};
use nom::combinator::{map, map_res};
use nom::sequence::preceded;
use std::fmt;
use std::str::FromStr;

/// `Warning` header, contains only one warning value.
/// To get all warnings use [`Vec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub code: WarnCode,
    /// Host and port or pseudonym of the server adding the warning
    pub agent: BytesStr,
    pub text: BytesStr,
}

impl Warning {
    /// Create a warning with the recommended text of `code`
    pub fn new(code: WarnCode, agent: impl Into<BytesStr>) -> Self {
        Self {
            code,
            agent: agent.into(),
            text: BytesStr::from_static(code.text().unwrap_or_default()),
        }
    }
}

impl ConstNamed for Warning {
    const NAME: Name = Name::WARNING;
}

impl HeaderParse for Warning {
    fn parse<'i>(src: &'i Bytes, i: &'i str) -> IResult<&'i str, Self> {
        map(
            (
                map_res(
                    take_while_m_n(3, 3, |c: char| c.is_ascii_digit()),
                    u16::from_str,
                ),
                preceded(take_while1(whitespace), take_while1(|c| !whitespace(c))),
                preceded(take_while1(whitespace), parse_quoted),
            ),
            |(code, agent, text)| Warning {
                code: WarnCode(code),
                agent: BytesStr::from_parse(src, agent),
                text: unquote(src, text),
            },
        )
        .parse(i)
    }
}

impl ExtendValues for Warning {
    fn extend_values(&self, _: PrintCtx<'_>, values: &mut OneOrMore) {
        let value = match values {
            OneOrMore::One(value) => value,
            OneOrMore::More(values) => values.last_mut().expect("empty OneOrMore::More variant"),
        };

        *value = format!("{value}, {self}").into();
    }

    fn create_values(&self, _: PrintCtx<'_>) -> OneOrMore {
        OneOrMore::One(self.to_string().into())
    }
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:03} {} {}",
            self.code.0,
            self.agent,
            quoted(&self.text)
        )
    }
}

/// Code of a [`Warning`]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WarnCode(u16);

impl WarnCode {
    /// Returns the number that the code represents
    pub fn into_u16(self) -> u16 {
        self.0
    }
}

impl From<u16> for WarnCode {
    fn from(code: u16) -> Self {
        Self(code)
    }
}

macro_rules! warn_codes {
    ($([$code:expr => $name:ident, $text:literal];)*) => {
        impl WarnCode {
            /// Returns the recommended text of a known code
            pub fn text(self) -> Option<&'static str> {
                match self.0 {
                    $($code => Some($text),)*
                    _ => None,
                }
            }

            $(pub const $name: WarnCode = WarnCode($code);)*
        }
    };
}

// https://www.rfc-editor.org/rfc/rfc3261.html#section-20.43
warn_codes! {
    [300 => INCOMPATIBLE_NETWORK_PROTOCOL, "Incompatible network protocol"];
    [301 => INCOMPATIBLE_NETWORK_ADDRESS_FORMATS, "Incompatible network address formats"];
    [302 => INCOMPATIBLE_TRANSPORT_PROTOCOL, "Incompatible transport protocol"];
    [303 => INCOMPATIBLE_BANDWIDTH_UNITS, "Incompatible bandwidth units"];
    [304 => MEDIA_TYPE_NOT_AVAILABLE, "Media type not available"];
    [305 => INCOMPATIBLE_MEDIA_FORMAT, "Incompatible media format"];
    [306 => ATTRIBUTE_NOT_UNDERSTOOD, "Attribute not understood"];
    [307 => SESSION_DESCRIPTION_PARAMETER_NOT_UNDERSTOOD, "Session description parameter not understood"];
    [330 => MULTICAST_NOT_AVAILABLE, "Multicast not available"];
    [331 => UNICAST_NOT_AVAILABLE, "Unicast not available"];
    [370 => INSUFFICIENT_BANDWIDTH, "Insufficient bandwidth"];
    [399 => MISCELLANEOUS_WARNING, "Miscellaneous warning"];
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::Headers;

    #[test]
    fn parse_warning() {
        let mut headers = Headers::new();
        headers.insert(
            Name::WARNING,
            r#"307 isi.edu "Session parameter 'foo' not understood""#,
        );

        let warning: Warning = headers.get_named().unwrap();
        assert_eq!(
            warning.code,
            WarnCode::SESSION_DESCRIPTION_PARAMETER_NOT_UNDERSTOOD
        );
        assert_eq!(warning.agent, "isi.edu");
        assert_eq!(warning.text, "Session parameter 'foo' not understood");
    }

    #[test]
    fn parse_warning_with_escaped_text() {
        let mut headers = Headers::new();
        headers.insert(Name::WARNING, r#"399 [2001:db8::1]:5060 "a \"b\" \\ c""#);

        let warning: Warning = headers.get_named().unwrap();
        assert_eq!(warning.code, WarnCode::MISCELLANEOUS_WARNING);
        assert_eq!(warning.agent, "[2001:db8::1]:5060");
        assert_eq!(warning.text, r#"a "b" \ c"#);
    }

    #[test]
    fn parse_warnings_with_commas_in_text() {
        let mut headers = Headers::new();
        headers.insert(Name::WARNING, r#"301 isi.edu "a, b", 305 example.org "c""#);
        headers.insert(Name::WARNING, r#"306 192.0.2.1 "d""#);

        let warnings: Vec<Warning> = headers.get_named().unwrap();
        let warnings: Vec<_> = warnings
            .iter()
            .map(|warning| (warning.code.into_u16(), warning.text.as_str()))
            .collect();
        assert_eq!(warnings, [(301, "a, b"), (305, "c"), (306, "d")]);
    }

    #[test]
    fn parse_warning_without_three_digit_code_fails() {
        for value in [
            r#"30 isi.edu "a""#,
            r#"3070 isi.edu "a""#,
            r#"307 isi.edu a"#,
        ] {
            let mut headers = Headers::new();
            headers.insert(Name::WARNING, value);

            assert!(headers.get_named::<Warning>().is_err(), "{value}");
        }
    }

    #[test]
    fn print_warnings() {
        let mut headers = Headers::new();
        headers.insert_named(&Warning::new(
            WarnCode::INCOMPATIBLE_TRANSPORT_PROTOCOL,
            "192.0.2.1:5060",
        ));
        headers.insert_named(&Warning {
            code: WarnCode::MISCELLANEOUS_WARNING,
            agent: "ezk".into(),
            text: r#"say "hi""#.into(),
        });

        assert_eq!(
            headers.to_string(),
            "Warning: 302 192.0.2.1:5060 \"Incompatible transport protocol\", 399 ezk \"say \\\"hi\\\"\"\r\n"
        );
    }

    #[test]
    fn unknown_code_has_no_text() {
        assert_eq!(WarnCode::from(350).text(), None);
        assert_eq!(Warning::new(350.into(), "ezk").text, "");
    }
}
