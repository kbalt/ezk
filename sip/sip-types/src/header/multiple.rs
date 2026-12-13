use super::headers::OneOrMore;
use super::{ConstNamed, DecodeValues, ExtendValues, HeaderParse};
use crate::header::name::Name;
use crate::print::PrintCtx;
use bytesstr::BytesStr;
use internal::IResult;
use nom_language::error::{VerboseError, VerboseErrorKind};

impl<H: ConstNamed> ConstNamed for Vec<H> {
    const NAME: Name = H::NAME;
}

impl<H: HeaderParse> DecodeValues for Vec<H> {
    fn decode<'i, I>(values: &mut I) -> IResult<&'i str, Self>
    where
        I: Iterator<Item = &'i BytesStr>,
    {
        let mut items: Vec<H> = Vec::new();

        for value in values {
            if H::ALLOW_MULTIPLE_VALUES_PER_ENTRY {
                parse_row_comma_separated(value, &mut items)?;
            } else {
                items.push(parse_row_single::<H>(value)?);
            }
        }

        Ok(("", items))
    }
}

/// Parse one header row as a comma separated list
fn parse_row_comma_separated<'a, H: HeaderParse>(
    value: &'a BytesStr,
    items: &mut Vec<H>,
) -> Result<(), nom::Err<VerboseError<&'a str>>> {
    let mut i = value.as_str();

    loop {
        i = i.trim_start_matches(|c: char| c == ',' || c.is_whitespace());

        if i.is_empty() {
            return Ok(());
        }

        let (remaining, item) = H::parse(value.as_ref(), i)?;
        items.push(item);

        i = remaining.trim_start_matches(char::is_whitespace);

        if !i.is_empty() && !i.starts_with(',') {
            return Err(nom::Err::Failure(VerboseError {
                errors: vec![(
                    i,
                    VerboseErrorKind::Context("expected a comma or the end of the header value"),
                )],
            }));
        }
    }
}

fn parse_row_single<H: HeaderParse>(value: &BytesStr) -> Result<H, nom::Err<VerboseError<&str>>> {
    let (remaining, item) = H::parse(value.as_ref(), value.as_str())?;

    if remaining.is_empty() {
        Ok(item)
    } else {
        Err(nom::Err::Failure(VerboseError {
            errors: vec![(
                value.as_str(),
                VerboseErrorKind::Context("trailing bytes after header value"),
            )],
        }))
    }
}

impl<H: ExtendValues> ExtendValues for Vec<H> {
    fn extend_values(&self, ctx: PrintCtx<'_>, values: &mut OneOrMore) {
        for item in self.iter() {
            item.extend_values(ctx, values);
        }
    }

    fn create_values(&self, ctx: PrintCtx<'_>) -> OneOrMore {
        let mut iter = self.iter();

        let first = iter.next().expect("tried to use empty vector");

        let mut values = first.create_values(ctx);

        for item in iter {
            item.extend_values(ctx, &mut values);
        }

        values
    }
}

#[cfg(test)]
mod test {
    use crate::Headers;
    use crate::header::name::Name;
    use crate::header::typed::{Allow, Contact};

    fn headers_with(name: Name, rows: &[&str]) -> Headers {
        let mut headers = Headers::new();

        for row in rows {
            headers.insert(name.clone(), *row);
        }

        headers
    }

    #[test]
    fn malformed_row_is_an_error() {
        let headers = headers_with(Name::CONTACT, &["<sip:"]);
        assert!(headers.get::<Vec<Contact>>(Name::CONTACT).is_err());

        let headers = headers_with(Name::CONTACT, &["<sip:alice@example.org> garbage"]);
        assert!(headers.get::<Vec<Contact>>(Name::CONTACT).is_err());

        let headers = headers_with(Name::CONTACT, &["<sip:alice@example.org>", "<sip:"]);
        assert!(headers.get::<Vec<Contact>>(Name::CONTACT).is_err());
    }

    #[test]
    fn empty_list_elements_are_skipped() {
        let headers = headers_with(Name::ALLOW, &[", INVITE, , ACK,", ""]);
        let allow = headers.get::<Vec<Allow>>(Name::ALLOW).unwrap();
        assert_eq!(allow, vec![Allow("INVITE".into()), Allow("ACK".into())]);

        let headers = headers_with(Name::ALLOW, &[""]);
        assert!(headers.get::<Vec<Allow>>(Name::ALLOW).unwrap().is_empty());
    }
}
