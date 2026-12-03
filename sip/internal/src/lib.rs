//! Internal EZK util functions shared between crates.

mod ws;

pub type IResult<I, O> = nom::IResult<I, O, nom_language::error::VerboseError<I>>;
pub use nom::Finish;
use nom_language::error::VerboseError;
pub use ws::ws;

pub fn verbose_error_to_owned(i: VerboseError<&str>) -> VerboseError<String> {
    i.into()
}

pub fn identity<E>() -> impl Fn(&str) -> nom::IResult<&str, &str, E> {
    move |i| Ok(("", i))
}
