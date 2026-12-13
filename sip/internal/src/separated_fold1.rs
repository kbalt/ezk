use core::marker::PhantomData;
use nom::{
    Check, Err, Input, Mode, OutputM, OutputMode, PResult, Parser,
    error::{ErrorKind, ParseError},
};

pub fn separated_fold1<I, E, SEP, ITEM, G, H, R>(
    separator: SEP,
    parser: ITEM,
    init: H,
    g: G,
) -> impl Parser<I, Output = R, Error = E>
where
    I: Clone + Input,
    SEP: Parser<I, Error = E>,
    ITEM: Parser<I, Error = E>,
    G: FnMut(R, <ITEM as Parser<I>>::Output) -> R,
    H: FnMut() -> R,
    E: ParseError<I>,
{
    SeparatedFold1 {
        separator,
        parser,
        g,
        init,
        r: PhantomData,
    }
}

struct SeparatedFold1<SEP, ITEM, G, H, R> {
    separator: SEP,
    parser: ITEM,
    g: G,    // accumulator step: FnMut(R, Item) -> R
    init: H, // accumulator init:  FnMut() -> R
    r: PhantomData<R>,
}

impl<I, SEP, ITEM, G, H, R, E> Parser<I> for SeparatedFold1<SEP, ITEM, G, H, R>
where
    I: Clone + Input,
    SEP: Parser<I, Error = E>,
    ITEM: Parser<I, Error = E>,
    G: FnMut(R, <ITEM as Parser<I>>::Output) -> R,
    H: FnMut() -> R,
    E: ParseError<I>,
{
    type Output = R;
    type Error = E;

    fn process<OM: OutputMode>(&mut self, mut i: I) -> PResult<OM, I, R, E> {
        let mut res = OM::Output::bind(|| (self.init)());

        // first element: failure here is a hard error
        match self.parser.process::<OM>(i.clone()) {
            Err(e) => return Err(e),
            Ok((i1, o)) => {
                res = OM::Output::combine(res, o, |res, o| (self.g)(res, o));
                i = i1;
            }
        }

        loop {
            let len = i.input_len();
            match self
                .separator
                .process::<OutputM<Check, Check, OM::Incomplete>>(i.clone())
            {
                Err(Err::Error(_)) => return Ok((i, res)),
                Err(Err::Failure(e)) => return Err(Err::Failure(e)),
                Err(Err::Incomplete(e)) => return Err(Err::Incomplete(e)),
                Ok((i1, _)) => match self
                    .parser
                    .process::<OutputM<OM::Output, Check, OM::Incomplete>>(i1.clone())
                {
                    Err(Err::Error(_)) => return Ok((i, res)),
                    Err(Err::Failure(e)) => return Err(Err::Failure(e)),
                    Err(Err::Incomplete(e)) => return Err(Err::Incomplete(e)),
                    Ok((i2, o)) => {
                        // separator+element must consume something
                        if i2.input_len() == len {
                            return Err(Err::Error(OM::Error::bind(|| {
                                E::from_error_kind(i, ErrorKind::SeparatedList)
                            })));
                        }
                        res = OM::Output::combine(res, o, |res, o| (self.g)(res, o));
                        i = i2;
                    }
                },
            }
        }
    }
}
