use crate::Result;
use bytes::{Buf, Bytes, BytesMut};
use internal::Finish;
use sip_types::Headers;
use sip_types::msg::{Line, MessageLine, PullParser};
use sip_types::parse::Parse;
use std::io;
use std::str::from_utf8;
use tokio_util::codec::Decoder;

#[allow(clippy::large_enum_variant)]
pub(crate) enum Item {
    DecodedMessage(DecodedMessage),
    KeepAliveRequest,
    KeepAliveResponse,
}

pub(crate) struct DecodedMessage {
    pub line: MessageLine,
    pub headers: Headers,
    pub body: Bytes,

    pub buffer: Bytes,
}

#[derive(Default)]
pub(crate) struct StreamingDecoder {
    head_progress: usize,
    /// Content-Length found in the part of the head before `head_progress`
    content_len: usize,
    /// A keep-alive request was sent and its response is still outstanding
    awaiting_keep_alive_response: bool,
}

impl StreamingDecoder {
    /// Treat the next lone CRLF as the response to a sent keep-alive request
    pub(crate) fn keep_alive_request_sent(&mut self) {
        self.awaiting_keep_alive_response = true;
    }
}

impl Decoder for StreamingDecoder {
    type Item = Item;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        // keep-alive request is "\r\n\r\n", response is "\r\n"
        if src.starts_with(b"\r\n\r\n") {
            src.advance(4);
            return Ok(Some(Item::KeepAliveRequest));
        }

        if self.awaiting_keep_alive_response && src.starts_with(b"\r\n") {
            src.advance(2);
            self.awaiting_keep_alive_response = false;
            return Ok(Some(Item::KeepAliveResponse));
        }

        // a lone CRLF may be the start of a request, wait for more bytes
        if matches!(&src[..], b"\r" | b"\r\n" | b"\r\n\r") {
            return Ok(None);
        }

        // strip leading whitespace
        let whitespace_count = src.iter().take_while(|b| b.is_ascii_whitespace()).count();
        src.advance(whitespace_count);

        // limit message size
        if src.len() > 65535 {
            src.clear();

            return Err(message_too_large());
        }

        let mut parser = PullParser::new(src, self.head_progress);

        // lines before `head_progress` are not parsed again, so resume with their result
        let mut content_len = self.content_len;

        for line in &mut parser {
            let Ok(line) = line else {
                // cannot parse complete message head yet
                self.head_progress = parser.progress();
                self.content_len = content_len;
                return Ok(None);
            };

            // try to find content-length field
            // so the complete message size can be calculated
            let mut split = line.splitn(2, |&c| c == b':');

            let Some(name) = split.next() else {
                continue;
            };

            // whitespace is allowed between the header name and colon
            let name = name.trim_ascii_end();

            let content_length_possible_names = sip_types::Name::CONTENT_LENGTH
                .as_parse_strs()
                .unwrap_or_default();

            if content_length_possible_names
                .iter()
                .any(|str| name.eq_ignore_ascii_case(str.as_bytes()))
            {
                let value = split.next().ok_or_else(malformed)?;
                let value = from_utf8(value).map_err(|_| malformed())?;

                content_len = value.trim().parse::<usize>().map_err(|_| malformed())?;

                if content_len > (u16::MAX as usize) {
                    return Err(message_too_large());
                }
            }
        }

        // parser completed without errors
        // message head should be complete

        // Calculate the complete message size
        let expected_complete_message_size = parser.head_end() + content_len;

        // if the message is not completely inside the buffer, allocate the rest
        // and return
        if src.len() < expected_complete_message_size {
            src.reserve(expected_complete_message_size - src.len());
            return Ok(None);
        }

        // Truncate all bytes which are not related
        // to the current message and are stored inside new_src
        let src_bytes = src.split_to(expected_complete_message_size).freeze();

        // reset state
        self.head_progress = 0;
        self.content_len = 0;

        // reset parser
        parser = PullParser::new(&src_bytes, 0);

        // Now properly parse the message
        let mut message_line = None;
        let mut headers = Headers::new();

        for item in &mut parser {
            let item = item.expect("got error when input was already checked");

            let line = from_utf8(item).map_err(|_| malformed())?;

            if message_line.is_none() {
                match MessageLine::parse(&src_bytes)(line) {
                    Ok((_, line)) => message_line = Some(line),
                    Err(_) => return Err(malformed()),
                }
            } else {
                match Line::parse(&src_bytes, line).finish() {
                    Ok((_, line)) => headers.insert(line.name, line.value),
                    Err(e) => {
                        log::error!("Incoming SIP message has malformed header line, {e}");
                    }
                }
            }
        }

        let head_end = parser.head_end();

        // slice remaining bytes
        let body = src_bytes.slice(head_end..head_end + content_len);
        assert_eq!(content_len, body.len());

        Ok(Some(Item::DecodedMessage(DecodedMessage {
            line: message_line.ok_or_else(malformed)?,
            headers,
            body,
            buffer: src_bytes,
        })))
    }

    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if let Some(item) = self.decode(src)? {
            return Ok(Some(item));
        }

        // trailing whitespace, e.g. a lone CRLF, is not an incomplete message
        if src.iter().all(|b| b.is_ascii_whitespace()) {
            src.clear();
            return Ok(None);
        }

        Err(incomplete_message())
    }
}

fn malformed() -> io::Error {
    io::Error::other("receiving message is malformed")
}

fn incomplete_message() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "stream closed with an incomplete message",
    )
}

fn message_too_large() -> io::Error {
    io::Error::other("receiving message is too large")
}

#[cfg(test)]
mod tests {
    use super::{Item, StreamingDecoder};
    use bytes::{Bytes, BytesMut};
    use tokio_util::codec::Decoder;

    /// Feed all chunks into a new decoder and return the bodies of the decoded messages
    fn decode_bodies<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> Vec<Bytes> {
        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::new();
        let mut bodies = vec![];

        for chunk in chunks {
            buffer.extend_from_slice(chunk);

            while let Some(item) = decoder.decode(&mut buffer).unwrap() {
                let Item::DecodedMessage(message) = item else {
                    panic!("expected only messages");
                };

                bodies.push(message.body);
            }
        }

        assert!(buffer.is_empty(), "unconsumed bytes: {buffer:?}");

        bodies
    }

    fn label(item: Item) -> String {
        match item {
            Item::KeepAliveRequest => "request".to_owned(),
            Item::KeepAliveResponse => "response".to_owned(),
            Item::DecodedMessage(message) => {
                format!(
                    "message({})",
                    String::from_utf8(message.body.to_vec()).unwrap()
                )
            }
        }
    }

    /// Decode everything currently in the buffer and return the items as labels
    fn drain(decoder: &mut StreamingDecoder, buffer: &mut BytesMut) -> Vec<String> {
        let mut labels = vec![];

        while let Some(item) = decoder.decode(buffer).unwrap() {
            labels.push(label(item));
        }

        labels
    }

    /// Feed all chunks into a new decoder and return the decoded items as labels
    fn decode_labels(chunks: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Vec<String> {
        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::new();
        let mut labels = vec![];

        for chunk in chunks {
            buffer.extend_from_slice(chunk.as_ref());
            labels.extend(drain(&mut decoder, &mut buffer));
        }

        assert!(buffer.is_empty(), "unconsumed bytes: {buffer:?}");

        labels
    }

    #[test]
    fn content_length_allows_whitespace_before_colon() {
        for name in ["Content-Length ", "l\t", "l \t"] {
            let message = format!("OPTIONS sip:bob@example.com SIP/2.0\r\n{name}: 4\r\n\r\nbody");

            assert_eq!(decode_bodies([message.as_bytes()]), ["body"], "{name:?}");
        }
    }

    #[test]
    fn content_length_is_retained_when_head_is_fragmented() {
        let mut decoder = StreamingDecoder::default();

        // The read ends inside of a header following Content-Length
        let mut buffer =
            BytesMut::from("OPTIONS sip:bob@example.com SIP/2.0\r\nContent-Length: 4\r\nX-Te");
        assert!(decoder.decode(&mut buffer).unwrap().is_none());

        buffer.extend_from_slice(b"st: 1\r\n\r\nbody");
        let Some(Item::DecodedMessage(message)) = decoder.decode(&mut buffer).unwrap() else {
            panic!("expected a complete message");
        };

        assert_eq!(message.body, "body");
        assert!(buffer.is_empty());
    }

    #[test]
    fn keep_alive_request_fragmented_at_every_position() {
        for split in 0..=4 {
            let (head, tail) = b"\r\n\r\n".split_at(split);

            assert_eq!(decode_labels([head, tail]), ["request"], "split {split}");
        }
    }

    #[test]
    fn keep_alive_request_between_fragmented_messages() {
        let first = b"OPTIONS sip:bob@example.com SIP/2.0\r\nContent-Length: 2\r\n\r\nOK";
        let second = b"OPTIONS sip:alice@example.com SIP/2.0\r\nContent-Length: 2\r\n\r\nHI";

        let mut stream = first.to_vec();
        stream.extend_from_slice(b"\r\n\r\n");
        stream.extend_from_slice(second);

        for split in 0..=4 {
            let at = first.len() + split;

            let labels = decode_labels([&stream[..at], &stream[at..]]);

            assert_eq!(
                labels,
                ["message(OK)", "request", "message(HI)"],
                "split {split}"
            );
        }
    }

    #[test]
    fn incomplete_keep_alive_waits_for_more_bytes() {
        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::new();

        buffer.extend_from_slice(b"\r\n");
        assert!(decoder.decode(&mut buffer).unwrap().is_none());

        buffer.extend_from_slice(b"\r");
        assert!(decoder.decode(&mut buffer).unwrap().is_none());

        buffer.extend_from_slice(b"\n");
        assert!(matches!(
            decoder.decode(&mut buffer).unwrap(),
            Some(Item::KeepAliveRequest)
        ));

        assert!(buffer.is_empty());
    }

    #[test]
    fn keep_alive_and_message_fed_byte_by_byte() {
        let stream = b"\r\n\r\nOPTIONS sip:bob@example.com SIP/2.0\r\nContent-Length: 2\r\n\r\nOK";

        let chunks: Vec<Vec<u8>> = stream.iter().copied().map(|byte| vec![byte]).collect();

        let labels = decode_labels(chunks);

        assert_eq!(labels, ["request", "message(OK)"]);
    }

    #[test]
    fn crlf_before_message_is_a_response_only_when_awaited() {
        let stream = b"\r\nOPTIONS sip:bob@example.com SIP/2.0\r\nContent-Length: 2\r\n\r\nOK";

        assert_eq!(decode_labels([stream]), ["message(OK)"]);

        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::from(stream.as_slice());
        decoder.keep_alive_request_sent();

        assert_eq!(
            drain(&mut decoder, &mut buffer),
            ["response", "message(OK)"]
        );
        assert!(buffer.is_empty());
    }

    #[test]
    fn lone_response_is_decoded_only_when_awaited() {
        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::from("\r\n");

        assert!(drain(&mut decoder, &mut buffer).is_empty());

        decoder.keep_alive_request_sent();
        assert_eq!(drain(&mut decoder, &mut buffer), ["response"]);
        assert!(buffer.is_empty());

        // the response was received, so the next lone CRLF is not one
        buffer.extend_from_slice(b"\r\n");
        assert!(drain(&mut decoder, &mut buffer).is_empty());
        assert_eq!(&buffer[..], b"\r\n");
    }

    #[test]
    fn responses_to_consecutive_requests_are_not_a_request() {
        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::new();
        let mut labels = vec![];

        for _ in 0..2 {
            decoder.keep_alive_request_sent();
            buffer.extend_from_slice(b"\r\n");
            labels.extend(drain(&mut decoder, &mut buffer));
        }

        assert_eq!(labels, ["response", "response"]);
        assert!(buffer.is_empty());
    }

    #[test]
    fn request_and_response_in_one_read() {
        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::from("\r\n\r\n\r\n");
        decoder.keep_alive_request_sent();

        assert_eq!(drain(&mut decoder, &mut buffer), ["request", "response"]);
        assert!(buffer.is_empty());
    }

    #[test]
    fn request_while_response_is_awaited() {
        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::from("\r\n\r\n");
        decoder.keep_alive_request_sent();

        assert_eq!(drain(&mut decoder, &mut buffer), ["request"]);

        buffer.extend_from_slice(b"\r\n");
        assert_eq!(drain(&mut decoder, &mut buffer), ["response"]);
        assert!(buffer.is_empty());
    }

    #[test]
    fn whitespace_at_eof_is_ignored() {
        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::from("\r\n");

        assert!(decoder.decode(&mut buffer).unwrap().is_none());
        assert!(decoder.decode_eof(&mut buffer).unwrap().is_none());
        assert!(buffer.is_empty());
    }

    #[test]
    fn awaited_response_at_eof_is_decoded() {
        let mut decoder = StreamingDecoder::default();
        let mut buffer = BytesMut::from("\r\n");
        decoder.keep_alive_request_sent();

        assert!(matches!(
            decoder.decode_eof(&mut buffer).unwrap(),
            Some(Item::KeepAliveResponse)
        ));
        assert!(decoder.decode_eof(&mut buffer).unwrap().is_none());
        assert!(buffer.is_empty());
    }

    #[test]
    fn incomplete_message_at_eof_is_an_error() {
        let mut decoder = StreamingDecoder::default();
        let mut buffer =
            BytesMut::from("OPTIONS sip:bob@example.com SIP/2.0\r\nContent-Length: 2\r\n\r\nO");

        assert!(decoder.decode(&mut buffer).unwrap().is_none());
        assert!(decoder.decode_eof(&mut buffer).is_err());
    }
}
