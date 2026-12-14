//! A failed SDP offer or answer leaves the session unchanged.

use ezk_rtc::sdp::{
    LocalMediaId, MediaId, SdpError, SdpSession, SdpSessionConfig, SdpSessionEvent,
    SessionDescription, TransportCreateError, TransportType,
};
use sdp_types::Direction;

use crate::common::{make_session, satisfy_transport_changes};

mod common;

const AUDIO: &str = "m=audio 4000 RTP/AVP 9\r\n";
const SENDONLY_AUDIO: &str = "m=audio 4000 RTP/AVP 9\r\na=sendonly\r\n";
const SDES_WITHOUT_CRYPTO: &str = "m=audio 4002 RTP/SAVP 9\r\n";

fn offer(media: &str) -> SessionDescription {
    SessionDescription::parse(
        &format!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n{media}"
        )
        .into(),
    )
    .unwrap()
}

fn answerer() -> SdpSession {
    make_session(SdpSessionConfig::default()).1
}

fn assert_no_events_or_transport_changes(session: &mut SdpSession) {
    if let Some(event) = session.pop_event() {
        panic!("unexpected event {event:?}");
    }

    assert!(
        session.pop_transport_change().is_none(),
        "unexpected transport change"
    );
}

fn media_added(session: &mut SdpSession) -> Vec<MediaId> {
    std::iter::from_fn(|| session.pop_event())
        .filter_map(|event| match event {
            SdpSessionEvent::MediaAdded(added) => Some(added.id),
            _ => None,
        })
        .collect()
}

#[test]
fn failed_offer_leaves_the_session_unchanged() {
    let mut session = answerer();

    let error = session
        .receive_sdp_offer(offer(&format!("{AUDIO}{SDES_WITHOUT_CRYPTO}")))
        .err();
    assert!(
        matches!(
            error,
            Some(SdpError::CreateTransport(
                TransportCreateError::FailedSdesSrtp(_)
            ))
        ),
        "{error:?}"
    );

    assert_no_events_or_transport_changes(&mut session);
    assert_eq!(session.media_iter().count(), 0);
    assert_eq!(session.rtp_sessions().count(), 0);

    let state = session.receive_sdp_offer(offer(AUDIO)).unwrap();
    satisfy_transport_changes(&mut session, 5000);
    session.create_sdp_answer(state);
    assert_eq!(media_added(&mut session).len(), 1);
}

#[test]
fn failed_reoffer_keeps_the_active_media() {
    let mut session = answerer();

    let state = session.receive_sdp_offer(offer(AUDIO)).unwrap();
    satisfy_transport_changes(&mut session, 5000);
    session.create_sdp_answer(state);
    let [media_id] = media_added(&mut session)[..] else {
        panic!("expected one media");
    };

    let error = session
        .receive_sdp_offer(offer(&format!("{SENDONLY_AUDIO}{SDES_WITHOUT_CRYPTO}")))
        .err();
    assert!(error.is_some());

    assert_no_events_or_transport_changes(&mut session);
    let media: Vec<_> = session
        .media_iter()
        .map(|media| (media.id(), media.direction()))
        .collect();
    assert_eq!(media, [(media_id, Direction::SendRecv)]);
    assert_eq!(session.rtp_sessions().count(), 1);

    let state = session.receive_sdp_offer(offer(AUDIO)).unwrap();
    session.create_sdp_answer(state);
    assert_no_events_or_transport_changes(&mut session);
    assert_eq!(
        session
            .media_iter()
            .map(|media| media.id())
            .collect::<Vec<_>>(),
        [media_id]
    );
}

/// Offer two audio media from a session using `config`, returns it and the answer of a peer
fn offer_two_audio_media(config: SdpSessionConfig) -> (SdpSession, SessionDescription) {
    let (audio, mut offerer) = make_session(config);
    add_media(&mut offerer, audio);
    add_media(&mut offerer, audio);
    satisfy_transport_changes(&mut offerer, 1000);

    let mut answerer = answerer();
    let state = answerer
        .receive_sdp_offer(offerer.create_sdp_offer())
        .unwrap();
    satisfy_transport_changes(&mut answerer, 2000);
    let answer = answerer.create_sdp_answer(state);

    (offerer, answer)
}

fn add_media(session: &mut SdpSession, local_media_id: LocalMediaId) {
    session.add_media(local_media_id, Direction::SendRecv, None, None);
}

fn sdes_config() -> SdpSessionConfig {
    SdpSessionConfig {
        offer_transport: TransportType::SdesSrtp,
        offer_ice: false,
        ..Default::default()
    }
}

/// Assert that `answer` fails with `matches_error` without changing `offerer`, then accept `valid_answer`
fn assert_failed_answer_is_retryable(
    mut offerer: SdpSession,
    answer: SessionDescription,
    valid_answer: SessionDescription,
    matches_error: impl Fn(&SdpError) -> bool,
) {
    let error = offerer.receive_sdp_answer(answer).unwrap_err();
    assert!(matches_error(&error), "{error:?}");

    assert_no_events_or_transport_changes(&mut offerer);
    assert_eq!(offerer.media_iter().count(), 0);
    assert_eq!(offerer.offered_media().count(), 2);
    assert_eq!(offerer.rtp_sessions().count(), 0);

    offerer.receive_sdp_answer(valid_answer).unwrap();
    assert_eq!(media_added(&mut offerer).len(), 2);
    assert_eq!(offerer.media_iter().count(), 2);
}

#[test]
fn failed_transport_in_an_answer_leaves_the_session_unchanged() {
    let (offerer, mut answer) = offer_two_audio_media(sdes_config());

    // Each m-line uses its own transport without the BUNDLE group
    answer.group.clear();
    let mut broken = answer.clone();
    broken.media_descriptions[1].crypto.clear();

    assert_failed_answer_is_retryable(offerer, broken, answer, |error| {
        matches!(
            error,
            SdpError::CreateTransport(TransportCreateError::FailedSdesSrtp(_))
        )
    });
}

#[test]
fn unknown_codec_in_an_answer_leaves_the_session_unchanged() {
    let (offerer, answer) = offer_two_audio_media(sdes_config());

    let mut broken = answer.clone();
    broken.media_descriptions[1].media.fmts = vec![0];

    assert_failed_answer_is_retryable(offerer, broken, answer, |error| {
        matches!(error, SdpError::AnswerHasNoValidCodecs)
    });
}

#[test]
fn answer_mlines_without_mid_match_their_own_offered_media() {
    let (mut offerer, mut answer) = offer_two_audio_media(SdpSessionConfig {
        offer_transport: TransportType::Rtp,
        offer_ice: true,
        ..Default::default()
    });

    answer.group.clear();
    for media_description in &mut answer.media_descriptions {
        media_description.mid = None;
    }
    assert!(answer.ice_ufrag.is_some() || answer.media_descriptions[0].ice_ufrag.is_some());

    let offered: Vec<_> = offerer.offered_media().map(|media| media.id()).collect();
    offerer.receive_sdp_answer(answer).unwrap();

    assert_eq!(offered.len(), 2);
    assert_eq!(media_added(&mut offerer), offered);
    assert_eq!(
        offerer
            .media_iter()
            .map(|media| media.id())
            .collect::<Vec<_>>(),
        offered
    );
}
