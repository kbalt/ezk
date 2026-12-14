//! Matching of SDP m-lines to media and transports when receiving offers and answers.

use ezk_rtc::{
    rtp_transport::Connectivity,
    sdp::{
        MediaId, SdpSession, SdpSessionConfig, SdpSessionEvent, SessionDescription, TransportType,
    },
};
use sdp_types::Direction;

use crate::common::{make_session, satisfy_transport_changes};

mod common;

const AUDIO: &str = "m=audio 4000 RTP/AVP 9\r\n";
const OTHER_AUDIO: &str = "m=audio 4002 RTP/AVP 9\r\n";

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

fn rtp_config() -> SdpSessionConfig {
    SdpSessionConfig {
        offer_transport: TransportType::Rtp,
        offer_ice: false,
        ..Default::default()
    }
}

fn events(session: &mut SdpSession) -> Vec<SdpSessionEvent> {
    std::iter::from_fn(|| session.pop_event()).collect()
}

fn media_added(session: &mut SdpSession) -> Vec<MediaId> {
    events(session)
        .into_iter()
        .filter_map(|event| match event {
            SdpSessionEvent::MediaAdded(added) => Some(added.id),
            _ => None,
        })
        .collect()
}

fn media(session: &SdpSession) -> Vec<(MediaId, Direction)> {
    session
        .media_iter()
        .map(|media| (media.id(), media.direction()))
        .collect()
}

/// Answer `offer` with `session`
fn accept_offer(session: &mut SdpSession, offer: SessionDescription) -> SessionDescription {
    let state = session.receive_sdp_offer(offer).unwrap();
    satisfy_transport_changes(session, 5000);
    session.create_sdp_answer(state)
}

#[test]
fn mlines_with_the_same_address_share_a_transport_and_keep_their_media() {
    let mut session = answerer();
    let two_mlines = format!("{AUDIO}{AUDIO}");

    accept_offer(&mut session, offer(&two_mlines));
    let added = media_added(&mut session);
    assert_eq!(added.len(), 2);
    assert_eq!(session.rtp_sessions().count(), 1);

    accept_offer(&mut session, offer(&two_mlines));
    assert!(events(&mut session).is_empty());
    assert_eq!(
        session
            .media_iter()
            .map(|media| media.id())
            .collect::<Vec<_>>(),
        added
    );
}

#[test]
fn bundled_mlines_share_the_transport_of_the_first() {
    let mut session = answerer();

    accept_offer(
        &mut session,
        offer(&format!(
            "a=group:BUNDLE a b\r\n{AUDIO}a=mid:a\r\n{OTHER_AUDIO}a=mid:b\r\n"
        )),
    );

    let transports: Vec<_> = events(&mut session)
        .into_iter()
        .filter_map(|event| match event {
            SdpSessionEvent::MediaAdded(added) => Some(added.transport_id),
            _ => None,
        })
        .collect();
    assert_eq!(transports.len(), 2);
    assert_eq!(transports[0], transports[1]);
    assert_eq!(session.rtp_sessions().count(), 1);
}

#[test]
fn reoffer_changes_the_direction_and_removes_media_it_omits() {
    let mut session = answerer();

    accept_offer(&mut session, offer(&format!("{AUDIO}{OTHER_AUDIO}")));
    let [kept, omitted] = media_added(&mut session)[..] else {
        panic!("expected two media");
    };

    accept_offer(&mut session, offer(&format!("{AUDIO}a=sendonly\r\n")));
    let events = events(&mut session);
    assert!(
        matches!(
            &events[..],
            [
                SdpSessionEvent::MediaChanged(changed),
                SdpSessionEvent::MediaRemoved(removed),
            ] if changed.id == kept
                && changed.old_direction == Direction::SendRecv
                && changed.new_direction == Direction::RecvOnly
                && removed.id == omitted
        ),
        "{events:?}"
    );
    assert_eq!(media(&session), [(kept, Direction::RecvOnly)]);
}

#[test]
fn answer_changes_the_direction_of_active_media() {
    let (audio, mut offerer) = make_session(rtp_config());
    let mut answerer = answerer();

    let active = offerer.add_media(audio, Direction::SendRecv, None, None);
    satisfy_transport_changes(&mut offerer, 1000);
    let answer = accept_offer(&mut answerer, offerer.create_sdp_offer());
    offerer.receive_sdp_answer(answer).unwrap();
    events(&mut offerer);

    let added = offerer.add_media(audio, Direction::SendRecv, None, None);
    satisfy_transport_changes(&mut offerer, 1000);
    let mut answer = accept_offer(&mut answerer, offerer.create_sdp_offer());
    answer.media_descriptions[0].direction = Direction::RecvOnly;
    offerer.receive_sdp_answer(answer).unwrap();

    let events = events(&mut offerer);
    assert!(
        matches!(
            &events[..],
            [
                SdpSessionEvent::MediaChanged(changed),
                SdpSessionEvent::MediaAdded(new),
            ] if changed.id == active
                && changed.new_direction == Direction::SendOnly
                && new.id == added
        ),
        "{events:?}"
    );
    assert_eq!(
        media(&offerer),
        [(active, Direction::SendOnly), (added, Direction::SendRecv)]
    );
}

#[test]
fn media_added_during_an_offer_bundles_on_the_answered_transport() {
    let (audio, mut offerer) = make_session(rtp_config());
    let mut answerer = answerer();

    offerer.add_media(audio, Direction::SendRecv, None, None);
    satisfy_transport_changes(&mut offerer, 1000);
    let offer = offerer.create_sdp_offer();

    offerer.add_media(audio, Direction::SendRecv, None, None);
    satisfy_transport_changes(&mut offerer, 1002);

    let answer = accept_offer(&mut answerer, offer);
    offerer.receive_sdp_answer(answer).unwrap();
    satisfy_transport_changes(&mut offerer, 1000);

    let answer = accept_offer(&mut answerer, offerer.create_sdp_offer());
    offerer.receive_sdp_answer(answer).unwrap();
    assert_eq!(offerer.media_iter().count(), 2);
}

#[test]
fn ice_attributes_in_an_answer_to_an_offer_without_ice_are_ignored() {
    let (audio, mut offerer) = make_session(rtp_config());
    let mut answerer = answerer();

    offerer.add_media(audio, Direction::SendRecv, None, None);
    satisfy_transport_changes(&mut offerer, 1000);
    let answer = accept_offer(&mut answerer, offerer.create_sdp_offer());

    let answer = answer.to_string().replacen(
        "t=0 0\r\n",
        "t=0 0\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n",
        1,
    );
    offerer
        .receive_sdp_answer(SessionDescription::parse(&answer.into()).unwrap())
        .unwrap();

    let connectivity: Vec<_> = offerer
        .rtp_sessions()
        .map(|(_, transport, _)| matches!(transport.connectivity(), Connectivity::Static { .. }))
        .collect();
    assert_eq!(connectivity, [true]);
}
