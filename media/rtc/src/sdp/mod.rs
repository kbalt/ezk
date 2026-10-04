//! # SDP media session
//!
//! See [`SdpSession`].
//!
//! Manages one or more [`RtpTransport`] and [`RtpSession`] pairs, depending on the local configuration and support for
//! transport bundling by the peer.

use super::{
    opt_min,
    rtp_transport::{Connectivity, RtpTransport, RtpTransportEvent, RtpTransportPorts},
};
use crate::{
    rtp::RtpPacket,
    rtp_session::{
        ForwardRtpPacket, RtpInboundStream, RtpOutboundStream, RtpSession, RtpSessionPollEvent,
        RtpSessionReceiveRtcpEvent, RxStream, SendRtpPacket,
    },
    rtp_transport::{RtpOrRtcp, TransportConnectionState},
    sdp::{
        event::MediaRemoved,
        local_media::{ChosenCodec, LocalMedia},
        media::MediaSsrcs,
        transport::remote_ice_credentials,
    },
    ssl::DtlsContext,
};
use bytes::Bytes;
use bytesstr::BytesStr;
use ice::{Component, IceAgent, IceCredentials, ReceivedPkt};
use rtcp_types::Compound;
use sdp_types::{
    Connection, Fingerprint, FingerprintAlgorithm, Fmtp, Group, IceCandidate, IceOptions,
    MediaDescription, MsId, Origin, Rtcp, RtcpFeedback, RtcpFeedbackKind, RtcpFeedbackPt, RtpMap,
    Time, TransportProtocol, UnknownAttribute,
};
use slotmap::{SlotMap, new_key_type};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    mem::take,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use transport::{NegotiatedAnswer, OfferedTransport};

mod codecs;
mod config;
mod event;
mod local_media;
mod media;
mod pending_media;
mod rtp_extensions;
mod transport;

pub use codecs::{Codec, Codecs};
pub use config::{BundlePolicy, RtcpMuxPolicy, SdpSessionConfig, TransportType};
pub use event::{
    IceConnectionStateChanged, IceGatheringStateChanged, MediaAdded, MediaChanged, NegotiatedCodec,
    NegotiatedDtmf, SdpSessionEvent, TransportChange, TransportConnectionStateChanged,
};
pub use ice::{IceConnectionState, IceGatheringState};
pub use local_media::LocalMediaId;
pub use media::{Media, MediaId};
pub use pending_media::PendingMedia;
pub use sdp_types::{Direction, MediaType, ParseSessionDescriptionError, SessionDescription};
pub use transport::{ResolveError, TransportCreateError};

const MAX_UNSENT_MEDIA_AGE: Duration = Duration::from_millis(200);

#[derive(Debug, thiserror::Error)]
pub enum SdpError {
    #[error(transparent)]
    CreateTransport(#[from] TransportCreateError),
    #[error("Transport bundling is not supported by the peer")]
    PeerDoesNotSupportBundling,
    #[error("SDP answer did not contain any previously offered codec")]
    AnswerHasNoValidCodecs,
    #[error("Failed to map media m-line-index={mline} of SDP answer to any offered media")]
    AnswerContainsUnknownMedia { mline: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportId(u32);

new_key_type! {
    /// Internal id for transport that has been offered but negotiation hasn't been completed
    struct OfferedTransportId;
    /// Internal id for transport that is up and running
    struct EstablishedTransportId;
}

/// Reference to either a established or offered transport
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AnyTransportId {
    Established(EstablishedTransportId),
    Offered(OfferedTransportId),
}

/// Sans-IO SDP session
pub struct SdpSession {
    config: SdpSessionConfig,

    id: u64,
    version: u64,

    // Local ip address to use in connection attribute
    address: IpAddr,

    // Local configured media codecs
    next_pt: u8,
    local_media: SlotMap<LocalMediaId, LocalMedia>,

    // ICE
    ice_credentials: IceCredentials,
    stun_servers: Vec<SocketAddr>,

    // DTLS
    dtls_context: DtlsContext,
    fingerprint: Fingerprint,

    // Transports
    next_transport_id: u32,
    transports: SlotMap<EstablishedTransportId, EstablishedTransport>,
    offered_transports: SlotMap<OfferedTransportId, OfferedTransport>,

    // Negotiated media
    next_media_id: MediaId,
    media: Vec<Media>,

    // Pending changes for the next SDP exchange
    offered_changes: Vec<PendingChange>,
    pending_changes: Vec<PendingChange>,

    // Events for the user
    transport_changes: VecDeque<TransportChange>,
    events: VecDeque<SdpSessionEvent>,
}

struct EstablishedTransport {
    public_id: TransportId,
    transport: RtpTransport,
    rtp_session: RtpSession,

    /// SDP ICE candidates received when creating the transport
    /// These are used to later to match new media lines to existing transports
    initial_remote_ice_candidates: Vec<IceCandidate>,
}

enum PendingChange {
    AddMedia(PendingMedia),
    RemoveMedia(MediaId),
    ChangeDirection(MediaId, Direction),
    RestartIce,
}

/// Some additional information to create a SDP answer. Must be passed into [`SdpSession::create_sdp_answer`].
///
/// All pending transport changes must be handled before creating the answer.
pub struct SdpAnswerState(Vec<SdpResponseEntry>);

enum SdpResponseEntry {
    Active(MediaId),
    Rejected {
        mline: sdp_types::Media,
        mid: Option<BytesStr>,
    },
}

/// Changes to the session that accept a remote offer
struct OfferPlan {
    entries: Vec<OfferPlanEntry>,
    new_transports: Vec<NewTransport>,
    ice_updates: HashMap<EstablishedTransportId, IceUpdate>,
}

/// Change an m-line of a remote offer makes to the session
enum OfferPlanEntry {
    /// The m-line matches the active media at `position` in [`SdpSession::media`]
    Matched {
        position: usize,
        direction: DirectionBools,
    },
    Add {
        mline: usize,
        local_media_id: LocalMediaId,
        chosen_codec: ChosenCodec,
        transport: PlannedTransport,
    },
    Rejected {
        mline: usize,
    },
}

impl OfferPlan {
    /// Returns if an entry matches the active media at `position`
    fn matches_active_media(&self, position: usize) -> bool {
        self.entries.iter().any(|entry| {
            matches!(entry, OfferPlanEntry::Matched { position: matched, .. } if *matched == position)
        })
    }
}

/// Changes to the session that accept a remote answer
struct AnswerPlan {
    entries: Vec<AnswerPlanEntry>,
    answered_transports: Vec<AnsweredTransport>,
    ice_updates: HashMap<EstablishedTransportId, IceUpdate>,
}

/// Change an m-line of a remote answer makes to the session
enum AnswerPlanEntry {
    Matched {
        media_id: MediaId,
        direction: DirectionBools,
    },
    /// The m-line accepts the offered media at `offered_index` in [`SdpSession::offered_changes`]
    Add {
        mline: usize,
        offered_index: usize,
        chosen_codec: ChosenCodec,
        transport: PlannedTransport,
    },
}

impl AnswerPlan {
    /// Returns if an entry accepts the offered media at `offered_index`
    fn accepts_offered_media(&self, offered_index: usize) -> bool {
        self.entries.iter().any(|entry| {
            matches!(entry, AnswerPlanEntry::Add { offered_index: added, .. } if *added == offered_index)
        })
    }
}

/// Offered transport accepted by the m-line `mline` of a remote answer
struct AnsweredTransport {
    offered_id: OfferedTransportId,
    mline: usize,
    negotiated: NegotiatedAnswer,
}

/// Transport of a media added by a plan
#[derive(Clone, Copy)]
enum PlannedTransport {
    Established(EstablishedTransportId),
    /// Index into the transports the plan creates
    New(usize),
}

/// Transport created for a remote offer
struct NewTransport {
    transport: RtpTransport,
    rtp_session: RtpSession,
    initial_remote_ice_candidates: Vec<IceCandidate>,
}

#[derive(Default)]
struct IceUpdate {
    remote_credentials: RemoteIceCredentialsChange,
    /// New candidates to add
    candidates: Vec<IceCandidate>,
}

#[derive(Default)]
enum RemoteIceCredentialsChange {
    /// Only candidates are added
    #[default]
    Unchanged,
    /// The peer restarted ICE
    Restart(IceCredentials),
    /// The ICE agent has no remote credentials, e.g. after ICE was restarted locally
    Set(IceCredentials),
}

impl SdpSession {
    /// Create a new SdpSession with the given config and `address`.
    ///
    /// The `address` will be put into the SDP connection attribute, which will serve as fallback address if no ICE is
    /// used.
    pub fn new(address: IpAddr, config: SdpSessionConfig) -> Self {
        let dtls_context = DtlsContext::new(config.mtu);

        let fingerprint = Fingerprint {
            algorithm: FingerprintAlgorithm::SHA256,
            fingerprint: dtls_context.fingerprint(),
        };

        SdpSession {
            config,
            id: u64::from(rand::random::<u16>()),
            version: u64::from(rand::random::<u16>()),
            address,
            next_pt: 96,
            local_media: SlotMap::with_key(),
            ice_credentials: IceCredentials::random(),
            stun_servers: Vec::new(),
            dtls_context,
            fingerprint,
            next_transport_id: 0,
            transports: SlotMap::with_key(),
            offered_transports: SlotMap::with_key(),
            next_media_id: MediaId(0),
            media: Vec::new(),
            offered_changes: Vec::new(),
            pending_changes: Vec::new(),
            transport_changes: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// Register codecs for a media type with a limit of how many media session by can be created
    ///
    /// Returns `None` if no more payload type numbers are available
    pub fn add_local_media(
        &mut self,
        mut codecs: Codecs,
        direction: Direction,
    ) -> Option<LocalMediaId> {
        let prev_next_pt = self.next_pt;

        // Assign dynamic payload type numbers
        for codec in &mut codecs.codecs {
            if codec.offer_pt.is_some() {
                continue;
            }

            // Check if the same "encoding" has been registered before and re-use that payload type
            let existing_pt = self.local_media.values().find_map(|m| {
                if m.codecs.media_type != codecs.media_type {
                    None
                } else {
                    m.codecs
                        .codecs
                        .iter()
                        .find(|existing_codec| existing_codec.is_same_encoding(codec))
                        .map(|same_codec| same_codec.offer_pt.expect("payload type must be set"))
                }
            });

            // Find out which payload type to use for the codec
            let pt = if let Some(existing_pt) = existing_pt {
                existing_pt
            } else {
                let pt = self.next_pt;

                self.next_pt += 1;

                if self.next_pt > 127 {
                    self.next_pt = prev_next_pt;
                    return None;
                }

                pt
            };

            codec.offer_pt = Some(pt);

            // Assign a payload number for RTX payload type
            if codec.allow_rtx {
                codec.offer_rtx_pt = Some(self.next_pt);

                self.next_pt += 1;

                if self.next_pt > 127 {
                    self.next_pt = prev_next_pt;
                    return None;
                }
            }
        }

        let mut dtmf = vec![];

        if codecs.allow_dtmf {
            let clock_rates: BTreeSet<u32> =
                codecs.codecs.iter().map(|codec| codec.clock_rate).collect();

            for clock_rate in clock_rates {
                dtmf.push((self.next_pt, clock_rate));

                if self.next_pt > 127 {
                    self.next_pt = prev_next_pt;
                    return None;
                }
            }
        }

        Some(self.local_media.insert(LocalMedia {
            codecs,
            direction: direction.into(),
            dtmf,
        }))
    }

    /// Add a stun server to use for ICE
    pub fn add_stun_server(&mut self, server: SocketAddr) {
        self.stun_servers.push(server);

        for transports in self.transports.values_mut() {
            match transports.transport.connectivity_mut() {
                Connectivity::Static { .. } => {}
                Connectivity::Ice(ice_agent) => ice_agent.add_stun_server(server),
            }
        }

        for transports in self.offered_transports.values_mut() {
            if let Some(ice_agent) = transports.ice_agent() {
                ice_agent.add_stun_server(server)
            }
        }
    }

    /// Request a new media session to be created
    pub fn add_media(
        &mut self,
        local_media_id: LocalMediaId,
        direction: Direction,
        stream_id: Option<String>,
        track_id: Option<String>,
    ) -> MediaId {
        let media_id = self.next_media_id.increment();

        // Find out which type of transport to use for this media
        let transport_kind = self
            .transports
            .values()
            .map(|e| e.transport.type_())
            .max()
            .unwrap_or(self.config.offer_transport);

        // Find a transport of the previously found type to bundle
        let bundle_transport_id = self
            .transports
            .iter()
            .find(|(_, e)| e.transport.type_() == transport_kind)
            .map(|(id, _)| AnyTransportId::Established(id))
            .or_else(|| {
                // also search offered transports
                self.offered_transports
                    .iter()
                    .find(|(_, t)| t.type_() == transport_kind)
                    .map(|(id, _)| AnyTransportId::Offered(id))
            });

        let (standalone_transport, bundle_transport) = match self.config.bundle_policy {
            BundlePolicy::MaxCompat => {
                let ice_agent = self.make_ice_agent();

                let public_transport_id = self.make_public_transport_id();

                let standalone_transport_id =
                    self.offered_transports.insert(OfferedTransport::new(
                        &mut self.transport_changes,
                        public_transport_id,
                        transport_kind,
                        ice_agent,
                        matches!(self.config.rtcp_mux_policy, RtcpMuxPolicy::Require),
                        self.config.enable_cryptex,
                    ));

                (
                    Some(AnyTransportId::Offered(standalone_transport_id)),
                    bundle_transport_id.unwrap_or(AnyTransportId::Offered(standalone_transport_id)),
                )
            }
            BundlePolicy::MaxBundle => {
                // Force bundling, only create a transport if none exists yet
                let transport_id = if let Some(existing_transport) = bundle_transport_id {
                    existing_transport
                } else {
                    let ice_agent = self.make_ice_agent();

                    let public_transport_id = self.make_public_transport_id();

                    let id = self.offered_transports.insert(OfferedTransport::new(
                        &mut self.transport_changes,
                        public_transport_id,
                        transport_kind,
                        ice_agent,
                        matches!(self.config.rtcp_mux_policy, RtcpMuxPolicy::Require),
                        self.config.enable_cryptex,
                    ));

                    AnyTransportId::Offered(id)
                };

                (None, transport_id)
            }
        };

        self.pending_changes
            .push(PendingChange::AddMedia(PendingMedia {
                id: media_id,
                local_media_id,
                media_type: self.local_media[local_media_id].codecs.media_type,
                mid: media_id.0.to_string().into(),
                stream_id: stream_id.map(Into::into),
                track_id: track_id.map(Into::into),
                direction,
                use_avpf: self.config.offer_avpf,
                standalone_transport_id: standalone_transport,
                bundle_transport_id: bundle_transport,
            }));

        media_id
    }

    fn make_ice_agent(&mut self) -> Option<IceAgent> {
        if !self.config.offer_ice {
            return None;
        }

        let mut ice_agent = IceAgent::new_for_offer(
            self.ice_credentials.clone(),
            true,
            matches!(self.config.rtcp_mux_policy, RtcpMuxPolicy::Require),
        );

        for server in &self.stun_servers {
            ice_agent.add_stun_server(*server);
        }

        Some(ice_agent)
    }

    /// Mark the media as deleted
    ///
    /// The actual deletion will be performed with the next SDP exchange
    pub fn remove_media(&mut self, media_id: MediaId) {
        let already_exists = self
            .pending_changes
            .iter()
            .any(|c| matches!(c, PendingChange::RemoveMedia(id) if *id == media_id));

        if !already_exists && self.media.iter().any(|e| e.id == media_id) {
            self.pending_changes
                .push(PendingChange::RemoveMedia(media_id))
        }
    }

    /// Mark the media to be updated with the newly given direction
    pub fn update_media(&mut self, media_id: MediaId, new_direction: Direction) {
        if self.media.iter().any(|e| e.id == media_id) {
            self.pending_changes
                .push(PendingChange::ChangeDirection(media_id, new_direction))
        }
    }

    /// Restart ICE on all transports with the next SDP offer
    ///
    /// The offer created by the next call to [`create_sdp_offer`](Self::create_sdp_offer) contains new ICE credentials
    ///
    /// Media continues to be sent on the candidate pairs in use until ICE has selected new ones
    ///
    /// A restart is required to recover from a failed ICE connection, e.g. after the network changed.
    pub fn restart_ice(&mut self) {
        let uses_ice = self
            .transports
            .values()
            .any(|t| matches!(t.transport.connectivity(), Connectivity::Ice(..)));

        let already_pending = self
            .pending_changes
            .iter()
            .any(|c| matches!(c, PendingChange::RestartIce));

        if uses_ice && !already_pending {
            self.pending_changes.push(PendingChange::RestartIce);
        }
    }

    fn restart_ice_agents(&mut self) {
        self.ice_credentials = IceCredentials::random();

        for transport in self.transports.values_mut() {
            if let Connectivity::Ice(ice_agent) = transport.transport.connectivity_mut() {
                ice_agent.restart(self.ice_credentials.clone());
            }
        }

        for transport in self.offered_transports.values_mut() {
            if let Some(ice_agent) = transport.ice_agent() {
                ice_agent.restart(self.ice_credentials.clone());
            }
        }
    }

    /// Returns if any media has been added
    pub fn has_media(&self) -> bool {
        let has_pending_media = self
            .pending_changes
            .iter()
            .any(|c| matches!(c, PendingChange::AddMedia(..)));

        (!self.media.is_empty()) || has_pending_media
    }

    pub fn pending_media(&self) -> impl Iterator<Item = &PendingMedia> {
        self.pending_changes
            .iter()
            .filter_map(|pending_change| match pending_change {
                PendingChange::AddMedia(pending_media) => Some(pending_media),
                _ => None,
            })
    }

    pub fn offered_media(&self) -> impl Iterator<Item = &PendingMedia> {
        self.offered_changes
            .iter()
            .filter_map(|pending_change| match pending_change {
                PendingChange::AddMedia(pending_media) => Some(pending_media),
                _ => None,
            })
    }

    /// Set the RTP/RTCP ports of a transport
    pub fn set_transport_ports(
        &mut self,
        transport_id: TransportId,
        ip_addrs: &[IpAddr],
        ports: RtpTransportPorts,
    ) {
        let ice_agent = if let Some(EstablishedTransport { transport, .. }) = self
            .transports
            .values_mut()
            .find(|e| e.public_id == transport_id)
        {
            transport.set_ports(ports);

            match transport.connectivity_mut() {
                Connectivity::Static { .. } => None,
                Connectivity::Ice(ice_agent) => Some(ice_agent),
            }
        } else if let Some(transport) = self
            .offered_transports
            .values_mut()
            .find(|e| e.public_id == transport_id)
        {
            transport.set_ports(ports);
            transport.ice_agent()
        } else {
            return;
        };

        if let Some(ice_agent) = ice_agent {
            for ip in ip_addrs {
                ice_agent.add_host_addr(Component::Rtp, SocketAddr::new(*ip, ports.rtp));

                if let Some(rtcp_port) = ports.rtcp {
                    ice_agent.add_host_addr(Component::Rtcp, SocketAddr::new(*ip, rtcp_port));
                }
            }
        }
    }

    /// Receive a SDP offer in this session.
    ///
    /// Returns an opaque response state object which can be used to create the actual response SDP.
    /// Before the SDP response can be created, the user must make all necessary changes to the transports using [`pop_transport_change`](Self::pop_transport_change)
    ///
    /// The actual answer can be created using [`create_sdp_answer`](Self::create_sdp_answer).
    pub fn receive_sdp_offer(
        &mut self,
        offer: SessionDescription,
    ) -> Result<SdpAnswerState, SdpError> {
        let plan = self.plan_offer(&offer)?;

        Ok(self.apply_offer_plan(&offer, plan))
    }

    fn plan_offer(&self, offer: &SessionDescription) -> Result<OfferPlan, SdpError> {
        let mut plan = OfferPlan {
            entries: vec![],
            new_transports: vec![],
            ice_updates: HashMap::new(),
        };

        for (mline, remote_media_desc) in offer.media_descriptions.iter().enumerate() {
            let requested_direction: DirectionBools = remote_media_desc.direction.flipped().into();

            // First thing: Search the current state for an entry that matches this description
            let matched_position = (0..self.media.len()).find(|&position| {
                !plan.matches_active_media(position)
                    && self.media[position].matches(&self.transports, offer, remote_media_desc)
            });

            if let Some(position) = matched_position {
                let transport_id = self.media[position].transport_id;
                let transport = &self.transports[transport_id];
                check_ice_update(
                    offer,
                    remote_media_desc,
                    transport_id,
                    transport,
                    &mut plan.ice_updates,
                );

                plan.entries.push(OfferPlanEntry::Matched {
                    position,
                    direction: requested_direction,
                });

                continue;
            }

            // Choose local media for this media description
            let chosen_media = self.local_media.iter().find_map(|(id, local_media)| {
                local_media
                    .maybe_use_for_offer(remote_media_desc)
                    .map(|config| (id, config))
            });

            let Some((local_media_id, chosen_codec)) = chosen_media else {
                plan.entries.push(OfferPlanEntry::Rejected { mline });
                continue;
            };

            // Get or create transport for the m-line
            let transport = self.plan_offer_transport(&mut plan, offer, remote_media_desc)?;

            plan.entries.push(OfferPlanEntry::Add {
                mline,
                local_media_id,
                chosen_codec,
                transport,
            });
        }

        Ok(plan)
    }

    /// Apply the changes [`plan_offer`](Self::plan_offer) planned for `offer`
    fn apply_offer_plan(&mut self, offer: &SessionDescription, plan: OfferPlan) -> SdpAnswerState {
        let mut new_transport_ids = vec![];

        for new_transport in plan.new_transports {
            let public_id = self.make_public_transport_id();

            if new_transport.transport.rtcp_mux() {
                self.transport_changes
                    .push_back(TransportChange::CreateSocket(public_id));
            } else {
                self.transport_changes
                    .push_back(TransportChange::CreateSocketPair(public_id));
            }

            new_transport_ids.push(self.transports.insert(EstablishedTransport {
                public_id,
                transport: new_transport.transport,
                rtp_session: new_transport.rtp_session,
                initial_remote_ice_candidates: new_transport.initial_remote_ice_candidates,
            }));
        }

        self.apply_ice_updates(plan.ice_updates, true);

        let mut active_media: Vec<Option<Media>> =
            take(&mut self.media).into_iter().map(Some).collect();
        let mut new_state = vec![];
        let mut response = vec![];

        for entry in plan.entries {
            match entry {
                OfferPlanEntry::Matched {
                    position,
                    direction,
                } => {
                    let mut media = active_media[position]
                        .take()
                        .expect("plans match an active media at most once");

                    change_media_direction(&mut self.events, &mut media, direction);

                    response.push(SdpResponseEntry::Active(media.id));
                    new_state.push(media);
                }
                OfferPlanEntry::Add {
                    mline,
                    local_media_id,
                    chosen_codec,
                    transport,
                } => {
                    let remote_media_desc = &offer.media_descriptions[mline];

                    let transport_id = match transport {
                        PlannedTransport::Established(id) => id,
                        PlannedTransport::New(index) => new_transport_ids[index],
                    };

                    let recv_fmtp = remote_media_desc
                        .fmtp
                        .iter()
                        .find(|f| f.format == chosen_codec.pt.remote)
                        .map(|f| f.params.to_string());

                    let dtmf = if let Some(dtmf_pt) = chosen_codec.dtmf_pt {
                        let fmtp = remote_media_desc
                            .fmtp
                            .iter()
                            .find(|fmtp| fmtp.format == dtmf_pt.remote)
                            .map(|fmtp| fmtp.params.to_string());

                        Some(NegotiatedDtmf { pt: dtmf_pt, fmtp })
                    } else {
                        None
                    };

                    let media_id = self.next_media_id.increment();
                    self.events
                        .push_back(SdpSessionEvent::MediaAdded(MediaAdded {
                            id: media_id,
                            transport_id: self.transports[transport_id].public_id,
                            local_media_id,
                            direction: chosen_codec.direction.into(),
                            codec: NegotiatedCodec {
                                pt: chosen_codec.pt,
                                name: chosen_codec.codec.name.clone(),
                                clock_rate: chosen_codec.codec.clock_rate,
                                channels: chosen_codec.codec.channels,
                                send_fmtp: chosen_codec.codec.fmtp.clone(),
                                recv_fmtp,
                                dtmf,
                            },
                        }));

                    response.push(SdpResponseEntry::Active(media_id));

                    let (stream_id, track_id) = msid_to_ids(remote_media_desc.msid.as_ref());

                    new_state.push(Media {
                        id: media_id,
                        local_media_id,
                        media_type: remote_media_desc.media.media_type,
                        stream_id,
                        track_id,
                        use_avpf: is_avpf(&remote_media_desc.media.proto),
                        mid: remote_media_desc.mid.clone(),
                        direction: chosen_codec.direction,
                        ssrcs: MediaSsrcs::default(),
                        transport_id,
                        codec_pt: chosen_codec.pt,
                        codec: chosen_codec.codec,
                        rtx_pt: chosen_codec.rtx_pt,
                        dtmf_pt: chosen_codec.dtmf_pt,
                        accepts_nack: remote_media_desc.rtcp_fb.iter().any(|fb| {
                            fb.pt.matches(chosen_codec.pt.remote)
                                && fb.kind == RtcpFeedbackKind::Nack
                        }),
                        accepts_nack_pli: remote_media_desc.rtcp_fb.iter().any(|fb| {
                            fb.pt.matches(chosen_codec.pt.remote)
                                && fb.kind == RtcpFeedbackKind::NackPli
                        }),
                        accepts_ccm_fir: remote_media_desc.rtcp_fb.iter().any(|fb| {
                            fb.pt.matches(chosen_codec.pt.remote)
                                && fb.kind == RtcpFeedbackKind::CcmFir
                        }),
                        accepts_transport_cc: remote_media_desc.rtcp_fb.iter().any(|fb| {
                            fb.pt.matches(chosen_codec.pt.remote)
                                && fb.kind == RtcpFeedbackKind::TransportCC
                        }),
                    });
                }
                OfferPlanEntry::Rejected { mline } => {
                    let remote_media_desc = &offer.media_descriptions[mline];

                    response.push(SdpResponseEntry::Rejected {
                        mline: remote_media_desc.media.clone(),
                        mid: remote_media_desc.mid.clone(),
                    });

                    log::debug!("Rejecting mline={mline}, no compatible local media found");
                }
            }
        }

        // Store new state and destroy all media sessions
        self.media = new_state;

        for media in active_media.into_iter().flatten() {
            self.events
                .push_back(SdpSessionEvent::MediaRemoved(MediaRemoved {
                    id: media.id,
                    stream_id: media.stream_id.as_ref().map(|v| v.to_string()),
                    track_id: media.track_id.as_ref().map(|v| v.to_string()),
                }));
        }

        self.remove_unused_transports();

        SdpAnswerState(response)
    }

    fn apply_ice_updates(
        &mut self,
        ice_updates: HashMap<EstablishedTransportId, IceUpdate>,
        allow_new_local_credentials: bool,
    ) {
        let mut new_local_ice_credentials = None;

        for (transport_id, ice_update) in ice_updates {
            let transport = &mut self.transports[transport_id];
            let rtcp_mux = transport.transport.rtcp_mux();
            let Connectivity::Ice(ice_agent) = transport.transport.connectivity_mut() else {
                // TODO: unreachable
                continue;
            };

            match ice_update.remote_credentials {
                RemoteIceCredentialsChange::Unchanged => {
                    for candidate in ice_update.candidates {
                        ice_agent.add_remote_candidate(&candidate);
                    }
                }
                RemoteIceCredentialsChange::Restart(remote_ice_credentials) => {
                    let local_ice_credentials = if allow_new_local_credentials {
                        new_local_ice_credentials
                            .get_or_insert_with(IceCredentials::random)
                            .clone()
                    } else {
                        ice_agent.credentials().clone()
                    };

                    ice_agent.restart(local_ice_credentials);

                    ice_agent.set_remote_data(
                        remote_ice_credentials,
                        &ice_update.candidates,
                        rtcp_mux,
                    );
                    transport.initial_remote_ice_candidates = ice_update.candidates;
                }
                RemoteIceCredentialsChange::Set(remote_ice_credentials) => {
                    ice_agent.set_remote_data(
                        remote_ice_credentials,
                        &ice_update.candidates,
                        rtcp_mux,
                    );
                    transport.initial_remote_ice_candidates = ice_update.candidates;
                }
            }
        }

        if let Some(restart_credentials) = new_local_ice_credentials {
            self.ice_credentials = restart_credentials;
        }
    }

    /// Get the transport for the given media description of an offer, or plan to create one
    fn plan_offer_transport(
        &self,
        plan: &mut OfferPlan,
        session_desc: &SessionDescription,
        remote_media_desc: &MediaDescription,
    ) -> Result<PlannedTransport, TransportCreateError> {
        // See if there's a transport to be reused via BUNDLE group
        if let Some(mid) = &remote_media_desc.mid
            && let Some(transport) = self.find_bundled_transport(plan, session_desc, mid)
        {
            return Ok(transport);
        }

        // Try and match a transport using transport specific attributes
        if let Some(transport) =
            self.find_similar_looking_transport(plan, session_desc, remote_media_desc)
        {
            return Ok(transport);
        }

        let transport = transport::create_from_offer(
            &self.dtls_context,
            &self.ice_credentials,
            &self.stun_servers,
            self.config.enable_cryptex,
            matches!(self.config.rtcp_mux_policy, RtcpMuxPolicy::Require),
            session_desc,
            remote_media_desc,
        )?;

        // Enable twcc when transport-cc is mentioned anywhere
        let transport_cc = remote_media_desc
            .rtcp_fb
            .iter()
            .any(|fb| fb.kind == RtcpFeedbackKind::TransportCC);

        plan.new_transports.push(NewTransport {
            transport,
            rtp_session: RtpSession::new(remote_media_desc.rtcp_rsize, transport_cc),
            initial_remote_ice_candidates: remote_media_desc.ice_candidates.clone(),
        });

        Ok(PlannedTransport::New(plan.new_transports.len() - 1))
    }

    fn find_bundled_transport(
        &self,
        plan: &OfferPlan,
        offer: &SessionDescription,
        mid: &BytesStr,
    ) -> Option<PlannedTransport> {
        let group = offer
            .group
            .iter()
            .find(|g| g.typ == "BUNDLE" && g.mids.contains(mid))?;

        let planned_media = plan.entries.iter().filter_map(|entry| match entry {
            OfferPlanEntry::Matched { position, .. } => {
                let media = &self.media[*position];
                Some((
                    &media.mid,
                    PlannedTransport::Established(media.transport_id),
                ))
            }
            OfferPlanEntry::Add {
                mline, transport, ..
            } => Some((&offer.media_descriptions[*mline].mid, *transport)),
            OfferPlanEntry::Rejected { .. } => None,
        });

        let unmatched_media = self
            .media
            .iter()
            .enumerate()
            .filter(|(position, _)| !plan.matches_active_media(*position))
            .map(|(_, media)| {
                (
                    &media.mid,
                    PlannedTransport::Established(media.transport_id),
                )
            });

        planned_media
            .chain(unmatched_media)
            .find_map(|(mid, transport)| {
                let mid = mid.as_ref()?;

                group
                    .mids
                    .iter()
                    .any(|v| v == mid.as_str())
                    .then_some(transport)
            })
    }

    /// Try and find a transport that matches the incoming SDP media using transport attributes instead of the BUNDLE group
    fn find_similar_looking_transport(
        &self,
        plan: &OfferPlan,
        session_desc: &SessionDescription,
        remote_media_desc: &MediaDescription,
    ) -> Option<PlannedTransport> {
        let looks_similar =
            |transport: &RtpTransport, initial_remote_ice_candidates: &[IceCandidate]| {
                match transport.connectivity() {
                    Connectivity::Static {
                        remote_rtp_address,
                        remote_rtcp_address,
                    } => {
                        let Ok((other_remote_rtp_addr, other_remote_rtcp_addr)) =
                            transport::resolve::resolve_rtp_and_rtcp_address(
                                session_desc,
                                remote_media_desc,
                            )
                        else {
                            return false;
                        };

                        *remote_rtp_address == other_remote_rtp_addr
                            && *remote_rtcp_address == other_remote_rtcp_addr
                    }
                    Connectivity::Ice(..) => {
                        // Test if any of the host candidates have the same address
                        initial_remote_ice_candidates.iter().any(|c| {
                            c.typ.eq_ignore_ascii_case("host")
                                && remote_media_desc.ice_candidates.iter().any(|rc| {
                                    rc.typ.eq_ignore_ascii_case("host")
                                        && c.component == rc.component
                                        && c.address == rc.address
                                        && c.port == rc.port
                                })
                        })
                    }
                }
            };

        let established = self
            .transports
            .iter()
            .find(|(_, t)| looks_similar(&t.transport, &t.initial_remote_ice_candidates))
            .map(|(id, _)| PlannedTransport::Established(id));

        established.or_else(|| {
            plan.new_transports
                .iter()
                .position(|t| looks_similar(&t.transport, &t.initial_remote_ice_candidates))
                .map(PlannedTransport::New)
        })
    }

    /// Receive a SDP answer after sending an offer.
    ///
    /// The session is left unchanged if an error is returned.
    pub fn receive_sdp_answer(&mut self, answer: SessionDescription) -> Result<(), SdpError> {
        let plan = self.plan_answer(&answer)?;

        self.apply_answer_plan(&answer, plan);

        Ok(())
    }

    /// Plan the changes that accept `answer`
    fn plan_answer(&self, answer: &SessionDescription) -> Result<AnswerPlan, SdpError> {
        let mut plan = AnswerPlan {
            entries: vec![],
            answered_transports: vec![],
            ice_updates: HashMap::new(),
        };

        for (mline, remote_media_desc) in answer.media_descriptions.iter().enumerate() {
            // Skip any rejected answers
            if remote_media_desc.direction == Direction::Inactive {
                continue;
            }

            let requested_direction: DirectionBools = remote_media_desc.direction.flipped().into();

            // Try to match an active media session, while filtering out media that is to be deleted
            let matched_media = self.media.iter().find(|media| {
                let offered_removal = self
                    .offered_changes
                    .iter()
                    .any(|c| matches!(c, PendingChange::RemoveMedia(id) if *id == media.id));

                !offered_removal && media.matches(&self.transports, answer, remote_media_desc)
            });

            if let Some(media) = matched_media {
                let transport = &self.transports[media.transport_id];
                check_ice_update(
                    answer,
                    remote_media_desc,
                    media.transport_id,
                    transport,
                    &mut plan.ice_updates,
                );

                plan.entries.push(AnswerPlanEntry::Matched {
                    media_id: media.id,
                    direction: requested_direction,
                });
                continue;
            }

            // Try to match a new media session
            let offered_media = self.offered_changes.iter().enumerate().find_map(
                |(offered_index, pending_change)| match pending_change {
                    PendingChange::AddMedia(pending_media)
                        if !plan.accepts_offered_media(offered_index)
                            && pending_media.matches_answer(
                                &self.transports,
                                &self.offered_transports,
                                remote_media_desc,
                            ) =>
                    {
                        Some((offered_index, pending_media))
                    }
                    _ => None,
                },
            );

            let Some((offered_index, pending_media)) = offered_media else {
                return Err(SdpError::AnswerContainsUnknownMedia { mline });
            };

            // Check which transport to use, (standalone or bundled)
            let is_bundled = answer
                .group
                .iter()
                .any(|group| group.typ == "BUNDLE" && group.mids.contains(&pending_media.mid));

            let transport_id = if is_bundled {
                pending_media.bundle_transport_id
            } else {
                pending_media
                    .standalone_transport_id
                    .ok_or(SdpError::PeerDoesNotSupportBundling)?
            };

            let transport = match transport_id {
                AnyTransportId::Established(id) => PlannedTransport::Established(id),
                AnyTransportId::Offered(offered_id) => {
                    // Bundled media share the transport built for the first of them
                    let answered = plan
                        .answered_transports
                        .iter()
                        .position(|answered| answered.offered_id == offered_id);

                    if let Some(index) = answered {
                        PlannedTransport::New(index)
                    } else {
                        let negotiated = self.offered_transports[offered_id].negotiate_answer(
                            &self.dtls_context,
                            answer,
                            remote_media_desc,
                        )?;

                        plan.answered_transports.push(AnsweredTransport {
                            offered_id,
                            mline,
                            negotiated,
                        });

                        PlannedTransport::New(plan.answered_transports.len() - 1)
                    }
                }
            };

            let chosen_codec = self.local_media[pending_media.local_media_id]
                .choose_codec_from_answer(remote_media_desc)
                .ok_or(SdpError::AnswerHasNoValidCodecs)?;

            plan.entries.push(AnswerPlanEntry::Add {
                mline,
                offered_index,
                chosen_codec,
                transport,
            });
        }

        Ok(plan)
    }

    /// Apply the changes [`plan_answer`](Self::plan_answer) planned for `answer`
    fn apply_answer_plan(&mut self, answer: &SessionDescription, plan: AnswerPlan) {
        self.apply_ice_updates(plan.ice_updates, false);

        // Backlog of already received RTP/RTCP packets per transport before the setup was complete
        // Will be handled at the end of SDP answer processing
        let mut backlog_of_early_received_rtp_or_rtcp = HashMap::new();

        let mut answered_transport_ids = vec![];

        for answered in plan.answered_transports {
            let remote_media_desc = &answer.media_descriptions[answered.mline];

            let offered_transport = self
                .offered_transports
                .remove(answered.offered_id)
                .expect("Internal references must be valid");

            let public_id = offered_transport.public_id;

            let (transport, early_received_rtp_or_rtcp) = offered_transport.build_from_answer(
                answered.negotiated,
                &mut self.transport_changes,
                answer,
                remote_media_desc,
            );

            // Enable twcc when transport-cc is mentioned anywhere
            let transport_cc = remote_media_desc
                .rtcp_fb
                .iter()
                .any(|fb| fb.kind == RtcpFeedbackKind::TransportCC);

            let established_id = self.transports.insert(EstablishedTransport {
                public_id,
                transport,
                rtp_session: RtpSession::new(remote_media_desc.rtcp_rsize, transport_cc),
                initial_remote_ice_candidates: remote_media_desc.ice_candidates.clone(),
            });

            // Update any pending media using the bundled transport
            for pending_change in &mut self.pending_changes {
                if let PendingChange::AddMedia(pending_media) = pending_change {
                    let offered_id = AnyTransportId::Offered(answered.offered_id);
                    let established_id = AnyTransportId::Established(established_id);

                    if pending_media.bundle_transport_id == offered_id {
                        pending_media.bundle_transport_id = established_id;
                    }

                    if pending_media.standalone_transport_id == Some(offered_id) {
                        pending_media.standalone_transport_id = Some(established_id)
                    }
                }
            }

            if !early_received_rtp_or_rtcp.is_empty() {
                backlog_of_early_received_rtp_or_rtcp
                    .insert(established_id, early_received_rtp_or_rtcp);
            }

            answered_transport_ids.push(established_id);
        }

        for entry in plan.entries {
            match entry {
                AnswerPlanEntry::Matched {
                    media_id,
                    direction,
                } => {
                    self.update_active_media(direction, media_id);
                }
                AnswerPlanEntry::Add {
                    mline,
                    offered_index,
                    chosen_codec,
                    transport,
                } => {
                    let remote_media_desc = &answer.media_descriptions[mline];

                    let transport_id = match transport {
                        PlannedTransport::Established(id) => id,
                        PlannedTransport::New(index) => answered_transport_ids[index],
                    };

                    let PendingChange::AddMedia(offered_media) =
                        &self.offered_changes[offered_index]
                    else {
                        unreachable!("plans only accept offered media")
                    };

                    let recv_fmtp = remote_media_desc
                        .fmtp
                        .iter()
                        .find(|f| f.format == chosen_codec.pt.remote)
                        .map(|f| f.params.to_string());

                    let dtmf = if let Some(dtmf_pt) = chosen_codec.dtmf_pt {
                        let fmtp = remote_media_desc
                            .fmtp
                            .iter()
                            .find(|fmtp| fmtp.format == dtmf_pt.remote)
                            .map(|fmtp| fmtp.params.to_string());

                        Some(NegotiatedDtmf { pt: dtmf_pt, fmtp })
                    } else {
                        None
                    };

                    self.events
                        .push_back(SdpSessionEvent::MediaAdded(MediaAdded {
                            id: offered_media.id,
                            transport_id: self.transports[transport_id].public_id,
                            local_media_id: offered_media.local_media_id,
                            direction: chosen_codec.direction.into(),
                            codec: NegotiatedCodec {
                                pt: chosen_codec.pt,
                                name: chosen_codec.codec.name.clone(),
                                clock_rate: chosen_codec.codec.clock_rate,
                                channels: chosen_codec.codec.channels,
                                send_fmtp: chosen_codec.codec.fmtp.clone(),
                                recv_fmtp,
                                dtmf,
                            },
                        }));

                    let (stream_id, track_id) = msid_to_ids(remote_media_desc.msid.as_ref());

                    self.media.push(Media {
                        id: offered_media.id,
                        local_media_id: offered_media.local_media_id,
                        media_type: offered_media.media_type,
                        use_avpf: offered_media.use_avpf,
                        mid: remote_media_desc.mid.clone(),
                        stream_id,
                        track_id,
                        direction: chosen_codec.direction,
                        ssrcs: MediaSsrcs::default(),
                        transport_id,
                        codec_pt: chosen_codec.pt,
                        codec: chosen_codec.codec,
                        rtx_pt: chosen_codec.rtx_pt,
                        dtmf_pt: chosen_codec.dtmf_pt,
                        accepts_nack: remote_media_desc.rtcp_fb.iter().any(|fb| {
                            fb.pt.matches(chosen_codec.pt.remote)
                                && fb.kind == RtcpFeedbackKind::Nack
                        }),
                        accepts_nack_pli: remote_media_desc.rtcp_fb.iter().any(|fb| {
                            fb.pt.matches(chosen_codec.pt.remote)
                                && fb.kind == RtcpFeedbackKind::NackPli
                        }),
                        accepts_ccm_fir: remote_media_desc.rtcp_fb.iter().any(|fb| {
                            fb.pt.matches(chosen_codec.pt.remote)
                                && fb.kind == RtcpFeedbackKind::CcmFir
                        }),
                        accepts_transport_cc: remote_media_desc.rtcp_fb.iter().any(|fb| {
                            fb.pt.matches(chosen_codec.pt.remote)
                                && fb.kind == RtcpFeedbackKind::TransportCC
                        }),
                    });
                }
            }
        }

        // remove all media that is pending removal
        for change in take(&mut self.offered_changes) {
            if let PendingChange::RemoveMedia(media_id) = change {
                self.media.retain(|m| {
                    if m.id == media_id {
                        if let Some(ssrc) = m.ssrcs.tx {
                            self.transports[m.transport_id]
                                .rtp_session
                                .remove_tx_stream(ssrc);
                        }

                        if let Some(ssrc) = m.ssrcs.rx {
                            self.transports[m.transport_id]
                                .rtp_session
                                .remove_rx_stream(ssrc);
                        }

                        self.events
                            .push_back(SdpSessionEvent::MediaRemoved(MediaRemoved {
                                id: m.id,
                                stream_id: m.stream_id.as_ref().map(|v| v.to_string()),
                                track_id: m.track_id.as_ref().map(|v| v.to_string()),
                            }));

                        false
                    } else {
                        true
                    }
                });
            }
        }

        // Handle the backlog of early received RTP/RTCP packets
        for (id, early_received_rtp_or_rtcp) in backlog_of_early_received_rtp_or_rtcp {
            let transport = &mut self.transports[id];

            for (instant, rtp_or_rtcp) in early_received_rtp_or_rtcp {
                Self::handle_received_rtp_or_rtcp(
                    &self.config,
                    &mut self.events,
                    &mut self.media,
                    id,
                    transport,
                    rtp_or_rtcp,
                    instant,
                );
            }
        }

        self.remove_unused_transports();
    }

    fn update_active_media(&mut self, requested_direction: DirectionBools, media_id: MediaId) {
        let media = self
            .media
            .iter_mut()
            .find(|media| media.id == media_id)
            .expect("media_id must be valid");

        change_media_direction(&mut self.events, media, requested_direction);
    }

    fn remove_unused_transports(&mut self) {
        self.offered_transports.retain(|id, transport| {
            let in_use_by_pending = self
                .pending_changes
                .iter()
                .chain(self.offered_changes.iter())
                .any(|change| {
                    let id = AnyTransportId::Offered(id);

                    if let PendingChange::AddMedia(add_media) = change {
                        add_media.bundle_transport_id == id
                            || add_media.standalone_transport_id == Some(id)
                    } else {
                        false
                    }
                });

            if !in_use_by_pending {
                self.transport_changes
                    .push_back(TransportChange::Remove(transport.public_id));
            }

            in_use_by_pending
        });

        self.transports.retain(|id, transport| {
            // Is the transport in use by active media?
            let in_use_by_active = self.media.iter().any(|media| media.transport_id == id);

            // Is the transport in use by any pending changes?
            let in_use_by_pending = self
                .pending_changes
                .iter()
                .chain(self.offered_changes.iter())
                .any(|change| {
                    let id = AnyTransportId::Established(id);

                    if let PendingChange::AddMedia(add_media) = change {
                        add_media.bundle_transport_id == id
                            || add_media.standalone_transport_id == Some(id)
                    } else {
                        false
                    }
                });

            let in_use = in_use_by_active || in_use_by_pending;

            if !in_use {
                self.transport_changes
                    .push_back(TransportChange::Remove(transport.public_id));
            }

            in_use
        });
    }

    /// Create an SDP Answer from a given state, which must be created by a previous call to [`SdpSession::receive_sdp_offer`].
    ///
    /// # Panics
    ///
    /// This function may panic if any transport has not been assigned a port,
    /// the given state is from an other Session or the current Session has changed since the state has been created.
    pub fn create_sdp_answer(&mut self, state: SdpAnswerState) -> SessionDescription {
        let mut media_descriptions = vec![];

        for entry in state.0 {
            match entry {
                SdpResponseEntry::Active(media_id) => {
                    let media = self
                        .media
                        .iter()
                        .find(|media| media.id == media_id)
                        .expect("SdpAnswerState must be valid");

                    media_descriptions.push(self.media_description_for_active(media, None));
                }
                SdpResponseEntry::Rejected { mline, mid } => {
                    let mut desc = MediaDescription::rejected(mline.media_type);
                    desc.media = mline;
                    desc.media.port = 0;
                    desc.mid = mid;
                    media_descriptions.push(desc);
                }
            }
        }

        let mut sess_desc = SessionDescription {
            origin: Origin {
                username: "-".into(),
                session_id: self.id.to_string().into(),
                session_version: self.version.to_string().into(),
                address: self.address.into(),
            },
            name: "-".into(),
            connection: Some(Connection {
                address: self.address.into(),
                ttl: None,
                num: None,
            }),
            bandwidth: vec![],
            time: Time { start: 0, stop: 0 },
            direction: Direction::SendRecv,
            group: self.build_bundle_groups(false),
            extmap: vec![],
            extmap_allow_mixed: true,
            cryptex: false,
            ice_lite: false,
            ice_options: IceOptions::default(),
            ice_ufrag: None,
            ice_pwd: None,
            setup: None,
            fingerprint: vec![],
            attributes: vec![],
            media_descriptions,
        };

        self.decorate_session_desc(&mut sess_desc);

        sess_desc
    }

    /// Create a SDP offer from the current state of the `SdpSession`, this includes any pending media.
    pub fn create_sdp_offer(&mut self) -> SessionDescription {
        assert!(
            self.offered_changes.is_empty(),
            "Tried to create SDP offer while another SDP offer is still pending"
        );

        self.offered_changes = take(&mut self.pending_changes);

        if self
            .offered_changes
            .iter()
            .any(|change| matches!(change, PendingChange::RestartIce))
        {
            self.restart_ice_agents();
        }

        let mut media_descriptions = vec![];

        // Put the current media sessions in the offer
        'outer: for media in &self.media {
            let mut override_direction = None;

            // Apply requested changes
            for change in &self.offered_changes {
                match change {
                    PendingChange::AddMedia(..) | PendingChange::RestartIce => {}
                    PendingChange::RemoveMedia(media_id) => {
                        if media.id == *media_id {
                            continue 'outer;
                        }
                    }
                    PendingChange::ChangeDirection(media_id, direction) => {
                        if media.id == *media_id {
                            override_direction = Some(*direction);
                        }
                    }
                }
            }

            media_descriptions.push(self.media_description_for_active(media, override_direction));
        }

        // Add all pending added media
        for change in &self.offered_changes {
            let PendingChange::AddMedia(pending_media) = change else {
                continue;
            };

            let transport_id = pending_media
                .standalone_transport_id
                .unwrap_or(pending_media.bundle_transport_id);

            let (ports, transport_kind) = match transport_id {
                AnyTransportId::Established(id) => {
                    let transport = &self.transports[id].transport;
                    let ports = transport.require_ports();
                    let kind = transport.type_();

                    (ports, kind)
                }
                AnyTransportId::Offered(id) => {
                    let transport = &self.offered_transports[id];
                    let ports = transport.require_ports();
                    let kind = transport.type_();

                    (ports, kind)
                }
            };

            let mut rtpmap = vec![];
            let mut fmtp = vec![];
            let mut fmts = vec![];
            let mut rtcp_fb = vec![];

            let local_media = &self.local_media[pending_media.local_media_id];

            for codec in &local_media.codecs.codecs {
                let pt = codec.offer_pt.expect("pt is set when adding the codec");

                fmts.push(pt);

                rtpmap.push(RtpMap {
                    payload: pt,
                    encoding: codec.name.as_ref().into(),
                    clock_rate: codec.clock_rate,
                    params: codec.channels.map(|c| c.to_string().into()),
                });

                if let Some(param) = &codec.fmtp {
                    fmtp.push(Fmtp {
                        format: pt,
                        params: param.as_str().into(),
                    });
                }

                if self.config.offer_avpf && codec.allow_rtx {
                    let rtx_pt = codec
                        .offer_rtx_pt
                        .expect("rtx_pt must be set if allow_rtx is true");

                    rtpmap.push(RtpMap {
                        payload: rtx_pt,
                        encoding: BytesStr::from_static("rtx"),
                        clock_rate: codec.clock_rate,
                        params: None,
                    });

                    fmtp.push(Fmtp {
                        format: rtx_pt,
                        params: format!("apt={pt}").into(),
                    });

                    rtcp_fb.push(RtcpFeedback {
                        pt: RtcpFeedbackPt::Pt(pt),
                        kind: RtcpFeedbackKind::Nack,
                    });
                }

                if self.config.offer_avpf && local_media.codecs.media_type == MediaType::Video {
                    rtcp_fb.push(RtcpFeedback {
                        pt: RtcpFeedbackPt::Pt(pt),
                        kind: RtcpFeedbackKind::NackPli,
                    });

                    rtcp_fb.push(RtcpFeedback {
                        pt: RtcpFeedbackPt::Pt(pt),
                        kind: RtcpFeedbackKind::CcmFir,
                    });

                    //TODO: transport-cc doesn't actually do anything yet, so disable for now
                    // rtcp_fb.push(RtcpFeedback {
                    //     pt: RtcpFeedbackPt::Pt(pt),
                    //     kind: RtcpFeedbackKind::TransportCC,
                    // });
                }
            }

            for &(pt, clock_rate) in &local_media.dtmf {
                rtpmap.push(RtpMap {
                    payload: pt,
                    encoding: "telephone-event".into(),
                    clock_rate,
                    params: None,
                });
                fmts.push(pt);
            }

            let mut media_desc = MediaDescription {
                media: sdp_types::Media {
                    media_type: local_media.codecs.media_type,
                    port: ports.rtp,
                    ports_num: None,
                    proto: transport_kind.sdp_type(pending_media.use_avpf),
                    fmts,
                },
                connection: None,
                bandwidth: vec![],
                direction: pending_media.direction,
                rtcp: ports.rtcp.map(|port| Rtcp {
                    port,
                    address: None,
                }),
                // always offer rtcp-mux
                rtcp_mux: true,
                // only offer rtcp-rsize when avpf is also offered
                rtcp_rsize: pending_media.use_avpf,
                mid: Some(pending_media.mid.as_str().into()),
                msid: ids_to_msid(&pending_media.stream_id, &pending_media.track_id),
                rtpmap,
                fmtp,
                rtcp_fb,
                ice_ufrag: None,
                ice_pwd: None,
                ice_candidates: vec![],
                ice_end_of_candidates: false,
                crypto: vec![],
                extmap: vec![],
                extmap_allow_mixed: false,
                cryptex: false,
                ssrc: vec![],
                setup: None,
                fingerprint: vec![],
                imageattr: vec![],
                attributes: vec![],
            };

            match transport_id {
                AnyTransportId::Established(id) => {
                    transport::populate_desc(&self.transports[id].transport, &mut media_desc)
                }
                AnyTransportId::Offered(id) => {
                    self.offered_transports[id].populate_desc(&mut media_desc)
                }
            }

            media_descriptions.push(media_desc);
        }

        let mut sess_desc = SessionDescription {
            origin: Origin {
                username: "-".into(),
                session_id: self.id.to_string().into(),
                session_version: self.version.to_string().into(),
                address: self.address.into(),
            },
            name: "-".into(),
            connection: Some(Connection {
                address: self.address.into(),
                ttl: None,
                num: None,
            }),
            bandwidth: vec![],
            time: Time { start: 0, stop: 0 },
            direction: Direction::SendRecv,
            group: self.build_bundle_groups(true),
            extmap: vec![],
            extmap_allow_mixed: true,
            cryptex: false,
            ice_lite: false,
            ice_options: IceOptions::default(),
            ice_ufrag: None,
            ice_pwd: None,
            setup: None,
            fingerprint: vec![],
            attributes: vec![],
            media_descriptions,
        };

        self.decorate_session_desc(&mut sess_desc);

        sess_desc
    }

    fn decorate_session_desc(&mut self, sess_desc: &mut SessionDescription) {
        // ICE credentials are put on the session level, unless the transports use different ones (e.g. after the peer
        // restarted ICE on one of them)
        let mut ice_credentials = sess_desc
            .media_descriptions
            .iter()
            .filter_map(|desc| desc.ice_ufrag.as_ref().zip(desc.ice_pwd.as_ref()));

        if let Some((ufrag, pwd)) = ice_credentials.next()
            && ice_credentials.all(|(u, p)| u.ufrag == ufrag.ufrag && p.pwd == pwd.pwd)
        {
            sess_desc.ice_ufrag = Some(ufrag.clone());
            sess_desc.ice_pwd = Some(pwd.clone());

            for media_desc in &mut sess_desc.media_descriptions {
                media_desc.ice_ufrag = None;
                media_desc.ice_pwd = None;
            }
        }

        let use_dtls = self
            .transports
            .values()
            .any(|e| e.transport.type_() == TransportType::DtlsSrtp)
            || self.offered_transports.values().any(|t| t.is_dtls());

        if use_dtls {
            sess_desc.fingerprint.push(self.fingerprint.clone());
        }

        let mut stream_ids = BTreeSet::new();
        for pending_media in self.pending_media() {
            if let Some(stream_id) = &pending_media.stream_id {
                stream_ids.insert(stream_id);
            }
        }

        for media in self.media_iter() {
            if let Some(stream_id) = &media.stream_id {
                stream_ids.insert(stream_id);
            }
        }

        if !stream_ids.is_empty() {
            let mut value = " WMS".to_owned();

            for stream_id in stream_ids {
                value.push(' ');
                value.push_str(stream_id);
            }

            sess_desc.attributes.push(UnknownAttribute {
                name: BytesStr::from_static("msid-semantic"),
                value: Some(value.into()),
            });
        }
    }

    fn media_description_for_active(
        &self,
        media: &Media,
        override_direction: Option<Direction>,
    ) -> MediaDescription {
        let mut rtpmap = vec![];
        let mut fmtp = vec![];
        let mut fmts = vec![media.codec_pt.local];
        let mut rtcp_fb = vec![];

        rtpmap.push(RtpMap {
            payload: media.codec_pt.local,
            encoding: media.codec.name.as_ref().into(),
            clock_rate: media.codec.clock_rate,
            params: media
                .codec
                .channels
                .map(|channels| channels.to_string().into()),
        });

        fmtp.extend(media.codec.fmtp.as_ref().map(|param| Fmtp {
            format: media.codec_pt.local,
            params: param.as_str().into(),
        }));

        let transport = &self.transports[media.transport_id];
        let rtp_transport = &transport.transport;
        let ports = rtp_transport.require_ports();

        if let Some(rtx_pt) = media.rtx_pt {
            fmts.push(rtx_pt.local);

            rtpmap.push(RtpMap {
                payload: rtx_pt.local,
                encoding: "rtx".into(),
                clock_rate: media.codec.clock_rate,
                params: None,
            });

            fmtp.push(Fmtp {
                format: rtx_pt.local,
                params: format!("apt={}", media.codec_pt.local).into(),
            });
        }

        if let Some(dtmf_pt) = media.dtmf_pt {
            fmts.push(dtmf_pt.local);

            rtpmap.push(RtpMap {
                payload: dtmf_pt.local,
                encoding: "telephone-event".into(),
                clock_rate: media.codec.clock_rate,
                params: None,
            });
        }

        if media.accepts_nack {
            rtcp_fb.push(RtcpFeedback {
                pt: RtcpFeedbackPt::Pt(media.codec_pt.local),
                kind: RtcpFeedbackKind::Nack,
            });
        }

        if media.accepts_nack_pli {
            rtcp_fb.push(RtcpFeedback {
                pt: RtcpFeedbackPt::Pt(media.codec_pt.local),
                kind: RtcpFeedbackKind::NackPli,
            });
        }

        if media.accepts_ccm_fir {
            rtcp_fb.push(RtcpFeedback {
                pt: RtcpFeedbackPt::Pt(media.codec_pt.local),
                kind: RtcpFeedbackKind::CcmFir,
            });
        }

        if media.accepts_transport_cc {
            rtcp_fb.push(RtcpFeedback {
                pt: RtcpFeedbackPt::Pt(media.codec_pt.local),
                kind: RtcpFeedbackKind::TransportCC,
            });
        }

        let mut media_desc = MediaDescription {
            media: sdp_types::Media {
                media_type: self.local_media[media.local_media_id].codecs.media_type,
                port: ports.rtp,
                ports_num: None,
                proto: rtp_transport.type_().sdp_type(media.use_avpf),
                fmts,
            },
            connection: None,
            bandwidth: vec![],
            direction: override_direction.unwrap_or(media.direction.into()),
            rtcp: ports.rtcp.map(|port| Rtcp {
                port,
                address: None,
            }),
            rtcp_mux: rtp_transport.rtcp_mux(),
            rtcp_rsize: transport.rtp_session.rtcp_rsize(),
            mid: media.mid.clone(),
            msid: ids_to_msid(&media.stream_id, &media.track_id),
            rtpmap,
            fmtp,
            rtcp_fb,
            ice_ufrag: None,
            ice_pwd: None,
            ice_candidates: vec![],
            ice_end_of_candidates: false,
            crypto: vec![],
            extmap: vec![],
            extmap_allow_mixed: false,
            cryptex: false,
            ssrc: vec![],
            setup: None,
            fingerprint: vec![],
            imageattr: vec![],
            attributes: vec![],
        };

        transport::populate_desc(rtp_transport, &mut media_desc);

        media_desc
    }

    fn build_bundle_groups(&self, include_offered_changes: bool) -> Vec<Group> {
        let mut bundle_groups: HashMap<AnyTransportId, Vec<BytesStr>> = HashMap::new();

        for media in &self.media {
            if let Some(mid) = &media.mid {
                bundle_groups
                    .entry(AnyTransportId::Established(media.transport_id))
                    .or_default()
                    .push(mid.clone());
            }
        }

        if include_offered_changes {
            for change in &self.offered_changes {
                if let PendingChange::AddMedia(pending_media) = change {
                    bundle_groups
                        .entry(pending_media.bundle_transport_id)
                        .or_default()
                        .push(pending_media.mid.clone());
                }
            }
        }

        bundle_groups
            .into_values()
            .filter(|c| !c.is_empty())
            .map(|mids| Group {
                typ: BytesStr::from_static("BUNDLE"),
                mids,
            })
            .collect()
    }

    fn make_public_transport_id(&mut self) -> TransportId {
        let v = TransportId(self.next_transport_id);
        self.next_transport_id += 1;
        v
    }

    // ==== Post Setup

    /// Returns a duration after which [`poll`](Self::poll) must be called
    pub fn timeout(&self, now: Instant) -> Option<Duration> {
        let mut timeout = None;

        for EstablishedTransport {
            transport,
            rtp_session,
            ..
        } in self.transports.values()
        {
            if transport
                .local_and_remote_addrs_if_transport_is_ready()
                .is_some()
            {
                timeout = opt_min(timeout, rtp_session.timeout(now));
            }

            timeout = opt_min(timeout, transport.timeout(now));
        }

        for transport in self.offered_transports.values() {
            timeout = opt_min(timeout, transport.timeout(now));
        }

        timeout
    }

    /// Drive progress in the session forward.
    ///
    /// Creates events which can be accessed using [`pop_event`](Self::pop_event).
    pub fn poll(&mut self, now: Instant) {
        for EstablishedTransport {
            public_id,
            transport,
            rtp_session,
            ..
        } in self.transports.values_mut()
        {
            // Poll the transport itself
            transport.poll(now);

            while let Some(event) = transport.pop_event() {
                self.events
                    .extend(Self::map_transport_event(*public_id, event));
            }

            let mtu = transport.apply_overhead(self.config.mtu);

            // Poll the associated RTP session only if the transport is connected
            let Some(mut writer) = transport.writer() else {
                // Media cannot be sent, clear outbound buffers
                if let Some(before) = now.checked_sub(MAX_UNSENT_MEDIA_AGE) {
                    rtp_session.discard_outbound_before(before);
                }

                continue;
            };

            while let Some(event) = rtp_session.poll(now, mtu) {
                match event {
                    RtpSessionPollEvent::ReceiveRtp(packets) => {
                        let ssrc = packets[0].rtp_packet.ssrc;

                        let media = self.media.iter().find(|m| m.ssrcs.rx == Some(ssrc));

                        if let Some(media) = media {
                            self.events.push_back(SdpSessionEvent::ReceiveRTP {
                                media_id: media.id,
                                packets,
                            });
                        } else {
                            log::warn!(
                                "Failed to find media for received RTP packet ssrc={ssrc:?}"
                            );
                        }
                    }
                    RtpSessionPollEvent::SendRtp(rtp_packet) => {
                        if let Err(e) = writer.send_rtp(rtp_packet) {
                            log::warn!("Failed to send RTP packet, {e:?}");
                        }
                    }
                    RtpSessionPollEvent::SendRtcp(rtcp_packet) => {
                        if let Err(e) = writer.send_rctp(rtcp_packet) {
                            log::warn!("Failed to send RTCP packet, {e:?}");
                        }
                    }
                }
            }

            while let Some(event) = transport.pop_event() {
                self.events
                    .extend(Self::map_transport_event(*public_id, event));
            }
        }

        for transport in self.offered_transports.values_mut() {
            transport.poll(now);

            while let Some(event) = transport.pop_event() {
                self.events
                    .extend(Self::map_transport_event(transport.public_id, event));
            }
        }
    }

    fn map_transport_event(
        transport_id: TransportId,
        event: RtpTransportEvent,
    ) -> Option<SdpSessionEvent> {
        match event {
            RtpTransportEvent::IceGatheringState { old, new } => Some(
                SdpSessionEvent::IceGatheringState(IceGatheringStateChanged {
                    transport_id,
                    old,
                    new,
                }),
            ),
            RtpTransportEvent::IceConnectionState { old, new } => Some(
                SdpSessionEvent::IceConnectionState(IceConnectionStateChanged {
                    transport_id,
                    old,
                    new,
                }),
            ),
            RtpTransportEvent::TransportConnectionState { old, new } => Some(
                SdpSessionEvent::TransportConnectionState(TransportConnectionStateChanged {
                    transport_id,
                    old,
                    new,
                }),
            ),
            RtpTransportEvent::SendData {
                component,
                data,
                source,
                target,
            } => Some(SdpSessionEvent::SendData {
                transport_id,
                component,
                data,
                source,
                target,
            }),
        }
    }

    /// Returns if there are events in the internal queue that have to be handled using [`SdpSession::pop_event`]
    pub fn has_events(&mut self) -> bool {
        !self.events.is_empty()
    }

    /// Pops a [`SdpSessionEvent`] from the internal events queue
    pub fn pop_event(&mut self) -> Option<SdpSessionEvent> {
        self.events.pop_front()
    }

    /// Pops a [`TransportChange`] from the internal events queue
    ///
    /// Must be called until it returns `None` after calling [`add_media`](Self::add_media), [`receive_sdp_offer`](Self::receive_sdp_offer) or [`receive_sdp_answer`](Self::receive_sdp_answer).
    pub fn pop_transport_change(&mut self) -> Option<TransportChange> {
        self.transport_changes.pop_front()
    }

    /// Pass a received packet to the session
    pub fn receive(&mut self, now: Instant, transport_id: TransportId, pkt: ReceivedPkt) {
        if let Some(transport) = self
            .offered_transports
            .values_mut()
            .find(|t| t.public_id == transport_id)
        {
            transport.receive(now, pkt);

            while let Some(event) = transport.pop_event() {
                self.events
                    .extend(Self::map_transport_event(transport.public_id, event));
            }
        } else if let Some((transport_id, transport)) = self
            .transports
            .iter_mut()
            .find(|(_, t)| t.public_id == transport_id)
        {
            let public_id = transport.public_id;

            if let Some(rtp_or_rtcp) = transport.transport.receive(now, pkt) {
                Self::handle_received_rtp_or_rtcp(
                    &self.config,
                    &mut self.events,
                    &mut self.media,
                    transport_id,
                    transport,
                    rtp_or_rtcp,
                    now,
                );
            }

            while let Some(event) = transport.transport.pop_event() {
                self.events
                    .extend(Self::map_transport_event(public_id, event));
            }
        } else {
            log::warn!("SdpSession::receive with unknown TransportId called");
        }
    }

    fn handle_received_rtp_or_rtcp(
        config: &SdpSessionConfig,
        events: &mut VecDeque<SdpSessionEvent>,
        media: &mut [Media],
        transport_id: EstablishedTransportId,
        transport: &mut EstablishedTransport,
        rtp_or_rtcp: RtpOrRtcp,
        now: Instant,
    ) {
        match rtp_or_rtcp {
            RtpOrRtcp::Rtp(rtp_packet) => {
                if let Some(rx_stream) = transport.rtp_session.rx_stream_mut(rtp_packet.ssrc) {
                    match rx_stream {
                        RxStream::Original(stream) => stream.receive_rtp(now, rtp_packet),
                        RxStream::Rtx(ssrc) => {
                            let ssrc = *ssrc;

                            transport
                                .rtp_session
                                .rx_stream_mut(ssrc)
                                .unwrap()
                                .expect_original_mut()
                                .receive_rtx(now, rtp_packet);
                        }
                    }
                } else {
                    Self::handle_new_ssrc(
                        config,
                        media,
                        &mut transport.rtp_session,
                        now,
                        transport_id,
                        rtp_packet,
                    );
                }
            }
            RtpOrRtcp::Rtcp(rtcp_packet) => {
                let compound = match Compound::parse(&rtcp_packet) {
                    Ok(compound) => compound,
                    Err(e) => {
                        log::warn!("Failed to parse incoming RTCP packet: {e}");
                        return;
                    }
                };

                for event in transport.rtp_session.receive_rtcp(now, compound) {
                    match event {
                        RtpSessionReceiveRtcpEvent::NackPliReceived(ssrc) => {
                            let Some(media) = media.iter().find(|m| m.ssrcs.tx == Some(ssrc))
                            else {
                                continue;
                            };

                            events.push_back(SdpSessionEvent::ReceivePictureLossIndication {
                                media_id: media.id(),
                            });
                        }
                        RtpSessionReceiveRtcpEvent::CcmFirReceived(ssrc) => {
                            let Some(media) = media.iter().find(|m| m.ssrcs.tx == Some(ssrc))
                            else {
                                continue;
                            };

                            events.push_back(SdpSessionEvent::ReceiveFullIntraRefresh {
                                media_id: media.id(),
                            });
                        }
                    }
                }
            }
        }
    }

    fn handle_new_ssrc(
        config: &SdpSessionConfig,
        media: &mut [Media],
        rtp_session: &mut RtpSession,
        now: Instant,
        transport_id: EstablishedTransportId,
        rtp_packet: RtpPacket,
    ) {
        // Find media that matches the incoming RTP packet
        let media = media.iter_mut().find(|media| {
            // media must use the same transport and be negotiated to receive data
            if media.transport_id != transport_id || !media.direction.recv {
                return false;
            }

            // Does it match the mid attribute?
            if let (Some(a), Some(b)) = (&media.mid, &rtp_packet.extensions.mid) {
                return a.as_bytes() == b;
            }

            // If mid cannot be matched since either its not sent or we don't expect it to be sent, check for the payload type instead
            media.accepts_pt(rtp_packet.pt)
        });

        let Some(media) = media else {
            // TODO: instead of discarding the packet & stream, keep it and try to rematch later when SDP negotiation is finished?
            log::warn!(
                "RTP packet with ssrc={} cannot be mapped to any negotiated media, ignoring",
                rtp_packet.ssrc.0
            );
            return;
        };

        if media.is_remote_media_pt(rtp_packet.pt) {
            // The SSRC is media payload, create a new inbound RTP stream
            let rx_stream = rtp_session.new_rx_stream(
                media.codec_pt.local,
                rtp_packet.ssrc,
                media.codec.clock_rate,
                // Emit NACK feedback if RTX is setup for this media
                media.rtx_pt.is_some() && media.accepts_nack,
                config.inbound_stream_mode.clone(),
            );

            media.ssrcs.rx = Some(rtp_packet.ssrc);

            rx_stream.receive_rtp(now, rtp_packet);
        } else if let Some(rtx_pt) = media.rtx_pt
            && rtx_pt.remote == rtp_packet.pt
            && let Some(original_ssrc) = media.ssrcs.rx
        {
            // The SSRC matches the rtx payload type for the negotiated codec, associate to existing inbound ssrc
            rtp_session
                .new_rx_rtx_stream(rtp_packet.ssrc, original_ssrc)
                .receive_rtx(now, rtp_packet);
        }
    }

    /// Maximum allowed RTP payload size for given media
    pub fn max_payload_size_for_media(&self, media_id: MediaId) -> Option<usize> {
        let media = self.media.iter().find(|m| m.id == media_id)?;

        // TODO: this will need revisiting when more RTP extensions are added
        let mtu = if let Some(mid) = &media.mid {
            self.config.mtu.with_additional_rtp_extension(mid.len())
        } else {
            self.config.mtu
        };

        let mtu = if media.accepts_transport_cc {
            mtu.with_additional_rtp_extension(2)
        } else {
            mtu
        };

        Some(
            self.transports[media.transport_id]
                .transport
                .apply_overhead(mtu)
                .for_rtp_payload(),
        )
    }

    /// Returns if local changes have been made to the session which require renegotiation
    pub fn needs_negotiation(&self) -> bool {
        !self.needs_sdp_answer() && !self.pending_changes.is_empty()
    }

    /// Returns if an SDP offer has been made
    pub fn needs_sdp_answer(&self) -> bool {
        !self.offered_changes.is_empty()
    }

    /// Returns a list of all pending media lines in the SDP session
    pub fn pending_media_iter(&self) -> impl Iterator<Item = &PendingMedia> {
        self.pending_changes
            .iter()
            .chain(self.offered_changes.iter())
            .filter_map(|pending_change| match pending_change {
                PendingChange::AddMedia(pending_media) => Some(pending_media),
                _ => None,
            })
    }

    /// Returns a list of all fully negotiated media lines in the SDP session
    pub fn media_iter(&self) -> impl Iterator<Item = &Media> {
        self.media.iter()
    }

    /// Returns the media associated with the given id
    pub fn media(&self, media_id: MediaId) -> Option<&Media> {
        self.media.iter().find(|m| m.id() == media_id)
    }

    /// Returns an [`OutboundMedia`] for the given media id when it is negotiated to send RTP
    pub fn outbound_media(&mut self, id: MediaId) -> Option<OutboundMedia<'_>> {
        let media = self.media.iter_mut().find(|m| m.id == id)?;

        if !media.direction.send {
            return None;
        }

        let transport = &mut self.transports[media.transport_id];

        let stream = match media.ssrcs.tx {
            Some(ssrc) => transport.rtp_session.tx_stream_mut(ssrc)?,
            None => {
                // Only include RTX if NACK feedback is accepted by the peer
                let rtx_pt = media
                    .rtx_pt
                    .filter(|_| media.accepts_nack)
                    .map(|rtx_pt| rtx_pt.local);

                let stream = transport.rtp_session.new_tx_stream(
                    self.config.outbound_stream_mode.clone(),
                    media.codec.clock_rate,
                    rtx_pt,
                );

                media.ssrcs.tx = Some(stream.ssrc());

                stream
            }
        };

        Some(OutboundMedia { media, stream })
    }

    /// Returns an [`InboundMedia`] for the given media id when it is negotiated to receive RTP
    ///
    /// It is only available after the SSRC of the remote stream is known,
    /// which means that calling this before receiving the first packet for this media will return `None`.
    pub fn inbound_media(&mut self, id: MediaId) -> Option<InboundMedia<'_>> {
        let media = self.media.iter_mut().find(|m| m.id == id)?;

        if !media.direction.recv {
            return None;
        }

        let transport = &mut self.transports[media.transport_id];
        let stream = transport
            .rtp_session
            .rx_stream_mut(media.ssrcs.rx?)?
            .expect_original_mut();

        Some(InboundMedia { media, stream })
    }

    /// Returns an iterator over all internal RTP transports and their corresponding transport id
    pub fn rtp_sessions(&self) -> impl Iterator<Item = (TransportId, &RtpTransport, &RtpSession)> {
        self.transports
            .values()
            .map(|x| (x.public_id, &x.transport, &x.rtp_session))
    }

    /// Returns the cumulative gathering state of all ice agents
    pub fn ice_gathering_state(&self) -> Option<IceGatheringState> {
        self.transports
            .values()
            .filter_map(|t| t.transport.ice_gathering_state())
            .min()
    }

    /// Returns the cumulative connection state of all ice agents
    pub fn ice_connection_state(&self) -> Option<IceConnectionState> {
        self.transports
            .values()
            .filter_map(|t| t.transport.ice_connection_state())
            .min()
    }

    /// Returns the cumulative connection state of all rtp transports
    ///
    /// Returns `None` if there are no transports
    pub fn transport_connection_state(&self) -> Option<TransportConnectionState> {
        self.transports
            .values()
            .map(|t| t.transport.connection_state())
            .min()
    }
}

fn check_ice_update(
    session_desc: &SessionDescription,
    remote_media_desc: &MediaDescription,
    transport_id: EstablishedTransportId,
    transport: &EstablishedTransport,
    ice_updates: &mut HashMap<EstablishedTransportId, IceUpdate>,
) {
    let Connectivity::Ice(ice_agent) = transport.transport.connectivity() else {
        return;
    };

    let Some(remote_ice_credentials) = remote_ice_credentials(session_desc, remote_media_desc)
    else {
        return;
    };

    let ice_update = ice_updates.entry(transport_id).or_default();

    match ice_agent.remote_credentials() {
        Some(current) if *current == remote_ice_credentials => {}
        Some(_) => {
            ice_update.remote_credentials =
                RemoteIceCredentialsChange::Restart(remote_ice_credentials);
        }
        None => {
            ice_update.remote_credentials = RemoteIceCredentialsChange::Set(remote_ice_credentials);
        }
    }

    ice_update
        .candidates
        .extend(remote_media_desc.ice_candidates.iter().cloned());
}

/// Set the direction of `media`, reporting a change as [`SdpSessionEvent::MediaChanged`]
fn change_media_direction(
    events: &mut VecDeque<SdpSessionEvent>,
    media: &mut Media,
    requested_direction: DirectionBools,
) {
    if media.direction != requested_direction {
        events.push_back(SdpSessionEvent::MediaChanged(MediaChanged {
            id: media.id,
            old_direction: media.direction.into(),
            new_direction: requested_direction.into(),
        }));

        media.direction = requested_direction;
    }
}

fn ids_to_msid(stream_id: &Option<BytesStr>, track_id: &Option<BytesStr>) -> Option<MsId> {
    match (stream_id, track_id) {
        (Some(stream_id), Some(track_id)) => Some(MsId {
            id: stream_id.clone(),
            appdata: Some(track_id.clone()),
        }),
        (None, Some(track_id)) => Some(MsId {
            id: BytesStr::from_static("-"),
            appdata: Some(track_id.clone()),
        }),
        _ => None,
    }
}

fn msid_to_ids(msid: Option<&MsId>) -> (Option<BytesStr>, Option<BytesStr>) {
    let Some(msid) = msid else {
        return (None, None);
    };

    let stream_id = if msid.id == "-" {
        None
    } else {
        Some(msid.id.clone())
    };

    let track_id = msid.appdata.clone();

    (stream_id, track_id)
}

fn is_avpf(t: &TransportProtocol) -> bool {
    match t {
        TransportProtocol::RtpAvpf
        | TransportProtocol::RtpSavpf
        | TransportProtocol::UdpTlsRtpSavpf => true,
        TransportProtocol::Unspecified
        | TransportProtocol::RtpAvp
        | TransportProtocol::RtpSavp
        | TransportProtocol::UdpTlsRtpSavp
        | TransportProtocol::Other(..) => false,
    }
}

// i'm too lazy to work with the direction type, so using this as a cop out
#[derive(Debug, Clone, Copy, PartialEq)]
struct DirectionBools {
    send: bool,
    recv: bool,
}

impl From<DirectionBools> for Direction {
    fn from(value: DirectionBools) -> Self {
        match (value.send, value.recv) {
            (true, true) => Direction::SendRecv,
            (true, false) => Direction::SendOnly,
            (false, true) => Direction::RecvOnly,
            (false, false) => Direction::Inactive,
        }
    }
}

impl From<Direction> for DirectionBools {
    fn from(value: Direction) -> Self {
        let (send, recv) = match value {
            Direction::SendRecv => (true, true),
            Direction::RecvOnly => (false, true),
            Direction::SendOnly => (true, false),
            Direction::Inactive => (false, false),
        };

        Self { send, recv }
    }
}

/// Handle to an outbound media RTP stream, used to send RTP packets
pub struct OutboundMedia<'a> {
    media: &'a Media,
    stream: &'a mut RtpOutboundStream,
}

impl OutboundMedia<'_> {
    /// Returns the media associated with this inbound stream
    pub fn media(&self) -> &Media {
        self.media
    }

    /// Send a RTP packet through this stream.
    pub fn send_rtp(&mut self, packet: SendRtpPacket) {
        let packet = match &self.media.mid {
            Some(e) => packet.with_mid(AsRef::<Bytes>::as_ref(e).clone()),
            None => packet,
        };

        self.stream.send_rtp(packet);
    }

    /// Forward a pre-built RTP packet through this stream.
    pub fn forward_rtp(&mut self, mut packet: ForwardRtpPacket) {
        if let Some(e) = &self.media.mid {
            packet.extensions.mid = Some(AsRef::<Bytes>::as_ref(e).clone());
        }

        self.stream.forward_rtp(packet);
    }
}

/// Handle to an inbound media RTP stream, used to send feedback
pub struct InboundMedia<'a> {
    media: &'a Media,
    stream: &'a mut RtpInboundStream,
}

impl InboundMedia<'_> {
    /// Returns the media associated with this inbound stream
    pub fn media(&self) -> &Media {
        self.media
    }

    /// Send a RTCP Picture Loss Indication for this stream
    ///
    /// Does nothing if PLI is not negotiated for this media
    pub fn send_pli(&mut self) {
        if self.media.accepts_pli() {
            self.stream.request_nack_pli();
        }
    }

    /// Send a RTCP Full Intra Refresh Request for this stream
    ///
    /// Does nothing if FIR is not negotiated for this stream
    pub fn send_fir(&mut self) {
        if self.media.accepts_fir() {
            self.stream.request_ccm_fir();
        }
    }
}
