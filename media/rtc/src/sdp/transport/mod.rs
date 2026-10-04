use super::TransportId;
use crate::{
    rtp::RtpExtensionIds,
    rtp_transport::{
        Connectivity, DtlsSetup, RtpDtlsSrtpTransport, RtpOrRtcp, RtpTransport, RtpTransportEvent,
        RtpTransportKind, RtpTransportPorts, ice_to_transport_event,
    },
    sdp::{TransportChange, TransportType, rtp_extensions::RtpExtensionIdsExt},
    ssl::DtlsContext,
};
use ice::{IceAgent, IceCredentials, ReceivedPkt};
use resolve::resolve_rtp_and_rtcp_address;
use sdes_srtp::{SdesSrtpNegotiationError, SdesSrtpOffer};
use sdp_types::{
    FingerprintAlgorithm, IcePassword, IceUsernameFragment, MediaDescription, SessionDescription,
    Setup, TransportProtocol,
};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    time::{Duration, Instant},
};
use stun_types::{IsStunMessageInfo, is_stun_message};

pub(super) mod resolve;
mod sdes_srtp;

pub use resolve::ResolveError;

#[derive(Debug, thiserror::Error)]
pub enum TransportCreateError {
    #[error("Failed to negotiate SDES-SRTP session: {0}")]
    FailedSdesSrtp(#[from] SdesSrtpNegotiationError),
    #[error("Invalid or missing setup attribute in SDP")]
    InvalidSetupAttribute,
    #[error("Missing compatible fingerprint attributes in SDP")]
    MissingFingerprintAttribute,
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error("Unknown transport type")]
    UnknownTransportType,
    #[error("Offer does not contain required rtcp-mux")]
    RtcpMuxRequired,
}

pub(crate) struct OfferedTransport {
    pub(crate) public_id: TransportId,

    ports: Option<RtpTransportPorts>,

    kind: OfferedTransportKind,
    ice_agent: Option<IceAgent>,

    offered_cryptex: bool,

    /// Buffer of prematurely received packets, before the SDP negotiation is complete
    backlog: Vec<(Instant, ReceivedPkt)>,
}

enum OfferedTransportKind {
    Unencrypted,
    SdesSrtp(SdesSrtpOffer),
    DtlsSrtp,
}

/// Parameters of an [`OfferedTransport`] negotiated from an SDP answer
pub(crate) struct NegotiatedAnswer {
    connectivity: AnsweredConnectivity,
    kind: RtpTransportKind,
}

enum AnsweredConnectivity {
    Ice(IceCredentials),
    Static {
        remote_rtp_address: SocketAddr,
        remote_rtcp_address: SocketAddr,
    },
}

impl OfferedTransport {
    pub(crate) fn new(
        changes: &mut VecDeque<TransportChange>,
        id: TransportId,
        kind: TransportType,
        ice_agent: Option<IceAgent>,
        rtcp_mux: bool,
        offer_cryptex: bool,
    ) -> Self {
        if rtcp_mux {
            changes.push_back(TransportChange::CreateSocket(id));
        } else {
            changes.push_back(TransportChange::CreateSocketPair(id));
        }

        let kind = match kind {
            TransportType::Rtp => OfferedTransportKind::Unencrypted,
            TransportType::SdesSrtp => OfferedTransportKind::SdesSrtp(SdesSrtpOffer::new()),
            TransportType::DtlsSrtp => OfferedTransportKind::DtlsSrtp,
        };

        let offered_cryptex = offer_cryptex && !matches!(kind, OfferedTransportKind::Unencrypted);

        Self {
            public_id: id,
            ports: None,
            kind,
            ice_agent,
            offered_cryptex,
            backlog: Vec::new(),
        }
    }

    pub(crate) fn set_ports(&mut self, ports: RtpTransportPorts) {
        self.ports = Some(ports)
    }

    #[track_caller]
    pub(crate) fn require_ports(&self) -> &RtpTransportPorts {
        self.ports
            .as_ref()
            .expect("RtpTransports::require_ports called before set_ports")
    }

    pub(crate) fn ice_agent(&mut self) -> Option<&mut IceAgent> {
        self.ice_agent.as_mut()
    }

    pub(crate) fn type_(&self) -> TransportType {
        match &self.kind {
            OfferedTransportKind::Unencrypted => TransportType::Rtp,
            OfferedTransportKind::SdesSrtp(..) => TransportType::SdesSrtp,
            OfferedTransportKind::DtlsSrtp => TransportType::DtlsSrtp,
        }
    }

    pub(crate) fn is_dtls(&self) -> bool {
        matches!(self.kind, OfferedTransportKind::DtlsSrtp)
    }

    pub(crate) fn populate_desc(&self, desc: &mut MediaDescription) {
        desc.extmap
            .extend(RtpExtensionIds::offer(desc.media.media_type).to_extmap());

        desc.cryptex = self.offered_cryptex;

        match &self.kind {
            OfferedTransportKind::Unencrypted => {}
            OfferedTransportKind::SdesSrtp(offer) => {
                offer.extend_crypto(&mut desc.crypto);
            }
            OfferedTransportKind::DtlsSrtp => {
                // we're not setting the fingerprint attribute on media level
                desc.setup = Some(Setup::ActPass);
            }
        }

        if let Some(ice_agent) = &self.ice_agent {
            set_ice_credentials(desc, ice_agent.credentials());
            desc.ice_candidates.extend(ice_agent.ice_candidates());
            desc.ice_end_of_candidates = true;
        }
    }

    /// Negotiate the transport parameters from the SDP answer
    pub(crate) fn negotiate_answer(
        &self,
        dtls_context: &DtlsContext,
        remote_session_desc: &SessionDescription,
        remote_media_desc: &MediaDescription,
    ) -> Result<NegotiatedAnswer, TransportCreateError> {
        // Without an RTCP socket the answer must accept rtcp-mux
        if self.require_ports().rtcp.is_none() && !remote_media_desc.rtcp_mux {
            return Err(TransportCreateError::RtcpMuxRequired);
        }

        let connectivity = if self.ice_agent.is_some()
            && let Some(remote_ice_credentials) =
                remote_ice_credentials(remote_session_desc, remote_media_desc)
        {
            AnsweredConnectivity::Ice(remote_ice_credentials)
        } else {
            let (remote_rtp_address, remote_rtcp_address) =
                resolve_rtp_and_rtcp_address(remote_session_desc, remote_media_desc)?;

            AnsweredConnectivity::Static {
                remote_rtp_address,
                remote_rtcp_address,
            }
        };

        let cryptex =
            self.offered_cryptex && peer_supports_cryptex(remote_session_desc, remote_media_desc);

        let kind = match &self.kind {
            OfferedTransportKind::Unencrypted => RtpTransportKind::Unencrypted,
            OfferedTransportKind::SdesSrtp(sdes_srtp_offer) => {
                let transport = sdes_srtp_offer
                    .receive_answer(&remote_media_desc.crypto, cryptex)
                    .map_err(TransportCreateError::FailedSdesSrtp)?;

                RtpTransportKind::SdesSrtp(transport)
            }
            OfferedTransportKind::DtlsSrtp => {
                let setup = match remote_media_desc.setup {
                    Some(Setup::Active) => DtlsSetup::Accept,
                    Some(Setup::Passive) => DtlsSetup::Connect,
                    Some(Setup::HoldConn | Setup::ActPass) | None => {
                        return Err(TransportCreateError::InvalidSetupAttribute);
                    }
                };

                let fingerprint = remote_session_desc
                    .fingerprint
                    .iter()
                    .chain(remote_media_desc.fingerprint.iter())
                    .find(|e| e.algorithm == FingerprintAlgorithm::SHA256)
                    .map(|f| f.fingerprint.clone())
                    .ok_or(TransportCreateError::MissingFingerprintAttribute)?;

                RtpTransportKind::DtlsSrtp(RtpDtlsSrtpTransport::new(
                    dtls_context.config.clone(),
                    dtls_context.cert.clone(),
                    fingerprint,
                    setup,
                    cryptex,
                    Instant::now(),
                ))
            }
        };

        Ok(NegotiatedAnswer { connectivity, kind })
    }

    /// Build the transport from the parameters [`negotiate_answer`](Self::negotiate_answer) returned for the same answer
    pub(crate) fn build_from_answer(
        self,
        negotiated: NegotiatedAnswer,
        changes: &mut VecDeque<TransportChange>,
        remote_session_desc: &SessionDescription,
        remote_media_desc: &MediaDescription,
    ) -> (RtpTransport, Vec<(Instant, RtpOrRtcp)>) {
        let mut ports = *self.require_ports();

        // Remove RTCP socket if the answer has rtcp-mux set
        if remote_media_desc.rtcp_mux && ports.rtcp.is_some() {
            changes.push_back(TransportChange::RemoveRtcpSocket(self.public_id));
            ports.rtcp = None;
        }

        let connectivity = match negotiated.connectivity {
            AnsweredConnectivity::Ice(remote_credentials) => {
                let mut ice_agent = self
                    .ice_agent
                    .expect("ICE is only negotiated with an ICE agent");

                ice_agent.set_remote_data(
                    remote_credentials,
                    &remote_media_desc.ice_candidates,
                    remote_media_desc.rtcp_mux,
                );

                Connectivity::Ice(ice_agent)
            }
            AnsweredConnectivity::Static {
                remote_rtp_address,
                remote_rtcp_address,
            } => Connectivity::Static {
                remote_rtp_address,
                remote_rtcp_address,
            },
        };

        let mut transport = RtpTransport::new(
            connectivity,
            remote_media_desc.rtcp_mux,
            RtpExtensionIds::from_sdp(remote_session_desc, remote_media_desc),
            negotiated.kind,
        );
        transport.set_ports(ports);

        let mut received_rtp_or_rtcp = vec![];

        // Feed the already received messages into the transport
        for (instant, pkt) in self.backlog {
            if let Some(rtp_or_rtcp) = transport.receive(instant, pkt) {
                received_rtp_or_rtcp.push((instant, rtp_or_rtcp));
            }
        }

        (transport, received_rtp_or_rtcp)
    }

    pub(crate) fn timeout(&self, now: Instant) -> Option<Duration> {
        self.ice_agent
            .as_ref()
            .and_then(|ice_agent| ice_agent.timeout(now))
    }

    pub(crate) fn poll(&mut self, now: Instant) {
        if let Some(ice_agent) = &mut self.ice_agent {
            ice_agent.poll(now);
        }
    }

    pub(crate) fn pop_event(&mut self) -> Option<RtpTransportEvent> {
        self.ice_agent()
            .and_then(|ice_agent| ice_agent.pop_event())
            .map(ice_to_transport_event)
    }

    pub(crate) fn receive(&mut self, now: Instant, pkt: ReceivedPkt) {
        if let Some(ice_agent) = &mut self.ice_agent
            && matches!(is_stun_message(&pkt.data), IsStunMessageInfo::Yes { .. })
        {
            ice_agent.receive(now, pkt);
            return;
        }

        // Limit the backlog buffer so it doesn't become a problem
        // this will never ever happen in a well behaved environment
        if self.backlog.len() > 100 {
            log::warn!(
                "OfferedTransport dropping received packet since backlog buffer is at its limit"
            );
            return;
        }

        self.backlog.push((now, pkt));
    }
}

fn peer_supports_cryptex(session_desc: &SessionDescription, media_desc: &MediaDescription) -> bool {
    session_desc.cryptex || media_desc.cryptex
}

pub(super) fn remote_ice_credentials(
    session_desc: &SessionDescription,
    media_desc: &MediaDescription,
) -> Option<IceCredentials> {
    let ufrag = media_desc
        .ice_ufrag
        .as_ref()
        .or(session_desc.ice_ufrag.as_ref())?;

    let pwd = media_desc
        .ice_pwd
        .as_ref()
        .or(session_desc.ice_pwd.as_ref())?;

    Some(IceCredentials {
        ufrag: ufrag.ufrag.to_string(),
        pwd: pwd.pwd.to_string(),
    })
}

fn set_ice_credentials(media_desc: &mut MediaDescription, credentials: &IceCredentials) {
    media_desc.ice_ufrag = Some(IceUsernameFragment {
        ufrag: credentials.ufrag.clone().into(),
    });

    media_desc.ice_pwd = Some(IcePassword {
        pwd: credentials.pwd.clone().into(),
    });
}

pub(super) fn create_from_offer(
    dtls_context: &DtlsContext,
    ice_credentials: &IceCredentials,
    stun_servers: &[SocketAddr],
    allow_cryptex: bool,
    require_rtcp_mux: bool,
    session_desc: &SessionDescription,
    media_desc: &MediaDescription,
) -> Result<RtpTransport, TransportCreateError> {
    if require_rtcp_mux && !media_desc.rtcp_mux {
        return Err(TransportCreateError::RtcpMuxRequired);
    }

    let connectivity =
        if let Some(remote_ice_credentials) = remote_ice_credentials(session_desc, media_desc) {
            // The answerer is controlled, unless the offerer is a lite implementation
            let is_controlling = session_desc.ice_lite;

            let mut ice_agent = IceAgent::new_from_answer(
                ice_credentials.clone(),
                remote_ice_credentials,
                is_controlling,
                media_desc.rtcp_mux,
            );

            for server in stun_servers {
                ice_agent.add_stun_server(*server);
            }

            for candidate in &media_desc.ice_candidates {
                ice_agent.add_remote_candidate(candidate);
            }

            Connectivity::Ice(ice_agent)
        } else {
            let (remote_rtp_address, remote_rtcp_address) =
                resolve_rtp_and_rtcp_address(session_desc, media_desc)?;

            Connectivity::Static {
                remote_rtp_address,
                remote_rtcp_address,
            }
        };

    let extension_ids = RtpExtensionIds::from_sdp(session_desc, media_desc);

    let cryptex = allow_cryptex && peer_supports_cryptex(session_desc, media_desc);

    let transport_kind = match &media_desc.media.proto {
        TransportProtocol::RtpAvp | TransportProtocol::RtpAvpf => RtpTransportKind::Unencrypted,
        TransportProtocol::RtpSavp | TransportProtocol::RtpSavpf => RtpTransportKind::SdesSrtp(
            sdes_srtp::negotiate_from_offer(&media_desc.crypto, cryptex)?,
        ),
        TransportProtocol::UdpTlsRtpSavp | TransportProtocol::UdpTlsRtpSavpf => {
            let setup = match media_desc.setup {
                Some(Setup::Active) => DtlsSetup::Accept,
                Some(Setup::Passive) => DtlsSetup::Connect,
                Some(Setup::ActPass) => {
                    // Use passive when accepting an offer so both sides will have the DTLS fingerprint
                    // before any request is sent
                    DtlsSetup::Accept
                }
                Some(Setup::HoldConn) | None => {
                    return Err(TransportCreateError::InvalidSetupAttribute);
                }
            };

            let fingerprint = session_desc
                .fingerprint
                .iter()
                .chain(media_desc.fingerprint.iter())
                .find(|e| e.algorithm == FingerprintAlgorithm::SHA256)
                .map(|f| f.fingerprint.clone())
                .ok_or(TransportCreateError::MissingFingerprintAttribute)?;

            RtpTransportKind::DtlsSrtp(RtpDtlsSrtpTransport::new(
                dtls_context.config.clone(),
                dtls_context.cert.clone(),
                fingerprint,
                setup,
                cryptex,
                Instant::now(),
            ))
        }
        _ => return Err(TransportCreateError::UnknownTransportType),
    };

    Ok(RtpTransport::new(
        connectivity,
        media_desc.rtcp_mux,
        extension_ids,
        transport_kind,
    ))
}

pub(super) fn populate_desc(transport: &RtpTransport, media_desc: &mut MediaDescription) {
    media_desc
        .extmap
        .extend(transport.extension_ids().to_extmap());

    media_desc.cryptex = transport.cryptex();

    match transport.kind() {
        RtpTransportKind::Unencrypted => {}
        RtpTransportKind::SdesSrtp(rtp_sdes_srtp_transport) => {
            media_desc
                .crypto
                .push(rtp_sdes_srtp_transport.local_sdp_crypto().clone());
        }
        RtpTransportKind::DtlsSrtp(rtp_dtls_srtp_transport) => {
            // we're not setting the fingerprint attribute on the media level
            media_desc.setup = Some(match rtp_dtls_srtp_transport.setup() {
                DtlsSetup::Accept => Setup::Passive,
                DtlsSetup::Connect => Setup::Active,
            });
        }
    }

    if let Connectivity::Ice(ice_agent) = &transport.connectivity() {
        set_ice_credentials(media_desc, ice_agent.credentials());
        media_desc.ice_candidates.extend(ice_agent.ice_candidates());
        media_desc.ice_end_of_candidates = true;
    }
}
