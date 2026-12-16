use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use aes::Aes256;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::backend::kd::api;
use crate::backend::kd::framing::{
    self, BREAKIN_BYTE, DATA_PACKET_LEADER, Header, PACKET_TRAILING_BYTE,
    PACKET_TYPE_KD_ACKNOWLEDGE, PACKET_TYPE_KD_STATE_MANIPULATE,
};
use crate::base::error::{Error, Result};

const MAGIC: &[u8; 4] = b"MDBG";
const HEADER_SIZE: usize = 6;
const METADATA_SIZE: usize = 8;
const AUTH_TAG_SIZE: usize = 16;
const CONTROL_RESPONSE_SIZE: usize = 322;
/// Offset within a target poke of the host port its data channel is bound
/// to, big-endian; zero until the target has accepted a host response.
const POKE_HOST_PORT_OFFSET: usize = 86;
/// kdnet.dll increments the first eight bytes of its client key before every
/// offer, keepalives included, and matches a response only on the rest.
const OFFER_COUNTER_SIZE: usize = 8;
const MAX_DATAGRAM_SIZE: usize = 8192;
const MAX_KD_STREAM_SIZE: usize = 4017;
const CHANNEL_DATA: u8 = 0;
const CHANNEL_CONTROL: u8 = 1;
const HOST_DIRECTION: u64 = 0x80;
/// How long a read waits for the target's answer to a KD data packet just
/// sent before it times out: the target ACKs a packet as it arrives, in one
/// round trip (milliseconds on a LAN), so a packet or ACK the network lost
/// is sent again after this rather than after the whole read timeout.
const ACK_WAIT: Duration = Duration::from_secs(1);
/// How long a read waits for the reply to a request once the target ACKed
/// it, the first time: the reply follows in milliseconds, so a request the
/// target dropped (taken while it waited for our ACK of its own last packet)
/// or a lost reply is sent again after this. A request sent again waits the
/// whole read timeout, so a slow one is not given up on.
const REPLY_WAIT: Duration = Duration::from_secs(1);

type Aes256CbcEncryptor = cbc::Encryptor<Aes256>;
type Aes256CbcDecryptor = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Session state negotiated from control pokes. Answering a poke rekeys the
/// target, so only pokes without a host port (no data channel yet, or a
/// rebooted target) are answered.
struct SessionState {
    control_key: [u8; 32],
    hmac_key: [u8; 32],
    data_key: RwLock<Option<[u8; 32]>>,
    /// The answered offer's client key past its offer counter, which stays
    /// the same in every later offer from that session.
    client_key: RwLock<Option<[u8; 32 - OFFER_COUNTER_SIZE]>>,
    control_sequence: AtomicU64,
    peer: RwLock<Option<SocketAddr>>,
    version: AtomicU8,
    /// Never rewound: the target drops any datagram whose sequence does not
    /// advance its high-water mark, and accepting a response zeroes that
    /// mark, so a counter that only grows is right before and after rollover.
    send_sequence: AtomicU64,
    /// Bumped on every rollover, so the KD framing layer restarts its
    /// packet-id stream for the rebooted target.
    generation: Arc<AtomicU64>,
}

/// A stream adapter for Microsoft's encrypted KDNET-over-UDP transport.
///
/// KDNET carries one trailer-less KD packet per authenticated UDP datagram.
/// This adapter restores KDCOM's stream and trailer semantics so the existing
/// KD packet state machine can be shared without a second protocol stack.
pub struct KdNetStream {
    socket: UdpSocket,
    state: Arc<SessionState>,
    inbound: Vec<u8>,
    inbound_offset: usize,
    datagram: Vec<u8>,
    received_datagrams: u64,
    encoded: Vec<u8>,
    /// `encoded` was sent and no data datagram has come back since, so it
    /// may have gone to an endpoint the target has left.
    unanswered: bool,
    /// When the target's answer to the KD data packet last sent is overdue,
    /// until it comes (see [`Self::note_answer`]) or the wait times out: its
    /// ACK (see [`ACK_WAIT`]), then a request's reply (see [`REPLY_WAIT`]).
    /// Our own ACKs set none: the target answers those with nothing.
    answer_due: Option<Instant>,
    /// The request sent last, by packet id, whose reply is yet to get its
    /// short wait once its ACK comes.
    reply_wait: Option<u32>,
    /// The request whose reply had the short wait: sent again, it waits
    /// the whole read timeout.
    reply_waited: Option<u32>,
    /// The id of the KD data packet received last; the target repeats it
    /// while it waits for our ACK.
    last_inbound_data: Option<u32>,
    outbound: Vec<u8>,
    /// A break-in written before the target had negotiated a session; sent
    /// the moment it has one, so attach does not wait for the next attempt.
    deferred_breakin: bool,
    /// How long one read may wait in total. The socket timeout alone only
    /// bounds a single `recvfrom`. See [`KdNetStream::recv_before`].
    read_timeout: Option<Duration>,
}

impl KdNetStream {
    pub fn bind(endpoint: &str, key: &str) -> Result<Self> {
        let control_key = parse_key(key)?;
        let bind_addr = resolve_bind_addr(endpoint)?;
        let socket = UdpSocket::bind(bind_addr).map_err(|err| {
            Error::Kd(format!(
                "failed to bind KDNET listener on '{endpoint}': {err}"
            ))
        })?;
        let mut hmac_key = control_key;
        for byte in &mut hmac_key {
            *byte = !*byte;
        }
        Ok(Self {
            socket,
            state: Arc::new(SessionState {
                control_key,
                hmac_key,
                data_key: RwLock::new(None),
                client_key: RwLock::new(None),
                control_sequence: AtomicU64::new(0),
                peer: RwLock::new(None),
                version: AtomicU8::new(0),
                send_sequence: AtomicU64::new(1),
                generation: Arc::new(AtomicU64::new(0)),
            }),
            inbound: Vec::with_capacity(MAX_KD_STREAM_SIZE),
            inbound_offset: 0,
            datagram: vec![0u8; MAX_DATAGRAM_SIZE],
            received_datagrams: 0,
            encoded: Vec::with_capacity(MAX_DATAGRAM_SIZE),
            unanswered: false,
            answer_due: None,
            reply_wait: None,
            reply_waited: None,
            last_inbound_data: None,
            outbound: Vec::with_capacity(MAX_KD_STREAM_SIZE),
            deferred_breakin: false,
            read_timeout: None,
        })
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            socket: self.socket.try_clone()?,
            state: Arc::clone(&self.state),
            inbound: Vec::with_capacity(MAX_KD_STREAM_SIZE),
            inbound_offset: 0,
            datagram: vec![0u8; MAX_DATAGRAM_SIZE],
            received_datagrams: 0,
            encoded: Vec::with_capacity(MAX_DATAGRAM_SIZE),
            unanswered: false,
            answer_due: None,
            reply_wait: None,
            reply_waited: None,
            last_inbound_data: None,
            outbound: Vec::with_capacity(MAX_KD_STREAM_SIZE),
            deferred_breakin: false,
            // The dup shares one socket, so it shares the timeout already set
            // on it.
            read_timeout: self.read_timeout,
        })
    }

    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = timeout;
        self.socket.set_read_timeout(timeout)
    }

    pub fn received_datagrams(&self) -> u64 {
        self.received_datagrams
    }

    fn receive_packet(&mut self) -> io::Result<()> {
        let mut datagram = std::mem::take(&mut self.datagram);
        let result = self.receive_packet_with(&mut datagram);
        self.datagram = datagram;
        result
    }

    /// Receive one datagram, never waiting past `deadline`.
    ///
    /// The socket timeout cannot express this on its own: it bounds a single
    /// `recvfrom`, and most datagrams carry no KD payload. A target that has
    /// lost its session pokes the control channel every few seconds, so a
    /// timeout that restarts on each of them never expires, and the request
    /// waiting on it never fails, retransmits, or returns.
    fn recv_before(
        &self,
        deadline: Option<Instant>,
        datagram: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        if let Some(deadline) = deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            // Zero means "no timeout" to the socket, so spend what is left
            // only while there is some.
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "KDNET read deadline expired",
                ));
            }
            self.socket.set_read_timeout(Some(remaining))?;
        }
        self.socket.recv_from(datagram)
    }

    fn receive_packet_with(&mut self, datagram: &mut Vec<u8>) -> io::Result<()> {
        let deadline = self.read_timeout.map(|timeout| Instant::now() + timeout);
        // The answer wait bounds the reads until the answer comes; once it
        // has timed out, the packet is sent again (and the wait set again),
        // or the caller waits on its own terms.
        let deadline = match (deadline, self.answer_due) {
            (Some(deadline), Some(due)) => Some(deadline.min(due)),
            (deadline, due) => deadline.or(due),
        };
        loop {
            datagram.resize(MAX_DATAGRAM_SIZE, 0);
            let (size, source) = match self.recv_before(deadline, datagram) {
                Ok(received) => received,
                Err(error) => {
                    if self.answer_due.is_some_and(|due| due <= Instant::now()) {
                        self.answer_due = None;
                    }
                    return Err(error);
                }
            };
            self.received_datagrams = self.received_datagrams.saturating_add(1);
            kd_trace!("kdnet: received {size}-byte UDP datagram from {source}");
            if size < HEADER_SIZE + METADATA_SIZE + AUTH_TAG_SIZE {
                continue;
            }
            datagram.truncate(size);
            if &datagram[..4] != MAGIC {
                continue;
            }

            let version = datagram[4];
            let channel = datagram[5];
            if let Some(peer) = *read_lock(&self.state.peer)?
                && peer != source
                && channel != CHANNEL_CONTROL
            {
                continue;
            }
            match channel {
                CHANNEL_CONTROL => {
                    // A poke that doesn't authenticate under our key is another
                    // machine's (or garbage); dropping it is the same policy as
                    // the data channel, so a stray datagram can't end the session.
                    let handled = decrypt_payload(datagram, self.state.control_key)
                        .and_then(|()| verify_authentication(datagram, &self.state.hmac_key))
                        .and_then(|()| self.handle_control_packet(datagram, source, version));
                    let moved = match handled {
                        Ok(moved) => moved,
                        Err(err) => {
                            kd_trace!("kdnet: dropping control datagram from {source}: {err}");
                            continue;
                        }
                    };
                    if moved && self.unanswered {
                        // A stopped target is only read from while a request
                        // waits, so that request went out before the move was
                        // seen. Resending it now spares the KD layer its
                        // retransmit timeout; if the old endpoint delivered
                        // it after all, the target drops the repeated sequence.
                        kd_trace!("kdnet: resending the unanswered datagram to {source}");
                        self.socket.send_to(&self.encoded, source)?;
                    }
                    if self.deferred_breakin && read_lock(&self.state.data_key)?.is_some() {
                        self.deferred_breakin = false;
                        self.outbound.push(BREAKIN_BYTE);
                        self.flush()?;
                    }
                    continue;
                }
                CHANNEL_DATA => {
                    let Some(data_key) = *read_lock(&self.state.data_key)? else {
                        // Pre-negotiation data is a target still talking to a
                        // session this listener does not hold. It would poke
                        // on its own within three seconds; poking it makes it
                        // offer now.
                        kd_trace!("kdnet: data datagram before key negotiation; poking {source}");
                        self.poke(source, version)?;
                        continue;
                    };
                    if let Err(err) = decrypt_payload(datagram, data_key)
                        .and_then(|()| verify_authentication(datagram, &self.state.hmac_key))
                    {
                        kd_trace!("kdnet: dropping stale-session datagram: {err}");
                        continue;
                    }
                    self.unanswered = false;
                }
                other => {
                    kd_trace!("kdnet: dropping datagram on unknown channel {other:#x}");
                    continue;
                }
            }

            let metadata =
                u64::from_be_bytes(datagram[HEADER_SIZE..HEADER_SIZE + 8].try_into().unwrap());
            if metadata & HOST_DIRECTION != 0 {
                return Err(invalid_data(
                    "KDNET packet has debugger-to-target direction",
                ));
            }
            let padding = (metadata & 0x0f) as usize;
            let payload_start = HEADER_SIZE + METADATA_SIZE;
            let payload_end = datagram
                .len()
                .checked_sub(AUTH_TAG_SIZE + padding)
                .filter(|end| *end >= payload_start)
                .ok_or_else(|| invalid_data("KDNET packet has invalid padding"))?;

            self.inbound.clear();
            self.inbound
                .extend_from_slice(&datagram[payload_start..payload_end]);
            if self.inbound.starts_with(&DATA_PACKET_LEADER.to_le_bytes()) {
                self.inbound.push(PACKET_TRAILING_BYTE);
            }
            self.inbound_offset = 0;
            self.note_answer();
            return Ok(());
        }
    }

    /// Whether the KD packet just received answers the one last sent: an ACK
    /// ends the wait for it, starting the wait for a request's reply once
    /// (see [`REPLY_WAIT`]), and a new data packet ends any wait. The target
    /// sending its last packet again (our ACK of it lost) answers nothing.
    fn note_answer(&mut self) {
        let Some(header) = Header::peek(&self.inbound) else {
            return;
        };
        if header.is_data() {
            if self.last_inbound_data != Some(header.packet_id) {
                self.last_inbound_data = Some(header.packet_id);
                self.answer_due = None;
            }
        } else if header.packet_type == PACKET_TYPE_KD_ACKNOWLEDGE {
            self.answer_due = (self.reply_wait == Some(header.packet_id)).then(|| {
                self.reply_waited = self.reply_wait.take();
                Instant::now() + REPLY_WAIT
            });
        }
    }

    /// Returns whether the datagram moved the session to a new endpoint.
    fn handle_control_packet(
        &self,
        datagram: &[u8],
        source: SocketAddr,
        version: u8,
    ) -> io::Result<bool> {
        // A restarted target keeps its address but picks a new source port, so
        // a poke from a different host is a different machine - two guests
        // sharing a KDNET key, say - and must not take over the session.
        let peer = *read_lock(&self.state.peer)?;
        if let Some(peer) = peer
            && peer.ip() != source.ip()
        {
            kd_trace!("kdnet: ignoring poke from {source}; session belongs to {peer}");
            return Ok(false);
        }
        let payload_end = datagram
            .len()
            .checked_sub(AUTH_TAG_SIZE)
            .ok_or_else(|| invalid_data("truncated KDNET control packet"))?;
        let plaintext = &datagram[HEADER_SIZE..payload_end];
        if plaintext.len() < METADATA_SIZE + POKE_HOST_PORT_OFFSET + 2 {
            return Err(invalid_data("truncated KDNET control handshake"));
        }
        let metadata = u64::from_be_bytes(plaintext[..METADATA_SIZE].try_into().unwrap());
        if metadata & HOST_DIRECTION != 0 {
            return Err(invalid_data("KDNET control packet has wrong direction"));
        }
        let client_key: &[u8; 32] = plaintext[METADATA_SIZE + 2..METADATA_SIZE + 2 + 32]
            .try_into()
            .unwrap();
        let session_key: [u8; 32 - OFFER_COUNTER_SIZE] =
            client_key[OFFER_COUNTER_SIZE..].try_into().unwrap();
        let sequence = metadata >> 8;
        let rollover = read_lock(&self.state.data_key)?.is_some();
        if rollover {
            // A target that accepted a response has a data channel, and its
            // pokes name the host port it is bound to: those are keepalives
            // (see `SessionState`). A rebooted target pokes with it zero.
            let port_field = METADATA_SIZE + POKE_HOST_PORT_OFFSET;
            let host_port =
                u16::from_be_bytes(plaintext[port_field..port_field + 2].try_into().unwrap());
            if host_port != 0 {
                // Suspend can change a NAT mapping without restarting the
                // target. Follow its authenticated keepalive without rekeying
                // or resetting KD ids. The client key past its offer counter
                // identifies this session; the sequence, which kdnet.dll
                // raises with every keepalive, keeps queued old-port pokes
                // from moving it back.
                let current_session = *read_lock(&self.state.client_key)? == Some(session_key);
                let last_sequence = self.state.control_sequence.load(Ordering::Relaxed);
                if current_session && sequence > last_sequence {
                    self.state
                        .control_sequence
                        .store(sequence, Ordering::Relaxed);
                    if peer != Some(source) {
                        kd_trace!(
                            "kdnet: peer endpoint changed from {peer:?} to {source}; keeping session"
                        );
                        *write_lock(&self.state.peer)? = Some(source);
                        return Ok(true);
                    }
                } else if peer != Some(source) {
                    kd_trace!(
                        "kdnet: ignoring changed endpoint {source}: current_session={current_session} \
                         control_sequence={sequence} last_sequence={last_sequence}"
                    );
                }
                return Ok(false);
            }
            kd_trace!("kdnet: poke from a target without a data channel; renegotiating");
        }

        let mut response = [0u8; CONTROL_RESPONSE_SIZE];
        response[0] = 1;
        response[1] = 2;
        response[2..34].copy_from_slice(client_key);
        getrandom::fill(&mut response[34..66]).map_err(|err| {
            io::Error::other(format!("KDNET random key generation failed: {err}"))
        })?;

        let mut hasher = Sha256::new();
        hasher.update(self.state.control_key);
        hasher.update(response);
        let data_key: [u8; 32] = hasher.finalize().into();

        let packet = create_packet(
            &response,
            sequence,
            CHANNEL_CONTROL,
            version,
            self.state.control_key,
            &self.state.hmac_key,
            true,
        )?;
        let sent = self.socket.send_to(&packet, source)?;
        if sent != packet.len() {
            return Err(io::Error::new(
                ErrorKind::WriteZero,
                "short KDNET control response",
            ));
        }

        *write_lock(&self.state.peer)? = Some(source);
        *write_lock(&self.state.data_key)? = Some(data_key);
        *write_lock(&self.state.client_key)? = Some(session_key);
        self.state
            .control_sequence
            .store(sequence, Ordering::Relaxed);
        self.state.version.store(version, Ordering::Relaxed);
        if rollover {
            self.state.generation.fetch_add(1, Ordering::Relaxed);
        }
        Ok(false)
    }

    /// Ask the target to offer now rather than on its three-second timer:
    /// kdnet.dll answers an empty control datagram with a poke of its own.
    fn poke(&self, target: SocketAddr, version: u8) -> io::Result<()> {
        let sequence = self.state.send_sequence.fetch_add(1, Ordering::Relaxed);
        let packet = create_packet(
            &[],
            sequence,
            CHANNEL_CONTROL,
            version,
            self.state.control_key,
            &self.state.hmac_key,
            true,
        )?;
        self.socket.send_to(&packet, target)?;
        Ok(())
    }

    /// Handle to the session generation, bumped on every rollover. The KD
    /// framing layer watches it to restart its packet-id stream for the
    /// rebooted target.
    pub fn session_generation(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.state.generation)
    }

    #[cfg(test)]
    fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }
}

impl Read for KdNetStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.inbound_offset == self.inbound.len() {
            self.receive_packet()?;
        }
        let count = output
            .len()
            .min(self.inbound.len().saturating_sub(self.inbound_offset));
        output[..count]
            .copy_from_slice(&self.inbound[self.inbound_offset..self.inbound_offset + count]);
        self.inbound_offset += count;
        if self.inbound_offset == self.inbound.len() {
            self.inbound.clear();
            self.inbound_offset = 0;
        }
        Ok(count)
    }
}
impl Write for KdNetStream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.outbound.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.outbound.is_empty() {
            return Ok(());
        }

        let peer = *read_lock(&self.state.peer)?;
        let data_key = *read_lock(&self.state.data_key)?;
        let (Some(peer), Some(data_key)) = (peer, data_key) else {
            // The target initiates KDNET with a control poke, so nothing can
            // be sent yet. A break-in is kept for the moment a session exists;
            // anything else the initial handshake writes is a KDCOM stimulus
            // with no KDNET meaning.
            self.deferred_breakin |= self.outbound == [BREAKIN_BYTE];
            self.outbound.clear();
            return Ok(());
        };

        let data_header = Header::peek(&self.outbound).filter(Header::is_data);
        // A manipulate request's API number opens its payload.
        let api_number = data_header
            .filter(|header| header.packet_type == PACKET_TYPE_KD_STATE_MANIPULATE)
            .and_then(|_| {
                self.outbound
                    .get(framing::HEADER_SIZE..framing::HEADER_SIZE + 4)
            })
            .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("four bytes")));
        if let Some(header) = data_header {
            if self.outbound.len() != header.packet_len()
                || self.outbound.last().copied() != Some(PACKET_TRAILING_BYTE)
            {
                self.outbound.clear();
                return Err(invalid_data("incomplete KDCOM data packet passed to KDNET"));
            }
            self.outbound.pop();
        }

        if let Some(header) = Header::peek(&self.outbound) {
            let computed_checksum = framing::checksum(&self.outbound[framing::HEADER_SIZE..]);
            kd_trace!(
                "kdnet: send KD bytes={} id={:#x} checksum={:#x}/{computed_checksum:#x}",
                self.outbound.len(),
                header.packet_id,
                header.checksum
            );
        }

        // Always mint a fresh sequence: the target treats a repeated KDNET
        // sequence as a duplicate to discard, so byte-identical replays would
        // never be re-examined after a RESEND.
        let sequence = self.state.send_sequence.fetch_add(1, Ordering::Relaxed);
        let encoded = create_packet_into(
            &mut self.encoded,
            &self.outbound,
            sequence,
            CHANNEL_DATA,
            self.state.version.load(Ordering::Relaxed),
            data_key,
            &self.state.hmac_key,
            true,
        );
        // The trailing byte is already popped, so a kept buffer could never be
        // flushed again; clear it whether or not encoding or sending succeeds.
        self.outbound.clear();
        encoded?;
        let sent = self.socket.send_to(&self.encoded, peer)?;
        self.unanswered = true;
        if let Some(header) = data_header {
            self.answer_due = Some(Instant::now() + ACK_WAIT);
            let reply_expected = api_number.is_some_and(api::answered_by_reply);
            self.reply_wait = (reply_expected && self.reply_waited != Some(header.packet_id))
                .then_some(header.packet_id);
        }
        if sent != self.encoded.len() {
            return Err(io::Error::new(
                ErrorKind::WriteZero,
                "short KDNET packet write",
            ));
        }
        Ok(())
    }
}

fn resolve_bind_addr(endpoint: &str) -> Result<SocketAddr> {
    endpoint
        .to_socket_addrs()
        .map_err(|err| Error::Kd(format!("invalid KDNET listen address '{endpoint}': {err}")))?
        .next()
        .ok_or_else(|| {
            Error::Kd(format!(
                "KDNET listen address '{endpoint}' resolved to nothing"
            ))
        })
}

fn parse_key(key: &str) -> Result<[u8; 32]> {
    let mut components = key.split('.');
    let mut decoded = [0u8; 32];
    for index in 0..4 {
        let component = components.next().ok_or_else(|| {
            Error::Kd(
                "invalid KDNET key: expected four base-36 components separated by periods".into(),
            )
        })?;
        if component.is_empty()
            || component.len() > 13
            || !component.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(Error::Kd(format!(
                "invalid KDNET key component '{}': expected 1-13 base-36 characters",
                component
            )));
        }
        let normalized = component.to_ascii_lowercase();
        let value = u64::from_str_radix(&normalized, 36).map_err(|_| {
            Error::Kd(format!(
                "invalid KDNET key component '{}': value exceeds 64 bits",
                component
            ))
        })?;
        decoded[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    if components.next().is_some() {
        return Err(Error::Kd(
            "invalid KDNET key: expected four base-36 components separated by periods".into(),
        ));
    }
    Ok(decoded)
}

fn create_packet(
    kd_packet: &[u8],
    sequence: u64,
    channel: u8,
    version: u8,
    key: [u8; 32],
    hmac_key: &[u8; 32],
    from_host: bool,
) -> io::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(MAX_DATAGRAM_SIZE);
    create_packet_into(
        &mut packet,
        kd_packet,
        sequence,
        channel,
        version,
        key,
        hmac_key,
        from_host,
    )?;
    Ok(packet)
}

fn create_packet_into(
    packet: &mut Vec<u8>,
    kd_packet: &[u8],
    sequence: u64,
    channel: u8,
    version: u8,
    key: [u8; 32],
    hmac_key: &[u8; 32],
    from_host: bool,
) -> io::Result<()> {
    let padding = (16 - ((METADATA_SIZE + kd_packet.len()) % 16)) % 16;
    let authenticated_len = HEADER_SIZE + METADATA_SIZE + kd_packet.len() + padding;
    packet.clear();
    packet.resize(authenticated_len + AUTH_TAG_SIZE, 0);
    packet[..4].copy_from_slice(MAGIC);
    packet[4] = version;
    packet[5] = channel;
    let metadata = (sequence << 8) | if from_host { HOST_DIRECTION } else { 0 } | padding as u64;
    packet[HEADER_SIZE..HEADER_SIZE + 8].copy_from_slice(&metadata.to_be_bytes());
    packet[HEADER_SIZE + METADATA_SIZE..HEADER_SIZE + METADATA_SIZE + kd_packet.len()]
        .copy_from_slice(kd_packet);

    let mut mac = HmacSha256::new_from_slice(hmac_key)
        .map_err(|_| io::Error::other("invalid KDNET HMAC key"))?;
    mac.update(&packet[..authenticated_len]);
    let tag = mac.finalize().into_bytes();
    packet[authenticated_len..].copy_from_slice(&tag[..AUTH_TAG_SIZE]);

    let (encrypted, tag) = packet[HEADER_SIZE..].split_at_mut(authenticated_len - HEADER_SIZE);
    Aes256CbcEncryptor::new((&key).into(), (&tag[..AUTH_TAG_SIZE]).into())
        .encrypt_padded_mut::<NoPadding>(encrypted, encrypted.len())
        .map_err(|_| io::Error::other("KDNET encryption failed"))?;
    Ok(())
}

fn decrypt_payload(packet: &mut [u8], key: [u8; 32]) -> io::Result<()> {
    let encrypted_len = packet
        .len()
        .checked_sub(HEADER_SIZE + AUTH_TAG_SIZE)
        .filter(|len| *len != 0 && len.is_multiple_of(16))
        .ok_or_else(|| invalid_data("KDNET encrypted payload is not block-aligned"))?;
    let (encrypted, tag) = packet[HEADER_SIZE..].split_at_mut(encrypted_len);
    Aes256CbcDecryptor::new((&key).into(), (&tag[..AUTH_TAG_SIZE]).into())
        .decrypt_padded_mut::<NoPadding>(encrypted)
        .map_err(|_| invalid_data("KDNET decryption failed"))?;
    Ok(())
}

fn verify_authentication(packet: &[u8], hmac_key: &[u8; 32]) -> io::Result<()> {
    let authenticated_len = packet
        .len()
        .checked_sub(AUTH_TAG_SIZE)
        .ok_or_else(|| invalid_data("truncated KDNET authentication tag"))?;
    let mut mac = HmacSha256::new_from_slice(hmac_key)
        .map_err(|_| io::Error::other("invalid KDNET HMAC key"))?;
    mac.update(&packet[..authenticated_len]);
    let expected = mac.finalize().into_bytes();
    if bool::from(expected[..AUTH_TAG_SIZE].ct_eq(&packet[authenticated_len..])) {
        Ok(())
    } else {
        Err(invalid_data("KDNET packet authentication failed"))
    }
}

fn read_lock<T>(lock: &RwLock<T>) -> io::Result<std::sync::RwLockReadGuard<'_, T>> {
    lock.read()
        .map_err(|_| io::Error::other("KDNET session lock poisoned"))
}

fn write_lock<T>(lock: &RwLock<T>) -> io::Result<std::sync::RwLockWriteGuard<'_, T>> {
    lock.write()
        .map_err(|_| io::Error::other("KDNET session lock poisoned"))
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::backend::kd::api;
    use crate::backend::kd::framing::{
        INITIAL_PACKET_ID, KdFraming, PACKET_TYPE_KD_ACKNOWLEDGE, PACKET_TYPE_KD_STATE_CHANGE64,
        PACKET_TYPE_KD_STATE_MANIPULATE, control_packet, data_packet,
    };
    use crate::backend::kd::transport::KdTransport;

    /// Body size of the poke kdnet.dll sends.
    const POKE_SIZE: usize = 344;

    fn test_keys() -> ([u8; 32], [u8; 32]) {
        let key = parse_key("1.2.3.4").unwrap();
        let mut hmac_key = key;
        hmac_key.iter_mut().for_each(|byte| *byte = !*byte);
        (key, hmac_key)
    }

    /// A poke from a target with no data channel: the host-port field is zero.
    fn poke_datagram(
        client_byte: u8,
        sequence: u64,
        key: [u8; 32],
        hmac_key: &[u8; 32],
    ) -> Vec<u8> {
        keepalive_datagram(client_byte, sequence, 0, key, hmac_key)
    }

    /// A poke from a target whose data channel is bound to `host_port`. Like
    /// kdnet.dll, it counts offers in the client key's first eight bytes; the
    /// sequence stands in for that count.
    fn keepalive_datagram(
        client_byte: u8,
        sequence: u64,
        host_port: u16,
        key: [u8; 32],
        hmac_key: &[u8; 32],
    ) -> Vec<u8> {
        let mut body = [0u8; POKE_SIZE];
        body[0] = 1;
        body[1] = 1;
        body[2..34].fill(client_byte);
        body[2..2 + OFFER_COUNTER_SIZE].copy_from_slice(&sequence.to_le_bytes());
        body[POKE_HOST_PORT_OFFSET..POKE_HOST_PORT_OFFSET + 2]
            .copy_from_slice(&host_port.to_be_bytes());
        create_packet(&body, sequence, CHANNEL_CONTROL, 5, key, hmac_key, false).unwrap()
    }

    fn kd_data_packet(payload: &[u8]) -> Vec<u8> {
        kd_data_packet_with_id(INITIAL_PACKET_ID, payload)
    }

    /// A KD data packet as KDNET carries it: without the KDCOM trailer.
    fn kd_data_packet_with_id(packet_id: u32, payload: &[u8]) -> Vec<u8> {
        let mut packet = data_packet(PACKET_TYPE_KD_STATE_CHANGE64, packet_id, payload);
        packet.pop();
        packet
    }

    fn recv_datagram(socket: &UdpSocket) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; MAX_DATAGRAM_SIZE];
        let (len, _) = socket.recv_from(&mut buf).ok()?;
        buf.truncate(len);
        Some(buf)
    }

    /// Decrypt, authenticate and unpad a KDNET datagram, yielding its payload.
    fn open_datagram(mut datagram: Vec<u8>, key: [u8; 32], hmac_key: &[u8; 32]) -> Option<Vec<u8>> {
        decrypt_payload(&mut datagram, key).ok()?;
        verify_authentication(&datagram, hmac_key).ok()?;
        let metadata =
            u64::from_be_bytes(datagram[HEADER_SIZE..HEADER_SIZE + 8].try_into().unwrap());
        let padding = (metadata & 0x0f) as usize;
        let end = datagram.len() - AUTH_TAG_SIZE - padding;
        Some(datagram[HEADER_SIZE + METADATA_SIZE..end].to_vec())
    }

    fn derive_data_key(control_key: [u8; 32], host_response: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(control_key);
        hasher.update(host_response);
        hasher.finalize().into()
    }

    #[test]
    fn parses_four_little_endian_base36_key_components() {
        let key = parse_key("1.z.10.3w5e11264sgsf").unwrap();
        assert_eq!(u64::from_le_bytes(key[0..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(key[8..16].try_into().unwrap()), 35);
        assert_eq!(u64::from_le_bytes(key[16..24].try_into().unwrap()), 36);
        assert_eq!(
            u64::from_le_bytes(key[24..32].try_into().unwrap()),
            u64::MAX
        );
    }

    #[test]
    fn rejects_malformed_keys() {
        for key in [
            "1.2.3",
            "1.2.3.4.5",
            "1..3.4",
            "1.2.3.!",
            "1.2.3.3w5e11264sgsg",
        ] {
            assert!(parse_key(key).is_err(), "accepted {key}");
        }
    }

    #[test]
    fn packet_round_trip_authenticates_and_decrypts() {
        let (key, hmac_key) = test_keys();
        let payload = b"0000kd-payload";
        let mut packet = create_packet(payload, 7, CHANNEL_DATA, 5, key, &hmac_key, true).unwrap();
        decrypt_payload(&mut packet, key).unwrap();
        verify_authentication(&packet, &hmac_key).unwrap();
        let metadata = u64::from_be_bytes(packet[6..14].try_into().unwrap());
        let padding = (metadata & 0x0f) as usize;
        assert_eq!(&packet[14..packet.len() - AUTH_TAG_SIZE - padding], payload);
        assert_eq!(metadata >> 8, 7);
        assert_ne!(metadata & HOST_DIRECTION, 0);
    }

    #[test]
    fn negotiates_session_and_bridges_kd_stream_over_udp() {
        let (key, hmac_key) = test_keys();
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        host.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let host_addr = host.local_addr();
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let kd_packet = kd_data_packet(&[1, 2, 3]);
        let target_kd_packet = kd_packet.clone();

        let target_thread = std::thread::spawn(move || -> io::Result<Vec<u8>> {
            let mut poke = [0u8; POKE_SIZE];
            poke[0] = 1;
            poke[1] = 1;
            for (index, byte) in poke[2..34].iter_mut().enumerate() {
                *byte = index as u8;
            }
            let control = create_packet(&poke, 9, CHANNEL_CONTROL, 5, key, &hmac_key, false)?;
            target.send_to(&control, host_addr)?;

            let mut response = vec![0u8; MAX_DATAGRAM_SIZE];
            let (response_len, _) = target.recv_from(&mut response)?;
            response.truncate(response_len);
            decrypt_payload(&mut response, key)?;
            verify_authentication(&response, &hmac_key)?;
            let metadata = u64::from_be_bytes(response[6..14].try_into().unwrap());
            assert_ne!(metadata & HOST_DIRECTION, 0);
            assert_eq!(metadata >> 8, 9);
            let padding = (metadata & 0x0f) as usize;
            let body = &response[14..response.len() - AUTH_TAG_SIZE - padding];
            assert_eq!(body.len(), CONTROL_RESPONSE_SIZE);
            assert_eq!(&body[2..34], &poke[2..34]);

            let mut hasher = Sha256::new();
            hasher.update(key);
            hasher.update(body);
            let data_key: [u8; 32] = hasher.finalize().into();
            let mut periodic_poke = poke;
            periodic_poke[POKE_HOST_PORT_OFFSET..POKE_HOST_PORT_OFFSET + 2]
                .copy_from_slice(&host_addr.port().to_be_bytes());
            let periodic = create_packet(
                &periodic_poke,
                10,
                CHANNEL_CONTROL,
                5,
                key,
                &hmac_key,
                false,
            )?;
            target.send_to(&periodic, host_addr)?;
            let data = create_packet(
                &target_kd_packet,
                1,
                CHANNEL_DATA,
                5,
                data_key,
                &hmac_key,
                false,
            )?;
            target.send_to(&data, host_addr)?;

            let mut outbound = vec![0u8; MAX_DATAGRAM_SIZE];
            let (outbound_len, _) = target.recv_from(&mut outbound)?;
            outbound.truncate(outbound_len);
            decrypt_payload(&mut outbound, data_key)?;
            verify_authentication(&outbound, &hmac_key)?;
            let metadata = u64::from_be_bytes(outbound[6..14].try_into().unwrap());
            assert_ne!(metadata & HOST_DIRECTION, 0);
            let padding = (metadata & 0x0f) as usize;
            Ok(outbound[14..outbound.len() - AUTH_TAG_SIZE - padding].to_vec())
        });

        let mut bridged = vec![0u8; kd_packet.len() + 1];
        host.read_exact(&mut bridged).unwrap();
        assert_eq!(&bridged[..kd_packet.len()], kd_packet);
        assert_eq!(bridged.last().copied(), Some(PACKET_TRAILING_BYTE));
        assert_eq!(host.received_datagrams(), 3);
        host.write_all(&bridged).unwrap();
        host.flush().unwrap();
        assert_eq!(target_thread.join().unwrap().unwrap(), kd_packet);
    }

    #[test]
    fn resend_mints_fresh_sequence_with_same_kd_payload() {
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        let (key2, _) = test_keys();
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        *write_lock(&host.state.peer).unwrap() = Some(target.local_addr().unwrap());
        *write_lock(&host.state.data_key).unwrap() = Some(key2);
        host.state.version.store(5, Ordering::Relaxed);

        let kd_packet = data_packet(PACKET_TYPE_KD_STATE_MANIPULATE, INITIAL_PACKET_ID, &[]);

        host.write_all(&kd_packet).unwrap();
        host.flush().unwrap();
        let mut first = vec![0u8; MAX_DATAGRAM_SIZE];
        let (first_len, _) = target.recv_from(&mut first).unwrap();
        first.truncate(first_len);

        host.write_all(&kd_packet).unwrap();
        host.flush().unwrap();
        let mut second = vec![0u8; MAX_DATAGRAM_SIZE];
        let (second_len, _) = target.recv_from(&mut second).unwrap();
        second.truncate(second_len);

        assert_ne!(second, first);
        let mut sequences = [0u64; 2];
        for (pkt, sequence) in [&mut first, &mut second].into_iter().zip(&mut sequences) {
            decrypt_payload(pkt, key2).unwrap();
            verify_authentication(pkt, &host.state.hmac_key).unwrap();
            *sequence =
                u64::from_be_bytes(pkt[HEADER_SIZE..HEADER_SIZE + 8].try_into().unwrap()) >> 8;
            assert_eq!(
                &pkt[HEADER_SIZE + METADATA_SIZE
                    ..HEADER_SIZE + METADATA_SIZE + framing::HEADER_SIZE],
                &kd_packet[..framing::HEADER_SIZE]
            );
        }
        assert_ne!(sequences[0], sequences[1]);
    }

    /// A read after a request waits for the target's ACK only [`ACK_WAIT`],
    /// and once it is ACKed, for its reply only [`REPLY_WAIT`], so a packet
    /// the network or the target lost is sent again within a second or so;
    /// the target repeating its last packet meanwhile does not end the wait.
    /// Sent again, the request waits the whole read timeout for its reply,
    /// as a read does after our own ACKs, which nothing answers.
    #[test]
    fn a_request_is_answered_within_the_ack_and_reply_waits() {
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        let (data_key, _) = test_keys();
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        *write_lock(&host.state.peer).unwrap() = Some(target.local_addr().unwrap());
        *write_lock(&host.state.data_key).unwrap() = Some(data_key);
        host.state.version.store(5, Ordering::Relaxed);
        let read_timeout = Duration::from_millis(2500);
        host.set_read_timeout(Some(read_timeout)).unwrap();
        let wait = |host: &mut KdNetStream| {
            let start = Instant::now();
            let error = host.read(&mut [0u8; 1]).unwrap_err();
            assert!(matches!(
                error.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut
            ));
            start.elapsed()
        };
        let mut version = [0u8; api::MANIPULATE_HEADER_SIZE];
        version[0..4].copy_from_slice(&api::DBGKD_GET_VERSION.to_le_bytes());
        let request = data_packet(PACKET_TYPE_KD_STATE_MANIPULATE, INITIAL_PACKET_ID, &version);
        let ack = control_packet(PACKET_TYPE_KD_ACKNOWLEDGE, INITIAL_PACKET_ID);
        let target_acks = |host: &mut KdNetStream| {
            let datagram = create_packet(
                &ack,
                1,
                CHANNEL_DATA,
                5,
                data_key,
                &host.state.hmac_key,
                false,
            )
            .unwrap();
            target.send_to(&datagram, host.local_addr()).unwrap();
            let mut answer = vec![0u8; ack.len()];
            host.read_exact(&mut answer).unwrap();
        };
        // Each wait is timed from just before what starts it (the request
        // going out, the target's ACK coming in), since the host's deadline
        // starts there and not when the test starts reading. The socket
        // timeout that ends a read can still expire a timer tick early on
        // Windows (15.6 ms).
        let tick = Duration::from_millis(16);
        let short =
            |waited: Duration, limit: Duration| waited + tick >= limit && waited < limit * 2;
        // The target's last packet, which it sends again until our ACK of it
        // reaches it.
        let last = kd_data_packet_with_id(0x29a958, b"last");
        let target_sends_last = |host: &mut KdNetStream| {
            let datagram = create_packet(
                &last,
                2,
                CHANNEL_DATA,
                5,
                data_key,
                &host.state.hmac_key,
                false,
            )
            .unwrap();
            target.send_to(&datagram, host.local_addr()).unwrap();
            let mut received = vec![0u8; last.len() + 1];
            host.read_exact(&mut received).unwrap();
        };
        target_sends_last(&mut host);

        let sent = Instant::now();
        host.write_all(&request).unwrap();
        host.flush().unwrap();
        wait(&mut host);
        let unacked = sent.elapsed();
        assert!(short(unacked, ACK_WAIT), "{unacked:?}");
        let ack_sent = Instant::now();
        target_acks(&mut host);
        target_sends_last(&mut host);
        wait(&mut host);
        let unanswered = ack_sent.elapsed();
        assert!(short(unanswered, REPLY_WAIT), "{unanswered:?}");

        host.write_all(&request).unwrap();
        host.flush().unwrap();
        target_acks(&mut host);
        host.write_all(&control_packet(
            PACKET_TYPE_KD_ACKNOWLEDGE,
            INITIAL_PACKET_ID,
        ))
        .unwrap();
        host.flush().unwrap();
        let resent = wait(&mut host);
        assert!(resent + tick >= read_timeout, "{resent:?}");
    }

    #[test]
    fn reboot_pokes_roll_the_session_over_and_restore_kd_traffic() {
        let (key, hmac_key) = test_keys();
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        host.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let host_addr = host.local_addr();
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let before_reboot = kd_data_packet(b"pre");
        let after_reboot = kd_data_packet(b"post");
        let expected_before = before_reboot.clone();
        let expected_after = after_reboot.clone();

        let target_thread = std::thread::spawn(move || {
            target
                .send_to(&poke_datagram(0x11, 9, key, &hmac_key), host_addr)
                .unwrap();
            let response = recv_datagram(&target).expect("first poke answered");
            let first_key = derive_data_key(key, &open_datagram(response, key, &hmac_key).unwrap());
            let data = create_packet(
                &before_reboot,
                1,
                CHANNEL_DATA,
                5,
                first_key,
                &hmac_key,
                false,
            )
            .unwrap();
            target.send_to(&data, host_addr).unwrap();
            let request = recv_datagram(&target).expect("host request");
            open_datagram(request, first_key, &hmac_key).expect("host used the session key");

            target
                .send_to(&poke_datagram(0x22, 1, key, &hmac_key), host_addr)
                .unwrap();
            let response = recv_datagram(&target).expect("reboot poke answered");
            let rolled = derive_data_key(key, &open_datagram(response, key, &hmac_key).unwrap());
            assert_ne!(rolled, first_key, "rollover must mint a new data key");
            let moved = UdpSocket::bind("127.0.0.1:0").unwrap();
            // An old-session poke must not advance the new session's control
            // sequence past the fresh keepalive from its changed endpoint.
            target
                .send_to(
                    &keepalive_datagram(0x11, 100, host_addr.port(), key, &hmac_key),
                    host_addr,
                )
                .unwrap();
            moved
                .send_to(
                    &keepalive_datagram(0x22, 2, host_addr.port(), key, &hmac_key),
                    host_addr,
                )
                .unwrap();
            let data =
                create_packet(&after_reboot, 1, CHANNEL_DATA, 5, rolled, &hmac_key, false).unwrap();
            moved.send_to(&data, host_addr).unwrap();
        });

        let mut bridged = vec![0u8; expected_before.len() + 1];
        host.read_exact(&mut bridged).unwrap();
        assert_eq!(&bridged[..expected_before.len()], &expected_before[..]);
        host.write_all(&bridged).unwrap();
        host.flush().unwrap();

        let mut post_reboot = vec![0u8; expected_after.len() + 1];
        host.read_exact(&mut post_reboot).unwrap();
        assert_eq!(&post_reboot[..expected_after.len()], &expected_after[..]);
        assert_eq!(
            host.session_generation().load(Ordering::Relaxed),
            1,
            "a rollover tells the KD layer to restart its packet ids"
        );
        target_thread.join().unwrap();
    }

    #[test]
    fn continue_after_a_peer_port_change_keeps_the_session_and_reaches_the_target() {
        let (key, hmac_key) = test_keys();
        let host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        let host_addr = host.local_addr();
        let generation = host.session_generation();
        let mut framing = KdFraming::new(KdTransport::Network(host));
        framing.use_kdnet_packet_ids(Arc::clone(&generation));
        framing
            .transport_mut()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let original = UdpSocket::bind("127.0.0.1:0").unwrap();
        let moved = UdpSocket::bind("127.0.0.1:0").unwrap();
        original
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        moved
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let target_thread = std::thread::spawn(move || {
            original
                .send_to(&poke_datagram(0x11, 1, key, &hmac_key), host_addr)
                .unwrap();
            let response = recv_datagram(&original).expect("initial poke answered");
            let data_key = derive_data_key(key, &open_datagram(response, key, &hmac_key).unwrap());
            original
                .send_to(
                    &create_packet(
                        &kd_data_packet_with_id(0x20, b"paused"),
                        1,
                        CHANNEL_DATA,
                        5,
                        data_key,
                        &hmac_key,
                        false,
                    )
                    .unwrap(),
                    host_addr,
                )
                .unwrap();
            recv_datagram(&original).expect("stop ACKed");
            let probe = recv_datagram(&original).expect("pre-idle request");
            let probe = open_datagram(probe, data_key, &hmac_key).unwrap();
            let probe_id = Header::peek(&probe).unwrap().packet_id;
            original
                .send_to(
                    &create_packet(
                        &framing::control_packet(framing::PACKET_TYPE_KD_ACKNOWLEDGE, probe_id),
                        2,
                        CHANNEL_DATA,
                        5,
                        data_key,
                        &hmac_key,
                        false,
                    )
                    .unwrap(),
                    host_addr,
                )
                .unwrap();
            moved
                .send_to(
                    &keepalive_datagram(0x11, 2, host_addr.port(), key, &hmac_key),
                    host_addr,
                )
                .unwrap();
            ready_tx.send(()).unwrap();

            let request = recv_datagram(&moved).expect("ContinueApi2 reaches the new endpoint");
            // ContinueApi2 goes to the old port before the queued keepalive is
            // read. Reaching the new one as the same datagram means it was
            // resent on the move; a KD retransmit, after the read timeout,
            // would carry a fresh sequence.
            let first_try =
                recv_datagram(&original).expect("ContinueApi2 first tried the old port");
            let resent_on_move = request == first_try;
            assert_eq!(request[5], CHANNEL_DATA, "a port change must not rekey");
            let request = open_datagram(request, data_key, &hmac_key).unwrap();
            let header = Header::peek(&request).unwrap();
            assert_eq!(
                header.packet_id, 0x8000_0002,
                "keep the pre-idle KD packet stream"
            );
            assert_eq!(
                u32::from_le_bytes(
                    request[framing::HEADER_SIZE..framing::HEADER_SIZE + 4]
                        .try_into()
                        .unwrap()
                ),
                api::DBGKD_CONTINUE_API2
            );
            moved
                .send_to(
                    &create_packet(
                        &framing::control_packet(
                            framing::PACKET_TYPE_KD_ACKNOWLEDGE,
                            header.packet_id,
                        ),
                        3,
                        CHANNEL_DATA,
                        5,
                        data_key,
                        &hmac_key,
                        false,
                    )
                    .unwrap(),
                    host_addr,
                )
                .unwrap();
            assert!(resent_on_move, "ContinueApi2 waited for a KD retransmit");
        });

        assert_eq!(framing.recv_data().unwrap().payload, b"paused");
        let mut probe = [0u8; api::MANIPULATE_HEADER_SIZE];
        probe[0..4].copy_from_slice(&api::DBGKD_GET_VERSION.to_le_bytes());
        probe[6..8].copy_from_slice(&1u16.to_le_bytes());
        framing
            .send_data(PACKET_TYPE_KD_STATE_MANIPULATE, &probe)
            .unwrap();
        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let continued = api::continue_api2(&mut framing, 1, api::DBG_CONTINUE, false, 0x400);
        target_thread.join().unwrap();
        continued.expect("the resumed target must ACK ContinueApi2");
        assert_eq!(generation.load(Ordering::Relaxed), 0);
        assert!(
            !framing.take_peer_reset_seen(),
            "a port change is not a target reload"
        );
    }

    #[test]
    fn keepalive_port_changes_require_the_current_session_and_a_fresh_sequence() {
        let (key, hmac_key) = test_keys();
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        host.set_read_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        let host_addr = host.local_addr();
        let original = UdpSocket::bind("127.0.0.1:0").unwrap();
        let moved = UdpSocket::bind("127.0.0.1:0").unwrap();
        original
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        moved
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut breakin = host.try_clone().unwrap();
        let mut scratch = [0u8; 8];
        original
            .send_to(&poke_datagram(0x11, 1, key, &hmac_key), host_addr)
            .unwrap();
        assert!(host.read(&mut scratch).is_err(), "poke yields no KD bytes");
        let response = recv_datagram(&original).expect("initial poke answered");
        let data_key = derive_data_key(key, &open_datagram(response, key, &hmac_key).unwrap());
        let original_addr = original.local_addr().unwrap();
        let moved_addr = moved.local_addr().unwrap();

        // No keepalive yields KD bytes or rekeys; each returns the endpoint
        // the session belongs to afterwards.
        let mut keepalive = |from: &UdpSocket, client_byte: u8, sequence: u64, hmac: &[u8; 32]| {
            from.send_to(
                &keepalive_datagram(client_byte, sequence, host_addr.port(), key, hmac),
                host_addr,
            )
            .unwrap();
            let error = host.read(&mut scratch).unwrap_err();
            assert!(matches!(
                error.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut
            ));
            assert_eq!(*read_lock(&host.state.data_key).unwrap(), Some(data_key));
            assert_eq!(host.session_generation().load(Ordering::Relaxed), 0);
            read_lock(&host.state.peer).unwrap().unwrap()
        };

        // Another target sharing the control key cannot move this session.
        assert_eq!(keepalive(&moved, 0x22, 100, &hmac_key), original_addr);
        // A matching client key is insufficient without authentication.
        assert_eq!(keepalive(&moved, 0x11, 101, &[0x42; 32]), original_addr);
        assert_eq!(keepalive(&moved, 0x11, 3, &hmac_key), moved_addr);
        // Queued and replayed pokes must not restore the old endpoint.
        for sequence in 2..=3 {
            assert_eq!(keepalive(&original, 0x11, sequence, &hmac_key), moved_addr);
        }

        // The foreground's cloned writer must follow the pump's peer update.
        breakin.write_all(&[BREAKIN_BYTE]).unwrap();
        breakin.flush().unwrap();
        let packet = recv_datagram(&moved).expect("break-in reaches the new endpoint");
        assert_eq!(packet[5], CHANNEL_DATA, "no keepalive may rekey the target");
        assert_eq!(
            open_datagram(packet, data_key, &hmac_key).unwrap(),
            [BREAKIN_BYTE]
        );
        original.set_nonblocking(true).unwrap();
        assert!(
            recv_datagram(&original).is_none(),
            "nothing is sent to the old endpoint"
        );
    }

    #[test]
    fn keepalive_pokes_from_a_connected_target_are_not_answered() {
        let (key, hmac_key) = test_keys();
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        host.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let host_addr = host.local_addr();
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        let state_change = kd_data_packet(b"boot");
        let expected = state_change.clone();

        let target_thread = std::thread::spawn(move || {
            target
                .send_to(&poke_datagram(0x11, 1, key, &hmac_key), host_addr)
                .unwrap();
            let response = recv_datagram(&target).expect("first poke answered");
            let accepted = derive_data_key(key, &open_datagram(response, key, &hmac_key).unwrap());

            let mut answered = 0usize;
            for sequence in 2..=5 {
                target
                    .send_to(
                        &keepalive_datagram(0x11, sequence, host_addr.port(), key, &hmac_key),
                        host_addr,
                    )
                    .unwrap();
                if recv_datagram(&target).is_some() {
                    answered += 1;
                }
            }

            target
                .send_to(
                    &create_packet(
                        &state_change,
                        1,
                        CHANNEL_DATA,
                        5,
                        accepted,
                        &hmac_key,
                        false,
                    )
                    .unwrap(),
                    host_addr,
                )
                .unwrap();
            (accepted, answered)
        });

        let mut bridged = vec![0u8; expected.len() + 1];
        host.read_exact(&mut bridged).unwrap();
        assert_eq!(&bridged[..expected.len()], &expected[..]);
        let (accepted, answered) = target_thread.join().unwrap();
        assert_eq!(answered, 0, "keepalive pokes must not be answered");
        assert_eq!(*read_lock(&host.state.data_key).unwrap(), Some(accepted));
        assert_eq!(host.session_generation().load(Ordering::Relaxed), 0);
    }

    /// A target that has lost its data session pokes the control channel
    /// every few seconds. Those datagrams carry no KD payload, so a timeout
    /// that restarts on each one never expires: the request waiting on it
    /// cannot fail, cannot retransmit, and the debugger hangs with no CPU
    /// use and no way out.
    #[test]
    fn control_pokes_do_not_renew_a_read_timeout() {
        let (key, hmac_key) = test_keys();
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        host.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let host_addr = host.local_addr();
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();

        let poking = Arc::new(AtomicBool::new(true));
        let stop_poking = Arc::clone(&poking);
        let poker = std::thread::spawn(move || {
            let mut sequence = 1u64;
            while stop_poking.load(Ordering::Relaxed) {
                let poke = poke_datagram(0x33, sequence, key, &hmac_key);
                let _ = target.send_to(&poke, host_addr);
                sequence += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        // The read runs on its own thread so that a regression fails the test
        // instead of hanging it.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            let outcome = host.read(&mut [0u8; 8]);
            let _ = tx.send((outcome.err().map(|error| error.kind()), started.elapsed()));
        });
        let settled = rx.recv_timeout(Duration::from_secs(5));
        poking.store(false, Ordering::Relaxed);
        poker.join().unwrap();

        let (kind, waited) = settled.expect("a poked read must still reach its timeout");
        assert!(
            kind.is_some_and(|kind| matches!(
                kind,
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            )),
            "a poke carries no KD payload, so the read has nothing to return: {kind:?}"
        );
        assert!(
            waited < Duration::from_secs(2),
            "a poke every 20ms must not extend a 200ms read: waited {waited:?}"
        );
    }

    #[test]
    fn pokes_from_another_host_cannot_take_over_the_session() {
        let (key, hmac_key) = test_keys();
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        host.set_read_timeout(Some(Duration::from_millis(80)))
            .unwrap();
        let host_addr = host.local_addr();
        let owner = UdpSocket::bind("127.0.0.1:0").unwrap();
        owner
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut scratch = [0u8; 8];

        owner
            .send_to(&poke_datagram(0x11, 9, key, &hmac_key), host_addr)
            .unwrap();
        assert!(host.read(&mut scratch).is_err(), "poke yields no KD bytes");
        let response = recv_datagram(&owner).expect("first poke answered");
        let owner_key = derive_data_key(key, &open_datagram(response, key, &hmac_key).unwrap());
        let owner_packet = kd_data_packet(b"owner");
        owner
            .send_to(
                &create_packet(
                    &owner_packet,
                    1,
                    CHANNEL_DATA,
                    5,
                    owner_key,
                    &hmac_key,
                    false,
                )
                .unwrap(),
                host_addr,
            )
            .unwrap();
        let mut bridged = vec![0u8; owner_packet.len() + 1];
        host.read_exact(&mut bridged).unwrap();

        // Only 127.0.0.1 is bound on macOS loopback, so the stranger's pokes
        // enter after the socket layer, where the source address is data.
        let stranger: SocketAddr = "10.0.0.2:50000".parse().unwrap();
        for sequence in 1..=2 {
            let mut poke = poke_datagram(0x22, sequence, key, &hmac_key);
            decrypt_payload(&mut poke, key).unwrap();
            verify_authentication(&poke, &hmac_key).unwrap();
            host.handle_control_packet(&poke, stranger, 5).unwrap();
        }

        assert_ne!(*read_lock(&host.state.peer).unwrap(), Some(stranger));
        assert_eq!(*read_lock(&host.state.data_key).unwrap(), Some(owner_key));
        assert_eq!(host.session_generation().load(Ordering::Relaxed), 0);

        owner
            .send_to(
                &create_packet(
                    &owner_packet,
                    2,
                    CHANNEL_DATA,
                    5,
                    owner_key,
                    &hmac_key,
                    false,
                )
                .unwrap(),
                host_addr,
            )
            .unwrap();
        host.read_exact(&mut bridged).unwrap();
        assert_eq!(&bridged[..owner_packet.len()], &owner_packet[..]);
    }

    #[test]
    fn break_in_written_before_negotiation_is_sent_once_the_session_exists() {
        let (key, hmac_key) = test_keys();
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        host.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let host_addr = host.local_addr();
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        host.write_all(&[BREAKIN_BYTE]).unwrap();
        host.flush().unwrap();

        target
            .send_to(&poke_datagram(0x11, 1, key, &hmac_key), host_addr)
            .unwrap();
        let mut scratch = [0u8; 8];
        assert!(host.read(&mut scratch).is_err(), "poke yields no KD bytes");

        let response = recv_datagram(&target).expect("poke answered");
        let data_key = derive_data_key(key, &open_datagram(response, key, &hmac_key).unwrap());
        let breakin = recv_datagram(&target).expect("deferred break-in sent");
        assert_eq!(breakin[5], CHANNEL_DATA);
        assert_eq!(
            open_datagram(breakin, data_key, &hmac_key).unwrap(),
            [BREAKIN_BYTE]
        );
    }

    #[test]
    fn stale_data_before_negotiation_is_answered_with_a_host_poke() {
        let (key, hmac_key) = test_keys();
        let mut host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        host.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let host_addr = host.local_addr();
        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let stale = create_packet(
            &kd_data_packet(b"old"),
            7,
            CHANNEL_DATA,
            5,
            [0x42; 32],
            &hmac_key,
            false,
        )
        .unwrap();
        target.send_to(&stale, host_addr).unwrap();
        let mut scratch = [0u8; 8];
        assert!(
            host.read(&mut scratch).is_err(),
            "stale data yields no KD bytes"
        );

        let poke = recv_datagram(&target).expect("host poked the target");
        assert_eq!(poke[5], CHANNEL_CONTROL);
        assert_eq!(poke[4], 5, "the poke echoes the target's version");
        let mut poke = poke;
        decrypt_payload(&mut poke, key).unwrap();
        verify_authentication(&poke, &hmac_key).unwrap();
        let metadata = u64::from_be_bytes(poke[HEADER_SIZE..HEADER_SIZE + 8].try_into().unwrap());
        assert_ne!(metadata & HOST_DIRECTION, 0);
        assert_eq!(
            poke.len(),
            HEADER_SIZE + METADATA_SIZE + 8 + AUTH_TAG_SIZE,
            "an empty body pads to one block"
        );
        assert_eq!(metadata & 0x0f, 8);
    }

    #[test]
    fn rolled_over_session_is_adopted_by_the_kd_framing_layer() {
        let (key, hmac_key) = test_keys();
        let host = KdNetStream::bind("127.0.0.1:0", "1.2.3.4").unwrap();
        let host_addr = host.local_addr();
        let generation = host.session_generation();
        let mut framing = KdFraming::new(KdTransport::Network(host));
        framing.use_kdnet_packet_ids(Arc::clone(&generation));
        framing
            .transport_mut()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let before = kd_data_packet_with_id(0x2_f000, b"before");
        let after = kd_data_packet_with_id(0x4, b"after");

        let target_thread = std::thread::spawn(move || {
            let negotiate = |client_byte: u8| -> [u8; 32] {
                target
                    .send_to(&poke_datagram(client_byte, 1, key, &hmac_key), host_addr)
                    .unwrap();
                let response = recv_datagram(&target).expect("poke answered");
                derive_data_key(key, &open_datagram(response, key, &hmac_key).unwrap())
            };

            let first_key = negotiate(0x11);
            target
                .send_to(
                    &create_packet(&before, 1, CHANNEL_DATA, 5, first_key, &hmac_key, false)
                        .unwrap(),
                    host_addr,
                )
                .unwrap();
            recv_datagram(&target).expect("framing ACKs the pre-reboot packet");

            let rolled = negotiate(0x22);
            target
                .send_to(
                    &create_packet(&after, 1, CHANNEL_DATA, 5, rolled, &hmac_key, false).unwrap(),
                    host_addr,
                )
                .unwrap();
            recv_datagram(&target).expect("framing ACKs the post-reboot packet");
        });

        assert_eq!(framing.recv_data().unwrap().payload, b"before");
        assert!(!framing.take_peer_reset_seen());

        let after_reboot = framing.recv_data().unwrap();
        assert_eq!(
            after_reboot.payload, b"after",
            "the restarted target's low packet id must not look like a duplicate"
        );
        assert!(
            framing.take_peer_reset_seen(),
            "a rolled-over session is a target reload"
        );
        assert_eq!(generation.load(Ordering::Relaxed), 1);
        target_thread.join().unwrap();
    }
}
