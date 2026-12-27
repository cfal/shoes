use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use futures::StreamExt;
use http::{Request, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OnceCell, OwnedSemaphorePermit, Semaphore},
};

use super::{
    carrier::{Carrier, ReceiveGuard, Reservation, Timeouts},
    connector::Security,
    stream::{
        Activity, Allocation, Body, Event, Memory, Reader, Stream, Tasks, UploadSignal, pipe,
    },
    wire::{self, Path},
};
use crate::{
    address::NetLocation,
    config::xhttp::{
        MAX_PADDING_BYTES, ResolvedXhttpClientConfig, XhttpMode, XhttpPaddingMethod,
        XhttpRotationBounds, XhttpVersion,
    },
    resources::{Budget, BudgetPermit},
    tcp::carrier_dialer::{CarrierDialer, RouteKey},
};

/// Pause between failed attempts to replace a rotated connection that still works.
const REPLACE_RETRY: Duration = Duration::from_secs(30);
/// The old connection still works, so a slow H1 redial must not hold the upload.
const H1_REDIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// The connection that a proxied session used last.
type Session = Arc<parking_lot::Mutex<std::sync::Weak<Slot>>>;

struct Slot {
    key: RouteKey,
    _dialer: Arc<dyn CarrierDialer>,
    carrier: OnceCell<Arc<Carrier>>,
    requests: Arc<Semaphore>,
    limit: usize,
    sessions_left: AtomicU32,
    /// Stays in the pool while a session still uses this rotated connection.
    replacement: parking_lot::Mutex<Option<Arc<Slot>>>,
    last_used: parking_lot::Mutex<tokio::time::Instant>,
}

impl Slot {
    fn active(&self) -> usize {
        self.limit - self.requests.available_permits()
    }

    fn charge_session(&self) {
        if self.sessions_left.load(Ordering::Relaxed) != u32::MAX {
            self.sessions_left.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn rotated(&self) -> bool {
        self.sessions_left.load(Ordering::Relaxed) == 0
            || self.carrier.get().is_some_and(|carrier| carrier.rotated())
    }

    fn retain(self: &Arc<Self>, idle: Duration) -> bool {
        !self.rotated()
            && (self.active() != 0
                || self.carrier.get().is_some_and(|carrier| !carrier.closed())
                    && (self.last_used.lock().elapsed() < idle || Arc::strong_count(self) > 1))
    }
}

struct SlotPermit {
    _permit: OwnedSemaphorePermit,
    slot: Option<Arc<Slot>>,
}

impl Drop for SlotPermit {
    fn drop(&mut self) {
        if let Some(slot) = &self.slot {
            *slot.last_used.lock() = tokio::time::Instant::now();
        }
    }
}

struct Lease {
    carrier: Arc<Carrier>,
    reservation: Option<Reservation>,
    download_permit: Option<OwnedSemaphorePermit>,
    slot_permit: Arc<SlotPermit>,
    session: Session,
}

#[derive(Default)]
struct PacketWindow {
    next: u64,
    completed: std::collections::BTreeSet<u64>,
}

impl PacketWindow {
    fn acknowledge<L>(&mut self, (lane, sequence): (L, u64)) -> L {
        self.completed.insert(sequence);
        while self.completed.remove(&self.next) {
            self.next += 1;
        }
        lane
    }
}

impl Lease {
    async fn prepare_packet(
        self,
        client: &Arc<Client>,
        dialer: &Arc<dyn CarrierDialer>,
        tasks: &Tasks,
    ) -> io::Result<Self> {
        let mut lane = self;
        if client.version == XhttpVersion::H1 {
            if lane.carrier.closed() {
                lane.carrier = client.dial(dialer).await?;
            } else if lane.carrier.rotated() && !lane.carrier.kept() {
                match tokio::time::timeout(H1_REDIAL_TIMEOUT, client.dial(dialer)).await {
                    Ok(Ok(carrier)) => lane.carrier = carrier,
                    _ => lane.carrier.keep_for(REPLACE_RETRY),
                }
            }
            return Ok(lane);
        }
        if lane.reservation.is_some() && !lane.carrier.closed() {
            return Ok(lane);
        }
        let rotated = lane.carrier.rotated() && !lane.carrier.closed();
        if rotated
            && let Some(slot) = &lane.slot_permit.slot
            && let Some(replacement) = client.leave_rotated(slot, dialer, &lane.session, tasks)
        {
            return Ok(replacement);
        }
        if let Ok(Some(reservation)) = lane.carrier.try_reserve() {
            lane.reservation = Some(reservation);
            return Ok(lane);
        }
        if rotated {
            // The connection works but has no stream left, so whichever comes first serves.
            tokio::select! {
                Ok(reservation) = lane.carrier.reserve() => {
                    lane.reservation = Some(reservation);
                    return Ok(lane);
                }
                replacement = client.replacement(dialer, &lane.session) => {
                    if let Some(replacement) = replacement {
                        return Ok(replacement);
                    }
                }
            }
            if !lane.carrier.closed() {
                return Ok(lane);
            }
        }
        let gate = client.route_gate(dialer.route_key());
        let _allocation = gate.lock().await;
        if lane.carrier.closed() {
            let session = lane.session.clone();
            drop(lane);
            client.lease(dialer, false, session).await
        } else if let Ok(replacement) = client.lease(dialer, false, lane.session.clone()).await {
            // No request has been sent; another session may own this carrier's credit.
            Ok(replacement)
        } else {
            Ok(lane)
        }
    }

    async fn request(
        &mut self,
        client: &Client,
        mut request: Request<Body>,
        memory: Memory,
        tasks: &Tasks,
        packet: bool,
    ) -> io::Result<http::Response<Reader>> {
        let reservation = match self.reservation.take() {
            Some(reservation) => reservation,
            None => {
                tokio::time::timeout(
                    Duration::from_secs(client.config.limits.setup_timeout_secs),
                    self.carrier.reserve(),
                )
                .await??
            }
        };
        if self.slot_permit.slot.as_ref().is_some_and(|slot| {
            slot.active() > self.carrier.capacity(client.config.limits.request_limit())
        }) {
            return Err(crate::resources::exhausted());
        }
        let timeouts = if packet {
            Timeouts::packet(
                client.header_timeout(),
                Duration::from_secs(client.config.limits.packet_timeout_secs),
            )
        } else {
            Timeouts::headers(client.header_timeout())
        };
        if let Some(download) = self.download_permit.take() {
            request
                .extensions_mut()
                .insert(ReceiveGuard::new((download, self.slot_permit.clone())));
        }
        self.carrier
            .request_reserved(request, memory, tasks, timeouts, reservation)
            .await
    }
}

pub struct Client {
    config: ResolvedXhttpClientConfig,
    rotation: XhttpRotationBounds,
    endpoint: NetLocation,
    authority: String,
    path: Path,
    version: XhttpVersion,
    mode: XhttpMode,
    security: Security,
    masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
    memory: Arc<Budget>,
    admission: Arc<Budget>,
    tasks: Tasks,
    reaper_started: std::sync::Once,
    slots: parking_lot::Mutex<Vec<Arc<Slot>>>,
    h1_slots: Arc<Semaphore>,
    allocation: parking_lot::Mutex<
        std::collections::HashMap<RouteKey, std::sync::Weak<tokio::sync::Mutex<()>>>,
    >,
    pending: Arc<Budget>,
    requests: Arc<Budget>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpClient")
            .field("version", &self.version)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl Client {
    pub fn new(
        config: ResolvedXhttpClientConfig,
        endpoint: NetLocation,
        authority: String,
        version: XhttpVersion,
        mode: XhttpMode,
        security: Security,
    ) -> io::Result<Self> {
        let path = Path::client(&config)?;
        let rotation = config.pool.rotation_bounds()?;
        Ok(Self {
            memory: Arc::new(Budget::new(config.limits.max_buffered_bytes)),
            admission: Arc::new(Budget::new(config.limits.max_sessions)),
            pending: Arc::new(Budget::new(config.limits.max_pending_sessions)),
            requests: Arc::new(Budget::new(config.limits.max_requests)),
            allocation: parking_lot::Mutex::new(std::collections::HashMap::new()),
            tasks: Tasks::new(),
            reaper_started: std::sync::Once::new(),
            h1_slots: Arc::new(Semaphore::new(config.pool.max_h1_connections)),
            config,
            rotation,
            endpoint,
            authority,
            path,
            version,
            mode,
            security,
            masks: Vec::new(),
            slots: parking_lot::Mutex::new(Vec::new()),
        })
    }

    pub fn start_reaper(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.tasks.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(client) = weak.upgrade() else {
                    break;
                };
                let idle = Duration::from_secs(client.config.pool.idle_timeout_secs);
                client.slots.lock().retain(|slot| slot.retain(idle));
                log::debug!(
                    "XHTTP client resources: posts={:?} bytes={:?}",
                    client.requests.snapshot(),
                    client.memory.snapshot()
                );
            }
        });
    }

    pub(super) fn with_masks(mut self, masks: Vec<Arc<crate::sudoku_mask::Prepared>>) -> Self {
        self.masks = masks;
        self
    }

    async fn dial(&self, dialer: &Arc<dyn CarrierDialer>) -> io::Result<Arc<Carrier>> {
        // Header limits count decoded bytes. The shortest base62 HPACK code is five bits.
        let padding_limit = if self.config.x_padding_obfs_mode
            && self.config.x_padding_method == XhttpPaddingMethod::Tokenish
        {
            (MAX_PADDING_BYTES as usize * 8).div_ceil(5)
        } else {
            MAX_PADDING_BYTES as usize
        };
        let header_limit = 8192 + padding_limit;
        let carrier = tokio::time::timeout(
            Duration::from_secs(self.config.limits.setup_timeout_secs),
            async {
                if self.version == XhttpVersion::H3 {
                    Carrier::quic(dialer.open_quic().await?, header_limit, self.rotation).await
                } else {
                    let mut stream = dialer.open_stream().await?;
                    for config in &self.masks {
                        stream = Box::new(crate::sudoku_mask::SudokuStream::new(
                            stream,
                            config.clone(),
                            crate::sudoku_mask::Role::Client,
                        ));
                    }
                    let stream = self
                        .security
                        .wrap(stream, &self.endpoint, self.version)
                        .await?;
                    Carrier::tcp_with_windows(
                        stream,
                        self.version,
                        header_limit,
                        self.config.limits.h2_client_windows(),
                        self.rotation,
                    )
                    .await
                }
            },
        )
        .await??;
        log::debug!(
            "XHTTP selected route {:?}: carrier {}",
            dialer.route_key(),
            carrier.identity()
        );
        Ok(carrier)
    }

    /// Picks an established connection that is not rotated, first the one the session used last.
    fn established(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        receive_admission: bool,
        session: &Session,
    ) -> Option<Lease> {
        let mut slots = self.slots.lock();
        let idle = Duration::from_secs(self.config.pool.idle_timeout_secs);
        slots.retain(|slot| slot.retain(idle));
        let hint = session
            .lock()
            .upgrade()
            .filter(|slot| slot.key == *dialer.route_key());
        let mut candidates = hint.iter().cloned().collect::<Vec<_>>();
        candidates.extend(
            slots
                .iter()
                .filter(|slot| slot.key == *dialer.route_key())
                .filter(|slot| !hint.as_ref().is_some_and(|hint| Arc::ptr_eq(hint, *slot)))
                .cloned(),
        );
        for slot in candidates {
            let hinted = hint.as_ref().is_some_and(|hint| Arc::ptr_eq(hint, &slot));
            if slot.carrier.get().is_some_and(|carrier| carrier.rotated())
                || !hinted && slot.sessions_left.load(Ordering::Relaxed) == 0
            {
                continue;
            }
            let Some(lane) = self.place_on(&slot, receive_admission, session) else {
                continue;
            };
            if !hinted {
                slot.charge_session();
            }
            *session.lock() = Arc::downgrade(&slot);
            return Some(lane);
        }
        None
    }

    fn place_on(
        &self,
        slot: &Arc<Slot>,
        receive_admission: bool,
        session: &Session,
    ) -> Option<Lease> {
        let carrier = slot.carrier.get()?;
        if slot.active() >= carrier.capacity(self.config.limits.request_limit()) {
            return None;
        }
        let reservation = carrier.try_reserve().ok()??;
        let download_permit = if receive_admission {
            carrier.admit_download().ok()?
        } else {
            None
        };
        Some(Lease {
            carrier: carrier.clone(),
            reservation: Some(reservation),
            download_permit,
            slot_permit: Arc::new(SlotPermit {
                _permit: slot.requests.clone().try_acquire_owned().ok()?,
                slot: Some(slot.clone()),
            }),
            session: session.clone(),
        })
    }

    async fn lease(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        receive_admission: bool,
        session: Session,
    ) -> io::Result<Lease> {
        if let Some(lane) = self.established(dialer, receive_admission, &session) {
            return Ok(lane);
        }
        self.dial_new(dialer, receive_admission, Some(session))
            .await
    }

    async fn dial_new(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        receive_admission: bool,
        session: Option<Session>,
    ) -> io::Result<Lease> {
        let (slot, permit) = {
            let mut slots = self.slots.lock();
            let idle = Duration::from_secs(self.config.pool.idle_timeout_secs);
            slots.retain(|slot| slot.retain(idle));
            if slots.len() >= self.config.pool.max_connections
                && let Some(oldest) = slots
                    .iter()
                    .enumerate()
                    .filter(|(_, slot)| slot.active() == 0)
                    .min_by_key(|(_, slot)| *slot.last_used.lock())
                    .map(|(index, _)| index)
            {
                slots.remove(oldest);
            }
            if slots.len() >= self.config.pool.max_connections {
                return Err(crate::resources::exhausted());
            }
            let limit = self.config.limits.max_requests_per_connection;
            let sessions_left = if self.rotation.sessions.0 == 0 {
                u32::MAX
            } else {
                wire::sample_exclusive(self.rotation.sessions)
            };
            let slot = Arc::new(Slot {
                key: dialer.route_key().clone(),
                _dialer: dialer.clone(),
                carrier: OnceCell::new(),
                requests: Arc::new(Semaphore::new(limit)),
                limit,
                sessions_left: AtomicU32::new(sessions_left),
                replacement: parking_lot::Mutex::new(None),
                last_used: parking_lot::Mutex::new(tokio::time::Instant::now()),
            });
            let permit = Arc::new(SlotPermit {
                _permit: slot
                    .requests
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| crate::resources::exhausted())?,
                slot: Some(slot.clone()),
            });
            if session.is_some() {
                slot.charge_session();
            }
            if !slot.rotated() {
                slots.push(slot.clone());
            }
            (slot, permit)
        };
        let initialized = async {
            let carrier = self.dial(&slot._dialer).await?;
            if carrier.capacity(self.config.limits.request_limit()) == 0 {
                return Err(crate::resources::exhausted());
            }
            let reservation = match session {
                Some(_) => Some(
                    carrier
                        .try_reserve()?
                        .ok_or_else(crate::resources::exhausted)?,
                ),
                None => None,
            };
            let download_permit = if receive_admission {
                carrier.admit_download()?
            } else {
                None
            };
            // Publish only after the initializer owns its stream credit.
            assert!(slot.carrier.set(carrier.clone()).is_ok());
            if let Some(session) = &session {
                *session.lock() = Arc::downgrade(&slot);
            }
            Ok(Lease {
                carrier,
                reservation,
                download_permit,
                slot_permit: permit,
                session: session.unwrap_or_default(),
            })
        }
        .await;
        if initialized.is_err() {
            self.slots.lock().retain(|entry| !Arc::ptr_eq(entry, &slot));
        }
        initialized
    }

    /// Moves a session from a rotated connection to another established one. If there is none,
    /// starts dialing a replacement, and the session keeps using its connection meanwhile.
    fn leave_rotated(
        self: &Arc<Self>,
        rotated: &Arc<Slot>,
        dialer: &Arc<dyn CarrierDialer>,
        session: &Session,
        tasks: &Tasks,
    ) -> Option<Lease> {
        // Taken before looking for a connection, so that no dial can finish in between.
        let gate = self.route_gate(dialer.route_key()).try_lock_owned();
        if let Some(lane) = self.established(dialer, false, session) {
            return Some(lane);
        }
        if let Ok(gate) = gate
            && rotated.carrier.get().is_some_and(|carrier| !carrier.kept())
        {
            let (client, rotated, dialer) = (self.clone(), rotated.clone(), dialer.clone());
            // Ends with the session. Another one starts a new dial if it still needs it.
            tasks.spawn(async move {
                let _gate = gate;
                match client.dial_new(&dialer, false, None).await {
                    Ok(lane) => *rotated.replacement.lock() = lane.slot_permit.slot.clone(),
                    Err(_) => {
                        if let Some(carrier) = rotated.carrier.get() {
                            carrier.keep_for(REPLACE_RETRY);
                        }
                    }
                }
            });
        }
        None
    }

    /// Waits for the dial that `leave_rotated` started, if there is one.
    async fn replacement(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        session: &Session,
    ) -> Option<Lease> {
        let gate = self.route_gate(dialer.route_key());
        let _allocation = gate.lock().await;
        self.established(dialer, false, session)
    }

    fn route_gate(&self, key: &RouteKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut gates = self.allocation.lock();
        gates.retain(|_, gate| gate.strong_count() != 0);
        let entry = gates.entry(key.clone()).or_default();
        let gate = entry
            .upgrade()
            .unwrap_or_else(|| Arc::new(tokio::sync::Mutex::new(())));
        *entry = Arc::downgrade(&gate);
        gate
    }

    pub async fn open(self: &Arc<Self>, dialer: Arc<dyn CarrierDialer>) -> io::Result<Stream> {
        log::debug!("XHTTP opening {:?} over {:?}", self.mode, self.version);
        self.reaper_started.call_once(|| self.start_reaper());
        let admission = self
            .admission
            .acquire(1)
            .ok_or_else(crate::resources::exhausted)?;
        let pending = self
            .pending
            .acquire(1)
            .ok_or_else(crate::resources::exhausted)?;
        let lanes = tokio::time::timeout(
            Duration::from_secs(self.config.limits.setup_timeout_secs),
            async {
                // Serialize same-route batches without blocking healthy routes on another route's dial.
                let gate = if self.version != XhttpVersion::H1 {
                    Some(self.route_gate(dialer.route_key()))
                } else {
                    None
                };
                let _allocation = match gate {
                    Some(gate) => Some(gate.lock_owned().await),
                    None => None,
                };
                let count = if self.mode == XhttpMode::StreamOne {
                    1
                } else {
                    2
                };
                let session = Session::default();
                let mut lanes = if self.version == XhttpVersion::H1 {
                    let mut permit = self
                        .h1_slots
                        .clone()
                        .try_acquire_many_owned(count)
                        .map_err(|_| crate::resources::exhausted())?;
                    futures::future::try_join_all((0..count).map(|_| {
                        let permit = Arc::new(SlotPermit {
                            _permit: permit.split(1).unwrap(),
                            slot: None,
                        });
                        let dialer = &dialer;
                        let session = session.clone();
                        async move {
                            Ok::<_, io::Error>(Lease {
                                carrier: self.dial(dialer).await?,
                                reservation: None,
                                download_permit: None,
                                slot_permit: permit,
                                session,
                            })
                        }
                    }))
                    .await?
                } else {
                    let mut lanes = Vec::new();
                    for index in 0..count {
                        lanes.push(
                            self.lease(
                                &dialer,
                                index == 0 && self.config.pool.h2_receive_admission,
                                session.clone(),
                            )
                            .await?,
                        );
                    }
                    lanes
                };
                let download = lanes.remove(0);
                let mut upload = lanes.pop();
                if self.mode == XhttpMode::PacketUp {
                    // Unsent QUIC stream IDs become visible when later requests open higher IDs.
                    // Release the admission probe until a POST actually has data to send.
                    upload.as_mut().unwrap().reservation.take();
                }
                Ok::<_, io::Error>((download, upload))
            },
        )
        .await??;
        drop(pending);
        let memory = Memory::new(self.memory.clone(), self.config.limits.session_byte_limit());
        let tasks = Arc::new(Tasks::new());
        let (mut write, upload_reader) = pipe(memory.clone());
        write.drain_before_shutdown = self.mode == XhttpMode::PacketUp;
        let (mut download_writer, mut read) = pipe(memory.clone());
        let download_activity = Arc::new(Activity::new());
        read.activity = Some(download_activity.clone());
        let client = self.clone();
        // The stream owns cancellation; workers must not retain the task owner.
        tasks.spawn(async move {
            let _admission = admission;
            let result = client
                .run_session(
                    lanes,
                    dialer,
                    upload_reader,
                    &mut download_writer,
                    memory,
                    download_activity,
                )
                .await;
            if let Err(error) = result {
                log::debug!("XHTTP session failed: {error}");
                download_writer.fail_now(error);
            }
        });
        Ok(Stream {
            peer: None,
            read,
            write,
            _tasks: tasks,
        })
    }

    async fn run_session(
        self: &Arc<Self>,
        lanes: (Lease, Option<Lease>),
        dialer: Arc<dyn CarrierDialer>,
        upload_reader: Reader,
        download_writer: &mut super::stream::Writer,
        memory: Memory,
        download_activity: Arc<Activity>,
    ) -> io::Result<()> {
        let (mut download, upload) = lanes;
        let upload_depends_on_download = self.mode != XhttpMode::StreamUp
            || upload
                .as_ref()
                .is_some_and(|upload| Arc::ptr_eq(&upload.carrier, &download.carrier));
        let local = Tasks::new();
        let session = if self.mode == XhttpMode::StreamOne {
            String::new()
        } else {
            wire::session_id(&self.config)?
        };
        let (errors, mut error_receiver) = tokio::sync::mpsc::channel(1);
        let upload_finished = tokio_util::sync::CancellationToken::new();
        let finished = upload_finished.clone();
        let body = if self.mode == XhttpMode::StreamOne {
            Body::stream(upload_reader)
        } else {
            let client = self.clone();
            let session = session.clone();
            let memory = memory.clone();
            local.spawn(async move {
                if let Err(error) = client
                    .upload(upload.unwrap(), dialer, upload_reader, &session, memory)
                    .await
                {
                    let _ = errors.send(error).await;
                } else {
                    finished.cancel();
                }
            });
            Body::Empty
        };
        // Packet-up has no upload FIN on the wire. Bound its idle download-only tail.
        let linger = async {
            if self.mode != XhttpMode::PacketUp {
                std::future::pending::<()>().await;
            }
            upload_finished.cancelled().await;
            download_activity
                .idle(
                    tokio::time::Instant::now(),
                    Duration::from_secs(self.config.download_idle_timeout_secs),
                    std::future::pending::<()>(),
                )
                .await
        };
        tokio::pin!(linger);
        let request = self.request(&session, None, self.mode == XhttpMode::StreamOne, body)?;
        let response = tokio::select! {
            Some(error) = error_receiver.recv() => return Err(error),
            _ = local.cancel.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
            result = &mut linger => return result,
            result = download.request(self, request, memory, &local, false) => result?,
        };
        if response.status() != StatusCode::OK {
            return Err(io::Error::other(format!(
                "XHTTP download status {}",
                response.status()
            )));
        }
        let mut body = response.into_body();
        body.activity = Some(download_activity.clone());
        tokio::select! {
            biased;
            result = async {
                body.forward_to(download_writer).await?;
                download_writer.shutdown().await
            } => result?,
            error = download.carrier.failed() => return Err(error),
            Some(error) = error_receiver.recv() => return Err(error),
            _ = local.cancel.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
            result = &mut linger => return result,
        }
        let download = upload_depends_on_download.then_some(download);
        tokio::select! {
            biased;
            error = async { download.as_ref().unwrap().carrier.failed().await }, if download.is_some() => Err(error),
            Some(error) = error_receiver.recv() => Err(error),
            _ = local.cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            _ = local.wait() => Ok(()),
        }
    }

    async fn upload(
        self: &Arc<Self>,
        lane: Lease,
        dialer: Arc<dyn CarrierDialer>,
        reader: Reader,
        session: &str,
        memory: Memory,
    ) -> io::Result<()> {
        let tasks = Tasks::new();
        if self.mode == XhttpMode::PacketUp {
            return self
                .packets(lane, dialer, reader, session, memory, &tasks)
                .await;
        }
        let request = self.request(session, None, true, Body::stream(reader))?;
        let mut upload = lane;
        let response = upload.request(self, request, memory, &tasks, false).await?;
        if response.status() != StatusCode::OK {
            return Err(io::Error::other(format!(
                "XHTTP upload status {}",
                response.status()
            )));
        }
        let mut body = response.into_body();
        let mut buffer = [0; 4096];
        while body.read(&mut buffer).await? != 0 {}
        tokio::select! {
            biased;
            _ = tasks.cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            _ = tasks.wait() => Ok(()),
        }
    }

    fn header_timeout(&self) -> Duration {
        Duration::from_secs(self.config.limits.response_header_timeout_secs)
    }

    fn request(
        &self,
        session: &str,
        sequence: Option<u64>,
        upload: bool,
        body: Body,
    ) -> io::Result<Request<Body>> {
        let mut request = wire::request(
            &self.config,
            &self.path,
            &self.authority,
            self.version == XhttpVersion::H3 || !matches!(self.security, Security::Plain),
            session,
            sequence,
            upload,
        )?
        .map(|_| body);
        if self.version == XhttpVersion::H1 && sequence.is_none() {
            request
                .headers_mut()
                .insert("connection", http::HeaderValue::from_static("close"));
        }
        Ok(request)
    }

    async fn packets(
        self: &Arc<Self>,
        lane: Lease,
        dialer: Arc<dyn CarrierDialer>,
        reader: Reader,
        session: &str,
        memory: Memory,
        tasks: &Tasks,
    ) -> io::Result<()> {
        let max_packet_bytes = wire::sample(self.config.packet_bounds()?) as usize;
        // With a shared byte cap, staging can consume space needed by a download before its ACK.
        let h1_lookahead =
            self.version == XhttpVersion::H1 && self.config.limits.session_byte_limit().is_none();
        let concurrency = if self.version == XhttpVersion::H1 {
            1
        } else {
            // The download leg retains one request slot for the logical session.
            self.config
                .limits
                .session_request_limit()
                .map_or(usize::MAX, |limit| limit - 1)
        };
        let session_usage = lane.session.clone();
        let mut uploader = Uploader::new(
            lane,
            reader,
            max_packet_bytes,
            concurrency,
            self.config.packet_pipeline_depth as u64,
            h1_lookahead,
            self.config.limits.session_byte_limit(),
        );
        uploader.session = session_usage;
        while let Some(mut packet) = uploader.next_packet().await? {
            let (post, uploaded) = uploader
                .prepare_post(self, &dialer, session, &mut packet, tasks)
                .await?;
            uploader
                .inflight
                .push(post.send(self, &dialer, &memory, tasks));
            uploader.wait_written(uploaded).await?;
        }
        Ok(())
    }

    async fn packet_lane(
        self: &Arc<Self>,
        dialer: &Arc<dyn CarrierDialer>,
        session: Session,
        tasks: &Tasks,
    ) -> io::Result<Lease> {
        let last = session.lock().upgrade();
        if let Some(slot) = last
            && let Some(carrier) = slot.carrier.get()
            && carrier.rotated()
            && !carrier.closed()
        {
            let own = || {
                let _slots = self.slots.lock();
                self.place_on(&slot, false, &session)
            };
            if let Some(lane) = self
                .leave_rotated(&slot, dialer, &session, tasks)
                .or_else(own)
            {
                return Ok(lane);
            }
            // The caller also waits for a place on the connection that it has.
            return self
                .replacement(dialer, &session)
                .await
                .ok_or_else(crate::resources::exhausted);
        }
        let gate = self.route_gate(dialer.route_key());
        let _allocation = gate.lock().await;
        self.lease(dialer, false, session).await
    }
}

struct Packet {
    chunks: Vec<Allocation>,
    size: usize,
}

type Completion<L> = io::Result<(L, u64)>;

struct Uploader<L, F> {
    reader: Reader,
    max_packet_bytes: usize,
    concurrency: usize,
    depth: u64,
    h1_lookahead: bool,
    window: PacketWindow,
    unacknowledged: Arc<Budget>,
    inflight: futures::stream::FuturesUnordered<F>,
    idle_lane: Option<L>,
    session: Session,
    pending: Option<Event>,
    sequence: u64,
    next_post_at: tokio::time::Instant,
}

impl<L, F: Future<Output = Completion<L>>> Uploader<L, F> {
    fn new(
        lane: L,
        reader: Reader,
        max_packet_bytes: usize,
        concurrency: usize,
        depth: u64,
        h1_lookahead: bool,
        byte_limit: Option<usize>,
    ) -> Self {
        Self {
            reader,
            max_packet_bytes,
            concurrency,
            depth,
            h1_lookahead,
            window: PacketWindow::default(),
            unacknowledged: Arc::new(Budget::new(byte_limit)),
            inflight: Default::default(),
            idle_lane: Some(lane),
            session: Session::default(),
            pending: None,
            sequence: 0,
            next_post_at: tokio::time::Instant::now(),
        }
    }

    fn complete(&mut self, result: Completion<L>) -> io::Result<()> {
        self.idle_lane
            .get_or_insert(self.window.acknowledge(result?));
        Ok(())
    }

    async fn wait_one(&mut self) -> io::Result<()> {
        let result = self.inflight.next().await.unwrap();
        self.complete(result)
    }

    async fn drain(&mut self) -> io::Result<()> {
        while let Some(result) = self.inflight.next().await {
            self.complete(result)?;
        }
        Ok(())
    }

    fn full(&self) -> bool {
        !self.h1_lookahead
            && (self.inflight.len() >= self.concurrency
                || self.sequence - self.window.next >= self.depth)
    }

    async fn next_packet(&mut self) -> io::Result<Option<Packet>> {
        loop {
            while self.full() {
                self.wait_one().await?;
            }
            let event = if let Some(event) = self.pending.take() {
                Some(event)
            } else {
                tokio::select! {
                    event = self.reader.receiver.recv() => event,
                    done = self.inflight.next(), if !self.inflight.is_empty() => {
                        self.complete(done.unwrap())?;
                        continue;
                    }
                }
            };
            match event.ok_or(io::ErrorKind::BrokenPipe)? {
                Event::Allocated(data) => return self.collect_packet(data).await.map(Some),
                Event::Flush(ack) => {
                    let _ = ack.send(());
                }
                Event::Drain(ack) => {
                    self.drain().await?;
                    let _ = ack.send(());
                }
                Event::Finish => {
                    while let Some(result) = self.inflight.next().await {
                        result?;
                    }
                    return Ok(None);
                }
                Event::Error(error) => return Err(error),
                Event::Data(_) => unreachable!("the public upload writer emits owned allocations"),
            }
        }
    }

    async fn collect_packet(&mut self, data: Allocation) -> io::Result<Packet> {
        let mut chunks = Vec::new();
        let mut size = 0;
        let mut event = Some(Event::Allocated(data));
        while let Some(item) = event {
            match item {
                Event::Allocated(mut data) => {
                    let room = self.max_packet_bytes - size;
                    let part = if data.len() > room {
                        let prefix = data.split_to(room);
                        self.pending = Some(Event::Allocated(data));
                        prefix
                    } else {
                        data
                    };
                    size += part.len();
                    part.retain(&mut chunks);
                }
                Event::Flush(ack) => {
                    let _ = ack.send(());
                }
                barrier => {
                    self.pending = Some(barrier);
                    break;
                }
            }
            if size == self.max_packet_bytes {
                break;
            }

            event = self.more_data().await?;
        }
        Ok(Packet { chunks, size })
    }

    async fn more_data(&mut self) -> io::Result<Option<Event>> {
        if let Ok(event) = self.reader.receiver.try_recv() {
            return Ok(Some(event));
        }
        if tokio::time::Instant::now() >= self.next_post_at
            && (!self.h1_lookahead || self.inflight.is_empty())
        {
            return Ok(None);
        }
        loop {
            tokio::select! {
                biased;
                done = self.inflight.next(), if !self.inflight.is_empty() => {
                    self.complete(done.unwrap())?;
                    if tokio::time::Instant::now() >= self.next_post_at {
                        return Ok(None);
                    }
                }
                _ = tokio::time::sleep_until(self.next_post_at),
                    if !self.h1_lookahead || self.inflight.is_empty() => return Ok(None),
                event = self.reader.receiver.recv() => return Ok(event),
            }
        }
    }

    async fn progress<T>(&mut self, future: impl Future<Output = T>) -> io::Result<T> {
        tokio::pin!(future);
        loop {
            tokio::select! {
                result = &mut future => return Ok(result),
                done = self.inflight.next(), if !self.inflight.is_empty() => self.complete(done.unwrap())?,
            }
        }
    }

    async fn permits(
        &mut self,
        requests: &Arc<Budget>,
        size: usize,
    ) -> io::Result<(BudgetPermit, BudgetPermit)> {
        let request = loop {
            let released = requests.released();
            tokio::pin!(released);
            released.as_mut().enable();
            if let Some(permit) = requests.acquire(1) {
                break permit;
            }
            self.progress(released).await?;
        };
        // Logical credits bound peer-side backlog without retaining sent allocations.
        loop {
            if let Some(bytes) = self.unacknowledged.acquire(size) {
                return Ok((request, bytes));
            }
            self.wait_one().await?;
        }
    }
}

impl<F: Future<Output = Completion<Lease>>> Uploader<Lease, F> {
    async fn lane(
        &mut self,
        client: &Arc<Client>,
        dialer: &Arc<dyn CarrierDialer>,
        tasks: &Tasks,
    ) -> io::Result<Lease> {
        if let Some(lane) = self.idle_lane.take() {
            return Ok(lane);
        }
        let result = tokio::select! {
            result = client.packet_lane(dialer, self.session.clone(), tasks) => match result {
                Ok(lane) => return Ok(lane),
                Err(_) => self.inflight.next().await.unwrap(),
            },
            done = self.inflight.next(), if !self.inflight.is_empty() => done.unwrap(),
        };
        Ok(self.window.acknowledge(result?))
    }

    async fn prepare_post(
        &mut self,
        client: &Arc<Client>,
        dialer: &Arc<dyn CarrierDialer>,
        session: &str,
        packet: &mut Packet,
        tasks: &Tasks,
    ) -> io::Result<(Post, tokio::sync::oneshot::Receiver<()>)> {
        // H1 stages one bounded successor while its existing lane awaits the ACK.
        if client.version == XhttpVersion::H1 {
            self.drain().await?;
        }
        self.progress(tokio::time::sleep_until(self.next_post_at))
            .await?;
        let (request_permit, byte_permit) = self.permits(&client.requests, packet.size).await?;
        let lane = self.lane(client, dialer, tasks).await?;
        let sequence = self.sequence;
        let mut request = packet.request(client, session, sequence)?;
        let (written, uploaded) = UploadSignal::channel();
        request.extensions_mut().insert(written);
        self.next_post_at = tokio::time::Instant::now()
            + Duration::from_millis(wire::sample(
                client
                    .config
                    .sc_min_posts_interval_ms
                    .bounds((30, 30), false)?,
            ) as u64);
        let post = Post {
            lane,
            request,
            sequence,
            _permits: (request_permit, byte_permit),
        };
        Ok((post, uploaded))
    }

    async fn wait_written(
        &mut self,
        uploaded: tokio::sync::oneshot::Receiver<()>,
    ) -> io::Result<()> {
        self.progress(uploaded)
            .await?
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("XHTTP sequence exhausted"))?;
        Ok(())
    }
}

struct Post {
    lane: Lease,
    request: Request<Body>,
    sequence: u64,
    _permits: (BudgetPermit, BudgetPermit),
}

impl Post {
    async fn send(
        self,
        client: &Arc<Client>,
        dialer: &Arc<dyn CarrierDialer>,
        memory: &Memory,
        tasks: &Tasks,
    ) -> Completion<Lease> {
        let mut lane = self.lane.prepare_packet(client, dialer, tasks).await?;
        let response = lane
            .request(client, self.request, memory.clone(), tasks, true)
            .await?;
        let mut body = response.into_body();
        if body.read(&mut [0; 1]).await? != 0 {
            return Err(io::Error::other("nonempty XHTTP packet acknowledgement"));
        }
        Ok((lane, self.sequence))
    }
}

impl Packet {
    fn request(
        &mut self,
        client: &Client,
        session: &str,
        sequence: u64,
    ) -> io::Result<Request<Body>> {
        let size = self.size;
        Ok(if client.config.inline_uplink_data() {
            let mut joined;
            let payload = if let [only] = self.chunks.as_slice() {
                only.as_ref()
            } else {
                joined = Vec::with_capacity(size);
                for chunk in &self.chunks {
                    joined.extend_from_slice(chunk.as_ref());
                }
                &joined
            };
            let mut request = client.request(session, Some(sequence), true, Body::Empty)?;
            wire::inline_payload(&client.config, request.headers_mut(), payload)?;
            request
        } else {
            let chunks = std::mem::take(&mut self.chunks)
                .into_iter()
                .map(|chunk| chunk.into_bytes())
                .collect();
            let mut request =
                client.request(session, Some(sequence), true, Body::Chunks(chunks))?;
            request
                .headers_mut()
                .insert(http::header::CONTENT_LENGTH, size.into());
            request
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;
    use serde_json::json;
    use shoes_test_support::HANG_LIMIT;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn uploader_case(case: impl Future<Output = ()>) {
        tokio::time::timeout(HANG_LIMIT, case).await.unwrap();
    }

    #[tokio::test]
    async fn uploader_flushes_partial_packet_before_drain_waits_for_ack() {
        uploader_case(async {
            let memory = Memory::new(Arc::new(Budget::new(None)), None);
            let (mut writer, reader) = pipe(memory);
            let mut upload = Uploader::new((), reader, 4, 2, 3, false, None);
            let (ack, received) = tokio::sync::oneshot::channel();
            upload.inflight.push(async move { received.await.unwrap() });
            upload.sequence = 1;
            writer.write_all(b"ab").await.unwrap();
            writer.drain_before_shutdown = true;
            assert!(futures::poll!(std::pin::pin!(writer.flush())).is_pending());
            let packet = upload.next_packet().await.unwrap().unwrap();
            assert!(matches!(
                futures::poll!(std::pin::pin!(writer.flush())),
                std::task::Poll::Ready(Ok(()))
            ));
            assert!(futures::poll!(std::pin::pin!(writer.shutdown())).is_pending());
            assert_eq!(packet.size, 2);
            assert_eq!(packet.chunks[0].as_ref(), b"ab");
            let mut next = Box::pin(upload.next_packet());
            assert!(futures::poll!(&mut next).is_pending());
            assert!(futures::poll!(std::pin::pin!(writer.shutdown())).is_pending());
            ack.send(Ok(((), 0))).unwrap();
            let (end, shutdown) = tokio::join!(next, writer.shutdown());
            shutdown.unwrap();
            assert!(end.unwrap().is_none());
            assert_eq!(upload.window.next, 1);
        })
        .await;
    }

    #[tokio::test]
    async fn uploader_splits_at_packet_limit_and_retains_remainder() {
        uploader_case(async {
            let (mut writer, reader) = pipe(Memory::new(Arc::new(Budget::new(None)), None));
            let mut upload = Uploader::<(), std::future::Ready<Completion<()>>>::new(
                (),
                reader,
                3,
                1,
                2,
                false,
                None,
            );
            writer.write_all(b"abcde").await.unwrap();
            writer.shutdown().await.unwrap();
            for expected in [b"abc".as_slice(), b"de"] {
                let packet = upload.next_packet().await.unwrap().unwrap();
                assert_eq!(packet.size, expected.len());
                assert_eq!(packet.chunks[0].as_ref(), expected);
            }
            assert!(upload.next_packet().await.unwrap().is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn uploader_bounds_sequence_gaps_and_propagates_ack_errors() {
        uploader_case(async {
            let (_, reader) = pipe(Memory::new(Arc::new(Budget::new(None)), None));
            let mut upload = Uploader::new((), reader, 4, 2, 2, false, None);
            upload.sequence = 2;
            upload.complete(Ok(((), 1))).unwrap();
            assert!(upload.full());
            upload.complete(Ok(((), 0))).unwrap();
            assert!(!upload.full());
            upload
                .inflight
                .push(async { Err(io::ErrorKind::ConnectionReset.into()) });
            assert_eq!(
                upload.drain().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn uploader_pacing_groups_queued_events_at_post_deadlines() {
        uploader_case(async {
            for (size, count, write_delay, post_delay) in
                [(16 * 1024, 64, 10, 100), (1200, 256, 10, 1000)]
            {
                let memory = Memory::new(Arc::new(Budget::new(None)), Some(1_200_000));
                let (mut writer, reader) = pipe(memory);
                let mut upload = Uploader::<(), std::future::Ready<Completion<()>>>::new(
                    (),
                    reader,
                    1_000_000,
                    64,
                    30,
                    false,
                    None,
                );
                upload.next_post_at =
                    tokio::time::Instant::now() + Duration::from_millis(post_delay);
                let producer = tokio::spawn(async move {
                    let data = vec![42; size];
                    for _ in 0..count {
                        writer.write_all(&data).await.unwrap();
                        writer.flush().await.unwrap();
                        tokio::time::sleep(Duration::from_millis(write_delay)).await;
                    }
                    writer.shutdown().await.unwrap();
                });
                let mut packets = Vec::new();
                while let Some(packet) = upload.next_packet().await.unwrap() {
                    assert!(
                        packet
                            .chunks
                            .iter()
                            .flat_map(|chunk| chunk.as_ref())
                            .all(|byte| *byte == 42)
                    );
                    packets.push(packet.size);
                    upload.next_post_at =
                        tokio::time::Instant::now() + Duration::from_millis(post_delay);
                }
                producer.await.unwrap();
                assert_eq!(packets.iter().sum::<usize>(), size * count);
                assert!(packets.len() > 1 && packets.len() < 10, "{packets:?}");
                let threshold = if size == 1200 { 64 * size } else { 64 * 1024 };
                assert!(packets.iter().any(|size| *size > threshold), "{packets:?}");
            }
        })
        .await;
    }

    #[derive(Debug)]
    struct Dialer {
        address: std::net::SocketAddr,
        route: RouteKey,
        opens: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl CarrierDialer for Dialer {
        fn route_key(&self) -> &RouteKey {
            &self.route
        }
        async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(
                tokio::net::TcpStream::connect(self.address).await?,
            ))
        }
    }

    #[derive(Debug)]
    struct HangingDialer {
        address: std::net::SocketAddr,
        route: RouteKey,
        opens: AtomicUsize,
        started: tokio::sync::mpsc::UnboundedSender<()>,
        release: Arc<tokio::sync::Notify>,
        failures: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl CarrierDialer for HangingDialer {
        fn route_key(&self) -> &RouteKey {
            &self.route
        }

        async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
            if self.opens.fetch_add(1, Ordering::SeqCst) != 0 {
                let _ = self.started.send(());
                if self.failures.load(Ordering::SeqCst) != 0 {
                    self.failures.fetch_sub(1, Ordering::SeqCst);
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                self.release.notified().await;
            }
            Ok(Box::new(
                tokio::net::TcpStream::connect(self.address).await?,
            ))
        }
    }

    struct ServerRequest {
        connection: usize,
        request: http::Request<h2::RecvStream>,
        respond: h2::server::SendResponse<bytes::Bytes>,
    }

    impl ServerRequest {
        fn path(&self) -> &str {
            self.request.uri().path()
        }

        async fn body(&mut self) -> Vec<u8> {
            let mut body = Vec::new();
            let incoming = self.request.body_mut();
            while let Some(data) = incoming.data().await {
                let data = data.unwrap();
                incoming
                    .flow_control()
                    .release_capacity(data.len())
                    .unwrap();
                body.extend_from_slice(&data);
            }
            body
        }

        async fn acknowledge(mut self) -> RecordedRequest {
            let entry = RecordedRequest {
                connection: self.connection,
                path: self.path().to_owned(),
                body: self.body().await,
            };
            self.respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            entry
        }

        fn respond_data(
            mut self,
            data: bytes::Bytes,
            end_stream: bool,
        ) -> h2::SendStream<bytes::Bytes> {
            let mut send = self
                .respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            send.send_data(data, end_stream).unwrap();
            send
        }
    }

    async fn h2_server() -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<ServerRequest>,
        Tasks,
    ) {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let address = ([127, 0, 0, 1], listener.local_addr().unwrap().port()).into();
        let (seen, received) = tokio::sync::mpsc::unbounded_channel();
        let tasks = Tasks::new();
        tasks.spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            let mut index = 0;
            while let Ok((socket, _)) = listener.accept().await {
                let seen = seen.clone();
                let connection_index = index;
                index += 1;
                connections.spawn(async move {
                    let mut connection = h2::server::handshake(socket).await.unwrap();
                    while let Some(Ok((request, respond))) = connection.accept().await {
                        if seen
                            .send(ServerRequest {
                                connection: connection_index,
                                request,
                                respond,
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (address, received, tasks)
    }

    async fn h1_server() -> (
        std::net::SocketAddr,
        Arc<parking_lot::Mutex<Vec<RecordedRequest>>>,
        Tasks,
    ) {
        use http_body_util::BodyExt as _;

        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let address = ([127, 0, 0, 1], listener.local_addr().unwrap().port()).into();
        let recorded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let tasks = Tasks::new();
        let output = recorded.clone();
        tasks.spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            let mut index = 0;
            while let Ok((socket, _)) = listener.accept().await {
                let output = output.clone();
                let connection_index = index;
                index += 1;
                connections.spawn(async move {
                    let service = hyper::service::service_fn(
                        move |request: http::Request<hyper::body::Incoming>| {
                            let output = output.clone();
                            async move {
                                let path = request.uri().path().to_owned();
                                let body = request.into_body().collect().await.unwrap().to_bytes();
                                output.lock().push(RecordedRequest {
                                    connection: connection_index,
                                    path,
                                    body: body.to_vec(),
                                });
                                Ok::<_, io::Error>(http::Response::new(Body::Empty))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(socket), service)
                        .await;
                });
            }
        });
        (address, recorded, tasks)
    }

    fn rotation_client(
        value: serde_json::Value,
        version: XhttpVersion,
        mode: XhttpMode,
    ) -> Arc<Client> {
        let mut value = value;
        value["protocol"] = json!({"type":"socks"});
        let config = crate::config::test_support::from_json(value).unwrap();
        Arc::new(
            Client::new(
                config,
                NetLocation::from_str("localhost:80", None).unwrap(),
                "localhost".into(),
                version,
                mode,
                Security::Plain,
            )
            .unwrap(),
        )
    }

    fn rotation_dialer(address: std::net::SocketAddr) -> Arc<Dialer> {
        Arc::new(Dialer {
            address,
            route: RouteKey(vec![1]),
            opens: AtomicUsize::new(0),
        })
    }

    async fn unreserved_upload(client: &Arc<Client>, route: &Arc<dyn CarrierDialer>) -> Lease {
        if client.version == XhttpVersion::H1 {
            return Lease {
                carrier: client.dial(route).await.unwrap(),
                reservation: None,
                download_permit: None,
                slot_permit: Arc::new(SlotPermit {
                    _permit: client.h1_slots.clone().try_acquire_owned().unwrap(),
                    slot: None,
                }),
                session: Session::default(),
            };
        }
        let mut lane = client
            .lease(route, false, Session::default())
            .await
            .unwrap();
        lane.reservation.take();
        lane
    }

    fn spawn_packets(
        client: &Arc<Client>,
        route: Arc<dyn CarrierDialer>,
        lane: Lease,
        session: &str,
    ) -> (
        tokio::task::JoinHandle<io::Result<()>>,
        super::super::stream::Writer,
    ) {
        let memory = Memory::new(client.memory.clone(), Some(65536));
        let (writer, reader) = pipe(memory.clone());
        let tasks = Tasks::new();
        let client = client.clone();
        let session = session.to_owned();
        (
            tokio::spawn(async move {
                client
                    .packets(lane, route, reader, &session, memory, &tasks)
                    .await
            }),
            writer,
        )
    }

    #[derive(Debug, PartialEq, Eq)]
    struct RecordedRequest {
        connection: usize,
        path: String,
        body: Vec<u8>,
    }

    fn packet_sequence(record: &RecordedRequest) -> u64 {
        record.path.rsplit('/').next().unwrap().parse().unwrap()
    }

    fn assert_packet_order(records: &mut [RecordedRequest], expected: &[u8]) {
        records.sort_by_key(packet_sequence);
        assert_eq!(
            records.iter().map(packet_sequence).collect::<Vec<_>>(),
            (0..records.len() as u64).collect::<Vec<_>>()
        );
        assert_eq!(
            records
                .iter()
                .flat_map(|record| record.body.clone())
                .collect::<Vec<_>>(),
            expected
        );
    }

    fn record_h2_requests(
        mut received: tokio::sync::mpsc::UnboundedReceiver<ServerRequest>,
        tasks: &Tasks,
    ) -> Arc<parking_lot::Mutex<Vec<RecordedRequest>>> {
        let recorded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let output = recorded.clone();
        tasks.spawn(async move {
            while let Some(request) = received.recv().await {
                let entry = request.acknowledge().await;
                output.lock().push(entry);
            }
        });
        recorded
    }

    async fn request_lease(client: &Arc<Client>, lane: &mut Lease) -> Arc<Carrier> {
        let carrier = lane.carrier.clone();
        let request = client.request("", None, false, Body::Empty).unwrap();
        let memory = Memory::new(client.memory.clone(), None);
        let tasks = Tasks::new();
        let response = lane
            .request(client, request, memory, &tasks, false)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut bytes = Vec::new();
        response.into_body().read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.is_empty());
        carrier
    }

    async fn get(client: &Arc<Client>, dialer: &Arc<Dialer>) -> Arc<Carrier> {
        let route: Arc<dyn CarrierDialer> = dialer.clone();
        let gate = client.route_gate(dialer.route_key());
        let allocation = gate.lock().await;
        let mut lane = client
            .lease(&route, false, Session::default())
            .await
            .unwrap();
        drop(allocation);
        request_lease(client, &mut lane).await
    }

    #[tokio::test]
    async fn rotation_limits_follow_the_configured_value() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, received, server) = h2_server().await;
            let _recorded = record_h2_requests(received, &server);
            for (setting, value, expected) in [
                ("rotate_after_requests", 2, 3),
                ("rotate_after_requests", -1, 1),
                ("rotate_after_secs", 5, 2),
            ] {
                let mut pool = json!({"max_connections":1,"rotate_after_requests":-1,
                    "rotate_after_secs":-1,"rotate_after_sessions":-1});
                pool[setting] = json!(value);
                let client =
                    rotation_client(json!({"pool":pool}), XhttpVersion::H2, XhttpMode::StreamOne);
                let dialer = rotation_dialer(address);
                if setting == "rotate_after_secs" {
                    client.start_reaper();
                }
                for request in 0..5 {
                    if request == 1 && setting == "rotate_after_secs" {
                        tokio::time::pause();
                        tokio::time::advance(Duration::from_secs(5)).await;
                        tokio::task::yield_now().await;
                        assert_eq!(client.slots.lock().is_empty(), value != -1);
                        tokio::time::resume();
                    }
                    get(&client, &dialer).await;
                }
                assert_eq!(
                    dialer.opens.load(Ordering::Relaxed),
                    expected,
                    "{setting}={value}"
                );
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn session_limit_counts_both_legs_of_a_session_once() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, received, server) = h2_server().await;
            let _recorded = record_h2_requests(received, &server);
            let client = rotation_client(
                json!({"pool":{"max_connections":1,"rotate_after_sessions":2}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let dialer = rotation_dialer(address);
            for connections in [1, 1, 2, 2, 3] {
                let mut stream = client.open(dialer.clone()).await.unwrap();
                stream.write_all(b"abc").await.unwrap();
                stream.shutdown().await.unwrap();
                assert_eq!(dialer.opens.load(Ordering::Relaxed), connections);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn healthy_packet_post_does_not_wait_for_another_dial() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, received, server) = h2_server().await;
            let recorded = record_h2_requests(received, &server);
            let (started, mut dialing) = tokio::sync::mpsc::unbounded_channel();
            let dialer = Arc::new(HangingDialer {
                address,
                route: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                started,
                release: Arc::new(tokio::sync::Notify::new()),
                failures: AtomicUsize::new(0),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "limits":{"max_requests_per_connection":1},
                    "pool":{"max_connections":2,"rotate_after_requests":-1,
                    "rotate_after_secs":-1,"rotate_after_sessions":-1}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let lane = unreserved_upload(&client, &route).await;
            let opening_client = client.clone();
            let opening_route = route.clone();
            let opening = tokio::spawn(async move { opening_client.open(opening_route).await });
            dialing.recv().await.unwrap();
            let memory = Memory::new(client.memory.clone(), Some(65536));
            let (mut writer, reader) = pipe(memory.clone());
            let tasks = Tasks::new();
            let upload = client.packets(lane, route, reader, "session", memory, &tasks);
            let producer = async {
                writer.write_all(b"x").await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(upload, producer);
            result.unwrap();
            opening.abort();
            assert_eq!(recorded.lock().len(), 1);
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rotated_open_session_sends_next_post_before_ack_or_replacement() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, mut received, _server) = h2_server().await;
            let (started, mut attempts) = tokio::sync::mpsc::unbounded_channel();
            let dialer = Arc::new(HangingDialer {
                address,
                route: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                started,
                release: Arc::new(tokio::sync::Notify::new()),
                failures: AtomicUsize::new(0),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "pool":{"max_connections":1,"rotate_after_requests":2,
                    "rotate_after_secs":-1,"rotate_after_sessions":-1}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let mut stream = client.open(route).await.unwrap();
            let (ready, write_b) = tokio::sync::oneshot::channel();
            let application = tokio::spawn(async move {
                stream.write_all(b"a").await.unwrap();
                stream.flush().await.unwrap();
                write_b.await.unwrap();
                stream.write_all(b"b").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                data
            });
            let get = received.recv().await.unwrap();
            let mut download = get.respond_data(bytes::Bytes::from_static(b"before"), false);
            let mut a = received.recv().await.unwrap();
            assert_eq!(a.connection, 0);
            assert_eq!(a.body().await, b"a");
            ready.send(()).unwrap();
            let b = received.recv().await.unwrap().acknowledge().await;
            assert_eq!(b.connection, 0);
            assert_eq!(b.body, b"b");
            attempts.recv().await.unwrap();
            a.respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            download
                .send_data(bytes::Bytes::from_static(b"after"), true)
                .unwrap();
            assert_eq!(application.await.unwrap(), b"beforeafter");
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn open_session_keeps_old_connection_after_replacement_refusal() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, mut received, _server) = h2_server().await;
            let (started, _) = tokio::sync::mpsc::unbounded_channel();
            let dialer = Arc::new(HangingDialer {
                address,
                route: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                started,
                release: Arc::new(tokio::sync::Notify::new()),
                failures: AtomicUsize::new(usize::MAX),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "limits":{"max_requests_per_connection":2},
                    "pool":{"max_connections":1,"rotate_after_requests":2,
                    "rotate_after_secs":-1,"rotate_after_sessions":-1}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let mut stream = client.open(route).await.unwrap();
            let application = tokio::spawn(async move {
                for byte in 0..8u8 {
                    stream.write_all(&[byte]).await.unwrap();
                    stream.flush().await.unwrap();
                }
                stream.shutdown().await.unwrap();
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                data
            });
            let get = received.recv().await.unwrap();
            let mut download = get.respond_data(bytes::Bytes::from_static(b"before"), false);
            for expected in 0..8u8 {
                let mut request = received.recv().await.unwrap();
                assert_eq!(request.connection, 0);
                assert_eq!(request.body().await, [expected]);
                tokio::task::yield_now().await;
                request
                    .respond
                    .send_response(http::Response::new(()), true)
                    .unwrap();
            }
            download
                .send_data(bytes::Bytes::from_static(b"after"), true)
                .unwrap();
            assert_eq!(application.await.unwrap(), b"beforeafter");
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn background_rotation_dials_once_and_retries_after_backoff() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, received, server) = h2_server().await;
            let recorded = record_h2_requests(received, &server);
            let (started, mut attempts) = tokio::sync::mpsc::unbounded_channel();
            let dialer = Arc::new(HangingDialer {
                address,
                route: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                started,
                release: Arc::new(tokio::sync::Notify::new()),
                failures: AtomicUsize::new(32),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "pool":{"max_connections":3,"rotate_after_requests":2,
                    "rotate_after_secs":-1,"rotate_after_sessions":-1}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let lane = unreserved_upload(&client, &route).await;
            let rotated = lane.slot_permit.slot.clone().unwrap();
            let (upload, mut writer) = spawn_packets(&client, route, lane, "session");
            for byte in 0..32u8 {
                writer.write_all(&[byte]).await.unwrap();
                writer.flush().await.unwrap();
            }
            attempts.recv().await.unwrap();
            while recorded.lock().len() < 32 {
                tokio::task::yield_now().await;
            }
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
            while !rotated.carrier.get().unwrap().kept() {
                tokio::task::yield_now().await;
            }
            rotated.carrier.get().unwrap().keep_for(Duration::ZERO);
            writer.write_all(&[32]).await.unwrap();
            writer.flush().await.unwrap();
            attempts.recv().await.unwrap();
            writer.shutdown().await.unwrap();
            upload.await.unwrap().unwrap();
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 3);
            assert_packet_order(&mut recorded.lock(), &(0u8..33).collect::<Vec<_>>());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_session_releases_background_dial_and_client() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, received, server) = h2_server().await;
            let _recorded = record_h2_requests(received, &server);
            let (started, mut attempts) = tokio::sync::mpsc::unbounded_channel();
            let dialer = Arc::new(HangingDialer {
                address,
                route: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                started,
                release: Arc::new(tokio::sync::Notify::new()),
                failures: AtomicUsize::new(0),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "pool":{"max_connections":1,"rotate_after_requests":2,
                    "rotate_after_secs":-1,"rotate_after_sessions":-1}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let lane = unreserved_upload(&client, &route).await;
            let (upload, mut writer) = spawn_packets(&client, route.clone(), lane, "session");
            writer.write_all(b"abc").await.unwrap();
            writer.flush().await.unwrap();
            attempts.recv().await.unwrap();
            upload.abort();
            let _ = upload.await;
            drop(writer);
            let weak = Arc::downgrade(&client);
            let opening_client = client.clone();
            let opening = tokio::spawn(async move { opening_client.open(route).await });
            attempts.recv().await.unwrap();
            opening.abort();
            let _ = opening.await;
            drop(client);
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn packet_up_switches_survives_full_pool_and_preserves_download() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, mut received, _server) = h2_server().await;
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "limits":{"max_requests_per_connection":2},
                    "pool":{"max_connections":1,"rotate_after_requests":3,
                    "rotate_after_secs":-1,"rotate_after_sessions":-1}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let (started, _) = tokio::sync::mpsc::unbounded_channel();
            let release = Arc::new(tokio::sync::Notify::new());
            let dialer = Arc::new(HangingDialer {
                address,
                route: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                started,
                release: release.clone(),
                failures: AtomicUsize::new(0),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let mut stream = client.open(route.clone()).await.unwrap();
            let (ready, write_last) = tokio::sync::oneshot::channel();
            let (more, write_more) = tokio::sync::oneshot::channel();
            let application = tokio::spawn(async move {
                stream.write_all(b"abx").await.unwrap();
                stream.flush().await.unwrap();
                write_last.await.unwrap();
                stream.write_all(b"e").await.unwrap();
                write_more.await.unwrap();
                stream.write_all(b"f").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                data
            });
            let get = received.recv().await.unwrap();
            let mut download = get.respond_data(bytes::Bytes::from_static(b"before"), false);
            let a = received.recv().await.unwrap().acknowledge().await;
            let b = received.recv().await.unwrap().acknowledge().await;
            let x = received.recv().await.unwrap().acknowledge().await;
            release.notify_one();
            while !client.slots.lock().iter().any(|slot| {
                slot.carrier.get().is_some_and(|carrier| !carrier.rotated()) && slot.active() == 0
            }) {
                tokio::task::yield_now().await;
            }
            let first = unreserved_upload(&client, &route).await;
            let second = unreserved_upload(&client, &route).await;
            let (first_upload, mut first_writer) =
                spawn_packets(&client, route.clone(), first, "first");
            let (second_upload, mut second_writer) =
                spawn_packets(&client, route.clone(), second, "second");
            first_writer.write_all(b"c").await.unwrap();
            second_writer.write_all(b"d").await.unwrap();
            first_writer.shutdown().await.unwrap();
            second_writer.shutdown().await.unwrap();
            let mut held = Vec::new();
            for expected in [b"c".as_slice(), b"d"] {
                let mut request = received.recv().await.unwrap();
                assert_eq!(request.connection, 1);
                assert_eq!(request.body().await, expected);
                held.push(request);
            }
            ready.send(()).unwrap();
            let last = received.recv().await.unwrap().acknowledge().await;
            assert_eq!(last.connection, 0);
            assert_eq!(last.body, b"e");
            let _replacement_gate = client.route_gate(dialer.route_key()).lock_owned().await;
            for mut request in held {
                request
                    .respond
                    .send_response(http::Response::new(()), true)
                    .unwrap();
            }
            first_upload.await.unwrap().unwrap();
            second_upload.await.unwrap().unwrap();
            more.send(()).unwrap();
            let final_post = received.recv().await.unwrap().acknowledge().await;
            assert_eq!(final_post.connection, 1);
            assert_eq!(final_post.body, b"f");
            let mut original = vec![a, b, x, last, final_post];
            assert_packet_order(&mut original, b"abxef");
            download
                .send_data(bytes::Bytes::from_static(b"after"), true)
                .unwrap();
            assert_eq!(application.await.unwrap(), b"beforeafter");
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn session_limit_preserves_parallel_posts_on_original_session() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, mut received, _server) = h2_server().await;
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "pool":{"max_connections":1,"rotate_after_requests":-1,
                    "rotate_after_secs":-1,"rotate_after_sessions":1}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let dialer = rotation_dialer(address);
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let mut stream = client.open(route.clone()).await.unwrap();
            let application = tokio::spawn(async move {
                stream.write_all(b"ab").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                data
            });
            let get = received.recv().await.unwrap();
            let mut download = get.respond_data(bytes::Bytes::from_static(b"before"), false);
            let mut held = Vec::new();
            for expected in [b"a".as_slice(), b"b"] {
                let mut request = received.recv().await.unwrap();
                assert_eq!(request.connection, 0);
                assert_eq!(request.body().await, expected);
                held.push(request);
            }
            let second = client.open(route).await.unwrap();
            let second_get = received.recv().await.unwrap();
            assert_eq!(second_get.connection, 1);
            second_get.respond_data(bytes::Bytes::new(), true);
            drop(second);
            for mut request in held {
                request
                    .respond
                    .send_response(http::Response::new(()), true)
                    .unwrap();
            }
            download
                .send_data(bytes::Bytes::from_static(b"after"), true)
                .unwrap();
            assert_eq!(application.await.unwrap(), b"beforeafter");
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn session_hint_returns_to_original_connection_without_recharging() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, mut received, _server) = h2_server().await;
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "limits":{"max_requests_per_connection":2},
                    "pool":{"max_connections":2,"rotate_after_requests":-1,
                    "rotate_after_secs":-1,"rotate_after_sessions":2}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let dialer = rotation_dialer(address);
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let mut original = client.open(route.clone()).await.unwrap();
            let (ready, write_c) = tokio::sync::oneshot::channel();
            let original_application = tokio::spawn(async move {
                original.write_all(b"a").await.unwrap();
                original.flush().await.unwrap();
                write_c.await.unwrap();
                original.write_all(b"c").await.unwrap();
                original.shutdown().await.unwrap();
                let mut data = Vec::new();
                original.read_to_end(&mut data).await.unwrap();
                data
            });
            let get = received.recv().await.unwrap();
            let mut download = get.respond_data(bytes::Bytes::from_static(b"before"), false);
            let mut a = received.recv().await.unwrap();
            assert_eq!(a.connection, 0);
            assert_eq!(a.body().await, b"a");
            let mut outside = client.open(route).await.unwrap();
            let outside_application = tokio::spawn(async move {
                outside.write_all(b"b").await.unwrap();
                outside.shutdown().await.unwrap();
                let mut data = Vec::new();
                outside.read_to_end(&mut data).await.unwrap();
                data
            });
            let outside_get = received.recv().await.unwrap();
            assert_eq!(outside_get.connection, 1);
            let outside_download =
                outside_get.respond_data(bytes::Bytes::from_static(b"outside"), true);
            let mut b = received.recv().await.unwrap();
            assert_eq!(b.connection, 1);
            assert_eq!(b.body().await, b"b");
            a.respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            ready.send(()).unwrap();
            let c = received.recv().await.unwrap().acknowledge().await;
            assert_eq!(c.connection, 0);
            assert_eq!(c.body, b"c");
            b.respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            download
                .send_data(bytes::Bytes::from_static(b"after"), true)
                .unwrap();
            drop(outside_download);
            assert_eq!(original_application.await.unwrap(), b"beforeafter");
            assert_eq!(outside_application.await.unwrap(), b"outside");
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h1_packet_up_rotates_its_reused_upload_connection() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, recorded, _server) = h1_server().await;
            for (setting, value, expected) in
                [("rotate_after_requests", 2, 3), ("rotate_after_secs", 5, 2)]
            {
                let start = recorded.lock().len();
                let mut pool = json!({"rotate_after_requests":-1,
                    "rotate_after_secs":-1,"rotate_after_sessions":-1});
                pool[setting] = json!(value);
                let client = rotation_client(
                    json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,"pool":pool}),
                    XhttpVersion::H1,
                    XhttpMode::PacketUp,
                );
                let dialer = rotation_dialer(address);
                let route: Arc<dyn CarrierDialer> = dialer.clone();
                let lane = unreserved_upload(&client, &route).await;
                let memory = Memory::new(client.memory.clone(), Some(65536));
                let (mut writer, reader) = pipe(memory.clone());
                let tasks = Tasks::new();
                let upload = client.packets(lane, route, reader, "session", memory, &tasks);
                let producer = async {
                    for index in 0..6 {
                        writer.write_all(&[b'a' + index]).await.unwrap();
                        writer.flush().await.unwrap();
                        if index == 0 && setting == "rotate_after_secs" {
                            while recorded.lock().len() == start {
                                tokio::task::yield_now().await;
                            }
                            tokio::time::pause();
                            tokio::time::advance(Duration::from_secs(5)).await;
                            tokio::time::resume();
                        }
                    }
                    writer.shutdown().await.unwrap();
                };
                let (result, ()) = tokio::join!(upload, producer);
                result.unwrap();
                let mut recorded = recorded.lock();
                let records = &mut recorded[start..];
                assert_packet_order(records, b"abcdef");
                assert_eq!(
                    records
                        .iter()
                        .map(|record| record.connection)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len(),
                    expected
                );
                assert_eq!(dialer.opens.load(Ordering::Relaxed), expected);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h1_packet_up_keeps_old_connection_when_redial_fails() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, recorded, _server) = h1_server().await;
            let (started, _) = tokio::sync::mpsc::unbounded_channel();
            let dialer = Arc::new(HangingDialer {
                address,
                route: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                started,
                release: Arc::new(tokio::sync::Notify::new()),
                failures: AtomicUsize::new(usize::MAX),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "pool":{"rotate_after_requests":1,"rotate_after_secs":-1,
                    "rotate_after_sessions":-1}}),
                XhttpVersion::H1,
                XhttpMode::PacketUp,
            );
            let lane = unreserved_upload(&client, &route).await;
            let (upload, mut writer) = spawn_packets(&client, route, lane, "session");
            writer.write_all(b"abc").await.unwrap();
            writer.shutdown().await.unwrap();
            upload.await.unwrap().unwrap();
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
            let mut recorded = recorded.lock();
            assert_packet_order(&mut recorded, b"abc");
            assert!(recorded.iter().all(|record| record.connection == 0));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn completed_download_failure_keeps_separate_stream_up_upload_alive() {
        tokio::time::timeout(HANG_LIMIT, async {
            let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
            let address = ([127, 0, 0, 1], listener.local_addr().unwrap().port()).into();
            let fail = tokio_util::sync::CancellationToken::new();
            let stop = fail.clone();
            let (sent, mut received) = tokio::sync::mpsc::channel(1);
            let tasks = Tasks::new();
            tasks.spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                while let Ok((socket, _)) = listener.accept().await {
                    let stop = stop.clone();
                    let sent = sent.clone();
                    connections.spawn(async move {
                        let mut connection = h2::server::handshake(socket).await.unwrap();
                        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                        if request.method() == http::Method::GET {
                            respond
                                .send_response(http::Response::new(()), true)
                                .unwrap();
                            tokio::select! {
                                _ = stop.cancelled() => {
                                    connection.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
                                    while connection.accept().await.is_some() {}
                                },
                                _ = connection.accept() => {},
                            }
                        } else {
                            let reply = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(
                                async move {
                                    let mut body = request.into_body();
                                    let mut bytes = Vec::new();
                                    while let Some(Ok(data)) = body.data().await {
                                        bytes.extend_from_slice(&data);
                                        body.flow_control().release_capacity(data.len()).unwrap();
                                    }
                                    let _ = respond.send_response(http::Response::new(()), true);
                                    let _ = sent.send(bytes).await;
                                },
                            ));
                            while connection.accept().await.is_some() {}
                            drop(reply);
                        }
                    });
                }
            });
            let config = crate::config::test_support::from_json(json!({
                "pool":{"max_connections":2}, "limits":{"max_requests_per_connection":1},
                "protocol":{"type":"socks"}
            }))
            .unwrap();
            let client = Arc::new(
                Client::new(
                    config,
                    NetLocation::from_str("localhost:80", None).unwrap(),
                    "localhost".into(),
                    XhttpVersion::H2,
                    XhttpMode::StreamUp,
                    Security::Plain,
                )
                .unwrap(),
            );
            let dialer = Arc::new(Dialer {
                address,
                route: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
            });
            let mut stream = client.open(dialer.clone()).await.unwrap();
            let download = client.slots.lock()[0].clone();
            let carrier = download.carrier.get().unwrap().clone();
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
            fail.cancel();
            carrier.failed().await;
            assert_eq!(download.active(), 0);
            assert_eq!(client.slots.lock()[1].active(), 1);
            stream.write_all(b"after download EOF").await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(received.recv().await.unwrap(), b"after download EOF");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_h2_carrier_releases_slots_even_when_download_pipe_is_full() {
        for (buffer_limit, end_stream) in [(16384, false), (262144, false), (262144, true)] {
            tokio::time::timeout(HANG_LIMIT, async {
                let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
                let address = ([127, 0, 0, 1], listener.local_addr().unwrap().port()).into();
                let fail = tokio_util::sync::CancellationToken::new();
                let stop = fail.clone();
                let server = Tasks::new();
                server.spawn(async move {
                    let mut tasks = tokio::task::JoinSet::new();
                    let mut first = true;
                    while let Ok((socket, _)) = listener.accept().await {
                        let stop = if first {
                            stop.clone()
                        } else {
                            tokio_util::sync::CancellationToken::new()
                        };
                        first = false;
                        tasks.spawn(async move {
                            let mut h2 = h2::server::handshake(socket).await.unwrap();
                            let mut streams = Vec::new();
                            loop {
                                tokio::select! {
                                    _ = stop.cancelled() => return,
                                    request = h2.accept() => {
                                        let Some(Ok((request, mut response))) = request else {
                                            return;
                                        };
                                        let mut send = response
                                            .send_response(http::Response::new(()), false)
                                            .unwrap();
                                        let payload = (0..8 * super::super::stream::CHUNK)
                                            .map(|index| (index % 251) as u8)
                                            .collect::<Vec<_>>();
                                        send.send_data(bytes::Bytes::from(payload), end_stream)
                                            .unwrap();
                                        streams.push((request, send));
                                    }
                                }
                            }
                        });
                    }
                });
                let config = crate::config::test_support::from_json(json!({
                    "pool":{"max_connections":1,"h2_receive_admission":true},
                    "limits":{"max_buffered_bytes":buffer_limit,"max_sessions":1,
                        "h2_stream_window_bytes":65535,"h2_connection_window_bytes":65535},
                    "protocol":{"type":"socks"}
                }))
                .unwrap();
                let client = Arc::new(
                    Client::new(
                        config,
                        NetLocation::from_str("localhost:80", None).unwrap(),
                        "localhost".into(),
                        XhttpVersion::H2,
                        XhttpMode::StreamOne,
                        Security::Plain,
                    )
                    .unwrap(),
                );
                let dialer = Arc::new(Dialer {
                    address,
                    route: RouteKey(vec![1]),
                    opens: AtomicUsize::new(0),
                });
                let mut stalled = client.open(dialer.clone()).await.unwrap();
                let queued = if buffer_limit == 16384 { 1 } else { 4 };
                while stalled.read.receiver.len() < queued {
                    tokio::task::yield_now().await;
                }
                let carrier = client.slots.lock()[0].carrier.get().unwrap().clone();
                let mut spare_credit = Vec::new();
                while let Ok(Some(permit)) = carrier.admit_download() {
                    spare_credit.push(permit);
                }
                assert_ne!(client.slots.lock()[0].active(), 0);
                fail.cancel();
                while client.slots.lock()[0].active() != 0 {
                    tokio::task::yield_now().await;
                }
                while client.admission.snapshot().active != 0 {
                    tokio::task::yield_now().await;
                }
                assert!(carrier.admit_download().unwrap().is_some());
                drop(spare_credit);
                let retained = client.memory.snapshot().active;
                assert!(retained > 0);
                let mut fresh = client.open(dialer.clone()).await.unwrap();
                assert_eq!(dialer.opens.load(Ordering::SeqCst), 2);
                if buffer_limit == 16384 {
                    assert!(futures::poll!(Box::pin(fresh.read_u8())).is_pending());
                    assert_eq!(client.memory.snapshot().active, retained);
                } else {
                    assert_eq!(fresh.read_u8().await.unwrap(), 0);
                }
                let mut prefix = Vec::new();
                stalled.read_to_end(&mut prefix).await.unwrap_err();
                assert!(!prefix.is_empty());
                assert!(prefix.len() < 8 * super::super::stream::CHUNK);
                assert!(
                    prefix
                        .iter()
                        .enumerate()
                        .all(|(index, byte)| *byte == (index % 251) as u8)
                );
                drop(stalled);
                if buffer_limit == 16384 {
                    assert_eq!(fresh.read_u8().await.unwrap(), 0);
                }
                drop(fresh);
                while client.memory.snapshot().active != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[test]
    fn sudoku_mask_carriers_preserve_security_scheme_and_disabled_sni() {
        let resolver: Arc<dyn crate::resolver::Resolver> =
            Arc::new(crate::resolver::NativeResolver::new());
        let xhttp = json!({"type":"xhttp","protocol":{"type":"socks"}});
        let mask = |protocol| json!({"type":"sudoku_mask","protocol":protocol});
        for (protocol, secure, count) in [
            (mask(xhttp.clone()), false, 1),
            (mask(mask(xhttp.clone())), false, 2),
            (mask(json!({"type":"tls","protocol":xhttp})), true, 1),
            (mask(mask(json!({"type":"tls","protocol":xhttp}))), true, 2),
        ] {
            let config = crate::config::test_support::from_json(
                json!({"address":"origin.example:443","protocol":protocol}),
            )
            .unwrap();
            let (client, _) = super::super::connector::build(&config, resolver.clone())
                .unwrap()
                .unwrap();
            assert_eq!(client.masks.len(), count);
            let request = client.request("session", None, false, Body::Empty).unwrap();
            assert_eq!(
                request.uri().scheme_str(),
                Some(if secure { "https" } else { "http" })
            );
            if let Security::Tls { name, .. } = &client.security {
                assert_eq!(name.to_str(), "origin.example");
            }
        }
        let config = crate::config::test_support::from_json(
            json!({"address":"origin.example:443","protocol":mask(json!({
            "type":"tls","sni_hostname":null,"protocol":xhttp}))}),
        )
        .unwrap();
        let (client, _) = super::super::connector::build(&config, resolver)
            .unwrap()
            .unwrap();
        let Security::Tls { config, .. } = &client.security else {
            panic!("expected TLS")
        };
        assert!(!config.enable_sni);
    }

    #[test]
    fn default_client_admission_is_uncapped() {
        let config =
            crate::config::test_support::from_json(json!({"protocol": {"type": "socks"}})).unwrap();
        let client = Client::new(
            config,
            NetLocation::from_str("localhost:443", None).unwrap(),
            "localhost".into(),
            XhttpVersion::H2,
            XhttpMode::PacketUp,
            Security::Plain,
        )
        .unwrap();
        for (budget, count) in [
            (&client.admission, 1025),
            (&client.pending, 257),
            (&client.requests, 4097),
            (&client.memory, 64 * 1024 * 1024 + 1),
        ] {
            assert_eq!(budget.limit(), None);
            let permit = budget.acquire(count).unwrap();
            assert_eq!(budget.snapshot().active, count);
            drop(permit);
            assert_eq!(budget.snapshot().active, 0);
        }
    }

    struct QuicDialer {
        carriers:
            parking_lot::Mutex<std::collections::VecDeque<crate::tcp::carrier_dialer::QuicCarrier>>,
        key: RouteKey,
        opens: std::sync::atomic::AtomicUsize,
    }
    impl std::fmt::Debug for QuicDialer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("QuicDialer").finish_non_exhaustive()
        }
    }
    #[async_trait::async_trait]
    impl CarrierDialer for QuicDialer {
        fn route_key(&self) -> &RouteKey {
            &self.key
        }
        async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
            unreachable!()
        }
        async fn open_quic(&self) -> io::Result<crate::tcp::carrier_dialer::QuicCarrier> {
            self.opens.fetch_add(1, Ordering::Relaxed);
            Ok(self
                .carriers
                .lock()
                .pop_front()
                .expect("unexpected additional dial"))
        }
    }

    struct HangingQuicDialer {
        carriers:
            parking_lot::Mutex<std::collections::VecDeque<crate::tcp::carrier_dialer::QuicCarrier>>,
        key: RouteKey,
        opens: AtomicUsize,
        started: tokio::sync::mpsc::UnboundedSender<()>,
        release: Arc<tokio::sync::Notify>,
    }

    impl std::fmt::Debug for HangingQuicDialer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("HangingQuicDialer").finish_non_exhaustive()
        }
    }

    #[async_trait::async_trait]
    impl CarrierDialer for HangingQuicDialer {
        fn route_key(&self) -> &RouteKey {
            &self.key
        }

        async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
            unreachable!()
        }

        async fn open_quic(&self) -> io::Result<crate::tcp::carrier_dialer::QuicCarrier> {
            let opened = self.opens.fetch_add(1, Ordering::Relaxed);
            if opened != 0 {
                let _ = self.started.send(());
                self.release.notified().await;
            }
            Ok(self.carriers.lock().pop_front().unwrap())
        }
    }

    #[tokio::test]
    async fn h3_initial_reservation_is_counted_before_pool_reuse() {
        for exhausted in [false, true] {
            let (outgoing, incoming, _endpoint) = super::super::lifecycle_tests::quic_pair(1).await;
            let occupied = if exhausted {
                Some(outgoing.connection.open_bi().await.unwrap())
            } else {
                None
            };
            let peer = Tasks::new();
            peer.spawn(async move {
                let mut driver: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                    .build(h3_quinn::Connection::new(incoming))
                    .await
                    .unwrap();
                while let Ok(Some(_)) = driver.accept().await {}
            });
            let config = crate::config::test_support::from_json(json!({
                "pool":{"max_connections":1},"protocol":{"type":"socks"}
            }))
            .unwrap();
            let client = Client::new(
                config,
                NetLocation::from_str("localhost:443", None).unwrap(),
                "localhost".into(),
                XhttpVersion::H3,
                XhttpMode::StreamOne,
                Security::Plain,
            )
            .unwrap();
            let dialer: Arc<dyn CarrierDialer> = Arc::new(QuicDialer {
                carriers: parking_lot::Mutex::new([outgoing].into()),
                key: RouteKey(vec![1]),
                opens: std::sync::atomic::AtomicUsize::new(0),
            });
            let initialized = client.lease(&dialer, true, Session::default()).await;
            if exhausted {
                assert!(initialized.is_err());
                assert!(client.slots.lock().is_empty());
            } else {
                let lane = initialized.unwrap();
                assert!(lane.reservation.is_some());
                assert!(
                    client
                        .lease(&dialer, true, Session::default())
                        .await
                        .is_err()
                );
                let slots = client.slots.lock();
                assert_eq!(slots.len(), 1);
                assert_eq!(slots[0].active(), 1);
                assert!(Arc::ptr_eq(slots[0].carrier.get().unwrap(), &lane.carrier));
            }
            drop(occupied);
        }
    }

    #[tokio::test]
    async fn h3_retired_packet_lane_releases_its_slot_before_replacement() {
        tokio::time::timeout(HANG_LIMIT, async {
            let mut endpoints = Vec::new();
            let mut carriers = std::collections::VecDeque::new();
            let peer = Tasks::new();
            let (seen, mut received) = tokio::sync::mpsc::channel(2);
            for index in 0..3 {
                let (outgoing, incoming, endpoint) =
                    super::super::lifecycle_tests::quic_pair(1).await;
                carriers.push_back(outgoing);
                endpoints.push(endpoint);
                let seen = seen.clone();
                peer.spawn(async move {
                    let mut driver: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                        .build(h3_quinn::Connection::new(incoming))
                        .await
                        .unwrap();
                    while let Ok(Some(resolver)) = driver.accept().await {
                        let (request, mut stream) = resolver.resolve_request().await.unwrap();
                        let mut body = Vec::new();
                        while let Some(mut data) = stream.recv_data().await.unwrap() {
                            use bytes::Buf;
                            while data.has_remaining() {
                                body.extend_from_slice(data.chunk());
                                let len = data.chunk().len();
                                data.advance(len);
                            }
                        }
                        stream.send_response(http::Response::new(())).await.unwrap();
                        stream.finish().await.unwrap();
                        drop(stream);
                        seen.send((index, request.uri().path().to_owned(), body))
                            .await
                            .unwrap();
                        if index == 1 {
                            driver.shutdown(0).await.unwrap();
                        }
                    }
                    std::future::pending::<()>().await;
                });
            }
            let dialer = Arc::new(QuicDialer {
                carriers: parking_lot::Mutex::new(carriers),
                key: RouteKey(vec![1]),
                opens: std::sync::atomic::AtomicUsize::new(0),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let config = crate::config::test_support::from_json(json!({
                "sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                "pool":{"max_connections":2},"protocol":{"type":"socks"}
            }))
            .unwrap();
            let client = Arc::new(
                Client::new(
                    config,
                    NetLocation::from_str("localhost:443", None).unwrap(),
                    "localhost".into(),
                    XhttpVersion::H3,
                    XhttpMode::PacketUp,
                    Security::Plain,
                )
                .unwrap(),
            );
            let download = client
                .lease(&route, true, Session::default())
                .await
                .unwrap();
            let upload = client
                .lease(&route, false, Session::default())
                .await
                .unwrap();
            let retired = Arc::downgrade(&upload.carrier);
            let memory = Memory::new(client.memory.clone(), Some(65536));
            let (mut writer, reader) = pipe(memory.clone());
            let tasks = Tasks::new();
            let (result, ()) = tokio::join!(
                client.packets(upload, route, reader, "session", memory, &tasks),
                async {
                    writer.write_all(b"a").await.unwrap();
                    assert_eq!(
                        received.recv().await.unwrap(),
                        (1, "/session/0".into(), b"a".to_vec())
                    );
                    while retired.upgrade().is_some_and(|carrier| !carrier.closed()) {
                        tokio::task::yield_now().await;
                    }
                    writer.write_all(b"b").await.unwrap();
                    writer.shutdown().await.unwrap();
                    assert_eq!(
                        received.recv().await.unwrap(),
                        (2, "/session/1".into(), b"b".to_vec())
                    );
                }
            );
            result.unwrap();
            assert_eq!(dialer.opens.load(std::sync::atomic::Ordering::Relaxed), 3);
            assert_eq!(client.slots.lock().len(), 2);
            assert!(!download.carrier.closed());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h3_rotated_packet_lane_uses_ready_replacement() {
        tokio::time::timeout(HANG_LIMIT, async {
            let mut endpoints = Vec::new();
            let mut carriers = std::collections::VecDeque::new();
            let peer = Tasks::new();
            let (seen, mut received) = tokio::sync::mpsc::channel(3);
            for index in 0..2 {
                let (outgoing, incoming, endpoint) =
                    super::super::lifecycle_tests::quic_pair(16).await;
                carriers.push_back(outgoing);
                endpoints.push(endpoint);
                let seen = seen.clone();
                peer.spawn(async move {
                    let mut driver: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                        .build(h3_quinn::Connection::new(incoming))
                        .await
                        .unwrap();
                    while let Ok(Some(resolver)) = driver.accept().await {
                        let (_, mut stream) = resolver.resolve_request().await.unwrap();
                        while stream.recv_data().await.unwrap().is_some() {}
                        stream.send_response(http::Response::new(())).await.unwrap();
                        stream.finish().await.unwrap();
                        seen.send(index).await.unwrap();
                    }
                });
            }
            let dialer = Arc::new(QuicDialer {
                carriers: parking_lot::Mutex::new(carriers),
                key: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "pool":{"max_connections":1,"rotate_after_requests":1,
                    "rotate_after_secs":-1,"rotate_after_sessions":-1}}),
                XhttpVersion::H3,
                XhttpMode::PacketUp,
            );
            let lane = client
                .lease(&route, false, Session::default())
                .await
                .unwrap();
            let (upload, mut writer) = spawn_packets(&client, route.clone(), lane, "session");
            writer.write_all(b"a").await.unwrap();
            writer.flush().await.unwrap();
            assert_eq!(received.recv().await.unwrap(), 0);
            writer.write_all(b"b").await.unwrap();
            writer.flush().await.unwrap();
            assert_eq!(received.recv().await.unwrap(), 0);
            while !client.slots.lock().iter().any(|slot| {
                slot.carrier.get().is_some_and(|carrier| !carrier.rotated()) && slot.active() == 0
            }) {
                tokio::task::yield_now().await;
            }
            writer.write_all(b"c").await.unwrap();
            writer.shutdown().await.unwrap();
            upload.await.unwrap().unwrap();
            assert_eq!(received.recv().await.unwrap(), 1);
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h3_rotated_lane_does_not_wait_for_held_stream_credit() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (old_outgoing, _old_incoming, _old_endpoint) =
                super::super::lifecycle_tests::quic_pair(1).await;
            let (new_outgoing, new_incoming, _new_endpoint) =
                super::super::lifecycle_tests::quic_pair(1).await;
            let route: Arc<dyn CarrierDialer> = Arc::new(QuicDialer {
                carriers: parking_lot::Mutex::new([old_outgoing, new_outgoing].into()),
                key: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
            });
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "pool":{"max_connections":2,"rotate_after_requests":-1,
                    "rotate_after_secs":5,"rotate_after_sessions":-1}}),
                XhttpVersion::H3,
                XhttpMode::PacketUp,
            );
            let peer = Tasks::new();
            peer.spawn(async move {
                let mut driver: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                    .build(h3_quinn::Connection::new(new_incoming))
                    .await
                    .unwrap();
                let (_, mut stream) = loop {
                    let resolver = driver.accept().await.unwrap().unwrap();
                    if let Ok(pair) = resolver.resolve_request().await {
                        break pair;
                    }
                };
                while stream.recv_data().await.unwrap().is_some() {}
                stream.send_response(http::Response::new(())).await.unwrap();
                stream.finish().await.unwrap();
                std::future::pending::<()>().await;
            });
            let mut lane = client
                .lease(&route, false, Session::default())
                .await
                .unwrap();
            let _only_credit = lane.reservation.take().unwrap();
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::time::resume();
            let (upload, mut writer) = spawn_packets(&client, route, lane, "session");
            writer.write_all(b"a").await.unwrap();
            writer.shutdown().await.unwrap();
            upload.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h3_returned_credit_sends_old_post_while_replacement_hangs() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (old_outgoing, old_incoming, old_endpoint) =
                super::super::lifecycle_tests::quic_pair(1).await;
            let (new_outgoing, new_incoming, new_endpoint) =
                super::super::lifecycle_tests::quic_pair(1).await;
            let (started, _attempts) = tokio::sync::mpsc::unbounded_channel();
            let release = Arc::new(tokio::sync::Notify::new());
            let dialer = Arc::new(HangingQuicDialer {
                carriers: parking_lot::Mutex::new([old_outgoing, new_outgoing].into()),
                key: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                started,
                release,
            });
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "pool":{"max_connections":1,"rotate_after_requests":-1,
                    "rotate_after_secs":5,"rotate_after_sessions":-1}}),
                XhttpVersion::H3,
                XhttpMode::PacketUp,
            );
            let peer = Tasks::new();
            let (seen, received) = tokio::sync::oneshot::channel();
            peer.spawn(async move {
                let mut driver: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                    .build(h3_quinn::Connection::new(old_incoming))
                    .await
                    .unwrap();
                let (_, mut stream) = loop {
                    let resolver = driver.accept().await.unwrap().unwrap();
                    if let Ok(pair) = resolver.resolve_request().await {
                        break pair;
                    }
                };
                while stream.recv_data().await.unwrap().is_some() {}
                stream.send_response(http::Response::new(())).await.unwrap();
                stream.finish().await.unwrap();
                seen.send(()).unwrap();
                std::future::pending::<()>().await;
            });
            let mut lane = client
                .lease(&route, false, Session::default())
                .await
                .unwrap();
            let only_credit = lane.reservation.take().unwrap();
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::time::resume();
            let (upload, mut writer) = spawn_packets(&client, route, lane, "session");
            writer.write_all(b"a").await.unwrap();
            drop(only_credit);
            writer.flush().await.unwrap();
            received.await.unwrap();
            writer.shutdown().await.unwrap();
            upload.await.unwrap().unwrap();
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
            drop((old_endpoint, new_endpoint, new_incoming));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rotated_upload_finds_its_replacement_after_a_long_pause() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, received, server) = h2_server().await;
            let recorded = record_h2_requests(received, &server);
            let client = rotation_client(
                json!({"sc_min_posts_interval_ms":1,
                    "pool":{"max_connections":1,"idle_timeout_secs":1,
                    "rotate_after_requests":2,"rotate_after_secs":-1,
                    "rotate_after_sessions":1}}),
                XhttpVersion::H2,
                XhttpMode::PacketUp,
            );
            let dialer = rotation_dialer(address);
            let route: Arc<dyn CarrierDialer> = dialer.clone();
            let lane = unreserved_upload(&client, &route).await;
            let (upload, mut writer) = spawn_packets(&client, route, lane, "session");
            for count in 1..=3 {
                writer.write_all(b"a").await.unwrap();
                writer.flush().await.unwrap();
                while recorded.lock().len() < count {
                    tokio::task::yield_now().await;
                }
            }
            while !client
                .slots
                .lock()
                .iter()
                .any(|slot| slot.carrier.get().is_some() && slot.active() == 0)
            {
                tokio::task::yield_now().await;
            }
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::time::resume();
            writer.write_all(b"b").await.unwrap();
            writer.shutdown().await.unwrap();
            upload.await.unwrap().unwrap();
            let connections: Vec<_> = recorded.lock().iter().map(|r| r.connection).collect();
            assert_eq!(connections, [0, 0, 0, 1]);
            assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h1_packet_up_gives_up_a_hanging_redial() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (address, recorded, _server) = h1_server().await;
            let (started, mut attempts) = tokio::sync::mpsc::unbounded_channel();
            let route: Arc<dyn CarrierDialer> = Arc::new(HangingDialer {
                address,
                route: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                started,
                release: Arc::new(tokio::sync::Notify::new()),
                failures: AtomicUsize::new(0),
            });
            let client = rotation_client(
                json!({"sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
                    "pool":{"rotate_after_requests":1,"rotate_after_secs":-1}}),
                XhttpVersion::H1,
                XhttpMode::PacketUp,
            );
            let lane = unreserved_upload(&client, &route).await;
            let (upload, mut writer) = spawn_packets(&client, route, lane, "session");
            writer.write_all(b"abc").await.unwrap();
            writer.shutdown().await.unwrap();
            attempts.recv().await.unwrap();
            tokio::time::pause();
            tokio::time::advance(H1_REDIAL_TIMEOUT).await;
            tokio::time::resume();
            upload.await.unwrap().unwrap();
            let mut recorded = recorded.lock();
            assert!(recorded.iter().all(|record| record.connection == 0));
            assert_packet_order(&mut recorded, b"abc");
        })
        .await
        .unwrap();
    }
    #[test]
    fn tls_connector_preserves_key_exchange_policy() {
        let resolver = Arc::new(crate::resolver::NativeResolver::new());
        for (groups, expected) in [
            (json!(["X25519"]), vec![NamedGroup::X25519]),
            (json!(["X25519MLKEM768"]), vec![NamedGroup::X25519MLKEM768]),
            (
                json!(["SecP256r1MLKEM768", "X25519"]),
                vec![NamedGroup::secp256r1MLKEM768, NamedGroup::X25519],
            ),
        ] {
            for (version, alpn) in [("h1", b"http/1.1".as_slice()), ("h2", b"h2")] {
                let config = crate::config::test_support::from_json(json!({
                    "address":"localhost:443", "protocol":{
                        "type":"tls", "verify":false, "key_exchange_groups":groups,
                        "protocol":{"type":"xhttp", "http_version":version,
                            "protocol":{"type":"socks"}}
                    }
                }))
                .unwrap();
                let (client, _) = super::super::connector::build(&config, resolver.clone())
                    .unwrap()
                    .unwrap();
                let Security::Tls { config, .. } = &client.security else {
                    panic!("expected TLS carrier");
                };
                assert_eq!(
                    config
                        .crypto_provider()
                        .kx_groups
                        .iter()
                        .map(|g| g.name())
                        .collect::<Vec<_>>(),
                    expected
                );
                assert_eq!(config.alpn_protocols, [alpn]);
            }
        }
    }
}
