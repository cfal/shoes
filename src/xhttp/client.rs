use std::{
    io,
    sync::{
        Arc, Weak,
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
        MAX_PADDING_BYTES, ResolvedXhttpClientConfig, XhttpMode, XhttpPaddingMethod, XhttpVersion,
    },
    resources::{Budget, BudgetPermit},
    tcp::carrier_dialer::{CarrierDialer, RouteKey},
};

/// Pause between attempts to replace a rotated connection that still works.
const REPLACE_RETRY: Duration = Duration::from_secs(30);
/// The old connection still works, so a slow H1 redial must not hold the upload.
const H1_REDIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// How a proxied session connects.
struct Route {
    dialer: Arc<dyn CarrierDialer>,
    /// The connection that the session used last.
    last: parking_lot::Mutex<Weak<Slot>>,
    /// Dials that replace a rotated connection. They end with the session's upload.
    dials: Tasks,
}

impl Route {
    fn new(dialer: Arc<dyn CarrierDialer>) -> Self {
        Self {
            dialer,
            last: Default::default(),
            dials: Tasks::new(),
        }
    }
}

struct Slot {
    key: RouteKey,
    _dialer: Arc<dyn CarrierDialer>,
    carrier: OnceCell<Arc<Carrier>>,
    requests: Arc<Semaphore>,
    limit: usize,
    sessions_left: AtomicU32,
    /// The rotated connection that this one was dialed for. It stays pooled while that is in use.
    replaces: Weak<Slot>,
    last_used: parking_lot::Mutex<tokio::time::Instant>,
}

impl Slot {
    fn active(&self) -> usize {
        self.limit - self.requests.available_permits()
    }

    fn permit(self: &Arc<Self>) -> io::Result<Arc<SlotPermit>> {
        let permit = self.requests.clone().try_acquire_owned();
        Ok(Arc::new(SlotPermit {
            _permit: permit.map_err(|_| crate::resources::exhausted())?,
            slot: Some(self.clone()),
        }))
    }

    fn retain(&self, idle: Duration) -> bool {
        // Read before the carrier, which is set before the dial gives up its place.
        let active = self.active() != 0;
        let Some(carrier) = self.carrier.get() else {
            return active;
        };
        self.sessions_left.load(Ordering::Relaxed) != 0
            && !carrier.rotated()
            && (active
                || !carrier.closed()
                    && (self.last_used.lock().elapsed() < idle
                        || self.replaces.strong_count() != 0))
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
    async fn prepare_packet(mut self, client: &Arc<Client>, route: &Route) -> io::Result<Self> {
        let rotated = self.carrier.rotated() && !self.carrier.closed();
        if client.version == XhttpVersion::H1 {
            if self.carrier.closed() {
                self.carrier = client.dial(&route.dialer).await?;
            } else if rotated && !self.carrier.kept() {
                match tokio::time::timeout(H1_REDIAL_TIMEOUT, client.dial(&route.dialer)).await {
                    Ok(Ok(carrier)) => self.carrier = carrier,
                    _ => self.carrier.keep_for(REPLACE_RETRY),
                }
            }
            return Ok(self);
        }
        if self.reservation.is_some() && !self.carrier.closed() {
            return Ok(self);
        }
        if rotated
            && let Some(slot) = &self.slot_permit.slot
            && let Some(replacement) = client.leave_rotated(slot, route)
        {
            return Ok(replacement);
        }
        if let Ok(Some(reservation)) = self.carrier.try_reserve() {
            self.reservation = Some(reservation);
            return Ok(self);
        }
        if rotated {
            // The connection works but has no stream left, so whichever comes first serves.
            tokio::select! {
                Ok(reservation) = self.carrier.reserve() => self.reservation = Some(reservation),
                replacement = client.replacement(route) => if let Some(lane) = replacement {
                    return Ok(lane);
                },
            }
            if !self.carrier.closed() {
                return Ok(self);
            }
        }
        let gate = client.route_gate(route.dialer.route_key());
        let _allocation = gate.lock().await;
        if self.carrier.closed() {
            drop(self);
            return client.lease(route, false).await;
        }
        // No request has been sent; another session may own this carrier's credit.
        Ok(client.lease(route, false).await.unwrap_or(self))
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
                drop(client.slots());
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
        let rotation = self.config.pool.rotation_bounds()?;
        let carrier = tokio::time::timeout(
            Duration::from_secs(self.config.limits.setup_timeout_secs),
            async {
                if self.version == XhttpVersion::H3 {
                    Carrier::quic(dialer.open_quic().await?, header_limit, rotation).await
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
                        rotation,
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
        if carrier.capacity(self.config.limits.request_limit()) == 0 {
            return Err(crate::resources::exhausted());
        }
        Ok(carrier)
    }

    /// Returns the connections that new sessions can use or that are still being dialed.
    fn slots(&self) -> parking_lot::MutexGuard<'_, Vec<Arc<Slot>>> {
        let idle = Duration::from_secs(self.config.pool.idle_timeout_secs);
        let mut slots = self.slots.lock();
        slots.retain(|slot| slot.retain(idle));
        slots
    }

    /// Picks an established connection that is not rotated, first the one the session used last.
    /// That one may have served enough sessions and have left the pool.
    fn established(&self, route: &Route, receive_admission: bool) -> Option<Lease> {
        let slots = self.slots();
        let last = route.last.lock().upgrade().filter(|slot| {
            let carrier = slot.carrier.get();
            carrier.is_some_and(|carrier| !carrier.rotated())
        });
        // A dial can finish right now, and its slot may have served its last session already.
        let pooled = slots.iter().filter(|slot| {
            slot.key == *route.dialer.route_key() && slot.sessions_left.load(Ordering::Relaxed) != 0
        });
        let (slot, lane) = last
            .iter()
            .chain(pooled)
            .find_map(|slot| Some((slot, self.place_on(slot, receive_admission)?)))?;
        if !last.as_ref().is_some_and(|last| Arc::ptr_eq(last, slot)) {
            slot.sessions_left.fetch_sub(1, Ordering::Relaxed);
        }
        *route.last.lock() = Arc::downgrade(slot);
        Some(lane)
    }

    /// Takes a request place. The caller holds the lock on the slots.
    fn place_on(&self, slot: &Arc<Slot>, receive_admission: bool) -> Option<Lease> {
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
            slot_permit: slot.permit().ok()?,
        })
    }

    async fn lease(&self, route: &Route, receive_admission: bool) -> io::Result<Lease> {
        if let Some(lane) = self.established(route, receive_admission) {
            return Ok(lane);
        }
        let (slot, slot_permit) = self.add_slot(&route.dialer, 1, Weak::new())?;
        let carrier = self.dial(&route.dialer).await?;
        let reservation = carrier.try_reserve()?;
        let reservation = Some(reservation.ok_or_else(crate::resources::exhausted)?);
        let download_permit = if receive_admission {
            carrier.admit_download()?
        } else {
            None
        };
        // Publish only after the initializer owns its stream credit.
        assert!(slot.carrier.set(carrier.clone()).is_ok());
        *route.last.lock() = Arc::downgrade(&slot);
        Ok(Lease {
            carrier,
            reservation,
            download_permit,
            slot_permit,
        })
    }

    /// Makes room for a connection that `sessions` already use. It leaves the pool by itself if
    /// the permit is dropped before it has a carrier.
    fn add_slot(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        sessions: u32,
        replaces: Weak<Slot>,
    ) -> io::Result<(Arc<Slot>, Arc<SlotPermit>)> {
        let sessions_limit = wire::sample_limit(self.config.pool.rotation_bounds()?.sessions);
        let mut slots = self.slots();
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
        let slot = Arc::new(Slot {
            key: dialer.route_key().clone(),
            _dialer: dialer.clone(),
            carrier: OnceCell::new(),
            requests: Arc::new(Semaphore::new(limit)),
            limit,
            sessions_left: AtomicU32::new(sessions_limit - sessions),
            replaces,
            last_used: parking_lot::Mutex::new(tokio::time::Instant::now()),
        });
        let permit = slot.permit()?;
        slots.push(slot.clone());
        Ok((slot, permit))
    }

    /// Moves a session from a rotated connection to another established one. If there is none,
    /// starts dialing a replacement, and the session keeps using its connection meanwhile.
    fn leave_rotated(self: &Arc<Self>, rotated: &Arc<Slot>, route: &Route) -> Option<Lease> {
        // Taken before looking for a connection, so that no dial can finish in between.
        let gate = self.route_gate(route.dialer.route_key()).try_lock_owned();
        let lane = self.established(route, false);
        if lane.is_none()
            && let Ok(gate) = gate
            && rotated.carrier.get().is_some_and(|carrier| !carrier.kept())
        {
            let (client, rotated, dialer) = (self.clone(), rotated.clone(), route.dialer.clone());
            route.dials.spawn(async move {
                let _gate = gate;
                let dialed = async {
                    let (slot, _permit) = client.add_slot(&dialer, 0, Arc::downgrade(&rotated))?;
                    let carrier = client.dial(&dialer).await?;
                    assert!(slot.carrier.set(carrier).is_ok());
                    Ok::<_, io::Error>(())
                };
                let _ = dialed.await;
                // Also after a success, because an H3 connection can come without a free stream.
                if let Some(carrier) = rotated.carrier.get() {
                    carrier.keep_for(REPLACE_RETRY);
                }
            });
        }
        lane
    }

    /// Waits for the dial that `leave_rotated` started, if there is one.
    async fn replacement(&self, route: &Route) -> Option<Lease> {
        let gate = self.route_gate(route.dialer.route_key());
        let _allocation = gate.lock().await;
        self.established(route, false)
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
        let route = Route::new(dialer);
        let lanes = tokio::time::timeout(
            Duration::from_secs(self.config.limits.setup_timeout_secs),
            async {
                // Serialize same-route batches without blocking healthy routes on another route's dial.
                let gate = if self.version != XhttpVersion::H1 {
                    Some(self.route_gate(route.dialer.route_key()))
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
                        let dialer = &route.dialer;
                        async move {
                            Ok::<_, io::Error>(Lease {
                                carrier: self.dial(dialer).await?,
                                reservation: None,
                                download_permit: None,
                                slot_permit: permit,
                            })
                        }
                    }))
                    .await?
                } else {
                    let mut lanes = Vec::new();
                    for index in 0..count {
                        let receive_admission = index == 0 && self.config.pool.h2_receive_admission;
                        lanes.push(self.lease(&route, receive_admission).await?);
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
                    route,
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
        route: Route,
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
                    .upload(upload.unwrap(), route, upload_reader, &session, memory)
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
        route: Route,
        reader: Reader,
        session: &str,
        memory: Memory,
    ) -> io::Result<()> {
        let tasks = Tasks::new();
        if self.mode == XhttpMode::PacketUp {
            return self
                .packets(lane, route, reader, session, memory, &tasks)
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
        route: Route,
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
        let mut uploader = Uploader::new(
            lane,
            reader,
            max_packet_bytes,
            concurrency,
            self.config.packet_pipeline_depth as u64,
            h1_lookahead,
            self.config.limits.session_byte_limit(),
        );
        while let Some(mut packet) = uploader.next_packet().await? {
            let (post, uploaded) = uploader
                .prepare_post(self, &route, session, &mut packet)
                .await?;
            uploader
                .inflight
                .push(post.send(self, &route, &memory, tasks));
            uploader.wait_written(uploaded).await?;
        }
        Ok(())
    }

    async fn packet_lane(self: &Arc<Self>, route: &Route) -> io::Result<Lease> {
        let last = route.last.lock().upgrade();
        if let Some(slot) = last
            && let Some(carrier) = slot.carrier.get()
            && carrier.rotated()
            && !carrier.closed()
        {
            let own = || {
                let _slots = self.slots.lock();
                self.place_on(&slot, false)
            };
            if let Some(lane) = self.leave_rotated(&slot, route).or_else(own) {
                return Ok(lane);
            }
            // The caller also waits for a place on the connection that it has.
            let replacement = self.replacement(route).await;
            return replacement.ok_or_else(crate::resources::exhausted);
        }
        let gate = self.route_gate(route.dialer.route_key());
        let _allocation = gate.lock().await;
        self.lease(route, false).await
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
    async fn lane(&mut self, client: &Arc<Client>, route: &Route) -> io::Result<Lease> {
        if let Some(lane) = self.idle_lane.take() {
            return Ok(lane);
        }
        let result = tokio::select! {
            result = client.packet_lane(route) => match result {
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
        route: &Route,
        session: &str,
        packet: &mut Packet,
    ) -> io::Result<(Post, tokio::sync::oneshot::Receiver<()>)> {
        // H1 stages one bounded successor while its existing lane awaits the ACK.
        if client.version == XhttpVersion::H1 {
            self.drain().await?;
        }
        self.progress(tokio::time::sleep_until(self.next_post_at))
            .await?;
        let (request_permit, byte_permit) = self.permits(&client.requests, packet.size).await?;
        let lane = self.lane(client, route).await?;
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
        route: &Route,
        memory: &Memory,
        tasks: &Tasks,
    ) -> Completion<Lease> {
        let mut lane = self.lane.prepare_packet(client, route).await?;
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

    #[derive(Clone, Copy, PartialEq)]
    enum Dial {
        Connect,
        Refuse,
        Hang,
    }

    /// A complete request. Dropping it sends an empty response.
    struct Received {
        connection: usize,
        path: String,
        body: bytes::Bytes,
        reply: tokio::sync::oneshot::Sender<&'static [u8]>,
    }

    /// Dials in-memory connections to a server that passes its requests to the test.
    struct Peer {
        version: XhttpVersion,
        route: RouteKey,
        dial: tokio::sync::watch::Sender<Dial>,
        dials: AtomicUsize,
        received: tokio::sync::mpsc::UnboundedSender<Received>,
        /// Every open connection holds a clone.
        open: Arc<()>,
    }

    impl std::fmt::Debug for Peer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Peer").finish_non_exhaustive()
        }
    }

    #[async_trait::async_trait]
    impl CarrierDialer for Peer {
        fn route_key(&self) -> &RouteKey {
            &self.route
        }

        async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
            use http_body_util::{BodyExt as _, Full};
            use hyper::server::conn::{http1, http2};
            use hyper_util::rt::{TokioExecutor, TokioIo};

            let connection = self.dials.fetch_add(1, Ordering::Relaxed);
            let mut dial = self.dial.subscribe();
            if *dial.wait_for(|dial| *dial != Dial::Hang).await.unwrap() == Dial::Refuse {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            let (client, server) = tokio::io::duplex(65536);
            let received = self.received.clone();
            let service =
                hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                    let received = received.clone();
                    async move {
                        let path = request.uri().path().rsplit('/').next().unwrap().to_owned();
                        let body = request.into_body().collect().await?.to_bytes();
                        let (reply, response) = tokio::sync::oneshot::channel();
                        let _ = received.send(Received {
                            connection,
                            path,
                            body,
                            reply,
                        });
                        let body = bytes::Bytes::from_static(response.await.unwrap_or_default());
                        Ok::<_, hyper::Error>(http::Response::new(Full::new(body)))
                    }
                });
            let (version, open) = (self.version, self.open.clone());
            tokio::spawn(async move {
                let _open = open;
                let server = TokioIo::new(server);
                let _ = if version == XhttpVersion::H1 {
                    let connection = http1::Builder::new().serve_connection(server, service);
                    connection.await
                } else {
                    let builder = http2::Builder::new(TokioExecutor::new());
                    builder.serve_connection(server, service).await
                };
            });
            Ok(Box::new(client))
        }
    }

    type Requests = tokio::sync::mpsc::UnboundedReceiver<Received>;

    /// Returns a client that sends every byte in its own POST and rotates as `pool` says.
    fn rotation_client(
        version: XhttpVersion,
        mode: XhttpMode,
        max_requests: usize,
        pool: serde_json::Value,
    ) -> Arc<Client> {
        let mut config = json!({
            "sc_max_each_post_bytes":1, "sc_min_posts_interval_ms":1,
            "limits":{"max_requests_per_connection":max_requests},
            "pool":{"max_connections":1,"rotate_after_requests":-1,"rotate_after_secs":-1},
            "protocol":{"type":"socks"}
        });
        let pool = pool.as_object().unwrap().clone();
        config["pool"].as_object_mut().unwrap().extend(pool);
        Arc::new(
            Client::new(
                crate::config::test_support::from_json(config).unwrap(),
                NetLocation::from_str("localhost:80", None).unwrap(),
                "localhost".into(),
                version,
                mode,
                Security::Plain,
            )
            .unwrap(),
        )
    }

    fn peer(version: XhttpVersion) -> (Arc<Peer>, Requests) {
        let (received, requests) = tokio::sync::mpsc::unbounded_channel();
        let peer = Peer {
            version,
            route: RouteKey(vec![1]),
            dial: tokio::sync::watch::channel(Dial::Connect).0,
            dials: AtomicUsize::new(0),
            received,
            open: Arc::new(()),
        };
        (Arc::new(peer), requests)
    }

    /// Sends one byte and returns its POST, which stays unanswered until it is dropped.
    async fn post(stream: &mut Stream, requests: &mut Requests) -> Received {
        post_byte(stream, requests, b'x').await
    }

    async fn post_byte(stream: &mut Stream, requests: &mut Requests, byte: u8) -> Received {
        let request = async {
            stream.write_all(&[byte]).await.unwrap();
            stream.flush().await.unwrap();
            requests.recv().await.unwrap()
        };
        let request = tokio::time::timeout(Duration::from_secs(20), request).await;
        let request = request.expect("the POST was not sent");
        assert_eq!(request.body, [byte].as_slice());
        request
    }

    async fn until(condition: impl Fn() -> bool) {
        let wait = async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(HANG_LIMIT, wait).await.unwrap();
    }

    fn replaced(client: &Client) -> bool {
        let slots = client.slots();
        slots.iter().any(|slot| slot.carrier.get().is_some())
    }

    /// Publishes the connection of another session's dial while the pool is being searched.
    struct Publisher {
        route: RouteKey,
        slot: Arc<Slot>,
        dialed: parking_lot::Mutex<Option<(Arc<Carrier>, Arc<SlotPermit>)>>,
    }

    impl std::fmt::Debug for Publisher {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Publisher").finish_non_exhaustive()
        }
    }

    #[async_trait::async_trait]
    impl CarrierDialer for Publisher {
        fn route_key(&self) -> &RouteKey {
            if let Some((carrier, _permit)) = self.dialed.lock().take() {
                assert!(self.slot.carrier.set(carrier).is_ok());
            }
            &self.route
        }

        async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn finished_dial_of_the_last_session_is_not_shared() {
        let (peer, _requests) = peer(XhttpVersion::H2);
        let client = rotation_client(
            XhttpVersion::H2,
            XhttpMode::PacketUp,
            250,
            json!({"rotate_after_sessions":1}),
        );
        let dialer: Arc<dyn CarrierDialer> = peer.clone();
        let (slot, permit) = client.add_slot(&dialer, 1, Weak::new()).unwrap();
        let carrier = client.dial(&dialer).await.unwrap();
        let route = Route::new(Arc::new(Publisher {
            route: peer.route.clone(),
            slot: slot.clone(),
            dialed: parking_lot::Mutex::new(Some((carrier, permit))),
        }));
        assert!(client.established(&route, false).is_none());
        assert!(slot.carrier.get().is_some());
        assert_eq!(slot.sessions_left.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn pending_dials_keep_their_connection_places() {
        uploader_case(async {
            let (first, _requests) = peer(XhttpVersion::H2);
            let (mut second, _) = peer(XhttpVersion::H2);
            let (mut third, _) = peer(XhttpVersion::H2);
            Arc::get_mut(&mut second).unwrap().route = RouteKey(vec![2]);
            Arc::get_mut(&mut third).unwrap().route = RouteKey(vec![3]);
            second.dial.send_replace(Dial::Hang);
            third.dial.send_replace(Dial::Hang);
            let client = rotation_client(
                XhttpVersion::H2,
                XhttpMode::StreamOne,
                250,
                json!({"rotate_after_sessions":1}),
            );
            let _stream = client.open(first.clone()).await.unwrap();
            let opening = {
                let client = client.clone();
                let second = second.clone();
                tokio::spawn(async move { client.open(second).await })
            };
            until(|| second.dials.load(Ordering::Relaxed) == 1).await;
            let result = tokio::select! {
                result = client.open(third.clone()) => result,
                _ = until(|| third.dials.load(Ordering::Relaxed) != 0) => {
                    panic!("a pending dial lost its pool place")
                }
            };
            assert!(result.is_err());
            assert_eq!(second.dials.load(Ordering::Relaxed), 1);
            assert_eq!(third.dials.load(Ordering::Relaxed), 0);
            opening.abort();
            let _ = opening.await;
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn new_sessions_avoid_rotated_connections() {
        for (mode, limit, value) in [
            (XhttpMode::StreamOne, "rotate_after_requests", json!(2)),
            // The upper end is excluded.
            (XhttpMode::StreamOne, "rotate_after_requests", json!("2-3")),
            (XhttpMode::StreamOne, "rotate_after_secs", json!(5)),
            // Both legs and all requests of a session count once.
            (XhttpMode::PacketUp, "rotate_after_sessions", json!(2)),
        ] {
            let (peer, requests) = peer(XhttpVersion::H2);
            drop(requests);
            let client = rotation_client(XhttpVersion::H2, mode, 250, json!({limit:value}));
            for (index, dials) in [1, 1, 2, 2, 3].into_iter().enumerate() {
                let mut stream = client.open(peer.clone()).await.unwrap();
                stream.write_all(b"abc").await.unwrap();
                stream.shutdown().await.unwrap();
                stream.read_to_end(&mut Vec::new()).await.unwrap();
                tokio::time::sleep(Duration::from_secs(3)).await;
                if limit == "rotate_after_secs" && index % 2 == 1 {
                    until(|| client.slots.lock().is_empty()).await;
                }
                assert_eq!(peer.dials.load(Ordering::Relaxed), dials, "{limit}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn upload_moves_when_the_replacement_has_room() {
        let (peer, mut requests) = peer(XhttpVersion::H2);
        let client = rotation_client(
            XhttpVersion::H2,
            XhttpMode::PacketUp,
            3,
            json!({"rotate_after_requests":2}),
        );
        let mut stream = client.open(peer.clone()).await.unwrap();
        let download = requests.recv().await.unwrap();
        peer.dial.send_replace(Dial::Hang);
        // Neither an unanswered POST nor the hanging dial holds up the next one.
        let first = post(&mut stream, &mut requests).await;
        let second = post(&mut stream, &mut requests).await;
        until(|| peer.dials.load(Ordering::Relaxed) == 2).await;
        assert_eq!((first.connection, second.connection), (0, 0));
        drop((first, second));
        assert_eq!(post(&mut stream, &mut requests).await.connection, 0);
        peer.dial.send_replace(Dial::Connect);
        until(|| replaced(&client)).await;
        let places = client.slots()[0].requests.clone();
        let others = places.try_acquire_many_owned(3).unwrap();
        assert_eq!(post(&mut stream, &mut requests).await.connection, 0);
        drop(others);
        assert_eq!(post(&mut stream, &mut requests).await.connection, 1);
        download.reply.send(b"after").unwrap();
        stream.shutdown().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"after");
        assert_eq!(peer.dials.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_replacement_is_retried_after_a_pause() {
        let (peer, mut requests) = peer(XhttpVersion::H2);
        let client = rotation_client(
            XhttpVersion::H2,
            XhttpMode::PacketUp,
            2,
            json!({"rotate_after_requests":2}),
        );
        let mut stream = client.open(peer.clone()).await.unwrap();
        let _download = requests.recv().await.unwrap();
        peer.dial.send_replace(Dial::Refuse);
        let mut last = post(&mut stream, &mut requests).await;
        // The next upload dials at once.
        let refused = tokio::time::Instant::now();
        for _ in 0..3 {
            // The connection has no place for this one before the last one is answered.
            let answer = async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                drop(last);
            };
            (last, ()) = tokio::join!(post(&mut stream, &mut requests), answer);
            assert_eq!(last.connection, 0);
        }
        drop(last);
        assert_eq!(peer.dials.load(Ordering::Relaxed), 2);
        peer.dial.send_replace(Dial::Connect);
        for (seconds, dials) in [(29, 2), (31, 3)] {
            tokio::time::sleep_until(refused + Duration::from_secs(seconds)).await;
            assert_eq!(post(&mut stream, &mut requests).await.connection, 0);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(peer.dials.load(Ordering::Relaxed), dials);
        }
        until(|| replaced(&client)).await;
        assert_eq!(post(&mut stream, &mut requests).await.connection, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn closed_session_ends_its_background_dial() {
        let (peer, mut requests) = peer(XhttpVersion::H2);
        let client = rotation_client(
            XhttpVersion::H2,
            XhttpMode::PacketUp,
            250,
            json!({"rotate_after_requests":2}),
        );
        let mut stream = client.open(peer.clone()).await.unwrap();
        let _download = requests.recv().await.unwrap();
        peer.dial.send_replace(Dial::Hang);
        post(&mut stream, &mut requests).await;
        post(&mut stream, &mut requests).await;
        until(|| peer.dials.load(Ordering::Relaxed) == 2).await;
        drop(stream);
        let opening = client.open(peer.clone());
        let opened = tokio::time::timeout(Duration::from_secs(1), opening).await;
        assert!(opened.is_err());
        assert_eq!(peer.dials.load(Ordering::Relaxed), 3);
        let released = Arc::downgrade(&client);
        drop(client);
        until(|| released.strong_count() == 0).await;
    }

    #[tokio::test(start_paused = true)]
    async fn rotations_go_on_during_a_long_download() {
        let (peer, mut requests) = peer(XhttpVersion::H2);
        let client = rotation_client(
            XhttpVersion::H2,
            XhttpMode::PacketUp,
            250,
            json!({"idle_timeout_secs":1,"rotate_after_requests":2,"rotate_after_sessions":1}),
        );
        let mut stream = client.open(peer.clone()).await.unwrap();
        let _download = requests.recv().await.unwrap();
        for (sequence, connection) in [0, 0, 1, 1, 1, 2, 2, 2, 3].into_iter().enumerate() {
            let request = post_byte(&mut stream, &mut requests, sequence as u8).await;
            assert_eq!(request.path, sequence.to_string());
            assert_eq!(request.connection, connection);
            drop(request);
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let open = Arc::strong_count(&peer.open) - 1;
        assert_eq!(
            open, 2,
            "only the download and the upload need a connection"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn session_counts_once_per_connection() {
        let (peer, mut requests) = peer(XhttpVersion::H2);
        let client = rotation_client(
            XhttpVersion::H2,
            XhttpMode::PacketUp,
            2,
            json!({"max_connections":2,"rotate_after_sessions":2}),
        );
        let mut stream = client.open(peer.clone()).await.unwrap();
        let _download = requests.recv().await.unwrap();
        let first = post(&mut stream, &mut requests).await;
        let second = post(&mut stream, &mut requests).await;
        drop(first);
        let third = post(&mut stream, &mut requests).await;
        let fourth = post(&mut stream, &mut requests).await;
        let connections = [second, third, fourth].map(|request| request.connection);
        assert_eq!(connections, [1, 0, 1]);
        let slots = client.slots();
        let left = slots
            .iter()
            .map(|slot| slot.sessions_left.load(Ordering::Relaxed));
        assert_eq!(left.collect::<Vec<_>>(), [1, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn used_up_connection_still_serves_its_session() {
        let (peer, mut requests) = peer(XhttpVersion::H2);
        let client = rotation_client(
            XhttpVersion::H2,
            XhttpMode::PacketUp,
            250,
            json!({"rotate_after_sessions":1}),
        );
        let mut stream = client.open(peer.clone()).await.unwrap();
        let _download = requests.recv().await.unwrap();
        let first = post(&mut stream, &mut requests).await;
        let second = post(&mut stream, &mut requests).await;
        assert_eq!((first.connection, second.connection), (0, 0));
        let _other = client.open(peer.clone()).await.unwrap();
        assert_eq!(requests.recv().await.unwrap().connection, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn h1_upload_redials_or_keeps_its_rotated_connection() {
        for (limit, value, dial, connections) in [
            ("rotate_after_requests", 2, Dial::Connect, [1, 1, 2, 2]),
            ("rotate_after_secs", 5, Dial::Connect, [1, 1, 2, 2]),
            ("rotate_after_requests", 2, Dial::Refuse, [1; 4]),
            ("rotate_after_requests", 2, Dial::Hang, [1; 4]),
        ] {
            let (peer, mut requests) = peer(XhttpVersion::H1);
            let client = rotation_client(
                XhttpVersion::H1,
                XhttpMode::PacketUp,
                250,
                json!({limit:value}),
            );
            let mut stream = client.open(peer.clone()).await.unwrap();
            assert_eq!(requests.recv().await.unwrap().connection, 0);
            let hangs = matches!(dial, Dial::Hang);
            peer.dial.send_replace(dial);
            for (sequence, connection) in connections.into_iter().enumerate() {
                let started = tokio::time::Instant::now();
                let request = post_byte(&mut stream, &mut requests, sequence as u8).await;
                // Only the first upload after the limit waits for a dial, and not for long.
                let waited = if hangs && sequence == 2 { 5 } else { 0 };
                assert_eq!(started.elapsed().as_millis() / 100, waited * 10);
                assert_eq!(request.path, sequence.to_string());
                assert_eq!(request.connection, connection);
                drop(request);
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            assert_eq!(peer.dials.load(Ordering::Relaxed), 3);
        }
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
        hang_from: usize,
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
            let dial = self
                .opens
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            if dial >= self.hang_from {
                std::future::pending::<()>().await;
            }
            Ok(self
                .carriers
                .lock()
                .pop_front()
                .expect("unexpected additional dial"))
        }
    }

    type H3Requests = tokio::sync::mpsc::UnboundedReceiver<(usize, String, Vec<u8>)>;

    fn h3_peers(servers: impl IntoIterator<Item = quinn::Connection>) -> (Tasks, H3Requests) {
        let tasks = Tasks::new();
        let (seen, received) = tokio::sync::mpsc::unbounded_channel();
        for (index, server) in servers.into_iter().enumerate() {
            let seen = seen.clone();
            tasks.spawn(async move {
                let mut driver: h3::server::Connection<_, bytes::Bytes> = h3::server::builder()
                    .build(h3_quinn::Connection::new(server))
                    .await
                    .unwrap();
                while let Ok(Some(resolver)) = driver.accept().await {
                    // A dropped reservation or raw credit probe is an empty stream.
                    let Ok((request, mut stream)) = resolver.resolve_request().await else {
                        continue;
                    };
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
                    let _ = seen.send((index, request.uri().path().to_owned(), body));
                }
            });
        }
        (tasks, received)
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
                hang_from: usize::MAX,
            });
            let initialized = client.lease(&Route::new(dialer.clone()), true).await;
            if exhausted {
                assert!(initialized.is_err());
                assert!(client.slots().is_empty());
            } else {
                let lane = initialized.unwrap();
                assert!(lane.reservation.is_some());
                assert!(client.lease(&Route::new(dialer), true).await.is_err());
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
                hang_from: usize::MAX,
            });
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
            let route = Route::new(dialer.clone());
            let download = client
                .lease(&Route::new(dialer.clone()), true)
                .await
                .unwrap();
            let upload = client.lease(&route, false).await.unwrap();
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
    async fn h3_replacement_without_a_stream_keeps_old_connection() {
        tokio::time::timeout(HANG_LIMIT, async {
            let (old, old_server, _old_endpoint) =
                super::super::lifecycle_tests::quic_pair(10).await;
            let (new, new_server, _new_endpoint) =
                super::super::lifecycle_tests::quic_pair(2).await;
            let replacement = new.connection.clone();
            let replacement_server = new_server.clone();
            let occupied = [
                replacement.open_bi().await.unwrap(),
                replacement.open_bi().await.unwrap(),
            ];
            let (_peer, mut received) = h3_peers([old_server, new_server]);
            let dialer = Arc::new(QuicDialer {
                carriers: parking_lot::Mutex::new([old, new].into()),
                key: RouteKey(vec![1]),
                opens: AtomicUsize::new(0),
                hang_from: 3,
            });
            let client = rotation_client(
                XhttpVersion::H3,
                XhttpMode::PacketUp,
                250,
                json!({"rotate_after_secs":5}),
            );
            let route = Route::new(dialer.clone());
            let mut lane = client.lease(&route, false).await.unwrap();
            lane.reservation.take();
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::time::resume();
            let memory = Memory::new(client.memory.clone(), None);
            let (mut writer, reader) = pipe(memory.clone());
            let tasks = Tasks::new();
            let upload = client.packets(lane, route, reader, "session", memory, &tasks);
            let application = async {
                for (sequence, byte) in b"abc".iter().enumerate() {
                    writer.write_all(&[*byte]).await.unwrap();
                    assert_eq!(
                        received.recv().await.unwrap(),
                        (0, format!("/session/{sequence}"), vec![*byte])
                    );
                    if sequence == 0 {
                        until(|| replaced(&client)).await;
                    }
                }
                assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
                // One update allows two more streams, so that the probe leaves one for the POST.
                replacement_server.set_max_concurrent_bi_streams(4u32.into());
                drop(replacement.open_bi().await.unwrap());
                drop(occupied);
                writer.write_all(b"d").await.unwrap();
                assert_eq!(
                    received.recv().await.unwrap(),
                    (1, "/session/3".into(), b"d".to_vec())
                );
                writer.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(upload, application);
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn h3_rotated_upload_waits_for_a_stream_or_a_replacement() {
        for replaced in [false, true] {
            tokio::time::timeout(HANG_LIMIT, async {
                let (old, old_server, _old_endpoint) =
                    super::super::lifecycle_tests::quic_pair(1).await;
                let (new, new_server, _new_endpoint) =
                    super::super::lifecycle_tests::quic_pair(1).await;
                let (_peer, mut received) = h3_peers([old_server, new_server]);
                let dialer = Arc::new(QuicDialer {
                    carriers: parking_lot::Mutex::new([old, new].into()),
                    key: RouteKey(vec![1]),
                    opens: AtomicUsize::new(0),
                    hang_from: if replaced { usize::MAX } else { 2 },
                });
                let client = rotation_client(
                    XhttpVersion::H3,
                    XhttpMode::PacketUp,
                    250,
                    json!({"rotate_after_secs":5}),
                );
                let route = Route::new(dialer.clone());
                let mut lane = client.lease(&route, false).await.unwrap();
                let mut only_stream = lane.reservation.take();
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(5)).await;
                tokio::time::resume();
                let memory = Memory::new(client.memory.clone(), None);
                let (mut writer, reader) = pipe(memory.clone());
                let tasks = Tasks::new();
                let upload = client.packets(lane, route, reader, "session", memory, &tasks);
                let application = async {
                    writer.write_all(b"a").await.unwrap();
                    until(|| dialer.opens.load(Ordering::Relaxed) == 2).await;
                    if !replaced {
                        only_stream.take();
                    }
                    writer.shutdown().await.unwrap();
                };
                let (result, ()) = tokio::join!(upload, application);
                result.unwrap();
                assert_eq!(
                    received.recv().await.unwrap(),
                    (
                        if replaced { 1 } else { 0 },
                        "/session/0".into(),
                        b"a".to_vec()
                    )
                );
                assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
            })
            .await
            .unwrap();
        }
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
