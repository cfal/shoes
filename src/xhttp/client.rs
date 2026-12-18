use std::{io, sync::Arc, time::Duration};

use futures::StreamExt;
use http::{Request, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OnceCell, OwnedSemaphorePermit, Semaphore},
};

use super::{
    carrier::{Carrier, ReceiveGuard, Reservation, Timeouts},
    connector::Security,
    stream::{Activity, Body, Event, Memory, Reader, Stream, Tasks, UploadSignal, pipe},
    wire::{self, Path},
};
use crate::{
    address::NetLocation,
    config::xhttp::{
        MAX_PADDING_BYTES, ResolvedXhttpClientConfig, XhttpMode, XhttpPaddingMethod, XhttpVersion,
    },
    resources::Budget,
    tcp::carrier_dialer::{CarrierDialer, RouteKey},
};

struct Slot {
    key: RouteKey,
    _dialer: Arc<dyn CarrierDialer>,
    carrier: OnceCell<Arc<Carrier>>,
    requests: Arc<Semaphore>,
    limit: usize,
    last_used: parking_lot::Mutex<tokio::time::Instant>,
}

impl Slot {
    fn active(&self) -> usize {
        self.limit - self.requests.available_permits()
    }

    fn retain(&self, idle: Duration) -> bool {
        self.active() != 0
            || self.carrier.get().is_some_and(|carrier| !carrier.closed())
                && self.last_used.lock().elapsed() < idle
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
    fn acknowledge(&mut self, (lane, sequence): (Lease, u64)) -> Lease {
        self.completed.insert(sequence);
        while self.completed.remove(&self.next) {
            self.next += 1;
        }
        lane
    }
}

impl Lease {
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
                    Carrier::quic(dialer.open_quic().await?, header_limit).await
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

    async fn lease(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        receive_admission: bool,
    ) -> io::Result<Lease> {
        let (slot, permit) = {
            let mut slots = self.slots.lock();
            let idle = Duration::from_secs(self.config.pool.idle_timeout_secs);
            slots.retain(|slot| slot.retain(idle));
            for slot in slots.iter().filter(|slot| slot.key == *dialer.route_key()) {
                let Some(carrier) = slot.carrier.get() else {
                    continue;
                };
                if slot.active() >= carrier.capacity(self.config.limits.request_limit()) {
                    continue;
                }
                let Ok(Some(reservation)) = carrier.try_reserve() else {
                    continue;
                };
                let download_permit = if receive_admission {
                    let Ok(permit) = carrier.admit_download() else {
                        continue;
                    };
                    permit
                } else {
                    None
                };
                return Ok(Lease {
                    carrier: carrier.clone(),
                    reservation: Some(reservation),
                    download_permit,
                    slot_permit: Arc::new(SlotPermit {
                        _permit: slot
                            .requests
                            .clone()
                            .try_acquire_owned()
                            .map_err(|_| crate::resources::exhausted())?,
                        slot: Some(slot.clone()),
                    }),
                });
            }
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
            slots.push(slot.clone());
            (slot, permit)
        };
        let initialized = async {
            let carrier = self.dial(&slot._dialer).await?;
            if carrier.capacity(self.config.limits.request_limit()) == 0 {
                return Err(crate::resources::exhausted());
            }
            let reservation = carrier
                .try_reserve()?
                .ok_or_else(crate::resources::exhausted)?;
            let download_permit = if receive_admission {
                carrier.admit_download()?
            } else {
                None
            };
            // Publish only after the initializer owns its stream credit.
            assert!(slot.carrier.set(carrier.clone()).is_ok());
            Ok(Lease {
                carrier,
                reservation: Some(reservation),
                download_permit,
                slot_permit: permit,
            })
        }
        .await;
        if initialized.is_err() {
            self.slots.lock().retain(|entry| !Arc::ptr_eq(entry, &slot));
        }
        initialized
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
                        lanes.push(
                            self.lease(
                                &dialer,
                                index == 0 && self.config.pool.h2_receive_admission,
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
        &self,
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
        &self,
        lane: Lease,
        dialer: Arc<dyn CarrierDialer>,
        mut reader: Reader,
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
        let mut window = PacketWindow::default();
        let unacknowledged = Arc::new(Budget::new(self.config.limits.session_byte_limit()));
        let mut inflight = futures::stream::FuturesUnordered::new();
        let mut idle_lane = Some(lane);
        let mut pending = std::collections::VecDeque::new();
        let mut sequence = 0u64;
        let mut next_post_at = tokio::time::Instant::now();
        loop {
            while !h1_lookahead
                && (inflight.len() >= concurrency
                    || sequence - window.next >= self.config.packet_pipeline_depth as u64)
            {
                idle_lane.get_or_insert(window.acknowledge(inflight.next().await.unwrap()?));
            }
            let event = if let Some(event) = pending.pop_front() {
                Some(event)
            } else {
                tokio::select! {
                    event = reader.receiver.recv() => event,
                    done = inflight.next(), if !inflight.is_empty() => {
                        idle_lane.get_or_insert(window.acknowledge(done.unwrap()?));
                        continue;
                    }
                }
            };
            let Some(event) = event else {
                return Err(io::ErrorKind::BrokenPipe.into());
            };
            match event {
                Event::Allocated(data) => {
                    let mut chunks = Vec::new();
                    let mut size = 0;
                    let mut event = Some(Event::Allocated(data));
                    while let Some(item) = event {
                        match item {
                            Event::Allocated(mut data) => {
                                let len = data.len().min(max_packet_bytes - size);
                                data.split_to(len).retain(&mut chunks);
                                size += len;
                                if data.len() != 0 {
                                    pending.push_front(Event::Allocated(data));
                                    break;
                                }
                            }
                            Event::Flush(ack) => {
                                let _ = ack.send(());
                            }
                            barrier => {
                                pending.push_front(barrier);
                                break;
                            }
                        }
                        if size == max_packet_bytes {
                            break;
                        }
                        event = match reader.receiver.try_recv() {
                            Ok(event) => Some(event),
                            Err(_)
                                if tokio::time::Instant::now() < next_post_at
                                    || (h1_lookahead && !inflight.is_empty()) =>
                            {
                                loop {
                                    tokio::select! {
                                        biased;
                                        done = inflight.next(), if !inflight.is_empty() => {
                                            idle_lane.get_or_insert(window.acknowledge(done.unwrap()?));
                                            if tokio::time::Instant::now() >= next_post_at {
                                                break None;
                                            }
                                        }
                                        _ = tokio::time::sleep_until(next_post_at),
                                            if !h1_lookahead || inflight.is_empty() => break None,
                                        event = reader.receiver.recv() => break event,
                                    }
                                }
                            }
                            Err(_) => None,
                        };
                    }
                    // H1 stages one bounded successor while its existing lane awaits the ACK.
                    if self.version == XhttpVersion::H1 {
                        while let Some(result) = inflight.next().await {
                            idle_lane.get_or_insert(window.acknowledge(result?));
                        }
                    }
                    loop {
                        tokio::select! {
                            _ = tokio::time::sleep_until(next_post_at) => break,
                            done = inflight.next(), if !inflight.is_empty() => {
                                idle_lane.get_or_insert(window.acknowledge(done.unwrap()?));
                            }
                        }
                    }
                    let request_permit = loop {
                        let released = self.requests.released();
                        tokio::pin!(released);
                        released.as_mut().enable();
                        if let Some(permit) = self.requests.acquire(1) {
                            break permit;
                        }
                        tokio::select! {
                            _ = released => {},
                            done = inflight.next(), if !inflight.is_empty() => {
                                idle_lane.get_or_insert(window.acknowledge(done.unwrap()?));
                            }
                        }
                    };
                    // Logical credits bound peer-side backlog without retaining sent allocations.
                    let byte_permit = loop {
                        if let Some(permit) = unacknowledged.acquire(size) {
                            break permit;
                        }
                        idle_lane
                            .get_or_insert(window.acknowledge(inflight.next().await.unwrap()?));
                    };
                    let mut lane = if let Some(lane) = idle_lane.take() {
                        lane
                    } else {
                        tokio::select! {
                            result = self.packet_lane(&dialer) => match result {
                                Ok(lane) => lane,
                                Err(_) => window.acknowledge(inflight.next().await.unwrap()?),
                            },
                            done = inflight.next(), if !inflight.is_empty() => window.acknowledge(done.unwrap()?),
                        }
                    };
                    let mut request = if self.config.inline_uplink_data() {
                        let mut payload = Vec::with_capacity(size);
                        for chunk in &chunks {
                            payload.extend_from_slice(chunk.as_ref());
                        }
                        let mut request =
                            self.request(session, Some(sequence), true, Body::Empty)?;
                        wire::inline_payload(&self.config, request.headers_mut(), &payload)?;
                        request
                    } else {
                        let chunks = chunks.into_iter().map(|chunk| chunk.into_bytes()).collect();
                        let mut request =
                            self.request(session, Some(sequence), true, Body::Chunks(chunks))?;
                        request
                            .headers_mut()
                            .insert(http::header::CONTENT_LENGTH, size.into());
                        request
                    };
                    let (written, mut uploaded) = UploadSignal::channel();
                    request.extensions_mut().insert(written);
                    next_post_at = tokio::time::Instant::now()
                        + Duration::from_millis(wire::sample(
                            self.config
                                .sc_min_posts_interval_ms
                                .bounds((30, 30), false)?,
                        ) as u64);
                    let memory = memory.clone();
                    let dialer = dialer.clone();
                    inflight.push(async move {
                        let _request_permit = request_permit;
                        let _byte_permit = byte_permit;
                        if self.version == XhttpVersion::H1 && lane.carrier.closed() {
                            lane.carrier = self.dial(&dialer).await?;
                        }
                        if self.version != XhttpVersion::H1
                            && (lane.reservation.is_none() || lane.carrier.closed())
                        {
                            if let Ok(Some(reservation)) = lane.carrier.try_reserve() {
                                lane.reservation = Some(reservation);
                            } else {
                                let gate = self.route_gate(dialer.route_key());
                                let _allocation = gate.lock().await;
                                if lane.carrier.closed() {
                                    drop(lane);
                                    lane = self.lease(&dialer, false).await?;
                                } else if let Ok(replacement) = self.lease(&dialer, false).await {
                                    // No request has been sent; another session may own this carrier's credit.
                                    lane = replacement;
                                }
                            }
                        }
                        let response = lane.request(self, request, memory, tasks, true).await?;
                        let mut body = response.into_body();
                        if body.read(&mut [0; 1]).await? != 0 {
                            return Err(io::Error::other("nonempty XHTTP packet acknowledgement"));
                        }
                        Ok::<_, io::Error>((lane, sequence))
                    });
                    loop {
                        tokio::select! {
                            result = &mut uploaded => {
                                result.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                                break;
                            },
                            done = inflight.next(), if !inflight.is_empty() => {
                                idle_lane.get_or_insert(window.acknowledge(done.unwrap()?));
                            }
                        }
                    }
                    sequence = sequence
                        .checked_add(1)
                        .ok_or_else(|| io::Error::other("XHTTP sequence exhausted"))?;
                }
                Event::Flush(ack) => {
                    let _ = ack.send(());
                }
                Event::Drain(ack) => {
                    while let Some(result) = inflight.next().await {
                        idle_lane.get_or_insert(window.acknowledge(result?));
                    }
                    let _ = ack.send(());
                }
                Event::Finish => {
                    while let Some(result) = inflight.next().await {
                        result?;
                    }
                    return Ok(());
                }
                Event::Error(error) => return Err(error),
                Event::Data(_) => unreachable!("the public upload writer emits owned allocations"),
            }
        }
    }

    async fn packet_lane(&self, dialer: &Arc<dyn CarrierDialer>) -> io::Result<Lease> {
        let gate = self.route_gate(dialer.route_key());
        let _allocation = gate.lock().await;
        self.lease(dialer, false).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    #[tokio::test]
    async fn completed_download_failure_keeps_separate_stream_up_upload_alive() {
        tokio::time::timeout(Duration::from_secs(5), async {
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
            tokio::time::timeout(Duration::from_secs(5), async {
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
            self.opens
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(self
                .carriers
                .lock()
                .pop_front()
                .expect("unexpected additional dial"))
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
            let initialized = client.lease(&dialer, true).await;
            if exhausted {
                assert!(initialized.is_err());
                assert!(client.slots.lock().is_empty());
            } else {
                let lane = initialized.unwrap();
                assert!(lane.reservation.is_some());
                assert!(client.lease(&dialer, true).await.is_err());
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
        tokio::time::timeout(Duration::from_secs(5), async {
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
            let download = client.lease(&route, true).await.unwrap();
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
