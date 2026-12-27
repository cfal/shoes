---
title: XHTTP / SplitHTTP
description: XHTTP client and server configuration, modes, limits, and interoperability.
---

**Complete example:** [xhttp.yaml](/examples/xhttp/). Generate certificates and replace demo credentials before deployment.

`type: splithttp` is an alias for `type: xhttp`. XHTTP wraps an inner proxy
protocol, which still handles authentication and destinations. The complete
example covers all three modes and H1, H2, and H3.

## Server

Place `type: xhttp` in the listener's `protocol`: directly on TCP for cleartext
H1/h2c or on QUIC for H3, or inside a TLS/REALITY target for H1/H2. `protocol` is the required inner server
protocol. `path`, `host`, and `matching_headers` select which requests are
accepted; `mode: auto` accepts all supported modes by default. Add `limits`
to constrain sessions, requests, and buffered bytes on an exposed listener.

## Client

Place `type: xhttp` in a client hop's `protocol`. `protocol` is the required
inner client protocol. Match the server's `path`, `host`, and any required
`matching_headers` values using client `headers`. The defaults are
`mode: auto`, `http_version: auto`, `download_idle_timeout_secs: 900`, and
`packet_pipeline_depth: 30`. The client `pool` defaults to three H2/H3
connections, at most 64 H1 connections, and a 60-second idle timeout.

H2 clients send a PING after 45 seconds without received transport data and
require a PONG within 10 seconds, including the time needed to write the PING.
An unanswered PING retires that carrier and fails its sessions; subsequent
sessions can dial again. Healthy long-lived streams remain valid, even without
application data. A single stream reset, DNS timeout, or response-header timeout
does not retire a shared carrier. Requests and application bytes are never
replayed to recover a failed carrier.

Graceful H2 shutdown allows accepted responses to drain. A confirmed connection
failure instead cancels blocked session workers and releases admission promptly.
Bytes already queued to the application remain readable before the error; bytes
still in transport or intermediate buffers may be discarded, even after wire-level
END_STREAM. A clean EOF already queued to the application remains clean. Retained
application bytes still count against byte limits, so a replacement can connect
while its download waits for the old reader to consume or release those bytes.

## Connection pool

The client replaces a pooled connection when it reaches one of these `pool` limits:

- `rotate_after_requests`: HTTP requests sent on the connection, including every
  packet POST. Default: `600-900`.
- `rotate_after_secs`: age of the connection. Default: `1800-3000`.
- `rotate_after_sessions`: proxied connections that used it. Default: unlimited.

Each limit is a number or a `min-max` range, from which every connection draws its
own value. As in Xray, `600-900` means 600 to 899. `0` selects the default and `-1`
turns the limit off.

The limits are checked when a connection is chosen, so a connection can carry
some more requests. Requests that are already running finish on the old
connection, which then closes.
Uploads move once the new connection is ready; if no other connection is
available, an upload stays on its old connection. Meanwhile the rotated
connection does not count towards `pool.max_connections`, so a long download does
not block new connections. `limits.max_requests_per_connection` is a different
setting: it limits how many requests run at the same time.

## Request layout

Match the Xray server's session and sequence locations, padding settings and
accepted packet sources. The upload method and session alphabet can also match
an intermediary's requirements. Xray distinguishes GET uploads by the presence
of a sequence number and does not enforce an exact method or alphabet.
A Shoes server expects the session ID and sequence number in the path,
`x_padding` in a Referer URL or the request query, and
packets in POST or GET bodies, `X-Data-<n>` headers or `X-Data_<n>` cookies.

The fields take Xray's names in snake case, and Xray's values. This sketch matches
an Xray `extra` with `"xPaddingObfsMode": true`, `"xPaddingKey": "_dc"`,
`"xPaddingHeader": "Referer"`, `"xPaddingMethod": "tokenish"`,
`"uplinkHTTPMethod": "GET"`, `"sessionIDPlacement": "query"`,
`"sessionIDKey": "sid"`, `"seqPlacement": "query"` and `"seqKey": "page"`:

```yaml
protocol:
  type: xhttp
  path: /tunnel
  mode: packet-up
  x_padding_bytes: 100-500
  x_padding_obfs_mode: true
  x_padding_key: _dc
  x_padding_header: Referer
  x_padding_method: tokenish
  uplink_http_method: GET
  session_id_placement: query
  session_id_key: sid
  seq_placement: query
  seq_key: page
  protocol:
    type: vless
    user_id: <uuid>
```

- `session_id_placement` and `seq_placement`: `path` (default), `query`, `header`
  or `cookie`. `session_id_key` and `seq_key` name the query parameter, header or
  cookie: `x_session` and `x_seq` by default, `X-Session` and `X-Seq` in a header.
  The client adds a trailing `/` when either ID uses the path.
- `session_id_table` and `session_id_length`: session IDs of `session_id_length`
  characters (a number or a `min-max` range from 1 to 256) drawn from the table,
  instead of UUIDs. The table is a string of letters, digits, `-` and `_`, or one
  of Xray's names: `ALPHABET`, `Alphabet`, `alphabet`, `BASE36`, `base36`,
  `Base62`, `HEX`, `hex` or `number`. Shoes requires distinct characters and
  at least 2^31 possible IDs at the shortest length. For example, use at least
  10 digits with `number` or 8 characters with `hex`.
- `x_padding_obfs_mode: true` uses the padding settings below instead of the
  `x_padding` query in a Referer URL; without it they are ignored.
  `x_padding_placement` is `queryInHeader` (default: a URL in `x_padding_header`
  whose `x_padding_key` query parameter is the padding), `header` (the value of
  `x_padding_header`), `query` or `cookie` (both named `x_padding_key`).
  `x_padding_header` defaults to `X-Padding` and `x_padding_key` to `x_padding`.
  `x_padding_method` is `repeat-x` (default) or `tokenish`: random letters and
  digits whose HPACK Huffman length is within two bytes of the `x_padding_bytes`
  sample.
- `uplink_http_method`: the method of upload requests, `POST` by default and
  case-insensitive. `GET` and `HEAD` require `mode: packet-up`. Shoes rejects `CONNECT`.
  Omit `Access-Control-Request-Method` for OPTIONS uploads because Xray treats
  that combination as a CORS preflight. Downloads always use GET.
- `uplink_data_placement`: `auto` (default) or `body` (both send packets as the
  body), `header` or `cookie`, the last two only with `mode: packet-up`. Packets
  are then sent as unpadded URL-safe base64 split into `<uplink_data_key>-0`,
  `-1`, … headers or `<uplink_data_key>_0`, `_1`, … cookies of
  `uplink_chunk_size` characters (default 3000-4000 for headers and 2048-3072 for
  cookies, at least 64). `uplink_data_key` defaults to `X-Data` for headers and
  `x_data` for cookies. Shoes defaults `sc_max_each_post_bytes` to 2048 for these
  two placements and 1000000 for body uploads. All chunks share one request.
  Allow room for base64 expansion, padding and other headers when overriding the
  packet size. Xray's H1/H2 `serverMaxHeaderBytes` defaults to 8192. Its H3 listener
  uses the HTTP/3 library's limit instead.

For `session_id_length`, `uplink_chunk_size` and obfuscated `x_padding_bytes`,
Shoes follows Xray and samples below the upper endpoint. For example, `20-24`
selects 20 through 23. Use a single number for a fixed value.

The names a client sets must differ from each other and from `headers`, and be
valid where they go: a header name other than Host, Cookie or a framing header
(Referer only for padding), or an RFC 6265 cookie name. `headers` cannot include
Cookie while the client sets cookies. Keep the sequence key out of the configured
query and leave `Content-Type` free for streaming uploads unless `no_grpc_header`
is enabled. Xray looks for obfuscated padding in a cookie first, then a header,
then the query. Avoid other fields that would shadow it. In `auto`, Xray also
reads numbered data headers and cookies before the body.

## Modes and transport

- `http_version: auto`: H1 for plaintext TCP, H2 for TLS/REALITY, H3 for QUIC.
  An explicit TLS ALPN of `http/1.1` selects H1. Explicit plaintext H2 uses h2c
  prior knowledge, not HTTP Upgrade.
- Client `mode: auto`: packet-up normally, stream-one under REALITY. Servers
  default to accepting all modes. Stream-one uses one request; stream-up uses
  separate streaming upload/download requests; packet-up uses bounded POSTs.
- Packet-up cannot transmit upload EOF. Use a streaming mode when the target
  must receive EOF before responding. After upload shutdown and packet acknowledgements,
  client `download_idle_timeout_secs` bounds the download-only tail (900 seconds,
  or 15 minutes, by default; must be positive). Download forwarding and successful
  local reads reset this timer. Expiry reports a timeout, not a successful EOF.
  Peer EOF or dropping the stream closes it immediately. An idle timeout cannot
  prove delivery of queued uploads; allow for the destination's expected stalls.
  Streaming bodies require unbuffered proxies. H1 stream-one closes the whole HTTP
  connection when its response ends; use H2/H3 or stream-up for remote-first half-close.
  In stream-up/auto server mode, normal download EOF allows an unclaimed streaming
  upload 30 seconds to attach; an absent upload is then reaped. Packet uploads do
  not receive this grace period.
- H1/H2 preserve selected upstream proxy chains. H3 must be the first proxy hop;
  it reuses the existing QUIC/H3 dependencies, not Hysteria2 framing.
- H3 rejects duplicate pseudo-headers and requests with multiple `Host` fields,
  even when their values agree. Empty DATA frames keep an idle body open.
  If a stream ends before the declared DATA payload arrives, H3 closes the
  connection with `H3_FRAME_ERROR`. This interrupts all streams on that carrier.
- Server `matching_headers` requires every configured header on every request,
  including OPTIONS, so browser preflights without them are rejected. Names are
  case-insensitive; values must match exactly and occur only once, and an empty
  value requires a present, empty header. Requests that fail the check get a
  plain 404 on every HTTP version, without session admission or body reads;
  other requests sharing an H2/H3 connection are unaffected. Configure the
  client's `headers` with the same values, for example
  `matching_headers: { X-Tunnel-Key: "replace-me" }` on the server and
  `headers: { X-Tunnel-Key: "replace-me" }` on the client. Xray clients that
  set `extra` must put `headers` inside `extra`; Xray ignores top-level
  `headers` when `extra` is present. A value may also be a list, such as
  `X-Tunnel-Key: [old, new]`, to accept any one of them while rotating
  secrets. Use `host`, not `matching_headers`, to match Host/`:authority`.
- XHTTP error responses are plain: a status code and an empty body, without
  padding, caching, or CORS headers.
- `host` overrides HTTP authority independently of TLS SNI. Default Referer
  padding, path/query handling, packet sizing/pacing, and stream-up keepalives
  follow modern Xray. `limits` can bound sessions, buffered bytes and requests;
  setup/header deadlines and packet inactivity remain bounded by default.
  An inner TLS client with no explicit `sni_hostname` does not send wire SNI,
  but still verifies the certificate against the proxy hop address.
  `pool` bounds connections and idle retention.
  Split legs may use different carriers on the same selected route. H2/H3 admission
  respects peer stream capacity. A connection that the server is closing still counts
  towards `max_connections` until its requests finish; a rotated one does not.
  A full pool refuses new sessions rather than exceeding its configured cap.
  Split modes require at least two effective request lanes: two H1 connections,
  or `pool.max_connections * effective_requests_per_connection >= 2` for H2/H3.
  The effective per-connection limit is the smaller of
  `limits.max_requests_per_connection` and `global_settings.max_streams_per_connection`
  when the latter is configured. Peer stream limits can reduce runtime capacity further.
  Stream-one needs only one lane, including REALITY's automatic mode.
- Server `x_padding_bytes` is an acceptance range, independent of
  `server_max_header_bytes` (8192 by default). A wide range can accept clients
  using smaller padding without raising the header cap. To use larger Referer
  padding, raise the cap to fit the padding plus the URL, other headers, and
  HTTP-version framing overhead. Padding within the range is still rejected
  when the request exceeds that cap.
- `packet_timeout_secs` defaults to 300 seconds and measures inactivity, not a
  POST's total lifetime. On the server, each POST's body must keep receiving
  nonempty bytes. Admission waits stay alive while the inner
  stream consumes upload bytes or the original receiver of the missing next
  packet receives bytes. Duplicate bodies, empty packets, download traffic and
  resource wakeups do not count as progress.
  On the client, the timer covers only body transmission: H2/H3 transport
  acceptance, or handoff into Hyper's bounded H1 write buffer. After the body is
  sent, the ACK has no packet or response-header deadline. HTTP 200 acknowledges
  acceptance into the server's bounded packet queue, as in Xray, not delivery to
  the destination. Queued bytes retain their budget permits until consumed.
  Carrier readiness and request headers retain `response_header_timeout_secs`;
  other request types also retain it for response headers. `setup_timeout_secs`
  is unchanged. A live peer that never ACKs can retain bounded client resources
  until the stream is dropped or the transport fails.
- XHTTP client and server admission caps are opt-in:
  `limits.max_sessions`, `max_pending_sessions`, `max_requests`,
  `max_requests_per_session`, `max_buffered_bytes` and `max_session_buffered_bytes`
  default to unlimited. Omitted or `null` caps are unlimited, except that setting
  an aggregate byte or request cap also supplies a per-session safeguard when
  its corresponding session cap is omitted or `null`: `min(max_buffered_bytes,
  4194304)` bytes or 128 requests. The aggregate cap still applies when lower.
  This preserves ordered-packet headroom and bounds one session's admission waiters. Explicit
  session caps override these fallbacks. Values must be positive
  (`max_requests_per_session` must be at least 2).
  `limits.max_requests_per_connection` defaults to 250. Explicit global limits
  still apply. Packet sizes, reorder windows, timeouts and transport flow-control
  windows remain bounded. Without admission or byte caps, overload can consume
  more memory; configure explicit caps when resource isolation is required.
- H2/H3 packet-up follows Xray's paced, write-gated pipeline: the next POST may start
  after the preceding body is transmitted, without waiting for its ACK. Client
  `packet_pipeline_depth` defaults to 30 (minimum 1), matching the reference peers'
  default reorder depth. The window advances only through consecutive ACKs, so
  later ACKs cannot accumulate an unbounded sequence gap at a stalled peer.
  Larger depths require a correspondingly larger peer reorder queue. Explicit
  server request limits must accommodate the effective client POST depth plus
  one reserved head slot in server
  `limits.max_requests_per_session` (31 for the default H2/H3 client depth).
  Lower the client depth when using a smaller server cap; shoes does not replay
  refused POSTs. Pool, byte and client request limits may reduce the effective depth.
  Each H2/H3 packet-up session can hold up to the effective POST depth plus one
  download slot in the shared pool (31 slots at the default depth). Delayed ACKs
  retain those slots; several stalled or high-latency sessions can fill the pool
  and refuse new sessions, including sessions to healthy destinations.
  The effective client `limits.max_requests_per_session` is an additional
  ceiling: one slot is for the download leg. `limits.max_requests`, when configured,
  bounds outstanding POSTs across a client instance. Reaching
  either client bound backpressures the local writer. Pool limits may constrain
  concurrency further. H1 keeps one ACK-gated POST on a reusable upload connection,
  plus the download connection; it does not open opportunistic upload connections
  or use raw HTTP/1 pipelining. Without an application byte cap it collects one
  bounded successor POST while waiting for the ACK. Explicit global or session
  byte caps retain ACK-gated collection so lookahead cannot occupy memory needed
  by download data preceding the ACK. Use H2/H3 for pipelined packet-up throughput.
  Unsent bytes remain subject to any configured byte budgets;
  successfully transmitted bodies are not retained while awaiting ACKs.
  Outstanding POST payload sizes also count against a separate logical credit
  limit when a session byte cap is configured or derived, bounding peer-side
  backlog without keeping sent allocations or consuming the download's memory allowance.
  Tiny writes are coalesced into allocations of at most 16 KiB while transferring
  their existing byte permits, avoiding per-write metadata and small-DATA-frame
  amplification without throttling datagram-sized writes.
  On the server, the effective `limits.max_requests_per_session` bounds live packet
  requests across carriers, including empty bodies, duplicates and admission waiters.
  One slot is reserved for a missing head packet. An explicit `limits.max_requests`
  additionally bounds all active HTTP request handlers across the service,
  including waiters and streaming requests, and must be at least 2 for split server modes.
  Body pumps start only after packet byte/reorder admission;
  waiting packets do not each absorb an extra four-slot application pipe.
  H2 rejects never-admitted excess POSTs with `REFUSED_STREAM`, preserving the
  existing session. The pinned Xray transport can replay these requests with bounded
  backoff; HTTP 503 cannot provide that recovery. Refusal is not an unlimited-stall
  guarantee or a universal retry mechanism: shoes does not replay submitted POSTs,
  and Mihomo does not provide Xray's replayable body. H1/H3 per-session overflow
  still terminates the session. Hard limits and inactivity expiry remain backstops,
  not promises of lossless operation under arbitrary overload.
  Attached sessions wait for late predecessors beyond the default 30-packet reorder
  window, subject to packet inactivity and any configured or derived request cap.
  Unattached sessions still reject out-of-window packets.
  Budget `max_session_buffered_bytes` for the desired bandwidth-delay product
  and packet queue, not a fixed POST concurrency multiplier. Server download
  pipes have an independent allowance of the same size, so a full packet queue
  cannot block a write-before-read handshake locally. All pipes still share the
  global byte budget. Smaller budgets remain valid,
  but concurrent bodies can exhaust shared transport credit before their
  predecessors finish. Byte caps do not provide per-session transport isolation:
  stalled consumers or global byte-budget exhaustion can also block other sessions
  on the same carrier. Server packet inactivity timeouts still bound stalled waits.
  Slowly progressing sessions can hold global byte-budget capacity and shared
  carrier flow-control credit indefinitely, so other sessions may time out.
- H2 receive windows default to 4 MiB per stream, 64 MiB per client connection
  and 8 MiB per server connection through
  `limits.h2_stream_window_bytes` and `limits.h2_connection_window_bytes`. The
  stream window is capped by the effective (configured or derived) session byte
  limit and any configured global byte limit. The connection window is capped
  by an explicit global byte limit, with HTTP/2's mandatory 65535-byte minimum.
  The client also clamps its stream window to its connection window. The larger
  default connection window mitigates shared-credit stalls but does not guarantee
  progress under arbitrary paused-reader fan-out.
- Opt-in client `pool.h2_receive_admission: true` admits at most
  `floor(connection_window / stream_window)` downloads per carrier.
  This reserves credit for each admitted download even if other consumers pause.
  With default windows, this allows 16 downloads per carrier, or 48 across the default
  three-carrier pool. Empty packet acknowledgements and continuously drained
  upload responses do not consume download admission. Full carriers spill to
  another matching-route carrier within `pool.max_connections`; exhaustion
  rejects new sessions rather than silently sharing insufficient receive credit.
  An explicit 8 MiB connection window with 4 MiB streams therefore admits only
  two downloads per carrier. Application-global byte-budget exhaustion can still
  backpressure unrelated sessions; admission does not make that budget fair.
  Byte-budget clamps also reduce admission: for example, a 1 MiB global byte cap
  without an explicit session cap allows only one download per carrier (three
  across the default pool). Download-only packet-up tails retain admission until
  peer EOF, cancellation or `download_idle_timeout_secs` expiry; local upload EOF
  alone does not release it. This option defaults to `false`: ordinary packet-up
  connection churn against keep-alive or echo destinations can fill the pool with
  lingering tails. Prefer streaming modes when enabling this admission policy.
  Increase windows and effective byte limits for higher bandwidth-delay products.
  When a global byte cap is set, stream windows above 4 MiB also require an
  explicit `limits.max_session_buffered_bytes` above 4 MiB.
  Transport buffers are additional to application-accounted bytes: window limits
  apply per carrier, not to total RSS. Exposed servers also need connection limits.
- The server bounds the initial TCP HTTP header/preface to four seconds after
  transport setup (or the shorter configured setup timeout). H1 keep-alive idle
  periods and subsequent partial headers have no deadline. For exposed listeners,
  set `global_settings.max_connections` and `global_settings.max_connections_per_ip`.
- Xray's H1 packet-up uploader (observed on 26.10.10) can lose pipelined requests
  when Go GC discards pooled connections with unread responses. Sustained uploads
  to slow destinations can therefore fail despite bounded server backpressure.
  Prefer H2/H3 or a streaming mode for these clients; disabling GC is not a production fix.
- Only clients can configure request layout, padding obfuscation and session ID
  generation. Shoes does not support separate download settings, randomized
  XMUX pool sizes or connection selection, a configurable XMUX keepalive, or
  legacy Vision over XHTTP. Public CDN compatibility is not implied.
- REALITY XHTTP interoperates with Xray 26.10.29 in both directions over H2,
  including all three modes and `auto`. REALITY prefers X25519MLKEM768 with
  X25519 fallback according to the cover target. Optional `mldsa65_seed` and
  `mldsa65_verify` apply to the outer REALITY configuration, independently of
  XHTTP; see [REALITY client configuration](/protocols/reality/).

