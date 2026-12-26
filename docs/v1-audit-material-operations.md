# V1 audit material: Task Builder operations

This covers what a Task Builder operator must set up and know for the V1 audit
material plane (C4) and its package B wiring: rulings on "material
unavailable" reports, the download proxy, and manual outages.

## Required configuration on a V1 chain

- `audit_material.enabled: true` and `audit_material.heartbeat_enabled: true`.
- `v1.events.enabled: true` with `chain.comet_rpc`. Without the event bus this
  Task Builder rules on no material report; on a V1 chain (or when the gateway, formerly nexus, cannot
  confirm the chain is not V1) the start is refused. A node started on a
  pre-V1 chain without the bus logs the alert `v1_material_without_event_bus`
  every five minutes once the chain switches V1 on: restart it with the bus.
- `audit_material.data_centers[].presign_endpoint` when Workers cannot reach
  the S3 `endpoint` the gateway itself uses (e.g. `endpoint: http://127.0.0.1:8333`
  behind a public TLS reverse proxy). Presigned upload (and, without the
  download proxy, download) addresses then name this public address:

  ```yaml
  audit_material:
    data_centers:
      - id: dc-1
        endpoint: "http://127.0.0.1:8333"
        presign_endpoint: "https://s3.example.org"   # public TLS, publicly trusted certificate
  ```

  SigV4 signs the host, so the reverse proxy must forward the request path
  and query unchanged and keep the client's `Host` header (nginx:
  `proxy_pass http://127.0.0.1:8333;` with no URI and
  `proxy_set_header Host $http_host;`), and accept bodies up to
  `max_bundle_bytes` (`client_max_body_size 300m;`, preferably with
  `proxy_request_buffering off;`). Limit it to the audit buckets' `staging/`
  and `locked/` paths and to `GET`, `HEAD` and `PUT`.
- `audit_material.key_service_allowed_private_cidrs` when a Worker registers a
  key service address that is not public. After a machine restart (the ramfs
  keys are gone), and when it rules on a report, the gateway fetches the audit key
  from the address the Worker confirmed. It dials public addresses only,
  unless the address lies in a network listed here:

  ```yaml
  audit_material:
    key_service_allowed_private_cidrs: ["127.0.0.1/32"]
  ```

  **The testnet needs exactly this value on every Task Builder**: its Workers
  register `https://127.0.0.1:<port>`, a tunnel port on the Builder machine.
  Set it before starting a version that has this check; without it the key
  fetch is refused, and it shows only once the ramfs was cleared. Entries must
  lie inside loopback, RFC 1918, 100.64.0.0/10 or IPv6 unique local; others
  refuse the start. Listing a network lets a Worker direct this fetch at any
  host in it, so keep it to the addresses in use. Redirects are never followed
  and the certificate pin always applies.
- `v1.material.download_proxy` (strongly recommended):

  ```yaml
  v1:
    material:
      download_proxy:
        listen: 0.0.0.0:9443
        public_base_url: https://material.example.org:9443
        tls_cert_file: /etc/nexus/material/fullchain.pem   # publicly trusted, for material.example.org
        tls_key_file: /etc/nexus/material/privkey.pem
        max_concurrent: 16
        # Minimum rate a Verifier must read at (defaults shown). Each slice of
        # slice_bytes must be written within write_base + slice_bytes /
        # min_bytes_per_second, or the stream is cut as the Verifier's own
        # failure. Lower the rate below the slowest path to the Verifiers you
        # serve (e.g. 32768 with slice_bytes 1048576 and write_base 30s for
        # Verifiers on another continent), and raise ack_timeout so a slow
        # path can drain the send buffer (tcp_wmem max / rate).
        # nexus warns at start when ack_timeout x rate is below 4 MiB.
        min_bytes_per_second: 262144
        write_base: 10s
        slice_bytes: 8388608
        ack_timeout: 30s
  ```

  The gateway terminates this listener's TLS itself, with a publicly trusted
  certificate (Verifiers download with a normal HTTPS client; the ingress
  certificate is self-signed and pinned on chain, and is not used here). A
  report is ruled false only after the Verifier's TCP stack acknowledged every
  byte **on the gateway's own connection**, so:

  - **Never put an L7 proxy, a TLS terminator or a CDN in front of the download
    proxy.** It would acknowledge the bytes itself; a Verifier whose own link
    then broke would be ruled a false report.
  - A load balancer in front is allowed only as plain TCP pass-through (L4,
    e.g. TCP mode without TLS termination and without proxying buffering); the
    TLS session must end at the gateway.
  - Without `tls_cert_file`/`tls_key_file` the proxy refuses to start.
  - `allow_insecure_http: true` (plain `http://` public URL) is for
    development stacks only. It is accepted only on a chain id containing
    `localnet` or `devnet`, or with
    `NEXUS_ALLOW_INSECURE_MATERIAL_PROXY=i-understand-a-front-proxy-misjudges-deliveries`
    in the environment, and the gateway logs the alert `v1_material_proxy_plaintext`
    every minute while it runs. **Risk:** an HTTP reverse proxy, CDN or
    anything else that terminates TCP in front of a plain-http proxy
    acknowledges the bytes itself; a Verifier whose own link then breaks is
    ruled a false report and charged a miss. Never run it in production.
  - Limits per Verifier and task: at most 2 streams and 4 unused download
    addresses; a slice of 8 MiB must be written within 10 s plus its size at
    256 KiB/s, or the stream is cut. A Verifier refused for its own quota, or
    cut for reading too slowly, is not counted as this Task Builder's fault.
    The bytes sent must hash to the locked bundle, or no delivery is recorded
    (and the stream counts as this Task Builder's fault).

  The object is ciphertext and the Verifier checks its SHA-256 against the
  chain; the key only travels over the signed ingress RPC. Each stream holds
  one 8 MiB slice in memory, counted against
  `audit_material.confirm_memory_bytes`.

## Copies of the material (`audit_material.replicas_enabled`)

The chain records one holding Task Builder per task. While that one is down
nobody can verify the task, so every other selected Task Builder can keep a copy:

```yaml
audit_material:
  replicas_enabled: true   # default false
```

- **Give every Task Builder its own storage** (`data_centers`: own machine, own
  provider or region). Buckets on one shared storage service fail together, and
  the copies then protect against nothing but a stopped gateway process.
- Copies help only while at least one selected Task Builder of the task is
  honest and has working storage. If one operator runs all of them, or all use
  one storage provider that fails or alters objects, neither copies nor the
  Worker's move to the next Task Builder can help, and the Worker's upload
  window may run out.
- Turn it on at every Task Builder; one that has it off hands out nothing and
  copies nothing. It needs `v1.events.enabled` and a service signer that opens
  sealed keys (software keys and TEE keystores do); otherwise the start fails.
- The copy is fetched from the source's presigned storage address, so
  `presign_endpoint` must be reachable from the other Task Builders. A private
  address must lie in `key_service_allowed_private_cidrs` of the reader.
- Storage use: every sampled task's envelope once per selected Task Builder
  instead of once. A copy is deleted when its audit concludes, at the latest at
  `max_audit_lifecycle_blocks`.
- Who sees plaintext: the audit key opens the order's input and output. It is
  handed, sealed to the registered service key, only to a selected Task Builder
  of the same task with an ACTIVE key on chain. The operator of a Task Builder
  outside a TEE can read it there. The check of TEE attestation records has its
  place in `internal/app/auditreplica.go` (`replicaAuthorizer.attested`) and is
  not active yet.
- A holder that lost its `data_dir` and `key_dir` rebuilds its record when the
  next Verifier asks, from its bucket and another Task Builder's copy of the key.
- A copy never rules on a report; only the holder on chain does.
- Logs: `audit material copied from another Task Builder` (info), `audit replica
  not copied yet` (warn, with the reason per source), `audit key not handed out`
  (warn).

## How a report is ruled

- A report is ruled a false report (the Verifier is charged a miss) only when
  this Task Builder saw the reporter receive the whole locked object through
  the download proxy between the lock and the report, and in that interval it
  neither failed nor refused the reporter, was not down or stalled, and its
  serve ledger wrote every outcome. Otherwise an intact object is ruled
  infrastructure. **With the proxy off, an intact object is never ruled a
  false report.**
- Reports made without a whole download are counted per Verifier (log alert
  `v1_material_report_never_asked` / `v1_material_report_without_full_download`,
  metric `v1_material{report_never_asked|report_without_full_download}`, store
  `v1material/report_without_download`). Hand persistent outliers to
  governance review; the chain keeps the holder's own counts
  (`V1MaterialHolderStats`).
- A ruling still missing at half `builder_silent_outage_threshold_blocks`
  after the report logs `v1_material_ruling_late`; a report the chain refuses
  every ruling on logs `v1_material_ruling_refused`.

## Manual outages (runbook)

- The heartbeat declares a manual outage when the self-checks fail and renews
  it by this Task Builder's own declaration row; it lifts its own row when the
  checks pass again. Another Task Builder's lift does not touch this row.
- While this Task Builder is still failing its self-checks, it declares again
  about five blocks after its row disappears. **A governance lift therefore does
  not end the outage of a Task Builder that is still down.** To end such a
  Task Builder's outage, governance must take it out of the active BuilderSet
  (its row is then evicted and it is no longer selected), not lift the
  declarations.
- The declared duration is clipped to `outage_extension_max_blocks`; the last
  value read is used while the parameter cannot be read.
