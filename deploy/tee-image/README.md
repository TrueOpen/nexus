# Measured TEE gateway image (Compute Engine, AMD SEV-SNP)

One file, `\EFI\BOOT\BOOTX64.EFI`, holds the kernel, its command line, the first process (`teeinit`), `nexus`, its
configuration template and the chain nodes it may use. There is no other root file system, no shell, no ssh server, no
package manager and no cloud guest agent. A verifier learns from the attestation whether a gateway runs exactly this file.

## Build

    deploy/tee-image/build.sh deploy/tee-image/networks/<network> <out-dir>

Needs Linux x86_64, Go 1.26.0, curl and dpkg-deb. The same commit and network directory give the same bytes on any machine.
`VERSION`, `COMMIT_ID` and `NAME` from the
environment also go into the image; the build prints them.
`<out-dir>/image.json` is the manifest a verifier needs, `disk.raw` the disk to import. A network directory holds:

- `network.json`: the chain nodes, each with address and TLS key hash. They are measured, because whoever chooses the chain
  node can show the gateway an invented chain. A tunnel leads to one node. For several nodes list several tunnels and enter
  their `listen` addresses in the nexus configuration under `chain.backups`: nexus changes nodes only after comparing heights.
  nexus needs the gRPC and the CometBFT RPC endpoint (transaction indexing on) of each node, both with a pinned TLS key.
- `nexus.yaml.tmpl`: the nexus configuration. The `@...@` values are filled in at start from the instance attributes.
  `TestMeasuredImageConfigurationsStartOnAV1Chain` in `internal/app` starts nexus with every template, with the answer to
  "does the chain run V1" fixed to yes, and fails when one misses something V1 demands.
  For any chain that is not a test chain the build stops unless `ingress.require_sdk_envelope` is `true`.

`networks/testnet` is the configuration of trueopen-testnet-1. If a node changes its TLS key, the image must be rebuilt.

## Release

The proof rests on two things Google does today and does not promise in writing: it issues vTPM certificates to Confidential
VMs only, and a Confidential VM does not start a disk that has no UEFI boot files. Test both before the first launch and
before every image release:

1. On a Linux machine, as root: `google-check/make-bios-disk.sh <out-dir>`. Upload `disk.tar.gz` and import it with the
   command at the top of that script. The import must name all the listed guest OS features, otherwise Google refuses the
   confidential VMs and the check decides nothing.
2. `google-check/check.sh <project> <zone> <image> --subnet=<subnet>`. It starts nine small VMs, tests SEV-SNP, SEV and TDX,
   and deletes them. Delete the imported image and the uploaded file yourself.
3. Release only on exit 0, and keep the output with the release. Exit 1: one of the two no longer holds, and existing image
   proofs can no longer be trusted either. Exit 2: undecided, or a VM may be left over: read the output and run it again.
4. Build the release network directory on two machines with different accounts and compare `disk.raw` and `image.json`.
5. Add the image to the signed release list and publish it.

### Release list

Verifiers accept the images that a signed list names, and nothing else. The list also sets the oldest AMD platform firmware
(`min_tcb`, per product line) and names Google firmware versions to refuse. `internal/tee/releases.go` defines its fields.

    nexus-tee-verify release keygen --key release.pem                # once, on an offline machine
    nexus-tee-verify release sign --key release.pem --list list.json --out releases.json
    nexus-tee-verify release sign --key second.pem --list releases.json --out releases.json   # a second signature

- Each new list has a higher `sequence`. A verifier that keeps state refuses an older one, so publishing an old list again
  does not bring a revoked image back. A verifier that runs once cannot tell; it sees only the expiry date.
- To revoke an image, set `revoked` to the reason, or remove the entry. During an upgrade keep the old and the new image.
- A list is valid for at most 90 days, so that withholding a new one has an end. Sign a new one in time: after the expiry
  nobody can judge any gateway.
- The signers decide what counts as a genuine image. Anyone can rebuild an image from the commit and network directory in its
  entry and compare the manifest.

Check one gateway with `--release-list <file or URL> --release-key <public key>` in place of `--image-manifest`,
`--product-line` and `--min-tcb`. Check all of them, again and again:

    nexus-tee-verify watch --chain-grpc <node> --chain-id <id> --release-list <file or URL> --release-key <key> \
        --state watch.json --listen 127.0.0.1:9109

It reports a gateway that fails, that stops offering an attestation it offered before, or that is unreachable for longer than
`--grace`. Use a chain node you run: it names the gateways and their keys.

## What the operator controls

Three instance attributes. They are untrusted and not measured: teeinit checks their form and ignores everything else on the
instance (ssh keys, startup scripts, serial port input).

| attribute | form | a wrong or hostile value can | it cannot |
|---|---|---|---|
| `trueopen-builder-address` | a Builder address | make the gateway useless: verifiers compare it with the chain | register keys, the operator key does that |
| `trueopen-public-endpoint` | `https://host:port` | make the gateway unreachable | redirect clients, they take address and TLS key from the chain |
| `trueopen-audit-storage` | JSON, below | lose, delay or withhold audit material, and show who uploads and downloads how much and when | reveal content, or make the chain judge a Worker's material as bad |

    {"endpoint": "https://name[:port]", "region": "...", "bucket": "...",
     "admin": {"access_key": "...", "secret_key": "..."}, "uploader": {...}, "downloader": {...}}

The storage is an S3 service with versioning and Object Lock, with a publicly trusted certificate, reachable by Workers and
Verifiers. Give every gateway a bucket of its own. It only ever holds ciphertext: the Worker encrypts each bundle with a fresh
AES-256-GCM key and sends that key to the gateway over TLS, and the gateway keeps it in memory. nexus compares the bytes it reads
back with the hash the Worker declared and the chain locked, so changed bytes are never judged as the Worker's fault.

**An honest Worker can still lose money to a hostile storage.** The storage can answer the health probe correctly and spoil only
real uploads. The gateway then keeps sending heartbeats, so the chain does not stop the Worker's clock, and the Worker turns to
the next gateway selected for the order. If the storage of every selected gateway is hostile, the upload window ends and the chain
pauses the Worker. With the parameters of the testnet genesis file (the current parameters on the chain decide):

- Material that arrives in the late window (172800 blocks, about 24 hours) costs 5% of the bond per settlement period. The first
  two late periods in the rolling window are free.
- Material that has still not arrived when the late window ends costs 50% of the bond **the first time**. The second time within
  the window (5184000 blocks, about 30 days) the whole bond is slashed and the Worker is removed for good.

**Required before mainnet: the gateways selected for one order must not all belong to one operator or use one storage.** The chain
does not check this today. Copies of the material on several gateways reduce the risk but do not remove it.

The values never reach dispatch, signatures, keys or the chain connection, which come from the measured configuration.

Audit material records and keys are in memory: after a restart the gateway cannot serve material it had locked before.

The VM needs `--confidential-compute-type=SEV_SNP`, `--shielded-vtpm`, a GVNIC network interface and an image imported with the
guest OS features `UEFI_COMPATIBLE,SEV_SNP_CAPABLE,GVNIC`.

## What is proven, and by whom

| part | evidence | guaranteed by |
|---|---|---|
| memory encryption, no debugging, the guest firmware | SEV-SNP report, Google's signature over the firmware | AMD hardware |
| keys and gateway identity belong to this VM | hashed into the SEV-SNP report | AMD hardware |
| kernel, command line, teeinit, nexus, configuration, chain nodes | vTPM quote of PCR 0, 2, 3, 4, 11, 12, 13, tied to the report in both directions | Google, whose host software runs the vTPM |

On Compute Engine the SEV-SNP launch measurement covers only the firmware. Trusting this image therefore means trusting Google.

`image.json` lists the accepted values of PCR 0 (firmware version and "this is a SEV-SNP VM") apart from the others, because
they come from Google and not from the image. If Google raises the firmware version, running gateways keep their keys, but
verification fails until the new value is in `firmware_pcr0_sha256`. The quote is evidence only because Google certifies the
vTPM keys of Confidential VMs alone: an ordinary VM can start in BIOS mode, where root may set every PCR to the values of a
genuine image. `BootChainPCRs` in `internal/tee/bootchain.go` has the details.

## Keys

Keys are created inside the VM and stored in the `trueopen-state` partition, encrypted under a vTPM key that exists only for
the same VM instance in the same measured state.

- Restart, stop and start: the same keys.
- A few hard resets in a row put the vTPM into its password lockout. nexus clears it, since these keys have no password.
- If Google's certificate server is unreachable at start, teeinit tries again for about six minutes and then powers off. Keys
  that cannot be opened power it off at once.
- Any other image, including an upgrade, and any new instance: new keys. The operator key, which never enters the VM, registers
  them on chain. `teeinit` prints the public identity on the serial console as `TRUEOPEN_PUBLIC_IDENTITY`.

## Serial console

The only output. Texts that are not on an allow list are replaced by their length, because the operator reads this console.
Error texts are shown in full only until nexus has opened its port: before that no user data has entered the VM.
The port carries about 11 KB/s; under load ordinary lines are dropped, counted in the heartbeat (`log_lines_dropped`), and
boot measurements, key, attestation and configuration events are always written. `listening sockets:` shows every socket that
accepts traffic.
