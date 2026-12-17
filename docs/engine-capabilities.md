# Implemented engine capabilities

The live `tools/list` schema and this document describe the implemented engine.
Older architectural examples and forensic playbooks may describe unsupported work.

## Reviewed Python diagnostics and unified CLI

See [the v5 integration review](v5-integration-review.vi.md) for scope and tests.
`resc_cli.py` routes header inspection, read-only driver inventory, native overlay
repair/extraction, audit and the existing guarded USB lab. `install.py` previews
or installs client configuration, all five skills and their Python runtime scripts.
The Node launcher prefers Rust; `RESC_BACKEND=python` selects a limited diagnostic
server advertising only `inspect_disk_headers`. This is not native WAL/session/job
compatibility. Without a binary, `recovery.py triage` returns partial header evidence
and exit 2. Native recovery, source-write prohibitions and output guards remain in force.

## Linux Live and two-computer acquisition CLI

`scripts/rescue.py` is a separate stdlib acquisition CLI, not an MCP endpoint.
It inventories Linux devices through lsblk, verifies source/destination backing
with sysfs (including partitions/dm/md), rejects mounted/swap source backing,
and uses external GNU ddrescue for fast/retry passes and explicit mapfile resume.
Block inputs are opened read-only; output is a new private case on a separate
known local backing disk. Unknown backing (including common network/overlay
filesystems), unsupported virtual devices and ambiguous geometry fail closed.
The output image starts as sparse zeros; unresolved bytes retain unknown status
in rescue.map. Source identity checks are metadata checks, not hardware attestation.

Sealing hashes acquired image/map and prevents subsequent acquisition into that
case. SSH control uses keys and strict host-key checking; resumable transfer of
sealed artifacts verifies full SHA-256 before publication. SSH remote acquisition
stages the image on a healthy disk attached to the source computer. Direct remote
block acquisition into the helper computer is not implemented. A bundle command
copies the toolkit for an existing Linux Live USB; it does not create a boot ISO.
Windows/macOS remain supported for image recovery, not this Linux acquisition CLI.
See [the connection/setup guide](two-computer-rescue.vi.md).

`recovery.py triage --acquisition-manifest sealed.json|received.json` verifies the
image/map hashes and includes acquisition status/unresolved bytes. This does not
import ddrescue map ranges into the native MCP bad-sector map. Preserve both
acquisition and recovery manifests. For extraction, pass the manifest again
to verify both artifacts and send the map and expected digest to the worker.
The historical Rust external adapters and
raw-device export guards described below remain unchanged.

## Addressing and read-only access

Every MCP LBA uses the session's logical `sector_size`: **512 or 4096 bytes**.
Specify the image geometry when opening a session. Physical-device geometry is
queried from Windows. The internal `RawStorageReader` alone uses 512-byte blocks;
the overlay translates between these units. Do not reuse old 512-byte LBA values
in a 4096-byte session.

Sources are opened read-only. Windows physical reads use `GENERIC_READ`,
`FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED`, and 4096-aligned buffers. Image
reads also use overlapped I/O. A 500 ms watchdog or job cancellation requests
`CancelIoEx` on a pending read. The request is drained before freeing its buffer;
a driver that fails to complete cancellation can still delay the worker. Timeouts
and failed reads are recorded in the bad-sector map. Cancellation is not reported
as an unreadable sector. This is not a hardware write blocker: the OS or another
application can still change shared source media.

Windows raw-device sessions prefer `IOCTL_DISK_GET_LENGTH_INFO` for capacity
and use `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` for logical sector size and fallback
capacity. Set `storage_diagnostics: true` on `open_recovery_session` to include
both lengths, the storage device descriptor, and Windows-reported write state.
The Windows SCSI pass-through IOCTL requires read/write access. Resc reports that
path as unavailable and retains the read-only handle. Device descriptors and
write state describe the Windows-visible device or bridge. NAND and firmware
diagnoses require separate evidence.

## Persistent virtual repairs

`VirtualDiskOverlay` implements `Read + Seek` with dynamic 512/4096-byte sectors.
It never writes the source. Checked byte patches, undo and clear operations are
written to a CRC32-framed WAL and synced before changing RAM. Invalid patch bounds
return errors. A session has at most 65,536 patch-history entries; each patch fits
one logical sector, and each request contains at most 256 patches.

Session metadata, `overlay.wal` and hit JSONL files live under
`RESC_SESSION_ROOT/<session_id>` (default: the OS temp directory's `resc-sessions`).
Keep that directory to preserve recovery state; OS temp cleanup can remove it.
Reopen an image with the same `target_path`, `sector_size`, and
`resume_session_id`. A file-identity/length/mtime binding rejects a different source
or geometry. The WAL is exclusively locked, replays complete verified records and
truncates a torn trailing record only after validating the source binding. CRC
corruption is an error. The WAL has a 256 MiB limit; capacity errors are explicit.

Raw-device session resume returns `NotImplemented` until immutable hardware
identity is checked. Active jobs themselves do not resume after process exit.
The source binding is metadata, not an independent cryptographic image hash; use
an immutable acquisition and retain its independently computed hash.

## Native validation and asynchronous extraction

Partition-bounded streams pass the overlay directly to `ntfs` and `fatfs`.
When the selected start LBA matches a validated MBR/GPT entry, mount verification
and tree extraction reject a BPB volume length beyond that entry. Both read the
current overlay layout. An orphan start with no matching entry has only the
image boundary and the declared volume length as limits. FAT's
required `Write` adapter rejects every write. `mount_status: SUCCESS` requires
boot parsing, root-index traversal, and at least one valid file entry. `UNVERIFIED`
leaves virtual patches applied and returns bounded diagnostics. Empty filesystems
deliberately do not meet this success condition. Root traversal does not certify
every file or prove an OS can mount the entire volume.

`extract_recovered_data` immediately returns a `DATA_EXTRACTION` job ID. Poll that
ID for `bytes_written`, terminal results, or cancellation acknowledgement. Workers
check cancellation between 64 KiB chunks; the stdio request loop remains available.
Raw exports reject an overlay revision change between chunks. Native tree exports
pin the overlay for traversal, while polling/cancellation use an independent job
registry. Synchronous inspection/patch calls return a busy error while the overlay
is held; background jobs waiting for it remain cancellable.

| Extraction mode | Behavior |
| --- | --- |
| `TSK_TREE_EXTRACT` | Native NTFS/FAT/exFAT/clean EXT4 allocated user-file extraction through the overlay with `params: {partition_start_lba}` |
| `EXFAT_DELETED_EXTRACT` | Recheck a deleted entry using `partition_start_lba`, `entry_id`, optional `filename` |
| `NTFS_STREAM_EXTRACT` | Sparse, LZNT1 and EFS AES-256. Requires `partition_start_lba`, `record_number`, `sequence_number`. Optional `deleted`, `filename`, `expected_sha256`. EFS requires the digest and host FEK |
| `NTFS_DELETED_EXTRACT` | Recheck one deleted base record using `partition_start_lba`, `record_number`, `sequence_number`, optional `filename` |
| `CARVE_BY_BYTE_RANGES` | Ordered byte ranges, optional filename and `require_video_samples` |
| `CARVE_BY_LBA_RANGES` | Streams supplied ranges, `params: {ranges: [{start_lba, count}], filename?: string}`; validates every range against capacity |

Tree quotas are 10,000 files, 8 GiB total, depth 64, bounded parser I/O/index work
and at most 65,536 provenance extents per file. Exceeding a quota is an error.
Tree extraction excludes deleted entries, alternate streams, NTFS system files,
EFS and attribute-list streams. Up to 256 supported NTFS sparse or LZNT1 files
can be processed per tree. Raw ranges
do not infer file lengths or certify format validity.

### Allocated exFAT and deleted NTFS

The [exFAT reader](../crates/mcp-server/src/exfat.rs) checks boot-region
checksums, signatures and heap bounds. Conflicting valid copies fail. A valid
backup can substitute for a damaged primary on a single-FAT volume. With two
FATs, only the primary identifies the active FAT and corresponding bitmap.
The reader follows FAT chains or contiguous NoFatChain allocations, checks
entry-set checksums and names against the checksum-verified volume up-case
table, and verifies the full allocation against the active bitmap before export.
Cycles, cross-links, unsafe names and inconsistent lengths fail closed.
Only initialized bytes have source extents. A file's suffix beyond ValidDataLength
is represented by logical zeros and a separate `logical_zero_tail` manifest
field. The preflight budget is 128 MiB of directory and system streams,
4,194,304 claimed clusters, 10,000 entries, and 262,144 file extents per tree.
The separate deleted-entry scan reconstructs in-use bits in memory and checks
the original entry-set checksum, name hash and free clusters. Only files in
live directories with an intact contiguous allocation or FAT chain qualify.
The location and entry bytes determine the entry ID. The payload is unverified.

`NTFS_DELETED_SCAN` reads the NTFS 3.1 MFT stream via mapping pairs,
checks FILE fixups, base record identity, unnamed DATA and both allocation
bitmaps. Use `next_record` to continue the scan and `next_cursor` to page
through hits within one job. A hit marked `extractable` still needs a separate
extraction request. The worker checks sequence, record state and allocation
again, resolves resident fixup bytes and trims nonresident runs to logical EOF.
Previously overwritten data can appear free again. Limits include 256 MiB of
records per request, 16 MiB MFT bitmap, 64 MiB volume bitmap and 8 GiB per
candidate. Incomplete, compressed, encrypted, sparse and attribute-list streams
are excluded from this basic mode. Both filesystem paths hold the overlay during traversal.

### Other stream formats and EXT4

The [NTFS stream reader](../crates/mcp-server/src/ntfs_deleted/special.rs)
rechecks both bitmaps and record identity. It accepts NTFS LZNT1 compression
units of 16 clusters up to 4 KiB each, sparse holes, and EFS AES-256 with a
32-byte raw file encryption key via a local host file. Use the CLI option
`--efs-key-file` with a known plaintext `--expected-sha256`. Never send a key
through MCP. PFX import and volume unlocking are excluded. Version 2 sidecars
describe each transformed range and its physical inputs. A missing input in
an acquisition map aborts transformed export. At most 65,536 transformed
ranges and 262,144 physical inputs are supported per NTFS stream.

The [EXT4 reader](../crates/mcp-server/src/ext4.rs) requires a clean volume
with file types, extents, metadata checksums and 1/2/4 KiB blocks. It verifies
superblock, descriptor, bitmap, inode, extent node and directory checksums.
Linear directories only. No journal replay, undelete, inline data, legacy
indirect blocks or fscrypt. Special entries including symlinks are skipped
and reported as partial. The metadata budget is 128 MiB and 262,144 extents.
EXT4 support covers diagnosis and extraction, excluding virtual repair.

### Per-file acquisition coverage

All extraction modes accept optional `params.acquisition_map` (regular map
path) and `acquisition_map_sha256`. Use a complete, ordered, zero-based map
in image byte coordinates with no gaps or overlaps, up to 64 MiB. Only `+`
is resolved. The manifest maps `?`, `*`, `/` and `-` to exact source and
output byte intervals under `acquisition.unresolved_ranges`. Limits are
1,000,000 coalesced unknown intervals and 65,536 intersections per file.
Affected jobs return `status: partial` and the CLI exits 2. The reported
recovered byte total excludes unresolved bytes and exFAT logical zeros.
Map coverage concerns payload bytes. It does not certify every metadata read.
The exFAT and deleted NTFS exporters additionally reject missing critical
metadata including allocation bitmaps. A standalone map cannot establish
image identity. Use a sealed acquisition manifest when available.

## Output guards, manifests and commit recovery

Image exports canonicalize the destination, create `.part` files exclusively, and
verify the opened handle before writing bytes. Windows uses
`FILE_FLAG_OPEN_REPARSE_POINT`, kernel final paths, source-file identity checks and
pinned ancestor directory handles that deny delete sharing. Unix uses a pinned
directory descriptor, `openat(O_EXCL | O_NOFOLLOW)`, and path/device/inode checks.
Commit never replaces an existing destination. Raw-device export/clone remains
`NotImplemented` until output physical-device isolation can be verified.

Every extracted file has `<filename>.manifest.json`, containing its SHA-256,
exact source byte extents with session LBA ranges, active virtual patches, and
encountered unreadable sectors intersecting those extents. Resident NTFS provenance
accounts for update-sequence fixup bytes. Hashes describe the exported overlay
view, so virtual patch bytes may differ from the original image. Manifests are
not signed and are not a complete chain-of-custody system.

Data and metadata are staged and synced. Metadata is published first, data second.
A failed commit attempts to restore both `.part` names, preserves artifacts and
returns their recovery paths. Never delete those artifacts until investigated.
This is a recoverable two-file protocol, not a single atomic transaction across
power loss. Successful files from a partially failed tree export remain published;
the current incomplete file is removed unless commit recovery requires preservation.

## Scan and clone jobs

`start_async_disk_job` dispatches blocking work to Tokio's blocking pool. Scan jobs
release the overlay between chunks and fail on a changed patch revision.

| Job | Actual behavior | Parameters |
| --- | --- | --- |
| `SIMD_MAGIC_CARVE` | Signature discovery with at least 64-byte chunk overlap and duplicate suppression | Optional `start_lba`, `end_lba` (exclusive), or `count_sectors` |
| `SIMD_VBR_HUNT` | Examines every sector in the requested range for NTFS/FAT boot candidates | Same range parameters |
| `NTFS_DELETED_SCAN` | Deleted MFT base record candidates and allocation state | Required `partition_start_lba`, optional `start_record` (default 16), `max_records` (1..65536, default 4096) |
| `NTFS_USN_SCAN` | Live $Extend/$UsnJrnl:$J stream, USN v2/v3, up to 256 MiB allocated bytes. Also exposed through `scan_filesystem_journals` | Same MFT bounds as NTFS_DELETED_SCAN |
| `NTFS_STREAM_SCAN` | Identify special unnamed NTFS data streams in allocated and deleted base records | Same MFT bounds as NTFS_DELETED_SCAN |
| `EXFAT_DELETED_SCAN` | Deleted entries in live directories. Up to 10,000 hits and 4,194,304 deleted cluster checks | Required `partition_start_lba` |
| `METADATA_WITHOUT_VBR` | Validates FAT32 directory anchors, exFAT entry-set checksums, and NTFS directory index records with update-sequence fixups | Same range parameters |
| `FRAGMENT_PREFILTER` | Entropy/boundary scoring of real candidate blocks; reports five best candidates | Required `first_fragment_end_lba`; optional `candidate_start_lba`, `candidate_end_lba`, `cluster_sectors` (power of two, 1..128) |
| `DD_RESCUE_CLONE` | Native image block copy plus mapfile, with per-sector fallback after failed reads | Required `destination_image`; optional `mapfile` |

No artificial scan-prefix cap is applied. Every scan hit is written to the
session's `<job_id>_hits.jsonl`; polling keeps counts and eight samples. Retrieve
all persisted hits with `read_scan_hits({session_id, job_id, cursor, limit})` or
`poll_async_job({job_id, cursor, limit})`. `cursor` is the byte offset returned as
`next_cursor`. Limits are 1..100 rows, further reduced to fit the JSON budget.
A partial line from an active writer is retried without advancing the cursor.
Persisted hits can be read after reopening their session without rescanning.
Hit files consume disk space; there is no automatic retention or disk quota.

The metadata job reports counts and an evidence ID equal to the job ID. Its
`<job_id>_evidence.json` records scan coverage, sector size, overlay revision,
SHA-256 of the scanned overlay bytes, and SHA-256 of the hit spool. The NTFS
parser checks sector-aligned INDX blocks up to 4096 bytes. exFAT sets must be
physically contiguous and within the scan range. The parser checks the set
checksum, stream and name allocation flags, filename characters, cluster and
length consistency, and directory size constraints. It does not validate
NameHash with the volume up-case table or consult an allocation bitmap.
FAT32 layout candidates come
from pairs of adjacent detected directory anchors and need corroboration.
Validated metadata can identify a name or cluster reference. Allocation and
file contents still require independent verification.

`python scripts/evidence_audit.py verify-artifact MANIFEST ARTIFACT` checks the matching
extraction or scan artifact against its manifest. For a metadata scan, append
`--scan-image IMAGE` to independently hash the recorded [start_lba, end_lba)
window and compare it with the overlay digest. A raw image can differ from
the virtual view if patches affect the window. The verifier does not replay the
WAL or re-parse hits from the image. Without this option `scan_image` is null.

At most four jobs run concurrently; up to 128 job records are retained, evicting
finished records when needed. Up to 32 sessions can be opened per process.
Use `poll_async_job({job_id, cancel: true})` and await `Cancelled`. A successful
commit racing with cancellation stays `Completed` and reports the created output.

Cloning is not GNU ddrescue and has no resume or retry passes. Patched sessions
are rejected. Unreadable sectors become zeros and `-` map records; status is
`partial`, not byte-identical success. The mapfile is physically preallocated,
both files are synced, then the mapfile is committed before the clone image.
Copy errors and cancellation preserve clone/map `.part` files for recovery.
A failed second rename rolls back the map rename and reports recovery paths.

## Parser, protocol and panic boundaries

MBR validation checks the signature, status, sizes, disk bounds and overlap.
GPT checks both header CRC32s, table CRC32s, metadata placement, partition ranges
and available primary/backup consistency. If the protective MBR is lost and no
valid legacy MBR partitions are present, topology and recovery use the entries
from a validated GPT copy. Input-derived parser slices use checked
access, and geometry arithmetic guards zero divisors and overflow.

Release builds use `panic = "unwind"`. Request dispatch and worker boundaries
convert unwinding panics into explicit errors. Abort-configured builds are
rejected at startup. `catch_unwind` does not isolate memory corruption, OOM aborts,
unsafe-code faults or non-terminating parser execution; there is no subprocess
parser sandbox.

Tool responses, including the JSON-RPC envelope, remain under 5 KB. `tools/list`
is a capability catalog and can exceed this budget. Input lines are limited to
256 KiB; notifications receive no response and unknown arguments are rejected.
The launcher runs only an existing local binary; unverified automatic downloads
are disabled. Journal replay, old inode and
PhotoRec aliases, and unsafe legacy subprocess adapters return `NotImplemented`.
Fragment scores are heuristics, not calibrated probabilities or format validation.

## Verification

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
python tests/test_e2e_recovery.py
python tests/test_recovery_upgrades.py
python tests/test_advanced_recovery.py
python tests/test_evidence_audit.py
python tests/test_usb_format_verify.py
python tests/test_recovery_skills.py
node --check bin/resc-mcp.js
```

Use `RESC_FUZZ_CASES=1000000` for the extended deterministic malformed-parser test.
`fuzz/` supplies separate cargo-fuzz targets for malformed boot structures and
overlay read/seek/patch operations; extended libFuzzer campaigns are separate work.
The E2E suite checks synthetic NTFS/FAT/GPT recovery, source hashes, manifest
hashes and extents, cross-chunk signatures, clone/map output, pagination, 4Kn WAL
replay after restart, and cancellation of a large extraction over stdio. Set
`RESC_MCP_BIN` to select a freshly built binary; `RECOVERYAI_MCP_BIN` remains a
fallback for existing configurations.

Synthetic tests do not certify failing real hardware or every corrupted image.
Validate acquisitions and exported formats independently before using evidence.


## General triage and MP4/MOV byte reconstruction

`diagnose_recovery` samples boot structures, identifies MBR/GPT and NTFS/FAT32/exFAT/EXT4
candidates, recognizes BitLocker markers and proposes multiple recovery
routes. It does not patch anything, diagnose hardware or infer encryption/TRIM
from entropy. The sampled locations and partition truncation are explicit.
If no sampled volume has recognized boot or superblock geometry or a sampled
partition lacks it, diagnosis suggests `METADATA_WITHOUT_VBR`. The workbench
runs this additional pass in `triage --deep` when suggested. To request only
this scan use `scan --kind METADATA_WITHOUT_VBR`. Both honor the scan bounds
and report `evidence_file` and `all_hits_file` on completion.

`ISO_BMFF_BOX_SCAN` is an asynchronous streaming search for plausible
ftyp/moov/mdat/moof headers. It carries cross-chunk signatures, reads 32/64-bit
sizes, rejects headers smaller than their fields and reports declared length and
whether it fits the scan range. False signatures and unrelated boxes remain
possible. Size 0 is an unknown-to-end candidate, not an inferred file length.

`analyze_video_candidate` reads an ordered, non-overlapping plan of byte ranges
without exporting it. It checks box bounds, bounded container nesting and
stco/co64 chunk starts against mdat payloads. It supports 32/64-bit box lengths
and size 0 within the supplied view. It skips large media payloads by seeking.
With stsc and stsz/stz2 it checks each track's sample byte ranges within mdat,
intra-track chunk overlap and stts/stss counts or indices when present.
Budgets are 4096 boxes, depth 12, 65536 offsets, 16 MiB of sample metadata
and 1,048,576 samples. The offset-only compatibility result can still be
`STRUCTURE_CONSISTENT` with `sample_extents_verified: false`. Set
`require_video_samples: true` when carving to require full sample byte checks
on the same overlay revision. This does not decode codecs, prove fragment
identity or reconstruct missing moov. Fragmented MP4 needs an external demuxer.
The separate [video CLI](../scripts/video_rebuild.py) tests permutations of
2–6 supplied ranges using sample checks and FFmpeg, or up to 7 with a
known SHA-256. It rejects ambiguous matches. It can rebuild a video-only
AVC or MJPEG container from one complete mdat with a supplied frame rate.

`CARVE_BY_BYTE_RANGES` accepts params `{ranges: [{source_byte_offset,
length_bytes}], filename?}`. It copies 1..4096 non-overlapping source extents in
output order, without requiring sector alignment. Source bounds/overflow checks,
overlay revision checks, cancellation, output guards and provenance manifests
apply. It does not guess fragment order or validate the exported format.

The Python workbench integrates optional local FFmpeg/ffprobe for MOV/MP4 demux
and full audio/video decode checks of exported candidates. This is CLI-level
verification, not an MCP subprocess tool or automatic codec repair. FFmpeg is
not bundled. See [the guide](recovery-guide.vi.md) and [licenses/provenance](open-source-engines.md).


## Independently researched three-case integration

The shared case IDs are PARTITION_BOOT, DELETED_METADATA and FRAGMENTS_CONTENT.
`diagnose_recovery` reports all three without forcing one failure hypothesis.
`analyze_partition_recovery` returns primary/backup GPT and NTFS/FAT32 evidence,
geometry/identity caveats and overlay-only proposals. GPT repair regenerates
location-dependent header fields and CRC; it never copies a backup header blindly.
Analysis does not apply repairs. See the case-1 research report for NTFS backup
location nuances and bounded hypotheses when volume boundaries are unknown.

`FAT32_DELETED_SCAN` accepts partition_start_lba and optional max_clusters (1..4096,
default 256). It scans deleted short entries in the FAT32 root directory, checks
FAT geometry, cycles, mirrors/active FAT and live root references, and spools hits
for pagination. Only one-cluster FAT-free candidates from a complete root scan
may include a byte export plan. Names are incomplete and content is unverified;
allocated, conflicting and unknown multi-cluster extents are not guessed. The
job holds the overlay while scanning; polling/cancellation remains independent.
Other inspection/patch calls can return busy. It does not implement journals,
NTFS undelete, subdirectory/LFN reconstruction or general deleted-chain recovery.

`analyze_file_candidate` validates ordered byte views for JPEG, PNG or MP4/MOV.
PNG validates chunk CRC/order and an IEND terminator; JPEG validates marker/segment
layout, table references and scan markers through EOI. Structure consistency is
not pixel decode or proof of correct fragment content. JPEG/PNG budgets are
64 MiB read, 16384 PNG chunks and 65536 JPEG markers. Unknown features, truncation
and budgets are distinct outcomes. MP4/MOV retains the ISO BMFF analyzer limits.

See [three-case guide](three-cases.vi.md) and independent reports under research/.
