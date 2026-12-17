//! Honest MCP capabilities and parameter schemas. LBAs use the session sector size.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[derive(Debug, Clone, Serialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}
fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> ToolDefinition {
    ToolDefinition {
        name: name.into(),
        description: description.into(),
        input_schema: json!({"type":"object","properties":properties,"required":required,"additionalProperties":false}),
    }
}
pub fn all_tools() -> Vec<ToolDefinition> {
    vec![
        tool("list_physical_drives","Enumerate Windows physical drives (read-only); up to eight samples, explicit errors if unavailable.",json!({}),&[]),
        tool("open_recovery_session","Open a source image or supported device read-only. Every LBA uses the session sector_size (512 or 4096). A durable WAL is restored with resume_session_id. Source-device exports require destination isolation and currently return NotImplemented.",json!({"target_path":{"type":"string"},"sector_size":{"type":"integer","enum":[512,4096]},"resume_session_id":{"type":"string","description":"Reopen an image session and replay its WAL"},"storage_diagnostics":{"type":"boolean","description":"Request Windows raw-device descriptor and write status using a read-only handle"}}),&["target_path"]),
        tool("scan_disk_topology","Validate MBR partition bounds, both GPT header CRC32s, array CRC32s and partition bounds. Return compact partition samples.",json!({"session_id":{"type":"string"}}),&["session_id"]),
        tool("diagnose_recovery","Read-only triage of MBR/GPT, sampled NTFS/FAT32/exFAT boot geometry, BitLocker markers and entropy; recommends multiple recovery routes without applying patches. Samples do not prove overwrite, encryption, physical health or recoverability.",json!({"session_id":{"type":"string"}}),&["session_id"]),
        tool("analyze_video_candidate","Inspect MP4/MOV box bounds and sample extents using stsc, stsz/stz2 and stco/co64. Check sample_extents_verified for full byte coverage through an ordered, non-overlapping byte reconstruction plan. Skips media payload; bounded to 4096 boxes, depth 12 and 65536 chunk offsets. STRUCTURE_CONSISTENT is not decode verification. Fragmented MP4 needs an external demuxer. Does not write source or output.",json!({"session_id":{"type":"string"},"ranges":{"type":"array","minItems":1,"maxItems":4096,"items":{"type":"object","properties":{"source_byte_offset":{"type":"integer","minimum":0},"length_bytes":{"type":"integer","minimum":1}},"required":["source_byte_offset","length_bytes"],"additionalProperties":false}}}),&["session_id","ranges"]),
        tool("analyze_partition_recovery","Case 1: compare validated primary/backup GPT and NTFS/FAT32 boot evidence; return bounded overlay-only repair proposals. Does not apply patches or establish file recoverability. Unknown volume identity requires independent confirmation.",json!({"session_id":{"type":"string"},"partition_start_lba":{"type":"integer","minimum":0}}),&["session_id"]),
        tool("analyze_file_candidate","Case 3: bounded JPEG marker/PNG CRC structure checks or MP4/MOV box analysis through ordered non-overlapping byte ranges. May identify a candidate terminator length; does not infer unknown fragment order or decode content. AUTO recognizes supported formats only.",json!({"session_id":{"type":"string"},"format":{"type":"string","enum":["AUTO","JPEG","PNG","MP4","MOV"],"default":"AUTO"},"ranges":{"type":"array","minItems":1,"maxItems":4096,"items":{"type":"object","properties":{"source_byte_offset":{"type":"integer","minimum":0},"length_bytes":{"type":"integer","minimum":1}},"required":["source_byte_offset","length_bytes"],"additionalProperties":false}}}),&["session_id","ranges"]),
        tool("inspect_sector_structure","Read 1..8 sectors through the overlay. Return bounded hex preview or boot/header analysis; boot signatures do not establish mountability.",json!({"session_id":{"type":"string"},"lba":{"type":"integer","minimum":0},"count":{"type":"integer","minimum":1,"maximum":8},"parse_as":{"type":"string","enum":["RAW_HEX","MBR","GPT","NTFS_VBR","FAT32_BPB"]}}),&["session_id","lba"]),
        tool("scan_filesystem_journals","Start NTFS_USN_SCAN for change records v2/v3 in the allocated $Extend/$UsnJrnl:$J stream. Poll job_id and read paginated hits. No journal replay or content recovery.",json!({"session_id":{"type":"string"},"start_record":{"type":"integer","minimum":16},"max_records":{"type":"integer","minimum":1,"maximum":65536},"partition_start_lba":{"type":"integer","minimum":0}}),&["session_id","partition_start_lba"]),
        tool("start_async_disk_job","Run a cancellable background job. EXFAT_DELETED_SCAN needs partition_start_lba. Use entry_id from an extractable hit for export. Each of NTFS_USN_SCAN, NTFS_STREAM_SCAN and NTFS_DELETED_SCAN requires partition_start_lba, accepts start_record (>=16) and max_records (1..65536, default 4096). Use next_record and read_scan_hits. FAT32_DELETED_SCAN inspects deleted SFN entries in a FAT32 root directory; params partition_start_lba required, max_clusters default 256 (1..4096). Bounded candidate evidence, not guaranteed undelete. ISO_BMFF_BOX_SCAN finds plausible ftyp/moov/mdat/moof headers with declared lengths; hits are not validated files or proven fragment matches. SIMD, ISO_BMFF_BOX_SCAN and METADATA_WITHOUT_VBR jobs accept start_lba/end_lba (exclusive) or count_sectors. Read metadata candidates with read_scan_hits. DD_RESCUE_CLONE requires destination_image and optional mapfile; uses native block copying, no resume. FRAGMENT_PREFILTER requires first_fragment_end_lba; optional candidate_start_lba/candidate_end_lba/cluster_sectors. Fragment scores are heuristics, not format validation. Poll returns counts and bounded samples.",json!({"session_id":{"type":"string"},"job_type":{"type":"string","enum":["SIMD_MAGIC_CARVE","SIMD_VBR_HUNT","METADATA_WITHOUT_VBR","FRAGMENT_PREFILTER","DD_RESCUE_CLONE","ISO_BMFF_BOX_SCAN","FAT32_DELETED_SCAN","NTFS_DELETED_SCAN","NTFS_USN_SCAN","NTFS_STREAM_SCAN","EXFAT_DELETED_SCAN"]},"params":{"type":"object"}}),&["session_id","job_type"]),
        tool("poll_async_job","Poll compact progress/result. Set cancel=true to request cooperative cancellation; wait for Cancelled acknowledgement.",json!({"job_id":{"type":"string"},"cancel":{"type":"boolean","default":false},"cursor":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":100}}),&["job_id"]),
        tool("read_scan_hits","Read persisted JSONL hits without rescanning. cursor is a byte offset returned by next_cursor. A page stops at the JSON budget even if limit is larger.",json!({"session_id":{"type":"string"},"job_id":{"type":"string"},"cursor":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":100}}),&["session_id","job_id"]),
        tool("virtual_patch_and_verify","Apply checked virtual patches backed by the session WAL. SUCCESS requires native NTFS/FAT root-index traversal and a valid file entry. Specify partition_start_lba for an orphaned volume. UNVERIFIED means patches remain applied but filesystem validation failed.",json!({"session_id":{"type":"string"},"partition_start_lba":{"type":"integer","minimum":0},"copy_from_lba":{"type":"integer","minimum":0},"to_lba":{"type":"integer","minimum":0},"patches":{"type":"array","minItems":1,"maxItems":256,"items":{"type":"object","properties":{"lba":{"type":"integer","minimum":0},"offset":{"type":"integer","minimum":0,"maximum":4095},"hex_data":{"type":"string","maxLength":8192}},"required":["lba","offset","hex_data"],"additionalProperties":false}},"description":{"type":"string","maxLength":512}}),&["session_id"]),
        tool("extract_recovered_data","Starts a DATA_EXTRACTION job immediately; poll_async_job reports bytes_written and accepts cancellation. Each output has a SHA-256 provenance manifest, staged before data publication. Exclusive output creation, no overwrite. CARVE_BY_BYTE_RANGES params: ranges [{source_byte_offset,length_bytes}] in output order, optional filename and require_video_samples (default false). Strict MP4/MOV mode requires verified sample extents, without decoding. No overlap or inferred fragment order. CARVE_BY_LBA_RANGES params: ranges [{start_lba,count}], optional filename. All modes accept optional params.acquisition_map (regular ddrescue map path) and acquisition_map_sha256. Check partial status. EXFAT_DELETED_EXTRACT takes partition_start_lba and entry_id. NTFS_STREAM_EXTRACT takes partition_start_lba, record_number, sequence_number and optional deleted, expected_sha256. Sparse and LZNT1 supported. EFS AES-256 needs a host-provided FEK and expected plaintext hash. NTFS_DELETED_EXTRACT requires partition_start_lba, record_number and sequence_number from a scan, optional filename. Rechecks allocation. TSK_TREE_EXTRACT uses native NTFS/FAT/exFAT/clean EXT4 extent parsers through RAM, params: {partition_start_lba}; exports allocated user files recursively, not deleted records or alternate streams. Tree quotas: 10000 files, 8 GiB, depth 64; errors preserve completed files, remove current incomplete file.",json!({"session_id":{"type":"string"},"mode":{"type":"string","enum":["CARVE_BY_LBA_RANGES","CARVE_BY_BYTE_RANGES","TSK_TREE_EXTRACT","NTFS_DELETED_EXTRACT","EXFAT_DELETED_EXTRACT","NTFS_STREAM_EXTRACT"]},"output_dir":{"type":"string"},"params":{"type":"object"}}),&["session_id","mode","output_dir"]),
        tool("disk_scan_partitions","Legacy alias: open an image/device and validate partition structures.",json!({"drive_number":{"type":"integer","minimum":0},"image_path":{"type":"string"}}),&[]),
        tool("disk_read_boot_sector","Legacy alias: inspect NTFS boot parameters at partition_lba.",json!({"partition_lba":{"type":"integer","minimum":0}}),&["partition_lba"]),
        tool("disk_apply_patch","Legacy alias for checked RAM byte patches.",json!({"lba":{"type":"integer","minimum":0},"offset":{"type":"integer","minimum":0,"maximum":4095},"hex_data":{"type":"string"},"description":{"type":"string"}}),&["lba","offset","hex_data","description"]),
        tool("disk_rollback_patches","Rollback all patches when rollback_all=true; otherwise undo only the last patch in the default session.",json!({"rollback_all":{"type":"boolean","default":false}}),&[]),
    ]
}

// ============================================================================
// Parameter Deserialization Structs
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRecoverySessionParams {
    #[serde(alias = "path")]
    pub target_path: String,
    pub sector_size: Option<u32>,
    #[serde(default)]
    pub storage_diagnostics: bool,
    pub resume_session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanDiskTopologyParams {
    pub session_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectSectorStructureParams {
    pub session_id: String,
    pub lba: u64,
    pub parse_as: Option<String>,
    pub count: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanFilesystemJournalsParams {
    pub session_id: String,
    pub partition_start_lba: u64,
    pub start_record: Option<u64>,
    pub max_records: Option<u64>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartAsyncDiskJobParams {
    pub session_id: String,
    pub job_type: String,
    pub params: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollAsyncJobParams {
    pub job_id: String,
    #[serde(default)]
    pub cancel: bool,
    #[serde(alias = "cursor_offset")]
    pub cursor: Option<u64>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinglePatch {
    pub lba: u64,
    pub offset: usize,
    pub hex_data: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualPatchAndVerifyParams {
    pub partition_start_lba: Option<u64>,
    pub session_id: String,
    pub copy_from_lba: Option<u64>,
    pub to_lba: Option<u64>,
    pub patches: Option<Vec<SinglePatch>>,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractRecoveredDataParams {
    pub session_id: String,
    #[serde(alias = "source_type")]
    pub mode: String,
    pub params: Option<Value>,
    #[serde(alias = "target_dir")]
    pub output_dir: String,
}

// Legacy structs
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanPartitionsParams {
    pub drive_number: Option<i32>,
    pub image_path: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadBootSectorParams {
    pub partition_lba: u64,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyPatchParams {
    pub lba: u64,
    pub offset: usize,
    pub hex_data: String,
    pub description: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackPatchesParams {
    pub rollback_all: Option<bool>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanSignaturesParams {
    pub start_lba: u64,
    pub count_sectors: Option<u64>,
    pub file_types: Option<Vec<String>>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalyzeEntropyParams {
    pub start_lba: u64,
    pub count_sectors: Option<u64>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractFileParams {
    pub partition_offset: u64,
    pub inode: u64,
    pub output_filename: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCarvingParams {
    pub file_types: Option<Vec<String>>,
    pub output_dir: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadScanHitsParams {
    pub session_id: String,
    pub job_id: String,
    #[serde(default, alias = "cursor_offset")]
    pub cursor: u64,
    pub limit: Option<usize>,
}
