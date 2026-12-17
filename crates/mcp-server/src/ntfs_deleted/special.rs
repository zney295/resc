//! NTFS allocation-aware extraction for sparse, compressed and EFS streams.
use super::*;
use crate::manifest::{AuditedOutput, DerivedRange};
use aes::cipher::{BlockDecrypt, KeyInit};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub partition_start_lba: u64,
    pub record_number: u64,
    pub sequence_number: u16,
    #[serde(default)]
    pub deleted: bool,
    pub filename: Option<String>,
    pub expected_sha256: Option<String>,
}

pub(super) fn physical(attr: &[u8], mft: &Mft, allocated: bool) -> Result<Vec<SourceRange>> {
    ensure!(attr[8] == 1, "Expected a nonresident stream");
    let flags = small(attr, 12);
    let g = &mft.geometry;
    let ranges = mapping_pairs(attr, g, flags & 0x8001 != 0)?;
    for r in &ranges {
        ensure!(
            all_bits(
                &mft.allocated,
                (r.source_byte_offset - g.base) / g.cluster,
                r.length_bytes / g.cluster,
                allocated
            ),
            "NTFS cluster allocation mismatch"
        );
    }
    Ok(ranges)
}

fn unnamed(record: &Record) -> Result<&[u8]> {
    let mut matching = record
        .attrs
        .iter()
        .map(|&(p, n)| &record.data[p..p + n])
        .filter(|a| uint(a, 0) == 0x80 && a[9] == 0);
    let a = matching.next().context("Missing unnamed DATA")?;
    ensure!(
        matching.next().is_none() && a[8] == 1,
        "Ambiguous or resident DATA"
    );
    Ok(a)
}

fn kind(attr: &[u8], cluster: u64) -> Result<&'static str> {
    match (small(attr, 12), small(attr, 34)) {
        (0x8000, 0 | 4) => Ok("SPARSE"),
        (1 | 0x8001, 4) if cluster <= 4096 => Ok("LZNT1"),
        (0x4000, 0) => Ok("EFS"),
        _ => anyhow::bail!("Unsupported NTFS flags or compression unit"),
    }
}
pub(super) fn hit(mft: &Mft, record: &Record, number: u64) -> Result<Option<Value>> {
    let Ok(a) = unnamed(record) else {
        return Ok(None);
    };
    let Ok(method) = kind(a, mft.geometry.cluster) else {
        return Ok(None);
    };
    let flags = small(&record.data, 22);
    let live = flags & 1 != 0;
    if flags & 2 != 0 || bit(&mft.used, number) != live {
        return Ok(None);
    }
    let size = long(a, 48);
    let valid = size > 0 && size <= 8 << 30 && physical(a, mft, live).is_ok();
    Ok(Some(
        json!({"record_number":number,"sequence_number":small(&record.data,16),
        "deleted":!live,"name_hint":record.name()?.chars().take(120).collect::<String>(),"method":method,
        "size_bytes":size,"allocation_checked":valid,"requires_fek":method=="EFS","content_verified":false}),
    ))
}

// MS-XCA LZNT1. Back references may copy overlapping data within this chunk only.
fn decompress(input: &[u8], wanted: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(wanted);
    let mut pos = 0;
    while out.len() < wanted {
        ensure!(pos + 2 <= input.len(), "Short LZNT1 header");
        let h = small(input, pos);
        pos += 2;
        let end = pos + (h & 4095) + 1;
        ensure!(
            h & 0x7000 == 0x3000 && end <= input.len(),
            "Invalid LZNT1 chunk"
        );
        let base = out.len();
        if h & 0x8000 == 0 {
            out.extend_from_slice(&input[pos..end]);
            pos = end;
        } else {
            while pos < end {
                let flags = input[pos];
                pos += 1;
                ensure!(pos < end, "Empty LZNT1 token group");
                for i in 0..8 {
                    if pos == end {
                        break;
                    }
                    let done = out.len() - base;
                    ensure!(done < 4096, "Oversized LZNT1 chunk");
                    if flags & (1 << i) == 0 {
                        out.push(input[pos]);
                        pos += 1;
                        continue;
                    }
                    ensure!(pos + 2 <= end, "Short LZNT1 match");
                    let token = small(input, pos);
                    pos += 2;
                    let mut shift = 12;
                    while (1usize << (16 - shift)) < done {
                        shift -= 1
                    }
                    let distance = (token >> shift) + 1;
                    let length = (token & ((1 << shift) - 1)) + 3;
                    ensure!(
                        distance <= done && done + length <= 4096,
                        "Invalid LZNT1 reference"
                    );
                    for _ in 0..length {
                        out.push(out[out.len() - distance]);
                    }
                }
            }
        }
        ensure!(
            out.len() >= wanted || out.len() - base == 4096,
            "Short intermediate LZNT1 chunk"
        );
    }
    out.truncate(wanted);
    Ok(out)
}

fn cipher() -> Result<aes::Aes256> {
    let path = std::env::var_os("RESC_EFS_FEK_FILE")
        .context("EFS requires an explicitly provided file encryption key")?;
    let meta = std::fs::symlink_metadata(&path)?;
    ensure!(
        meta.is_file() && meta.len() == 32,
        "Expected a regular 32-byte AES-256 FEK file"
    );
    let mut key = Zeroizing::new([0u8; 32]);
    let mut f = std::fs::File::open(path)?;
    f.read_exact(&mut *key)?;
    ensure!(f.read(&mut [0u8])? == 0, "FEK changed");
    Ok(aes::Aes256::new_from_slice(&*key).expect("32 byte key"))
}

fn decrypt(cipher: &aes::Aes256, data: &mut [u8], offset: u64) {
    for (n, sector) in data.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        let at = offset + n as u64 * 512;
        let mut prev = [0u8; 16];
        prev[..8].copy_from_slice(&0x5816657be9161312u64.wrapping_add(at).to_le_bytes());
        prev[8..].copy_from_slice(&0x1989adbe44918961u64.wrapping_add(at).to_le_bytes());
        for block in sector.as_chunks_mut::<16>().0 {
            let saved = *block;
            cipher.decrypt_block(block.into());
            for (b, p) in block.iter_mut().zip(prev) {
                *b ^= p;
            }
            prev = saved;
        }
    }
}

// The caller also uses this for allocated files encountered in a validated directory.
pub fn extract<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    params: Request,
    output: &Path,
    progress: &ExtractionProgress<'_>,
    audit: &AuditContext,
    max_bytes: u64,
) -> Result<Value> {
    let map = audit.acquisition.as_deref();
    let mft = Mft::open(disk, params.partition_start_lba, map)?;
    let g = &mft.geometry;
    let n = params.record_number;
    ensure!(
        n >= 16 && n < mft.count && bit(&mft.used, n) != params.deleted,
        "NTFS MFT allocation mismatch"
    );
    let (bytes, source) = read_record(disk, g, &mft.records, n)?;
    source.require_metadata(map, g.sector)?;
    let record = Record::parse(bytes, source, n)?;
    ensure!(
        params.sequence_number > 0
            && small(&record.data, 16) == params.sequence_number as usize
            && small(&record.data, 22) & 3 == usize::from(!params.deleted),
        "NTFS sequence or flags changed"
    );
    let name = record.name()?;
    let attr = unnamed(&record)?;
    let method = kind(attr, g.cluster)?;
    let size = long(attr, 48);
    let init = long(attr, 56);
    ensure!(size > 0 && size <= max_bytes, "NTFS stream size limit");
    let encrypted = method == "EFS";
    let key = if encrypted {
        ensure!(
            params
                .expected_sha256
                .as_ref()
                .is_some_and(|s| s.len() == 64)
                && init == size,
            "EFS requires expected plaintext SHA-256 and initialized data"
        );
        Some(cipher()?)
    } else {
        None
    };
    let ranges = physical(attr, &mft, !params.deleted)?;
    let unit = if method == "LZNT1" {
        g.cluster * 16
    } else {
        65536
    };
    let mut parts = Vec::new();
    let mut zeros = 0;
    let mut at = 0;
    let mut total_inputs = 0;
    let filename = params.filename.unwrap_or_else(|| format!("ntfs-{n}.bin"));
    let mut out = AuditedOutput::new(audit, output, &filename)?;
    while at < size {
        progress.check()?;
        ensure!(parts.len() < 65536, "Too many transformed NTFS ranges");
        let first = ranges.partition_point(|r| r.output_byte_offset + r.length_bytes <= at);
        let mut end = (at + unit).min(size);
        if at >= init {
            end = size
        } else {
            end = end.min(init)
        }
        if method != "LZNT1" && at < init {
            if let Some(r) = ranges.get(first) {
                end = end.min(if r.output_byte_offset > at {
                    r.output_byte_offset
                } else {
                    r.output_byte_offset + r.length_bytes
                });
            }
        }
        let read_end = match method {
            "LZNT1" => at + unit,
            "EFS" => end.div_ceil(512) * 512,
            _ => end,
        };
        let mut inputs = Vec::new();
        let mut raw = Vec::new();
        if at < init {
            for r in &ranges[first..] {
                if r.output_byte_offset >= read_end {
                    break;
                }
                let from = at.max(r.output_byte_offset);
                ensure!(
                    from == at + raw.len() as u64,
                    "Non-prefix NTFS compression unit"
                );
                let length = read_end.min(r.output_byte_offset + r.length_bytes) - from;
                let source = r.source_byte_offset + from - r.output_byte_offset;
                if let Some(map) = map {
                    map.require_metadata(source, length)?
                }
                let off = raw.len();
                inputs.push(SourceRange::new(off as u64, source, length, g.sector));
                raw.resize(off + length as usize, 0);
                disk.seek(SeekFrom::Start(source))?;
                disk.read_exact(&mut raw[off..])?;
            }
        }
        total_inputs += inputs.len();
        ensure!(total_inputs <= 262144, "Too many NTFS inputs");
        let len = end - at;
        let transform = if let Some(key) = &key {
            ensure!(raw.len() as u64 == read_end - at, "Incomplete EFS sector");
            decrypt(key, &mut raw, at);
            "EFS_AES256"
        } else if raw.is_empty() {
            zeros += len;
            "ZERO"
        } else if method == "LZNT1" && raw.len() as u64 != unit {
            raw = decompress(&raw, len as usize)?;
            "LZNT1"
        } else {
            "COPY"
        };
        let mut left = len;
        let empty = [0u8; 65536];
        while left > 0 {
            progress.check()?;
            let count = left.min(65536) as usize;
            if raw.is_empty() {
                out.write(&empty[..count])?
            } else {
                ensure!(
                    raw.len() >= count && len <= 65536,
                    "Short transformed stream"
                );
                out.write(&raw[..count])?;
            }
            left -= count as u64;
            progress.written(count as u64);
        }
        parts.push(DerivedRange {
            kind: transform,
            output_byte_offset: at,
            length_bytes: len,
            inputs,
        });
        at = end;
    }
    if let Some(hash) = &params.expected_sha256 {
        out.verify_hash(hash)?;
    }
    out.update_bad_sectors(&disk.bad_sector_ranges());
    let mut result=out.finish_derived(parts,json!({"filesystem":"NTFS","method":method,"record_number":n,"sequence_number":params.sequence_number,
        "name_hint":name,"deleted":params.deleted,"initialized_bytes":init,"content_verified":params.expected_sha256.is_some()}))?;
    result["total_bytes_recovered"] = json!(size - zeros);
    result["logical_zero_bytes"] = json!(zeros);
    result["status"] = json!("extracted");
    result["mode"] = json!("NTFS_STREAM_EXTRACT");
    Ok(result)
}
