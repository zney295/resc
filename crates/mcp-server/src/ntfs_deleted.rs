//! Conservative undelete from NTFS 3.1 base records. No inferred runs or journal replay.
use crate::{
    extraction::{ExtractionProgress, StreamPlan},
    manifest::{AuditContext, SourceRange},
};
use anyhow::{ensure, Context, Result};
use core_io::{RawStorageReader, VirtualDiskOverlay};
use serde::Deserialize;
use serde_json::{json, Value};
pub mod journal;
pub mod special;
use std::{
    io::{Read, Seek, SeekFrom},
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scan {
    pub partition_start_lba: u64,
    pub start_record: Option<u64>,
    pub max_records: Option<u64>,
}
impl Scan {
    pub fn validate(&self, sectors: u64) -> Result<()> {
        ensure!(
            self.partition_start_lba < sectors
                && self.start_record.unwrap_or(16) >= 16
                && (1..=65536).contains(&self.max_records.unwrap_or(4096)),
            "Invalid NTFS partition, start_record (>=16) or max_records (1..65536)"
        );
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extract {
    partition_start_lba: u64,
    record_number: u64,
    sequence_number: u16,
    filename: Option<String>,
}

fn small(data: &[u8], at: usize) -> usize {
    u16::from_le_bytes(data[at..at + 2].try_into().unwrap()) as usize
}
fn uint(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}
fn long(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}
fn bit(data: &[u8], index: u64) -> bool {
    data[(index / 8) as usize] & (1 << (index % 8)) != 0
}

struct Geometry {
    base: u64,
    sector: usize,
    cluster: u64,
    clusters: u64,
    record: usize,
}
struct Stream {
    ranges: Vec<SourceRange>,
    size: u64,
    resident: bool,
}
impl Stream {
    fn require_metadata(&self, map: Option<&crate::acquisition::Map>, sector: usize) -> Result<()> {
        if let Some(map) = map {
            for r in self.slice(0, self.size, sector)? {
                map.require_metadata(r.source_byte_offset, r.length_bytes)?;
            }
        }
        Ok(())
    }
    fn slice(&self, offset: u64, size: u64, sector: usize) -> Result<Vec<SourceRange>> {
        ensure!(
            offset <= self.size && size <= self.size - offset,
            "Invalid NTFS stream bounds"
        );
        let mut out = Vec::new();
        let mut done = 0;
        let first = self
            .ranges
            .partition_point(|r| r.output_byte_offset + r.length_bytes <= offset);
        for r in &self.ranges[first..] {
            if done == size {
                break;
            }
            let within = (offset + done)
                .checked_sub(r.output_byte_offset)
                .context("Gap in NTFS stream")?;
            let n = (size - done).min(r.length_bytes - within);
            out.push(SourceRange::new(
                done,
                r.source_byte_offset + within,
                n,
                sector,
            ));
            done += n;
        }
        ensure!(done == size, "Short NTFS runlist");
        Ok(out)
    }
    fn bytes<R: RawStorageReader>(
        &self,
        disk: &mut VirtualDiskOverlay<R>,
        limit: u64,
    ) -> Result<Vec<u8>> {
        ensure!(self.size <= limit, "NTFS metadata stream exceeds budget");
        let mut out = vec![0; self.size as usize];
        for r in self.slice(0, self.size, disk.sector_size())? {
            disk.seek(SeekFrom::Start(r.source_byte_offset))?;
            let target = &mut out[r.output_byte_offset as usize..][..r.length_bytes as usize];
            for chunk in target.chunks_mut(65536) {
                disk.read_exact(chunk)?;
            }
        }
        Ok(out)
    }
}

struct Record {
    data: Vec<u8>,
    source: Stream,
    usa: usize,
    attrs: Vec<(usize, usize)>,
}
impl Record {
    fn parse(mut data: Vec<u8>, source: Stream, number: u64) -> Result<Self> {
        ensure!(
            data.len() >= 512
                && &data[..4] == b"FILE"
                && uint(&data, 44) as u64 == number
                && uint(&data, 28) as usize == data.len()
                && long(&data, 32) == 0,
            "Invalid or extension MFT record"
        );
        let usa = small(&data, 4);
        let count = small(&data, 6);
        let mut pos = small(&data, 20);
        let used = uint(&data, 24) as usize;
        ensure!(
            usa >= 48
                && usa.is_multiple_of(2)
                && count == data.len() / 512 + 1
                && usa + count * 2 <= pos.min(510)
                && pos.is_multiple_of(8)
                && used <= data.len(),
            "Invalid MFT update sequence geometry"
        );
        let marker = small(&data, usa);
        ensure!(
            marker != 0 && marker != 0xffff,
            "Invalid MFT update sequence"
        );
        for i in 1..count {
            let trailer = i * 512 - 2;
            ensure!(small(&data, trailer) == marker, "Torn MFT record");
            data.copy_within(usa + 2 * i..usa + 2 * i + 2, trailer);
        }
        let mut attrs = Vec::new();
        loop {
            ensure!(pos + 4 <= used, "Missing MFT attribute terminator");
            let kind = uint(&data, pos);
            if kind == u32::MAX {
                break;
            }
            ensure!(kind != 0x20, "Unsupported NTFS attribute list");
            ensure!(pos + 24 <= used, "Truncated MFT attribute");
            let length = uint(&data, pos + 4) as usize;
            let nonresident = data[pos + 8];
            let min = if nonresident == 1 { 64 } else { 24 };
            ensure!(
                nonresident <= 1
                    && length >= min
                    && length.is_multiple_of(8)
                    && length <= used - pos,
                "Invalid MFT attribute length"
            );
            let attr = &data[pos..pos + length];
            let names = attr[9] as usize * 2;
            let name_pos = small(attr, 10);
            let offset = small(attr, if nonresident == 1 { 32 } else { 20 });
            ensure!(
                offset >= min
                    && offset <= length
                    && (names == 0 || (name_pos >= min && name_pos + names <= offset)),
                "Invalid MFT attribute offset"
            );
            if nonresident == 0 {
                ensure!(
                    uint(attr, 16) as usize <= length - offset,
                    "Invalid resident size"
                )
            }
            attrs.push((pos, length));
            pos += length;
        }
        Ok(Self {
            data,
            source,
            usa,
            attrs,
        })
    }
    fn name(&self) -> Result<String> {
        for &(pos, len) in &self.attrs {
            let attr = &self.data[pos..pos + len];
            if uint(attr, 0) != 0x30 || attr[8] != 0 {
                continue;
            }
            let value = &attr[small(attr, 20)..][..uint(attr, 16) as usize];
            ensure!(
                value.len() >= 66
                    && value[65] <= 3
                    && value[64] != 0
                    && value.len() == 66 + value[64] as usize * 2,
                "Invalid NTFS file name"
            );
            let units: Vec<_> = value[66..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|w| small(w, 0) as u16)
                .collect();
            let name = String::from_utf16(&units)?;
            ensure!(!name.chars().any(char::is_control), "Invalid NTFS name");
            return Ok(name);
        }
        anyhow::bail!("Missing resident FILE_NAME")
    }
    fn stream(&self, kind: u32, g: &Geometry) -> Result<Stream> {
        let mut attrs = self
            .attrs
            .iter()
            .copied()
            .filter(|(p, _)| uint(&self.data, *p) == kind && self.data[*p + 9] == 0);
        let (pos, len) = attrs.next().context("Missing unnamed NTFS attribute")?;
        ensure!(attrs.next().is_none(), "Duplicate unnamed NTFS attribute");
        let attr = &self.data[pos..pos + len];
        ensure!(
            small(attr, 12) == 0,
            "Unsupported NTFS sparse, compressed or encrypted data"
        );
        if attr[8] == 1 {
            return nonresident(attr, g);
        }
        let size = uint(attr, 16) as u64;
        let base = pos + small(attr, 20);
        let mut done = 0;
        let mut ranges = Vec::new();
        // The physical trailer has a sequence marker. Its actual bytes live in the USA.
        while done < size {
            let at = base + done as usize;
            let within = at % 512;
            let (source, n) = if within >= 510 {
                (self.usa + 2 * (at / 512 + 1) + within - 510, 512 - within)
            } else {
                (at, 510 - within)
            };
            let length = (size - done).min(n as u64);
            for mut part in self.source.slice(source as u64, length, g.sector)? {
                part.output_byte_offset += done;
                ranges.push(part);
            }
            done += length;
        }
        Ok(Stream {
            ranges,
            size,
            resident: true,
        })
    }
}

fn nonresident(attr: &[u8], g: &Geometry) -> Result<Stream> {
    let size = long(attr, 48);
    let allocated = long(attr, 40);
    ensure!(
        long(attr, 16) == 0 && small(attr, 34) == 0 && long(attr, 56) == size && size <= allocated,
        "Unsupported partial, uninitialized or compressed NTFS stream"
    );
    let ranges = mapping_pairs(attr, g, false)?;
    Ok(Stream {
        ranges,
        size,
        resident: false,
    })
}

fn mapping_pairs(attr: &[u8], g: &Geometry, holes: bool) -> Result<Vec<SourceRange>> {
    let allocated = long(attr, 40);
    ensure!(
        long(attr, 16) == 0 && long(attr, 56) <= long(attr, 48) && long(attr, 48) <= allocated,
        "Invalid NTFS stream geometry"
    );
    let mut index = small(attr, 32);
    let mut ranges = Vec::new();
    let mut prev = 0i64;
    let mut bytes = 0u64;
    let mut spans = Vec::new();
    loop {
        let header = *attr.get(index).context("Unterminated NTFS mapping pairs")?;
        if header == 0 {
            break;
        }
        index += 1;
        let n = (header & 15) as usize;
        let d = (header >> 4) as usize;
        ensure!(
            (1..=8).contains(&n) && (d > 0 || holes) && d <= 8 && index + n + d <= attr.len(),
            "Sparse or invalid NTFS run"
        );
        let mut raw = [0; 8];
        raw[..n].copy_from_slice(&attr[index..index + n]);
        let count = u64::from_le_bytes(raw);
        index += n;
        if d == 0 {
            ensure!(count > 0, "Empty NTFS sparse run");
            bytes = bytes
                .checked_add(
                    count
                        .checked_mul(g.cluster)
                        .context("Sparse length overflow")?,
                )
                .context("Sparse offset overflow")?;
            continue;
        }
        let mut raw = if attr[index + d - 1] & 128 != 0 {
            [255; 8]
        } else {
            [0; 8]
        };
        raw[..d].copy_from_slice(&attr[index..index + d]);
        index += d;
        prev = prev
            .checked_add(i64::from_le_bytes(raw))
            .context("NTFS run delta overflow")?;
        let lcn = u64::try_from(prev)?;
        ensure!(
            lcn > 0 && lcn < g.clusters && count > 0 && count <= g.clusters - lcn,
            "NTFS run outside volume"
        );
        let length = count * g.cluster;
        let source = g.base + lcn * g.cluster;
        ranges.push(SourceRange::new(bytes, source, length, g.sector));
        spans.push((lcn, lcn + count));
        bytes = bytes
            .checked_add(length)
            .context("NTFS run length overflow")?;
    }
    spans.sort_unstable();
    ensure!(
        bytes > 0
            && bytes == allocated
            && long(attr, 24) == bytes / g.cluster - 1
            && spans.windows(2).all(|p| p[0].1 <= p[1].0),
        "Inconsistent or overlapping NTFS runs"
    );
    if holes {
        ensure!(
            small(attr, 32) >= 72
                && long(attr, 64) == ranges.iter().map(|r| r.length_bytes).sum::<u64>(),
            "Inconsistent NTFS physical allocation"
        );
    }
    Ok(ranges)
}

struct Mft {
    geometry: Geometry,
    records: Stream,
    used: Vec<u8>,
    allocated: Vec<u8>,
    count: u64,
}
fn read_record<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    g: &Geometry,
    records: &Stream,
    number: u64,
) -> Result<(Vec<u8>, Stream)> {
    let size = g.record as u64;
    let offset = number
        .checked_mul(size)
        .context("MFT record offset overflow")?;
    let stream = Stream {
        ranges: records.slice(offset, size, g.sector)?,
        resident: false,
        size,
    };
    Ok((stream.bytes(disk, size)?, stream))
}
fn all_bits(bitmap: &[u8], start: u64, length: u64, expected: bool) -> bool {
    let end = start + length;
    let first = start.div_ceil(8).min(end / 8);
    let last = end / 8;
    if first == last {
        return (start..end).all(|i| bit(bitmap, i) == expected);
    }
    (start..first * 8).all(|i| bit(bitmap, i) == expected)
        && bitmap[first as usize..last as usize]
            .iter()
            .all(|&b| b == if expected { 255 } else { 0 })
        && (last * 8..end).all(|i| bit(bitmap, i) == expected)
}
impl Mft {
    fn open<R: RawStorageReader>(
        disk: &mut VirtualDiskOverlay<R>,
        lba: u64,
        map: Option<&crate::acquisition::Map>,
    ) -> Result<Self> {
        let sector = disk.sector_size();
        let total = disk.len_bytes() / sector as u64;
        ensure!(lba < total, "Invalid NTFS partition");
        if let Some(map) = map {
            map.require_metadata(lba * sector as u64, sector as u64)?;
        }
        let layout = crate::topology::read_layout(disk, sector as u32)?;
        let limit = layout.partition_sectors(lba).unwrap_or(total - lba);
        let mut buf = vec![0; sector];
        disk.read_sectors(lba, 1, &mut buf)?;
        let boot = disk_parsers::ntfs_parser::analyze_ntfs_vbr(&buf);
        ensure!(
            boot.valid
                && boot.total_sectors <= limit
                && boot.bytes_per_sector as usize == sector
                && boot.mft_record_size_bytes.is_power_of_two()
                && boot.mft_lcn != 0,
            "Invalid NTFS boot or partition bounds"
        );
        let g = Geometry {
            base: lba * sector as u64,
            sector,
            cluster: sector as u64 * boot.sectors_per_cluster as u64,
            clusters: boot.total_sectors / boot.sectors_per_cluster as u64,
            record: boot.mft_record_size_bytes as usize,
        };
        let address = g.base + boot.mft_lcn * g.cluster;
        let size = g.record as u64;
        ensure!(
            size <= (g.clusters - boot.mft_lcn) * g.cluster,
            "MFT bootstrap exceeds volume"
        );
        let source = Stream {
            ranges: vec![SourceRange::new(0, address, size, sector)],
            size,
            resident: false,
        };
        source.require_metadata(map, sector)?;
        let record = Record::parse(source.bytes(disk, size)?, source, 0)?;
        ensure!(small(&record.data, 22) & 3 == 1, "Inactive NTFS MFT");
        let records = record.stream(0x80, &g)?;
        ensure!(
            !records.resident
                && records.size.is_multiple_of(size)
                && records.ranges[0].source_byte_offset == address
                && records.ranges[0].length_bytes >= size,
            "Invalid MFT data mapping"
        );
        let count = records.size / size;
        let used_stream = record.stream(0xb0, &g)?;
        used_stream.require_metadata(map, sector)?;
        let used = used_stream.bytes(disk, 16 << 20)?;
        ensure!(
            count >= 16 && count <= (used.len() as u64) * 8 && bit(&used, 0) && bit(&used, 6),
            "Invalid MFT allocation bitmap"
        );
        let (raw, source) = read_record(disk, &g, &records, 6)?;
        source.require_metadata(map, sector)?;
        let bitmap = Record::parse(raw, source, 6)?;
        ensure!(
            small(&bitmap.data, 22) & 3 == 1,
            "Inactive NTFS volume bitmap"
        );
        let allocation = bitmap.stream(0x80, &g)?;
        allocation.require_metadata(map, sector)?;
        let allocated = allocation.bytes(disk, 64 << 20)?;
        ensure!(
            g.clusters <= (allocated.len() as u64) * 8,
            "Short NTFS volume bitmap"
        );
        for stream in [&records, &used_stream, &allocation] {
            if !stream.resident {
                for r in &stream.ranges {
                    ensure!(
                        all_bits(
                            &allocated,
                            (r.source_byte_offset - g.base) / g.cluster,
                            r.length_bytes / g.cluster,
                            true
                        ),
                        "NTFS bitmap contradicts system allocation"
                    );
                }
            }
        }
        Ok(Self {
            geometry: g,
            records,
            used,
            allocated,
            count,
        })
    }
    fn candidate(&self, record: &Record, number: u64) -> Result<(Value, Option<StreamPlan>)> {
        let sequence = small(&record.data, 16);
        ensure!(
            number >= 16 && sequence > 0 && small(&record.data, 22) == 0,
            "Not a deleted NTFS base file"
        );
        let name = record.name()?;
        let mut hit = json!({"kind":"NTFS_DELETED_MFT","record_number":number,"sequence_number":sequence,
            "name_hint":name.chars().take(120).collect::<String>(),"content_verified":false,"extractable":false});
        if bit(&self.used, number) {
            hit["allocation_state"] = json!("MFT_BITMAP_IN_USE");
            return Ok((hit, None));
        }
        let g = &self.geometry;
        let Ok(data) = record.stream(0x80, g) else {
            hit["allocation_state"] = json!("UNSUPPORTED_OR_INVALID_DATA");
            return Ok((hit, None));
        };
        hit["resident"] = json!(data.resident);
        hit["size_bytes"] = json!(data.size);
        if data.size == 0
            || data.size > 8 << 30
            || data.ranges.iter().any(|r| r.length_bytes > 8 << 30)
        {
            hit["allocation_state"] = json!("EMPTY_OR_OVER_BUDGET");
            return Ok((hit, None));
        }
        if !data.resident
            && !data.ranges.iter().all(|r| {
                all_bits(
                    &self.allocated,
                    (r.source_byte_offset - g.base) / g.cluster,
                    r.length_bytes / g.cluster,
                    false,
                )
            })
        {
            hit["allocation_state"] = json!("CLUSTER_IN_USE");
            return Ok((hit, None));
        }
        let ranges = data.slice(0, data.size, g.sector)?;
        hit["allocation_state"] = json!(if data.resident {
            "RESIDENT_UNVERIFIED"
        } else {
            "FREE_RUNS_UNVERIFIED"
        });
        hit["extractable"] = json!(true);
        hit["extent_count"] = json!(ranges.len());
        let evidence = json!({"filesystem":"NTFS","partition_start_lba":g.base/g.sector as u64,
            "deleted_record":number,"sequence_number":sequence,"name_hint":name,"resident":data.resident,
            "mft_bitmap_checked":true,"cluster_bitmap_checked":!data.resident,"content_verified":false});
        Ok((
            hit,
            Some(StreamPlan {
                ranges,
                zero_tail: 0,
                evidence,
            }),
        ))
    }
}

pub fn scan<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    params: Scan,
    mut progress: impl FnMut(u64, u64, u64) -> Result<()>,
    mut emit: impl FnMut(Value) -> Result<()>,
) -> Result<Value> {
    let mft = Mft::open(disk, params.partition_start_lba, None)?;
    let start = params.start_record.unwrap_or(16);
    ensure!(start <= mft.count, "start_record exceeds MFT");
    let end = mft.count.min(start + params.max_records.unwrap_or(4096));
    ensure!(
        (end - start) * mft.geometry.record as u64 <= 256 << 20,
        "Scan exceeds 256 MiB record budget"
    );
    let (mut hits, mut eligible, mut invalid, mut empty, mut live) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for number in start..end {
        progress(number - start, end - start, hits)?;
        let (raw, source) = read_record(disk, &mft.geometry, &mft.records, number)?;
        if raw.iter().all(|&b| b == 0) {
            empty += 1;
            continue;
        }
        if &raw[..4] == b"FILE" && small(&raw, 22) & 3 != 0 {
            live += 1;
            continue;
        }
        match Record::parse(raw, source, number).and_then(|r| mft.candidate(&r, number)) {
            Ok((hit, plan)) => {
                eligible += u64::from(plan.is_some());
                hits += 1;
                emit(hit)?;
            }
            Err(_) => invalid += 1,
        }
    }
    progress(end - start, end - start, hits)?;
    Ok(
        json!({"case_id":"DELETED_METADATA","scope":"NTFS_BASE_MFT_RECORDS","partition_start_lba":params.partition_start_lba,
        "start_record":start,"end_record":end,"records_scanned":end-start,"total_records":mft.count,
        "next_record":(end<mft.count).then_some(end),"hits_count":hits,"extractable_candidates":eligible,
        "invalid_or_unsupported":invalid,"empty_records":empty,"in_use_or_directory":live,
        "limitations":["Allocation reflects the current image. Earlier overwrites cannot be ruled out.",
        "No journals, attribute lists, sparse, encrypted or compressed streams."]}),
    )
}

pub fn extract<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    params: Extract,
    output: &Path,
    progress: &ExtractionProgress<'_>,
    audit: &AuditContext,
) -> Result<Value> {
    let map = audit.acquisition.as_deref();
    let mft = Mft::open(disk, params.partition_start_lba, map)?;
    let number = params.record_number;
    ensure!(
        number >= 16 && number < mft.count,
        "Invalid deleted MFT record number"
    );
    let (raw, source) = read_record(disk, &mft.geometry, &mft.records, number)?;
    source.require_metadata(map, mft.geometry.sector)?;
    let record = Record::parse(raw, source, number)?;
    ensure!(
        small(&record.data, 16) == params.sequence_number as usize,
        "MFT sequence mismatch"
    );
    let (hit, plan) = mft.candidate(&record, number)?;
    let plan =
        plan.with_context(|| format!("Refusing NTFS export: {}", hit["allocation_state"]))?;
    let name = params
        .filename
        .unwrap_or_else(|| format!("deleted-{number}.bin"));
    let mut result = plan.export(disk, output, &name, progress, audit)?;
    result["status"] = json!("extracted");
    result["total_bytes_recovered"] = hit["size_bytes"].clone();
    result["mode"] = json!("NTFS_DELETED_EXTRACT");
    result["candidate"] = hit;
    Ok(result)
}
