//! Allocated exFAT tree. Validate all allocation claims before publishing any file.
use crate::{
    extraction::{ExtractionProgress, StreamPlan},
    manifest::{AuditContext, SourceRange},
    native_fs::MountReport,
    topology::Layout,
};
use anyhow::{bail, ensure, Context, Result};
use core_io::{RawStorageReader, VirtualDiskOverlay};
use disk_parsers::metadata_anchors::exfat_entry;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashSet, VecDeque},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

const MAX_CLUSTERS: usize = 4_194_304;
const MAX_METADATA: u64 = 128 << 20;
const MAX_FILES: usize = 10_000;
pub mod deleted;
use deleted::Deleted;

fn word(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn dword(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn qword(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

#[derive(PartialEq)]
pub struct Boot {
    base: u64,
    sector: u64,
    cluster: u64,
    heap: u64,
    count: u32,
    root: u32,
    fat: u64,
    fat_length: u64,
    fats: u8,
    active: u8,
    length: u64,
    serial: u32,
    pub backup: bool,
}
fn checksum<'a>(bytes: impl Iterator<Item = &'a u8>) -> u32 {
    bytes.fold(0u32, |sum, &b| sum.rotate_right(1).wrapping_add(b as u32))
}
fn parse_boot(data: &[u8], sector: u64, base: u64, limit: u64, backup: bool) -> Result<Boot> {
    let ss = sector as usize;
    ensure!(
        &data[3..11] == b"EXFAT   "
            && data[11..64].iter().all(|b| *b == 0)
            && word(data, 510) == 0xaa55
            && word(data, 104) == 0x100,
        "Invalid exFAT boot signature or revision"
    );
    ensure!(
        (1..=8).all(|i| dword(data, (i + 1) * ss - 4) == 0xaa550000),
        "Invalid exFAT extended boot signature"
    );
    let sum = checksum(
        data[..11 * ss]
            .iter()
            .enumerate()
            .filter_map(|(i, b)| (!matches!(i, 106 | 107 | 112)).then_some(b)),
    );
    ensure!(
        data[11 * ss..]
            .as_chunks::<4>()
            .0
            .iter()
            .all(|w| dword(w, 0) == sum),
        "Invalid exFAT boot checksum"
    );
    let length = qword(data, 72);
    let fat = dword(data, 80) as u64;
    let fat_length = dword(data, 84) as u64;
    let heap = dword(data, 88) as u64;
    let count = dword(data, 92);
    let root = dword(data, 96);
    let fats = data[110];
    let active = data[106] & 1;
    ensure!(
        data[108] as u32 == sector.trailing_zeros()
            && data[109] <= 25 - data[108]
            && matches!(fats, 1 | 2)
            && (backup || active < fats),
        "Invalid exFAT sector or FAT geometry"
    );
    let spc = 1u64 << data[109];
    ensure!(
        length <= limit
            && fat >= 24
            && fat + fat_length * fats as u64 <= heap
            && (1..=0xffff_fff5).contains(&count)
            && (2..=count + 1).contains(&root)
            && (count as u64 + 2) * 4 <= fat_length * sector
            && heap + count as u64 * spc <= length,
        "Invalid exFAT FAT/heap or partition bounds"
    );
    Ok(Boot {
        base,
        sector,
        cluster: sector * spc,
        heap,
        count,
        root,
        fat,
        fat_length,
        fats,
        active,
        length,
        serial: dword(data, 100),
        backup,
    })
}

pub fn boot<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    lba: u64,
    limit: u64,
) -> Result<Boot> {
    let sector = disk.sector_size() as u64;
    let available = (disk.len_bytes() / sector)
        .checked_sub(lba)
        .context("Invalid exFAT start")?;
    ensure!(
        (24..=available).contains(&limit),
        "Truncated exFAT boot regions"
    );
    let mut buf = vec![0; 24 * sector as usize];
    disk.read_sectors(lba, 24, &mut buf)?;
    let (a, b) = buf.split_at(buf.len() / 2);
    let primary = parse_boot(a, sector, lba * sector, limit, false);
    let backup = parse_boot(b, sector, lba * sector, limit, true);
    match (primary, backup) {
        (Ok(main), Ok(mut other)) => {
            // Only the main boot flags identify the active FAT.
            other.active = main.active;
            other.backup = false;
            ensure!(main == other, "Conflicting exFAT boot regions");
            Ok(main)
        }
        (Ok(main), Err(_)) => Ok(main),
        (Err(_), Ok(mut other)) => {
            ensure!(
                other.fats == 1,
                "Cannot select active FAT from exFAT backup"
            );
            other.active = 0;
            Ok(other)
        }
        (Err(e), Err(_)) => Err(e),
    }
}

pub fn detected<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    lba: u64,
    layout: &Layout,
) -> Result<bool> {
    let mut buf = vec![0; disk.sector_size()];
    disk.read_sectors(lba, 1, &mut buf)?;
    let limit = layout
        .partition_sectors(lba)
        .unwrap_or(disk.len_bytes() / disk.sector_size() as u64 - lba);
    probe(disk, lba, limit, &buf)
}

pub fn probe<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    lba: u64,
    limit: u64,
    primary: &[u8],
) -> Result<bool> {
    if &primary[3..11] == b"EXFAT   " {
        return Ok(true);
    }
    if matches!(&primary[3..11], b"NTFS    " | b"-FVE-FS-") || &primary[82..87] == b"FAT32" {
        return Ok(false);
    }
    if limit >= 24 {
        let mut buf = vec![0; disk.sector_size()];
        disk.read_sectors(lba + 12, 1, &mut buf)?;
        return Ok(&buf[3..11] == b"EXFAT   ");
    }
    Ok(false)
}

struct Reader<'a, R: RawStorageReader> {
    disk: &'a mut VirtualDiskOverlay<R>,
    boot: Boot,
    claimed: HashSet<u32>,
    fat_sector: Vec<u8>,
    cached: Option<u64>,
    metadata: u64,
    progress: Option<&'a ExtractionProgress<'a>>,
    acquisition: Option<&'a crate::acquisition::Map>,
}
impl<R: RawStorageReader> Reader<'_, R> {
    fn check(&self) -> Result<()> {
        if let Some(progress) = self.progress {
            progress.check()?
        }
        Ok(())
    }
    fn offset(&self, c: u32) -> u64 {
        self.boot.base + self.boot.heap * self.boot.sector + (c - 2) as u64 * self.boot.cluster
    }
    fn next(&mut self, c: u32) -> Result<u32> {
        let byte = c as u64 * 4;
        let lba = self.boot.base / self.boot.sector
            + self.boot.fat
            + self.boot.fat_length * self.boot.active as u64
            + byte / self.boot.sector;
        if let Some(map) = self.acquisition {
            map.require_metadata(lba * self.boot.sector + byte % self.boot.sector, 4)?;
        }
        if self.cached != Some(lba) {
            self.disk.read_sectors(lba, 1, &mut self.fat_sector)?;
            self.cached = Some(lba);
        }
        Ok(dword(&self.fat_sector, (byte % self.boot.sector) as usize))
    }
    fn chain(&mut self, first: u32, length: Option<u64>, contiguous: bool) -> Result<Vec<u32>> {
        let count = length.map(|n| n.div_ceil(self.boot.cluster));
        if count == Some(0) {
            ensure!(first == 0, "Invalid empty exFAT stream");
            return Ok(vec![]);
        }
        let mut c = first;
        let mut chain = Vec::new();
        loop {
            self.check()?;
            ensure!(
                (2..=self.boot.count + 1).contains(&c),
                "Bad or out-of-heap exFAT cluster"
            );
            ensure!(
                self.claimed.len() < MAX_CLUSTERS && self.claimed.insert(c),
                "exFAT cycle, cross-link or cluster budget exceeded"
            );
            chain.push(c);
            if count.is_none() {
                ensure!(
                    chain.len() as u64 * self.boot.cluster <= MAX_METADATA,
                    "exFAT root too large"
                )
            }
            let last = count == Some(chain.len() as u64);
            if contiguous {
                if last {
                    break;
                }
                c += 1;
            } else {
                let next = self.next(c)?;
                if next == u32::MAX {
                    ensure!(count.is_none() || last, "Short exFAT FAT chain");
                    break;
                }
                ensure!(!last, "exFAT chain longer than stream");
                c = next;
            }
        }
        Ok(chain)
    }
    fn metadata(&mut self, clusters: &[u32], size: u64) -> Result<Vec<u8>> {
        ensure!(
            size <= MAX_METADATA - self.metadata,
            "exFAT metadata budget exceeded"
        );
        self.metadata += size;
        let mut bytes = vec![0; size as usize];
        for (&c, chunk) in clusters
            .iter()
            .zip(bytes.chunks_mut(self.boot.cluster as usize))
        {
            self.check()?;
            let offset = self.offset(c);
            if let Some(map) = self.acquisition {
                map.require_metadata(offset, chunk.len() as u64)?;
            }
            self.disk.seek(SeekFrom::Start(offset))?;
            self.disk.read_exact(chunk)?;
        }
        Ok(bytes)
    }
    fn ranges(&self, chain: &[u32], valid: u64) -> Result<Vec<SourceRange>> {
        let mut ranges: Vec<SourceRange> = Vec::new();
        let mut offset = 0;
        for &c in chain {
            if offset == valid {
                break;
            }
            let n = self.boot.cluster.min(valid - offset);
            let source = self.offset(c);
            if let Some(last) = ranges
                .last_mut()
                .filter(|r| r.source_byte_offset + r.length_bytes == source)
            {
                last.length_bytes += n;
                last.end_lba_exclusive = (source + n).div_ceil(self.boot.sector);
            } else {
                ensure!(ranges.len() < 65536, "Too many exFAT extents");
                ranges.push(SourceRange::new(
                    offset,
                    source,
                    n,
                    self.boot.sector as usize,
                ));
            }
            offset += n;
        }
        ensure!(offset == valid, "Missing exFAT payload");
        Ok(ranges)
    }
}

fn upcase(bytes: &[u8]) -> Result<Vec<u16>> {
    ensure!(
        bytes.len().is_multiple_of(2) && bytes.len() <= 131072,
        "Invalid exFAT up-case size"
    );
    let mut table = Vec::with_capacity(65536);
    let mut words = bytes.as_chunks::<2>().0.iter().map(|c| word(c, 0));
    while let Some(value) = words.next() {
        ensure!(table.len() < 65536, "Overlong exFAT up-case table");
        if value == 0xffff && table.len() != 65535 {
            let count = words.next().context("Truncated exFAT up-case run")? as usize;
            ensure!(
                count > 0 && count <= 65536 - table.len(),
                "Invalid exFAT up-case run"
            );
            let start = table.len();
            table.extend((start..start + count).map(|v| v as u16));
        } else {
            table.push(value);
        }
    }
    ensure!(table.len() == 65536, "Incomplete exFAT up-case table");
    Ok(table)
}

struct Directory {
    path: PathBuf,
    chain: Vec<u32>,
    length: u64,
    depth: usize,
}
pub struct Tree {
    pub report: MountReport,
    dirs: Vec<PathBuf>,
    files: Vec<(PathBuf, String, StreamPlan)>,
    size: u64,
    backup: bool,
}

pub fn plan<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    lba: u64,
    layout: &Layout,
    progress: Option<&ExtractionProgress<'_>>,
    acquisition: Option<&crate::acquisition::Map>,
) -> Result<Tree> {
    plan_with_deleted(disk, lba, layout, progress, acquisition, None)
}

fn plan_with_deleted<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    lba: u64,
    layout: &Layout,
    progress: Option<&ExtractionProgress<'_>>,
    acquisition: Option<&crate::acquisition::Map>,
    mut deleted: Option<&mut Deleted>,
) -> Result<Tree> {
    ensure!(
        lba < disk.len_bytes() / disk.sector_size() as u64,
        "Invalid exFAT start"
    );
    let limit = layout
        .partition_sectors(lba)
        .unwrap_or(disk.len_bytes() / disk.sector_size() as u64 - lba);
    let boot = boot(disk, lba, limit)?;
    if let Some(map) = acquisition {
        map.require_metadata(
            boot.base + u64::from(boot.backup) * 12 * boot.sector,
            12 * boot.sector,
        )?;
    }
    let mut tree = Tree {
        report: MountReport {
            filesystem: "exFAT".into(),
            root_entries: 0,
            valid_file_entries: 0,
            sample_names: vec![],
        },
        files: vec![],
        dirs: vec![],
        size: 0,
        backup: boot.backup,
    };
    let mut reader = Reader {
        fat_sector: vec![0; boot.sector as usize],
        disk,
        boot,
        claimed: HashSet::new(),
        cached: None,
        metadata: 0,
        progress,
        acquisition,
    };
    let root_chain = reader.chain(reader.boot.root, None, false)?;
    let root = reader.metadata(&root_chain, root_chain.len() as u64 * reader.boot.cluster)?;
    let mut bitmap = None;
    let mut table = None;
    let mut bitmap_flags = 0;
    for entry in root.as_chunks::<32>().0.iter().take_while(|e| e[0] != 0) {
        if !matches!(entry[0], 0x81 | 0x82) {
            continue;
        }
        let len = qword(entry, 24);
        ensure!(
            len > 0 && len <= MAX_METADATA,
            "Invalid system stream length"
        );
        let chain = reader.chain(dword(entry, 20), Some(len), false)?;
        if entry[0] == 0x81 {
            let index = entry[1];
            ensure!(
                index < reader.boot.fats
                    && bitmap_flags & (1 << index) == 0
                    && len == (reader.boot.count as u64).div_ceil(8),
                "Invalid exFAT allocation bitmap"
            );
            bitmap_flags |= 1 << index;
            if index == reader.boot.active {
                bitmap = Some(reader.metadata(&chain, len)?);
            }
        } else {
            ensure!(
                table.is_none() && len <= 131072,
                "Invalid or duplicate up-case table"
            );
            let bytes = reader.metadata(&chain, len)?;
            ensure!(
                checksum(bytes.iter()) == dword(entry, 4),
                "exFAT up-case checksum mismatch"
            );
            table = Some(upcase(&bytes)?);
        }
    }
    let bitmap = bitmap.context("Missing active exFAT allocation bitmap")?;
    let table = table.context("Missing exFAT up-case table")?;
    let mut pending = VecDeque::from([Directory {
        path: PathBuf::new(),
        depth: 0,
        chain: vec![],
        length: 0,
    }]);
    let mut root = Some((root, root_chain));
    let mut extents = 0;
    while let Some(dir) = pending.pop_front() {
        reader.check()?;
        let (data, chain) = if let Some(root) = root.take() {
            root
        } else {
            (reader.metadata(&dir.chain, dir.length)?, dir.chain)
        };
        let mut names = HashSet::new();
        let mut pos = 0;
        while pos < data.len() {
            reader.check()?;
            let set = &data[pos..];
            match set[0] {
                0 => break,
                0x85 => {}
                0x05 if deleted.is_some() => {
                    let cluster = reader.boot.cluster as usize;
                    let at = reader.offset(chain[pos / cluster]) + (pos % cluster) as u64;
                    if let Some(deleted) = deleted.as_deref_mut() {
                        deleted.inspect(&mut reader, at, set, &table, &bitmap)?;
                    }
                    pos += 32;
                    continue;
                }
                0x81..=0x83 if dir.depth == 0 => {
                    pos += 32;
                    continue;
                }
                tag if tag & 0x80 == 0 || tag & 0x20 != 0 => {
                    pos += 32;
                    continue;
                }
                _ => bail!("Unrecognized critical exFAT directory entry"),
            }
            let entry = exfat_entry(set).context("Invalid exFAT file entry set")?;
            pos += entry.entry_set_bytes;
            crate::safe_output::validate_filename(&entry.name)?;
            let upper: Vec<u16> = entry
                .name
                .encode_utf16()
                .map(|u| table[u as usize])
                .collect();
            let hash = upper
                .iter()
                .flat_map(|u| u.to_le_bytes())
                .fold(0u16, |sum, b| sum.rotate_right(1).wrapping_add(b as u16));
            ensure!(
                hash == word(set, 36) && names.insert(upper),
                "exFAT name hash mismatch or duplicate name"
            );
            ensure!(
                tree.files.len() + tree.dirs.len() < MAX_FILES,
                "exFAT entry budget exceeded"
            );
            if dir.depth == 0 {
                tree.report.root_entries += 1;
                tree.report.valid_file_entries += u64::from(!entry.directory);
                if tree.report.sample_names.len() < 5 {
                    tree.report
                        .sample_names
                        .push(entry.name.chars().take(60).collect());
                }
            }
            let length = entry.data_length;
            if entry.directory {
                ensure!(
                    dir.depth < 64
                        && length <= MAX_METADATA
                        && length.is_multiple_of(reader.boot.cluster),
                    "exFAT directory depth or size invalid"
                );
            } else {
                ensure!(
                    length <= (8u64 << 30) - tree.size,
                    "exFAT tree exceeds 8 GiB"
                );
                tree.size += length;
            }
            let chain = reader.chain(entry.first_cluster, Some(length), entry.no_fat_chain)?;
            if entry.directory {
                let path = dir.path.join(&entry.name);
                tree.dirs.push(path.clone());
                pending.push_back(Directory {
                    path,
                    chain,
                    length,
                    depth: dir.depth + 1,
                });
            } else {
                let ranges = reader.ranges(&chain, entry.valid_data_length)?;
                extents += ranges.len();
                ensure!(extents <= 262144, "exFAT tree extent budget exceeded");
                let evidence = json!({"filesystem":"exFAT","partition_start_lba":lba,"first_cluster":entry.first_cluster,
                    "no_fat_chain":entry.no_fat_chain,"active_fat":reader.boot.active,"backup_boot":reader.boot.backup,
                    "valid_data_length":entry.valid_data_length,"allocation_bitmap_checked":true});
                tree.files.push((
                    dir.path.clone(),
                    entry.name,
                    StreamPlan {
                        ranges,
                        zero_tail: length - entry.valid_data_length,
                        evidence,
                    },
                ));
            }
        }
    }
    for c in reader.claimed {
        let bit = (c - 2) as usize;
        ensure!(
            bitmap[bit / 8] & (1 << (bit % 8)) != 0,
            "exFAT allocation bitmap marks referenced cluster free"
        );
    }
    Ok(tree)
}

impl Tree {
    pub fn export<R: RawStorageReader>(
        self,
        disk: &mut VirtualDiskOverlay<R>,
        output: &Path,
        progress: &ExtractionProgress<'_>,
        audit: &AuditContext,
    ) -> Result<Value> {
        ensure!(!self.files.is_empty(), "No allocated exFAT files found");
        let count = self.files.len();
        for dir in self.dirs {
            progress.check()?;
            std::fs::create_dir(output.join(dir))?;
        }
        let mut zeros = 0;
        for (dir, name, plan) in self.files {
            zeros += plan.zero_tail;
            plan.export(disk, &output.join(dir), &name, progress, audit)?;
        }
        Ok(
            json!({"status":"extracted","mode":"TSK_TREE_EXTRACT","filesystem":"exFAT","backend":"native_overlay",
            "files_extracted":count,"total_bytes_recovered":self.size-zeros,"logical_zero_bytes":zeros,"backup_boot":self.backup}),
        )
    }
}
