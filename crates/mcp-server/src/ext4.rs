//! Read-only, clean ext4 volumes with extents, filetype and metadata_csum.
//! No journal replay, symlink traversal, inline data, fscrypt or legacy indirect blocks.
use crate::{
    extraction::ExtractionProgress,
    manifest::{AuditContext, AuditedOutput, DerivedRange, SourceRange},
    topology::Layout,
};
use anyhow::{ensure, Result};
use core_io::{RawStorageReader, VirtualDiskOverlay};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

fn w(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn d(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn crc(seed: u32, b: &[u8]) -> u32 {
    !crc32c::crc32c_append(!seed, b)
}
fn pair(lo: u32, hi: u32) -> u64 {
    (hi as u64) << 32 | lo as u64
}

pub fn detected<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    lba: u64,
    layout: &Layout,
) -> Result<bool> {
    let sector = disk.sector_size() as u64;
    let total = disk.len_bytes() / sector;
    ensure!(lba < total, "Invalid partition start");
    if layout.partition_sectors(lba).unwrap_or(total - lba) * sector < 2048 {
        return Ok(false);
    }
    let mut boot = vec![0; sector as usize];
    disk.read_sectors(lba, 1, &mut boot)?;
    if matches!(&boot[3..11], b"NTFS    " | b"EXFAT   " | b"-FVE-FS-")
        || &boot[82..87] == b"FAT32"
        || &boot[54..57] == b"FAT"
    {
        return Ok(false);
    }
    disk.seek(SeekFrom::Start(lba * sector + 1024 + 56))?;
    let mut magic = [0; 2];
    disk.read_exact(&mut magic)?;
    Ok(magic == [0x53, 0xef])
}

pub fn superblock<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    lba: u64,
    layout: &Layout,
) -> Result<()> {
    let context = AuditContext::from_disk(disk, "");
    Volume::open(disk, &context, lba, layout)?;
    Ok(())
}

struct Group {
    table: u64,
    inodes: Vec<u8>,
    blocks: Vec<u8>,
}
struct Volume<'a, R: RawStorageReader> {
    disk: &'a mut VirtualDiskOverlay<R>,
    audit: &'a AuditContext,
    base: u64,
    block: u64,
    total: u64,
    first: u64,
    bpg: u64,
    ipg: u64,
    inodes: u64,
    inode_size: u64,
    desc: u64,
    seed: u32,
    groups: HashMap<u64, Group>,
    metadata: u64,
    extents: usize,
}
struct Span {
    logical: u64,
    physical: u64,
    blocks: u64,
    unwritten: bool,
}
struct Inode {
    directory: bool,
    size: u64,
    seed: u32,
    spans: Vec<Span>,
}
impl<'a, R: RawStorageReader> Volume<'a, R> {
    fn open(
        disk: &'a mut VirtualDiskOverlay<R>,
        audit: &'a AuditContext,
        lba: u64,
        layout: &Layout,
    ) -> Result<Self> {
        let sector = disk.sector_size() as u64;
        let base = lba * sector;
        let cap = layout
            .partition_sectors(lba)
            .unwrap_or((disk.len_bytes() - base) / sector)
            * sector;
        if let Some(map) = &audit.acquisition {
            map.require_metadata(base + 1024, 1024)?
        }
        let mut s = [0; 1024];
        disk.seek(SeekFrom::Start(base + 1024))?;
        disk.read_exact(&mut s)?;
        let incompat = d(&s, 96);
        let ro = d(&s, 100);
        ensure!(
            w(&s, 56) == 0xef53
                && w(&s, 58) == 1
                && incompat & 0x42 == 0x42
                && incompat & !0x22c2 == 0
                && ro & 0x400 != 0
                && ro & !0x57b == 0
                && s[373] == 1,
            "Unsupported or unclean ext4 volume (need extents, filetype, metadata_csum)"
        );
        ensure!(
            d(&s, 1020) == crc(!0, &s[..1020]),
            "Bad ext4 superblock checksum"
        );
        ensure!(d(&s, 24) <= 2, "Unsupported ext4 block size");
        let block = 1024u64 << d(&s, 24);
        let first = d(&s, 20) as u64;
        let total = pair(d(&s, 4), d(&s, 336));
        let bpg = d(&s, 32) as u64;
        let ipg = d(&s, 40) as u64;
        let inodes = d(&s, 0) as u64;
        let inode_size = w(&s, 88) as u64;
        let desc = if incompat & 128 != 0 {
            w(&s, 254) as u64
        } else {
            32
        };
        ensure!(
            first == u64::from(block == 1024)
                && total <= cap / block
                && total > first + 2
                && bpg > 0
                && bpg <= block * 8
                && bpg.is_multiple_of(8)
                && ipg > 0
                && ipg <= block * 8
                && ipg.is_multiple_of(8)
                && inodes >= 11
                && inodes.div_ceil(ipg) == (total - first).div_ceil(bpg)
                && inode_size.is_power_of_two()
                && (128..=block).contains(&inode_size)
                && matches!(desc, 32 | 64),
            "Invalid ext4 geometry or partition bounds"
        );
        let seed = if incompat & 0x2000 != 0 {
            d(&s, 624)
        } else {
            crc(!0, &s[104..120])
        };
        Ok(Self {
            disk,
            audit,
            base,
            block,
            total,
            first,
            bpg,
            ipg,
            inodes,
            inode_size,
            desc,
            seed,
            groups: HashMap::new(),
            metadata: 0,
            extents: 0,
        })
    }
    fn read(&mut self, at: u64, len: u64) -> Result<Vec<u8>> {
        let cap = self.total * self.block;
        ensure!(
            at <= cap && len <= cap - at && len <= (128 << 20) - self.metadata,
            "ext4 metadata bounds or budget exceeded"
        );
        self.metadata += len;
        let mut bytes = vec![0; len as usize];
        if let Some(map) = &self.audit.acquisition {
            map.require_metadata(self.base + at, len)?
        }
        self.disk.seek(SeekFrom::Start(self.base + at))?;
        self.disk.read_exact(&mut bytes)?;
        Ok(bytes)
    }
    fn group(&mut self, id: u64) -> Result<&Group> {
        ensure!(
            id < (self.total - self.first).div_ceil(self.bpg) && id <= u32::MAX as u64,
            "Invalid ext4 group"
        );
        if !self.groups.contains_key(&id) {
            let mut desc = self.read((self.first + 1) * self.block + id * self.desc, self.desc)?;
            let saved = w(&desc, 30);
            desc[30..32].fill(0);
            ensure!(
                saved == crc(crc(self.seed, &(id as u32).to_le_bytes()), &desc) as u16,
                "Invalid ext4 group checksum"
            );
            let address = |i| {
                pair(
                    d(&desc, i),
                    if self.desc == 64 { d(&desc, i + 32) } else { 0 },
                )
            };
            let (bb, ib, table) = (address(0), address(4), address(8));
            ensure!(
                [bb, ib, table]
                    .iter()
                    .all(|&v| v > self.first && v < self.total)
                    && bb != ib
                    && self.ipg * self.inode_size <= (self.total - table) * self.block,
                "Invalid ext4 bitmap or inode table"
            );
            let (bpg, ipg) = (self.bpg, self.ipg);
            let mut bitmap = |addr, off, len, flag| -> Result<Vec<u8>> {
                if w(&desc, 18) & flag != 0 {
                    return Ok(vec![]);
                }
                let bytes = self.read(addr * self.block, len)?;
                let hash = crc(self.seed, &bytes);
                ensure!(
                    hash as u16 == w(&desc, off)
                        && (desc.len() == 32 || (hash >> 16) as u16 == w(&desc, off + 32)),
                    "Invalid ext4 bitmap checksum"
                );
                Ok(bytes)
            };
            let blocks = bitmap(bb, 24, bpg / 8, 2u16)?;
            let inodes = bitmap(ib, 26, ipg / 8, 1u16)?;
            self.groups.insert(
                id,
                Group {
                    table,
                    blocks,
                    inodes,
                },
            );
        }
        Ok(&self.groups[&id])
    }
    fn allocated(&mut self, at: u64, n: u64) -> Result<()> {
        ensure!(
            at > self.first && at < self.total && n > 0 && n <= self.total - at,
            "Invalid ext4 block range"
        );
        let mut cursor = at;
        while cursor < at + n {
            let i = (cursor - self.first) % self.bpg;
            let step = (at + n - cursor).min(self.bpg - i);
            let group = (cursor - self.first) / self.bpg;
            let bits = &self.group(group)?.blocks;
            ensure!(
                !bits.is_empty()
                    && (i..i + step).all(|j| bits[j as usize / 8] & (1 << (j % 8)) != 0),
                "Unallocated ext4 block"
            );
            cursor += step;
        }
        Ok(())
    }
    fn walk(&mut self, data: &[u8], depth: u16, seed: u32, out: &mut Vec<Span>) -> Result<()> {
        let n = w(data, 2) as usize;
        let max = w(data, 4) as usize;
        ensure!(
            depth <= 5
                && w(data, 0) == 0xf30a
                && w(data, 6) == depth
                && n <= max
                && max == data.len() / 12 - 1
                && (depth == 0 || n > 0),
            "Invalid ext4 extent header"
        );
        if data.len() > 60 {
            let end = (max + 1) * 12;
            ensure!(
                crc(seed, &data[..end]) == d(data, end),
                "Bad ext4 extent checksum"
            )
        }
        for i in 1..=n {
            let row = &data[i * 12..];
            let logical = d(row, 0) as u64;
            if depth > 0 {
                let block = pair(d(row, 4), w(row, 8) as u32);
                self.allocated(block, 1)?;
                let node = self.read(block * self.block, self.block)?;
                let before = out.len();
                self.walk(&node, depth - 1, seed, out)?;
                ensure!(
                    out.get(before).is_some_and(|s| s.logical == logical),
                    "Invalid ext4 extent index"
                );
            } else {
                let len = w(row, 4) as u64;
                let physical = pair(d(row, 8), w(row, 6) as u32);
                let blocks = if len > 32768 { len - 32768 } else { len };
                self.extents += 1;
                ensure!(
                    self.extents <= 262144
                        && out.len() < 65536
                        && out.last().is_none_or(|s| s.logical + s.blocks <= logical),
                    "Overlapping or excessive ext4 extents"
                );
                self.allocated(physical, blocks)?;
                out.push(Span {
                    logical,
                    physical,
                    blocks,
                    unwritten: len > 32768,
                });
            }
        }
        Ok(())
    }
    fn inode(&mut self, id: u64, is_dir: bool) -> Result<Inode> {
        ensure!(
            (id == 2 || id >= 11) && id <= self.inodes,
            "Invalid ext4 inode"
        );
        let i = (id - 1) % self.ipg;
        let group = self.group((id - 1) / self.ipg)?;
        ensure!(
            !group.inodes.is_empty() && group.inodes[i as usize / 8] & (1 << (i % 8)) != 0,
            "Unallocated ext4 inode"
        );
        let table = group.table;
        let mut raw = self.read(table * self.block + i * self.inode_size, self.inode_size)?;
        let seed = crc(crc(self.seed, &(id as u32).to_le_bytes()), &raw[100..104]);
        let saved = w(&raw, 124);
        raw[124..126].fill(0);
        let hi = if raw.len() > 128 && w(&raw, 128) >= 4 {
            let value = w(&raw, 130);
            raw[130..132].fill(0);
            Some(value)
        } else {
            None
        };
        let hash = crc(seed, &raw);
        ensure!(
            hash as u16 == saved && hi.is_none_or(|h| h == (hash >> 16) as u16),
            "Bad ext4 inode checksum"
        );
        ensure!(
            w(&raw, 0) >> 12 == if is_dir { 4 } else { 8 }
                && w(&raw, 26) > 0
                && d(&raw, 20) == 0
                && d(&raw, 32) & 0x10081800 == 0x80000
                && (!is_dir || d(&raw, 32) & 4096 == 0),
            "Invalid ext4 type, indexed directory or unsupported flags"
        );
        let size = pair(d(&raw, 4), d(&raw, 108));
        ensure!(
            size <= 8u64 << 30 && (!is_dir || (size > 0 && size.is_multiple_of(self.block))),
            "Invalid ext4 size"
        );
        let mut spans = Vec::new();
        self.walk(&raw[40..100], w(&raw, 46), seed, &mut spans)?;
        let mut locations: Vec<_> = spans
            .iter()
            .map(|s| (s.physical, s.physical + s.blocks))
            .collect();
        locations.sort_unstable();
        ensure!(
            locations.windows(2).all(|w| w[0].1 <= w[1].0),
            "Overlapping physical ext4 extents"
        );
        Ok(Inode {
            directory: is_dir,
            size,
            seed,
            spans,
        })
    }
    fn entries(&mut self, inode: Inode, id: u64, parent: u64) -> Result<Vec<(String, u64, u8)>> {
        ensure!(
            inode.directory && inode.size <= 128 << 20,
            "Invalid ext4 directory"
        );
        let mut entries = vec![];
        let mut names = HashSet::new();
        let mut cursor = 0;
        for s in inode.spans {
            ensure!(
                !s.unwritten
                    && s.logical * self.block == cursor
                    && cursor + s.blocks * self.block <= inode.size,
                "Invalid ext4 directory blocks"
            );
            for b in s.physical..s.physical + s.blocks {
                let bytes = self.read(b * self.block, self.block)?;
                let end = bytes.len() - 12;
                ensure!(
                    bytes[end..end + 8] == [0, 0, 0, 0, 12, 0, 0, 0xde]
                        && d(&bytes, end + 8) == crc(inode.seed, &bytes[..end]),
                    "Invalid ext4 directory checksum"
                );
                let mut at = 0;
                while at < end {
                    ensure!(at + 8 <= end, "Truncated ext4 directory");
                    let r = &bytes[at..];
                    let target = d(r, 0) as u64;
                    let n = w(r, 4) as usize;
                    let len = r[6] as usize;
                    ensure!(
                        n >= 8 + len && n.is_multiple_of(4) && at + n <= end,
                        "Invalid ext4 directory entry"
                    );
                    at += n;
                    if target == 0 {
                        continue;
                    }
                    let name = std::str::from_utf8(&r[8..8 + len])?.to_owned();
                    ensure!(
                        names.len() < 10002 && names.insert(name.clone()),
                        "Duplicate ext4 name or directory budget exceeded"
                    );
                    if matches!(name.as_str(), "." | "..") {
                        ensure!(
                            target == if name == "." { id } else { parent } && r[7] == 2,
                            "Invalid ext4 directory backlink"
                        );
                        continue;
                    }
                    crate::safe_output::validate_filename(&name)?;
                    entries.push((name, target, r[7]));
                }
                cursor += self.block;
            }
        }
        ensure!(
            cursor == inode.size && names.contains(".") && names.contains(".."),
            "Incomplete ext4 directory"
        );
        Ok(entries)
    }
    fn export(
        &mut self,
        dir: &Path,
        name: &str,
        id: u64,
        inode: Inode,
        progress: &ExtractionProgress<'_>,
    ) -> Result<u64> {
        let mut output = AuditedOutput::new(self.audit, dir, name)?;
        let mut parts = Vec::new();
        let mut offset = 0;
        let mut zeros = 0;
        let mut buf = [0u8; 65536];
        for span in inode
            .spans
            .into_iter()
            .filter(|s| !s.unwritten)
            .chain(std::iter::once(Span {
                logical: inode.size.div_ceil(self.block),
                physical: 0,
                blocks: 0,
                unwritten: false,
            }))
        {
            let start = (span.logical * self.block).min(inode.size);
            if start > offset {
                let len = start - offset;
                zeros += len;
                parts.push(DerivedRange {
                    kind: "ZERO",
                    output_byte_offset: offset,
                    length_bytes: len,
                    inputs: vec![],
                });
                buf.fill(0);
                while offset < start {
                    progress.check()?;
                    let n = (start - offset).min(65536);
                    output.write(&buf[..n as usize])?;
                    progress.written(n);
                    offset += n
                }
            }
            if start == inode.size {
                break;
            }
            let from = self.base + span.physical * self.block;
            let len = (inode.size - start).min(span.blocks * self.block);
            let r = SourceRange::new(0, from, len, self.disk.sector_size());
            parts.push(DerivedRange {
                kind: "COPY",
                output_byte_offset: start,
                length_bytes: len,
                inputs: vec![r],
            });
            self.disk.seek(SeekFrom::Start(from))?;
            while offset < start + len {
                progress.check()?;
                let n = (start + len - offset).min(65536);
                self.disk.read_exact(&mut buf[..n as usize])?;
                output.write(&buf[..n as usize])?;
                progress.written(n);
                offset += n;
            }
        }
        progress.check()?;
        output.update_bad_sectors(&self.disk.bad_sector_ranges());
        let evidence =
            json!({"filesystem":"EXT4","inode":id,"metadata_csum":true,"block_size":self.block});
        if zeros == 0 {
            let ranges = parts
                .into_iter()
                .map(|mut p| {
                    let mut r = p.inputs.remove(0);
                    r.output_byte_offset = p.output_byte_offset;
                    r
                })
                .collect();
            output.finish_stream(ranges, 0, Some(evidence))?;
        } else {
            output.finish_derived(parts, evidence)?;
        }
        Ok(zeros)
    }
}

pub fn extract<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    lba: u64,
    layout: &Layout,
    output: &Path,
    progress: &ExtractionProgress<'_>,
    audit: &AuditContext,
) -> Result<Value> {
    let mut fs = Volume::open(disk, audit, lba, layout)?;
    let mut seen = HashSet::from([2u64]);
    let mut owners = HashSet::new();
    let mut claims = Vec::new();
    let mut pending = VecDeque::from([(2, 2, PathBuf::new(), 0)]);
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let (mut size, mut zeros, mut skipped) = (0, 0, 0);
    while let Some((id, parent, path, depth)) = pending.pop_front() {
        progress.check()?;
        let inode = fs.inode(id, true)?;
        claims.extend(
            inode
                .spans
                .iter()
                .map(|s| (s.physical, s.physical + s.blocks)),
        );
        for (name, target, kind) in fs.entries(inode, id, parent)? {
            ensure!(
                files.len() + dirs.len() + skipped < 10000,
                "Too many ext4 entries"
            );
            match kind {
                2 => {
                    ensure!(depth < 64 && seen.insert(target), "Cyclic ext4 directory");
                    let next = path.join(name);
                    dirs.push(next.clone());
                    pending.push_back((target, id, next, depth + 1));
                }
                1 => {
                    let f = fs.inode(target, false)?;
                    if owners.insert(target) {
                        claims.extend(f.spans.iter().map(|s| (s.physical, s.physical + s.blocks)));
                    }
                    size += f.size;
                    ensure!(size <= 8u64 << 30, "ext4 tree exceeds 8 GiB");
                    files.push((path.clone(), name, target, f));
                }
                3..=7 => skipped += 1,
                _ => anyhow::bail!("Invalid ext4 file type"),
            }
        }
    }
    ensure!(!files.is_empty(), "No regular ext4 files");
    claims.sort_unstable();
    ensure!(
        claims.windows(2).all(|p| p[0].1 <= p[1].0),
        "Cross-linked ext4 data blocks"
    );
    for p in dirs {
        progress.check()?;
        std::fs::create_dir(output.join(p))?;
    }
    let count = files.len();
    for (dir, name, id, inode) in files {
        zeros += fs.export(&output.join(dir), &name, id, inode, progress)?;
    }
    Ok(
        json!({"filesystem":"EXT4","mode":"TSK_TREE_EXTRACT","backend":"native_overlay","status":if skipped>0{"partial"}else{"extracted"},
        "files_extracted":count,"skipped_special_files":skipped,"total_bytes_recovered":size-zeros,"logical_zero_bytes":zeros}),
    )
}
