//! NTFS change journal. Only accept records at the USN declared by a live $J stream.
use super::*;

fn parse(data: &[u8], offset: u64) -> Option<(usize, Value)> {
    if data.len() < 60 {
        return None;
    }
    let len = uint(data, 0) as usize;
    let version = small(data, 4);
    let base = match version {
        2 => 24,
        3 => 40,
        _ => return None,
    };
    let head = base + 36;
    if small(data, 6) != 0 || len < head || len > 1024 || !len.is_multiple_of(8) || len > data.len()
    {
        return None;
    }
    let data = &data[..len];
    let size = small(data, base + 32);
    let name = small(data, base + 34);
    if name < head
        || !name.is_multiple_of(2)
        || !(2..=510).contains(&size)
        || !size.is_multiple_of(2)
        || name + size > len
        || long(data, base) != offset
        || uint(data, base + 16) == 0
        || long(data, base + 8) == 0
    {
        return None;
    }
    let units: Vec<_> = data[name..name + size]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|a| small(a, 0) as u16)
        .collect();
    let text = String::from_utf16(&units).ok()?;
    if text.chars().any(char::is_control) || text.contains(['/', '\\']) {
        return None;
    }
    let reason = uint(data, base + 16);
    let id = |at| {
        if version == 2 {
            format!("{:016x}", long(data, at))
        } else {
            format!("{:016x}{:016x}", long(data, at + 8), long(data, at))
        }
    };
    let mut hit = json!({"kind":"NTFS_USN","version":version,"usn":offset,"timestamp_filetime":long(data,base+8),
        "file_id":id(8),"parent_id":id((base+8)/2),"reason":reason,"deleted":reason&512!=0,
        "renamed_old":reason&4096!=0,"renamed_new":reason&8192!=0,"name_hint":text.chars().take(120).collect::<String>(),
        "content_verified":false});
    if version == 2 {
        hit["record_number"] = json!(long(data, 8) & 0xffff_ffff_ffff);
        hit["sequence_number"] = json!(long(data, 8) >> 48);
    }
    Some((len, hit))
}

fn scan_stream<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    mft: &Mft,
    record: &Record,
    mut emit: impl FnMut(Value) -> Result<()>,
    mut check: impl FnMut() -> Result<()>,
) -> Result<Value> {
    let mut data = record
        .attrs
        .iter()
        .map(|&(p, n)| &record.data[p..p + n])
        .filter(|a| {
            let offset = small(a, 10);
            uint(a, 0) == 0x80 && a[9] == 2 && &a[offset..offset + 4] == b"$\0J\0"
        });
    let attr = data.next().context("Missing NTFS $J named stream")?;
    ensure!(
        data.next().is_none() && attr[8] == 1 && matches!(small(attr, 12), 0 | 0x8000),
        "Unsupported $J layout"
    );
    let ranges = special::physical(attr, mft, true)?;
    let size = long(attr, 56);
    ensure!(
        ranges.iter().map(|r| r.length_bytes).sum::<u64>() <= 256 << 20,
        "USN allocated data exceeds 256 MiB"
    );
    let mut hits = 0;
    let mut invalid = 0;
    let mut previous = 0;
    let mut carry = Vec::new();
    let mut read = 0;
    for r in ranges {
        if r.output_byte_offset >= size {
            break;
        }
        if r.output_byte_offset != previous {
            carry.clear()
        }
        disk.seek(SeekFrom::Start(r.source_byte_offset))?;
        let mut offset = r.output_byte_offset;
        let end = size.min(offset + r.length_bytes);
        while offset < end {
            check()?;
            let n = (end - offset).min(65536) as usize;
            let old = carry.len();
            carry.resize(old + n, 0);
            disk.read_exact(&mut carry[old..])?;
            read += n;
            let mut pos = 0;
            while pos + 8 <= carry.len() {
                let view = &carry[pos..];
                let len = uint(view, 0) as usize;
                if (60..=1024).contains(&len) && len.is_multiple_of(8) && len > view.len() {
                    break;
                }
                if let Some((bytes, hit)) = parse(view, offset - old as u64 + pos as u64) {
                    ensure!(hits < 500000, "USN hit budget exceeded");
                    emit(hit)?;
                    hits += 1;
                    pos += bytes;
                } else {
                    if len != 0 && matches!(small(view, 4), 2 | 3) {
                        invalid += 1
                    }
                    pos += 8;
                }
            }
            carry.drain(..pos);
            offset += n as u64;
        }
        previous = end;
    }
    Ok(
        json!({"scope":"NTFS_USN_JOURNAL_V2_V3","hits_count":hits,"allocated_bytes_read":read,
       "rejected_headers":invalid,"content_verified":false,"logfile_replayed":false}),
    )
}

pub fn scan<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    p: Scan,
    streams: bool,
    mut emit: impl FnMut(Value) -> Result<()>,
    mut check: impl FnMut() -> Result<()>,
) -> Result<Value> {
    let mft = Mft::open(disk, p.partition_start_lba, None)?;
    let start = p.start_record.unwrap_or(16);
    let end = mft
        .count
        .min(start.saturating_add(p.max_records.unwrap_or(4096)));
    ensure!(
        start <= end && (end - start) * mft.geometry.record as u64 <= 256 << 20,
        "Invalid MFT scan range"
    );
    let mut hits = 0;
    for n in start..end {
        check()?;
        if !streams && !bit(&mft.used, n) {
            continue;
        }
        let (bytes, source) = read_record(disk, &mft.geometry, &mft.records, n)?;
        let Ok(record) = Record::parse(bytes, source, n) else {
            continue;
        };
        if streams {
            if let Ok(Some(hit)) = special::hit(&mft, &record, n) {
                emit(hit)?;
                hits += 1;
            }
        } else if small(&record.data, 22) & 3 == 1
            && record.name().as_deref().ok() == Some("$UsnJrnl")
            && record.attrs.iter().any(|&(p, n)| {
                let a = &record.data[p..p + n];
                uint(a, 0) == 0x30
                    && a[8] == 0
                    && uint(a, 16) >= 8
                    && long(a, small(a, 20)) & 0xffff_ffff_ffff == 11
            })
        {
            let mut report = scan_stream(disk, &mft, &record, emit, check)?;
            report["journal_record"] = json!(n);
            return Ok(report);
        }
    }
    Ok(
        json!({"scope":if streams{"NTFS_SPECIAL_STREAMS"}else{"JOURNAL_NOT_FOUND_IN_RANGE"},
        "hits_count":hits,"start_record":start,"end_record":end,"next_record":(end<mft.count).then_some(end)}),
    )
}
