//! ISO BMFF sample byte coverage, scoped to each track's own stbl.
use super::{invalid, u32be, VideoReport, MAX_OFFSETS};
use std::{io, ops::Range};
const MAX_SAMPLES: usize = 1_048_576;

#[derive(Default)]
pub(super) struct Tables {
    pub track: usize,
    pub offsets: Option<Range<usize>>,
    mapping: Option<Vec<(usize, usize)>>,
    sizes: Option<Vec<u32>>,
    timed: Option<usize>,
    sync_last: Option<usize>,
}

impl Tables {
    pub fn new(track: usize) -> Self {
        Self {
            track,
            ..Self::default()
        }
    }
    pub fn parse(&mut self, kind: &[u8; 4], data: &[u8], samples: &mut usize) -> io::Result<()> {
        if data.len() < 8 || data[..4] != [0; 4] {
            return Err(invalid("Invalid sample table header"));
        }
        let n = u32be(&data[4..8]) as usize;
        let bytes = &data[8..];
        match kind {
            b"stsc" => {
                if self.mapping.is_some() || n > MAX_OFFSETS || bytes.len() != n * 12 {
                    return Err(invalid("Invalid or duplicate stsc"));
                }
                let mut rows = Vec::with_capacity(n);
                let mut previous = 0;
                for row in bytes.as_chunks::<12>().0.iter() {
                    let first = u32be(&row[..4]) as usize;
                    let count = u32be(&row[4..8]) as usize;
                    if first <= previous
                        || (previous == 0 && first != 1)
                        || count == 0
                        || u32be(&row[8..]) == 0
                    {
                        return Err(invalid(
                            "Invalid stsc first_chunk, samples_per_chunk or description index",
                        ));
                    }
                    previous = first;
                    rows.push((first, count));
                }
                self.mapping = Some(rows);
            }
            b"stsz" | b"stz2" => {
                if self.sizes.is_some() || bytes.len() < 4 {
                    return Err(invalid("Missing or duplicate sample sizes"));
                }
                let count = u32be(&bytes[..4]) as usize;
                if count > MAX_SAMPLES - *samples {
                    return Err(invalid("Sample count budget exceeded"));
                }
                *samples += count;
                let payload = &bytes[4..];
                let sizes = if kind == b"stsz" {
                    match n {
                        0 if payload.len() == count * 4 => payload
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|w| u32be(w))
                            .collect(),
                        1.. if payload.is_empty() => vec![n as u32; count],
                        _ => return Err(invalid("Invalid stsz length")),
                    }
                } else {
                    if !matches!(n, 4 | 8 | 16) || payload.len() != (count * n).div_ceil(8) {
                        return Err(invalid("Invalid stz2 field width or length"));
                    }
                    (0..count)
                        .map(|i| match n {
                            4 => u32::from(if i % 2 == 0 {
                                payload[i / 2] >> 4
                            } else {
                                payload[i / 2] & 15
                            }),
                            8 => u32::from(payload[i]),
                            _ => {
                                u32::from(u16::from_be_bytes([payload[2 * i], payload[2 * i + 1]]))
                            }
                        })
                        .collect()
                };
                self.sizes = Some(sizes);
            }
            b"stts" => {
                if self.timed.is_some() || n > MAX_SAMPLES || bytes.len() != n * 8 {
                    return Err(invalid("Invalid stts length or count"));
                }
                let mut total = 0usize;
                for row in bytes.as_chunks::<8>().0.iter() {
                    let count = u32be(&row[..4]) as usize;
                    if count == 0 || count > MAX_SAMPLES - total {
                        return Err(invalid("Invalid stts sample count"));
                    }
                    total += count;
                }
                self.timed = Some(total);
            }
            b"stss" => {
                if self.sync_last.is_some() || n > MAX_SAMPLES || bytes.len() != n * 4 {
                    return Err(invalid("Invalid stss length or count"));
                }
                let mut previous = 0;
                for sample in bytes.as_chunks::<4>().0.iter().map(|w| u32be(w)) {
                    if sample <= previous {
                        return Err(invalid("Invalid sync sample order"));
                    }
                    previous = sample;
                }
                self.sync_last = Some(previous as usize);
            }
            _ => return Err(invalid("Unsupported sample table")),
        }
        Ok(())
    }
    pub fn verify(
        &self,
        all_offsets: &[u64],
        mdats: &[(u64, u64)],
        r: &mut VideoReport,
    ) -> io::Result<()> {
        let (Some(offsets), Some(rows), Some(sizes)) = (&self.offsets, &self.mapping, &self.sizes)
        else {
            if self.mapping.is_some()
                || self.sizes.is_some()
                || self.timed.is_some()
                || self.sync_last.is_some()
            {
                return Err(invalid("Incomplete sample tables for track"));
            }
            return Ok(()); // Legacy offset-only inspection, never a full sample check.
        };
        let offsets = &all_offsets[offsets.clone()];
        if rows.is_empty()
            || offsets.is_empty()
            || rows.last().is_some_and(|(first, _)| *first > offsets.len())
            || self.timed.is_some_and(|n| n != sizes.len())
            || self.sync_last.is_some_and(|n| n > sizes.len())
        {
            return Err(invalid("Inconsistent stsc, timing or sync sample count"));
        }
        let mut row = 0;
        let mut sample = 0;
        let mut spans = Vec::new();
        for (index, &offset) in offsets.iter().enumerate() {
            if row + 1 < rows.len() && rows[row + 1].0 == index + 1 {
                row += 1;
            }
            let n = rows[row].1;
            if n > sizes.len() - sample {
                return Err(invalid("stsc maps more samples than stsz/stz2"));
            }
            let m = mdats.partition_point(|&(start, _)| start <= offset);
            if m == 0 || offset >= mdats[m - 1].1 {
                return Err(invalid("Chunk starts outside mdat"));
            }
            let mut end = offset;
            for size in &sizes[sample..sample + n] {
                sample += 1;
                if u64::from(*size) > mdats[m - 1].1 - end {
                    r.first_sample_outside_mdat = Some([self.track, index + 1, sample]);
                    return Err(invalid("Sample crosses its mdat payload boundary"));
                }
                end += u64::from(*size);
                r.samples_checked += 1;
            }
            if end > offset {
                spans.push((offset, end));
            }
        }
        if sample != sizes.len() || spans.is_empty() {
            return Err(invalid("Sample sizes do not match the mapped chunks"));
        }
        spans.sort_unstable();
        if spans.windows(2).any(|p| p[0].1 > p[1].0) {
            return Err(invalid("Overlapping chunks within one track"));
        }
        r.sample_tracks_checked += 1;
        Ok(())
    }
}
