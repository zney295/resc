//! Byte-accurate ddrescue/native clone map coverage of exported payloads.
use crate::manifest::SourceRange;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

pub struct Map {
    digest: String,
    unknown: Vec<(u64, u64, char)>,
    affected: AtomicU64,
    missing: AtomicU64,
}

fn number(s: &str) -> Result<u64> {
    Ok(
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)?
        } else {
            s.parse()?
        },
    )
}

impl Map {
    pub fn load(path: &Path, expected: Option<&str>, capacity: u64) -> Result<Self> {
        const LIMIT: u64 = 64 << 20;
        let meta = fs::symlink_metadata(path)?;
        ensure!(
            meta.is_file() && meta.len() <= LIMIT,
            "Expected a regular acquisition map up to 64 MiB"
        );
        let file = fs::File::open(path)?;
        ensure!(file.metadata()?.is_file(), "Not a regular map file");
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == meta.len(),
            "Acquisition map size changed"
        );
        let digest = format!("{:x}", Sha256::digest(&bytes));
        ensure!(
            expected.is_none_or(|s| s == digest),
            "Acquisition map SHA-256 mismatch"
        );
        let mut unknown: Vec<(u64, u64, char)> = Vec::new();
        let mut end = 0u64;
        let mut header = false;
        for line in std::str::from_utf8(&bytes)?.lines() {
            let mut fields = line.split('#').next().unwrap_or("").split_whitespace();
            let Some(first) = fields.next() else { continue };
            let start = number(first)?;
            let second = fields.next().context("Missing map length")?;
            let third = fields.next().context("Missing map status")?;
            ensure!(fields.next().is_none(), "Extra fields in map");
            if !header
                && end == 0
                && matches!(second, "?" | "*" | "/" | "-" | "+" | "F" | "G" | "%")
            {
                number(third)?;
                header = true;
                continue;
            }
            let length = number(second)?;
            ensure!(
                start == end && length > 0 && length <= capacity - end,
                "Map gap, overlap or out of bounds"
            );
            end += length;
            ensure!(
                matches!(third, "+" | "?" | "*" | "/" | "-"),
                "Unknown map block status"
            );
            if third != "+" {
                let status = third.as_bytes()[0] as char;
                if let Some(previous) = unknown
                    .last_mut()
                    .filter(|(_, e, s)| *e == start && *s == status)
                {
                    previous.1 = end;
                } else {
                    ensure!(unknown.len() < 1_000_000, "Map interval budget exceeded");
                    unknown.push((start, end, status));
                }
            }
        }
        ensure!(end == capacity, "Map does not cover image");
        Ok(Self {
            digest,
            unknown,
            affected: AtomicU64::new(0),
            missing: AtomicU64::new(0),
        })
    }

    pub fn require_metadata(&self, start: u64, length: u64) -> Result<()> {
        let i = self.unknown.partition_point(|&(_, end, _)| end <= start);
        ensure!(
            self.unknown
                .get(i)
                .is_none_or(|&(a, _, _)| a >= start.saturating_add(length)),
            "Acquisition map has unresolved filesystem metadata"
        );
        Ok(())
    }

    pub fn coverage(&self, ranges: &[SourceRange]) -> Result<Value> {
        let mut total = 0u64;
        let mut overlaps = Vec::new();
        for r in ranges {
            let start = r.source_byte_offset;
            let end = start
                .checked_add(r.length_bytes)
                .context("Source range overflow")?;
            let index = self.unknown.partition_point(|&(_, b, _)| b <= start);
            for &(a, b, status) in &self.unknown[index..] {
                if a >= end {
                    break;
                }
                let from = start.max(a);
                let n = b.min(end) - from;
                total += n;
                ensure!(
                    overlaps.len() < 65536,
                    "Map intersections exceed per-file budget"
                );
                overlaps.push(json!({"source_byte_offset":from,"output_byte_offset":r.output_byte_offset+(from-start),
                    "length_bytes":n,"map_status":status}));
            }
        }
        if total != 0 {
            self.affected.fetch_add(1, Ordering::Relaxed);
            self.missing.fetch_add(total, Ordering::Relaxed);
        }
        Ok(
            json!({"map_sha256":self.digest,"scope":"source_payload_bytes_only",
            "status": if total==0 {"MAPPED_READ"}else{"PARTIAL"},
            "unresolved_bytes":total,"unresolved_ranges":overlaps}),
        )
    }

    pub fn summarize(&self, result: &mut Value) {
        let affected = self.affected.load(Ordering::Relaxed);
        result["acquisition"] = json!({"map_sha256":self.digest,"affected_files":affected,
            "unresolved_output_bytes":self.missing.load(Ordering::Relaxed),"scope":"source_payload_bytes_only"});
        if affected != 0 {
            result["status"] = json!("partial");
            if let Some(total) = result["total_bytes_recovered"].as_u64() {
                result["total_bytes_recovered"] =
                    json!(total.saturating_sub(self.missing.load(Ordering::Relaxed)));
            }
        }
    }
}
