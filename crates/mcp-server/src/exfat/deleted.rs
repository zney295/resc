//! Re-activate the in-use bits in memory only. Trust neither deleted paths nor stale allocation.
use super::*;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extract {
    partition_start_lba: u64,
    entry_id: String,
    filename: Option<String>,
}

#[derive(Default)]
pub(super) struct Deleted {
    hits: Vec<Value>,
    remaining: usize,
    selected: Option<String>,
    plan: Option<StreamPlan>,
    examined: usize,
}

impl Deleted {
    pub(super) fn inspect<R: RawStorageReader>(
        &mut self,
        reader: &mut Reader<R>,
        at: u64,
        set: &[u8],
        table: &[u16],
        bitmap: &[u8],
    ) -> Result<()> {
        self.examined += 1;
        ensure!(
            self.examined <= 100000 && self.hits.len() < 10000,
            "Deleted exFAT entry budget exceeded"
        );
        let count = set[1] as usize + 1;
        if !(3..=19).contains(&count) || set.len() < 32 * count {
            return Ok(());
        }
        let set = &set[..32 * count];
        let mut active = set.to_vec();
        for entry in active.as_chunks_mut::<32>().0 {
            if entry[0] & 128 != 0 {
                return Ok(());
            }
            entry[0] |= 128;
        }
        let Some(entry) = exfat_entry(&active) else {
            return Ok(());
        };
        if entry.directory
            || entry.valid_data_length == 0
            || entry.data_length > 8 << 30
            || entry
                .name
                .encode_utf16()
                .flat_map(|c| table[c as usize].to_le_bytes())
                .fold(0u16, |h, b| h.rotate_right(1).wrapping_add(b as u16))
                != word(set, 36)
        {
            return Ok(());
        }
        let mut hash = Sha256::new();
        hash.update(at.to_le_bytes());
        hash.update(set);
        let id = format!("{:x}", hash.finalize());
        if self.selected.as_ref().is_some_and(|s| s != &id) {
            return Ok(());
        }
        let n = entry.data_length.div_ceil(reader.boot.cluster) as usize;
        ensure!(n <= self.remaining, "Deleted exFAT cluster budget exceeded");
        self.remaining -= n;
        let mut c = entry.first_cluster;
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut reason = "FREE_UNVERIFIED";
        for i in 0..n {
            reader.check()?;
            if !(2..=reader.boot.count + 1).contains(&c) || !seen.insert(c) {
                reason = "INVALID_CHAIN";
                break;
            }
            let bit = (c - 2) as usize;
            if bitmap[bit / 8] & (1 << (bit % 8)) != 0 {
                reason = "CLUSTER_REUSED";
                break;
            }
            chain.push(c);
            if entry.no_fat_chain {
                c += 1;
            } else {
                c = reader.next(c)?;
                if i == n - 1 && c != u32::MAX {
                    reason = "INVALID_CHAIN";
                    break;
                }
            }
        }
        let ok = reason == "FREE_UNVERIFIED";
        let hit = json!({"kind":"EXFAT_DELETED","entry_id":id,"entry_byte_offset":at,
            "name_hint":entry.name.chars().take(120).collect::<String>(),"size_bytes":entry.data_length,
            "allocation_state":reason,"extractable":ok,"content_verified":false});
        if ok && self.selected.is_some() {
            let mut evidence = hit.clone();
            evidence["filesystem"] = json!("exFAT");
            evidence["valid_data_length"] = json!(entry.valid_data_length);
            evidence["allocation_bitmap_checked"] = json!(true);
            self.plan = Some(StreamPlan {
                ranges: reader.ranges(&chain, entry.valid_data_length)?,
                zero_tail: entry.data_length - entry.valid_data_length,
                evidence,
            });
        }
        self.hits.push(hit);
        Ok(())
    }
}

pub fn scan<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    lba: u64,
    mut emit: impl FnMut(Value) -> Result<()>,
) -> Result<Value> {
    let layout = crate::topology::read_layout(disk, disk.sector_size() as u32)?;
    let mut deleted = Deleted {
        remaining: MAX_CLUSTERS,
        ..Default::default()
    };
    plan_with_deleted(disk, lba, &layout, None, None, Some(&mut deleted))?;
    let found = deleted.hits.len();
    let mut eligible = 0;
    for hit in deleted.hits {
        eligible += usize::from(hit["extractable"] == true);
        emit(hit)?;
    }
    Ok(
        json!({"scope":"EXFAT_DELETED_IN_LIVE_DIRECTORIES","hits_count":found,"examined":deleted.examined,
        "extractable_candidates":eligible,"content_verified":false}),
    )
}

pub fn extract<R: RawStorageReader>(
    disk: &mut VirtualDiskOverlay<R>,
    params: Extract,
    output: &Path,
    progress: &ExtractionProgress<'_>,
    audit: &AuditContext,
) -> Result<Value> {
    let layout = crate::topology::read_layout(disk, disk.sector_size() as u32)?;
    let mut deleted = Deleted {
        remaining: MAX_CLUSTERS,
        selected: Some(params.entry_id),
        ..Default::default()
    };
    plan_with_deleted(
        disk,
        params.partition_start_lba,
        &layout,
        Some(progress),
        audit.acquisition.as_deref(),
        Some(&mut deleted),
    )?;
    let plan = deleted
        .plan
        .context("Deleted exFAT entry missing, changed, reused or chain invalid")?;
    let n = plan.evidence["valid_data_length"].clone();
    let mut result = plan.export(
        disk,
        output,
        params.filename.as_deref().unwrap_or("deleted-exfat.bin"),
        progress,
        audit,
    )?;
    result["total_bytes_recovered"] = n;
    result["status"] = json!("extracted");
    result["content_verified"] = json!(false);
    result["mode"] = json!("EXFAT_DELETED_EXTRACT");
    Ok(result)
}
