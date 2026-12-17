"""Recovery regressions: synthetic fragments, exact provenance, real FFmpeg decode."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
from test_e2e_recovery import McpClient

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("workbench", ROOT / "scripts" / "recovery.py")
workbench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workbench)


def atom(kind, payload):
    return struct.pack(">I", 8 + len(payload)) + kind + payload


def structural_video():
    ftyp = atom(b"ftyp", b"isom" + bytes(4) + b"isom")
    mdat = atom(b"mdat", bytes(70003))
    table = atom(b"stco", bytes(4) + struct.pack(">II", 1, len(ftyp) + 8))
    for kind in [b"stbl", b"minf", b"mdia", b"trak", b"moov"]:
        table = atom(kind, table)
    return ftyp + mdat + table


class RecoveryWorkbenchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="resc-workbench-")
        self.root = Path(self.temp.name)
        self.environment = patch.dict(os.environ, {"RESC_SESSION_ROOT": str(self.root / "sessions")})
        self.environment.start()
        self.client = McpClient()

    def tearDown(self):
        self.client.close()
        self.environment.stop()
        self.temp.cleanup()

    def fragments(self, payload):
        split = len(payload) // 2 + 3
        # Store the second fragment before the first, with unrelated bytes between.
        second = 19
        first = second + len(payload) - split + 1097
        image = bytearray(first + split + 512)
        image[second:second + len(payload) - split] = payload[split:]
        image[first:first + split] = payload[:split]
        image.extend(bytes((-len(image)) % 512))
        source = self.root / "fragments.img"
        source.write_bytes(image)
        plan = [{"source_byte_offset": first, "length_bytes": split},
                {"source_byte_offset": second, "length_bytes": len(payload) - split}]
        return source, plan

    def test_unaligned_reordered_fragments_analyze_export_and_hash_provenance(self):
        payload = structural_video()
        source, ranges = self.fragments(payload)
        before = workbench.sha256(source)
        sid = self.client.open(source)
        report = self.client.call_tool("analyze_video_candidate", {"session_id": sid, "ranges": ranges})["report"]
        self.assertEqual(report["classification"], "STRUCTURE_CONSISTENT")
        self.assertFalse(report["decode_verified"])
        self.assertEqual(report["chunk_offsets_checked"], 1)
        exported = self.client.call_tool("extract_recovered_data", {"session_id": sid,
            "mode": "CARVE_BY_BYTE_RANGES", "output_dir": str(self.root / "output"),
            "params": {"ranges": ranges, "filename": "candidate.mp4"}})
        self.assertEqual(Path(exported["output_path"]).read_bytes(), payload)
        manifest = json.loads(Path(exported["manifest_path"]).read_text())
        self.assertEqual(manifest["sha256_hash"], hashlib.sha256(payload).hexdigest())
        self.assertEqual([r["source_byte_offset"] for r in manifest["source_lba_ranges"]], [r["source_byte_offset"] for r in ranges])
        self.assertEqual(workbench.sha256(source), before)
        self.client.error("extract_recovered_data", {"session_id": sid, "mode": "CARVE_BY_BYTE_RANGES",
            "output_dir": str(self.root / "output"), "params": {"ranges": ranges, "filename": "candidate.mp4"}})

    def test_invalid_plans_and_missing_metadata_are_not_claimed_as_recovery(self):
        source, ranges = self.fragments(structural_video())
        sid = self.client.open(source)
        for invalid in [[], ranges * 2, [{"source_byte_offset": source.stat().st_size, "length_bytes": 1}]]:
            self.client.error("analyze_video_candidate", {"session_id": sid, "ranges": invalid})
            self.client.error("extract_recovered_data", {"session_id": sid, "mode": "CARVE_BY_BYTE_RANGES",
                "output_dir": str(self.root / "bad"), "params": {"ranges": invalid}})
        report = self.client.call_tool("analyze_video_candidate", {"session_id": sid, "ranges": ranges[:1]})["report"]
        self.assertNotEqual(report["classification"], "STRUCTURE_CONSISTENT")

    def test_general_triage_and_cross_chunk_video_box_discovery(self):
        image = bytearray(70000)
        for offset, kind in [(13, b"ftyp"), (65530, b"moov"), (67001, b"mdat"), (68003, b"moof")]:
            image[offset:offset + 16] = atom(kind, bytes(8))
        image[69000:69008] = struct.pack(">I", 3) + b"mdat"  # impossible size
        image.extend(bytes((-len(image)) % 512))
        source = self.root / "boxes.img"; source.write_bytes(image)
        sid = self.client.open(source)
        diagnosis = self.client.call_tool("diagnose_recovery", {"session_id": sid})
        self.assertTrue(diagnosis["read_only"])
        self.assertIn("ISO_BMFF_BOX_SCAN", [r["action"] for r in diagnosis["routes"]])
        job = self.client.job(sid, "ISO_BMFF_BOX_SCAN")
        self.assertEqual(self.client.wait(job)["hits_count"], 4)
        hits = self.client.call_tool("read_scan_hits", {"session_id": sid, "job_id": job})
        self.assertEqual({h["box_type"] for h in hits["hits"]}, {"ftyp", "moov", "mdat", "moof"})
        self.assertTrue(all(h["validation"] == "plausible_box_header_only" for h in hits["hits"]))

    def test_command_line_plan_recovery_and_mcp_config(self):
        source, ranges = self.fragments(structural_video())
        plan = self.root / "plan.json"
        plan.write_text(json.dumps({"ranges": ranges, "source_sha256": workbench.sha256(source)}))
        cli = [sys.executable, str(ROOT / "scripts/recovery.py")]
        result = subprocess.run(cli + ["analyze-video", str(source), "--plan", str(plan)], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["report"]["classification"], "STRUCTURE_CONSISTENT")
        result = subprocess.run(cli + ["recover", str(source), "--plan", str(plan), "--output-dir", str(self.root / "cli-output")], capture_output=True, text=True, check=True)
        self.assertEqual(Path(json.loads(result.stdout)["output_path"]).read_bytes(), structural_video())
        result = subprocess.run(cli + ["mcp-config", "--session-root", str(self.root / "state")], capture_output=True, text=True, check=True)
        self.assertTrue(Path(json.loads(result.stdout)["mcpServers"]["resc"]["command"]).is_absolute())

    def test_multi_route_cli_tree_export_and_native_clone(self):
        from synthetic_filesystems import create_ntfs
        source = self.root / "allocated.img"
        info = create_ntfs(source)
        cli = [sys.executable, str(ROOT / "scripts/recovery.py")]
        # A bounded deep scan still runs all three independent scan types.
        result = subprocess.run(cli + ["triage", str(source), "--deep", "--end-lba", "32"], capture_output=True, text=True, check=True)
        report = json.loads(result.stdout)
        self.assertEqual(len(report["scans"]), 3)
        self.assertTrue(all(Path(s["all_hits_file"]).exists() for s in report["scans"]))
        result = subprocess.run(cli + ["extract-tree", str(source), "--partition-start-lba", str(info["start"]),
            "--output-dir", str(self.root / "tree")], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["files_extracted"], 1)
        self.assertEqual((self.root / "tree" / info["name"]).read_bytes(), info["payload"])
        clone = self.root / "clone.img"
        result = subprocess.run(cli + ["clone", str(source), "--destination", str(clone)], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["status"], "cloned")
        self.assertEqual(workbench.sha256(source), workbench.sha256(clone))

    def test_single_sector_source_triage_and_cli_negative_video_exit_status(self):
        source = self.root / "one-sector.img"; source.write_bytes(bytes(512))
        sid = self.client.open(source)
        report = self.client.call_tool("diagnose_recovery", {"session_id": sid})
        self.assertTrue(report["first_sector_zeroed"])
        self.assertIn("METADATA_WITHOUT_VBR", [r["action"] for r in report["routes"]])
        result = subprocess.run([sys.executable, str(ROOT / "scripts/recovery.py"), "analyze-video", str(source), "--length", "512"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotEqual(json.loads(result.stdout)["report"]["classification"], "STRUCTURE_CONSISTENT")

    def test_partition_bounds_and_mixed_volume_metadata_route(self):
        from create_sample_images import create_mbr_partition_table, create_ntfs_vbr
        image = bytearray(4096 * 512)
        image[:512] = create_mbr_partition_table(2048, 1024)
        # The NTFS volume fits the image, but would overflow its MBR partition.
        image[2048 * 512:2049 * 512] = create_ntfs_vbr(2048, 4, 2)
        source = self.root / "oversized.img"
        source.write_bytes(image)
        cli = [sys.executable, str(ROOT / "scripts/recovery.py"), "triage"]
        result = subprocess.run(cli + [str(source)], capture_output=True, text=True, check=True)
        report = json.loads(result.stdout)
        self.assertEqual(report["scans"], [])
        self.assertEqual(report["case1_partition_boot"]["volumes"][0]["primary_classification"], "UNVERIFIED")
        boot = next(v for v in report["diagnosis"]["volumes"] if v["start_lba"] == 2048)
        self.assertEqual(boot["classification"], "VOLUME_EXCEEDS_PARTITION")
        self.assertFalse(boot["boot_geometry_valid"])
        actions = [route["action"] for route in report["diagnosis"]["routes"]]
        self.assertNotIn("TSK_TREE_EXTRACT", actions)
        self.assertIn("METADATA_WITHOUT_VBR", actions)

        # A second, valid volume should still get a tree route alongside the scan.
        image[462:478] = create_mbr_partition_table(3072, 1024)[446:462]
        image[462] = 0
        image[3072 * 512:3073 * 512] = create_ntfs_vbr(1024, 4, 2)
        mixed = self.root / "mixed.img"
        mixed.write_bytes(image)
        result = subprocess.run(cli + [str(mixed), "--deep", "--start-lba", "4", "--end-lba", "12"],
                                capture_output=True, text=True, check=True)
        report = json.loads(result.stdout)
        self.assertIn("TSK_TREE_EXTRACT", [r["action"] for r in report["diagnosis"]["routes"]])
        metadata, = [s for s in report["scans"] if s["kind"] == "METADATA_WITHOUT_VBR"]
        self.assertEqual(metadata["params"], {"start_lba": 4, "end_lba": 12})
        self.assertEqual(metadata["result"]["sectors_scanned"], 8)
        self.assertEqual(metadata["result"]["hits_count"], 0)
        self.assertTrue(Path(metadata["evidence_file"]).is_file())
        self.assertEqual(mixed.read_bytes(), image)

    def test_native_tree_and_mount_honor_patched_partition_bounds(self):
        from synthetic_filesystems import create_ntfs
        source = self.root / "short-partition.img"
        info = create_ntfs(source)
        before = workbench.sha256(source)
        sid = self.client.open(source)
        # The fixture's resident file is 64 sectors from the volume start.
        # Limit only the virtual MBR to 32 sectors, leaving the BPB and MFT intact.
        patch = {"lba": 0, "offset": 446 + 12, "hex_data": struct.pack("<I", 32).hex()}
        checked = self.client.call_tool("virtual_patch_and_verify", {
            "session_id": sid, "partition_start_lba": info["start"], "patches": [patch]})
        self.assertEqual(checked["mount_status"], "UNVERIFIED")
        self.assertIn("exceeds enclosing partition bounds", checked["verification_errors"][0])
        output = self.root / "bounded-tree"
        self.client.error("extract_recovered_data", {
            "session_id": sid, "mode": "TSK_TREE_EXTRACT", "output_dir": str(output),
            "params": {"partition_start_lba": info["start"]}}, "exceeds enclosing partition bounds")
        self.assertFalse(list(output.rglob("*")))
        self.assertEqual(workbench.sha256(source), before)

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "Optional FFmpeg tools unavailable")
    def test_real_video_fragment_reconstruction_demux_and_full_decode(self):
        video = self.root / "original.mp4"
        subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=64x64:rate=2",
                        "-t", "1", "-c:v", "mpeg4", "-movflags", "+faststart", str(video)], check=True, timeout=30)
        source, ranges = self.fragments(video.read_bytes())
        sid = self.client.open(source)
        analysis = self.client.call_tool("analyze_video_candidate", {"session_id": sid, "ranges": ranges})
        self.assertEqual(analysis["report"]["classification"], "STRUCTURE_CONSISTENT")
        result = self.client.call_tool("extract_recovered_data", {"session_id": sid, "mode": "CARVE_BY_BYTE_RANGES",
            "output_dir": str(self.root / "real-output"), "params": {"ranges": ranges, "filename": "restored.mp4"}})
        report = workbench.verify_media(result["output_path"], decode=True, seconds=30)
        self.assertTrue(report["probe_passed"])
        self.assertTrue(report["decode_passed"])
        self.assertTrue(report["manifest_hash_verified"])
        self.assertEqual(workbench.sha256(video), workbench.sha256(Path(result["output_path"])))


if __name__ == "__main__":
    unittest.main(verbosity=2)
