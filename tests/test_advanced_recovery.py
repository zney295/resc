"""Integration tests for the release server, Linux filesystems and movie recovery."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
import test_recovery_upgrades as fixtures
from test_evidence_audit import audit, exfat_set
from synthetic_filesystems import create_ntfs, file_record, resident_attribute

ROOT = Path(__file__).resolve().parents[1]


def deleted_exfat(defect=""):
    data = fixtures.exfat(512)
    name = "missing.bin"
    entry = exfat_set(name, directory=False, cluster=11, size=520, valid=517,
                      flags=1 if defect in ("fragmented", "cycle") else 3)
    struct.pack_into("<H", entry, 36, fixtures.checksum(name.upper().encode("utf-16le"), 16))
    struct.pack_into("<H", entry, 2, fixtures.checksum(entry, 16, (2, 3)))
    for pos in (0, 32, 64):
        entry[pos] &= 127
    if defect == "checksum":
        entry[2] ^= 1
    data[69*512+96:69*512+192] = entry
    data[73*512:74*512] = b"X"*512
    data[74*512:74*512+5] = b"12345"
    data[75*512:75*512+5] = b"ABCDE"
    if defect == "reused":
        data[65*512+1] |= 4
    struct.pack_into("<I", data, 56*512+44, 11 if defect == "cycle" else 13)
    struct.pack_into("<I", data, 56*512+52, 0xffffffff)
    return data


def usn(version, at, reason, name):
    base = 24 if version == 2 else 40
    encoded = name.encode("utf-16le")
    result = bytearray((base+36+len(encoded)+7) & ~7)
    struct.pack_into("<IHHQ", result, 0, len(result), version, 0, (1 << 48)+17)
    struct.pack_into("<Q", result, (base+8)//2, 5)
    struct.pack_into("<QQI", result, base, at, 132000000000000000, reason)
    struct.pack_into("<HH", result, base+32, len(encoded), base+36)
    result[base+36:base+36+len(encoded)] = encoded
    return result


def ntfs_special(kind, defect=""):
    data, _ = fixtures.ntfs()
    file_name = "$UsnJrnl" if kind == "journal" else "special.bin"
    name = struct.pack("<Q", 11) + bytes(56) + bytes([len(file_name), 1]) + file_name.encode("utf-16le")
    flags, unit, runs, count, size = 0x8000, 0, [0x11, 1, 28, 1, 1, 0x11, 1, 1, 0], 3, 8200
    data[28*4096:29*4096] = b"A"*4096
    data[29*4096:29*4096+8] = b"12345678"
    stream = b""
    physical = 4096
    if kind == "lznt1":
        flags, unit, runs, count, size = 1, 4, [0x11, 1, 28, 1, 15, 0], 16, 4106
        # 'A' with a distance-one back-reference for a 4096-byte chunk, then ten Bs.
        chunk = bytes.fromhex("03b0 02 41 fc0f 03b0 02 42 0600")
        data[28*4096:29*4096] = chunk.ljust(4096, b"\0")
        if defect == "token":
            data[28*4096+5] |= 16
    elif kind == "efs":
        flags, unit, runs, count, size = 0x4000, 0, [0x11, 1, 28, 0], 1, 527
    elif kind == "journal":
        stream = "$J".encode("utf-16le")
        a = usn(2, 4096, 0x200, "gone.txt")
        b = usn(3, 4096+len(a), 0x2000, "new.txt")
        events = a+b+usn(2, 999, 0x200, "bad-position")
        if defect == "bad-name":
            struct.pack_into("<H", events, 58, 2)
        data[28*4096:29*4096] = events.ljust(4096, b"\0")
        runs, count, size = [1, 1, 0x11, 1, 28, 0], 2, 8192
    else:
        data[10*4096+3] |= 32
        physical = 8192
    if defect == "free":
        data[10*4096+3] &= ~16
    offset = (72+len(stream)+7) & ~7
    attr = bytearray((offset+len(runs)+7) & ~7)
    struct.pack_into("<IIBBHHH", attr, 0, 0x80, len(attr), 1, len(stream)//2, 72 if stream else 0, flags, 0)
    struct.pack_into("<QQHHIQQQQ", attr, 16, 0, count-1, offset, unit, 0, count*4096, size, size, physical)
    attr[72:72+len(stream)] = stream
    attr[offset:offset+len(runs)] = bytes(runs)
    rec = file_record([resident_attribute(0x30, name), attr], 19)
    if defect == "deleted":
        struct.pack_into("<H", rec, 22, 0)
        data[4*4096+56+72+24+2] &= ~8
        data[10*4096+3] &= ~48
    data[12*4096+3072:13*4096] = rec
    return data


class AdvancedTests(unittest.TestCase):
    setUp = fixtures.UpgradeTests.setUp
    image = fixtures.UpgradeTests.image
    assert_source = fixtures.UpgradeTests.assert_source
    cli = fixtures.UpgradeTests.cli
    export = fixtures.UpgradeTests.export

    def scan(self, kind, start=16):
        params = {"partition_start_lba": 32 if kind.startswith("EXFAT") else 0}
        if kind.startswith("NTFS"):
            params["start_record"] = start
        job = self.client.job(self.sid, kind, params)
        return self.hits(job)

    def hits(self, job):
        report = self.client.wait(job)
        page = self.client.call_tool("read_scan_hits", {
            "session_id": self.sid, "job_id": job, "cursor": 0, "limit": 8})
        return report, page["hits"]

    def verify(self, output):
        path = Path(output)
        report = json.loads(path.with_name(path.name+".manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(audit.verify_artifact(report, path)["status"], "AUDITED")
        return report

    def test_exfat_undelete(self):
        for state, tail in [("", b"12345"), ("fragmented", b"ABCDE")]:
            with self.subTest(state=state):
                self.image(deleted_exfat(state))
                report, hits = self.scan("EXFAT_DELETED_SCAN")
                self.assertEqual(report["extractable_candidates"], 1)
                hit, = hits
                self.assertFalse(hit["content_verified"])
                result = self.cli("recover-exfat", self.source, "--entry-id", hit["entry_id"],
                                  "--partition-start-lba", 32, "--output-dir", self.root/str(self.idx))
                path = Path(result["output_path"])
                self.assertEqual(path.read_bytes(), b"X"*512+tail+bytes(3))
                self.assertEqual(self.verify(path)["logical_zero_tail"]["length_bytes"], 3)
                self.assertEqual(result["total_bytes_recovered"], 517)

    def test_exfat_undelete_refusals(self):
        for state in ("reused", "cycle", "checksum"):
            with self.subTest(state=state):
                self.image(deleted_exfat(state))
                report, hits = self.scan("EXFAT_DELETED_SCAN")
                self.assertEqual(report["extractable_candidates"], 0)
                self.assertEqual(len(hits), 0 if state == "checksum" else 1)
                self.export("EXFAT_DELETED_EXTRACT", {"partition_start_lba": 32,
                            "entry_id": hits[0]["entry_id"] if hits else "0"*64}, state, "missing")
        self.image(deleted_exfat())
        _, hits = self.scan("EXFAT_DELETED_SCAN")
        self.client.call_tool("virtual_patch_and_verify", {"session_id": self.sid, "partition_start_lba": 32,
                              "patches": [{"lba": 65, "offset": 1, "hex_data": "05"}]})
        self.export("EXFAT_DELETED_EXTRACT", {"partition_start_lba": 32,
                    "entry_id": hits[0]["entry_id"]}, "stale", "reused")

    def test_journal_versions_and_position(self):
        self.image(ntfs_special("journal"))
        result = self.client.call_tool("scan_filesystem_journals", {"session_id": self.sid, "partition_start_lba": 0})
        report, hits = self.hits(result["job_id"])
        self.assertEqual(report["journal_record"], 19)
        self.assertEqual(report["allocated_bytes_read"], 4096)
        self.assertEqual([(h["version"], h["name_hint"]) for h in hits], [(2, "gone.txt"), (3, "new.txt")])
        self.assertTrue(hits[0]["deleted"])
        self.assertEqual(hits[0]["record_number"], 17)
        self.assertTrue(hits[1]["renamed_new"])
        self.assertNotIn("record_number", hits[1])
        self.assertEqual(self.scan("NTFS_USN_SCAN", 20)[0]["scope"], "JOURNAL_NOT_FOUND_IN_RANGE")

    def test_journal_invalid_name_and_allocation(self):
        self.image(ntfs_special("journal", "bad-name"))
        self.assertEqual([h["version"] for h in self.scan("NTFS_USN_SCAN")[1]], [3])
        self.image(ntfs_special("journal", "free"))
        with self.assertRaisesRegex(RuntimeError, "cluster allocation"):
            self.scan("NTFS_USN_SCAN")

    def test_special_sparse_and_compressed(self):
        for kind, expected in (("sparse", b"A"*4096+bytes(4096)+b"12345678"), ("lznt1", b"A"*4096+b"B"*10)):
            with self.subTest(kind=kind):
                self.image(ntfs_special(kind))
                _, hits = self.scan("NTFS_STREAM_SCAN")
                self.assertEqual(hits[0]["method"], kind.upper())
                result = self.cli("recover-stream", self.source, "--partition-start-lba", 0,
                                  "--record-number", 19, "--sequence-number", 1, "--output-dir", self.root/kind)
                path = Path(result["output_path"])
                self.assertEqual(path.read_bytes(), expected)
                manifest = self.verify(path)
                self.assertEqual(manifest["version"], 2)
                self.assertEqual(result["logical_zero_bytes"], 4096 if kind == "sparse" else 0)
                manifest["derived_ranges"][0]["length_bytes"] += 1
                with self.assertRaises(ValueError):
                    audit.verify_artifact(manifest, path)

    def test_special_refusals(self):
        params = {"partition_start_lba": 0, "record_number": 19, "sequence_number": 1}
        for kind, defect, error in (("sparse", "free", "cluster allocation"), ("lznt1", "token", "LZNT1")):
            self.image(ntfs_special(kind, defect))
            self.export("NTFS_STREAM_EXTRACT", params, kind, error)
        self.image(ntfs_special("sparse"))
        self.export("NTFS_STREAM_EXTRACT", dict(params, deleted=True), "wrong", "allocation")
        self.export("NTFS_STREAM_EXTRACT", dict(params, sequence_number=2), "seq", "sequence")
        mapping = self.root/"partial.map"
        mapping.write_text("0 114688 +\n114688 1 -\n114689 147455 +\n")
        self.export("NTFS_STREAM_EXTRACT", dict(params, acquisition_map=str(mapping)), "missing", "unresolved")

    def test_deleted_sparse_rechecked(self):
        self.image(ntfs_special("sparse", "deleted"))
        result = self.cli("scan", self.source, "--kind", "NTFS_STREAM_SCAN", "--partition-start-lba", 0)
        hit, = result["scans"][0]["first_page"]["hits"]
        self.assertTrue(hit["deleted"] and hit["allocation_checked"])
        params = {"partition_start_lba": 0, "record_number": 19, "sequence_number": 1, "deleted": True}
        restored = self.export("NTFS_STREAM_EXTRACT", params)
        path = Path(restored["output_path"])
        self.assertEqual(path.read_bytes(), b"A"*4096+bytes(4096)+b"12345678")
        self.assertTrue(self.verify(path)["filesystem_evidence"]["deleted"])
        self.client.call_tool("virtual_patch_and_verify", {"session_id": self.sid, "partition_start_lba": 0,
                              "patches": [{"lba": 80, "offset": 3, "hex_data": "10"}]})
        self.export("NTFS_STREAM_EXTRACT", params, "changed", "allocation")

    def test_ntfs_tree_dispatch(self):
        root = self.root / "root.img"
        start = create_ntfs(root)["start"]
        root_record = root.read_bytes()[start*512+4*4096+5120:][:1024]
        for kind in ("sparse", "lznt1", "efs"):
            with self.subTest(kind=kind):
                image = ntfs_special(kind)
                record = bytearray(root_record)
                pos = record.index("evidence.txt".encode("utf-16le"))
                struct.pack_into("<Q", record, pos-66-16, 19 | (1 << 48))
                image[4*4096+5120:4*4096+6144] = record
                self.image(image)
                if kind == "efs":
                    self.export("TSK_TREE_EXTRACT", {"partition_start_lba": 0}, kind, "EFS")
                    continue
                result = self.export("TSK_TREE_EXTRACT", {"partition_start_lba": 0}, kind)
                self.assertEqual(result["files_extracted"], 1)
                report = self.verify(self.root/kind/"evidence.txt")
                self.assertEqual(report["filesystem_evidence"]["method"], kind.upper())

    def test_efs_known_answer(self):
        # Independent OpenSSL AES-256-CBC vector with 2 different sector IVs.
        expected = "07188884f390cad2d6917b75348646f1bcd4dc4c99b5db87ca5c7d4f96462f86"
        self.image(ntfs_special("efs"))
        key = self.root/"key.bin"
        key.write_bytes(bytes(range(32)))
        args = ["recover-stream", self.source, "--partition-start-lba", 0, "--record-number", 19,
                "--sequence-number", 1, "--expected-sha256", expected]
        self.cli(*args, "--output-dir", self.root/"nokey", code=1)
        ok = self.cli(*args, "--efs-key-file", key, "--output-dir", self.root/"ok")
        self.assertEqual(ok["sha256_hash"], expected)
        manifest = self.verify(ok["output_path"])
        self.assertNotIn(str(key), json.dumps(manifest))
        wrong = self.root/"wrong.bin"
        wrong.write_bytes(bytes(32))
        self.cli(*args, "--efs-key-file", wrong, "--output-dir", self.root/"wrong", code=1)
        self.assertFalse(list((self.root/"wrong").glob("*")))

    def video_cli(self, *args, success=True):
        proc = subprocess.run([sys.executable, str(ROOT/"scripts/video_rebuild.py"), *map(str, args)],
                              capture_output=True, timeout=90, encoding="utf-8")
        self.assertEqual(proc.returncode, 0 if success else 1, proc.stderr)
        return json.loads(proc.stdout) if success else proc.stderr

    def fragments(self, pieces):
        data = bytearray(((sum(map(len, pieces))+2048)//512+1)*512)
        ranges = []
        pos = 23
        for part in pieces:
            data[pos:pos+len(part)] = part
            ranges.append({"source_byte_offset": pos, "length_bytes": len(part)})
            pos += len(part)+11
        self.image(data)
        plan = self.root/f"plan-{self.idx}.json"
        plan.write_text(json.dumps({"ranges": ranges}))
        return plan

    def test_order_hash_ambiguity_and_bounds(self):
        plan = self.fragments([b"def", b"ghi", b"abc"])
        out = self.root/"ordered.json"
        expected = hashlib.sha256(b"abcdefghi").hexdigest()
        result = self.video_cli("order", self.source, "--plan", plan, "--output", out, "--expected-sha256", expected)
        self.assertEqual(result["permutations_checked"], 6)
        restored = self.cli("recover", self.source, "--plan", out, "--output-dir", self.root/"out")
        self.assertEqual(restored["sha256_hash"], expected)
        result["ranges"].reverse()
        changed = self.root/"changed.json"
        changed.write_text(json.dumps(result))
        self.cli("recover", self.source, "--plan", changed, "--output-dir", self.root/"bad-order", code=1)
        self.assertFalse((self.root/"bad-order").exists())
        for parts, why in (([b"x", b"x"], "Ambiguous"), ([b"x"]*8, "2 to 7")):
            plan = self.fragments(parts)
            err = self.video_cli("order", self.source, "--plan", plan, "--output", self.root/"bad.json",
                                 "--expected-sha256", hashlib.sha256(b"xx").hexdigest(), success=False)
            self.assertIn(why, err)
            self.assertFalse((self.root/"bad.json").exists())

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "Need FFmpeg")
    def test_video_order_and_rebuild(self):
        for codec, ffargs in (("avc", ["-c:v", "libx264", "-bf", "0"]), ("mjpeg", ["-c:v", "mjpeg"])):
            with self.subTest(codec=codec):
                original = self.root/(codec+".mov")
                subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-f", "lavfi", "-i",
                                "testsrc2=size=80x64:rate=5", "-frames:v", "5", *ffargs, "-threads", "1",
                                str(original)], check=True, timeout=45)
                data = original.read_bytes()
                at = data.index(b"mdat")+9
                if codec == "avc":
                    plan = self.fragments([data[at:-21], data[-21:], data[:at]])
                    output = self.root/"movie.json"
                    result = self.video_cli("order", self.source, "--plan", plan, "--output", output)
                    self.assertEqual(result["evidence"], "SAMPLE_TABLES_AND_DECODE")
                    self.assertFalse(result["content_verified"])
                    restored = self.cli("recover", self.source, "--plan", output, "--output-dir", self.root/"video")
                    self.assertEqual(Path(restored["output_path"]).read_bytes(), data)
                damaged = self.root/(codec+".partial")
                damaged.write_bytes(data[:data.index(b"moov")-4])
                dest = self.root/(codec+"-built.mov")
                args = ["rebuild", damaged, "--fps", "5", "--codec", codec, "--output", dest]
                if codec == "avc":
                    self.video_cli(*args, success=False)
                    self.assertFalse(dest.exists())
                    args += ["--reference", original]
                report = self.video_cli(*args)
                self.assertTrue(report["decode_passed"])
                self.assertEqual(report["samples_checked"], 5)
                self.assertEqual(self.verify(dest)["kind"], "rebuilt_movie")
                self.assertFalse(report["original_timing_verified"])
                def frames(path):
                    return subprocess.check_output(["ffmpeg", "-v", "error", "-i", str(path),
                                                    "-map", "0:v", "-f", "rawvideo", "-"], timeout=45)
                self.assertEqual(frames(original), frames(dest))
                self.video_cli(*args, success=False)
                self.assertEqual(fixtures.digest(dest), report["sha256_hash"])

    def test_moov_refuses_mixed_and_truncated(self):
        for i, bad in enumerate((fixtures.atom(b"moof", b"") + fixtures.atom(b"mdat", b"x"),
                                 fixtures.atom(b"mdat", b"abc")[:-1], fixtures.atom(b"mdat", b"broken"))):
            path = self.root/f"{i}.broken"
            path.write_bytes(bad)
            dest = self.root/"failed.mp4"
            self.video_cli("rebuild", path, "--fps", 5, "--codec", "avc", "--output", dest, success=False)
            self.assertFalse(dest.exists())

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("mkfs.ext4"), "Need Linux e2fsprogs")
    def test_ext4_real_and_damaged(self):
        tree = self.root/"source"
        (tree/"sub").mkdir(parents=True)
        (tree/"sub/file").write_bytes(b"PAYLOAD")
        (tree/"empty").touch()
        sparse = tree/"sparse"
        with sparse.open("xb") as f:
            f.write(b"data")
            f.seek(4*4096)
            f.write(b"end")
        for block in (1024, 2048, 4096):
            with self.subTest(block=block):
                disk = self.root/f"ext-{block}.img"
                with disk.open("xb") as f:
                    f.truncate(32 << 20)
                subprocess.run(["mkfs.ext4", "-q", "-F", "-b", str(block), "-d", str(tree), str(disk)],
                               check=True, timeout=60)
                data = disk.read_bytes()
                self.image(data)
                report = self.client.call_tool("diagnose_recovery", {"session_id": self.sid})
                self.assertEqual(report["volumes"][0]["classification"], "EXT4")
                out = f"tree-{block}"
                result = self.export("TSK_TREE_EXTRACT", {"partition_start_lba": 0}, out)
                self.assertEqual(result["files_extracted"], 3)
                self.assertGreater(result["logical_zero_bytes"], 0)
                for fn in ("sub/file", "empty", "sparse"):
                    self.assertEqual((self.root/out/fn).read_bytes(), (tree/fn).read_bytes())
                    self.verify(self.root/out/fn)
                if block == 4096:
                    self.image(bytes(4096)+data, 4096)
                    self.export("TSK_TREE_EXTRACT", {"partition_start_lba": 1}, "4kn")
                    self.assertEqual((self.root/"4kn/sub/file").read_bytes(), b"PAYLOAD")
                    mapping = self.root/"metadata.map"
                    mapping.write_text(f"0 5120 +\n5120 1 -\n5121 {len(data)-1025} +\n")
                    self.export("TSK_TREE_EXTRACT", {"partition_start_lba": 1, "acquisition_map": str(mapping)},
                                "unknown", "unresolved")
                if block == 1024:
                    desc = 2048
                    table = struct.unpack_from("<I", data, desc+8)[0]*block
                    bitmap = struct.unpack_from("<I", data, desc)[0]*block
                    for at, error in ((1024+104, "superblock"), (desc+12, "group"),
                                      (table+256+100, "inode"), (bitmap+1, "bitmap")):
                        bad = bytearray(data)
                        bad[at] ^= 1
                        self.image(bad)
                        self.export("TSK_TREE_EXTRACT", {"partition_start_lba": 0}, "bad-"+error, error)


if __name__ == "__main__":
    unittest.main(verbosity=2)
