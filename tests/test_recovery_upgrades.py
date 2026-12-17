"""Real MCP release and CLI against synthetic, disposable disk images only."""
import hashlib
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
from create_sample_images import create_mbr_partition_table, create_ntfs_vbr
from synthetic_filesystems import file_record, resident_attribute
from test_e2e_recovery import McpClient, digest
from test_evidence_audit import audit, exfat_set

ROOT = Path(__file__).resolve().parents[1]


def checksum(data, bits=32, omit=()):
    value = 0
    for i, b in enumerate(data):
        if i not in omit:
            value = (((value >> 1) | (value << (bits-1))) + b) & ((1 << bits)-1)
    return value


def exfat(sector, defect="", dual=False, contiguous=False):
    start, size, heap = 32, 128, 32
    image = bytearray((start+size)*sector)
    image[:512] = create_mbr_partition_table(start, size)
    boot = bytearray(12*sector)
    boot[:11] = b"\xeb\x76\x90EXFAT   "
    struct.pack_into("<QQIIIIIIHH", boot, 64, start, size, 24, 1, heap, size-heap, 2, 123, 256, int(dual))
    boot[108:111] = bytes((9 if sector == 512 else 12, 0, 1+dual))
    boot[510:512] = b"\x55\xaa"
    for i in range(2, 10):
        boot[i*sector-4:i*sector] = b"\0\0\x55\xaa"
    def put_boot(at, data):
        data[11*sector:] = struct.pack("<I", checksum(data[:11*sector], omit=(106,107,112))) * (sector//4)
        image[at*sector:(at+12)*sector] = data
    put_boot(start, boot)
    if defect == "conflict":
        boot[100] ^= 1
    put_boot(start+12, boot)
    if defect in ("primary", "both"):
        image[start*sector+100] ^= 1
    if defect == "missing":
        image[start*sector:(start+12)*sector] = bytes(12*sector)
    if defect == "both":
        image[(start+12)*sector+100] ^= 1
    fat = (start+24+dual)*sector
    for c in (2, 3, 4, 7, 8, 10):
        struct.pack_into("<I", image, fat+c*4, 0xffffffff)
    struct.pack_into("<I", image, fat+20, {"loop":5, "short":0xffffffff, "bad":0xfffffff7}.get(defect, 8))
    def addr(cluster):
        return (start+heap+cluster-2)*sector
    def write(cluster, data):
        image[addr(cluster):addr(cluster)+len(data)] = data
    # Valid compact up-case table, ASCII mapping plus identity runs.
    upper = struct.pack("<30H", 65535, 97, *range(65,91), 65535, 65536-123)
    write(4, upper)
    bitset = bytearray(12)
    for c in [2,3,4,5,6,7,8,9,10]:
        bitset[(c-2)//8] |= 1 << ((c-2)%8)
    if defect == "free":
        bitset[0] &= ~(1 << 6)
    write(3, bitset)
    def system(kind, cluster, length, index=0):
        entry = bytearray(32)
        entry[0:2] = bytes([kind, index])
        struct.pack_into("<IQ", entry, 20, cluster, length)
        if kind == 0x82:
            struct.pack_into("<I", entry, 4, checksum(upper) ^ (defect=="upcase"))
        return entry
    def entry(name, first, size, valid=None, directory=False, chained=False):
        data = exfat_set(name, directory=directory, cluster=first, size=size,
                         valid=size if valid is None else valid, flags=1 if chained or not size else 3)
        struct.pack_into("<H", data, 36, checksum(name.upper().encode("utf-16le"),16) ^ (defect=="name"))
        struct.pack_into("<H", data, 2, checksum(data,16,(2,3)) ^ (defect=="entry"))
        return data
    root = system(0x81, 3, len(bitset), int(dual)) + system(0x82, 4, len(upper))
    if dual:
        root += system(0x81, 10, len(bitset))
    root += entry("split.bin",5,sector+19,chained=not contiguous)
    root += entry("docs",7,sector,directory=True)
    root += entry("empty",0,0)
    root += b"\0"*32
    write(2,root)
    write(7,entry("tail.bin", 5 if defect=="cross" else 9, 88, 11))
    write(5,b"A"*sector)
    write(6,b"C"*19)
    write(8,b"B"*19)
    write(9,b"12345678901"+b"PRIVATE"*11)
    return image


def run_attribute(pairs, clusters, size, kind=0x80):
    data = bytearray((64+len(pairs)+7) & ~7)
    struct.pack_into("<IIB", data, 0, kind, len(data), 1)
    struct.pack_into("<QQHHIQQQ", data, 16, 0, clusters-1, 64, 0, 0, clusters*4096, size, size)
    data[64:64+len(pairs)] = pairs
    return data


def ntfs(defect=""):
    image = bytearray(64 * 4096)
    image[:512] = create_ntfs_vbr(len(image)//512,4,2)
    # Two MFT runs, with the deleted entries in the second run.
    def record(number, attrs, deleted=False):
        data = file_record(attrs, number)
        if deleted:
            struct.pack_into("<H", data, 22, 0)
        if number == 21 or (defect=="torn" and number==0):
            data[510] ^= 1
        at = (4 if number<16 else 12)*4096 + (number%16)*1024
        image[at:at+1024] = data
    used = (0xffff | (1<<19)).to_bytes(8,"little")
    record(0,[run_attribute(bytes([0x11,4,4,0x11,2,8,0]),6,24576),resident_attribute(0xb0,used)])
    record(6,[run_attribute(bytes([0x11,1,10,0]),1,8)])
    allocated = sum(1<<i for i in (0,2,4,5,6,7,10,12,13,28))
    if defect == "bitmap":
        allocated &= ~(1 << 4)
    image[10*4096:10*4096+8] = allocated.to_bytes(8,"little")
    def deleted(n, attr, live=False):
        name = "lost.bin"
        value = bytes(64)+bytes([len(name),1])+name.encode("utf-16le")
        record(n,[resident_attribute(0x30,value),attr],not live)
    payload = bytes(range(256))*2
    deleted(16,resident_attribute(0x80,payload))
    # Negative LCN delta from cluster 30 to cluster 20.
    attr = run_attribute(bytes([0x11,1,30,0x11,1,246,0]),2,4101)
    flags = {"compressed": 1, "encrypted": 0x4000, "sparse": 0x8000}
    if defect in flags:
        struct.pack_into("<H", attr, 12, flags[defect])
    elif defect == "uninitialized":
        struct.pack_into("<Q", attr, 56, 4096)
    elif defect == "overlap":
        attr[69] = 0
    deleted(17,attr)
    image[30*4096:31*4096] = b"X"*4096
    image[20*4096:20*4096+5] = b"TAIL!"
    deleted(18,run_attribute(bytes([0x11,1,28,0]),1,32))
    deleted(19,resident_attribute(0x80,b"stale"))
    deleted(20,resident_attribute(0x80,b"live"),True)
    deleted(21,resident_attribute(0x80,b"torn"))
    deleted(22,run_attribute(bytes([0x11,1,100,0]),1,32))
    deleted(23,run_attribute(bytes([1,1,0]),1,32))
    return image, payload


def atom(kind, data):
    return struct.pack(">I4s",len(data)+8,kind)+data


def words(*values):
    return struct.pack(">"+"I"*len(values),*values)


def track(sizes=(3,4,3), offsets=(8,15), mapping=(1,2,1,2,1,1), compact=0, fixed=0,
          time_count=3, wide=False, sync=(1,3), duplicate=False, offsets_only=False):
    table = atom(b"co64" if wide else b"stco", words(0,len(offsets)) +
                 b"".join(struct.pack(">Q" if wide else ">I",x) for x in offsets))
    if not offsets_only:
        table += atom(b"stsc",words(0,len(mapping)//3,*mapping))
        if compact:
            payload = bytes([sizes[0]*16+sizes[1],sizes[2]*16]) if compact==4 else b"".join(
                x.to_bytes(compact//8,"big") for x in sizes)
            table += atom(b"stz2",words(0,compact,len(sizes))+payload)
        else:
            table += atom(b"stsz",words(0,fixed,len(sizes))+ (b"" if fixed else words(*sizes)))
        table += atom(b"stts",words(0,1,time_count,1))+atom(b"stss",words(0,len(sync),*sync))
        if duplicate:
            table += atom(b"stsz",words(0,1,3))
    for kind in (b"stbl",b"minf",b"mdia",b"trak"):
        table=atom(kind,table)
    return table


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="resc-four-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        env = patch.dict(os.environ, {"RESC_SESSION_ROOT":str(self.root/"sessions"),"PYTHONUTF8":"1"})
        env.start()
        self.addCleanup(env.stop)
        self.client = McpClient()
        self.addCleanup(self.client.close)
        self.idx = 0

    def image(self, data, sector=512):
        self.idx += 1
        self.source = self.root/f"disk-{self.idx}.img"
        self.source.write_bytes(data)
        self.addCleanup(self.assert_source, self.source, hashlib.sha256(data).hexdigest())
        self.sid = self.client.call_tool("open_recovery_session",{
            "target_path":str(self.source), "sector_size":sector})["session_id"]

    def assert_source(self, source, original):
        self.assertEqual(digest(source),original)

    def cli(self, *args, code=0):
        result = subprocess.run([sys.executable, str(ROOT/"scripts/recovery.py"), *map(str,args)],
                                timeout=60, capture_output=True, encoding="utf-8")
        self.assertEqual(result.returncode,code,result.stderr+result.stdout[:500])
        return json.loads(result.stdout) if result.stdout else {}

    def export(self, mode, params, output="out", error=None):
        args = {"session_id":self.sid,"mode":mode,"params":params,"output_dir":str(self.root/output)}
        if error:
            self.client.error("extract_recovered_data",args,error)
            self.assertFalse(list((self.root/output).rglob("*")))
            return None
        return self.client.call_tool("extract_recovered_data",args)

    def manifest(self, path):
        report = json.loads(path.with_name(path.name+".manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(audit.verify_artifact(report,path)["status"],"AUDITED")
        image = self.source.read_bytes()
        expected = b"".join(image[r["source_byte_offset"]:r["source_byte_offset"]+r["length_bytes"]]
                            for r in report["source_lba_ranges"])
        expected += bytes(report.get("logical_zero_tail",{}).get("length_bytes",0))
        self.assertEqual(path.read_bytes(),expected)
        return report

    def test_exfat_tree(self):
        for sector, dual, defect in ((512,False,""),(4096,True,""),(512,False,"primary"),(4096,False,"missing")):
            with self.subTest(sector=sector,dual=dual,defect=defect):
                self.image(exfat(sector,defect,dual),sector)
                output=self.root/str(self.idx)
                result=self.cli("extract-tree",self.source,"--sector-size",sector,
                                "--partition-start-lba",32,"--output-dir",output)
                self.assertEqual(result["files_extracted"],3)
                self.assertEqual(result["backup_boot"],bool(defect))
                self.assertEqual(result["logical_zero_bytes"],77)
                self.assertEqual((output/"split.bin").read_bytes(),b"A"*sector+b"B"*19)
                self.assertEqual(len(self.manifest(output/"split.bin")["source_lba_ranges"]),2)
                self.assertEqual((output/"docs/tail.bin").read_bytes(),b"12345678901"+bytes(77))
                self.manifest(output/"docs/tail.bin")
                self.manifest(output/"empty")
                self.assertEqual((output/"empty").stat().st_size,0)
                diagnosis=self.client.call_tool("diagnose_recovery",{"session_id":self.sid})
                self.assertIn("exFAT",[v["classification"] for v in diagnosis["volumes"]])
                part=self.client.call_tool("analyze_partition_recovery",{"session_id":self.sid,"partition_start_lba":32})
                self.assertEqual(part["volumes"][0]["exfat_boot_source"],"backup" if defect else "primary")
                self.client.error("extract_recovered_data",{"session_id":self.sid,"mode":"TSK_TREE_EXTRACT",
                    "params":{"partition_start_lba":32},"output_dir":str(output)})
                self.manifest(output/"split.bin")

    def test_exfat_no_fat_chain_ignores_stale_fat(self):
        self.image(exfat(512, contiguous=True))
        self.export("TSK_TREE_EXTRACT", {"partition_start_lba": 32})
        path = self.root / "out" / "split.bin"
        # FAT[5] still points to 8. NoFatChain must use 5,6.
        self.assertEqual(path.read_bytes(), b"A"*512 + b"C"*19)
        report = self.manifest(path)
        self.assertTrue(report["filesystem_evidence"]["no_fat_chain"])
        self.assertEqual(len(report["source_lba_ranges"]), 1)

    def test_exfat_damaged(self):
        for defect,error in (("both","checksum"),("conflict","Conflicting"),("loop","cycle"),
                             ("short","Short"),("bad","out-of-heap"),("cross","cross-link"),
                             ("free","bitmap"),("name","name hash"),("upcase","up-case"),("entry","entry set")):
            with self.subTest(defect=defect):
                self.image(exfat(512,defect))
                self.export("TSK_TREE_EXTRACT",{"partition_start_lba":32},defect,error)
        self.image(exfat(512,"primary",True))
        self.export("TSK_TREE_EXTRACT",{"partition_start_lba":32},"ambiguous","active FAT")

    def test_ntfs_deleted(self):
        data, resident = ntfs()
        self.image(data)
        scan = self.cli("scan",self.source,"--kind","NTFS_DELETED_SCAN","--partition-start-lba",0,
                        "--max-records",2)["scans"][0]
        self.assertEqual(scan["result"]["next_record"],18)
        self.assertEqual(scan["result"]["extractable_candidates"],2)
        result = self.cli("recover-ntfs",self.source,"--partition-start-lba",0,"--record-number",16,
                          "--sequence-number",1,"--output-dir",self.root/"out")
        path=Path(result["output_path"])
        self.assertEqual(path.read_bytes(),resident)
        self.assertGreaterEqual(len(self.manifest(path)["source_lba_ranges"]),3)
        result=self.export("NTFS_DELETED_EXTRACT",{"partition_start_lba":0,"record_number":17,"sequence_number":1})
        path=Path(result["output_path"])
        self.assertEqual(path.read_bytes(),b"X"*4096+b"TAIL!")
        self.assertEqual(len(self.manifest(path)["source_lba_ranges"]),2)
        job=self.client.job(self.sid,"NTFS_DELETED_SCAN",{"partition_start_lba":0,"start_record":18})
        summary=self.client.wait(job)
        self.assertEqual(summary["invalid_or_unsupported"],1)
        self.assertEqual(summary["in_use_or_directory"],1)
        self.assertEqual(summary["hits_count"],4)
        self.assertEqual(summary["extractable_candidates"],0)
        cursor=0
        states={}
        while True:
            page=self.client.call_tool("read_scan_hits",{"session_id":self.sid,"job_id":job,"cursor":cursor,"limit":1})
            hit,=page["hits"]
            states[hit["record_number"]]=hit["allocation_state"]
            if not page["has_more"]:
                break
            cursor=page["next_cursor"]
        self.assertEqual(states,{18:"CLUSTER_IN_USE",19:"MFT_BITMAP_IN_USE",
                                 22:"UNSUPPORTED_OR_INVALID_DATA",23:"UNSUPPORTED_OR_INVALID_DATA"})

    def test_ntfs_refusals(self):
        self.image(ntfs()[0])
        for number,seq,reason in [(16,2,"sequence mismatch"),(18,1,"CLUSTER_IN_USE"),(19,1,"MFT_BITMAP_IN_USE"),
                                  (20,1,"Not a deleted"),(21,1,"Torn"),(22,1,"INVALID_DATA"),(23,1,"INVALID_DATA")]:
            with self.subTest(number=number):
                self.export("NTFS_DELETED_EXTRACT",{"partition_start_lba":0,"record_number":number,
                            "sequence_number":seq},str(number),reason)
        self.client.error("start_async_disk_job",{"session_id":self.sid,"job_type":"NTFS_DELETED_SCAN",
            "params":{"partition_start_lba":0,"max_records":65537}},"max_records")
        for defect in ("torn","bitmap"):
            self.image(ntfs(defect)[0])
            job=self.client.job(self.sid,"NTFS_DELETED_SCAN",{"partition_start_lba":0})
            with self.assertRaisesRegex(RuntimeError,"Torn|contradicts"):
                self.client.wait(job)

    def test_ntfs_unsupported_streams(self):
        for defect in ("compressed", "encrypted", "sparse", "uninitialized", "overlap"):
            with self.subTest(defect=defect):
                self.image(ntfs(defect)[0])
                job = self.client.job(self.sid, "NTFS_DELETED_SCAN", {
                    "partition_start_lba": 0, "start_record": 17, "max_records": 1})
                self.assertEqual(self.client.wait(job)["extractable_candidates"], 0)
                self.export("NTFS_DELETED_EXTRACT", {
                    "partition_start_lba": 0, "record_number": 17, "sequence_number": 1
                }, defect, "UNSUPPORTED_OR_INVALID_DATA")

    def test_ntfs_allocation_rechecked_on_export(self):
        self.image(ntfs()[0])
        job=self.client.job(self.sid,"NTFS_DELETED_SCAN",{"partition_start_lba":0,"start_record":17,"max_records":1})
        self.assertEqual(self.client.wait(job)["extractable_candidates"],1)
        # Mark cluster 20 in use on the overlay between discovery and export.
        self.client.call_tool("virtual_patch_and_verify",{"session_id":self.sid,"partition_start_lba":0,
            "patches":[{"lba":80,"offset":2,"hex_data":"10"}]})
        self.export("NTFS_DELETED_EXTRACT",{"partition_start_lba":0,"record_number":17,
                    "sequence_number":1},"reused","CLUSTER_IN_USE")

    def test_acquisition_ranges(self):
        self.image(bytes(range(256))*8)
        mapping=self.root/"rescue.map"
        mapping.write_text("# bytes\n0x0 ? 1\n0 4 +\n4 6 ?\n10 10 *\n20 1000 +\n1020 7 /\n1027 3 -\n1030 1018 +\n")
        ranges=[{"source_byte_offset":1024,"length_bytes":12},{"source_byte_offset":8,"length_bytes":7}]
        plan=self.root/"plan.json"
        plan.write_text(json.dumps({"ranges":ranges}))
        result=self.cli("recover",self.source,"--plan",plan,"--acquisition-map",mapping,
                        "--output-dir",self.root/"out",code=2)
        self.assertEqual(result["status"],"partial")
        self.assertEqual(result["acquisition"]["unresolved_output_bytes"],13)
        self.assertEqual(result["total_bytes_recovered"],6)
        output=Path(result["output_path"])
        coverage=self.manifest(output)["acquisition"]
        self.assertEqual([(r["output_byte_offset"],r["length_bytes"],r["map_status"]) for r in coverage["unresolved_ranges"]],
                         [(0,3,"/"),(3,3,"-"),(12,2,"?"),(14,5,"*")])
        sealed=self.root/"sealed.json"
        sealed.write_text(json.dumps({"schema":1,"status":"PARTIAL","source":{"sector_size":512},
            "files":{name:{"size":f.stat().st_size,"sha256":digest(f)}
                     for name,f in [("image.img",self.source),("rescue.map",mapping)]}}))
        ok=self.cli("recover",self.source,"--offset",50,"--length",126,"--output-dir",self.root/"ok",
                    "--acquisition-manifest",sealed)
        self.assertTrue(ok["acquisition"]["image_and_map_hashes_verified"])
        self.assertEqual(ok["acquisition"]["affected_files"],0)
        self.assertEqual(self.manifest(Path(ok["output_path"]))["acquisition"]["status"],"MAPPED_READ")
        mapping.write_text("0 2048 +\n")
        self.cli("recover",self.source,"--length",1,"--acquisition-manifest",sealed,
                 "--output-dir",self.root/"fail",code=1)
        self.assertFalse((self.root/"fail").exists())

    def test_native_clone_map_roundtrip(self):
        self.image(bytes(range(256))*320)
        cloned = self.cli("clone", self.source, "--destination", self.root/"copy.img")
        self.assertEqual(cloned["status"], "cloned")
        copy = Path(cloned["image"])
        self.assertEqual(digest(copy), digest(self.source))
        result = self.cli("recover", copy, "--offset", 65532, "--length", 20,
                          "--acquisition-map", cloned["mapfile"], "--output-dir", self.root/"export")
        self.assertEqual(result["total_bytes_recovered"], 20)
        self.assertFalse(result["acquisition"]["image_and_map_hashes_verified"])
        report = self.manifest(Path(result["output_path"]))
        self.assertEqual(report["acquisition"]["status"], "MAPPED_READ")
        self.assertEqual(report["acquisition"]["map_sha256"], digest(Path(cloned["mapfile"])))
        self.assertEqual(digest(copy), digest(self.source))

    def test_acquisition_4kn_reordered_and_tampered_manifest(self):
        self.image(b"A"*4096 + b"B"*4096, 4096)
        mapping = self.root / "rescue.map"
        mapping.write_text("0 4093 +\n4093 7 -\n4100 4092 +\n")
        result = self.export("CARVE_BY_LBA_RANGES", {
            "acquisition_map": str(mapping),
            "ranges": [{"start_lba": 1, "count": 1}, {"start_lba": 0, "count": 1}]
        })
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["total_bytes_recovered"], 8185)
        path = Path(result["output_path"])
        report = self.manifest(path)
        gaps = report["acquisition"]["unresolved_ranges"]
        self.assertEqual([(g["output_byte_offset"], g["length_bytes"]) for g in gaps],
                         [(0, 4), (8189, 3)])
        gaps[0]["source_byte_offset"] += 1
        with self.assertRaisesRegex(ValueError, "outside source extent"):
            audit.verify_artifact(report, path)

    def test_acquisition_rejects_bad_inputs(self):
        self.image(bytes(1024))
        mapping=self.root/"bad.map"
        params={"acquisition_map":str(mapping),"ranges":[{"start_lba":0,"count":1}]}
        for i,(bad,error) in enumerate([("1 1023 +","gap"),("0 512 +\n511 513 -","overlap"),("0 512 +","cover"),
                                        ("0 1024 x","Unknown"),("0 1025 +","bounds"),("0 0 -","bounds")]):
            with self.subTest(bad=bad):
                mapping.write_text(bad)
                self.export("CARVE_BY_LBA_RANGES",params,str(i),error)
        mapping.write_text("0 1024 +")
        self.export("CARVE_BY_LBA_RANGES",dict(params,acquisition_map_sha256="0"*64),"hash","mismatch")

    def test_map_on_exfat_and_deleted_record(self):
        self.image(exfat(512))
        mapping=self.root/"partial.map"
        def gaps(at, length):
            mapping.write_text(f"0 {at} +\n{at} {length} -\n{at+length} {self.source.stat().st_size-at-length} +\n")
        gaps(70*512+16,8)
        result=self.export("TSK_TREE_EXTRACT",{"partition_start_lba":32,"acquisition_map":str(mapping)})
        self.assertEqual(result["acquisition"]["affected_files"],1)
        self.assertEqual(result["acquisition"]["unresolved_output_bytes"],3)
        self.assertEqual(self.manifest(self.root/"out/split.bin")["acquisition"]["unresolved_ranges"][0]["output_byte_offset"],528)
        self.assertEqual(self.manifest(self.root/"out/docs/tail.bin")["acquisition"]["unresolved_bytes"],0)
        gaps(65*512,1)
        self.export("TSK_TREE_EXTRACT",{"partition_start_lba":32,"acquisition_map":str(mapping)},
                    "exfat-unknown","unresolved filesystem metadata")
        self.image(ntfs()[0])
        gaps(20*4096+3,10)
        result=self.export("NTFS_DELETED_EXTRACT",{"partition_start_lba":0,"record_number":17,
                           "sequence_number":1,"acquisition_map":str(mapping)},"deleted")
        self.assertEqual(result["status"],"partial")
        self.assertEqual(self.manifest(Path(result["output_path"]))["acquisition"]["unresolved_bytes"],2)
        gaps(10*4096+2,1)
        self.export("NTFS_DELETED_EXTRACT",{"partition_start_lba":0,"record_number":17,"sequence_number":1,
                    "acquisition_map":str(mapping)},"ntfs-unknown","unresolved filesystem metadata")

    def video(self, tracks, media=None):
        payload=(media or atom(b"mdat",b"0123456789"))+atom(b"moov",tracks)
        # A sample and a table both span fragment boundaries.
        image=bytearray(4096)
        plan=[]
        for at,part in [(len(image)-31,payload[:10]),(7,payload[10:-6]),(len(image)-100,payload[-6:])]:
            image[at:at+len(part)]=part
            plan.append({"source_byte_offset":at,"length_bytes":len(part)})
        self.image(image)
        result=self.client.call_tool("analyze_video_candidate",{"session_id":self.sid,"ranges":plan})
        return result["report"],plan,payload

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"),"FFmpeg tools required")
    def test_two_track_mp4_mov_decode(self):
        for suffix in ("mp4","mov"):
            with self.subTest(suffix=suffix):
                video=self.root/("original."+suffix)
                subprocess.run(["ffmpeg","-nostdin","-v","error","-f","lavfi","-i","testsrc2=size=80x64:rate=5",
                    "-f","lavfi","-i","sine=frequency=440:sample_rate=44100","-t","1","-c:v","mpeg4","-c:a","aac",
                    "-movflags","+faststart",str(video)],check=True,timeout=45)
                data=video.read_bytes()
                at=data.index(b"mdat")+11
                image=bytearray(((len(data)+4096)//512+1)*512)
                ranges=[]
                for pos, part in ((len(image)-at-1,data[:at]),(23,data[at:])):
                    image[pos:pos+len(part)]=part
                    ranges.append({"source_byte_offset":pos,"length_bytes":len(part)})
                self.image(image)
                plan=self.root/(suffix+".json")
                plan.write_text(json.dumps({"ranges":ranges}))
                args=["--plan",plan,"--require-video-samples"]
                report=self.cli("analyze-video",self.source,*args)["report"]
                self.assertEqual(report["sample_tracks_checked"],2)
                self.assertTrue(report["sample_extents_verified"])
                self.assertFalse(report["decode_verified"])
                result=self.cli("recover",self.source,*args,"--filename","recovered."+suffix,"--output-dir",self.root/suffix)
                path=Path(result["output_path"])
                self.assertEqual(digest(path),digest(video))
                self.assertTrue(self.cli("verify-media",path,"--decode")["decode_passed"])

    def test_video_valid(self):
        for compact in (0,4,8,16):
            with self.subTest(compact=compact):
                report,ranges,payload=self.video(track(compact=compact,wide=bool(compact)))
                self.assertTrue(report["sample_extents_verified"],report)
                self.assertEqual(report["samples_checked"],3)
                result=self.export("CARVE_BY_BYTE_RANGES",{"ranges":ranges,"require_video_samples":True},str(compact))
                path=Path(result["output_path"])
                self.assertEqual(path.read_bytes(),payload)
                self.manifest(path)
        media=atom(b"mdat",b"0123456789")+atom(b"mdat",b"abcdef")
        report,_,_=self.video(track()+track(offsets=(26,30),fixed=2),media)
        self.assertTrue(report["sample_extents_verified"],report)
        self.assertEqual(report["sample_tracks_checked"],2)
        self.assertEqual(report["samples_checked"],6)

    def test_video_unsupported_fragment_and_table_limits(self):
        # Fragmented ISO BMFF (moof) is distinct from a normal movie split on disk.
        report, ranges, _ = self.video(track(), atom(b"mdat", b"0123456789") + atom(b"moof", b""))
        self.assertEqual(report["classification"], "FRAGMENTED_MP4_REQUIRES_DEMUXER")
        self.assertFalse(report["sample_extents_verified"])
        self.export("CARVE_BY_BYTE_RANGES", {"ranges": ranges, "require_video_samples": True},
                    "fragmented", "coverage unverified")
        bad_width = track(compact=8).replace(b"stz2"+words(0,8), b"stz2"+words(0,12))
        too_many = track(fixed=1).replace(b"stsz"+words(0,1,3), b"stsz"+words(0,1,1_048_577))
        for table in (bad_width, too_many):
            report, _, _ = self.video(table)
            self.assertEqual(report["classification"], "INVALID_OR_BUDGET_EXCEEDED")
            self.assertFalse(report["sample_extents_verified"])

    def test_video_damaged(self):
        cases=[
            (track(sizes=(3,4,4)), "SAMPLE_EXTENT_OUTSIDE_MDAT"),
            (track(offsets=(8,14)), "INCONSISTENT_SAMPLE_TABLES"),
            (track(time_count=4), "INCONSISTENT_SAMPLE_TABLES"),
            (track(sync=(1,4)), "INCONSISTENT_SAMPLE_TABLES"),
            (track(mapping=(2,1,1)), "INVALID_OR_BUDGET_EXCEEDED"),
            (track(mapping=(1,4,1)), "INCONSISTENT_SAMPLE_TABLES"),
            (track(duplicate=True), "INVALID_OR_BUDGET_EXCEEDED"),
            (track()+track(offsets_only=True), "INSUFFICIENT_SAMPLE_TABLES"),
            (track(offsets=(8,18)), "CHUNK_OFFSETS_OUTSIDE_MDAT"),
        ]
        for i,(tables, expected) in enumerate(cases):
            with self.subTest(reason=expected,index=i):
                report,ranges,_=self.video(tables)
                self.assertEqual(report["classification"],expected,report)
                self.assertFalse(report["sample_extents_verified"])
                self.export("CARVE_BY_BYTE_RANGES",{"ranges":ranges,"require_video_samples":True},str(i),"coverage unverified")
                if i==0:
                    self.assertEqual(report["first_sample_outside_mdat"],[1,2,3])
        report,ranges,_=self.video(track(offsets_only=True))
        self.assertFalse(report["sample_extents_verified"])
        plan=self.root/"video.json"
        plan.write_text(json.dumps({"ranges":ranges}))
        self.cli("analyze-video",self.source,"--plan",plan,"--require-video-samples",code=2)
        self.cli("recover",self.source,"--plan",plan,"--require-video-samples","--output-dir",self.root/"refused",code=1)
        self.assertFalse((self.root/"refused").exists())


if __name__=="__main__":
    unittest.main(verbosity=2)
