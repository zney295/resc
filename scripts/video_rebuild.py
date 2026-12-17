#!/usr/bin/env python3
"""Bounded fragment ordering and video-only moov reconstruction on regular files."""
import argparse
from fractions import Fraction
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import recovery

MAX_BYTES = 256 << 20
START = b"\x00\x00\x00\x01"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def regular(path, limit):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit,
            f"Expected a regular file, limit {limit} bytes")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit and len(data) == path.stat().st_size, "Input size changed")
    return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, report):
    with path.open("x", encoding="utf-8") as out:
        json.dump(report, out, ensure_ascii=False, indent=2)
        out.flush()
        os.fsync(out.fileno())


def order(args):
    source = recovery.source_path(args)
    before = recovery.sha256(source)
    plan = json.loads(regular(args.plan, 65536))
    require(not plan.get("source_sha256") or plan["source_sha256"] == before, "Wrong source image")
    ranges = plan["ranges"]
    require(isinstance(ranges, list) and 2 <= len(ranges) <= 7, "Specify 2 to 7 fragments")
    previous = 0
    total = 0
    for r in sorted(ranges, key=lambda r: r["source_byte_offset"]):
        at, n = r["source_byte_offset"], r["length_bytes"]
        require(set(r) == {"source_byte_offset", "length_bytes"} and type(at) is int and type(n) is int
                and at >= previous and n > 0 and at+n <= source.stat().st_size,
                "Overlapping, empty or invalid fragments")
        previous = at+n
        total += n
    attempts = math.factorial(len(ranges))
    require(total <= MAX_BYTES and attempts*total <= 2 << 30, "Permutation byte budget exceeded")
    if args.expected_sha256:
        require(len(args.expected_sha256) == 64 and len(bytes.fromhex(args.expected_sha256)) == 32,
                "Expected SHA-256 hex")
    else:
        require(attempts <= 720, "Without a known hash, at most six fragments are accepted")
    with source.open("rb") as f:
        chunks = []
        for r in ranges:
            f.seek(r["source_byte_offset"])
            payload = f.read(r["length_bytes"])
            require(len(payload) == r["length_bytes"], "Short fragment")
            chunks.append(payload)
    matches = []
    decodes = 0
    client = None
    try:
        if not args.expected_sha256:
            client = recovery.Client(args.binary)
            sid = client.call("open_recovery_session", {
                "target_path": str(source), "sector_size": args.sector_size})["session_id"]
        with tempfile.TemporaryDirectory(prefix="resc-order-") as folder:
            for indexes in itertools.permutations(range(len(ranges))):
                ordered = [ranges[i] for i in indexes]
                if args.expected_sha256:
                    h = hashlib.sha256()
                    for i in indexes:
                        h.update(chunks[i])
                    if h.hexdigest() != args.expected_sha256.lower():
                        continue
                else:
                    info = client.call("analyze_video_candidate", {"session_id": sid, "ranges": ordered})
                    if not info["report"].get("sample_extents_verified"):
                        continue
                    decodes += 1
                    require(decodes <= 24, "Too many plausible orders, supply an expected SHA-256")
                    trial = Path(folder)/f"{decodes}.mp4"
                    with trial.open("xb") as f:
                        for i in indexes:
                            f.write(chunks[i])
                    verdict = recovery.verify_media(trial, decode=True, seconds=30)
                    trial.unlink()
                    if not verdict.get("decode_passed") or verdict.get("decode_errors"):
                        continue
                matches.append(ordered)
                require(len(matches) < 2, "Ambiguous fragment order, no plan published")
    finally:
        if client:
            client.close()
    require(matches, "No verified order, no plan published")
    require(recovery.sha256(source) == before, "Source changed during search")
    payload_hash = hashlib.sha256()
    for part in matches[0]:
        payload_hash.update(chunks[ranges.index(part)])
    result = {"source_sha256": before, "ranges": matches[0], "permutations_checked": attempts,
              "ordered_sha256": payload_hash.hexdigest(),
              "evidence": "EXPECTED_SHA256" if args.expected_sha256 else "SAMPLE_TABLES_AND_DECODE",
              "expected_sha256": args.expected_sha256, "decode_attempts": decodes,
              "content_verified": bool(args.expected_sha256)}
    write_json(args.output, result)
    return result


def mdat(data):
    pos = 0
    result = None
    while pos < len(data):
        require(len(data)-pos >= 8, "Short box header")
        length = int.from_bytes(data[pos:pos+4], "big")
        kind = data[pos+4:pos+8]
        head = 8
        if length == 1:
            head = 16
            length = int.from_bytes(data[pos+8:pos+16], "big")
        elif length == 0:
            length = len(data)-pos
        require(head <= length <= len(data)-pos, "Truncated or invalid box")
        require(kind in (b"ftyp", b"wide", b"free", b"skip", b"mdat"), "Expected a movie without moov or moof")
        if kind == b"mdat":
            require(result is None, "Only one video-only mdat is supported")
            result = (pos+head, data[pos+head:pos+length])
        pos += length
    require(result and result[1], "No media payload")
    return result


def parameter_sets(reference):
    # Only take configuration records, never substitute another file's sample tables.
    at = reference.find(b"avcC")
    require(at >= 4 and reference.find(b"avcC", at+4) == -1, "Need one AVC configuration record")
    size = int.from_bytes(reference[at-4:at], "big")
    require(15 <= size <= 65536 and at-4+size <= len(reference), "Invalid avcC size")
    config = reference[at+4:at-4+size]
    require(config[0] == 1 and config[4] & 3 == 3, "Need four-byte AVC lengths")
    parts = bytearray()
    pos = 5
    for kind, mask in ((7, 31), (8, 255)):
        require(pos < len(config) and config[pos] & mask, "Missing SPS or PPS")
        n = config[pos] & mask
        pos += 1
        for _ in range(n):
            count = int.from_bytes(config[pos:pos+2], "big")
            pos += 2
            require(count and pos+count <= len(config) and config[pos] & 31 == kind, "Invalid parameter set")
            parts.extend(START + config[pos:pos+count])
            pos += count
    return parts


def annex_b(data, reference):
    raw = parameter_sets(reference) if reference else bytearray()
    pos = 0
    kinds = set()
    count = 0
    while pos < len(data):
        size = int.from_bytes(data[pos:pos+4], "big")
        pos += 4
        count += 1
        require(count <= 1_048_576 and size and pos+size <= len(data), "Invalid AVC NAL length")
        kind = data[pos] & 31
        require(data[pos] < 128 and kind in (1, 5, 6, 7, 8, 9, 12), "Mixed or unsupported AVC payload")
        kinds.add(kind)
        raw.extend(START)
        raw.extend(data[pos:pos+size])
        pos += size
    require(5 in kinds and (reference or {7, 8} <= kinds), "Need an IDR and matching SPS/PPS")
    return raw


def rebuild(args):
    data = regular(args.source, MAX_BYTES)
    offset, video = mdat(data)
    rate = Fraction(args.fps)
    require(0 < rate <= 240 and rate.denominator <= 100000, "Invalid frame rate")
    reference = regular(args.reference, MAX_BYTES) if args.reference else None
    sidecar = args.source.with_name(args.source.name+".manifest.json")
    if sidecar.exists():
        evidence = json.loads(regular(sidecar, 16 << 20))
        require(evidence["sha256_hash"] == digest(data) and not evidence.get("unreadable_bad_sectors_in_range")
                and not evidence.get("acquisition", {}).get("unresolved_bytes"), "Changed or incomplete source")
    if args.codec == "avc":
        stream = annex_b(video, reference)
        fmt = "h264"
    else:
        require(not reference and video.startswith(b"\xff\xd8") and video.endswith(b"\xff\xd9")
                and video.count(b"\xff\xd8") == video.count(b"\xff\xd9")
                and video.count(b"\xff\xd9\xff\xd8") == video.count(b"\xff\xd8")-1,
                "Need consecutive JPEG frames without other tracks")
        stream, fmt = video, "mjpeg"
    target = args.output
    manifest = target.with_name(target.name+".manifest.json")
    require(target.suffix.lower() in (".mp4", ".mov") and not os.path.lexists(target)
            and not os.path.lexists(manifest), "Choose an unused .mp4 or .mov path")
    # Exclusive same-directory links keep staging files private until validation passes.
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".resc-remux-") as scratch:
        raw = Path(scratch)/"stream.bin"
        movie = raw.with_suffix(target.suffix.lower())
        with raw.open("xb") as out:
            out.write(stream)
        subprocess.run(["ffmpeg", "-nostdin", "-n", "-v", "error", "-xerror", "-protocol_whitelist", "file",
                        "-f", fmt, "-r", str(rate), "-i", str(raw), "-map", "0:v:0", "-c:v", "copy",
                        "-movflags", "+faststart", str(movie)], check=True, timeout=120, stdin=subprocess.DEVNULL)
        verdict = recovery.verify_media(movie, decode=True)
        require(verdict.get("decode_passed") and not verdict.get("decode_errors"), "Rebuilt video failed decode")
        # Analyze an exact byte range in a disposable sector-aligned copy.
        aligned = Path(scratch)/"check.img"
        size = movie.stat().st_size
        with movie.open("rb") as src, aligned.open("xb") as out:
            shutil.copyfileobj(src, out)
            out.write(bytes(-size % 512))
        client = recovery.Client(args.binary)
        try:
            sid = client.call("open_recovery_session", {"target_path": str(aligned)})["session_id"]
            info = client.call("analyze_video_candidate", {"session_id": sid, "ranges": [
                {"source_byte_offset": 0, "length_bytes": size}]})["report"]
        finally:
            client.close()
        require(info["sample_extents_verified"] and info["sample_tracks_checked"] == 1, "Invalid rebuilt sample tables")
        if args.codec == "mjpeg":
            require(info["samples_checked"] == video.count(b"\xff\xd8"), "Frame count mismatch")
        require(recovery.sha256(args.source) == digest(data), "Input changed")
        result = {"kind": "rebuilt_movie", "version": 1, "source_sha256": digest(data),
                  "source_size_bytes": len(data), "mdat_payload_offset": offset,
                  "mdat_payload_bytes": len(video), "reference_sha256": digest(reference) if reference else None,
                  "size_bytes": size, "sha256_hash": recovery.sha256(movie), "codec": args.codec,
                  "fps_supplied": str(rate), "video_only": True, "original_timing_verified": False,
                  "sample_extents_verified": True, "samples_checked": info["samples_checked"],
                  "decode_passed": True, "content_verified": False}
        staged = Path(scratch)/"manifest.json"
        write_json(staged, result)
        os.link(staged, manifest)
        os.link(movie, target)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=os.environ.get("RESC_MCP_BIN") or recovery.DEFAULT_BINARY)
    sub = parser.add_subparsers(dest="command", required=True)
    search = sub.add_parser("order", help="Publish a plan only for a unique order")
    search.add_argument("source", type=Path)
    search.set_defaults(choose=None)
    search.add_argument("--plan", type=Path, required=True)
    search.add_argument("--output", type=Path, required=True)
    search.add_argument("--expected-sha256")
    search.add_argument("--sector-size", type=int, choices=[512, 4096], default=512)
    build = sub.add_parser("rebuild", help="Regenerate moov from an isolated video-only mdat")
    build.add_argument("source", type=Path)
    build.add_argument("--codec", choices=["avc", "mjpeg"], required=True)
    build.add_argument("--fps", required=True)
    build.add_argument("--reference", type=Path)
    build.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(order(args) if args.command == "order" else rebuild(args), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, ArithmeticError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
