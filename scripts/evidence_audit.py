#!/usr/bin/env python3
"""Read-only audits of disk images and recovery artifacts.

Streaming SHA-256, 00/FF counts, bounded sector maps and byte-exact comparisons.
Manifest verification checks extracted files and metadata-scan hit spools.
An image hash confirms the read image view, not the USB's original contents.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_CHUNK = 16 * 1024 * 1024
MAX_RUNS = 128


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class Image:
    def __init__(self, path, *, buffering=0):
        raw = os.fspath(path)
        extended_local_file = os.name == 'nt' and re.match(r'^\\\\\?\\[A-Za-z]:\\', raw)
        if raw.startswith("\\\\.\\") or (raw.startswith("\\\\?\\") and not extended_local_file):
            raise ValueError("Raw/volume device paths are not accepted; acquire an image first")
        self.path = Path(raw).absolute()
        before = self.path.lstat()
        if not stat.S_ISREG(before.st_mode) or getattr(before, 'st_file_attributes', 0) & 0x400:
            raise ValueError("Expected a regular image, not a device, symlink or reparse point")
        descriptor = os.open(self.path, os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0))
        self.stream = os.fdopen(descriptor, 'rb', buffering=buffering)
        self.before = self.stream.fileno()
        info = os.fstat(self.before)
        self.snapshot = identity(info)
        self.path_snapshot = identity(before)
        # Windows can report different ctime values for a path and an open handle.
        fields = 4 if os.name == 'nt' else len(self.snapshot)
        if not stat.S_ISREG(info.st_mode) or self.path_snapshot[:fields] != self.snapshot[:fields]:
            self.stream.close()
            raise ValueError("Image identity changed while opening")
        self.size = info.st_size

    def unchanged(self):
        try:
            return (self.snapshot == identity(os.fstat(self.before))
                    and self.path_snapshot == identity(self.path.lstat()))
        except OSError:
            return False

    def close(self):
        self.stream.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Runs:
    """Exact total run count, bounded examples; omitted runs are explicit."""
    def __init__(self, limit):
        if not 1 <= limit <= MAX_RUNS:
            raise ValueError(f"run-limit must be 1..{MAX_RUNS}")
        self.limit, self.total, self.last_end, self.examples = limit, 0, None, []

    def add(self, start, length):
        if start == self.last_end:
            if self.total <= self.limit:
                self.examples[-1]['length'] += length
        else:
            self.total += 1
            if self.total <= self.limit:
                self.examples.append({'start': start, 'length': length})
        self.last_end = start + length

    def report(self, unit):
        return {'unit': unit, 'runs_total': self.total, 'examples': self.examples,
                'omitted_runs': self.total - len(self.examples), 'truncated': self.total > self.limit}


def window(size, offset, length, max_bytes):
    if offset < 0 or offset > size or (length is not None and length <= 0):
        raise ValueError("Invalid offset/length")
    requested = size - offset if length is None else length
    if offset + requested > size:
        raise ValueError("Requested window exceeds image capacity")
    if max_bytes is not None and max_bytes <= 0:
        raise ValueError("max-bytes must be positive")
    return requested, min(requested, max_bytes) if max_bytes is not None else requested


def validate_chunk(chunk_size, sector_size=1):
    if not sector_size <= chunk_size <= MAX_CHUNK or chunk_size % sector_size:
        raise ValueError("chunk-size must be a sector multiple, at least one sector, at most 16 MiB")


def audit(path, sector_size=512, chunk_size=1024 * 1024, offset=0,
          length=None, max_bytes=None, run_limit=64, expected_sha256=None):
    if sector_size not in (512, 4096) or offset % sector_size:
        raise ValueError("Use 512/4096-byte sectors and a sector-aligned offset")
    validate_chunk(chunk_size, sector_size)
    runs = Runs(run_limit)
    if expected_sha256 is not None and not re.fullmatch(r'[0-9a-fA-F]{64}', expected_sha256):
        raise ValueError("Expected SHA-256 must be 64 hex digits")
    with Image(path) as image:
        requested, budget = window(image.size, offset, length, max_bytes)
        image.stream.seek(offset)
        sha = hashlib.sha256()
        read = zero = ff = 0
        sectors = {'all_zero': 0, 'all_ff': 0, 'mixed_00_ff_only': 0, 'contains_other_bytes': 0}
        partial_sector = 0
        error = None
        while read < budget:
            count = min(chunk_size, budget - read)
            try:
                block = image.stream.read(count)
            except OSError as failure:
                error = str(failure)
                break
            sha.update(block)
            zero += block.count(0)
            ff += block.count(255)
            for at in range(0, len(block), sector_size):
                sector = block[at:at + sector_size]
                zeros, ones = sector.count(0), sector.count(255)
                has_other = zeros + ones < len(sector)
                if has_other:
                    runs.add((offset + read + at) // sector_size, 1)
                if len(sector) != sector_size:
                    partial_sector = len(sector)
                else:
                    key = ('contains_other_bytes' if has_other else 'all_zero' if zeros == len(sector)
                           else 'all_ff' if ones == len(sector) else 'mixed_00_ff_only')
                    sectors[key] += 1
            read += len(block)
            if len(block) != count:
                error = 'Unexpected EOF before recorded image capacity'
                break
        stable = image.unchanged()
        complete = read == requested and stable and error is None
        full = complete and offset == 0 and requested == image.size
        status = ('SOURCE_CHANGED' if not stable else 'READ_ERROR' if error else
                  'EMPTY_IMAGE' if image.size == 0 else 'COMPLETED' if complete else 'PARTIAL')
        digest = sha.hexdigest()
        return {'schema_version': 1, 'operation': 'audit', 'status': status,
                'source': str(image.path), 'image_size_bytes': image.size,
                'source_metadata_unchanged': stable, 'sector_size': sector_size,
                'geometry_aligned': image.size % sector_size == 0,
                'coverage': {'offset_bytes': offset, 'requested_bytes': requested,
                             'read_bytes': read, 'whole_image_read': full},
                'sha256': digest if full and image.size > 0 else None,
                'read_range_sha256': digest,
                'expected_sha256': expected_sha256,
                'expected_sha256_matches': digest.lower() == expected_sha256.lower()
                    if expected_sha256 and full and image.size > 0 else None,
                'byte_counts': {'00': zero, 'ff': ff, 'other': read - zero - ff},
                'fill_fraction_of_read_bytes': (zero + ff) / read if read else None,
                'complete_sector_counts': sectors, 'partial_sector_bytes': partial_sector,
                'non_fill_sector_runs': runs.report('source LBA containing observed non-00/FF bytes'),
                'read_error': error,
                'limitations': ['Image bytes only; not a physical-device reader or persistence test',
                    '00/FF does not establish TRIM, overwrite, empty media or NAND/controller failure',
                    'Unresolved acquisition-map regions remain unknown, including zero-filled ones',
                    'No original file payload, format validity or recoverability is established']}


def compare(left_path, right_path, chunk_size=1024 * 1024, offset=0,
            length=None, max_bytes=None, run_limit=64):
    validate_chunk(chunk_size)
    runs = Runs(run_limit)
    with Image(left_path) as left, Image(right_path) as right:
        requested, budget = window(min(left.size, right.size), offset, length, max_bytes)
        left.stream.seek(offset)
        right.stream.seek(offset)
        read = different = 0
        left_hash, right_hash = hashlib.sha256(), hashlib.sha256()
        error = None
        while read < budget:
            count = min(chunk_size, budget - read)
            try:
                a, b = left.stream.read(count), right.stream.read(count)
            except OSError as failure:
                error = str(failure)
                break
            if len(a) != count or len(b) != count:
                error = 'Unexpected EOF before recorded image capacity'
                break
            left_hash.update(a)
            right_hash.update(b)
            if a != b:
                for position, (one, two) in enumerate(zip(a, b)):
                    if one != two:
                        different += 1
                        runs.add(offset + read + position, 1)
            read += count
        stable = left.unchanged() and right.unchanged()
        complete = read == requested and stable and error is None
        same_window = different == 0 if complete else None
        whole = complete and offset == 0 and requested == left.size == right.size
        files_equal = same_window if whole else False if left.size != right.size else None
        return {'schema_version': 1, 'operation': 'compare',
                'status': 'SOURCE_CHANGED' if not stable else 'READ_ERROR' if error else
                          'COMPLETED' if complete else 'PARTIAL',
                'left': str(left.path), 'right': str(right.path),
                'left_size_bytes': left.size, 'right_size_bytes': right.size,
                'length_difference_bytes': abs(left.size - right.size),
                'source_metadata_unchanged': stable,
                'coverage': {'offset_bytes': offset, 'requested_bytes': requested,
                             'compared_bytes': read, 'both_whole_images_read': whole},
                'compared_range_equal': same_window, 'whole_images_equal': files_equal,
                'differing_bytes_in_compared_range': different,
                'left_read_range_sha256': left_hash.hexdigest(),
                'right_read_range_sha256': right_hash.hexdigest(),
                'differing_byte_runs': runs.report('absolute source byte'), 'read_error': error,
                'limitations': ['Compares stored images; no direct physical re-read or cache bypass',
                    'Agreement does not identify the correct reader or prove persistence after reconnect',
                    'A sampled window is not a whole-image comparison']}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value):
    return type(value) is int and value >= 0


def sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def verify_scan_image(manifest, path):
    """Hash only the declared scan window. The supplied file must match the overlay view."""
    sector = manifest["sector_size"]
    offset = manifest["start_lba"] * sector
    length = manifest["sectors_scanned"] * sector
    with Image(path) as image:
        window(image.size, offset, length, None)
        image.stream.seek(offset)
        digest = hashlib.sha256()
        remaining = length
        while remaining:
            count = min(remaining, 1024 * 1024)
            block = image.stream.read(count)
            require(len(block) == count, "Short read in scan image")
            digest.update(block)
            remaining -= count
        require(image.unchanged(), "Scan image changed during verification")
        require(digest.hexdigest() == manifest["scanned_overlay_sha256"],
                "Scan image range SHA-256 differs from scanned overlay")
        return {"offset_bytes": offset, "length_bytes": length,
                "whole_image_read": offset == 0 and length == image.size,
                "verified_sha256": digest.hexdigest()}


def verify_artifact(manifest, artifact, *, scan_image=None):
    with Image(artifact, buffering=1024 * 1024) as source:
        result = verify_open_artifact(manifest, source)
        if scan_image is not None:
            require(result["kind"] == "metadata_scan", "--scan-image requires a metadata scan manifest")
            result["scan_image"] = verify_scan_image(manifest, scan_image)
        require(source.unchanged(), "Evidence artifact changed during verification")
        return result


def verify_open_artifact(manifest, source):
    derived = "derived_ranges" in manifest
    require(manifest.get("version") == (2 if derived else 1), "Unsupported evidence version")
    if manifest.get("kind") == "rebuilt_movie":
        at, length = manifest["mdat_payload_offset"], manifest["mdat_payload_bytes"]
        require(not derived and integer(at) and integer(length) and length > 0
                and integer(manifest["source_size_bytes"]) and at+length <= manifest["source_size_bytes"]
                and sha256(manifest["source_sha256"]) and manifest["size_bytes"] == source.size
                and (manifest["reference_sha256"] is None or sha256(manifest["reference_sha256"]))
                and manifest["content_verified"] is False and manifest["original_timing_verified"] is False,
                "Invalid rebuilt movie evidence")
        digest = hashlib.file_digest(source.stream, "sha256").hexdigest()
        require(digest == manifest["sha256_hash"], "Rebuilt movie SHA-256 differs")
        return {"status": "AUDITED", "kind": "rebuilt_movie", "verified_sha256": digest,
                "content_verified": False, "original_timing_verified": False}
    sector = manifest["sector_size"]
    require(integer(sector) and sector in (512, 4096), "Invalid sector size")
    if manifest.get("kind") == "metadata_scan":
        require(not derived, "Unexpected transformed metadata")
        start, end = manifest["start_lba"], manifest["end_lba"]
        require(integer(start) and integer(end) and start < end and integer(manifest["sectors_scanned"])
                and manifest["sectors_scanned"] == end - start, "Invalid scan coverage")
        require(sha256(manifest["scanned_overlay_sha256"]), "Invalid overlay digest")
        count = 0
        counts = Counter()
        digest = hashlib.sha256()
        while line := source.stream.readline(1538):
            require(len(line) <= 1537 and line.endswith(b"\n"), "Invalid hit row")
            digest.update(line)
            row = json.loads(line)
            offset = row["byte_offset"]
            require(row["hit_index"] == count and integer(offset)
                    and row["lba"] == offset // sector and start <= row["lba"] < end,
                    "Hit lies outside coverage or order")
            counts[row["kind"]] += 1
            count += 1
        require(count == manifest["hits_count"] and dict(counts) == manifest["counts_by_type"],
                "Hit counts differ")
        require(digest.hexdigest() == manifest["hits_sha256"], "Hit spool SHA-256 differs")
        return {"status": "AUDITED", "kind": "metadata_scan", "hits_count": count, "scan_image": None,
                "evidence_id": manifest["evidence_id"], "verified_sha256": digest.hexdigest()}
    size = manifest["size_bytes"]
    require(integer(size) and sha256(manifest["sha256_hash"]), "Invalid extraction size or digest")
    cursor = 0
    if derived:
        require(not manifest["source_lba_ranges"] and "logical_zero_tail" not in manifest
                and size == source.size and isinstance(manifest["derived_ranges"], list),
                "Mixed or invalid derived provenance")
        for part in manifest["derived_ranges"]:
            kind, count = part["kind"], part["length_bytes"]
            require(kind in ("ZERO", "COPY", "LZNT1", "EFS_AES256") and integer(count)
                    and 0 < count <= size - cursor and part["output_byte_offset"] == cursor,
                    "Invalid transformed range")
            total = 0
            for r in part["inputs"]:
                start, length = r["source_byte_offset"], r["length_bytes"]
                require(integer(start) and integer(length) and length > 0 and r["output_byte_offset"] == total
                        and r["start_lba"] == start // sector
                        and r["end_lba_exclusive"] == (start + length + sector - 1) // sector,
                        "Invalid transformed input")
                total += length
            require((kind == "ZERO" and not total) or (kind == "COPY" and total >= count)
                    or (kind == "LZNT1" and 0 < total <= 65536 and count <= 65536)
                    or (kind == "EFS_AES256" and total == (count + 511) // 512 * 512),
                    "Invalid transformed length")
            if kind == "ZERO":
                source.stream.seek(cursor)
                remaining = count
                while remaining:
                    data = source.stream.read(min(1024 * 1024, remaining))
                    require(data and not any(data), "Nonzero byte in sparse range")
                    remaining -= len(data)
            cursor += count
        source.stream.seek(0)
    for extent in manifest["source_lba_ranges"]:
        start, length = extent["source_byte_offset"], extent["length_bytes"]
        require(integer(start) and integer(length) and length > 0
                and extent["output_byte_offset"] == cursor
                and extent["start_lba"] == start // sector
                and extent["end_lba_exclusive"] == (start + length + sector - 1) // sector,
                "Invalid provenance extent")
        cursor += length
    if "logical_zero_tail" in manifest:
        tail = manifest["logical_zero_tail"]
        evidence = manifest["filesystem_evidence"]
        require(evidence["filesystem"] == "exFAT" and evidence["valid_data_length"] == cursor
                and tail["output_byte_offset"] == cursor and integer(tail["length_bytes"])
                and 0 < tail["length_bytes"] == size - cursor and size == source.size,
                "Invalid exFAT logical zero tail")
        source.stream.seek(cursor)
        while cursor < size:
            data = source.stream.read(min(1024 * 1024, size - cursor))
            require(data and data.count(0) == len(data), "Nonzero bytes beyond exFAT ValidDataLength")
            cursor += len(data)
        source.stream.seek(0)
    require(cursor == size == source.size, "Extraction size or provenance coverage differs")
    coverage = manifest.get("acquisition")
    if coverage is not None:
        require(sha256(coverage["map_sha256"]), "Invalid acquisition map hash")
        ranges = iter(manifest["source_lba_ranges"])
        extent = next(ranges, None)
        unresolved = last = 0
        for gap in coverage["unresolved_ranges"]:
            at, count = gap["output_byte_offset"], gap["length_bytes"]
            require(integer(at) and integer(count) and count and at >= last
                    and gap["map_status"] in ("?", "*", "/", "-"), "Invalid map intersection")
            while extent and at >= extent["output_byte_offset"] + extent["length_bytes"]:
                extent = next(ranges, None)
            require(extent and at + count <= extent["output_byte_offset"] + extent["length_bytes"]
                    and gap["source_byte_offset"] == extent["source_byte_offset"] + at - extent["output_byte_offset"],
                    "Map intersection outside source extent")
            unresolved += count
            last = at + count
        require(unresolved == coverage["unresolved_bytes"] and
                coverage["status"] == ("PARTIAL" if unresolved else "MAPPED_READ"), "Invalid map summary")
    digest = hashlib.file_digest(source.stream, "sha256").hexdigest()
    require(digest == manifest["sha256_hash"], "Extraction SHA-256 differs")
    return {"status": "AUDITED", "kind": "extraction", "size_bytes": size, "verified_sha256": digest,
            "reported_unresolved_bytes": coverage["unresolved_bytes"] if coverage else None}


def exit_code(report):
    if report['status'] in ('READ_ERROR', 'SOURCE_CHANGED'):
        return 1
    if (report['status'] != 'COMPLETED' or report.get('expected_sha256_matches') is False
            or (report.get('expected_sha256') and report.get('expected_sha256_matches') is not True)):
        return 2
    if report.get('operation') == 'compare' and (
            report['compared_range_equal'] is False or report['whole_images_equal'] is False):
        return 2
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for command in ('audit', 'compare'):
        p = commands.add_parser(command)
        if command == 'audit':
            p.add_argument('path')
            p.add_argument('--sector-size', type=int, choices=(512, 4096), default=512)
            p.add_argument('--expected-sha256')
        else:
            p.add_argument('left_path')
            p.add_argument('right_path')
        p.add_argument('--offset', type=int, default=0)
        p.add_argument('--length', type=int)
        p.add_argument('--max-bytes', type=int)
        p.add_argument('--chunk-size', type=int, default=1024 * 1024)
        p.add_argument('--run-limit', type=int, default=64)
        p.add_argument('--report', required=True, help='New JSON file; never overwritten')
    verifier = commands.add_parser('verify-artifact', help='Verify an extraction, rebuilt movie or metadata scan manifest')
    verifier.add_argument('manifest', type=Path)
    verifier.add_argument('artifact', type=Path, help='Extracted file or metadata hit spool')
    verifier.add_argument('--scan-image', type=Path, help='Also compare the scanned overlay SHA-256 with this image over the recorded LBA range')
    args = vars(parser.parse_args(argv))
    command = args.pop('command')
    if command == 'verify-artifact':
        with Image(args['manifest']) as manifest_file:
            require(manifest_file.size <= 64 * 1024**2, 'Expected a bounded manifest file')
            encoded = manifest_file.stream.read(64 * 1024**2 + 1)
            require(len(encoded) == manifest_file.size and manifest_file.unchanged(),
                    'Manifest changed during verification')
        try:
            print(json.dumps(verify_artifact(json.loads(encoded), args['artifact'], scan_image=args['scan_image'])))
        except (AttributeError, KeyError, TypeError) as error:
            raise ValueError(f'Invalid evidence manifest or hit row: {error}') from error
        return 0
    destination = Path(args.pop('report'))
    # Refuse an existing destination before a costly image read. Exclusive create
    # below also covers a link/path race, without ever truncating source evidence.
    if os.path.lexists(destination):
        raise ValueError('Report already exists; choose a new path')
    report = audit(**args) if command == 'audit' else compare(**args)
    with destination.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print(json.dumps({'operation': command, 'status': report['status'],
        'report': str(destination.resolve()), 'coverage': report['coverage'],
        'whole_images_equal': report.get('whole_images_equal'),
        'expected_sha256_matches': report.get('expected_sha256_matches')}, ensure_ascii=False))
    return exit_code(report)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        print(f'ERROR: {error}', file=sys.stderr)
        sys.exit(1)
