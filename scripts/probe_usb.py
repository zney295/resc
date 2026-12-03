"""Compare bounded USB reads on Windows, prompting for UAC only for this probe."""
import argparse
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys


MAX_BYTES = 4 * 1024 * 1024


def powershell():
    directory = ctypes.create_unicode_buffer(32768)
    if not ctypes.windll.kernel32.GetSystemDirectoryW(directory, len(directory)):
        raise ctypes.WinError()
    return str(Path(directory.value) / "WindowsPowerShell/v1.0/powershell.exe")


def run_ps(command, **kwargs):
    encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
    return subprocess.run(
        [powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True, text=True, **kwargs,
    )


def identity(letter, serial):
    # The drive letter is an argparse choice. Compare serial in Python.
    result = run_ps(f"""
        $ErrorActionPreference = 'Stop'
        $p = Get-Partition -DriveLetter {letter}
        $d = Get-Disk -Number $p.DiskNumber
        [pscustomobject]@{{
            number = $d.Number
            bus = [string]$d.BusType
            serial = ([string]$d.SerialNumber).Trim()
            size = $d.Size
            sector = $d.LogicalSectorSize
            boot = $d.IsBoot
            system = $d.IsSystem
            volume_offset = $p.Offset
            volume_size = $p.Size
        }} | ConvertTo-Json -Compress
    """, timeout=30)
    if result.returncode:
        raise OSError(result.stderr.strip() or "Unable to resolve USB identity")
    disk = json.loads(result.stdout)
    if (disk["bus"] != "USB" or disk["serial"] != serial or disk["number"] == 0
            or disk["boot"] is not False or disk["system"] is not False):
        raise ValueError("Drive does not match the requested non-system USB serial")
    return disk


def read_offset(args, disk):
    sector = disk["sector"]
    physical_offset = disk["volume_offset"] + args.offset
    if (sector not in (512, 4096) or physical_offset % sector
            or args.offset % sector or args.length % sector
            or args.offset + args.length > disk["volume_size"]
            or physical_offset + args.length > disk["size"]):
        raise ValueError("Read must be aligned and within the confirmed USB volume")
    return physical_offset


def probe(args, expected_disk):
    # The worker runs with -I so the local package directory must be explicit.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from disk_header_inspector import AlignedDiskReader

    disk = identity(args.drive, args.serial)
    if disk != expected_disk:
        raise ValueError("USB identity or geometry changed before reading")
    physical_offset = read_offset(args, disk)
    sector = disk["sector"]
    paths = (
        ("physical", rf"\\.\PhysicalDrive{disk['number']}", physical_offset, disk["size"]),
        ("volume", rf"\\.\{args.drive}:", args.offset, disk["volume_size"]),
    )
    readings = {}
    for name, path, offset, size in paths:
        samples = []
        readings[name] = samples
        try:
            with AlignedDiskReader(path, sector) as reader:
                if reader.size_bytes != size or reader.sector_size != sector:
                    raise ValueError("Reader geometry disagrees with Windows inventory")
                for _ in range(2):
                    data = reader.read_at(offset, args.length)
                    samples.append({
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "non_fill_bytes": len(data) - data.count(0) - data.count(255),
                    })
        except (OSError, ValueError) as error:
            samples.append({"error": str(error)})
    if identity(args.drive, args.serial) != disk:
        raise ValueError("USB identity or geometry changed during the probe")
    hashes = [[sample.get("sha256") for sample in samples] for samples in readings.values()]
    complete = all(len(pair) == 2 and all(pair) for pair in hashes)
    return {
        "status": "OK" if complete else "PARTIAL",
        "device": disk, "length": args.length,
        "physical_byte_offset": physical_offset, "volume_byte_offset": args.offset,
        "reads": readings,
        "same_reader_stable": {name: pair[0] == pair[1] if len(pair) == 2 and all(pair) else None
                               for name, pair in zip(readings, hashes)},
        "all_hashes_match": len({value for pair in hashes for value in pair}) == 1 if complete else None,
    }


def elevated_probe(args, disk):
    def quote(value):
        return "'" + value.replace("'", "''") + "'"

    # The elevated account can have a different temp directory and ACLs.
    # Pass only the short JSON result over a one-use loopback connection.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        key = secrets.token_hex(32)
        command_line = subprocess.list2cmdline([
            "-I", "-B", str(Path(__file__).resolve()),
            "--drive", args.drive, "--serial", args.serial,
            "--offset", str(args.offset), "--length", str(args.length),
            "--worker-port", str(listener.getsockname()[1]), "--report-key", key,
            "--expected-disk", json.dumps(disk),
        ])
        result = run_ps(f"""
            $ErrorActionPreference = 'Stop'
            try {{
                $child = Start-Process -FilePath {quote(sys.executable)} -ArgumentList {quote(command_line)} `
                    -Verb RunAs -WindowStyle Hidden -Wait -PassThru
                exit $child.ExitCode
            }} catch {{
                Write-Error $_
                exit 1
            }}
        """)
        listener.settimeout(3)
        try:
            client, _ = listener.accept()
        except TimeoutError as error:
            raise OSError(result.stderr.strip() or "Elevated probe did not return a report") from error
        with client, client.makefile("rb") as stream:
            client.settimeout(3)
            if not secrets.compare_digest(stream.readline(66).rstrip(b"\n"), key.encode("ascii")):
                raise OSError("Invalid elevated probe response")
            return json.loads(stream.readline(8192))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--drive", required=True, type=lambda s: s.rstrip(":").upper(),
                        choices=list("ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
    parser.add_argument("--serial", required=True)
    parser.add_argument("--offset", type=int, default=0, help="Volume-relative byte offset")
    parser.add_argument("--length", type=int, default=4096, help="Aligned byte count (max 4 MiB)")
    parser.add_argument("--worker-port", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--report-key", help=argparse.SUPPRESS)
    parser.add_argument("--expected-disk", help=argparse.SUPPRESS)
    args = parser.parse_args()
    admin = os.name == "nt" and bool(ctypes.windll.shell32.IsUserAnAdmin())
    try:
        if os.name != "nt":
            raise ValueError("USB UAC probe requires Windows")
        if not args.serial.strip() or args.offset < 0 or not 0 < args.length <= MAX_BYTES:
            raise ValueError("Specify a serial and a valid read range of at most 4 MiB")
        if args.worker_port:
            if not admin or not args.expected_disk or not args.report_key:
                raise ValueError("Worker requires UAC approval and the preflight device identity")
            result = probe(args, json.loads(args.expected_disk))
        else:
            disk = identity(args.drive, args.serial)
            read_offset(args, disk)
            result = probe(args, disk) if admin else elevated_probe(args, disk)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result = {"status": "ERROR", "error": str(error)}
    if args.worker_port and admin and args.report_key:
        with socket.create_connection(("127.0.0.1", args.worker_port), timeout=3) as client:
            client.sendall((args.report_key + "\n" + json.dumps(result) + "\n").encode("utf-8"))
    else:
        print(json.dumps(result, indent=2))
    return 0 if result["status"] == "OK" else 1


if __name__ == "__main__":
    sys.exit(main())
