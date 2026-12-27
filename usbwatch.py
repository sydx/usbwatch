#!/usr/bin/env python3
"""USBWatch: USB transfer monitoring, capture/replay and opt-in HID feature reads."""
from __future__ import annotations

import argparse
import contextlib
import csv
import dataclasses
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import threading
from typing import BinaryIO, Iterator

VERSION = "0.1.8"
MAX_RECORD = 16 * 1024 * 1024
LINKS = {189: "USB_LINUX", 220: "USB_LINUX_MMAPPED", 249: "USBPCAP"}
TYPES = {0: "ISO", 1: "INTERRUPT", 2: "CONTROL", 3: "BULK"}
MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000000),
    b"\xa1\xb2\xc3\xd4": (">", 1000000),
    b"\x4d\x3c\xb2\xa1": ("<", 1000000000),
    b"\xa1\xb2\x3c\x4d": (">", 1000000000),
}

class MonitorError(Exception):
    pass

class IncompleteCapture(MonitorError):
    pass

@dataclasses.dataclass(frozen=True)
class Device:
    target: str | None
    name: str
    vid_pid: str = ""
    details: str = ""

def read_text(path: Path) -> str:
    try:
        return path.read_text(errors="replace").strip()
    except OSError:
        return ""

def linux_devices(root: Path = Path("/sys/bus/usb/devices")) -> list[Device]:
    if not root.is_dir():
        raise MonitorError("USB sysfs is unavailable (e.g. inside a container).")
    out = []
    for p in root.iterdir():
        try:
            bus, address = int(read_text(p / "busnum")), int(read_text(p / "devnum"))
        except ValueError:
            continue
        vid, pid = read_text(p / "idVendor"), read_text(p / "idProduct")
        if not (vid and pid):
            continue
        name = " ".join(filter(None, (read_text(p / "manufacturer"),
                                     read_text(p / "product")))) or "USB device"
        speed = read_text(p / "speed")
        details = f"port={p.name}" + (f" speed={speed} Mb/s" if speed else "")
        out.append(Device(f"{bus}:{address}", name, f"{vid}:{pid}", details))
    return sorted(out, key=lambda x: tuple(map(int, x.target.split(":"))))

def capture_exe(kind: str, explicit: str | None = None) -> str:
    env = "USBWATCH_USBPCAP" if kind == "usbpcap" else "USBWATCH_DUMPCAP"
    default = "USBPcapCMD.exe" if kind == "usbpcap" else "dumpcap"
    requested = explicit or os.environ.get(env)
    candidates = [requested] if requested else [shutil.which(default)]
    if not requested and kind == "usbpcap":
        for folder in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
            if folder:
                candidates += [str(Path(folder) / "USBPcap" / default),
                               str(Path(folder) / "Wireshark" / "extcap" / default)]
    for value in candidates:
        if value:
            found = shutil.which(value)
            if found:
                return str(Path(found).resolve())
            if Path(value).is_file():
                return str(Path(value).resolve())
    hint = ("Install USBPcap (for example with Wireshark) and its driver."
            if kind == "usbpcap" else "Install Wireshark's command-line dumpcap utility.")
    raise MonitorError(f"Cannot find {default}. {hint} Set {env} to its executable path.")

def run_text(argv: list[str]) -> str:
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=20, check=False)
    if result.returncode:
        raise MonitorError(f"{Path(argv[0]).name} returned {result.returncode}: "
                           + result.stderr.decode(errors="replace").strip())
    return result.stdout.decode(errors="replace")

def extcap_fields(line: str) -> dict[str, str]:
    return dict(re.findall(r"\{([^={}]+)=([^{}]*)\}", line))

def windows_interfaces(exe: str) -> dict[int, str]:
    hubs = {}
    for line in run_text([exe, "--extcap-interfaces"]).splitlines():
        if line.startswith("interface "):
            fields = extcap_fields(line)
            source = fields.get("value", "")
            m = re.fullmatch(r"\\\\\.\\USBPcap(\d+)", source, flags=re.I)
            if m:
                hubs[int(m.group(1))] = source
    if not hubs:
        raise MonitorError("No USBPcap interfaces found. Is the filter driver installed and capture access granted?")
    return hubs

def describe_capture_roots(backend: str | None):
    try:
        return list(windows_interfaces(capture_exe("usbpcap", backend)))
    except (MonitorError, OSError, subprocess.SubprocessError, ValueError) as ex:
        if backend:
            print(f"USBPcap backend inventory unavailable: {ex}; trying native aliases.", file=sys.stderr)
        return None

def windows_devices(exe: str) -> list[Device]:
    hubs = windows_interfaces(exe)
    out = []
    for n, source in sorted(hubs.items()):
        items = {}
        children: dict[str, list[str]] = {}
        for line in run_text([exe, "--extcap-interface", source, "--extcap-config"]).splitlines():
            if not line.startswith("value "):
                continue
            f = extcap_fields(line)
            if f.get("arg") != "99":
                continue
            v, display = f.get("value", ""), f.get("display", "")
            if v.isdecimal() and 1 <= int(v) <= 127 and f.get("enabled") == "true":
                items[v] = re.sub(r"^\[\d+\]\s*", "", display)
            elif f.get("parent"):
                children.setdefault(f["parent"], []).append(display)
        for addr, name in sorted(items.items(), key=lambda x: int(x[0])):
            out.append(Device(f"USBPcap{n}:{addr}", name or "USB device",
                              details="; ".join(children.get(addr, []))))
    return out

def windows_pnp_devices() -> list[Device]:
    powershell = shutil.which("powershell.exe") or shutil.which("pwsh")
    if not powershell:
        raise MonitorError("USBPcap unavailable and PowerShell not found.")
    source = ("Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\\*' } | "
              "Select-Object FriendlyName,InstanceId,Class | ConvertTo-Json -Compress")
    raw = run_text([powershell, "-NoProfile", "-NonInteractive", "-Command", source]).strip()
    if not raw:
        return []
    data = json.loads(raw)
    if isinstance(data, dict):
        data = [data]
    out = []
    for item in data:
        iid = item.get("InstanceId") or ""
        m = re.search(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", iid, re.I)
        out.append(Device(None, item.get("FriendlyName") or "USB device",
                          f"{m[1]}:{m[2]}" if m else "", item.get("Class") or ""))
    return out

def mac_devices() -> list[Device]:
    raw = run_text(["/usr/sbin/system_profiler", "SPUSBDataType", "-json"])
    out: list[Device] = []
    def walk(items):
        for item in items:
            if not isinstance(item, dict):
                continue
            vid = item.get("vendor_id", "")
            pid = item.get("product_id", "")
            if vid or pid:
                out.append(Device(None, item.get("_name", "USB device"),
                                  f"{vid}:{pid}", item.get("location_id", "")))
            walk(item.get("_items", []))
    walk(json.loads(raw).get("SPUSBDataType", []))
    return out

def inventory(args) -> int:
    if sys.platform.startswith("linux"):
        devices = linux_devices()
    elif sys.platform == "win32":
        try:
            devices = windows_devices(capture_exe("usbpcap", args.backend))
        except MonitorError as ex:
            print(f"USBPcap inventory unavailable: {ex}\nShowing PnP inventory without capture addresses.", file=sys.stderr)
            devices = windows_pnp_devices()
    elif sys.platform == "darwin":
        devices = mac_devices()
    else:
        raise MonitorError("Device enumeration is supported on Windows, Linux and macOS.")
    if args.json:
        print(json.dumps([dataclasses.asdict(x) for x in devices], ensure_ascii=True, indent=2))
    else:
        print(f"{'TARGET':<19} {'VID:PID':<15} DEVICE")
        for d in devices:
            print(f"{d.target or '-':<19} {d.vid_pid or '-':<15} {d.name}" +
                  (f"  [{d.details}]" if d.details else ""))
        if not devices:
            print("No USB devices found.")
    return 0

@dataclasses.dataclass(frozen=True)
class Packet:
    timestamp_ns: int
    bus: int
    device: int
    endpoint: int
    direction: str
    event: str
    transfer: str
    request_id: int
    status: int
    status_valid: bool
    reported_length: int
    declared_captured: int
    payload: bytes
    setup: bytes
    control_stage: int | None
    truncated: bool

    def stamp(self) -> str:
        sec, ns = divmod(self.timestamp_ns, 1000000000)
        return dt.datetime.fromtimestamp(sec, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ns:09d}Z"

@dataclasses.dataclass(frozen=True)
class Record:
    raw: bytes
    packet: Packet

def read_exact(stream: BinaryIO, n: int, *, eof_ok: bool = False) -> bytes | None:
    data = bytearray()
    while len(data) < n:
        chunk = stream.read(n - len(data))
        if not chunk:
            if eof_ok and not data:
                return None
            raise IncompleteCapture(f"PCAP ended mid-record (wanted {n}, received {len(data)} bytes).")
        data.extend(chunk)
    return bytes(data)

class PcapReader:
    def __init__(self, stream: BinaryIO):
        self.stream = stream
        self.header = read_exact(stream, 24)
        if self.header[:4] == b"\x0a\x0d\x0d\x0a":
            raise MonitorError("PCAPNG is not supported; convert to classic PCAP (editcap -F pcap input.pcapng output.pcap).")
        if self.header[:4] not in MAGICS:
            raise MonitorError("Not a classic PCAP file or capture stream.")
        self.endian, self.resolution = MAGICS[self.header[:4]]
        major, minor, _, _, self.snaplen, network = struct.unpack(self.endian + "HHIIII", self.header[4:])
        self.link = network & 0xffff
        if (major, minor) != (2, 4) or self.link not in LINKS or not self.snaplen:
            raise MonitorError(f"Unsupported PCAP version or link type {self.link}; expected {', '.join(LINKS.values())}.")

    def __iter__(self) -> Iterator[Record]:
        while True:
            prefix = read_exact(self.stream, 16, eof_ok=True)
            if prefix is None:
                return
            sec, frac, captured, original = struct.unpack(self.endian + "IIII", prefix)
            if frac >= self.resolution or captured > min(self.snaplen, MAX_RECORD) or captured > original:
                raise MonitorError("Invalid or oversized PCAP record.")
            payload = read_exact(self.stream, captured)
            timestamp = sec * 1000000000 + frac * (1000000000 // self.resolution)
            packet = decode_packet(self.link, self.endian, timestamp, payload, captured < original)
            yield Record(prefix + payload, packet)

def decode_packet(link: int, endian: str, timestamp: int, data: bytes, cut: bool) -> Packet:
    if link == 249:
        if len(data) < 27:
            raise MonitorError("Truncated USBPcap header.")
        h, rid, status, _, info, bus, dev, ep, typ, declared = struct.unpack_from("<HQIHBHHBBI", data)
        if h < 27 or h > len(data):
            raise MonitorError("Invalid USBPcap pseudoheader length.")
        complete = bool(info & 1)
        stage = data[27] if typ == 2 and h >= 28 else None
        payload = data[h:h + declared]
        setup = payload[:8] if stage == 0 else b""
        # USBPcap may put setup and OUT data in the same record; retain both raw.
        return Packet(timestamp, bus, dev, ep, "OUT" if stage == 0 or not ep & 128 else "IN",
                      "COMPLETE" if complete else "SUBMIT", TYPES.get(typ, f"TYPE{typ}"),
                      rid, status, complete, declared, declared, payload, setup, stage,
                      cut or len(payload) < declared)
    if link not in (189, 220):
        raise MonitorError(f"Unknown link type {link}.")
    h = 64 if link == 220 else 48
    if len(data) < h:
        raise MonitorError("Truncated Linux USB pseudoheader.")
    rid, kind, typ, ep, dev, bus, setupflag, dataflag, _, _, status, length, declared = struct.unpack_from(
        endian + "QBBBBHBBqiiII", data)
    if link == 220 and typ == 0:
        ndesc = struct.unpack_from(endian + "I", data, 60)[0]
        descriptor_bytes = 16 * ndesc
        h += descriptor_bytes
        if h > len(data) or descriptor_bytes > declared:
            # A snapshot can truncate the ISO descriptor table. Preserve the raw PCAP event.
            return Packet(timestamp, bus, dev, ep, "IN" if ep & 128 else "OUT",
                          {83:"SUBMIT", 67:"COMPLETE", 69:"ERROR"}.get(kind, f"EVENT{kind}"),
                          "ISO", rid, status, kind != 83, length, declared, b"", b"", None, True)
        declared -= descriptor_bytes
    setup = data[40:48] if typ == 2 and kind == ord("S") and setupflag == 0 else b""
    payload = data[h:h + declared] if dataflag == 0 else b""
    event = {83: "SUBMIT", 67: "COMPLETE", 69: "ERROR"}.get(kind, f"EVENT{kind}")
    return Packet(timestamp, bus, dev, ep, "IN" if ep & 128 else "OUT", event,
                  TYPES.get(typ, f"TYPE{typ}"), rid, status, kind != 83, length, declared,
                  payload, setup, None, cut or (dataflag == 0 and len(payload) < declared))

def out_json(p: Packet) -> str:
    d = dataclasses.asdict(p)
    d["timestamp"] = p.stamp()
    d["payload"] = p.payload.hex()
    d["setup"] = p.setup.hex()
    d["endpoint_hex"] = f"0x{p.endpoint:02x}"
    return json.dumps(d, separators=(",", ":"))

CSV_FIELDS = (
    "timestamp_utc", "timestamp_ns", "elapsed_ns", "elapsed_seconds",
    "bus", "device", "direction", "endpoint", "transfer", "event",
    "request_id", "status", "reported_length", "declared_captured_length",
    "captured_length", "in_bytes", "out_bytes", "truncated",
    "control_stage", "setup_hex", "payload_hex",
)

def csv_row(p: Packet, first_timestamp_ns: int) -> tuple:
    """Lossless timestamp formatting; lengths count captured payload bytes only."""
    elapsed = p.timestamp_ns - first_timestamp_ns
    secs, ns = divmod(abs(elapsed), 1_000_000_000)
    elapsed_seconds = ("-" if elapsed < 0 else "") + f"{secs}.{ns:09d}"
    size = len(p.payload)
    return (
        p.stamp(), p.timestamp_ns, elapsed, elapsed_seconds,
        p.bus, p.device, p.direction, f"0x{p.endpoint:02x}", p.transfer, p.event,
        f"0x{p.request_id:016x}", p.status if p.status_valid else "",
        p.reported_length, p.declared_captured, size,
        size if p.direction == "IN" else 0,
        size if p.direction == "OUT" else 0,
        int(p.truncated), p.control_stage if p.control_stage is not None else "",
        p.setup.hex(), p.payload.hex(),
    )

def out_text(p: Packet, limit: int) -> str:
    view = p.payload[:limit]
    hexstr = view.hex(" ")
    ascii_view = "".join(chr(b) if 32 <= b < 127 else "." for b in view)
    suffix = f"  … (+{len(p.payload)-len(view)} B)" if len(view) < len(p.payload) else ""
    status = ("-" if not p.status_valid else str(p.status) if p.status < 0 else f"0x{p.status:08x}")
    return (f"{p.stamp()} {p.bus:03d}:{p.device:03d} {p.direction:<3} ep=0x{p.endpoint:02x} "
            f"{p.transfer:<9} {p.event:<8} id={p.request_id:016x} status={status} "
            f"data={len(p.payload)} reported={p.reported_length}"
            + (" TRUNCATED" if p.truncated else "")
            + (f" stage={p.control_stage}" if p.control_stage is not None else "")
            + (f" setup={p.setup.hex(' ')}" if p.setup else "")
            + (f"  {hexstr}  |{ascii_view}|{suffix}" if view else ""))

def parse_target(value: str) -> tuple[int, int, bool]:
    m = re.fullmatch(r"(USBPcap)?(\d+):(\d+)", value, re.I)
    if not m:
        raise argparse.ArgumentTypeError("target must be BUS:ADDRESS or USBPcapN:ADDRESS")
    bus, address = int(m[2]), int(m[3])
    if not 1 <= bus <= 65535 or not 1 <= address <= 127:
        raise argparse.ArgumentTypeError("bus/hub must be positive and device address 1..127")
    return bus, address, bool(m[1])

def endpoint_arg(value: str) -> int:
    try:
        n = int(value, 16) if value.lower().startswith("0x") else int(value)
        if 0 <= n <= 255:
            return n
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("endpoint must be 0..255 or 0x00..0xff")

def positive_int(value: str) -> int:
    try:
        n = int(value)
        if n > 0:
            return n
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("must be a positive integer")

def duration_arg(value: str) -> float:
    import math
    try:
        n = float(value)
        if math.isfinite(n) and 0 < n <= 7 * 24 * 3600:
            return n
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("duration must be >0 and at most 604800 seconds")

def new_file(path: str, binary: bool):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    return os.fdopen(fd, "wb" if binary else "w", **({} if binary else {"encoding": "utf-8", "newline": "\n"}))

@dataclasses.dataclass
class Stats:
    selected: int = 0
    displayed: int = 0
    payload: int = 0
    truncated: int = 0
    logical: int = 0

def output_paths(args) -> list[str]:
    return [path for path in (getattr(args, "pcap", None),
                              getattr(args, "jsonl", None),
                              getattr(args, "csv", None), getattr(args, "events", None)) if path]

def display_match(args, p: Packet) -> bool:
    return ((args.direction == "both" or p.direction.lower() == args.direction)
            and (args.endpoint is None or p.endpoint == args.endpoint)
            and (not args.payload_only or p.payload or p.setup))

def consume(stream: BinaryIO, args, select, stats: Stats, stack: contextlib.ExitStack, live=False):
    reader = PcapReader(stream)
    if live:
        expected = {249} if sys.platform == "win32" else {189, 220}
        if reader.link not in expected:
            raise MonitorError("Capture backend produced an unexpected link type.")
    # Create output only after validating stream header. Existing files are never overwritten.
    pcap = stack.enter_context(new_file(args.pcap, True)) if args.pcap else None
    jsonl = stack.enter_context(new_file(args.jsonl, False)) if args.jsonl else None
    csv_file = stack.enter_context(new_file(args.csv, False)) if args.csv else None
    csv_writer = csv.writer(csv_file, lineterminator="\n") if csv_file else None
    stdout_csv = csv.writer(sys.stdout, lineterminator="\n") if args.format == "csv" and not args.quiet else None
    from usbwatch_profiles import Decoder, read_profile, EVENT_FIELDS, event_text
    profile_ref = getattr(args, "profile", None)
    decoder = Decoder(read_profile(profile_ref)) if profile_ref else None
    event_path = getattr(args, "events", None)
    event_file = stack.enter_context(new_file(event_path, False)) if event_path else None
    event_writer = csv.DictWriter(event_file, EVENT_FIELDS, lineterminator="\n") if event_file else None
    if event_writer:
        event_writer.writeheader()
        event_file.flush()
    first_timestamp_ns = None
    if csv_writer:
        csv_writer.writerow(CSV_FIELDS)
        csv_file.flush()
    if stdout_csv:
        stdout_csv.writerow(CSV_FIELDS)
        sys.stdout.flush()
    if pcap:
        pcap.write(reader.header)
        pcap.flush()
    for record in reader:
        p = record.packet
        if not select(p):
            continue
        if pcap:
            pcap.write(record.raw)
        if jsonl:
            jsonl.write(out_json(p) + "\n")
        if first_timestamp_ns is None:
            first_timestamp_ns = p.timestamp_ns
        csv_values = csv_row(p, first_timestamp_ns) if csv_writer or stdout_csv else None
        if csv_writer:
            csv_writer.writerow(csv_values)
            # Flush promptly for tail -f / Get-Content -Wait; do not wait for process exit.
            csv_file.flush()
        logical = list(decoder.feed(p)) if decoder else []
        stats.logical += len(logical)
        if event_writer:
            for event in logical:
                event_writer.writerow(event)
            if logical:
                event_file.flush()
        stats.selected += 1
        stats.payload += len(p.payload)
        stats.truncated += p.truncated
        if not args.quiet and display_match(args, p):
            if args.format == "events":
                for event in logical:
                    print(event_text(event), flush=True)
            elif stdout_csv:
                stdout_csv.writerow(csv_values)
                sys.stdout.flush()
            else:
                print(out_json(p) if args.format == "json" else out_text(p, args.hex_limit), flush=True)
            stats.displayed += 1
        if args.count is not None and stats.selected >= args.count:
            return True
    return False

def summary(stats: Stats):
    print(f"Selected {stats.selected} records; displayed {stats.displayed}; "
          f"captured payload {stats.payload} B; truncated {stats.truncated}."
          + (f" Decoded logical events: {stats.logical}." if stats.logical else ""), file=sys.stderr)

def replay(args) -> int:
    stats = Stats()
    with contextlib.ExitStack() as stack:
        stream = stack.enter_context(open(args.file, "rb"))
        target = args.target
        if target is not None and target[2]:
            raise MonitorError("Replay uses the bus recorded in PCAP; use BUS:ADDRESS rather than USBPcapN:ADDRESS.")
        try:
            consume(stream, args, lambda p: target is None or (p.bus == target[0] and p.device == target[1]),
                    stats, stack)
        except KeyboardInterrupt:
            pass
        finally:
            summary(stats)
    return 0

def live_command(args) -> tuple[list[str], object]:
    bus, addr, win = args.target
    if sys.platform == "win32":
        if not win:
            raise MonitorError("Windows targets must use USBPcapN:ADDRESS; run list first.")
        exe = capture_exe("usbpcap", args.backend)
        if args.snaplen > 65535:
            raise MonitorError("USBPcap snaplen must be <=65535 in this version.")
        name = rf"\\.\USBPcap{bus}"
        if not any(d.target == f"USBPcap{bus}:{addr}" for d in windows_devices(exe)):
            raise MonitorError("This USBPcap address is not currently present. Run list again.")
        # Driver-side device selection plus parser-side device filter.
        return [exe, "-d", name, "--devices", str(addr), "-s", str(args.snaplen), "-o", "-"], lambda p: p.device == addr
    if sys.platform.startswith("linux"):
        if win:
            raise MonitorError("Linux targets must use BUS:ADDRESS.")
        listed = linux_devices()
        if not any(x.target == f"{bus}:{addr}" for x in listed):
            raise MonitorError("This USB address is not currently present. Run list again.")
        if not Path(f"/dev/usbmon{bus}").exists():
            raise MonitorError(f"/dev/usbmon{bus} unavailable. Load usbmon (sudo modprobe usbmon) and check capture permissions.")
        exe = capture_exe("dumpcap", args.backend)
        return [exe, "-i", f"usbmon{bus}", "-P", "-q", "-s", str(args.snaplen), "-w", "-"], lambda p: p.bus == bus and p.device == addr
    if sys.platform == "darwin":
        raise MonitorError("Live passive capture on macOS is not implemented. Device list and offline replay are supported.")
    raise MonitorError("Unsupported capture platform.")

def live(args) -> int:
    if args.command == "capture" and not output_paths(args):
        raise MonitorError("capture requires --pcap FILE, --csv FILE, --jsonl FILE or --events FILE.")
    argv, select = live_command(args)
    stats = Stats()
    print("Starting passive capture. Stop with Ctrl+C; stop before unplugging the selected device.", file=sys.stderr)
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    expired = threading.Event()
    def stop_at_deadline():
        expired.set()
        with contextlib.suppress(OSError):
            proc.terminate()
    timer = threading.Timer(args.duration, stop_at_deadline) if args.duration else None
    if timer:
        timer.daemon = True
        timer.start()
    intentional = False
    try:
        with contextlib.ExitStack() as stack:
            try:
                intentional = consume(proc.stdout, args, select, stats, stack, live=True)
            except IncompleteCapture:
                if not expired.is_set() or any(not Path(path).is_file() for path in output_paths(args)):
                    raise
                print("Duration reached; incomplete final record discarded.", file=sys.stderr)
                intentional = True
            except KeyboardInterrupt:
                intentional = True
            finally:
                intentional = intentional or expired.is_set()
                summary(stats)
        if not intentional:
            raise MonitorError("Capture backend ended unexpectedly (check driver, permissions and device).")
    finally:
        if timer:
            timer.cancel()
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.terminate()
        if proc.stdout:
            proc.stdout.close()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return 0

def common_options(p):
    p.add_argument("--pcap", "-o", metavar="FILE", help="write selected device's raw records as classic PCAP")
    p.add_argument("--jsonl", metavar="FILE", help="write complete decoded records (one JSON object per line)")
    p.add_argument("--csv", metavar="FILE", help="write timestamped I/O events as comma-separated rows")
    p.add_argument("--direction", choices=("both", "in", "out"), default="both", help="screen filter only")
    p.add_argument("--endpoint", type=endpoint_arg, help="screen filter only (e.g. 0x81)")
    p.add_argument("--payload-only", action="store_true", help="screen filter: payload/setup events only")
    p.add_argument("--format", choices=("text", "json", "csv", "events"), default="text", help="stdout format; events requires a profile")
    p.add_argument("--profile", metavar="NAME|FILE", help="declarative report-decoding profile")
    p.add_argument("--events", metavar="FILE", help="save decoded logical events to a separate CSV (requires --profile)")
    p.add_argument("--hex-limit", type=positive_int, default=48, help="maximum displayed payload bytes (default 48)")
    p.add_argument("--count", type=positive_int, help="stop after this many selected records")
    p.add_argument("--quiet", action="store_true", help="suppress event display; keep capture and summary")

def parser():
    p = argparse.ArgumentParser(prog="usbwatch", description="Passive USB inventory and capture; optional Windows HID interrogation and restricted CH57x key programming.")
    p.add_argument("--version", action="version", version=VERSION)
    subs = p.add_subparsers(dest="command", required=True)
    inv = subs.add_parser("list", help="list attached USB devices and capture addresses where available")
    inv.add_argument("--json", action="store_true")
    inv.add_argument("--backend", help="full path to USBPcapCMD")
    inv.set_defaults(func=inventory)
    for name in ("watch", "capture"):
        sub = subs.add_parser(name, help="monitor a single device" if name == "watch" else "monitor and save a single device to PCAP, CSV or JSONL")
        sub.add_argument("target", type=parse_target, metavar="TARGET")
        sub.add_argument("--backend", help="path to USBPcapCMD or dumpcap")
        sub.add_argument("--duration", type=duration_arg, help="duration in seconds (default until Ctrl+C)")
        sub.add_argument("--snaplen", type=positive_int, default=65535, help="capture snapshot length in bytes")
        common_options(sub)
        sub.set_defaults(func=live)
    sub = subs.add_parser("replay", help="read and optionally filter a saved USB PCAP")
    sub.add_argument("file")
    sub.add_argument("--target", type=parse_target, help="filter by PCAP bus:device (not Windows hub index)")
    common_options(sub)
    sub.set_defaults(func=replay)
    import usbwatch_hid
    usbwatch_hid.register(subs, new_file, duration_arg, positive_int,
                          capture_roots=describe_capture_roots)
    import usbwatch_ch57x
    usbwatch_ch57x.register(subs, new_file)
    import usbwatch_bindings
    usbwatch_bindings.register(subs, new_file)
    import usbwatch_profiles
    usbwatch_profiles.register(subs)
    import usbwatch_adapters
    usbwatch_adapters.register(subs, new_file)
    return p

def main() -> int:
    args = parser().parse_args()
    try:
        if getattr(args, "snaplen", 65535) > MAX_RECORD:
            raise MonitorError(f"snaplen cannot exceed {MAX_RECORD}.")
        if getattr(args, "snaplen", 65535) < 64:
            raise MonitorError("snaplen must be at least 64 bytes.")
        if args.command in ("watch", "capture", "replay"):
            profile = getattr(args, "profile", None)
            if (args.format == "events" or args.events) and not profile:
                raise MonitorError("Decoded events require --profile NAME|FILE.")
            if profile:
                from usbwatch_profiles import read_profile
                read_profile(profile)
                if args.command == "replay" and args.target is None:
                    raise MonitorError("Profile replay requires an explicit --target BUS:ADDRESS.")
        paths = output_paths(args)
        resolved = [Path(path).resolve() for path in paths]
        if len(set(resolved)) != len(resolved):
            raise MonitorError("All output files must have different output paths.")
        for path in paths:
            if Path(path).exists() or Path(path).is_symlink():
                raise MonitorError(f"Output already exists: {path}")
        if getattr(args, "quiet", False) and not paths:
            raise MonitorError("--quiet requires --pcap, --csv, --jsonl or --events.")
        return args.func(args)
    except BrokenPipeError:
        return 1
    except KeyboardInterrupt:
        return 130
    except (MonitorError, OSError, subprocess.SubprocessError, ValueError) as ex:
        print(f"usbwatch: {ex}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
