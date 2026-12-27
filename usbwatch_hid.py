"""Windows HID collection discovery and explicitly selected feature-report reads.

Uses the Windows HID class driver (not USBPcap). No input-report reads, writes,
SET_REPORT calls, driver changes, or guessed report IDs.
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import ctypes as C
import datetime as dt
import hashlib
import json
import math
import re
import sys
import time

U8, U16, U32, I32 = C.c_uint8, C.c_uint16, C.c_uint32, C.c_int32
PTR = C.c_void_p
HIDP_STATUS_SUCCESS = 0x00110000
INVALID_HANDLE = C.c_void_p(-1).value
GENERIC_READ = 0x80000000
FILE_SHARE_READ_WRITE = 3
OPEN_EXISTING = 3
CR_SUCCESS, CR_BUFFER_SMALL = 0, 0x1A
CM_GET_DEVICE_INTERFACE_LIST_PRESENT = 0

class HidError(ValueError):
    pass

class GUID(C.Structure):
    _fields_ = [("Data1", U32), ("Data2", U16), ("Data3", U16), ("Data4", U8 * 8)]

class HID_ATTRIBUTES(C.Structure):
    _fields_ = [("Size", U32), ("VendorID", U16), ("ProductID", U16), ("VersionNumber", U16)]

class HIDP_CAPS(C.Structure):
    _fields_ = [
        ("Usage", U16), ("UsagePage", U16),
        ("InputReportByteLength", U16), ("OutputReportByteLength", U16),
        ("FeatureReportByteLength", U16), ("Reserved", U16 * 17),
        ("NumberLinkCollectionNodes", U16),
    ] + [(f"Number{kind}{suffix}", U16)
         for kind in ("Input", "Output", "Feature")
         for suffix in ("ButtonCaps", "ValueCaps", "DataIndices")]

_COMMON = [
    ("UsagePage", U16), ("ReportID", U8), ("IsAlias", U8),
    ("BitField", U16), ("LinkCollection", U16), ("LinkUsage", U16),
    ("LinkUsagePage", U16), ("IsRange", U8), ("IsStringRange", U8),
    ("IsDesignatorRange", U8), ("IsAbsolute", U8),
]

class HIDP_BUTTON_CAPS(C.Structure):
    # Windows SDK layout. The reserved block is 40 bytes on both older and
    # newer SDKs (newer headers expose ReportCount inside that block).
    _fields_ = _COMMON + [("Reserved", U32 * 10), ("UsageData", U16 * 8)]

class HIDP_VALUE_CAPS(C.Structure):
    _fields_ = _COMMON + [
        ("HasNull", U8), ("Reserved", U8), ("BitSize", U16),
        ("ReportCount", U16), ("Reserved2", U16 * 5),
        ("UnitsExp", U32), ("Units", U32),
        ("LogicalMin", I32), ("LogicalMax", I32),
        ("PhysicalMin", I32), ("PhysicalMax", I32), ("UsageData", U16 * 8),
    ]

def collection_id(path: str) -> str:
    # Windows device paths are case-insensitive. Never use enumeration order
    # as an identifier; reconnecting can still change the underlying path.
    return "HID-" + hashlib.sha256(path.casefold().encode("utf-8")).hexdigest()[:16].upper()

def path_vid_pid(path: str) -> str:
    match = re.search(r"vid_([0-9a-f]{4})&pid_([0-9a-f]{4})", path, re.I)
    return f"{match[1].upper()}:{match[2].upper()}" if match else ""

def vid_pid_arg(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{4}", value, re.I):
        raise argparse.ArgumentTypeError("use four-digit hexadecimal VID:PID, e.g. 1234:ABCD")
    return value.upper()

def report_id_arg(value: str) -> int:
    try:
        result = int(value, 16 if value.lower().startswith("0x") else 10)
        if 0 <= result <= 255:
            return result
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("report ID must be 0..255 (decimal or 0x-prefixed hex)")

def interval_arg(value: str) -> float:
    try:
        result = float(value)
        if math.isfinite(result) and 0.25 <= result <= 60:
            return result
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("interval must be 0.25..60 seconds")

def validate_feature(info: dict, report_id: int) -> int:
    feature = info["reports"]["feature"]
    length = feature["max_bytes"]
    if not length:
        raise HidError("This HID collection advertises no feature reports.")
    if report_id not in feature["report_ids"]:
        available = ", ".join(f"0x{i:02X}" for i in feature["report_ids"]) or "none identified"
        raise HidError(f"Report 0x{report_id:02X} is not an advertised feature report of this collection (IDs: {available}). No request sent.")
    return length

def cap_info(cap, value: bool) -> dict:
    result = {
        "report_id": int(cap.ReportID),
        "kind": "value" if value else "button",
        "usage_page": int(cap.UsagePage),
        "usage_min": int(cap.UsageData[0]),
        "usage_max": int(cap.UsageData[1] if cap.IsRange else cap.UsageData[0]),
        "link_collection": int(cap.LinkCollection),
    }
    if value:
        result.update(bit_size=int(cap.BitSize), report_count=int(cap.ReportCount),
                      logical_min=int(cap.LogicalMin), logical_max=int(cap.LogicalMax))
    return result

def checked_status(status, operation):
    if status != HIDP_STATUS_SUCCESS:
        raise HidError(f"{operation} failed: HID NTSTATUS 0x{status & 0xffffffff:08X}")

def bind(dll, name, returns, *arguments):
    fn = getattr(dll, name)
    fn.restype = returns
    fn.argtypes = list(arguments)
    return fn

class WindowsHID:
    def __init__(self):
        if sys.platform != "win32":
            raise HidError("HID describe/query/poll currently require Windows. Passive capture and replay are unchanged.")
        # WinDLL uses the Windows ABI and captures each function's last error.
        # Load only Windows system DLLs (LOAD_LIBRARY_SEARCH_SYSTEM32).
        hid = C.WinDLL("hid.dll", use_last_error=True, winmode=0x800)
        cfg = C.WinDLL("cfgmgr32.dll", use_last_error=True, winmode=0x800)
        kernel = C.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        self.get_guid = bind(hid, "HidD_GetHidGuid", None, C.POINTER(GUID))
        self.list_size = bind(cfg, "CM_Get_Device_Interface_List_SizeW", U32,
                              C.POINTER(U32), C.POINTER(GUID), C.c_wchar_p, U32)
        self.list_interfaces = bind(cfg, "CM_Get_Device_Interface_ListW", U32,
                                    C.POINTER(GUID), C.c_wchar_p, C.POINTER(C.c_wchar), U32, U32)
        self.create = bind(kernel, "CreateFileW", PTR, C.c_wchar_p, U32, U32, PTR, U32, U32, PTR)
        self.close = bind(kernel, "CloseHandle", I32, PTR)
        self.attributes = bind(hid, "HidD_GetAttributes", U8, PTR, C.POINTER(HID_ATTRIBUTES))
        self.product = bind(hid, "HidD_GetProductString", U8, PTR, PTR, U32)
        self.manufacturer = bind(hid, "HidD_GetManufacturerString", U8, PTR, PTR, U32)
        self.get_pp = bind(hid, "HidD_GetPreparsedData", U8, PTR, C.POINTER(PTR))
        self.free_pp = bind(hid, "HidD_FreePreparsedData", U8, PTR)
        self.get_caps = bind(hid, "HidP_GetCaps", I32, PTR, C.POINTER(HIDP_CAPS))
        self.get_buttons = bind(hid, "HidP_GetButtonCaps", I32, I32,
                                C.POINTER(HIDP_BUTTON_CAPS), C.POINTER(U16), PTR)
        self.get_values = bind(hid, "HidP_GetValueCaps", I32, I32,
                               C.POINTER(HIDP_VALUE_CAPS), C.POINTER(U16), PTR)
        self.get_feature = bind(hid, "HidD_GetFeature", U8, PTR, PTR, U32)

    def paths(self) -> list[str]:
        guid = GUID()
        self.get_guid(C.byref(guid))
        # Take a fresh present-device snapshot; handle hotplug between calls.
        for _ in range(4):
            size = U32()
            code = self.list_size(C.byref(size), C.byref(guid), None, CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
            if code != CR_SUCCESS:
                raise HidError(f"Cannot size HID collection list: CONFIGRET 0x{code:X}")
            if size.value == 0:
                return []
            if size.value > 4_000_000:
                raise HidError("Unexpectedly large HID collection list.")
            buf = C.create_unicode_buffer(size.value)
            code = self.list_interfaces(C.byref(guid), None, buf, size.value,
                                        CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
            if code == CR_SUCCESS:
                return sorted(set(x for x in buf[:].split("\0") if x), key=str.casefold)
            if code != CR_BUFFER_SMALL:
                raise HidError(f"Cannot enumerate HID collections: CONFIGRET 0x{code:X}")
        raise HidError("HID collection list changed repeatedly; try again.")

    @contextlib.contextmanager
    def opened(self, path, *, read=False):
        # Metadata queries need no generic access; feature reads request
        # GENERIC_READ only. Do not claim exclusive access or request write.
        handle = self.create(path, GENERIC_READ if read else 0,
                             FILE_SHARE_READ_WRITE, None, OPEN_EXISTING, 0, None)
        if handle is None or handle == INVALID_HANDLE:
            raise C.WinError(C.get_last_error())
        try:
            yield handle
        finally:
            self.close(handle)

    def _string(self, fn, handle):
        buf = C.create_unicode_buffer(256)
        return buf.value if fn(handle, buf, C.sizeof(buf)) else ""

    def metadata(self, path, handle):
        attrs = HID_ATTRIBUTES()
        attrs.Size = C.sizeof(attrs)
        vid_pid = path_vid_pid(path)
        version = None
        if self.attributes(handle, C.byref(attrs)):
            vid_pid = f"{attrs.VendorID:04X}:{attrs.ProductID:04X}"
            version = attrs.VersionNumber
        return dict(collection=collection_id(path), path=path, vid_pid=vid_pid,
                    product=self._string(self.product, handle),
                    manufacturer=self._string(self.manufacturer, handle),
                    version=version)

    def reports(self, handle):
        pp = PTR()
        if not self.get_pp(handle, C.byref(pp)):
            raise C.WinError(C.get_last_error())
        try:
            caps = HIDP_CAPS()
            checked_status(self.get_caps(pp, C.byref(caps)), "HidP_GetCaps")
            reports = {}
            for report_type, kind in enumerate(("Input", "Output", "Feature")):
                controls = []
                for cls, suffix, fn, value in (
                    (HIDP_BUTTON_CAPS, "ButtonCaps", self.get_buttons, False),
                    (HIDP_VALUE_CAPS, "ValueCaps", self.get_values, True),
                ):
                    capacity = int(getattr(caps, "Number" + kind + suffix))
                    if capacity:
                        array = (cls * capacity)()
                        n = U16(capacity)
                        checked_status(fn(report_type, array, C.byref(n), pp), f"HidP_Get{suffix}({kind})")
                        if n.value > capacity:
                            raise HidError("Windows HID capability count exceeded allocated capacity.")
                        controls.extend(cap_info(array[i], value) for i in range(n.value))
                reports[kind.lower()] = dict(
                    max_bytes=int(getattr(caps, kind + "ReportByteLength")),
                    report_ids=sorted({x["report_id"] for x in controls}),
                    controls=controls)
            return dict(usage_page=int(caps.UsagePage), usage=int(caps.Usage), reports=reports)
        finally:
            self.free_pp(pp)

    def describe_one(self, path):
        info = dict(collection=collection_id(path), path=path, vid_pid=path_vid_pid(path))
        try:
            with self.opened(path) as handle:
                info.update(self.metadata(path, handle))
                info.update(self.reports(handle))
        except (OSError, HidError) as ex:
            info["error"] = str(ex)
        return info

    def select(self, selector):
        matches = [p for p in self.paths() if collection_id(p).casefold() == selector.casefold()]
        if len(matches) != 1:
            raise HidError("Select exactly one HID collection ID from a fresh 'describe' listing. USBPcap targets are not HID collection IDs.")
        return matches[0]

    @contextlib.contextmanager
    def feature_reader(self, selector, report_id):
        path = self.select(selector)
        # Re-check capabilities on the exact handle used for the read.
        with self.opened(path, read=True) as handle:
            length = validate_feature(self.reports(handle), report_id)
            def reader():
                buf = (U8 * length)()
                buf[0] = report_id
                if not self.get_feature(handle, buf, length):
                    raise C.WinError(C.get_last_error())
                return bytes(buf)
            yield reader

def describe(args):
    import usbwatch_topology as topo
    api = WindowsHID()
    selector = args.collection
    target = topo.parse_target(selector) if selector else None
    if selector and selector.casefold().startswith("usbpcap") and target is None:
        raise HidError("Invalid USBPcap target; use USBPcapN:ADDRESS (address 1..127).")
    if target and args.no_usbpcap:
        raise HidError("USBPcap target selection requires topology mapping; omit --no-usbpcap.")
    paths = [api.select(selector)] if selector and not target else api.paths()
    topology = None
    ports = []
    if not args.no_usbpcap:
        try:
            topology = topo.WindowsTopology()
            # When available USBPcapCMD defines the same root inventory as
            # the list command. Otherwise try the driver's DOS aliases.
            roots = args.capture_roots(args.backend)
            if target:
                requested = int(target[7:].split(":")[0])
                if roots is not None and requested not in roots:
                    raise HidError(f"{target} is not on a currently listed USBPcap root.")
                roots = [requested]
            ports, warnings = topology.snapshot(roots)
            for warning in warnings:
                print("USBPcap mapping: " + warning, file=sys.stderr)
        except (OSError, HidError, UnicodeError) as ex:
            print(f"USBPcap mapping unavailable: {ex}", file=sys.stderr)
            topology = None
    infos = []
    for path in paths:
        vid = path_vid_pid(path)
        if args.vid_pid and vid and vid != args.vid_pid:
            continue
        info = api.describe_one(path)
        if args.vid_pid and info["vid_pid"] != args.vid_pid:
            continue
        if topology:
            capture_target, match = topology.correlate(info, ports)
        else:
            capture_target, match = None, "disabled" if args.no_usbpcap else "topology-unavailable"
        info["usbpcap_target"] = capture_target
        info["usbpcap_match"] = match
        if target and capture_target != target:
            continue
        infos.append(info)
    if args.json:
        print(json.dumps(infos, ensure_ascii=True, indent=2))
    else:
        if not infos:
            print("No matching present HID collections." + (" Check USBPcap mapping and current device address." if target else ""))
        for item in infos:
            print(f"{item['usbpcap_target'] or '-':<17} {item['collection']}  {item['vid_pid'] or '-'}  {item.get('product') or '(unnamed HID collection)'}")
            if args.paths:
                print("  path: " + item["path"])
                print("  capture address match: " + item["usbpcap_match"])
            if item.get("manufacturer"):
                print("  manufacturer: " + item["manufacturer"])
            if "error" in item:
                print("  unavailable: " + item["error"])
                continue
            print(f"  usage page=0x{item['usage_page']:04X} usage=0x{item['usage']:04X}")
            for kind, report in item["reports"].items():
                ids = ", ".join(f"0x{i:02X}" for i in report["report_ids"]) or "-"
                print(f"  {kind:7} max={report['max_bytes']} bytes, IDs={ids}")
                if args.details or kind == "feature":
                    for c in report["controls"]:
                        usage = f"0x{c['usage_min']:04X}"
                        if c["usage_max"] != c["usage_min"]:
                            usage += f"..0x{c['usage_max']:04X}"
                        extra = (f" bits={c['bit_size']} count={c['report_count']} logical={c['logical_min']}..{c['logical_max']}"
                                 if c["kind"] == "value" else "")
                        print(f"    ID=0x{c['report_id']:02X} {c['kind']} page=0x{c['usage_page']:04X} usage={usage}{extra}")
    # An explicitly requested inaccessible collection is not success.
    return int(not infos or (bool(selector and not target) and "error" in infos[0]))

FIELDS = ("timestamp_utc", "timestamp_ns", "elapsed_seconds", "collection",
          "report_id", "sample", "changed", "query_ms", "length", "report_hex")

def utc_timestamp(ns):
    seconds, fraction = divmod(ns, 1_000_000_000)
    return dt.datetime.fromtimestamp(seconds, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{fraction:09d}Z"

def samples(reader, collection, report_id, *, interval=None, duration=None, count=None,
            clock=time.monotonic_ns, wall=time.time_ns, sleeper=time.sleep):
    """One initial sample, then paced sequential reads; no overlap or catch-up burst."""
    start = clock()
    previous = None
    index = 0
    while True:
        before = clock()
        timestamp = wall()
        data = reader()
        after = clock()
        if not data or data[0] != report_id:
            raise HidError("Returned HID feature report ID does not match requested ID.")
        index += 1
        changed = previous is not None and data != previous
        yield dict(timestamp_utc=utc_timestamp(timestamp), timestamp_ns=timestamp,
                   elapsed_seconds=f"{(before-start)/1e9:.9f}", collection=collection,
                   report_id=f"0x{report_id:02X}", sample=index, changed=int(changed),
                   query_ms=f"{(after-before)/1e6:.3f}", length=len(data), report_hex=data.hex())
        previous = data
        if interval is None or (count is not None and index >= count):
            break
        delay = interval
        if duration is not None:
            remaining = duration - (clock() - start) / 1e9
            if remaining <= delay:
                break
        sleeper(delay)
        if duration is not None and (clock() - start) / 1e9 >= duration:
            break

def read_reports(args):
    api = WindowsHID()
    interval = args.interval if args.command == "poll" else None
    duration = args.duration if interval is not None else None
    count = args.count if interval is not None else None
    with api.feature_reader(args.collection, args.report) as reader, contextlib.ExitStack() as stack:
        f = stack.enter_context(args.new_file(args.csv, False)) if args.csv else None
        writer = csv.DictWriter(f, FIELDS, lineterminator="\n") if f else None
        screen = csv.DictWriter(sys.stdout, FIELDS, lineterminator="\n") if args.format == "csv" and not args.quiet else None
        for wr, stream in ((writer, f), (screen, sys.stdout)):
            if wr:
                wr.writeheader()
                stream.flush()
        n = 0
        try:
            for row in samples(reader, args.collection.upper(), args.report, interval=interval,
                               duration=duration, count=count):
                n += 1
                if writer:
                    writer.writerow(row)
                    f.flush()
                if args.quiet or (args.changes_only and n > 1 and not row["changed"]):
                    continue
                if screen:
                    screen.writerow(row)
                    sys.stdout.flush()
                elif args.format == "json":
                    print(json.dumps(row), flush=True)
                else:
                    flag = "BASELINE" if n == 1 else "CHANGED" if row["changed"] else "same"
                    print(f"{row['timestamp_utc']}  +{row['elapsed_seconds']}s  {row['collection']}  "
                          f"ID={row['report_id']} {row['report_hex']}  [{flag}]", flush=True)
        except KeyboardInterrupt:
            return 130
        finally:
            print(f"HID feature samples: {n}.", file=sys.stderr)
    return 0

def register(subs, new_file, duration_arg, positive_int, capture_roots):
    sub = subs.add_parser("describe", help="Windows: list HID collections and advertised report capabilities")
    sub.add_argument("collection", nargs="?", metavar="HID-ID|USBPcapN:ADDR", help="select a HID collection or physical USBPcap capture target")
    sub.add_argument("--no-usbpcap", action="store_true", help="skip USBPcap correlation; enumerate HID capabilities only")
    sub.add_argument("--backend", help="optional USBPcapCMD path for the same root inventory as list")
    sub.add_argument("--vid-pid", type=vid_pid_arg, help="filter by hexadecimal VID:PID")
    sub.add_argument("--details", action="store_true", help="show input/output control capabilities as well as feature controls")
    sub.add_argument("--paths", action="store_true", help="include full Windows device paths in text output")
    sub.add_argument("--json", action="store_true", help="complete metadata, capabilities, and paths as JSON")
    sub.set_defaults(func=describe, capture_roots=capture_roots)
    for name in ("query", "poll"):
        sub = subs.add_parser(name, help="Windows: " + ("read one advertised HID feature report" if name == "query" else "repeatedly read an advertised HID feature report"))
        sub.add_argument("collection", metavar="HID-ID", help="exact collection identifier from describe")
        sub.add_argument("--report", type=report_id_arg, required=True, metavar="ID",
                         help="advertised feature report ID (decimal or 0x-prefixed hexadecimal)")
        sub.add_argument("--csv", metavar="FILE", help="write all samples to a new timestamped CSV")
        sub.add_argument("--format", choices=("text", "json", "csv"), default="text", help="stdout format")
        sub.add_argument("--quiet", action="store_true", help="suppress stdout; requires --csv")
        if name == "poll":
            sub.add_argument("--interval", type=interval_arg, default=0.5, help="seconds between completed reads (0.25..60; default 0.5)")
            sub.add_argument("--duration", type=duration_arg, default=30.0, help="maximum polling period in seconds (default 30)")
            sub.add_argument("--count", type=positive_int, help="stop after this many successful samples, or the duration limit")
            sub.add_argument("--changes-only", action="store_true", help="display baseline and changes only; CSV file still records all samples")
        else:
            sub.set_defaults(changes_only=False)
        sub.set_defaults(func=read_reports, new_file=new_file)
