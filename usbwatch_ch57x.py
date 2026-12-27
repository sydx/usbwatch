"""Diagnostics of the CH57x (1189:8840) vendor HID protocol.

The ordinary send() method accepts only layout and binding read requests.
A separate explicitly enabled method programs one canonical single-key
key record and its fixed commit sequence. No raw write CLI is exposed. Protocol framing is independently reimplemented from publicly
documented captures and constrained to describe-verified hardware.
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import ctypes as C
import dataclasses
import json
import math
import sys
import time

from usbwatch_hid import (
    WindowsHID, HidError, U32, I32, PTR, INVALID_HANDLE, bind,
    GENERIC_READ, FILE_SHARE_READ_WRITE, OPEN_EXISTING,
    collection_id, path_vid_pid, utc_timestamp,
)
from usbwatch_topology import WindowsTopology, parse_target

VID_PID = "1189:8840"
REPORT_ID = 3
REPORT_BYTES = 65
GENERIC_WRITE = 0x40000000
FILE_FLAG_OVERLAPPED = 0x40000000
ERROR_IO_PENDING = 997
ERROR_IO_INCOMPLETE = 996
ERROR_OPERATION_ABORTED = 995
WAIT_TIMEOUT = 258
ERROR_NOT_FOUND = 1168
MAX_REPLY_REPORTS = 96
KEY_SLOTS = 15
KNOB_SLOTS = 3

class OVERLAPPED(C.Structure):
    # The OVERLAPPED union is the size of two DWORDs, or a pointer.
    # Offset/OffsetHigh are zero for HID devices.
    _fields_ = [("Internal", C.c_size_t), ("InternalHigh", C.c_size_t),
                ("Offset", U32), ("OffsetHigh", U32), ("hEvent", PTR)]

class ReplyTimeout(HidError):
    pass

def timeout_arg(value):
    try:
        result = float(value)
        if math.isfinite(result) and 0.25 <= result <= 15:
            return result
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("timeout must be 0.25..15 seconds")

def idle_arg(value):
    try:
        result = float(value)
        if math.isfinite(result) and 0.1 <= result <= 3:
            return result
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("idle timeout must be 0.1..3 seconds")

def probe_interval_arg(value):
    try:
        result = float(value)
        if math.isfinite(result) and 0.5 <= result <= 60:
            return result
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("probe interval must be 0.5..60 seconds")

def bounded_count(value):
    try:
        n = int(value)
        if 1 <= n <= 1000:
            return n
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("count must be 1..1000")

def layout_request():
    return bytes((REPORT_ID, 0xFB, 0xFB, 0xFB)).ljust(REPORT_BYTES, b"\0")

def layer_request(layer):
    if layer not in (1, 2, 3):
        raise HidError("Layer must be 1, 2 or 3.")
    # The documented standard 884x read window is 15 physical key slots
    # and 3 encoder slots (3 encoder actions each); unused slots may be blank.
    return bytes((REPORT_ID, 0xFA, KEY_SLOTS, KNOB_SLOTS, layer)).ljust(REPORT_BYTES, b"\0")

def allowed_request(packet):
    return packet == layout_request() or any(packet == layer_request(k) for k in (1, 2, 3))

PHYSICAL_SLOTS = frozenset(range(1, 13)) | frozenset(range(16, 22))
# Plain letters, digits, F13..F24, then F1..F12; no modifiers, escape,
# navigation, system keys or multistep macros. Function keys may invoke apps.
KEY_CODES = tuple(range(4, 40)) + tuple(range(0x68, 0x74)) + tuple(range(0x3a, 0x46))

def key_code(name):
    name = name.upper()
    if len(name)==1 and "A" <= name <= "Z": return ord(name)-ord("A")+4
    if len(name)==1 and "1" <= name <= "9": return ord(name)-ord("1")+0x1e
    if name=="0": return 0x27
    if name.startswith("F") and name[1:].isdigit() and str(int(name[1:]))==name[1:]:
        n=int(name[1:])
        if 1<=n<=12: return 0x39+n
        if 13<=n<=24: return 0x68+n-13
    raise HidError("Supported keys: A..Z, 0..9, F1..F24 (without modifiers).")

def key_name(code):
    if 4<=code<=29: return chr(ord("A")+code-4)
    if 30<=code<=38: return str(code-29)
    if code==39: return "0"
    if 0x3a<=code<=0x45: return f"F{code-0x39}"
    if 0x68<=code<=0x73: return f"F{code-0x68+13}"
    raise HidError("Unsupported key code.")

def simple_key_record(layer, slot, code):
    if not (type(layer) is int and 1 <= layer <= 3 and
            type(slot) is int and slot in PHYSICAL_SLOTS and
            type(code) is int and code in KEY_CODES):
        raise HidError("Only layers 1..3, verified physical slots 1..12 and 16..21, and plain A..Z, 0..9, F1..F24 are supported.")
    return bytes((3, 0xfa, slot, layer, 1, 0, 0, 0, 0, 0, 1, 0, code)).ljust(REPORT_BYTES, b"\0")

def programming_sequence(layer, slot, code):
    # Standard CH57x-1: one record, separator, commit, separator.
    record = simple_key_record(layer, slot, code)
    pad = lambda *p: bytes(p).ljust(REPORT_BYTES, b"\0")
    return (record[:1] + b"\xfe" + record[2:],
            pad(3, 0xaa, 0xaa), pad(3, 0xfd, 0xfe, 0xff), pad(3, 0xaa, 0xaa))

def is_vendor_collection(info):
    reports = info.get("reports", {})
    return (
        not info.get("error") and info.get("vid_pid", "").upper() == VID_PID
        and info.get("usage_page") == 0xFF00 and info.get("usage") == 1
        and all(reports.get(kind, {}).get("max_bytes") == REPORT_BYTES and
                reports.get(kind, {}).get("report_ids") == [REPORT_ID]
                for kind in ("input", "output"))
    )

def select_vendor(api, selector):
    target = parse_target(selector)
    if target:
        topo = WindowsTopology()
        root = int(target[7:].split(":")[0])
        ports, warnings = topo.snapshot([root])
        if not ports:
            raise HidError("Cannot resolve USBPcap target on a current topology snapshot. Run describe again or use the vendor HID-ID.")
        matches = []
        for path in api.paths():
            if path_vid_pid(path) != VID_PID:
                continue
            info = api.describe_one(path)
            if is_vendor_collection(info) and topo.correlate(info, ports)[0] == target:
                matches.append(path)
        if len(matches) != 1:
            raise HidError("Expected exactly one 1189:8840 vendor HID collection at this USBPcap target. Run describe; no report sent.")
        return matches[0]
    if selector.casefold().startswith("usbpcap"):
        raise HidError("Invalid USBPcap target.")
    path = api.select(selector)
    if not is_vendor_collection(api.describe_one(path)):
        raise HidError("Selected collection is not the supported 1189:8840 FF00:0001 vendor interface (65-byte input/output, report ID 3). No report sent.")
    return path

@dataclasses.dataclass(frozen=True)
class Layout:
    keys: int
    knobs: int
    kind_byte: int
    raw: bytes

def decode_layout(reply):
    if len(reply) != REPORT_BYTES or reply[:2] != b"\x03\xfb":
        raise HidError("Not a complete CH57x layout reply.")
    keys, knobs, kind = reply[2:5]
    if not (0 <= keys <= KEY_SLOTS and 0 <= knobs <= KNOB_SLOTS and keys + knobs > 0):
        raise HidError(f"Layout response is outside supported geometry: keys={keys}, knobs={knobs}. No binding read requested.")
    return Layout(keys, knobs, kind, reply)

def decode_binding(reply):
    if len(reply) != REPORT_BYTES or reply[:2] != b"\x03\xfa":
        raise HidError("Not a complete CH57x binding reply.")
    slot, layer, kind = reply[2:5]
    result = {"slot": slot, "stored_layer": layer, "binding_type": kind,
              "kind_name": {1: "keyboard", 2: "media", 3: "mouse", 5: "delay", 8: "lighting"}.get(kind, "unknown"),
              "binding": ""}
    if kind == 1:
        declared = reply[10]
        # Hardware allows up to 18 pairs; preserve declared count separately
        # and never read beyond the documented payload.
        pairs = [(reply[11 + 2*i], reply[12 + 2*i]) for i in range(min(declared, 18))]
        result["binding"] = " ".join(f"{mod:02X}:{code:02X}" for mod, code in pairs)
        if declared > 18:
            result["binding"] += f" [declared {declared}; first 18]"
    elif kind == 2:
        result["binding"] = f"consumer_usage=0x{int.from_bytes(reply[11:13], 'little'):04X}"
    elif kind == 3:
        result["binding"] = f"mouse_bytes={reply[10:16].hex()}"
    return result

class NativeVendorIO:
    """Sequential, overlapped Windows IN/OUT transport with cancellable waits."""
    def __init__(self, api, path, *, allow_programming=False):
        self.allow_programming = allow_programming
        self.api = api
        self.path = path
        self.handle = None
        self._write_safe = False

    def __enter__(self):
        kernel = C.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        self.make_event = bind(kernel, "CreateEventW", PTR, PTR, I32, I32, C.c_wchar_p)
        self.read_file = bind(kernel, "ReadFile", I32, PTR, PTR, U32, C.POINTER(U32), C.POINTER(OVERLAPPED))
        self.write_file = bind(kernel, "WriteFile", I32, PTR, PTR, U32, C.POINTER(U32), C.POINTER(OVERLAPPED))
        self.get_result = bind(kernel, "GetOverlappedResult", I32, PTR, C.POINTER(OVERLAPPED), C.POINTER(U32), I32)
        self.get_result_ex = bind(kernel, "GetOverlappedResultEx", I32, PTR, C.POINTER(OVERLAPPED), C.POINTER(U32), U32, I32)
        self.cancel = bind(kernel, "CancelIoEx", I32, PTR, C.POINTER(OVERLAPPED))
        handle = self.api.create(self.path, GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ_WRITE, None, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None)
        if handle is None or handle == INVALID_HANDLE:
            raise C.WinError(C.get_last_error())
        self.handle = handle
        try:
            # Recheck identity and report shape on the very handle used for
            # I/O; never accept another vendor-defined collection by guess.
            info = self.api.metadata(self.path, handle)
            info.update(self.api.reports(handle))
            if not is_vendor_collection(info):
                raise HidError("HID identity/capabilities changed after opening. No request sent.")
            self._write_safe = True
        except BaseException:
            self.api.close(handle)
            self.handle = None
            raise
        return self

    def __exit__(self, *exc):
        self._write_safe = False
        if self.handle is not None:
            self.api.close(self.handle)
            self.handle = None

    def _transfer(self, fn, buffer, timeout):
        if self.handle is None or not self._write_safe:
            raise HidError("Vendor interface has not been validated.")
        event = self.make_event(None, 1, 0, None)
        if not event:
            raise C.WinError(C.get_last_error())
        ov = OVERLAPPED()
        ov.hEvent = event
        count = U32()
        # Treat the buffer as potentially pending before entering the
        # native call, so an interrupt at the Python/native boundary also
        # runs cancellation/cleanup.
        pending = True
        try:
            immediate = fn(self.handle, buffer, len(buffer), C.byref(count), C.byref(ov))
            if not immediate:
                err = C.get_last_error()
                if err != ERROR_IO_PENDING:
                    pending = False
                    raise C.WinError(err)
                if not self.get_result_ex(self.handle, C.byref(ov), C.byref(count),
                                          max(1, int(timeout * 1000)), 0):
                    err = C.get_last_error()
                    if err == WAIT_TIMEOUT:
                        raise ReplyTimeout(f"HID operation timed out after {timeout:.3f}s.")
                    # Unexpected error: finally still cancels and waits until
                    # the kernel has released the caller's OVERLAPPED/buffer.
                    raise C.WinError(err)
                pending = False
            else:
                pending = False
                # Even immediate completions use the OVERLAPPED result.
                if not self.get_result(self.handle, C.byref(ov), C.byref(count), 0):
                    err = C.get_last_error()
                    pending = err == ERROR_IO_INCOMPLETE
                    raise C.WinError(err)
            return count.value
        finally:
            if pending:
                self.cancel(self.handle, C.byref(ov))
                # Cancellation is asynchronous. Never release the buffer
                # or OVERLAPPED structure until the pending I/O terminates.
                self.get_result(self.handle, C.byref(ov), C.byref(count), 1)
            self.api.close(event)

    def send(self, packet, timeout):
        if not allowed_request(packet):
            raise HidError("Rejected: only the CH57x layout and layer-read commands are allowed.")
        self._send_report(packet, timeout)

    def _send_report(self, packet, timeout):
        buffer = (C.c_ubyte * len(packet)).from_buffer_copy(packet)
        n = self._transfer(self.write_file, buffer, timeout)
        if n != len(packet):
            raise HidError(f"Short vendor output report ({n}/{len(packet)}). Stopping; no retry.")

    def program_key(self, layer, slot, code, timeout, trace):
        if not self.allow_programming:
            raise HidError("Programming was not explicitly enabled.")
        # Reconstruct the packet from validated primitive fields, never from
        # arbitrary input bytes, even during restoration.
        for packet in programming_sequence(layer, slot, code):
            trace.emit("bind-key", layer, "OUT", "attempt", packet,
                       requested_layer=layer, slot=slot)
            self._send_report(packet, timeout)
            trace.emit("bind-key", layer, "OUT", "sent", packet,
                       requested_layer=layer, slot=slot)
            time.sleep(0.10)
        time.sleep(0.20)

    def receive(self, timeout):
        buffer = (C.c_ubyte * REPORT_BYTES)()
        try:
            n = self._transfer(self.read_file, buffer, timeout)
        except ReplyTimeout:
            return None
        if not 0 < n <= REPORT_BYTES:
            raise HidError("Unexpected empty or oversized vendor input report.")
        return bytes(buffer[:n])

FIELDS = (
    "timestamp_utc", "timestamp_ns", "elapsed_seconds", "collection", "usbpcap_target",
    "operation", "sample", "direction", "status", "requested_layer", "stored_layer",
    "slot", "binding_type", "kind_name", "binding", "keys", "knobs", "kind_byte",
    "changed", "report_hex",
)

class Trace:
    def __init__(self, args, collection, target=None):
        self.args, self.collection, self.target = args, collection, target or ""
        self.start = time.monotonic_ns()
        self.file = None
        self.writer = None
        self.screen = None
    def __enter__(self):
        if self.args.csv:
            self.file = self.args.new_file(self.args.csv, False)
            self.writer = csv.DictWriter(self.file, FIELDS, lineterminator="\n")
            self.writer.writeheader()
            self.file.flush()
        if self.args.format == "csv":
            self.screen = csv.DictWriter(sys.stdout, FIELDS, lineterminator="\n")
            self.screen.writeheader()
            sys.stdout.flush()
        return self
    def __exit__(self, *exc):
        if self.file:
            self.file.close()
    def emit(self, operation, sample, direction, status, raw=None, **extra):
        wall = time.time_ns()
        row = dict(timestamp_utc=utc_timestamp(wall), timestamp_ns=wall,
                   elapsed_seconds=f"{(time.monotonic_ns()-self.start)/1e9:.9f}",
                   collection=self.collection, usbpcap_target=self.target,
                   operation=operation, sample=sample, direction=direction, status=status,
                   report_hex=raw.hex() if raw is not None else "", **extra)
        if self.writer:
            self.writer.writerow(row)
            self.file.flush()
        if self.screen:
            self.screen.writerow(row)
            sys.stdout.flush()
        elif self.args.format == "json":
            print(json.dumps(row, ensure_ascii=True), flush=True)
        else:
            fields = []
            for key in ("requested_layer", "stored_layer", "slot", "kind_name", "binding",
                        "keys", "knobs", "kind_byte", "changed"):
                if key in row and row[key] != "":
                    fields.append(f"{key}={row[key]}")
            print(f"{row['timestamp_utc']} {operation} #{sample} {direction} {status}"
                  + (" " + " ".join(fields) if fields else "")
                  + (f"  {row['report_hex']}" if row["report_hex"] else ""), flush=True)

def layout_exchange(io, trace, sample, timeout, previous=None):
    packet = layout_request()
    io.send(packet, timeout)
    trace.emit("probe", sample, "OUT", "sent", packet)
    deadline = time.monotonic() + timeout
    for _ in range(MAX_REPLY_REPORTS):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        reply = io.receive(remaining)
        if reply is None:
            break
        if len(reply) == REPORT_BYTES and reply[:2] == b"\x03\xfb":
            try:
                layout = decode_layout(reply)
            except HidError:
                trace.emit("probe", sample, "IN", "invalid-layout", reply)
                raise
            changed = "" if previous is None else int(reply != previous)
            trace.emit("probe", sample, "IN", "ok", reply, keys=layout.keys, knobs=layout.knobs,
                       kind_byte=f"0x{layout.kind_byte:02X}", changed=changed)
            return layout
        trace.emit("probe", sample, "IN", "unexpected", reply)
    trace.emit("probe", sample, "IN", "timeout")
    return None

def read_layer(io, trace, layer, timeout, idle):
    packet = layer_request(layer)
    io.send(packet, timeout)
    trace.emit("read-layer", layer, "OUT", "sent", packet, requested_layer=layer)
    deadline = time.monotonic() + timeout
    accepted = []
    seen_slots = set()
    ended = False
    for _ in range(MAX_REPLY_REPORTS):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        reply = io.receive(min(idle, remaining) if accepted else remaining)
        if reply is None:
            ended = bool(accepted)
            break
        if len(reply) != REPORT_BYTES or reply[:2] != b"\x03\xfa":
            trace.emit("read-layer", layer, "IN", "unexpected", reply, requested_layer=layer)
            continue
        binding = decode_binding(reply)
        if binding["stored_layer"] != layer:
            trace.emit("read-layer", layer, "IN", "other-layer", reply, requested_layer=layer, **binding)
            continue
        accepted.append(reply)
        seen_slots.add(binding["slot"])
        trace.emit("read-layer", layer, "IN", "ok", reply, requested_layer=layer, **binding)
    # There is no verified end marker. An idle gap is a collection boundary,
    # not a guarantee that every record was returned. A hard timeout/record
    # cap may indicate partial data; stop before issuing another layer read.
    status = "idle-end" if ended else "bounded-end" if accepted else "timeout"
    trace.emit("read-layer", layer, "IN", status, requested_layer=layer)
    return accepted, seen_slots, ended

def run(args):
    api = WindowsHID()
    path = select_vendor(api, args.target)
    selected = collection_id(path)
    print(f"CH57x read requests only: selected {selected}. Close other keypad configuration apps first.", file=sys.stderr)
    target = parse_target(args.target)
    with NativeVendorIO(api, path) as io, Trace(args, selected, target) as trace:
        if args.command == "probe":
            previous = None
            for sample in range(1, args.count+1):
                result = layout_exchange(io, trace, sample, args.timeout, previous)
                if result is None:
                    # No probing other request types or blindly repeating a
                    # request if the firmware did not identify itself.
                    print("No verified layout reply; stopping.", file=sys.stderr)
                    return 1
                previous = result.raw
                if sample < args.count:
                    time.sleep(args.interval)
            return 0
        layout = layout_exchange(io, trace, 1, args.timeout)
        if layout is None:
            raise HidError("Did not receive a supported layout reply; no layer-read requests sent.")
        layers = list(dict.fromkeys(args.layer)) if args.layer else [1, 2, 3]
        for layer in layers:
            accepted, slots, ended = read_layer(io, trace, layer, args.timeout, args.idle)
            print(f"Layer {layer}: {len(accepted)} matching replies, {len(slots)} distinct slots; "
                  f"{'idle boundary (completeness unverified)' if ended else 'timeout/limit (possibly incomplete)'}.",
                  file=sys.stderr)
            if not accepted or not ended:
                return 1
    return 0

def register(subs, new_file):
    for name in ("probe", "read-layers"):
        sub = subs.add_parser(name, help="Windows CH57x 1189:8840: " + (
            "request hardware layout" if name == "probe" else "read stored layer bindings (no configuration writes)"))
        sub.add_argument("target", metavar="HID-ID|USBPcapN:ADDR", help="exact vendor HID collection or physical USBPcap target")
        sub.add_argument("--timeout", type=timeout_arg, default=3.0,
                         help="reply-window and per-transfer wait in seconds (default 3)")
        sub.add_argument("--format", choices=("text", "csv", "json"), default="text", help="stdout format")
        sub.add_argument("--csv", metavar="FILE", help="write raw request/reply time series to a new CSV file")
        if name == "probe":
            sub.add_argument("--count", type=bounded_count, default=1, help="number of sequential layout requests (default 1)")
            sub.add_argument("--interval", type=probe_interval_arg, default=1.0,
                             help="seconds between successful exchanges (default 1)")
        else:
            sub.add_argument("--layer", type=int, choices=(1, 2, 3), action="append",
                             help="select layer(s) to read (repeat option; default all three)")
            sub.add_argument("--idle", type=idle_arg, default=0.4, help="end readback on an idle reply gap in seconds (default 0.4)")
        sub.set_defaults(func=run, new_file=new_file)
