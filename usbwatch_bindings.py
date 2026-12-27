"""Conservative binding editor for the verified 1189:8840 12+2 CH57x layout."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys

import usbwatch_ch57x as ch
from usbwatch_hid import HidError, collection_id

SCHEMA = "usbwatch-ch57x-keys-v1"
LAYOUT = bytes.fromhex("03fb0c0200").ljust(ch.REPORT_BYTES, b"\0")
ALL = {(l, s) for l in (1, 2, 3) for s in range(1, 25)}


def parse_binding(text):
    m = re.fullmatch(r"([123]):(1[0126789]|2[01]|[1-9]):([a-zA-Z0-9]+)", text)
    if not m:
        raise argparse.ArgumentTypeError("expected LAYER:SLOT:KEY, e.g. 2:1:X")
    try:
        return int(m[1]), int(m[2]), ch.key_code(m[3])
    except HidError as ex:
        raise argparse.ArgumentTypeError(str(ex)) from ex


def simple_code(record):
    if len(record) != ch.REPORT_BYTES:
        raise HidError("Malformed binding.")
    layer, slot, code = record[3], record[2], record[12]
    if record != ch.simple_key_record(layer, slot, code):
        raise HidError(f"Layer {layer}, slot {slot} is not a canonical supported unmodified single-key binding; refusing to replace it.")
    return code


def snapshot(io, trace, args):
    layout = ch.layout_exchange(io, trace, 1, args.timeout)
    if layout is None or layout.raw != LAYOUT:
        raise HidError("Programming requires the exact verified 12-key/2-knob layout reply (kind 0).")
    records = {}
    for layer in (1, 2, 3):
        replies, slots, ended = ch.read_layer(io, trace, layer, args.timeout, args.idle)
        if not ended or len(replies) != 24 or slots != set(range(1, 25)):
            raise HidError(f"Incomplete or duplicate readback for layer {layer}; expected exactly slots 1..24.")
        for report in replies:
            records[(layer, report[2])] = report
    if records.keys() != ALL:
        raise HidError("Incomplete configuration snapshot.")
    return records


def changes_for(records, requested):
    changes = {}
    for layer, slot, code in requested:
        k = layer, slot
        if k in changes:
            raise HidError(f"Duplicate binding for layer {layer}, slot {slot}.")
        simple_code(records[k])
        changes[k] = ch.simple_key_record(layer, slot, code)
    return changes


def unique_bindings(records, slots):
    # Keep the first occurrence of each existing signature; allocate only
    # collisions from the remaining supported plain keyboard usages.
    if set(slots) != ch.PHYSICAL_SLOTS:
        raise HidError("Unique allocation requires all 18 verified physical actions.")
    keys = [(layer,slot) for layer in (1,2,3) for slot in sorted(slots)]
    used = set()
    assigned = {}
    for key in keys:
        code = simple_code(records[key])
        if code not in used:
            assigned[key] = code
            used.add(code)
    available = iter(c for c in ch.KEY_CODES if c not in used)
    for key in keys:
        if key not in assigned:
            assigned[key] = next(available)
    return [(l,s,assigned[l,s]) for l,s in keys]

def write_backup(args, ident, initial, changes):
    data = dict(schema=SCHEMA, collection=ident, vid_pid=ch.VID_PID, layout=LAYOUT.hex(),
                records=[r.hex() for _, r in sorted(initial.items())],
                intended=[r.hex() for _, r in sorted(changes.items())])
    # Exclusive creation; flush durable data before the first mutation.
    with args.new_file(args.backup, False) as file:
        json.dump(data, file, indent=2)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    print(f"Backup saved: {args.backup} (72 readable binding records).", file=sys.stderr)


def read_backup(path, ident):
    try:
        with open(path, encoding="utf-8") as file:
            data = json.loads(file.read(65537))
        if not isinstance(data, dict) or (data.get("schema"), data.get("collection"), data.get("vid_pid"), data.get("layout")) != (SCHEMA, ident, ch.VID_PID, LAYOUT.hex()):
            raise ValueError("backup schema, collection or layout does not match")
        initial, changes = {}, {}
        for name, dest in (("records", initial), ("intended", changes)):
            items = data[name]
            if not isinstance(items, list) or len(items) > 72:
                raise ValueError("invalid record array")
            for item in items:
                if not isinstance(item, str) or len(item) != 130:
                    raise ValueError("invalid record hex length")
                r = bytes.fromhex(item)
                if len(r) != ch.REPORT_BYTES or r[:2] != b"\x03\xfa":
                    raise ValueError("invalid report framing")
                key = r[3], r[2]
                if key not in ALL or key in dest:
                    raise ValueError("invalid or repeated slot")
                dest[key] = r
        if initial.keys() != ALL or not changes:
            raise ValueError("incomplete backup or empty change set")
        for k, r in changes.items():
            simple_code(initial[k])
            simple_code(r)
        return initial, changes
    except (ValueError, KeyError, TypeError) as e:
        raise HidError(f"Invalid or incompatible backup: {e}") from e


def restoration(initial, intended, current):
    # Accept interrupted transactions: each edited slot may be at either
    # original or planned value, but never overwrite intervening edits.
    for k in sorted(ALL):
        legal = [initial[k]]
        if k in intended:
            legal.append(intended[k])
        if current[k] not in legal:
            raise HidError(f"Unexpected state at layer {k[0]}, slot {k[1]}; no restoration attempted.")
    return {k: initial[k] for k in intended}


def program(io, trace, args, initial, changes):
    expected = dict(initial)
    for (layer, slot), target in sorted(changes.items()):
        k = layer, slot
        if expected[k] == target:
            continue
        code = simple_code(target)
        print(f"Programming layer {layer}, slot {slot}; then verifying all 72 records.", file=sys.stderr)
        try:
            io.program_key(layer, slot, code, args.timeout, trace)
            expected[k] = target
            actual = snapshot(io, trace, args)
            if actual != expected:
                wrong = [f"{l}:{s}" for l, s in sorted(ALL) if actual[(l,s)] != expected[(l,s)]]
                raise HidError("Readback differs from expected at " + ", ".join(wrong))
        except BaseException:
            print("Stopped during programming or verification. State may be partially changed; keep the backup. Do not retry blindly.", file=sys.stderr)
            raise
        print(f"Verified layer {layer}, slot {slot}; all other readable records unchanged.", file=sys.stderr)


def run(args):
    restore = args.command in ("restore-keys","restore-config")
    if args.apply and not args.backup:
        raise HidError("--apply requires --backup FILE; no reports sent.")
    if args.backup and args.csv and pathlib.Path(args.backup).resolve() == pathlib.Path(args.csv).resolve():
        raise HidError("Backup and trace must use different files.")
    if not restore and args.backup and os.path.lexists(args.backup):
        raise HidError("Backup path already exists. Choose a new file; no reports sent.")
    api = ch.WindowsHID()
    path = ch.select_vendor(api, args.target)
    ident = collection_id(path)
    saved = read_backup(args.backup, ident) if restore else None
    print(f"Selected {ident}. Close any other configuration application. Do not press keypad buttons during this operation.", file=sys.stderr)
    with ch.NativeVendorIO(api, path, allow_programming=args.apply) as io, ch.Trace(args, ident, ch.parse_target(args.target)) as trace:
        initial = snapshot(io, trace, args)
        requested = unique_bindings(initial, args.unique_slots) if getattr(args, "unique_slots", None) else getattr(args, "bind", None)
        changes = restoration(*saved, initial) if restore else changes_for(initial, requested)
        for k, target in sorted(changes.items()):
            old = ch.key_name(simple_code(initial[k]))
            new = ch.key_name(simple_code(target))
            print(f"Layer {k[0]}, slot {k[1]}: {old} -> {new}" + (" (unchanged)" if old == new else ""), file=sys.stderr)
        if not args.apply:
            print("Preview only; no programming reports sent. Add --apply to commit.", file=sys.stderr)
            return 0
        if not restore:
            write_backup(args, ident, initial, changes)
        program(io, trace, args, initial, changes)
        print("All requested bindings verified.", file=sys.stderr)
    return 0


def register(subs, new_file):
    for name in ("bind-keys", "restore-keys"):
        p = subs.add_parser(name, help=("preview or program single-key CH57x physical key bindings" if name == "bind-keys" else "preview or restore changed keys from a binding backup"))
        p.add_argument("target", metavar="HID-ID|USBPcapN:ADDR")
        if name == "bind-keys":
            p.add_argument("--bind", action="append", required=True, type=parse_binding, metavar="LAYER:SLOT:KEY", help="repeat for each key to edit")
        p.add_argument("--backup", required=name == "restore-keys", metavar="FILE", help="new backup JSON" if name == "bind-keys" else "original backup JSON")
        p.add_argument("--apply", action="store_true", help="commit changes; default is read-only preview")
        p.add_argument("--timeout", type=ch.timeout_arg, default=3.0)
        p.add_argument("--idle", type=ch.idle_arg, default=0.4)
        p.add_argument("--format", choices=("text", "csv", "json"), default="text")
        p.add_argument("--csv", metavar="FILE", help="new raw request/reply trace")
        p.set_defaults(func=run, new_file=new_file)
