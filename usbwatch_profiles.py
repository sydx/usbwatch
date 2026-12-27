"""Data-driven passive USB report decoding (no executable profile code)."""
from __future__ import annotations
import argparse
import csv
import json
from pathlib import Path
import re
import sys

SCHEMA = "usbwatch-profile-v1"
BUILTINS = Path(__file__).resolve().parent / "profiles"
EVENT_FIELDS = ("timestamp_utc", "timestamp_ns", "bus", "device", "endpoint",
                "profile", "stream", "field", "control", "layer", "event", "value", "payload_hex")

def integer(v, low, high, name):
    if type(v) is not int or not low <= v <= high:
        raise ValueError(f"{name} must be an integer in {low}..{high}")
    return v

def identifier(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value

def read_profile(ref):
    path = Path(ref)
    if not path.is_file() and re.fullmatch(r"[A-Za-z0-9_.-]+", ref):
        path = BUILTINS / (ref if ref.endswith(".json") else ref + ".json")
    with path.open(encoding="utf-8") as f:
        data = json.loads(f.read(262145))
    try:
        return validate(data)
    except (TypeError, AttributeError, KeyError) as ex:
        raise ValueError(f"Malformed device profile: {ex}") from ex

def validate(data):
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError("Unsupported profile schema.")
    identifier(data.get("id"), "profile id")
    streams = data.get("streams")
    if not isinstance(streams, list) or not 1 <= len(streams) <= 32:
        raise ValueError("Profile must define 1..32 streams.")
    stream_names = set()
    for stream in streams:
        name = identifier(stream.get("id"), "stream id")
        if name in stream_names: raise ValueError("Duplicate stream id")
        stream_names.add(name)
        integer(stream.get("endpoint"),0,255,"endpoint")
        if stream.get("direction") not in ("IN","OUT"): raise ValueError("Invalid direction")
        if stream.get("transfer") not in ("INTERRUPT","BULK","CONTROL","ISO"): raise ValueError("Invalid transfer")
        if stream.get("event") not in ("SUBMIT","COMPLETE"): raise ValueError("Invalid event")
        length = integer(stream.get("length"),1,4096,"report length")
        prefix = stream.get("prefix","")
        if not isinstance(prefix,str) or len(prefix)%2 or len(prefix)>length*2:
            raise ValueError("Invalid prefix hex")
        bytes.fromhex(prefix)
        fields = stream.get("fields")
        if not isinstance(fields,list) or not 1<=len(fields)<=64: raise ValueError("Invalid fields")
        names=set()
        for field in fields:
            name=identifier(field.get("id"),"field id")
            if name in names: raise ValueError("Duplicate field id")
            names.add(name)
            kind=field.get("kind")
            if kind not in ("set","scalar","delta"): raise ValueError("Unsupported field kind")
            offset=integer(field.get("offset"),0,length-1,"field offset")
            width=integer(field.get("width",1),1,4,"field width")
            count=integer(field.get("count",1),1,64,"field count")
            if kind!="set" and count!=1: raise ValueError("Only set fields can have multiple elements")
            if offset+width*count>length: raise ValueError("Field extends past report")
            if field.get("byteorder","little") not in ("little","big"): raise ValueError("Invalid byteorder")
            signed=field.get("signed",False)
            if type(signed) is not bool or (kind=="set" and signed): raise ValueError("Invalid signed setting")
            if "mask" in field:
                if signed: raise ValueError("Mask not supported for signed values")
                integer(field["mask"],1,(1<<(8*width))-1,"field mask")
                integer(field.get("shift",0),0,8*width-1,"field shift")
            elif "shift" in field: raise ValueError("Shift requires mask")
            ignore=field.get("ignore",[0] if kind=="set" else [])
            if not isinstance(ignore,list) or any(type(x) is not int for x in ignore): raise ValueError("Invalid ignore list")
            invalid=field.get("invalid",[])
            if not isinstance(invalid,list) or any(type(x) is not int for x in invalid): raise ValueError("Invalid invalid-value list")
            mappings=field.get("map",{})
            if not isinstance(mappings,dict): raise ValueError("Invalid value map")
            for key,label in mappings.items():
                if not re.fullmatch(r"-?\d+",key) or str(int(key))!=key: raise ValueError("Mapping keys must be canonical decimal integers")
                if not isinstance(label,dict): raise ValueError("Invalid mapping")
                identifier(label.get("control"),"control")
                if label.get("layer") is not None: integer(label["layer"],1,255,"layer")
    programming=data.get("programming")
    if programming is not None:
        if not isinstance(programming,dict): raise ValueError("Invalid programming profile")
        identifier(programming.get("adapter"),"adapter id")
        controls=programming.get("controls")
        if not isinstance(controls,dict) or not controls: raise ValueError("Invalid programming controls")
        for name,slot in controls.items():
            identifier(name,"control")
            integer(slot,1,255,"slot")
        if len(set(controls.values()))!=len(controls): raise ValueError("Repeated programming slot")
    return data

class Decoder:
    def __init__(self,profile):
        self.profile=profile
        self.state={}
    def feed(self,p):
        # Invalid, incomplete and errored transfers never update state.
        if p.truncated or (p.status_valid and p.status!=0): return
        for stream in self.profile["streams"]:
            if (p.endpoint,p.direction,p.transfer,p.event,len(p.payload)) != (
                stream["endpoint"],stream["direction"],stream["transfer"],stream["event"],stream["length"]):
                continue
            if not p.payload.startswith(bytes.fromhex(stream.get("prefix",""))): continue
            for field in stream["fields"]:
                key=(p.bus,p.device,stream["id"],field["id"])
                width=field.get("width",1)
                values=[]
                for i in range(field.get("count",1)):
                    off=field["offset"]+i*width
                    value=int.from_bytes(p.payload[off:off+width],field.get("byteorder","little"),signed=field.get("signed",False))
                    if "mask" in field: value=(value&field["mask"])>>field.get("shift",0)
                    values.append(value)
                if any(v in field.get("invalid",[]) for v in values): continue
                kind=field["kind"]
                ignore=field.get("ignore",[0] if kind=="set" else [])
                if kind=="set":
                    current=set(values)-set(ignore)
                    previous=self.state.get(key,set())
                    events=[("release",v) for v in sorted(previous-current)]+[("press",v) for v in sorted(current-previous)]
                    self.state[key]=current
                elif kind=="delta":
                    events=[("delta",values[0])] if values[0] not in ignore and values[0]!=0 else []
                else:
                    previous=self.state.get(key)
                    self.state[key]=values[0]
                    events=[("value",values[0])] if previous!=values[0] and values[0] not in ignore else []
                for event,value in events:
                    label=field.get("map",{}).get(str(value),{})
                    yield dict(timestamp_utc=p.stamp(),timestamp_ns=p.timestamp_ns,bus=p.bus,device=p.device,
                               endpoint=f"0x{p.endpoint:02x}",profile=self.profile["id"],stream=stream["id"],
                               field=field["id"],control=label.get("control",field["id"]),
                               layer=label.get("layer","") or "",event=event,value=value,payload_hex=p.payload.hex())

def event_text(row):
    layer=f" layer={row['layer']}" if row["layer"]!="" else ""
    return f"{row['timestamp_utc']} {row['bus']}:{row['device']} {row['control']} {row['event']} value={row['value']}{layer}"

def profile_list(args):
    for path in sorted(BUILTINS.glob("*.json")):
        p=read_profile(str(path))
        print(f"{p['id']}\t{p.get('description','')}")
    return 0

def profile_show(args):
    print(json.dumps(read_profile(args.profile),indent=2))
    return 0

def register(subs):
    p=subs.add_parser("profiles",help="list built-in declarative device profiles")
    p.set_defaults(func=profile_list)
    p=subs.add_parser("show-profile",help="display and validate a built-in or JSON device profile")
    p.add_argument("profile")
    p.set_defaults(func=profile_show)
