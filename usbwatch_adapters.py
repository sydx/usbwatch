"""Optional, allowlisted configuration adapters behind a generic CLI.

A profile declares the adapter and names its controls. It cannot supply
executable code, arbitrary output reports, or bypass hardware validation.
"""
from __future__ import annotations
import copy
import json
import re
from pathlib import Path
import sys

import usbwatch_profiles as profiles
from usbwatch_hid import HidError

class CH57xAdapter:
    id = "ch57x-standard-12x2"

    def validate(self, profile):
        import usbwatch_ch57x as ch
        controls = profile["programming"]["controls"]
        if not set(controls.values()).issubset(ch.PHYSICAL_SLOTS):
            raise HidError("Profile control references an unsupported physical slot.")
        return controls

    def configure(self, args, profile):
        import usbwatch_bindings as bindings
        import usbwatch_ch57x as ch
        controls = self.validate(profile)
        if args.unique:
            args.unique_slots = set(controls.values())
            args.bind = None
        else:
            args.bind = []
            for text in args.named_bind:
                m=re.fullmatch(r"([123]):([A-Za-z0-9_.-]+):([A-Za-z0-9]+)",text)
                if not m or m[2] not in controls:
                    raise HidError(f"Unknown or invalid binding {text!r}; expected LAYER:CONTROL:KEY.")
                args.bind.append((int(m[1]),controls[m[2]],ch.key_code(m[3])))
        return bindings.run(args)

    def restore(self, args, profile):
        self.validate(profile)
        import usbwatch_bindings as bindings
        return bindings.run(args)

    def export(self, args, profile):
        import usbwatch_bindings as bindings
        import usbwatch_ch57x as ch
        controls = self.validate(profile)
        updated=copy.deepcopy(profile)
        # Only regenerate the observed keyboard array mapping. Refuse
        # incompatible decoding layouts rather than editing other fields.
        fields=[f for stream in updated["streams"]
                if (stream["endpoint"],stream["direction"],stream["transfer"],stream["event"],
                    stream["length"],stream.get("prefix",""))==(130,"IN","INTERRUPT","COMPLETE",9,"01")
                for f in stream["fields"]
                if f["kind"]=="set" and f["offset"]==3 and f.get("width",1)==1 and f.get("count",1)==6
                and "mask" not in f and not f.get("signed",False)]
        if len(fields)!=1:
            raise HidError("Adapter requires exactly one compatible keyboard array field to export.")
        if args.csv and Path(args.output).resolve()==Path(args.csv).resolve():
            raise HidError("Output profile and trace must be different files.")
        if Path(args.output).exists() or Path(args.output).is_symlink():
            raise HidError("Output profile already exists.")
        api=ch.WindowsHID()
        path=ch.select_vendor(api,args.target)
        ident=ch.collection_id(path)
        with ch.NativeVendorIO(api,path) as io, ch.Trace(args,ident,ch.parse_target(args.target)) as trace:
            records=bindings.snapshot(io,trace,args)
        # A code found in multiple layers is either unambiguous as a physical
        # control (layer unknown) or ambiguous even as a control.
        occurrences={}
        # Include every physically present slot, even ones omitted by a
        # custom subset profile, so partial profiles don't claim uniqueness.
        names={v:k for k,v in controls.items()}
        for (layer,slot),record in sorted(records.items()):
            if slot not in ch.PHYSICAL_SLOTS: continue
            try:
                code=bindings.simple_code(record)
            except HidError:
                # A macro could emit the same keycode. Refuse export instead
                # of publishing potentially false unique logical signatures.
                raise HidError(f"Unsupported binding at layer {layer}, slot {slot}; cannot generate a reliable map.")
            occurrences.setdefault(code,[]).append((layer,names.get(slot,f"slot.{slot}")))
        mapping={}
        for code,items in occurrences.items():
            candidates={name for _,name in items}
            row={"control":next(iter(candidates)) if len(candidates)==1 else "ambiguous"}
            if len(items)==1: row["layer"]=items[0][0]
            mapping[str(code)]=row
        fields[0]["map"]=mapping
        updated["description"]="Observed single-key bindings exported from the selected device. Layer is included only for unique signatures."
        profiles.validate(updated)
        with args.new_file(args.output,False) as file:
            json.dump(updated,file,indent=2)
            file.write("\n")
        print(f"Exported {len(mapping)} observed key signatures to {args.output}.",file=sys.stderr)
        return 0

ADAPTERS={CH57xAdapter.id:CH57xAdapter()}

def dispatch(args):
    profile=profiles.read_profile(args.profile)
    adapter_id=(profile.get("programming") or {}).get("adapter")
    if adapter_id not in ADAPTERS:
        raise HidError("This profile has no supported configuration adapter. Passive decoding is still available.")
    adapter=ADAPTERS[adapter_id]
    return {"configure":adapter.configure,"restore-config":adapter.restore,
            "export-profile":adapter.export}[args.command](args,profile)

def register(subs,new_file):
    from usbwatch_ch57x import timeout_arg,idle_arg
    for name in ("configure","restore-config","export-profile"):
        p=subs.add_parser(name,help={
            "configure":"preview or apply logical control bindings through a supported adapter",
            "restore-config":"preview or restore a prior configuration transaction",
            "export-profile":"read hardware bindings and save an updated passive decoding profile"}[name])
        p.add_argument("target")
        p.add_argument("--profile",required=True,metavar="NAME|FILE")
        p.add_argument("--timeout",type=timeout_arg,default=3.0)
        p.add_argument("--idle",type=idle_arg,default=0.4)
        p.add_argument("--format",choices=("text","json","csv"),default="text")
        p.add_argument("--csv",metavar="FILE")
        if name=="configure":
            modes=p.add_mutually_exclusive_group(required=True)
            modes.add_argument("--bind",dest="named_bind",action="append",metavar="LAYER:CONTROL:KEY")
            modes.add_argument("--unique",action="store_true",help="allocate distinct signatures to every supported physical action and layer")
        if name=="export-profile":
            p.add_argument("--output",required=True,metavar="FILE")
        else:
            p.add_argument("--backup",required=name=="restore-config",metavar="FILE")
            p.add_argument("--apply",action="store_true")
        p.set_defaults(func=dispatch,new_file=new_file)
