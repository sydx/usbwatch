import contextlib
import csv
import io
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch
import usbwatch as u
import usbwatch_profiles as p
import usbwatch_ch57x as ch
import usbwatch_bindings as b
import usbwatch_adapters as a
from test_bindings import Device, PATH, baseline
from test_usbwatch import pcap, usbmon

def report(raw,ep=130,dev=5,status=0):
    return u.decode_packet(220,"<",1700000000000000000,
                           usbmon(dev=dev,ep=ep,typ=1,payload=raw,status=status),False)

def key(*codes):
    return bytes([1,0,0,*codes]).ljust(9,b"\0")

class ProfilesTests(unittest.TestCase):
    def test_key_state_and_invalid_reports(self):
        d=p.Decoder(p.read_profile("ch57x-12x2"))
        def feed(raw,**kwargs): return list(d.feed(report(raw,**kwargs)))
        self.assertEqual([(r["control"],r["event"]) for r in feed(key(4))],[("U1","press")])
        self.assertEqual(feed(key(4)),[])
        self.assertEqual(feed(key(1)),[])
        self.assertEqual(feed(key(5),status=-1),[])
        self.assertEqual(feed(key(5),ep=131),[])
        self.assertEqual([(r["control"],r["event"]) for r in feed(key(5))],[("U1","release"),("U2","press")])
        self.assertEqual([(r["control"],r["event"]) for r in feed(key(5),dev=6)],[("U2","press")])
        self.assertEqual([(r["control"],r["event"]) for r in feed(key())],[("U2","release")])
        self.assertEqual([(r["control"],r["event"]) for r in feed(key(32))],[("upper.cw","press")])
    def test_unrelated_sensor_and_bitfield(self):
        d=p.Decoder(p.read_profile("example-sensor"))
        def feed(raw):return [(r["event"],r["value"]) for r in d.feed(report(raw,ep=129))]
        self.assertEqual(feed(bytes([1,2,1,255])),[("value",258),("delta",-1)])
        self.assertEqual(feed(bytes([1,2,1,255])),[("delta",-1)])
        self.assertEqual(feed(bytes([1,0,2,0])),[("value",512)])
        profile=p.read_profile("example-sensor")
        profile["streams"][0]["fields"][0].update(mask=0xff00,shift=8)
        d=p.Decoder(p.validate(profile))
        self.assertEqual(feed(bytes([1,2,3,0])),[("value",3)])
    def test_profile_validation(self):
        d=p.read_profile("example-sensor")
        d["streams"][0]["fields"][0]["offset"]=4
        with self.assertRaises(ValueError):p.validate(d)
        with tempfile.TemporaryDirectory() as tmp:
            f=pathlib.Path(tmp)/"bad.json"
            f.write_text(json.dumps({"schema":p.SCHEMA,"id":"bad","streams":[42]}))
            with self.assertRaises(ValueError):p.read_profile(str(f))
    def test_replay_preserves_raw_and_events_csv(self):
        raw=[key(4),key(4),key(),key(32),key()]
        blob=pcap(220,[usbmon(ep=130,typ=1,payload=x) for x in raw])
        with tempfile.TemporaryDirectory() as tmp:
            dest=pathlib.Path(tmp)
            r=dest/"raw.csv"; e=dest/"events.csv"
            args=u.parser().parse_args(["replay","unused","--target","2:5","--profile","ch57x-12x2",
                                        "--format","events","--csv",str(r),"--events",str(e)])
            stats=u.Stats()
            with contextlib.ExitStack() as stack,contextlib.redirect_stdout(io.StringIO()) as console:
                u.consume(io.BytesIO(blob),args,lambda _:True,stats,stack)
            self.assertIn("upper.cw press",console.getvalue())
            with r.open() as f: self.assertEqual(len(list(csv.DictReader(f))),5)
            with e.open() as f: events=list(csv.DictReader(f))
            self.assertEqual([(x["control"],x["event"]) for x in events],[("U1","press"),("U1","release"),("upper.cw","press"),("upper.cw","release")])
            self.assertEqual(stats.logical,4)
    def test_adapter_named_command(self):
        args=u.parser().parse_args(["configure","USBPcap1:6","--profile","ch57x-12x2","--bind","2:upper.cw:F13"])
        with patch.object(b,"run",return_value=0) as run:
            self.assertEqual(a.dispatch(args),0)
            self.assertEqual(run.call_args.args[0].bind,[(2,16,0x68)])
        args=u.parser().parse_args(["configure","USBPcap1:6","--profile","example-sensor","--bind","2:foo:A"])
        with self.assertRaises(b.HidError): a.dispatch(args)
    def test_unique_plan_and_keys(self):
        records=baseline()
        plan=b.unique_bindings(records,ch.PHYSICAL_SLOTS)
        self.assertEqual(len(plan),54)
        self.assertEqual(len({x[2] for x in plan}),54)
        self.assertEqual(b.changes_for(records,plan)[1,1],records[1,1])
        for code in ch.KEY_CODES:self.assertEqual(ch.key_code(ch.key_name(code)),code)
        with self.assertRaises(b.HidError):b.unique_bindings(records,{1})
    def test_export_ambiguous_and_unique(self):
        records=baseline()
        records[2,1]=ch.simple_key_record(2,1,27)
        records[3,1]=ch.simple_key_record(3,1,28)
        with tempfile.TemporaryDirectory() as tmp:
            out=pathlib.Path(tmp)/"actual.json"
            args=u.parser().parse_args(["export-profile","USBPcap1:6","--profile","ch57x-12x2","--output",str(out)])
            fake=Device(records)
            with patch.object(ch,"WindowsHID"),patch.object(ch,"select_vendor",return_value=PATH),patch.object(ch,"NativeVendorIO",return_value=fake),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(a.dispatch(args),0)
            exported=p.read_profile(str(out))
            mapping=exported["streams"][0]["fields"][0]["map"]
            self.assertEqual(mapping["4"],{"control":"U1","layer":1})
            self.assertEqual(mapping["5"],{"control":"U2"})
            self.assertEqual(mapping["27"],{"control":"U1","layer":2})
            self.assertEqual(fake.writes,[])
