import contextlib
import csv
import ctypes as C
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import usbwatch as u
import usbwatch_ch57x as ch
import usbwatch_hid as h
import usbwatch_topology as topo

PATH = r"\\?\hid#vid_1189&pid_8840#vendor"
IDENT = h.collection_id(PATH)

def report(*prefix):
    return bytes(prefix).ljust(65, b"\0")

def info(path=PATH, **extra):
    d = {"path":path, "collection":h.collection_id(path), "vid_pid":"1189:8840",
         "usage_page":0xff00, "usage":1, "reports":{
             "input":{"max_bytes":65, "report_ids":[3]},
             "output":{"max_bytes":65, "report_ids":[3]},
             "feature":{"max_bytes":0, "report_ids":[]}}}
    d.update(extra)
    return d

class Recorder:
    def __init__(self):
        self.rows = []
    def emit(self, *args, **fields):
        self.rows.append((args, fields))

class Device:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.sent = []
    def send(self, packet, timeout):
        assert ch.allowed_request(packet)
        self.sent.append(packet)
    def receive(self, timeout):
        return next(self.replies, None)

class CH57xTests(unittest.TestCase):
    def test_report_allowlist(self):
        probe = ch.layout_request()
        self.assertEqual(probe, report(3, 0xfb, 0xfb, 0xfb))
        for layer in (1, 2, 3):
            self.assertEqual(ch.layer_request(layer), report(3, 0xfa, 15, 3, layer))
            self.assertTrue(ch.allowed_request(ch.layer_request(layer)))
        for invalid in (report(3, 0xfe), report(3, 0xef), report(3, 0xfc),
                        report(3, 0xfa, 15, 3, 4), probe[:-1],
                        report(3, 0xfb, 0xfb, 0xfb, 1)):
            self.assertFalse(ch.allowed_request(invalid))
        with self.assertRaises(h.HidError):
            ch.layer_request(0)
        device = ch.NativeVendorIO(None, PATH)
        with self.assertRaises(h.HidError):
            device.send(report(3,0xfe),1)

    def test_layout_decode_and_guard(self):
        response = report(3,0xfb,12,0,2,255)
        layout = ch.decode_layout(response)
        self.assertEqual((layout.keys,layout.knobs,layout.kind_byte), (12,0,2))
        self.assertEqual(layout.raw,response)
        for invalid in (report(3,0xfa,1,1), report(3,0xfb,0,0),
                        report(3,0xfb,16,2), report(3,0xfb,12,4),
                        b"\x03\xfb\x0c\x00"):
            with self.assertRaises(h.HidError):
                ch.decode_layout(invalid)

    def test_binding_decode(self):
        data = bytearray(report(3,0xfa,4,2,1))
        data[10:15] = bytes([2,0,4,1,5])
        binding = ch.decode_binding(bytes(data))
        self.assertEqual(binding["slot"],4)
        self.assertEqual(binding["stored_layer"],2)
        self.assertEqual(binding["binding"],"00:04 01:05")
        data[10] = 255
        self.assertIn("first 18",ch.decode_binding(bytes(data))["binding"])
        data = bytearray(report(3,0xfa,16,1,2))
        data[11:13] = b"\xea\x00"
        self.assertEqual(ch.decode_binding(bytes(data))["binding"],"consumer_usage=0x00EA")
        with self.assertRaises(h.HidError):
            ch.decode_binding(report(3,0xfb,1,1))

    def test_selection_exact_vendor(self):
        self.assertTrue(ch.is_vendor_collection(info()))
        for wrong in ({"vid_pid":"1234:5678"}, {"usage_page":1}, {"usage":2},
                      {"error":"removed"}, {"reports":{"input":{"max_bytes":65,"report_ids":[3]}}}):
            self.assertFalse(ch.is_vendor_collection(info(**wrong)))
        class FakeAPI:
            def paths(self):
                return [PATH, PATH+"other", PATH+"keyboard"]
            def select(self, selector):
                return PATH
            def describe_one(self, path):
                return info(path, usage_page=1 if path.endswith("keyboard") else 0xff00)
        class FakeTopo:
            def snapshot(self, roots):
                self.roots = roots
                return [topo.Port("USBPcap1:6","1189:8840","key")],[]
            def correlate(self, i, p):
                return ("USBPcap1:6","driver-key") if i["path"] == PATH else ("USBPcap1:7","driver-key")
        self.assertEqual(ch.select_vendor(FakeAPI(), IDENT),PATH)
        with patch.object(ch,"WindowsTopology",return_value=FakeTopo()):
            self.assertEqual(ch.select_vendor(FakeAPI(),"USBPcap1:6"),PATH)
            with self.assertRaises(h.HidError):
                ch.select_vendor(FakeAPI(),"USBPcap1:8")

    def test_probe_raw_and_changes(self):
        first = report(3,0xfb,12,0,2,1)
        third = report(3,0xfb,12,0,2,3)
        other = report(3,0xfa,4,1,1)
        dev = Device([other,first,first,third])
        log = Recorder()
        result = ch.layout_exchange(dev,log,1,1)
        self.assertEqual(result.raw,first)
        result = ch.layout_exchange(dev,log,2,1,result.raw)
        result = ch.layout_exchange(dev,log,3,1,result.raw)
        self.assertEqual(result.raw,third)
        self.assertEqual(dev.sent,[ch.layout_request()]*3)
        good = [fields["changed"] for args,fields in log.rows if args[3] == "ok"]
        self.assertEqual(good,["",0,1])
        self.assertTrue(any(args[3]=="unexpected" and args[4]==other for args,_ in log.rows))
        self.assertIsNone(ch.layout_exchange(Device([]),Recorder(),1,1))

    def test_read_layers_wrong_layer_out_of_order(self):
        a = report(3,0xfa,5,2,1)
        b = report(3,0xfa,2,2,1)
        stale = report(3,0xfa,1,1,1)
        dev = Device([a, stale, b, None])
        log = Recorder()
        accepted, slots, ended = ch.read_layer(dev, log,2,1,0.1)
        self.assertEqual(accepted,[a,b])
        self.assertEqual(slots,{2,5})
        self.assertTrue(ended)
        self.assertEqual(dev.sent,[ch.layer_request(2)])
        self.assertTrue(any(args[3]=="other-layer" for args,_ in log.rows))
        self.assertEqual(ch.read_layer(Device([]),Recorder(),1,1,0.1),([],set(),False))
        accepted, slots, ended = ch.read_layer(Device([a]*ch.MAX_REPLY_REPORTS), Recorder(),2,1,0.1)
        self.assertFalse(ended)

    def test_native_abi_and_cancel_wait(self):
        self.assertEqual(C.sizeof(ch.OVERLAPPED),32 if C.sizeof(C.c_void_p)==8 else 20)
        dev = ch.NativeVendorIO(None,PATH)
        dev.api = type("API",(),{"close":lambda self,event: calls.append(("close",event))})()
        dev.handle, dev._write_safe = 10,True
        calls = []
        dev.make_event = lambda *args:99
        def start(*args):
            calls.append(("start",))
            return 0
        dev.get_result_ex = lambda *args:0
        dev.cancel = lambda *args:calls.append(("cancel",)) or True
        dev.get_result = lambda *args:calls.append(("wait",args[-1])) or False
        with patch.object(C,"get_last_error",side_effect=[ch.ERROR_IO_PENDING,ch.WAIT_TIMEOUT],create=True):
            with self.assertRaises(ch.ReplyTimeout):
                dev._transfer(start,(C.c_ubyte*65)(),0.25)
        self.assertEqual(calls,[("start",),("cancel",),("wait",1),("close",99)])

    def test_cli_probe_csv(self):
        reply = report(3,0xfb,12,0,2)
        class FakeIO(Device):
            def __enter__(self): return self
            def __exit__(self,*exc): pass
        fake = FakeIO([reply,reply])
        with tempfile.TemporaryDirectory() as tmp:
            dest = pathlib.Path(tmp)/"probe.csv"
            args = u.parser().parse_args(["probe",IDENT,"--count","2","--interval","0.5","--format","csv","--csv",str(dest)])
            out = io.StringIO()
            with patch.object(ch,"WindowsHID"),patch.object(ch,"select_vendor",return_value=PATH), \
                    patch.object(ch,"NativeVendorIO",return_value=fake),patch.object(ch.time,"sleep"), \
                    contextlib.redirect_stdout(out),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(args.func(args),0)
            shown = list(csv.DictReader(io.StringIO(out.getvalue())))
            with dest.open(newline="") as file:
                saved = list(csv.DictReader(file))
            self.assertEqual(shown,saved)
            self.assertEqual([r["direction"] for r in saved],["OUT","IN","OUT","IN"])
            self.assertEqual(saved[-1]["changed"],"0")
            self.assertEqual(saved[1]["keys"],"12")

    def test_cli_read_guard_and_layer_selection(self):
        class FakeIO(Device):
            def __enter__(self): return self
            def __exit__(self,*exc): pass
        for replies,expected,status in (
            ([],[ch.layout_request()],1),
            ([report(3,0xfb,12,0,2),report(3,0xfa,1,3,1),None],
              [ch.layout_request(),ch.layer_request(3)],0)):
            fake = FakeIO(replies)
            args = u.parser().parse_args(["read-layers",IDENT,"--layer","3","--format","json"])
            out = io.StringIO()
            with patch.object(ch,"WindowsHID"),patch.object(ch,"select_vendor",return_value=PATH), \
                 patch.object(ch,"NativeVendorIO",return_value=fake), \
                 contextlib.redirect_stdout(out),contextlib.redirect_stderr(io.StringIO()):
                if status:
                    with self.assertRaises(h.HidError):
                        args.func(args)
                else:
                    self.assertEqual(args.func(args),status)
            self.assertEqual(fake.sent,expected)

if __name__ == "__main__":
    unittest.main()
