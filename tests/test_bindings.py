import argparse
import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import usbwatch as u
import usbwatch_ch57x as ch
import usbwatch_bindings as b
from usbwatch_hid import HidError, collection_id

PATH = r"\\?\hid#vid_1189&pid_8840#vendor"

def baseline():
    return {(l,s): bytes((3,0xfa,s,l,1,0,0,0,0,0,1,0,((s-1)%26)+4)).ljust(65,b"\0")
            for l,s in b.ALL}

class Device:
    def __init__(self, records=None, fail=False, collateral=False):
        self.records = dict(records if records is not None else baseline())
        self.sent = []
        self.queued = []
        self.fail = fail
        self.collateral = collateral
        self.writes = []
    def __enter__(self): return self
    def __exit__(self,*exc): pass
    def send(self, packet, timeout):
        assert ch.allowed_request(packet)
        self.sent.append(packet)
        if packet == ch.layout_request():
            self.queued = [b.LAYOUT]
        else:
            self.queued = [r for (l,s),r in sorted(self.records.items(), reverse=True) if l==packet[4]]
    def receive(self, timeout):
        return self.queued.pop(0) if self.queued else None
    def program_key(self, layer, slot, code, timeout, trace):
        self.writes.append((layer,slot,code))
        if self.fail:
            return
        self.records[layer,slot] = ch.simple_key_record(layer,slot,code)
        if self.collateral:
            self.records[1,2] = ch.simple_key_record(1,2,10)

class Trace:
    def emit(self,*args,**kwargs): pass

class BindingTests(unittest.TestCase):
    def run_cli(self, device, argv):
        args = u.parser().parse_args(argv)
        with patch.object(ch,"WindowsHID"), patch.object(ch,"select_vendor",return_value=PATH), \
                patch.object(ch,"NativeVendorIO",return_value=device), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return args.func(args)
    def test_literal_sequence(self):
        expected = ["03fe010201000000000001001b","03aaaa","03fdfeff","03aaaa"]
        self.assertEqual(ch.programming_sequence(2,1,0x1b),tuple(bytes.fromhex(x).ljust(65,b"\0") for x in expected))
        for bad in [(0,1,4),(2,13,4),(1,1,0),(3,1,0xef),(3,1,True)]:
            with self.assertRaises(HidError):
                ch.programming_sequence(*bad)
        self.assertFalse(any(ch.allowed_request(r) for r in ch.programming_sequence(2,1,0x1b)))
    def test_native_program_mode_guard(self):
        io_dev = ch.NativeVendorIO(None, PATH)
        with self.assertRaises(HidError):
            io_dev.program_key(2,1,0x1b,1,Trace())
        io_dev.allow_programming = True
        with patch.object(io_dev,"_send_report") as writer, patch.object(ch.time,"sleep"):
            io_dev.program_key(2,1,0x1b,1,Trace())
            self.assertEqual([c.args[0] for c in writer.call_args_list],list(ch.programming_sequence(2,1,0x1b)))
    def test_parse_and_simple_guard(self):
        self.assertEqual(b.parse_binding("2:1:x"),(2,1,0x1b))
        for x in ("2:13:X","3:1:CTRL","0:1:A","1:1:ą"):
            with self.assertRaises(argparse.ArgumentTypeError): b.parse_binding(x)
        bad = bytearray(ch.simple_key_record(1,1,4)); bad[11] = 1
        with self.assertRaises(HidError): b.simple_code(bytes(bad))
    def test_preview_no_write(self):
        dev = Device()
        self.assertEqual(self.run_cli(dev,["bind-keys","USBPcap1:6","--bind","2:1:X","--bind","3:1:Y"]),0)
        self.assertEqual(dev.writes,[])
        self.assertEqual(len(dev.sent),4)
    def test_apply_and_restore(self):
        dev = Device()
        with tempfile.TemporaryDirectory() as tmp:
            backup = str(pathlib.Path(tmp)/"original.json")
            cmd = ["bind-keys","USBPcap1:6","--bind","2:1:X","--bind","3:1:Y","--backup",backup,"--apply"]
            self.assertEqual(self.run_cli(dev,cmd),0)
            self.assertEqual(dev.writes,[(2,1,0x1b),(3,1,0x1c)])
            self.assertEqual(len(dev.sent),12)
            before,intended = b.read_backup(backup,collection_id(PATH))
            self.assertEqual(before,baseline())
            self.assertEqual(dev.records[2,1],intended[2,1])
            with self.assertRaises(HidError): self.run_cli(dev,cmd)
            self.assertEqual(self.run_cli(dev,["restore-keys","USBPcap1:6","--backup",backup]),0)
            self.assertEqual(len(dev.writes),2)
            self.assertEqual(self.run_cli(dev,["restore-keys","USBPcap1:6","--backup",backup,"--apply"]),0)
            self.assertEqual(dev.records,baseline())
            self.assertEqual(dev.writes[-2:],[(2,1,4),(3,1,4)])
    def test_incomplete_and_non_simple_refuse(self):
        for records in (dict((k,v) for k,v in baseline().items() if k!=(3,24)),
                        dict(baseline(), **{}) ):
            if len(records)==72:
                r=bytearray(records[2,1]); r[11]=1; records[2,1]=bytes(r)
            dev = Device(records)
            with tempfile.TemporaryDirectory() as tmp:
                backup = str(pathlib.Path(tmp)/"original.json")
                with self.assertRaises(HidError):
                    self.run_cli(dev,["bind-keys","USBPcap1:6","--bind","2:1:X","--backup",backup,"--apply"])
                self.assertEqual(dev.writes,[])
                self.assertFalse(pathlib.Path(backup).exists())
    def test_stop_if_verification_fails(self):
        for flags in ({"fail":True},{"collateral":True}):
            dev=Device(**flags)
            with tempfile.TemporaryDirectory() as tmp:
                backup=str(pathlib.Path(tmp)/"original.json")
                with self.assertRaises(HidError):
                    self.run_cli(dev,["bind-keys","USBPcap1:6","--bind","2:1:X","--bind","3:1:Y","--backup",backup,"--apply"])
                self.assertEqual(len(dev.writes),1)
                self.assertTrue(pathlib.Path(backup).exists())
    def test_backup_and_restore_guards(self):
        dev=Device()
        with self.assertRaises(HidError):
            self.run_cli(dev,["bind-keys","USBPcap1:6","--bind","2:1:X","--apply"])
        self.assertFalse(dev.sent)
        with tempfile.TemporaryDirectory() as tmp:
            path=str(pathlib.Path(tmp)/"bk.json")
            args=u.parser().parse_args(["bind-keys","USBPcap1:6","--bind","2:1:X","--backup",path])
            initial=baseline(); changes=b.changes_for(initial,args.bind)
            b.write_backup(args,collection_id(PATH),initial,changes)
            with self.assertRaises(HidError): b.read_backup(path,"wrong device")
            partial=dict(initial); partial[2,1]=changes[2,1]
            self.assertEqual(b.restoration(initial,changes,partial),{(2,1):initial[2,1]})
            partial[3,2]=ch.simple_key_record(3,2,8)
            with self.assertRaises(HidError): b.restoration(initial,changes,partial)
            data=json.loads(pathlib.Path(path).read_text()); data["intended"][0]="03ef"+"00"*63
            pathlib.Path(path).write_text(json.dumps(data))
            with self.assertRaises(HidError): b.read_backup(path,collection_id(PATH))

if __name__=="__main__": unittest.main()
