import argparse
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
import usbwatch_hid as h

PATH = r"\\?\hid#vid_1234&pid_abcd&mi_01#example&col02"
IDENT = h.collection_id(PATH)

def capabilities(ids=(1, 7), length=9):
    return {"usage_page": 0xff00, "usage": 1, "reports": {
        "input": {"max_bytes": 9, "report_ids": [1], "controls": []},
        "output": {"max_bytes": 0, "report_ids": [], "controls": []},
        "feature": {"max_bytes": length, "report_ids": list(ids), "controls": []},
    }}

class FakeClock:
    def __init__(self):
        self.t = 0
    def now(self):
        return self.t
    def wall(self):
        return 1700000000000000000 + self.t
    def sleep(self, s):
        self.t += round(s * 1e9)

class HIDTests(unittest.TestCase):
    def test_abi_layout(self):
        self.assertEqual(C.sizeof(h.GUID), 16)
        self.assertEqual(C.sizeof(h.HID_ATTRIBUTES), 12)
        self.assertEqual(C.sizeof(h.HIDP_CAPS), 64)
        for c in (h.HIDP_VALUE_CAPS, h.HIDP_BUTTON_CAPS):
            self.assertEqual(C.sizeof(c), 72)
            self.assertEqual(c.ReportID.offset, 2)
            self.assertEqual(c.UsageData.offset, 56)
        self.assertEqual(h.HIDP_VALUE_CAPS.BitSize.offset, 18)
        self.assertEqual(h.HIDP_VALUE_CAPS.LogicalMin.offset, 40)

    def test_selection_ids_and_filter(self):
        self.assertEqual(IDENT, h.collection_id(PATH.upper()))
        self.assertNotEqual(IDENT, h.collection_id(PATH + "other"))
        self.assertEqual(h.path_vid_pid(PATH), "1234:ABCD")
        api = h.WindowsHID.__new__(h.WindowsHID)
        api.paths = lambda: [PATH, PATH + "other"]
        self.assertEqual(api.select(IDENT.lower()), PATH)
        for x in ("USBPcap1:6", "1234:ABCD", "HID-0000"):
            with self.assertRaises(h.HidError):
                api.select(x)

    def test_args(self):
        self.assertEqual(h.report_id_arg("0xFF"), 255)
        self.assertEqual(h.report_id_arg("0"), 0)
        self.assertEqual(h.report_id_arg("01"), 1)
        self.assertEqual(h.vid_pid_arg("1234:abcd"), "1234:ABCD")
        self.assertEqual(h.interval_arg("0.25"), 0.25)
        for value in ("256", "-1", "zzz"):
            with self.assertRaises(argparse.ArgumentTypeError):
                h.report_id_arg(value)
        for value in ("nan", "inf", "0", "0.1", "61"):
            with self.assertRaises(argparse.ArgumentTypeError):
                h.interval_arg(value)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            u.parser().parse_args(["query", IDENT])

    def test_native_capability_arrays(self):
        api = h.WindowsHID.__new__(h.WindowsHID)
        calls = []
        def get_pp(handle, ptr):
            C.cast(ptr, C.POINTER(h.PTR))[0] = 123
            return 1
        def free_pp(ptr):
            calls.append("free")
            return 1
        def get_caps(ptr, p):
            c = C.cast(p, C.POINTER(h.HIDP_CAPS)).contents
            c.UsagePage, c.Usage = 0xff00, 1
            c.InputReportByteLength = 9
            c.FeatureReportByteLength = 17
            c.NumberFeatureButtonCaps = 1
            c.NumberFeatureValueCaps = 2
            return h.HIDP_STATUS_SUCCESS
        def get_buttons(rt, arr, n, pp):
            self.assertEqual(rt, 2)
            arr[0].ReportID, arr[0].UsagePage = 4, 0xff01
            arr[0].IsRange = 1
            arr[0].UsageData[0], arr[0].UsageData[1] = 1, 12
            return h.HIDP_STATUS_SUCCESS
        def get_values(rt, arr, n, pp):
            self.assertEqual(rt, 2)
            for idx, rid in enumerate((4, 9)):
                arr[idx].ReportID, arr[idx].UsagePage = rid, 0xff00
                arr[idx].UsageData[0] = 3
                arr[idx].BitSize, arr[idx].ReportCount = 8, 16
                arr[idx].LogicalMin, arr[idx].LogicalMax = -128, 127
            return h.HIDP_STATUS_SUCCESS
        api.get_pp, api.free_pp, api.get_caps = get_pp, free_pp, get_caps
        api.get_buttons, api.get_values = get_buttons, get_values
        info = api.reports(99)
        self.assertEqual(info["reports"]["feature"]["report_ids"], [4, 9])
        self.assertEqual(info["reports"]["feature"]["max_bytes"], 17)
        self.assertEqual(info["reports"]["feature"]["controls"][0]["usage_max"], 12)
        self.assertEqual(info["reports"]["feature"]["controls"][2]["logical_min"], -128)
        self.assertEqual(calls, ["free"])
        # Preparsing memory is released even on parser errors.
        api.get_values = lambda *a: -1
        with self.assertRaises(h.HidError):
            api.reports(99)
        self.assertEqual(calls, ["free", "free"])

    def test_validate_and_explicit_get_only(self):
        api = h.WindowsHID.__new__(h.WindowsHID)
        api.paths = lambda: [PATH]
        calls = []
        @contextlib.contextmanager
        def opened(path, read=False):
            self.assertEqual(path, PATH)
            self.assertTrue(read)
            calls.append("open")
            try:
                yield 99
            finally:
                calls.append("close")
        api.opened = opened
        api.reports = lambda handle: capabilities()
        def get_feature(handle, buf, length):
            self.assertEqual(handle, 99)
            self.assertEqual(length, 9)
            self.assertEqual(bytes(buf), b"\x07" + b"\0"*8)
            calls.append("GET")
            buf[1] = 3
            return 1
        api.get_feature = get_feature
        for rid in (0, 2):
            calls.clear()
            with self.assertRaises(h.HidError):
                with api.feature_reader(IDENT, rid):
                    self.fail("unexpected reader")
            self.assertEqual(calls, ["open", "close"])
        calls.clear()
        with api.feature_reader(IDENT, 7) as read:
            self.assertEqual(read(), b"\x07\x03" + b"\0"*7)
        self.assertEqual(calls, ["open", "GET", "close"])
        with self.assertRaises(h.HidError):
            h.validate_feature(capabilities((), 0), 0)
        self.assertEqual(h.validate_feature(capabilities((0,), 8), 0), 8)

    def test_samples_and_changes(self):
        fc = FakeClock()
        data = iter([b"\x01\x01", b"\x01\x01", b"\x01\x02", b"\x01\x03"])
        def reader():
            fc.t += 10_000_000
            return next(data)
        rows = list(h.samples(reader, IDENT, 1, interval=0.5, duration=1.6,
                              clock=fc.now, wall=fc.wall, sleeper=fc.sleep))
        self.assertEqual([r["changed"] for r in rows], [0, 0, 1, 1])
        self.assertEqual([r["elapsed_seconds"] for r in rows],
                         ["0.000000000", "0.510000000", "1.020000000", "1.530000000"])
        self.assertEqual(rows[0]["timestamp_utc"], "2023-11-14T22:13:20.000000000Z")
        self.assertEqual(rows[0]["query_ms"], "10.000")
        self.assertEqual(rows[-1]["report_hex"], "0103")
        with self.assertRaises(h.HidError):
            list(h.samples(lambda: b"\x07", IDENT, 1))
        count_rows = list(h.samples(lambda: b"\x01", IDENT, 1, interval=0.5, count=2,
                                    clock=fc.now, wall=fc.wall, sleeper=fc.sleep))
        self.assertEqual(len(count_rows), 2)

    def test_describe_cli(self):
        api = h.WindowsHID.__new__(h.WindowsHID)
        api.paths = lambda: [PATH]
        api.describe_one = lambda p: dict(collection=IDENT, path=p, vid_pid="1234:ABCD",
                                          product="Test keypad", **capabilities())
        with patch.object(h, "WindowsHID", return_value=api):
            args = u.parser().parse_args(["describe", "--vid-pid", "1234:abcd", "--no-usbpcap"])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(args.func(args), 0)
            self.assertIn("feature max=9 bytes, IDs=0x01, 0x07", out.getvalue())
            args = u.parser().parse_args(["describe", IDENT, "--json", "--no-usbpcap"])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(args.func(args), 0)
            self.assertEqual(json.loads(out.getvalue())[0]["collection"], IDENT)

    def test_poll_csv_and_live_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = pathlib.Path(tmp) / "poll.csv"
            fc = FakeClock()
            expected = [b"\x01\x01", b"\x01\x01", b"\x01\x03"]
            class FakeAPI:
                @contextlib.contextmanager
                def feature_reader(self, selector, report):
                    self_selector, self_report = selector, report
                    assert self_selector == IDENT and self_report == 1
                    i = 0
                    def read():
                        nonlocal i
                        if i > 0:
                            # Previous CSV row must already be visible while the next read runs.
                            with dest.open(newline="") as f:
                                assert len(list(csv.DictReader(f))) == i
                        item = expected[i]
                        i += 1
                        return item
                    yield read
            real_samples = h.samples
            def clocked(*a, **k):
                return real_samples(*a, **k, clock=fc.now, wall=fc.wall, sleeper=fc.sleep)
            args = u.parser().parse_args(["poll", IDENT, "--report", "0x01", "--count", "3",
                                         "--format", "csv", "--csv", str(dest), "--changes-only"])
            out = io.StringIO()
            with patch.object(h, "WindowsHID", return_value=FakeAPI()), patch.object(h, "samples", clocked):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(args.func(args), 0)
            displayed = list(csv.DictReader(io.StringIO(out.getvalue())))
            with dest.open(newline="") as f:
                saved = list(csv.DictReader(f))
            self.assertEqual([r["sample"] for r in displayed], ["1", "3"])
            self.assertEqual([r["sample"] for r in saved], ["1", "2", "3"])
            self.assertEqual([r["report_hex"] for r in saved], ["0101", "0101", "0103"])

    def test_query_single_sample(self):
        class FakeAPI:
            @contextlib.contextmanager
            def feature_reader(self, selector, report):
                yield lambda: b"\x00\x02"
        args = u.parser().parse_args(["query", IDENT, "--report", "0", "--format", "json"])
        out = io.StringIO()
        with patch.object(h, "WindowsHID", return_value=FakeAPI()):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(args.func(args), 0)
        self.assertEqual(json.loads(out.getvalue())["report_hex"], "0002")

if __name__ == "__main__":
    unittest.main()
