import contextlib
import csv
import io
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import usbwatch as u

HERE = pathlib.Path(__file__).resolve().parent

def pcap(link, frames, endian="<", nano=False):
    header = struct.pack(endian + "IHHIIII", 0xa1b23c4d if nano else 0xa1b2c3d4,
                         2, 4, 0, 0, 65535, link)
    return header + b"".join(struct.pack(endian + "IIII", 1700000000, i + 1,
                                        len(f), len(f)) + f for i, f in enumerate(frames))

def usbmon(dev=5, ep=0x81, typ=3, event=67, payload=b"abc", setup=b"", endian="<", extended=True, desc=b"", status=0):
    data = desc + payload
    h = struct.pack(endian+"QBBBBHBBqiiII", 42, event, typ, ep, dev, 2,
                    0 if setup else 45, 0 if payload else 60, 1700000000,
                    1, status, len(payload), len(data))
    h += setup.ljust(8, b"\0")
    if extended:
        h += struct.pack(endian+"iiII", 0, 0, 0, len(desc)//16)
    return h + data

class Tests(unittest.TestCase):
    def test_xenon_sample(self):
        with (HERE / "usbpcap-sample.pcap").open("rb") as f:
            r = u.PcapReader(f)
            recs = list(r)
        self.assertEqual(r.link, 249)
        self.assertEqual(len(recs), 5)
        self.assertEqual(recs[0].packet.payload, b"PING\0")
        self.assertEqual(recs[3].packet.payload, b"PONG\0\x80\xff")
        self.assertTrue(recs[4].packet.truncated)
        self.assertEqual(recs[3].packet.direction, "IN")

    def test_usbmon_endian_and_timestamps(self):
        for endian in ("<", ">"):
            for nano in (True, False):
                with self.subTest(endian=endian, nano=nano):
                    data = pcap(220, [usbmon(endian=endian)], endian, nano)
                    rec = next(iter(u.PcapReader(io.BytesIO(data)))).packet
                    self.assertEqual(rec.payload, b"abc")
                    self.assertEqual(rec.bus, 2)
                    self.assertEqual(rec.timestamp_ns, 1700000000000000000 + (1 if nano else 1000))

    def test_linux_legacy_control(self):
        setup = bytes.fromhex("80 06 00 01 00 00 12 00")
        data = pcap(189, [usbmon(typ=2, event=83, payload=b"", setup=setup, extended=False)])
        rec = next(iter(u.PcapReader(io.BytesIO(data)))).packet
        self.assertEqual(rec.setup, setup)
        self.assertEqual(rec.event, "SUBMIT")
        self.assertFalse(rec.status_valid)

    def test_iso(self):
        desc = struct.pack("<iIII", 0, 0, 3, 0)
        data = pcap(220, [usbmon(typ=0, desc=desc)])
        rec = next(iter(u.PcapReader(io.BytesIO(data)))).packet
        self.assertEqual(rec.payload, b"abc")
        self.assertFalse(rec.truncated)

    def test_incomplete(self):
        blob = pcap(220, [usbmon()])
        with self.assertRaises(u.IncompleteCapture):
            list(u.PcapReader(io.BytesIO(blob[:-1])))

    def test_invalid_network(self):
        with self.assertRaises(u.MonitorError):
            u.PcapReader(io.BytesIO(pcap(1, [])))

    def test_malformed_length(self):
        blob = pcap(220, [usbmon()])
        bad = blob[:32] + struct.pack("<I", 2**30) + blob[36:]
        with self.assertRaises(u.MonitorError):
            list(u.PcapReader(io.BytesIO(bad)))

    def test_filters_and_capture(self):
        blob = pcap(220, [usbmon(dev=5, ep=0x02, event=83), usbmon(dev=7),
                          usbmon(dev=5, payload=b"back")])
        with tempfile.TemporaryDirectory() as temp:
            c, j = pathlib.Path(temp)/"filtered.pcap", pathlib.Path(temp)/"records.jsonl"
            args = u.parser().parse_args(["replay", "fixture", "--direction", "in",
                                         "--pcap", str(c), "--jsonl", str(j)])
            stats = u.Stats()
            with contextlib.ExitStack() as stack, contextlib.redirect_stdout(io.StringIO()) as output:
                u.consume(io.BytesIO(blob), args, lambda p: p.device == 5, stats, stack)
            self.assertEqual(stats.selected, 2)
            self.assertEqual(stats.displayed, 1)
            self.assertIn("back", output.getvalue())
            self.assertEqual(len(j.read_text().splitlines()), 2)
            self.assertEqual([r.packet.device for r in u.PcapReader(io.BytesIO(c.read_bytes()))], [5,5])

    def test_csv_export_all_selected_events_and_precise_time(self):
        # First record is on another device; the time origin must be the first selected record.
        blob = pcap(220, [usbmon(dev=7), usbmon(dev=5, ep=0x02, event=83, payload=b"\x00\xff"),
                          usbmon(dev=5, payload=b"abc")], nano=True)
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            c, j, t = root/"selected.pcap", root/"selected.jsonl", root/"selected.csv"
            args = u.parser().parse_args(["replay", "fixture", "--csv", str(t), "--pcap", str(c),
                                         "--jsonl", str(j), "--direction", "in"])
            stats = u.Stats()
            with contextlib.ExitStack() as stack, contextlib.redirect_stdout(io.StringIO()):
                u.consume(io.BytesIO(blob), args, lambda p: p.device == 5, stats, stack)
            with t.open(newline="") as f:
                reader = csv.DictReader(f)
                self.assertEqual(reader.fieldnames, list(u.CSV_FIELDS))
                rows = list(reader)
            self.assertEqual(stats.selected, 2)
            self.assertEqual(stats.displayed, 1)
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["timestamp_ns"], "1700000000000000002")
            self.assertEqual(rows[0]["elapsed_ns"], "0")
            self.assertEqual(rows[1]["elapsed_ns"], "1")
            self.assertEqual(rows[1]["elapsed_seconds"], "0.000000001")
            self.assertEqual(rows[0]["payload_hex"], "00ff")
            self.assertEqual(rows[0]["out_bytes"], "2")
            self.assertEqual(rows[0]["status"], "")
            self.assertEqual(rows[1]["payload_hex"], "616263")
            self.assertEqual(rows[1]["in_bytes"], "3")
            self.assertEqual(rows[1]["status"], "0")
            self.assertEqual(len(j.read_text().splitlines()), 2)
            self.assertEqual(len(list(u.PcapReader(io.BytesIO(c.read_bytes())))), 2)

    def test_csv_header_with_no_matching_packets(self):
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp)/"empty.csv"
            args = u.parser().parse_args(["replay", "fixture", "--csv", str(path), "--quiet"])
            with contextlib.ExitStack() as stack:
                u.consume(io.BytesIO(pcap(220, [usbmon()])), args, lambda p: False, u.Stats(), stack)
            with path.open(newline="") as f:
                reader = csv.DictReader(f)
                self.assertEqual(reader.fieldnames, list(u.CSV_FIELDS))
                self.assertEqual(list(reader), [])

    def test_csv_negative_elapsed_time(self):
        packet = next(iter(u.PcapReader(io.BytesIO(pcap(220, [usbmon()], nano=True))))).packet
        fields = dict(zip(u.CSV_FIELDS, u.csv_row(packet, packet.timestamp_ns+1)))
        self.assertEqual(fields["elapsed_ns"], -1)
        self.assertEqual(fields["elapsed_seconds"], "-0.000000001")

    def test_csv_only_live_capture(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("Linux backend simulation")
        data = pcap(220, [usbmon(dev=5)])
        code = f"import sys,time;sys.stdout.buffer.write({data!r});sys.stdout.flush();time.sleep(10)"
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp)/"time.csv"
            args = u.parser().parse_args(["capture", "2:5", "--csv", str(path), "--quiet", "--count", "1"])
            with patch.object(u, "live_command", return_value=([sys.executable, "-c", code], lambda p: p.device == 5)):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(u.live(args), 0)
            with path.open(newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["in_bytes"], "3")

    def test_stdout_csv_matches_saved_csv_and_flushes_during_capture(self):
        frame = usbmon(dev=5, ep=0x02, event=83, payload=b"\x00\xff")
        blob = pcap(220, [frame, usbmon(dev=5)])
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp)/"stream.csv"
            args = u.parser().parse_args(["replay", "fixture", "--csv", str(path), "--format", "csv"])
            snapshots = []
            class FlushObserver(io.StringIO):
                def flush(self):
                    snapshots.append(self.getvalue())
                    super().flush()
            output = FlushObserver()
            test = self
            class ObservationStream(io.BytesIO):
                def read(self, n=-1):
                    if self.tell() == 24 + 16 + len(frame):
                        # The consumer is waiting on another packet. First row must
                        # already be available to an external file reader.
                        test.assertEqual(path.read_text(), output.getvalue())
                        test.assertEqual(len(snapshots), 2)
                        test.assertEqual(len(list(csv.DictReader(io.StringIO(snapshots[-1])))), 1)
                    return super().read(n)
            stats = u.Stats()
            with contextlib.ExitStack() as stack, contextlib.redirect_stdout(output):
                u.consume(ObservationStream(blob), args, lambda p: True, stats, stack)
            self.assertEqual(len(snapshots), 3)  # header and both rows
            self.assertEqual(path.read_text(), output.getvalue())
            rows = list(csv.DictReader(io.StringIO(output.getvalue())))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["payload_hex"], "00ff")
            self.assertEqual(stats.displayed, 2)

    def test_stdout_csv_screen_filters_keep_relative_time_origin(self):
        blob = pcap(220, [usbmon(dev=5, ep=0x02, event=83), usbmon(dev=5)], nano=True)
        args = u.parser().parse_args(["replay", "fixture", "--format", "csv", "--direction", "in"])
        with contextlib.ExitStack() as stack, contextlib.redirect_stdout(io.StringIO()) as output:
            u.consume(io.BytesIO(blob), args, lambda p: True, u.Stats(), stack)
        rows = list(csv.DictReader(io.StringIO(output.getvalue())))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["direction"], "IN")
        self.assertEqual(rows[0]["elapsed_ns"], "1")

    def test_stdout_csv_header_only_and_quiet(self):
        for quiet in (False, True):
            with self.subTest(quiet=quiet):
                args = u.parser().parse_args(["replay", "fixture", "--format", "csv"] +
                                             (["--quiet"] if quiet else []))
                with contextlib.ExitStack() as stack, contextlib.redirect_stdout(io.StringIO()) as output:
                    u.consume(io.BytesIO(pcap(220, [])), args, lambda p: True, u.Stats(), stack)
                if quiet:
                    self.assertEqual(output.getvalue(), "")
                else:
                    self.assertEqual(output.getvalue(), ",".join(u.CSV_FIELDS) + "\n")

    def test_csv_duplicate_path_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = str(pathlib.Path(temp)/"duplicate")
            args = ["usbwatch", "replay", str(HERE/"usbpcap-sample.pcap"), "--csv", path, "--pcap", path]
            with patch.object(sys, "argv", args), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(u.main(), 1)
            self.assertIn("different output paths", err.getvalue())
            self.assertFalse(pathlib.Path(path).exists())

    def test_windows_inventory(self):
        sources = r"interface {value=\\.\USBPcap1}{display=USBPcap1}"
        rows = ("value {arg=99}{value=3}{display=[3] Device}{enabled=true}\n"
                "value {arg=99}{value=3_1}{display=UART (COM6)}{enabled=false}{parent=3}")
        with patch.object(u, "run_text", side_effect=[sources, rows]):
            devs = u.windows_devices("USBPcapCMD.exe")
        self.assertEqual(devs, [u.Device("USBPcap1:3", "Device", details="UART (COM6)")])

    def test_linux_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            p = pathlib.Path(temp) / "2-1"; p.mkdir()
            for name, value in {"idVendor":"abcd", "idProduct":"0123", "busnum":"2",
                                "devnum":"5", "product":"Test", "speed":"480"}.items():
                (p/name).write_text(value)
            got = u.linux_devices(pathlib.Path(temp))
        self.assertEqual(got[0].target, "2:5")
        self.assertEqual(got[0].vid_pid, "abcd:0123")

    def test_exclusive_output(self):
        with tempfile.TemporaryDirectory() as temp:
            p = str(pathlib.Path(temp)/"a")
            with u.new_file(p, True) as f:
                f.write(b"safe")
            with self.assertRaises(FileExistsError):
                u.new_file(p, True)
            self.assertEqual(pathlib.Path(p).read_bytes(), b"safe")

    def test_live_pipe_count(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("Linux backend simulation")
        blob = pcap(220, [usbmon(dev=7), usbmon(dev=5)])
        # Simulate a capture process that emits packets then remains alive.
        code = f"import sys,time;sys.stdout.buffer.write({blob!r});sys.stdout.flush();time.sleep(10)"
        args = u.parser().parse_args(["watch", "2:5", "--count", "1"])
        with patch.object(u, "live_command", return_value=([sys.executable,"-c",code],lambda p:p.device==5)):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(u.live(args), 0)

    def test_live_duration(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("Linux backend simulation")
        blob = pcap(220, [usbmon(dev=5)])
        code = f"import sys,time;sys.stdout.buffer.write({blob!r});sys.stdout.flush();time.sleep(10)"
        with tempfile.TemporaryDirectory() as temp:
            path = str(pathlib.Path(temp)/"timed.pcap")
            args = u.parser().parse_args(["capture", "2:5", "--duration", "0.4", "--pcap", path])
            with patch.object(u, "live_command", return_value=([sys.executable,"-c",code],lambda p:p.device==5)):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(u.live(args), 0)
            self.assertEqual(pathlib.Path(path).read_bytes(), blob)

if __name__ == "__main__":
    unittest.main()
