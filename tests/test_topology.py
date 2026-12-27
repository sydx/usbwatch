import contextlib
import ctypes as C
import io
import json
import pathlib
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import usbwatch as u
import usbwatch_hid as h
import usbwatch_topology as t

class TopologyTests(unittest.TestCase):
    def test_abi(self):
        self.assertEqual(C.sizeof(t.USB_DEVICE_DESCRIPTOR), 18)
        self.assertEqual(C.sizeof(t.CONNECTION_INFO), 35)
        self.assertEqual(t.CONNECTION_INFO.DeviceAddress.offset, 25)
        self.assertEqual(t.CONNECTION_INFO.ConnectionStatus.offset, 31)
        self.assertEqual(C.sizeof(t.SP_DEVINFO_DATA), 32 if C.sizeof(C.c_void_p) == 8 else 28)
        self.assertEqual(t.IOCTL_USBPCAP_GET_HUB_SYMLINK, 0x22200C)
        self.assertEqual(t.IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, 0x220448)

    def test_path_and_target(self):
        for name in ("USB#Hub", "\\??\\USB#Hub", "\\\\?\\USB#Hub", "\\\\.\\USB#Hub"):
            self.assertEqual(t.normalize_hub_path(name), "\\\\.\\USB#Hub")
        self.assertEqual(t.normalize_hub_path("\\Device\\USBPDO-1"), "\\\\?\\GLOBALROOT\\Device\\USBPDO-1")
        for bad in ("", "\\unknown\\Hub"):
            with self.assertRaises(h.HidError):
                t.normalize_hub_path(bad)
        self.assertEqual(t.parse_target("usbpcap01:006"), "USBPcap1:6")
        for bad in ("1:6", "USBPcap0:6", "USBPcap1:0", "USBPcap1:128", "USBPcap70000:1"):
            self.assertIsNone(t.parse_target(bad))

    def test_exact_ancestry_no_vid_only_guess(self):
        ports = [t.Port("USBPcap1:6", "1189:8840", "{class}\\0001"),
                 t.Port("USBPcap2:6", "1189:8840", "{class}\\0002"),
                 t.Port("USBPcap1:4", "1038:2052", "{class}\\0003")]
        self.assertEqual(t.match_port(ports, ["other", "{CLASS}\\0001"], "1189:8840"),
                         ("USBPcap1:6", "driver-key"))
        self.assertEqual(t.match_port(ports, ["{class}\\0002"], "1189:8840"),
                         ("USBPcap2:6", "driver-key"))
        self.assertEqual(t.match_port(ports, [], "1189:8840"), (None, "unmapped"))
        self.assertEqual(t.match_port(ports, ["{class}\\0001"], "1038:2052"), (None, "unmapped"))
        self.assertEqual(t.match_port(ports, ["{class}\\0001", "{class}\\0002"], "1189:8840"),
                         (None, "ambiguous"))
        self.assertEqual(t.match_port(ports, ["{class}\\0001"], "0000:0000"), (None, "no-usb-identity"))

    def test_snapshot_with_two_usb_roots_and_nested_hub(self):
        api = t.WindowsTopology.__new__(t.WindowsTopology)
        api.root_names = lambda: [1, 2]
        api.root_hub = lambda n: f"\\\\.\\ROOT{n}"
        opened, closed = [], []
        @contextlib.contextmanager
        def open_hub(path, hub=False):
            self.assertTrue(hub)
            opened.append(path)
            try:
                yield path
            finally:
                closed.append(path)
        api.opened = open_hub
        hub1, hub2, external = "\\\\.\\ROOT1", "\\\\.\\ROOT2", "\\\\.\\EXTERNAL"
        api.port_count = lambda handle: 2 if handle == hub1 else 1
        def connect(handle, index):
            c = t.CONNECTION_INFO()
            c.ConnectionIndex, c.ConnectionStatus = index, 1
            c.DeviceDescriptor.bLength, c.DeviceDescriptor.bDescriptorType = 18, 1
            if handle == hub1 and index == 1:
                c.DeviceIsHub = 1
                c.DeviceAddress = 3
                c.DeviceDescriptor.idVendor, c.DeviceDescriptor.idProduct = 0x1234, 0x0003
            elif handle == hub1 and index == 2:
                c.ConnectionStatus = 0
            else:
                c.DeviceAddress = 6
                c.DeviceDescriptor.idVendor, c.DeviceDescriptor.idProduct = 0x1189, 0x8840
            return c
        api.connection = connect
        def port_string(handle, code, index):
            if code == t.IOCTL_USB_GET_NODE_CONNECTION_NAME:
                return "EXTERNAL"
            return {hub1: "hub-key", hub2: "device-two", external: "device-one"}[handle]
        api.port_string = port_string
        ports, warnings = api.snapshot()
        self.assertFalse(warnings)
        self.assertEqual(set(opened), {hub1, hub2, external})
        self.assertCountEqual(closed, opened)
        self.assertEqual(t.match_port(ports, ["hid-key", "device-one"], "1189:8840"),
                         ("USBPcap1:6", "driver-key"))
        self.assertEqual(t.match_port(ports, ["device-two"], "1189:8840"),
                         ("USBPcap2:6", "driver-key"))

    def test_port_string_and_connection_buffers(self):
        api = t.WindowsTopology.__new__(t.WindowsTopology)
        string = "driver-key\0".encode("utf-16-le")
        packet = struct.pack("<II", 4, 8 + len(string)) + string
        calls = []
        def mock_ioctl(handle, code, size, prefix=b"", **kwargs):
            calls.append((code, size, prefix))
            return packet[:size]
        api.ioctl = mock_ioctl
        self.assertEqual(api.port_string(1, t.IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME, 4), "driver-key")
        self.assertEqual(calls[0][1], 10)
        self.assertEqual(calls[1][1], len(packet))
        self.assertEqual(calls[1][2], struct.pack("<I", 4))
        c = t.CONNECTION_INFO()
        c.DeviceAddress = 6
        c.ConnectionStatus = 1
        def conn_ioctl(handle, code, size, prefix):
            if code == t.IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX:
                raise OSError("unsupported")
            return bytes(c)
        api.ioctl = conn_ioctl
        self.assertEqual(api.connection(1, 4).DeviceAddress, 6)

    def test_ancestor_walk(self):
        api = t.WindowsTopology.__new__(t.WindowsTopology)
        api.devnode = lambda path: 100
        api.driver_key = lambda node: {100:"hid", 99:"interface", 70:"parent"}[node]
        def mock_parent(out, node, flags):
            if node == 70:
                return 1
            C.cast(out, C.POINTER(h.U32))[0] = {100:99, 99:70}[node]
            return 0
        api.parent = mock_parent
        self.assertEqual(api.ancestor_keys("opaque"), ["hid", "interface", "parent"])

    def test_describe_target_and_json(self):
        paths = ["hid#vid_1189&pid_8840#col1", "hid#vid_1189&pid_8840#col2",
                 "hid#vid_1189&pid_8840#unrelated"]
        class FakeHID:
            def paths(self):
                return paths
            def describe_one(self, path):
                return {"collection":h.collection_id(path), "path":path,
                        "vid_pid":"1189:8840", "product":"USB Composite Device",
                        "usage_page":1, "usage":6,
                        "reports":{"feature":{"max_bytes":0,"report_ids":[],"controls":[]}}}
        class FakeTopology:
            def snapshot(self, roots):
                assert roots == [1]
                return [], []
            def correlate(self, info, ports):
                return ("USBPcap1:6","driver-key") if info["path"] in paths[:2] else (None,"unmapped")
        with patch.object(h, "WindowsHID", return_value=FakeHID()), patch.object(t, "WindowsTopology", return_value=FakeTopology()):
            for command in (["describe","USBPcap1:6"], ["describe","USBPcap1:6","--json"]):
                args = u.parser().parse_args(command)
                args.capture_roots = lambda backend: [1]
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(args.func(args), 0)
                if args.json:
                    parsed = json.loads(out.getvalue())
                    self.assertEqual(len(parsed), 2)
                    self.assertEqual({x["usbpcap_target"] for x in parsed}, {"USBPcap1:6"})
                else:
                    self.assertEqual(out.getvalue().count("USBPcap1:6"), 2)
                    self.assertNotIn(h.collection_id(paths[2]), out.getvalue())
            args = u.parser().parse_args(["describe","USBPcap1:6","--no-usbpcap"])
            with self.assertRaises(h.HidError):
                args.func(args)

if __name__ == "__main__":
    unittest.main()
