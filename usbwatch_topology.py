"""Map USBPcap addresses to physical USB device instances and HID collections.

Only USB topology/metadata IOCTLs are used. No capture is started and no USB
configuration, port, driver, or HID report is changed.
"""
from __future__ import annotations

import contextlib
import ctypes as C
import dataclasses
import re
import struct
import sys

from usbwatch_hid import U8, U16, U32, I32, PTR, GUID, bind, HidError, INVALID_HANDLE

ERROR_INSUFFICIENT_BUFFER = 122
CR_SUCCESS = 0
CR_BUFFER_SMALL = 0x1A
CM_DRP_DRIVER = 0xA
REG_SZ = 1
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
FILE_SHARE_WRITE = 2
IOCTL_USBPCAP_GET_HUB_SYMLINK = (0x22 << 16) | (0x803 << 2)

def usb_ioctl(function):
    return (0x22 << 16) | (function << 2)

IOCTL_USB_GET_NODE_INFORMATION = usb_ioctl(258)
IOCTL_USB_GET_NODE_CONNECTION_INFORMATION = usb_ioctl(259)
IOCTL_USB_GET_NODE_CONNECTION_NAME = usb_ioctl(261)
IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME = usb_ioctl(264)
IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = usb_ioctl(274)

class USB_DEVICE_DESCRIPTOR(C.Structure):
    _pack_ = 1
    _fields_ = [
        ("bLength", U8), ("bDescriptorType", U8), ("bcdUSB", U16),
        ("bDeviceClass", U8), ("bDeviceSubClass", U8),
        ("bDeviceProtocol", U8), ("bMaxPacketSize0", U8),
        ("idVendor", U16), ("idProduct", U16), ("bcdDevice", U16),
        ("iManufacturer", U8), ("iProduct", U8), ("iSerialNumber", U8),
        ("bNumConfigurations", U8),
    ]

class CONNECTION_INFO(C.Structure):
    # usbioctl.h uses packed, one-byte aligned structures; old and EX variants
    # have identical header size/offsets (LowSpeed vs Speed).
    _pack_ = 1
    _fields_ = [
        ("ConnectionIndex", U32), ("DeviceDescriptor", USB_DEVICE_DESCRIPTOR),
        ("CurrentConfigurationValue", U8), ("Speed", U8), ("DeviceIsHub", U8),
        ("DeviceAddress", U16), ("NumberOfOpenPipes", U32), ("ConnectionStatus", U32),
    ]

class SP_DEVICE_INTERFACE_DATA(C.Structure):
    _fields_ = [("cbSize", U32), ("InterfaceClassGuid", GUID), ("Flags", U32), ("Reserved", C.c_size_t)]

class SP_DEVINFO_DATA(C.Structure):
    _fields_ = [("cbSize", U32), ("ClassGuid", GUID), ("DevInst", U32), ("Reserved", C.c_size_t)]

@dataclasses.dataclass(frozen=True)
class Port:
    target: str
    vid_pid: str
    driver_key: str

def decode_utf16(data: bytes) -> str:
    if len(data) % 2:
        raise HidError("Windows returned an odd-length Unicode topology string.")
    return data.decode("utf-16-le", errors="strict").split("\0", 1)[0]

def normalize_hub_path(name: str) -> str:
    # Accept only an OS-returned hub symbolic name, never derive a bus number
    # from a symbolic path or an instance ID.
    if not name:
        raise HidError("USB hub symbolic link is empty.")
    if name.startswith("\\??\\"):
        tail = name[4:]
    elif name.startswith(("\\\\.\\", "\\\\?\\")):
        tail = name[4:]
    elif name.casefold().startswith("\\device\\"):
        return "\\\\?\\GLOBALROOT" + name
    elif name.startswith("\\"):
        raise HidError("Unexpected USB hub symbolic-link namespace.")
    else:
        tail = name
    if not tail:
        raise HidError("USB hub symbolic link is empty.")
    return "\\\\.\\" + tail

def parse_target(value: str):
    m = re.fullmatch(r"USBPcap(\d+):(\d+)", value, re.I)
    if m and 1 <= int(m[1]) <= 65535 and 1 <= int(m[2]) <= 127:
        return f"USBPcap{int(m[1])}:{int(m[2])}"
    return None

def match_port(ports, driver_keys, vid_pid):
    """Exact driver-key ancestry plus VID/PID; never join by name or order."""
    if not vid_pid or vid_pid == "0000:0000":
        return None, "no-usb-identity"
    matches = set()
    keys = {key.casefold() for key in driver_keys if key}
    for p in ports:
        if p.driver_key.casefold() in keys and p.vid_pid.upper() == vid_pid.upper():
            matches.add(p.target)
    if len(matches) == 1:
        return next(iter(matches)), "driver-key"
    return None, "ambiguous" if matches else "unmapped"

class WindowsTopology:
    def __init__(self):
        if sys.platform != "win32":
            raise HidError("USBPcap topology mapping requires Windows.")
        kernel = C.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        cfg = C.WinDLL("cfgmgr32.dll", use_last_error=True, winmode=0x800)
        setup = C.WinDLL("setupapi.dll", use_last_error=True, winmode=0x800)
        self.query_dos = bind(kernel, "QueryDosDeviceW", U32, C.c_wchar_p, C.POINTER(C.c_wchar), U32)
        self.create = bind(kernel, "CreateFileW", PTR, C.c_wchar_p, U32, U32, PTR, U32, U32, PTR)
        self.close = bind(kernel, "CloseHandle", I32, PTR)
        self.control = bind(kernel, "DeviceIoControl", I32, PTR, U32, PTR, U32, PTR, U32, C.POINTER(U32), PTR)
        self.parent = bind(cfg, "CM_Get_Parent", U32, C.POINTER(U32), U32, U32)
        self.property = bind(cfg, "CM_Get_DevNode_Registry_PropertyW", U32, U32, U32, C.POINTER(U32), PTR, C.POINTER(U32), U32)
        self.create_info = bind(setup, "SetupDiCreateDeviceInfoList", PTR, C.POINTER(GUID), PTR)
        self.destroy_info = bind(setup, "SetupDiDestroyDeviceInfoList", I32, PTR)
        self.open_iface = bind(setup, "SetupDiOpenDeviceInterfaceW", I32, PTR, C.c_wchar_p, U32, C.POINTER(SP_DEVICE_INTERFACE_DATA))
        self.interface_detail = bind(setup, "SetupDiGetDeviceInterfaceDetailW", I32, PTR,
                                   C.POINTER(SP_DEVICE_INTERFACE_DATA), PTR, U32,
                                   C.POINTER(U32), C.POINTER(SP_DEVINFO_DATA))

    @contextlib.contextmanager
    def opened(self, path, *, hub=False):
        # USBPcap root-link IOCTL needs no read or write access. The Windows
        # USB hub interface is opened as documented in USBView, with write
        # access to the hub object; only information IOCTLs are ever issued.
        handle = self.create(path, GENERIC_WRITE if hub else 0,
                             FILE_SHARE_WRITE if hub else 0, None, OPEN_EXISTING, 0, None)
        if handle is None or handle == INVALID_HANDLE:
            raise C.WinError(C.get_last_error())
        try:
            yield handle
        finally:
            self.close(handle)

    def root_names(self):
        for capacity in (16384, 65536, 262144, 1048576):
            buf = C.create_unicode_buffer(capacity)
            n = self.query_dos(None, buf, capacity)
            if n:
                names = set()
                for x in buf[:n].split("\0"):
                    m = re.fullmatch(r"USBPcap(\d+)", x, re.I)
                    if m and int(m[1]) > 0:
                        names.add(int(m[1]))
                return sorted(names)
            if C.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
                raise C.WinError(C.get_last_error())
        raise HidError("USBPcap device-name enumeration exceeded buffer limit.")

    def ioctl(self, handle, code, size, prefix=b"", *, input_buffer=True):
        if len(prefix) > size or size > 65536:
            raise HidError("Invalid topology query buffer size.")
        buf = C.create_string_buffer(size)
        if prefix:
            C.memmove(buf, prefix, len(prefix))
        count = U32()
        if not self.control(handle, code, buf if input_buffer else None,
                            size if input_buffer else 0, buf, size, C.byref(count), None):
            raise C.WinError(C.get_last_error())
        if count.value > size:
            raise HidError("Topology query returned an invalid length.")
        return buf.raw[:count.value]

    def root_hub(self, number):
        with self.opened(f"\\\\.\\USBPcap{number}") as handle:
            raw = self.ioctl(handle, IOCTL_USBPCAP_GET_HUB_SYMLINK, 32768, input_buffer=False)
        return normalize_hub_path(decode_utf16(raw))

    def port_count(self, handle):
        # USB_NODE_INFORMATION: 4-byte node type (UsbHub=0), followed by
        # packed USB_HUB_DESCRIPTOR, where bNumberOfPorts is byte 2.
        raw = self.ioctl(handle, IOCTL_USB_GET_NODE_INFORMATION, 76)
        if len(raw) < 7:
            raise HidError("Incomplete USB hub descriptor.")
        return raw[6]

    def connection(self, handle, index):
        n = C.sizeof(CONNECTION_INFO)
        prefix = struct.pack("<I", index)
        try:
            raw = self.ioctl(handle, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, n + 32 * 11, prefix)
        except OSError:
            # The legacy query uses the same packed header, as USBPcapCMD
            # itself does. Its speed field is not used for correlation.
            raw = self.ioctl(handle, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION, n, prefix)
        if len(raw) < n:
            raise HidError("Incomplete USB connection header.")
        return CONNECTION_INFO.from_buffer_copy(raw[:n])

    def port_string(self, handle, code, index):
        prefix = struct.pack("<I", index)
        # Windows returns ActualLength in bytes, so ask for the small
        # structure first and then request the full string.
        raw = self.ioctl(handle, code, 10, prefix)
        if len(raw) < 8:
            raise HidError("Incomplete USB port string header.")
        length = struct.unpack_from("<I", raw, 4)[0]
        if length <= 10:
            return ""
        if length > 65536 or length % 2:
            raise HidError("Invalid USB port string length.")
        full = self.ioctl(handle, code, length, prefix)
        if len(full) < length:
            raise HidError("Incomplete USB port string.")
        return decode_utf16(full[8:length])

    def devnode(self, path):
        # Ask SetupAPI for the DEVINST supporting this precise HID interface;
        # the documented null detail-buffer call returns the DEVINFO_DATA.
        info = self.create_info(None, None)
        if info is None or info == INVALID_HANDLE:
            raise C.WinError(C.get_last_error())
        try:
            interface = SP_DEVICE_INTERFACE_DATA()
            interface.cbSize = C.sizeof(interface)
            if not self.open_iface(info, path, 0, C.byref(interface)):
                raise C.WinError(C.get_last_error())
            device = SP_DEVINFO_DATA()
            device.cbSize = C.sizeof(device)
            needed = U32()
            ok = self.interface_detail(info, C.byref(interface), None, 0,
                                       C.byref(needed), C.byref(device))
            if not ok and C.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
                raise C.WinError(C.get_last_error())
            if not device.DevInst:
                raise HidError("Windows did not return a device instance for the HID collection.")
            return int(device.DevInst)
        finally:
            self.destroy_info(info)

    def driver_key(self, devnode):
        for size in (1024, 8192, 65536):
            n = U32(size)
            dtype = U32()
            buf = C.create_string_buffer(size)
            status = self.property(devnode, CM_DRP_DRIVER, C.byref(dtype), buf, C.byref(n), 0)
            if status == CR_SUCCESS and dtype.value == REG_SZ and n.value <= size:
                return decode_utf16(buf.raw[:n.value])
            if status != CR_BUFFER_SMALL:
                return ""
        return ""

    def ancestor_keys(self, path):
        devnode = self.devnode(path)
        keys = []
        seen = set()
        for _ in range(64):
            if not devnode or devnode in seen:
                break
            seen.add(devnode)
            key = self.driver_key(devnode)
            if key:
                keys.append(key)
            parent = U32()
            if self.parent(C.byref(parent), devnode, 0) != CR_SUCCESS:
                break
            devnode = parent.value
        return keys

    def snapshot(self, numbers=None):
        numbers = self.root_names() if numbers is None else sorted(set(numbers))
        ports, warnings = [], []
        if not numbers:
            return ports, ["No present USBPcap control devices found."]
        for number in numbers:
            seen = set()
            try:
                hub = self.root_hub(number)
            except (OSError, HidError, UnicodeError) as ex:
                warnings.append(f"USBPcap{number} root hub: {ex}")
                continue
            def walk(path, depth):
                key = path.casefold()
                if key in seen or depth > 12 or len(seen) >= 256:
                    warnings.append(f"USBPcap{number}: repeated or excessive hub topology; branch skipped.")
                    return
                seen.add(key)
                try:
                    with self.opened(path, hub=True) as handle:
                        count = self.port_count(handle)
                        for index in range(1, count + 1):
                            try:
                                conn = self.connection(handle, index)
                                if conn.ConnectionStatus != 1:
                                    continue
                                if conn.DeviceDescriptor.bLength != 18 or conn.DeviceDescriptor.bDescriptorType != 1:
                                    warnings.append(f"USBPcap{number}: invalid device descriptor at a connected port.")
                                    continue
                                address = int(conn.DeviceAddress)
                                d = conn.DeviceDescriptor
                                vid_pid = f"{d.idVendor:04X}:{d.idProduct:04X}"
                                if 1 <= address <= 127:
                                    try:
                                        driver = self.port_string(handle, IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME, index)
                                        if driver:
                                            ports.append(Port(f"USBPcap{number}:{address}", vid_pid, driver))
                                    except (OSError, HidError, UnicodeError) as ex:
                                        warnings.append(f"USBPcap{number}:{address} driver key: {ex}")
                                if conn.DeviceIsHub:
                                    name = self.port_string(handle, IOCTL_USB_GET_NODE_CONNECTION_NAME, index)
                                    if name:
                                        walk(normalize_hub_path(name), depth + 1)
                            except (OSError, HidError, UnicodeError) as ex:
                                warnings.append(f"USBPcap{number} port query: {ex}")
                except (OSError, HidError, UnicodeError) as ex:
                    warnings.append(f"USBPcap{number} hub query: {ex}")
            walk(hub, 0)
        # A single current target must not name two different physical ports
        # (hotplug during enumeration can create such a snapshot).
        by_target = {}
        for port in ports:
            by_target.setdefault(port.target, set()).add(port)
        clean = []
        for target, candidates in by_target.items():
            if len(candidates) == 1:
                clean.append(next(iter(candidates)))
            else:
                warnings.append(f"{target}: inconsistent topology snapshot; omitted.")
        return clean, warnings

    def correlate(self, info, ports):
        if not ports:
            return None, "topology-unavailable"
        try:
            return match_port(ports, self.ancestor_keys(info["path"]), info.get("vid_pid", ""))
        except (OSError, HidError, UnicodeError):
            return None, "device-instance-unavailable"
