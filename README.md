# USBWatch 0.1.8

A portable USB monitoring command-line tool with opt-in, read-only Windows HID feature interrogation and generic declarative USB report decoding, plus an optional allowlisted configuration adapter. USBWatch lists attached devices, passively observes exchanges between a selected device and its host, and saves the original USB records in classic PCAP format (readable by Wireshark) or decoded, timestamped events in CSV or JSONL format. It shows host-relative IN/OUT, timestamp, endpoint, transfer type, submission/completion, request ID, status and available bytes in hex/ASCII.

The original list/watch/capture/replay commands remain passive: they do not open or claim the monitored device interface or send traffic. On Windows only, new describe/query/poll commands open HID collections and query metadata or explicitly selected feature reports through the native operating-system HID API. These three HID commands do not issue SET_REPORT, output reports, configuration writes, input-report reads, driver changes, or elevation. The separate opt-in CH57x `probe` and `read-layers` commands use two fixed vendor output requests to solicit input reports; they do not intentionally write configuration or firmware. The separate new bind-keys and restore-keys commands preview by default and only program stored single-key assignments with explicit --apply and a binding backup. Feature reads are active USB requests and may have device-specific effects; use only on devices you are authorised to inspect.

## Requirements

- Python 3.10 or newer; no pip modules.
- **Windows:** install the USBPcap driver and USBPcapCMD (available with the Windows Wireshark installer or from the USBPcap project). Reboot if the installer requests one. Run from an account permitted to capture; if the local installation requires an elevated terminal, explicitly open one yourself. USBWatch searches PATH, Program Files/USBPcap and Program Files/Wireshark/extcap. Alternatively set USBWATCH_USBPCAP to the full path to USBPcapCMD.exe or supply `--backend PATH`. Windows inventory falls back to PowerShell PnP listing if USBPcap is absent, but the fallback does not supply capture addresses.
- **Linux:** USB inventory uses sysfs. Live monitoring requires the usbmon kernel module and Wireshark's `dumpcap` CLI (provided by the wireshark-common package on Debian/Ubuntu, wireshark-cli on Fedora; names vary by distribution). Load the module with `sudo modprobe usbmon`, and use your distribution's supported capture-permission arrangement for the selected `/dev/usbmonN`. Do not make usbmon world-readable. Set USBWATCH_DUMPCAP or supply `--backend PATH` if dumpcap is not in PATH.
- **macOS:** listing (via system_profiler) and offline replay only. Passive live USB capture is not implemented; this release does not ask you to disable system security features.
- **Offline PCAP replay:** supported on all three OSes with just Python.

The capture is operating-system URB-level monitoring, not a physical USB signalling analyser; it does not see individual wire-level protocol transactions, electrical errors or timing.

## Run on Windows

Extract this ZIP into a directory. Open PowerShell there; a launcher is included.

```powershell
.\usbwatch.cmd list
.\usbwatch.cmd watch USBPcap1:3
.\usbwatch.cmd capture USBPcap1:3 --pcap session.pcap --duration 30
.\usbwatch.cmd capture USBPcap1:3 --csv session.csv --duration 30
.\usbwatch.cmd replay session.pcap --payload-only
```

The first field of the inventory is the exact capture target to pass to watch/capture; choose the entry that corresponds to your device. USBPcap1:3 means root hub capture interface 1, current device address 3, not a physical port or VID/PID. The Windows USBPcap inventory uses the capture backend's own address mapping, including child interface names for composite devices where available.

USBWatch 0.1.8 prefers the active Python environment (including Conda) and falls back to the Windows Python launcher. If neither works, install Python 3.10+ and ensure python.exe is on PATH, or run `py -3 usbwatch.py` directly. Examples use addresses for illustration; yours will differ.

## Run on Linux

```bash
python3 usbwatch.py list
python3 usbwatch.py watch 2:5
python3 usbwatch.py capture 2:5 --pcap session.pcap --duration 30
python3 usbwatch.py capture 2:5 --csv session.csv --duration 30
python3 usbwatch.py replay session.pcap
```

Alternatively run `./usbwatch list` (set executable permissions if your ZIP extractor removed them). Linux target 2:5 is bus 2, device address 5; the tool selects usbmon2 and retains events only for that device. Other bus records may briefly pass through the process's memory, but are not printed or saved by USBWatch.

On either platform, press Ctrl+C to stop indefinite live monitoring. Stop capture before disconnecting the device: the operating system can reuse a device address after unplug/replug. List again after reconnecting.

## Commands

| Command | Function |
| --- | --- |
| `list [--json]` | List USB devices. |
| `watch TARGET [OPTIONS]` | Show live events and optionally save them. |
| `capture TARGET [OPTIONS]` | Watch and save; at least one of --pcap, --csv, --jsonl is required. |
| `replay FILE [OPTIONS]` | Read a previously captured classic USB PCAP. |
| `describe [HID-ID or USBPcapN:ADDRESS] [--vid-pid VID:PID]` | Windows: list HID collections, USBPcap capture addresses where verified, and report capabilities. |
| `query HID-ID --report ID` | Windows: read a single advertised HID feature report. |
| `poll HID-ID --report ID` | Windows: repeatedly read a selected advertised HID feature report. |
| `probe TARGET` | Windows: request CH57x layout; optionally repeat and log raw replies. |
| `read-layers TARGET` | Windows: request stored CH57x layer bindings; optionally select layers and log raw replies. |
| `bind-keys TARGET --bind LAYER:SLOT:KEY` | Windows: legacy CH57x numerical-slot binding editor. |
| `restore-keys TARGET --backup FILE` | Windows: preview or restore only the keys edited by a prior transaction. |
| `profiles`, `show-profile NAME\|FILE` | Discover and inspect declarative USB profiles. |
| `configure TARGET --profile NAME --bind LAYER:CONTROL:KEY` | Preview or apply named bindings through a supported adapter. |
| `restore-config TARGET --profile NAME --backup FILE` | Restore an adapter's prior binding transaction. |
| `export-profile TARGET --profile NAME --output FILE` | Read back actual bindings and export an updated decoding profile. |
| `--help`, `--version` | Usage and version. |

Common watch/capture/replay options:

- `--pcap FILE` or `-o FILE`: retain raw selected-device records and write a Wireshark-compatible classic PCAP.
- `--csv FILE`: save timestamped I/O events as comma-separated rows for time-series analysis.
- `--jsonl FILE`: retain decoded events including the complete captured payload as hex, one JSON object per line.
- `--endpoint 0x81`, `--direction in` or `out`, `--payload-only`: narrow the **screen display only**. Output files still retain all selected-device events, including setup, submissions and completions, so protocol analysis is not broken.
- `--profile NAME|FILE` and `--events FILE`: opt-in data-driven decoding and separate logical event CSV.
- `--format text|json|csv|events`: choose stdout format. CSV emits a header followed by one comma-separated row per displayed event, flushed immediately. Summary and backend diagnostics go to stderr.
- `--hex-limit 128`: maximum number of bytes shown in each text row, default 48; no effect on file data.
- `--count 1000`: stop after 1,000 selected records (both submissions and completions count).
- `--quiet`: avoid terminal traffic while saving a PCAP, CSV or JSONL file.

Live-only options: `--duration SECONDS`, `--snaplen BYTES` (default 65535), `--backend PATH`.

Replay-only option: `--target BUS:ADDRESS` filters using the bus number actually present in the saved PCAP (not necessarily the USBPcap capture interface index on Windows).

For example:

```bash
python3 usbwatch.py watch 2:5 --direction in --endpoint 0x81 --payload-only
python3 usbwatch.py capture 2:5 -o raw.pcap --csv decoded.csv --jsonl decoded.jsonl --quiet --duration 60
python3 usbwatch.py replay raw.pcap --format json
python3 usbwatch.py replay raw.pcap --target 2:5 --pcap selected.pcap
```

Output files must be new: the tool refuses to overwrite existing files. New files use owner-only permissions where the OS supports them. Keep captured data private, because USB I/O can contain personal or confidential information. A PCAP contains raw data, including metadata and payload bytes, rather than only the formatted terminal text.

## CSV time-series output

```powershell
.\usbwatch.cmd watch USBPcap1:3 --csv io.csv
.\usbwatch.cmd capture USBPcap1:3 --csv io.csv --duration 60 --quiet
.\usbwatch.cmd capture USBPcap1:3 --pcap raw.pcap --csv series.csv
.\usbwatch.cmd replay raw.pcap --csv offline.csv --quiet
```

To watch CSV directly on the console or send it through a pipe:

```powershell
.\usbwatch.cmd watch USBPcap1:3 --format csv
.\usbwatch.cmd watch USBPcap1:3 --format csv > io.csv
.\usbwatch.cmd watch USBPcap1:3 --format csv | Tee-Object -FilePath io.csv
```

For a live CSV file and console simultaneously, use the built-in file writer:

```powershell
.\usbwatch.cmd watch USBPcap1:3 --format csv --csv io.csv
```

You can follow the built-in file from another PowerShell terminal using
`Get-Content io.csv -Wait` (or `tail -f io.csv` on Linux).
Both CSV outputs automatically flush each row and the header as soon as they are written;
there can still be upstream capture-driver/backend latency. The built-in writer uses UTF-8
and will not overwrite an existing file. Shell redirection and Tee-Object follow the shell's
own encoding and overwrite rules. Do not redirect stdout to the same path specified by
`--csv` or another USBWatch output option.

Each selected USB event becomes one row, in capture order. The CSV always has a header, even if no matching events occur. It can be exported on its own or along with PCAP and JSONL.

| Column | Meaning |
| --- | --- |
| timestamp_utc | UTC timestamp (ISO 8601). |
| timestamp_ns | Exact Unix timestamp in integer nanoseconds; original backend precision applies. |
| elapsed_ns, elapsed_seconds | Relative time since the first selected event, integer ns and exact decimal seconds. May be negative if the source clock goes backwards. |
| bus, device | Host USB bus and device address. |
| direction | IN (device to host) or OUT (host to device), as defined for the capture format. |
| endpoint, transfer, event | Endpoint address, transfer type, submission/completion/error. |
| request_id | Hex request identifier for correlating events. |
| status | Completed/error event's numeric status; empty if unavailable. |
| reported_length, declared_captured_length | Original pseudoheader lengths, in bytes. |
| captured_length | Size of the actual captured payload. |
| in_bytes, out_bytes | Captured payload size allocated to the indicated direction; useful for aggregation. These do not account for uncaptured wire traffic. |
| truncated | 1 if the capture record is truncated, else 0. |
| control_stage | USBPcap control stage if present; otherwise empty. |
| setup_hex, payload_hex | Full captured setup/payload bytes in hex; empty if absent. |

Zero-payload records (e.g. submissions/completions) are retained for correlation. USBPcap setup bytes can be present in both setup_hex and payload_hex; do not count them twice. Linux setup bytes are stored separately from the captured payload, so in_bytes/out_bytes refer to payload_hex only. The hex display limit is not applied to the CSV. The screen-only direction, endpoint and payload filters apply to CSV printed to stdout, but do not remove rows from the file written by --csv. By default both streams contain identical events and share the same time origin.

For lossless import into pandas, keep hex and identifiers as strings. In spreadsheet software, import timestamp_ns as text to avoid loss of nanosecond digits from floating-point conversion.

```python
import pandas as pd

events = pd.read_csv("io.csv", dtype={"payload_hex": "string", "setup_hex": "string",
                                     "request_id": "string", "endpoint": "string"})
events["time"] = pd.to_datetime(events["timestamp_ns"], unit="ns", utc=True)
throughput = events.set_index("time")[["in_bytes", "out_bytes"]].resample("1s").sum()
```

These are irregularly sampled event time series, not fixed-rate measurements. The optional pandas example is for subsequent analysis, not a dependency of USBWatch.

## Windows HID discovery and feature interrogation

The passive capture commands above are unchanged. A hardware mode/profile selector
may change only device-local state and generate no interrupt report. If the
firmware exposes that state in a HID feature report, Windows can request it
using the HID class driver. These commands use Python ctypes and Windows'
Hid.dll, CfgMgr32.dll and Kernel32.dll; no pip packages, USBPcap installation
or administrator elevation are required merely to run `describe`. Access
to individual HID collections remains subject to the normal Windows driver
permissions. No permissions are changed or bypassed.

### Step 1 — identify the device and the HID collection

```powershell
.\usbwatch.cmd describe
```

This lists each present HID top-level collection (a composite device can have
several), vendor/product ID, product name, usage page/usage, and input, output,
and feature report IDs and maximum lengths. It also lists the advertised
feature controls. Add `--details` for all controls, `--paths` to include
Windows device paths, or `--json` for complete structured metadata.

### USBPcap address correlation (new in 0.1.5)

The first field of each collection is now its verified USBPcap capture target,
or `-` if no reliable association is available. For a composite USB device,
several HID collections may refer to the same capture address.

```powershell
.\usbwatch.cmd describe
.\usbwatch.cmd describe USBPcap1:6
.\usbwatch.cmd describe --vid-pid 1189:8840
.\usbwatch.cmd describe USBPcap1:6 --json
```

The second command lists only HID collections belonging to the physical device
at that current capture address. The VID:PID filter can be combined with it.
The HID-... identifier remains a fingerprint of the Windows collection path;
use that identifier, not the USBPcap address, for `query` and `poll`.

The mapping uses USBPcap's root-hub symbolic-link query, Windows USB hub
port metadata (USB device address, descriptor VID:PID and driver key), and
SetupAPI/Configuration Manager to resolve each HID interface and its parent
device chain. It does not match device names, enumeration order, or VID:PID
alone. This avoids conflating two identical attached devices. Hubs are
traversed recursively. No USB capture is started and no configuration or
HID reports are written. The hub handle is opened with the documented
Windows hub access flags, but only metadata IOCTLs are sent.

USBPcapCMD's root interface list is used when available; otherwise the program
looks for the driver's current DOS-device aliases. Specify `--backend PATH`
to point at a different USBPcapCMD executable. If the topology cannot be
queried or the association is ambiguous, normal describe still works, with
an unmatched `-` instead of a guessed address. The JSON keys
`usbpcap_target` (null for unmatched) and `usbpcap_match` make the result
explicit; `--paths` also shows the matching status in the text listing.

If the program cannot match an address, check whether USBPcap is installed
and accessible, stop any active USB capture, and run `list` / `describe`
again. Address assignments can change with replugging or rebooting; take a
fresh snapshot before selecting a target. Use `describe --no-usbpcap` to skip
the topology lookup when you only want HID capabilities. If unplugging a
device changes the set of collections, that is a useful independent check.

Windows exposes parsed HID collection capabilities through its HID API;
this is not a dump of the original binary USB report descriptor. The
reported IDs are those associated with advertised button/value controls.
An advertised feature length includes the first report-ID byte, which
is zero for an unnumbered report. It is the maximum buffer length for the
collection; trailing bytes may be padding. The program does not guess
unadvertised IDs or manufacture a report ID from a report length.

### Step 2 — query one advertised feature report

Copy the exact HID-ID and one feature report ID shown on its **feature** line.
The following is an illustration only (substitute your actual values):

```powershell
$hid = 'HID-0123456789ABCDEF'
.\usbwatch.cmd query $hid --report 0x01
```

If the report has ID zero, use `--report 0`. Query returns the raw,
hexadecimal Windows report buffer including its ID byte. Before reading,
the program opens a shared read-only handle and validates the feature report
ID and buffer length on that very handle. An unsupported ID is rejected;
no feature request is sent. It never guesses report IDs or sends control
writes. Windows may deny the read on protected collections such as keyboards;
try another collection belonging to the same physical device if one is
advertised, not a replacement driver or a security workaround.

### Step 3 — investigate a three-position mode selector

Select mode 1 on the hardware. With the report that you successfully
queried, run:

```powershell
.\usbwatch.cmd poll $hid --report 0x01 --interval 0.5 --duration 30 --format csv --csv modes.csv
```

Hold each mode for a few seconds, cycle 1 → 2 → 3 → 1 → 2 → 3, and
stop with Ctrl+C (or let the duration expire). Repeat for other advertised
feature reports if appropriate, using a new CSV filename each time.
The console and CSV file are flushed per sample. Optional `--changes-only`
shows the baseline and changes on stdout; the saved CSV still contains every
sample. `--count N` adds a maximum successful-sample limit; by default the
poll runs for up to 30 seconds and waits 0.5 seconds between completed
requests. The minimum interval is 0.25 seconds. Each read is sequential;
no overlapping reads or catch-up bursts. If the driver/device stalls,
a synchronous HID request may take longer than the requested duration;
there is no guaranteed per-request timeout in this release. Stop if the
device behaves unexpectedly.

The feature time series has a separate CSV schema:

| Column | Meaning |
| --- | --- |
| timestamp_utc, timestamp_ns | UTC wall-clock time when the query started; ns integer and ISO 8601. |
| elapsed_seconds | Monotonic elapsed time since polling started. |
| collection, report_id | Selected HID collection and explicit report ID. |
| sample, changed | Sample index (1-based); 1 if buffer differs from last successful sample, otherwise 0 (including baseline). |
| query_ms | Time spent in the query. |
| length, report_hex | Returned Windows buffer length and complete hexadecimal bytes, including the ID and possible padding. |

These are sampled feature-report states, not USB packet captures. A
changing byte may encode a mode, but correlation with repeated known mode
transitions is required to establish its meaning. No change does not rule out
a mode selector that is internal, has no report, or requires a documented
vendor protocol. If the target has no readable feature reports, report that
result instead of blindly querying unknown reports or writing arbitrary bytes.

`query` / `poll` support text, JSON-lines and CSV stdout, an optional new
`--csv FILE`, and `--quiet` with a file. Output files are not overwritten.
The full Windows paths in `describe --paths` / `--json` can include
hardware identifiers; review before sharing.

Windows HID documentation:
- https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/collection-capability
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/hidsdi/nf-hidsdi-hidd_getfeature
- https://learn.microsoft.com/en-us/windows-hardware/drivers/install/enumerating-installed-device-interface-classes

## CH57x vendor-protocol diagnostics (new in 0.1.6)

Some CH57x macro keypads have no feature reports but expose a vendor-defined
input/output collection. The new Windows-only commands are restricted to
VID:PID 1189:8840, usage page FF00, usage 0001, and 65-byte input and output
reports with report ID 03. USBWatch revalidates these properties on the
opened handle. Select an exact HID-ID or a currently verified USBPcap
physical target (not a VID:PID alone); ambiguous selections fail closed.
They use the native Windows HID driver and no additional Python packages.

First close the vendor's programming application (if running), list the
device again, and confirm the expected collection:

```powershell
.\usbwatch.cmd describe USBPcap1:6
.\usbwatch.cmd probe USBPcap1:6
```

The second command actively sends a layout-read request (report prefix
`03 FB FB FB`, zero padded to 65 bytes) and waits for a layout reply.
It prints the raw request and received reports, along with a tentative
decoding of the layout fields. If no supported reply is received, the
program stops. This is not a passive capture or a feature-report query.

If the first probe succeeds, select mode 1, start a new run, and hold
each hardware mode for roughly three seconds while cycling twice through
1, 2 and 3:

```powershell
.\usbwatch.cmd probe USBPcap1:6 --count 25 --interval 1 --format csv --csv mode-probe.csv
```

This samples the full layout reply and marks whether it differs from the
preceding successful reply. It is an experiment: the layout command is
not a verified active-layer query, and the reply may be identical across
all three hardware modes. A changing byte would need to be correlated
with multiple known transitions.

Separately, after a successful layout probe, read the stored configuration
of each of the three layers:

```powershell
.\usbwatch.cmd read-layers USBPcap1:6 --format csv --csv layers.csv
.\usbwatch.cmd read-layers USBPcap1:6 --layer 2
```

This requests the standard read window (15 key slots and three encoder
slots) using the report prefix `03 FA 0F 03 layer`, padded with zeros.
It is not a command to switch the active layer. The program logs all
received reports, including unexpected types or replies for another
layer; interprets known binding fields where possible; and stops if
layout discovery fails or a layer produces no matching replies. The
default response window is three seconds (`--timeout`), with a 0.4-second
idle gap (`--idle`) to delimit a layer's replies. Because no verified
end marker is available, an idle boundary does not guarantee complete
readback. Transfer waits are bounded and outstanding operations are
cancelled on timeout; a malfunctioning driver can still delay cancellation.
Different firmware revisions may not support either request.

Both commands provide `--format text|csv|json`, and optional `--csv FILE`
for a new, immediately flushed CSV file. Timestamps, operation, sample,
direction, status, full report hex and decoded fields are included.
These read commands do not provide arbitrary output reports or configuration writes. The separate binding editor below is explicitly opt-in. Nevertheless, these are active vendor requests whose
behavior depends on the device's firmware; stop if the device behaves
unexpectedly. Stored macros may contain passwords or other sensitive
text, so review readback logs before sharing them.

## CH57x binding editor (legacy numerical-slot interface)

Windows only. Restricted to the previously observed 1189:8840, FF00:0001,
65-byte report-ID-3 collection, with the exact layout reply `03 FB 0C 02 00`
followed by zeros. The writer requires exactly 24 distinct readback slots
in each of the three layers, for 72 raw records. It supports physical
slots 1–12 and encoder actions 16–21, layers 1–3, and plain unmodified
A–Z, 0–9, F1–F24. Existing targeted bindings must already be canonical
single-key bindings, with no modifier and zero unused bytes. It refuses to replace
a macro, media action, or unfamiliar record. It does not write the
hardware geometry, LED settings, firmware, or inactive slots.

All operations are read-only previews unless `--apply` is given. The
following commands change slot 1 in layers 2 and 3 to X and Y, leaving
layer 1 alone. On the observed keypad slot 1 corresponds to U1, based
on the prior capture of key A. Close any other programming applications,
do not press the keypad during programming, and use a wired connection.
Check the current target address first.

```powershell
.\usbwatch.cmd describe USBPcap1:6
.\usbwatch.cmd bind-keys USBPcap1:6 --bind 2:1:X --bind 3:1:Y
.\usbwatch.cmd bind-keys USBPcap1:6 --bind 2:1:X --bind 3:1:Y --backup original-bindings.json --apply --csv programming.csv
```

The apply command requires a fresh backup filename and persists all 72
raw readable records, the intended changes, layout, and collection ID
before sending a write. Existing files are never overwritten. Each
modified physical slot is written and committed separately, using the
standard CH57x-1 format: command FE with the single-key record, then
AA AA, FD FE FF, AA AA (each report has the 03 report ID and zero
padding). The program reads back all 72 records after *each* edit and
compares them with the expected state. If a report fails or anything
differs, it stops before further edits. There is no automatic retry
or automatic rollback. An interruption can leave partially applied
changes. Successful USB output alone is not treated as confirmation.

Use the original backup to preview a restore, then explicitly apply:

```powershell
.\usbwatch.cmd restore-keys USBPcap1:6 --backup original-bindings.json
.\usbwatch.cmd restore-keys USBPcap1:6 --backup original-bindings.json --apply --csv restore.csv
```

Restore only changes the intended slots, only if the device collection
ID and layout match, each edited slot contains either the original
or planned record, and every other readable record is identical to the
backup. This also supports restoring a partially completed transaction.
It refuses to overwrite intervening edits or unexpected state; do not
force a restore if it refuses. Keep the backup private, as readable
macros may contain confidential material.

This is a **binding backup**, not a full firmware or device backup.
The FA protocol does not expose all settings (including lighting and
inter-step delays), and no backup of those settings is claimed.
No such settings are intentionally written. Never disconnect the device
or interrupt the command during a write. The programming protocol is
documented by independent reverse-engineering projects; physical write
behavior on this particular keypad is still untested. Readback of
binding data is not proof of physical key behavior or persistence
through a power cycle. Test U1 in each mode after applying.

Protocol reference:
https://github.com/jvspier/macropad-rebind/blob/main/docs/PROTOCOL.md
(standard CH57x-1 record format, programming sequence, readback limits).

## Generic device profiles and configuration adapters (0.1.8)

USBWatch treats USB transport, report decoding and device configuration as
separate concerns. Capture and replay do not need to know the device type.
A profile is optional declarative JSON, never executable code. It may
describe any device whose transfers can be observed, while active
configuration requires a separately implemented, explicitly allowlisted
adapter. Generic configuration is not possible for unknown proprietary
protocols merely because their raw packets can be captured.

```powershell
.\usbwatch.cmd profiles
.\usbwatch.cmd show-profile ch57x-12x2
.\usbwatch.cmd show-profile example-sensor
```

The keypad profile illustrates a keyboard usage array. The sensor profile
is a synthetic example of scalar and relative data extraction, not a
claim about a real sensor. A custom profile can use any supported
endpoint, direction, transfer kind, completion/submission, exact packet
length, and optional byte prefix. Fields support:

- `set`: an array of unsigned integer values, emitting press/release
  when set membership changes; duplicates and configured ignored values
  do not create events.
- `scalar`: an absolute integer value, emitting the initial value and
  changes.
- `delta`: a relative integer value, emitting each nonzero delta (even
  when repeated).
- Fields have a byte offset, width (1–4), array count (1–64 for set), byte
  order, optional signed representation, and optional unsigned mask and
  shift. The `map` dictionary maps decimal value strings to a control name
  and optional layer. `ignore` excludes values; `invalid` suppresses the
  whole field update for specified error values. Truncated and failed
  transfers are ignored. Profiles are validated before live capture.
  This is an explicit decoding model, not automatic HID-descriptor parsing.

Example workflow for the verified keypad, which already has the A/X/Y
experiment programmed:

```powershell
.\usbwatch.cmd export-profile USBPcap1:6 --profile ch57x-12x2 --output keypad-current.json
.\usbwatch.cmd watch USBPcap1:6 --profile keypad-current.json --format events --events controls.csv --csv raw.csv
```

The exported profile describes the actual stored assignments, rather
than assuming factory defaults. It labels the layer only when a key
signature occurs exactly once across the 54 physical actions; repeated
signatures for one control leave the layer blank, and signatures shared
by distinct controls are labelled ambiguous. It refuses to generate
a supposedly reliable mapping when a physical binding is not a supported
single-key record. It does not query the live hardware selector.
The `--events` CSV contains decoded events (including timestamp, bus,
device, endpoint, profile ID, stream, field, control, layer, event type,
numeric value and raw payload). Raw capture CSV and PCAP remain unchanged.
Display filters only affect the console, not saved raw/decoded data.
Press/release state is inferred from observed reports, so a missing
report, mid-press start, removal or dropped capture can affect inference.
No events are synthesized at capture end. Scalar/delta decoding is
profile-defined; it is not automatically calibrated to physical units.

For offline decoding:

```powershell
.\usbwatch.cmd replay recording.pcap --target 1:6 --profile keypad-current.json --format events --events decoded.csv
```

An explicit target is required for profile replay so unrelated devices
are not accidentally interpreted using the same map. Profiles do
not automatically identify a physical device; select the correct one.

### Generic configuration interface

The existing CH57x hardware validation, backup and readback routines are
behind the `ch57x-standard-12x2` adapter. Other devices need their own
protocol adapters, never arbitrary write bytes embedded in JSON.
Use logical control names from the profile instead of numeric slots:

```powershell
.\usbwatch.cmd configure USBPcap1:6 --profile ch57x-12x2 --bind 2:upper.cw:F13
```

This is a preview. The optional `--unique` planner preserves the first
occurrence of each existing plain-key signature and assigns distinct
remaining keys to collisions across all 54 physical action/layer pairs.
The allocation is deterministic, with letters/digits first, then F13–F24,
then F1–F12. Function keys and ordinary keys can trigger application actions;
keep a harmless application focused during physical tests. In particular,
do not assume a distinct signature is an inert key. No changes occur
unless explicitly applied:

```powershell
.\usbwatch.cmd configure USBPcap1:6 --profile ch57x-12x2 --unique
.\usbwatch.cmd configure USBPcap1:6 --profile ch57x-12x2 --unique --backup before-unique.json --apply --csv programming54.csv
.\usbwatch.cmd export-profile USBPcap1:6 --profile ch57x-12x2 --output keypad-unique.json
.\usbwatch.cmd watch USBPcap1:6 --profile keypad-unique.json --format events --events all-controls.csv
```

Each changed slot is independently committed and all 72 stored records
are read and verified after each changed slot. A full remap may take
over a minute. Do not disconnect or press buttons during programming.
Restore only the transaction's changes with the original backup, after
a preview:

```powershell
.\usbwatch.cmd restore-config USBPcap1:6 --profile ch57x-12x2 --backup before-unique.json
.\usbwatch.cmd restore-config USBPcap1:6 --profile ch57x-12x2 --backup before-unique.json --apply
```

The old numerical-slot commands remain available. Prior 0.1.7
single-letter programming has been verified on the user's keypad.
The expanded encoder/function-key programming and generic decoding
are new and tested with simulation and real captured readback data,
not yet through live hardware programming. Profiles cannot update firmware,
access arbitrary USB writes or bypass the adapter's validation. Firmware
and hidden settings remain outside the binding backup.

## Reading the output

Sample synthetic traffic (the actual test fixture includes these events):

```
2023-11-14T22:13:20.001000000Z 001:005 OUT ep=0x02 BULK SUBMIT ... data=5 reported=5  50 49 4e 47 00 |PING.|
2023-11-14T22:13:20.002001000Z 001:005 IN  ep=0x81 BULK COMPLETE ... data=7 reported=7  50 4f 4e 47 00 80 ff |PONG...|
```

- IN = device to host, OUT = host to device. For Linux control requests, this denotes the endpoint/data-stage direction; any SETUP bytes shown separately travel from host to device. USBPcap setup-stage records are labelled OUT.
- SUBMIT and COMPLETE normally share a request ID; ERROR is a Linux submission error. A request may have no captured bytes, e.g. a read submission or a write completion. The I/O status field is shown only on completed/error events.
- `reported` is the pseudoheader's length field (URB requested/actual length on Linux, recorded transfer-data length on USBPcap); it is not always the number of payload bytes in the record.
- `TRUNCATED` marks a capture that declares more data than present. The display's hex limit is separate.
- ISO data is presented as captured buffers, not reassembled per-frame; PCAP retains the original ISO descriptors.
- Standard PCAP variants: USBPcap link type 249, Linux USB 189 and Linux extended USB 220, little/big endian, micro/nanosecond timestamps. PCAPNG must first be converted with Wireshark's editcap to PCAP, using one supported link type.
- Higher-throughput devices can overwhelm OS capture buffers or the terminal. Use `--quiet` to reduce display overhead; it does not guarantee lossless capture. Backend diagnostics are preserved on stderr, but USBWatch does not independently report kernel capture loss. Long unlimited captures can consume disk space.

## Test and example

```bash
python3 -m unittest discover -s tests -v
python3 usbwatch.py replay tests/usbpcap-sample.pcap
```

The sample is the existing synthetic test capture from Xenon 0.5.2. The tests cover it, synthetic Linux captures, endianness, timestamps, control and ISO records, filtering, raw PCAP/CSV/JSONL output, immediate CSV stdout/file flushing, no-overwrite handling, malformed captures, inventory parsing and simulated live processes with count and duration limits.

The development environment has no physical USB devices or capture drivers exposed.
Actual USBPcap capture, Linux usbmon/dumpcap capture, Windows HID interrogation
and the USBPcap-to-HID address mapping must be tested on your hardware. New HID tests check ABI structure
sizes, simulated capability retrieval, explicit report validation, stable collection
selection, query timing, change detection, and live CSV output. Topology tests cover packed Windows data layouts, recursive hub discovery,
same-model devices on different USBPcap roots, exact driver-key ancestry,
address filtering and ambiguous or unavailable mappings. They do not establish
that a particular Windows driver grants feature-read or topology access or that a specific
device implements a readable mode report. The 0.1.6 tests additionally cover the restricted CH57x request formats, exact collection selection, simulated overlapped I/O and cancellation, reply decoding, timeout handling, and raw CSV logging. The layout and binding-read commands have been exercised on a 12-key keypad with VID:PID 1189:8840; the new programming and restore commands are tested with simulated devices only. Tests cover exact commit frames, read-only previews, exclusive backup creation, complete readback, partial-transaction restoration and early termination on mismatches. Passive capture is not guaranteed to be
lossless at high throughput.

## Backend documentation

- Linux usbmon: https://docs.kernel.org/usb/usbmon.html
- USBPcap: https://desowin.org/usbpcap/
- USBPcap record format: https://desowin.org/usbpcap/captureformat.html
- dumpcap: https://www.wireshark.org/docs/man-pages/dumpcap.html
