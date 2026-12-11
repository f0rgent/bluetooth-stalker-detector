# Bluetooth Stalker Detector

A small Python script that listens to Bluetooth Low Energy around you and tells you **what** each device is: earbuds, headsets, watches, trackers, TVs, kettles. It runs non-stop, remembers every device, and flags the ones that **come back** after being gone (`BACK x2`, `BACK x3`). If the same headset shows up at your office, at lunch and at home, you will see it.

Built with Claude Opus 5.5. Get Claude: https://f0rgent.github.io/claude

- Read-only: it only listens to broadcasts, never connects or pairs.
- Nothing leaves your machine. The log is a local file, `bt_log.jsonl`.
- Phones are hidden by default. You see Bluetooth accessories, and `CALL` marks anything that can carry a phone call (earbuds, headsets, car kits, watches).

## Install (Mac)

The Python that ships with Xcode on macOS is 3.9, so pin these versions (newer pyobjc has no 3.9 wheels):

```bash
python3 -m pip install --user "bleak==1.1.1" "pyobjc-core==11.1" "pyobjc-framework-CoreBluetooth==11.1" "pyobjc-framework-libdispatch==11.1"
```

On Python 3.10+ or on Linux/Windows, `pip install bleak` is enough.

## Run

```bash
caffeinate -i python3 bluetooth_stalker_detector.py   # Mac: runs until Ctrl+C, Mac won't sleep
python3 bluetooth_stalker_detector.py                 # same, any OS
python3 bluetooth_stalker_detector.py --seconds 20    # one 20 s scan, then a table
python3 bluetooth_stalker_detector.py --selftest      # check the recognizer, no Bluetooth needed
```

The first run on a Mac may say "Bluetooth is turned off". Give Terminal Bluetooth access (System Settings, Privacy & Security, Bluetooth) and run it again.

## Options

| Option | What it does |
|---|---|
| `--seconds N` | One scan of N seconds, then a table (default 0 = continuous) |
| `--every N` | Continuous mode: report and log every N seconds (30) |
| `--gap N` | A device counts as "back" after N minutes away (10) |
| `--phones` | Also show phones |
| `--trackers` | Show only trackers (AirTag, SmartTag, Tile) |
| `--place TEXT` | Label for the log, e.g. `office` |
| `--log FILE` | Log path (`bt_log.jsonl`) |
| `--json FILE` | Save the final table as JSON |

## Output

- `NEW` the first time a device is seen.
- `BACK xN` when it returns after `--gap` minutes away. That is the line to watch.
- A status line: how many devices are nearby now, how many can carry a call, how many seen since start.
- Ctrl+C prints a table of everything: kind, what it is, maker, signal, rough distance, CALL, visits.

## How it identifies devices

From the advertisement packet only:

- Manufacturer data: company id (Apple, Samsung, Microsoft and others), and for Apple the message type (Find My, AirPods model, Nearby).
- Service UUIDs: Tile, Samsung SmartTag, Google Find My Device network, Fast Pair, LE Audio and telephony services.
- The device name, if it broadcasts one.

## Limits

- Many devices rotate their Bluetooth address every ~15 minutes, so one device can look like several. `BACK` works best with devices that keep a stable address or name.
- Distance is a rough guess from signal strength. Walls and bodies change it a lot.
- A device that is not advertising (already connected, or asleep) is invisible.
- One `BACK` is not proof of anything. Busy places repeat. Look for the same device in different places, and if you feel unsafe, talk to the police, not the person.

## License

MIT

---

Get Claude: https://f0rgent.github.io/claude
