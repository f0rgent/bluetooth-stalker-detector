#!/usr/bin/env python3
"""
bluetooth_stalker_detector.py - step 1 of bt-catcher: scan Bluetooth Low Energy (BLE)
devices around you and say WHAT each one is.

Usage:
  pip3 install bleak   (Mac Python 3.9: see README for pinned versions)
  Get Claude: https://f0rgent.github.io/claude
  python3 bluetooth_stalker_detector.py                 # runs NON-STOP until Ctrl+C, logs to bt_log.jsonl
  caffeinate -i python3 bluetooth_stalker_detector.py   # Mac: same, and the Mac will not sleep
  python3 bluetooth_stalker_detector.py --seconds 20    # one 20 s scan, then a table
  python3 bluetooth_stalker_detector.py --trackers      # show only trackers (AirTag, SmartTag, Tile...)
  python3 bluetooth_stalker_detector.py --selftest      # check the recognizer without Bluetooth

Continuous mode prints each NEW device once, prints BACK xN when a device
returns after --gap minutes away (default 10), and writes who is nearby to the
log every --every seconds (default 30). Ctrl+C prints a table of everything.
Phones are hidden (use --phones to show them): only Bluetooth accessories.
"CALL" marks devices that can carry a phone call: earbuds, headsets, car kits,
smartwatches.

Works on Mac (CoreBluetooth), Linux (BlueZ) and Windows. Nothing leaves the
machine. Read-only: it only listens to broadcasts, never connects or pairs.

How it identifies a device (from the advertisement packet only):
- Manufacturer data: company id (Apple 0x004C, Samsung 0x0075, Microsoft 0x0006...)
  and, for Apple, the message type byte (Find My, AirPods, Nearby Info, iBeacon...).
- Service UUIDs: Tile (FEED/FEEC), Samsung SmartTag (FD5A), Google Find My
  Device network (FEAA frame 0x40/0x41), Fast Pair (FE2C), Xiaomi (FE95)...
- Device name, if it broadcasts one.

Honest limits:
- Most phones and many gadgets change their Bluetooth address every ~15 min
  (privacy). A new address does not mean a new device.
- On a Mac you never see the real address: macOS shows a per-Mac UUID instead.
- Distance is a rough guess from signal strength (RSSI). Walls and bodies change it a lot.
- An AirTag next to its owner's iPhone looks different from a "separated" one.
  Separated = away from the owner for a while, the case that matters for stalking.
"""
import argparse, asyncio, json, math, sys
from datetime import datetime, timezone

# ---------------------------------------------------------------- tables ---
COMPANIES = {  # Bluetooth SIG company ids (only ones we are sure about)
    0x004C: "Apple", 0x0075: "Samsung", 0x0006: "Microsoft", 0x00E0: "Google",
    0x0087: "Garmin", 0x038F: "Xiaomi", 0x027D: "Huawei", 0x009E: "Bose",
    0x012D: "Sony", 0x00C4: "LG Electronics", 0x01DA: "Logitech", 0x0001: "Nokia",
    0x01AB: "Meta (Facebook)", 0x02E5: "Espressif (ESP32 chip)", 0x0059: "Nordic (chip)",
    0x000D: "Texas Instruments (chip)", 0x000A: "Qualcomm (chip)", 0x000F: "Broadcom (chip)",
    0x005D: "Realtek (chip)", 0x02FF: "Silicon Labs (chip)", 0x0499: "Ruuvi", 0x0969: "SwitchBot",
}

# 16-bit service UUIDs that say a lot on their own
SERVICES = {
    "feed": ("tracker", "Tile tracker"),
    "feec": ("tracker", "Tile tracker"),
    "fd5a": ("tracker", "Samsung SmartTag / Galaxy Find network"),
    "fe33": ("tracker", "Chipolo tracker (likely)"),
    "fd84": ("tracker", "Tile (newer)"),
    "fe2c": ("audio", "Google Fast Pair device (earbuds / headphones / speaker)"),
    # LE Audio + telephony services: headsets and earbuds that carry calls
    "184b": ("audio", "Headset with call support (Telephone Bearer)"),
    "184c": ("audio", "Headset with call support (Telephone Bearer)"),
    "184e": ("audio", "LE Audio earbuds / headphones"),
    "1850": ("audio", "LE Audio earbuds / headphones"),
    "1855": ("audio", "LE Audio headset (calls + media)"),
    "111e": ("audio", "Hands-free headset / car kit (calls)"),
    "1108": ("audio", "Headset (calls)"),
    "fe95": ("iot", "Xiaomi device (Mi band, sensor...)"),
    "fe9f": ("phone", "Google / Android device"),
    "fef3": ("phone", "Google device"),
    "fd6f": ("phone", "Exposure Notification (old COVID API)"),
    "180d": ("wearable", "Heart-rate sensor"),
    "1812": ("accessory", "Keyboard / mouse (HID)"),
    "180f": ("unknown", "Battery service"),
    "fe07": ("accessory", "Sonos"),
    "fe03": ("iot", "Amazon Alexa device"),
    "fd44": ("iot", "Apple HomeKit accessory"),
    "fe78": ("accessory", "HP printer"),
    "fe9a": ("iot", "Estimote beacon"),
    "feaa": ("beacon", "Eddystone beacon"),
}

APPLE_TYPES = {
    0x02: ("beacon", "iBeacon"),
    0x03: ("unknown", "Apple AirPrint"),
    0x05: ("phone", "Apple AirDrop"),
    0x06: ("iot", "Apple HomeKit"),
    0x07: ("audio", "AirPods / Beats (proximity pairing)"),
    0x08: ("phone", "Apple 'Hey Siri'"),
    0x09: ("computer", "Apple AirPlay target (Apple TV, Mac, speaker)"),
    0x0A: ("computer", "Apple AirPlay source"),
    0x0B: ("wearable", "Apple Watch (Magic Switch)"),
    0x0C: ("phone", "Apple Handoff (iPhone / iPad / Mac in use)"),
    0x0D: ("phone", "Apple Tethering target (iPhone hotspot)"),
    0x0E: ("phone", "Apple Tethering source"),
    0x0F: ("phone", "Apple Nearby Action (setup, Wi-Fi share)"),
    0x10: ("phone", "Apple device (iPhone / iPad / Mac / Watch)"),
    0x12: ("tracker", "Apple Find My"),
    0x16: ("phone", "Apple Nearby Info (newer iOS)"),
}

ORDER = {"tracker": 0, "unknown": 1, "beacon": 2, "phone": 3, "audio": 4, "wearable": 5,
         "accessory": 6, "computer": 7, "iot": 8}


def short_uuid(u):
    u = u.lower()
    if u.startswith("0000") and u.endswith("-0000-1000-8000-00805f9b34fb"):
        return u[4:8]
    return u


# ------------------------------------------------------------- recognizer ---
def identify(name, mfr, svc_uuids, svc_data):
    """Return dict(kind, what, details, tracker_note, fingerprint).

    mfr: {company_id(int): bytes}, svc_uuids: [str], svc_data: {uuid str: bytes}
    """
    kind, what, details, note = "unknown", "Unknown BLE device", [], ""
    uuids = {short_uuid(u) for u in svc_uuids} | {short_uuid(u) for u in svc_data}

    # 1) service UUIDs
    for u in uuids:
        if u in SERVICES:
            k, w = SERVICES[u]
            if ORDER[k] <= ORDER.get(kind, 9) or kind == "unknown":
                kind, what = k, w
    # Google Find My Device network trackers (FMDN): Eddystone FEAA, frame 0x40/0x41
    for u, data in svc_data.items():
        if short_uuid(u) == "feaa" and data and data[0] in (0x40, 0x41):
            kind, what = "tracker", "Google Find My Device tracker (Pebblebee, Chipolo, Moto Tag...)"
            note = "Android phones warn about these too (Unknown tracker alerts)."

    # 2) manufacturer data
    for cid, data in mfr.items():
        company = COMPANIES.get(cid, f"company 0x{cid:04X}")
        details.append(company)
        if cid == 0x004C and data:
            t = data[0]
            k, w = APPLE_TYPES.get(t, ("phone", f"Apple device (type 0x{t:02X})"))
            if t == 0x12:
                # Find My offline-finding: long payload (len byte 0x19=25) = separated from owner
                plen = data[1] if len(data) > 1 else 0
                status = data[2] if len(data) > 2 else 0
                if plen >= 0x19 or len(data) >= 27:
                    w = "Apple Find My device SEPARATED from owner (AirTag or Find My accessory)"
                    note = ("Separated = its owner has not been near it for a while. "
                            "If it keeps showing up near you in different places, check it.")
                    # status bits 4-5: device type on AirTag firmware (0=iPhone/other, 1=AirTag)
                    if (status >> 4) & 0x03 == 0x01:
                        w = "AirTag SEPARATED from owner"
                else:
                    k, w = "phone", "Apple Find My device near its owner (normal)"
            elif t == 0x07 and len(data) >= 5:
                model = (data[3] << 8) | data[4]
                w = AIRPODS.get(model, w)
            if ORDER[k] < ORDER[kind] or kind == "unknown":
                kind, what = k, w
        elif cid == 0x0075:
            if kind == "unknown":
                kind, what = "phone", "Samsung Galaxy device (phone / watch / buds)"
        elif cid == 0x0006:
            if kind == "unknown":
                kind, what = "computer", "Microsoft / Windows device (Swift Pair or PC)"
        elif cid == 0x00E0:
            if kind == "unknown":
                kind, what = "phone", "Google device"
        elif cid == 0x0087 and kind == "unknown":
            kind, what = "wearable", "Garmin watch / sensor"
        elif cid == 0x0969 and kind == "unknown":
            kind, what = "iot", "SwitchBot smart-home device"
        elif kind == "unknown" and cid in COMPANIES:
            what = f"{COMPANIES[cid]} device"

    # 3) name hints
    n = (name or "").lower()
    if n:
        hints = [("hwz_", "unknown", "Huawei device (likely, sharing beacon)"),
                 ("oclean", "iot", "Oclean electric toothbrush"),
                 ("gr-ac", "iot", "Air conditioner (Gree, likely)"),
                 ("mikettle", "iot", "Xiaomi smart kettle"),
                 ("airtag", "tracker", "AirTag"), ("smarttag", "tracker", "Samsung SmartTag"),
                 ("tile", "tracker", "Tile tracker"), ("chipolo", "tracker", "Chipolo tracker"),
                 ("pebblebee", "tracker", "Pebblebee tracker"), ("airpods", "audio", "AirPods"),
                 ("buds", "audio", "Earbuds"), ("beats", "audio", "Beats headphones"),
                 ("headset", "audio", "Headset"), ("headphone", "audio", "Headphones"),
                 ("jabra", "audio", "Jabra headset"), ("plantronics", "audio", "Poly headset"),
                 ("poly ", "audio", "Poly headset"), ("wh-", "audio", "Sony headphones"),
                 ("wf-", "audio", "Sony earbuds"), ("marshall", "audio", "Marshall headphones"),
                 ("soundcore", "audio", "Anker Soundcore earbuds"), ("freebuds", "audio", "Huawei FreeBuds"),
                 ("redmi buds", "audio", "Xiaomi earbuds"), ("pixel buds", "audio", "Pixel Buds"),
                 ("nothing ear", "audio", "Nothing Ear"), ("hands-free", "audio", "Hands-free kit"), ("watch", "wearable", "Smartwatch"),
                 ("band", "wearable", "Fitness band"), ("tv", "iot", "TV"),
                 ("macbook", "computer", "MacBook"), ("iphone", "phone", "iPhone"),
                 ("galaxy", "phone", "Samsung Galaxy"), ("jbl", "audio", "JBL speaker/headphones"),
                 ("bose", "audio", "Bose audio"), ("sony", "audio", "Sony audio"), ("pixel", "phone", "Google Pixel"),
                 ("car", "iot", "Car / car kit"), ("mi ", "wearable", "Xiaomi device")]
        for key, k, w in hints:
            if key in n:
                # the name is more specific than a maker guess ("Samsung device" -> "Galaxy Buds")
                if kind in ("unknown", "phone", "accessory", "iot") or (k == "tracker" and kind != "tracker"):
                    if not (kind == "phone" and k == "phone"):
                        kind, what = k, w
                break

    # fingerprint: stable parts of the packet (address excluded on purpose).
    # Step 2 will use it to match the same device after its address changes.
    fp_parts = [name or "", ",".join(sorted(uuids)),
                ",".join(f"{c:04x}" for c in sorted(mfr))]
    if 0x004C in mfr and mfr[0x004C]:
        fp_parts.append(f"apple{mfr[0x004C][0]:02x}")
    fingerprint = "|".join(fp_parts)

    calls = kind in ("phone", "audio") or (kind == "wearable" and "watch" in (what + " " + n).lower())
    return {"kind": kind, "what": what, "can_call": calls, "makers": sorted(set(details)),
            "tracker_note": note, "fingerprint": fingerprint}


AIRPODS = {
    0x0220: "AirPods (1st gen)", 0x0F20: "AirPods (2nd gen)", 0x1320: "AirPods (3rd gen)",
    0x0E20: "AirPods Pro", 0x1420: "AirPods Pro (2nd gen)", 0x2420: "AirPods Pro (2nd gen, USB-C)",
    0x0A20: "AirPods Max", 0x1F20: "AirPods Max (USB-C)", 0x1920: "AirPods 4", 0x1B20: "AirPods 4 (ANC)",
    0x0520: "BeatsX", 0x0620: "Beats Solo3", 0x0B20: "Powerbeats Pro", 0x1120: "Beats Studio Buds",
}


def address_type(addr):
    """BLE random-address type from the top 2 bits (only when a real MAC is visible)."""
    if not addr or ":" not in addr:
        return "hidden by OS (Mac shows a UUID)"
    try:
        top = int(addr.split(":")[0], 16) >> 6
    except ValueError:
        return "?"
    return {0b11: "static (stays the same)", 0b01: "private, rotates (~15 min)",
            0b00: "non-resolvable / public", 0b10: "reserved"}[top]


def est_distance(rssi, tx=None):
    if rssi is None:
        return None
    tx = tx if tx not in (None, 0) else -59  # typical 1 m power
    return round(10 ** ((tx - rssi) / (10 * 2.2)), 1)


# ------------------------------------------------------------------- scan ---
SHOW_PHONES = False  # phones are hidden by default: only Bluetooth accessories
SEEN = {}          # address -> record, shared so Ctrl+C can still print the summary
GAP_MIN = 10       # absent this many minutes, then seen again = a new "visit"


def _callback(dev, adv):
    now = datetime.now(timezone.utc)
    r = SEEN.get(dev.address)
    if r is None:
        r = SEEN[dev.address] = {"address": dev.address, "name": None, "rssi": [],
                                 "mfr": {}, "uuids": set(), "sdata": {}, "tx": None,
                                 "first": now, "last": now, "visits": 1, "announced": False,
                                 "returned": False}
    elif (now - r["last"]).total_seconds() > GAP_MIN * 60:
        r["visits"] += 1
        r["returned"] = True
    r["name"] = adv.local_name or dev.name or r["name"]
    if adv.rssi is not None and adv.rssi < 0:  # macOS sometimes reports 127 = "no value"
        r["rssi"].append(adv.rssi)
        del r["rssi"][:-200]
    r["mfr"].update(adv.manufacturer_data or {})
    r["uuids"].update(adv.service_uuids or [])
    r["sdata"].update(adv.service_data or {})
    r["tx"] = adv.tx_power if adv.tx_power is not None else r["tx"]
    r["last"] = now


def _scanner():
    try:
        from bleak import BleakScanner
    except ImportError:
        sys.exit("bleak is not installed. Run: pip3 install bleak")
    return BleakScanner(detection_callback=_callback)


async def scan(seconds):
    scanner = _scanner()
    print(f"Scanning {seconds} s... (keep Bluetooth on)", file=sys.stderr)
    await scanner.start()
    await asyncio.sleep(seconds)
    await scanner.stop()
    return list(SEEN.values())


def _line(x, tag):
    t = datetime.now().strftime("%H:%M:%S")
    call = "CALL" if x["can_call"] else "    "
    nm = f' "{x["name"]}"' if x["name"] else ""
    return (f"{t} {tag:9} {call} [{x['kind']}] {x['what']}{nm}  "
            f"RSSI {x['rssi_best']} ~{x['distance_m']} m  id {x['address'][:17]}")


async def watch(every, log_path, place, only_trackers):
    """Scan without stopping until Ctrl+C. Prints every new device once,
    says when a device comes back after GAP_MIN minutes away, and writes
    who is nearby to the log every `every` seconds."""
    scanner = _scanner()
    await scanner.start()
    print(f"Watching Bluetooth devices (phones hidden). Stop with Ctrl+C. Log: {log_path}", file=sys.stderr)
    prev = datetime.now(timezone.utc)
    while True:
        await asyncio.sleep(every)
        now = datetime.now(timezone.utc)
        present = [r for r in SEEN.values() if r["last"] >= prev]
        prev = now
        rows = build_rows(present)
        by_addr = {x["address"]: x for x in rows}
        for r in present:
            x = by_addr.get(r["address"])
            if x is None:  # a phone, hidden
                continue
            if only_trackers and x["kind"] != "tracker":
                continue
            if not r["announced"]:
                print(_line(x, "NEW"))
                r["announced"] = True
            elif r["returned"]:
                print(_line(x, f"BACK x{r['visits']}"))
            r["returned"] = False
        with open(log_path, "a") as f:
            stamp = now.isoformat()
            for x in rows:
                f.write(json.dumps({"scan_time": stamp, "place": place, **x}, ensure_ascii=False) + "\n")
        calls = sum(x["can_call"] for x in rows)
        trk = sum(x["kind"] == "tracker" for x in rows)
        print(f"{datetime.now():%H:%M:%S} nearby now {len(rows)} (can call {calls}, trackers {trk}) | "
              f"seen since start {len(build_rows(list(SEEN.values())))}", file=sys.stderr)


def build_rows(raw):
    rows = []
    for r in raw:
        info = identify(r["name"], r["mfr"], list(r["uuids"]), r["sdata"])
        rssi = max(r["rssi"]) if r["rssi"] else None
        rows.append({
            "address": r["address"], "address_type": address_type(r["address"]),
            "name": r["name"] or "", "rssi_best": rssi, "seen_packets": len(r["rssi"]),
            "distance_m": est_distance(rssi, r["tx"]), **info,
            "manufacturer_data": {f"0x{k:04X}": v.hex() for k, v in r["mfr"].items()},
            "service_uuids": sorted(short_uuid(u) for u in r["uuids"]),
            "service_data": {short_uuid(k): v.hex() for k, v in r["sdata"].items()},
            "first_seen": r["first"].isoformat(), "last_seen": r["last"].isoformat(),
            "visits": r.get("visits", 1),
        })
    if not SHOW_PHONES:
        rows = [x for x in rows if x["kind"] != "phone"]
    rows.sort(key=lambda x: (ORDER.get(x["kind"], 9), -(x["rssi_best"] or -200)))
    return rows


def print_table(rows):
    if not rows:
        print("No devices found. Is Bluetooth on? On Mac: allow Terminal in "
              "System Settings > Privacy & Security > Bluetooth.")
        return
    icon = {"tracker": "!!", "unknown": "? ", "beacon": "b "}
    print(f"\n{'':2} {'KIND':9} {'CALL':4} {'WHAT':54} {'NAME':18} {'RSSI':>5} {'~m':>5} {'VISITS':>6}")
    print("-" * 110)
    for x in rows:
        d = "" if x["distance_m"] is None else f"{x['distance_m']:.1f}"
        c = "yes" if x["can_call"] else ""
        print(f"{icon.get(x['kind'], '  ')} {x['kind']:9} {c:4} {x['what'][:54]:54} "
              f"{x['name'][:18]:18} {str(x['rssi_best']):>5} {d:>5} {x.get('visits', 1):>6}")
    counts = {}
    for x in rows:
        counts[x["kind"]] = counts.get(x["kind"], 0) + 1
    print("-" * 110)
    print("Can carry calls (earbuds, headsets, car kits, watches):", sum(x["can_call"] for x in rows))
    print("Total:", len(rows), "|", ", ".join(f"{k} {v}" for k, v in
                                           sorted(counts.items(), key=lambda kv: ORDER.get(kv[0], 9))))
    trackers = [x for x in rows if x["kind"] == "tracker"]
    sep = [x for x in trackers if "SEPARATED" in x["what"]]
    if sep:
        print(f"\n!! {len(sep)} tracker(s) away from their owner are near you now. One sighting means "
              "nothing (a stranger's bag on the bus). Step 2 checks if the same one follows you.")


# --------------------------------------------------------------- selftest ---
def selftest():
    cases = [
        # (name, mfr, uuids, sdata, expected substring)
        ("", {0x004C: bytes([0x12, 0x19, 0x10] + [0] * 25)}, [], {}, "AirTag SEPARATED"),
        ("", {0x004C: bytes([0x12, 0x19, 0x00] + [0] * 25)}, [], {}, "SEPARATED from owner"),
        ("", {0x004C: bytes([0x12, 0x02, 0x00, 0x01])}, [], {}, "near its owner"),
        ("", {0x004C: bytes([0x07, 0x19, 0x01, 0x14, 0x20] + [0] * 20)}, [], {}, "AirPods Pro (2nd gen)"),
        ("", {0x004C: bytes([0x10, 0x05, 0x01, 0x18])}, [], {}, "iPhone / iPad"),
        ("", {0x004C: bytes([0x02, 0x15] + [0] * 21)}, [], {}, "iBeacon"),
        ("", {}, ["0000feed-0000-1000-8000-00805f9b34fb"], {}, "Tile"),
        ("", {0x0075: b"\x42\x04"}, ["0000fd5a-0000-1000-8000-00805f9b34fb"], {}, "SmartTag"),
        ("", {}, [], {"0000feaa-0000-1000-8000-00805f9b34fb": bytes([0x41] + [0] * 20)}, "Google Find My"),
        ("", {}, [], {"0000feaa-0000-1000-8000-00805f9b34fb": bytes([0x10, 0x00])}, "Eddystone"),
        ("Galaxy Buds2 Pro", {0x0075: b"\x01\x00"}, [], {}, "Earbuds"),
        ("", {0x0075: b"\x01\x00"}, [], {}, "Samsung Galaxy"),
        ("Jabra Evolve2 65", {}, [], {}, "Jabra headset"),
        ("WH-1000XM5", {0x012D: b"\x00"}, [], {}, "Sony headphones"),
        ("", {}, ["00001855-0000-1000-8000-00805f9b34fb"], {}, "calls + media"),
        ("", {}, ["0000fe2c-0000-1000-8000-00805f9b34fb"], {}, "Fast Pair"),
        ("", {0x0006: b"\x03\x00\x80"}, [], {}, "Windows"),
        ("", {0x0087: b"\x00"}, [], {}, "Garmin"),
        ("My Chipolo", {}, [], {}, "Chipolo"),
        ("", {}, [], {}, "Unknown"),
        ("Oclean X Pro Elite", {}, [], {}, "toothbrush"),
        ("GR-AC_10001_09_f6aa_SC", {0x005D: b"\x00"}, [], {}, "Air conditioner"),
        ("HwZ_fb15404bd8002b151e", {}, [], {}, "Huawei"),
    ]
    bad = 0
    calls_ok = [identify("AirPods Pro", {}, [], {})["can_call"],
                identify("", {0x004C: bytes([0x10, 0x05, 0x01, 0x18])}, [], {})["can_call"],
                identify("Galaxy Watch6", {0x0075: b"\x01"}, [], {})["can_call"],
                not identify("", {}, ["0000feed-0000-1000-8000-00805f9b34fb"], {})["can_call"]]
    for i, ok in enumerate(calls_ok):
        bad += not ok
        print(("OK  " if ok else "FAIL"), f"can_call check {i + 1}")
    for name, m, u, s, want in cases:
        got = identify(name, m, u, s)
        ok = want.lower() in got["what"].lower()
        bad += not ok
        print(("OK  " if ok else "FAIL"), f"{want:28} -> [{got['kind']}] {got['what']}")
    for a, want in [("D0:11:22:33:44:55", "static"), ("4A:11:22:33:44:55", "rotates"),
                    ("1A2B3C4D-0000-1111-2222-333344445555", "hidden")]:
        ok = want in address_type(a)
        bad += not ok
        print(("OK  " if ok else "FAIL"), f"address {a[:17]:28} -> {address_type(a)}")
    print("\nall passed" if not bad else f"\n{bad} failed")
    return bad == 0


def main():
    global GAP_MIN
    ap = argparse.ArgumentParser(description="Identify Bluetooth (BLE) devices around you.")
    ap.add_argument("--seconds", type=int, default=0,
                    help="one scan of N seconds, then stop. Default 0 = run until Ctrl+C")
    ap.add_argument("--every", type=int, default=30, help="continuous mode: report/log every N s (30)")
    ap.add_argument("--gap", type=int, default=GAP_MIN,
                    help="minutes away before a device counts as a new visit (10)")
    ap.add_argument("--trackers", action="store_true", help="show only trackers")
    ap.add_argument("--phones", action="store_true", help="also show phones (hidden by default)")
    ap.add_argument("--json", help="save the final table to this JSON file")
    ap.add_argument("--log", default="bt_log.jsonl", help="sightings log (default bt_log.jsonl)")
    ap.add_argument("--place", default="", help="optional label for the log, e.g. 'metro'")
    ap.add_argument("--selftest", action="store_true", help="test the recognizer, no Bluetooth needed")
    a = ap.parse_args()
    GAP_MIN = a.gap
    global SHOW_PHONES
    SHOW_PHONES = a.phones

    if a.selftest:
        sys.exit(0 if selftest() else 1)

    if a.seconds > 0:
        asyncio.run(scan(a.seconds))
        log = a.log if a.log != "bt_log.jsonl" or "--log" in sys.argv else None
    else:
        try:
            asyncio.run(watch(a.every, a.log, a.place, a.trackers))
        except KeyboardInterrupt:
            pass
        except Exception as e:  # bleak raises "Bluetooth device is turned off" before access is granted
            if "turned off" in str(e) or "unauthorized" in str(e).lower():
                sys.exit("Bluetooth is off or Terminal has no access yet. Turn Bluetooth on, allow Terminal in "
                         "System Settings > Privacy & Security > Bluetooth, then run again.")
            raise
        print("\nStopped. Everything seen since start:")
        log = None  # watch mode already wrote the log

    rows = build_rows(list(SEEN.values()))
    if a.trackers:
        rows = [x for x in rows if x["kind"] == "tracker"]
    print_table(rows)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(rows, f, ensure_ascii=False, indent=1)
        print("saved", a.json)
    if log:
        stamp = datetime.now(timezone.utc).isoformat()
        with open(log, "a") as f:
            for x in rows:
                f.write(json.dumps({"scan_time": stamp, "place": a.place, **x}, ensure_ascii=False) + "\n")
        print("appended", len(rows), "rows to", log)


if __name__ == "__main__":
    main()
