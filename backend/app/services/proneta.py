"""PRONETA "Online Topology" CSV export -> CycloneDX SBOM, merging several scans of the same project.

A device is identified by its MAC address: station names and IP addresses can repeat across separate
networks (two lines both with "plc" at 192.168.0.1), a MAC cannot. The same MAC in two scans is one device.
Its bom-ref is "pn-<MAC>", so importing a later scan into the same revision adds only the new devices.
Ported from DependencyTracker/proneta-tools/proneta2cdx.py (CPE map left out: sbom_ot looks CPEs up itself).
"""
import csv
import io
import re
import uuid
from datetime import datetime, timezone

FIELDS = ("name", "type", "ip", "mask", "mac", "role", "ioc", "vendor", "order", "fw", "hw")
COMPARED = {"name": "nome stazione", "type": "tipo", "ip": "IP", "order": "codice d'ordine", "fw": "firmware"}


def slug(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", s).strip("-")


def decode(data: bytes):
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252")


def parse(text, scan):
    """Devices of one export: dict per device with its modules, tagged with the scan label."""
    rows = list(csv.reader(io.StringIO(text), delimiter=";"))
    try:
        hdr = next(i for i, r in enumerate(rows) if r and r[0].strip() == "#")
    except StopIteration:
        raise ValueError(f"{scan}: non è un export PRONETA Online Topology (manca l'intestazione '#;Name;…')")
    devs, cur = [], None
    for r in rows[hdr + 1:]:
        r = [c.strip() for c in r] + [""] * 31
        if r[0].isdigit():
            cur = dict(zip(FIELDS, r[1:12]), modules=[], scans=[scan])
            cur["mac"] = cur["mac"].upper().replace("-", ":")
            devs.append(cur)
        if cur is not None and r[23]:
            cur["modules"].append(dict(slot=r[23], name=r[24], vendor=r[25], order=r[26], sn=r[27], fw=r[28], hw=r[29]))
    return devs


def merge(scans):
    """[(label, devices)] -> (devices, issues). Same MAC = same device; the later scan wins on differences."""
    by_key, issues = {}, []
    for label, devs in scans:
        for d in devs:
            key = d["mac"] or f"{label}|{d['name']}|{d['ip']}"
            if not d["mac"]:
                issues.append({"level": "warn", "device": d["name"], "text": f"senza MAC in {label}: non fondibile con altre scansioni"})
            old = by_key.get(key)
            if old is None:
                by_key[key] = d
                continue
            diff = [f"{lbl} {old[k] or '—'} → {d[k] or '—'}" for k, lbl in COMPARED.items() if old[k] != d[k]]
            if diff:
                issues.append({"level": "warn", "device": d["name"] or d["mac"],
                               "text": f"in {', '.join(old['scans'])} e {label} con differenze: {'; '.join(diff)}"})
            by_key[key] = d | {"scans": old["scans"] + [label], "modules": d["modules"] or old["modules"]}
    out = list(by_key.values())
    for field, what in (("name", "nome stazione"), ("ip", "indirizzo IP")):
        seen = {}
        for d in out:
            if d[field]:
                seen.setdefault(d[field], []).append(d)
        for v, ds in seen.items():
            if len(ds) > 1:
                issues.append({"level": "info", "device": v, "text": f"{what} {v} su {len(ds)} dispositivi diversi "
                               f"({', '.join(x['mac'] for x in ds)}): reti separate, restano distinti"})
    return out, issues


def P(n, v):
    return {"name": n, "value": v}


def to_cdx(devs, project, sources):
    """CycloneDX 1.5: one device component per device (bom-ref pn-<MAC>), firmware and modules nested."""
    comps = []
    for d in devs:
        ref = "pn-" + (d["mac"].replace(":", "") or slug(f"{d['name']}-{d['ip']}"))
        props = [P("proneta:deviceName", d["name"]), P("proneta:ipAddress", d["ip"]), P("proneta:subnetMask", d["mask"]),
                 P("proneta:macAddress", d["mac"]), P("proneta:role", d["role"]), P("proneta:ioController", d["ioc"]),
                 P("proneta:orderNumber", d["order"]), P("proneta:hardwareRevision", d["hw"]),
                 *[P("proneta:scan", s) for s in d["scans"]]]
        sn = next((m["sn"] for m in d["modules"] if m["sn"] and m["order"] == d["order"]), "")
        if sn:
            props.append(P("proneta:serialNumber", sn))
        sub = [{"type": "firmware", "bom-ref": ref + "-fw", "supplier": {"name": d["vendor"]}, "name": f"{d['type']} firmware",
                "version": d["fw"], "properties": [P("proneta:deviceName", d["name"]), P("proneta:ipAddress", d["ip"])]}]
        seen = set()
        for m in d["modules"]:
            if not m["order"] or m["order"] == d["order"]:
                continue  # submodules/ports = the device itself
            mref = f"{ref}-slot{slug(m['slot'])}-{slug(m['order'])}"
            while mref in seen:
                mref += "-b"
            seen.add(mref)
            mp = [P("proneta:deviceName", d["name"]), P("proneta:ipAddress", d["ip"]), P("proneta:slot", m["slot"]),
                  P("proneta:orderNumber", m["order"]), P("proneta:hardwareRevision", m["hw"])]
            if m["sn"]:
                mp.append(P("proneta:serialNumber", m["sn"]))
            sub.append({"type": "device", "bom-ref": mref, "supplier": {"name": m["vendor"] or d["vendor"]},
                        "name": m["name"], "version": m["fw"], "properties": mp})
        comps.append({"type": "device", "bom-ref": ref, "supplier": {"name": d["vendor"]}, "name": d["type"],
                      "version": d["fw"], "description": f"{d['name']} - {d['ip']}", "properties": props, "components": sub})
    now = datetime.now(timezone.utc)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "tools": {"components": [{"type": "application", "name": "sbom_ot PRONETA"}]},
                         "component": {"type": "device", "bom-ref": "network", "name": project or "Rete PROFINET",
                                       "description": "Inventario PROFINET da export PRONETA Online Topology"},
                         "properties": [P("proneta:sourceFile", s) for s in sources]},
            "components": comps}


if __name__ == "__main__":
    head = "sep=;\n\"Online Topology\"\n#;Name;Device Type;IP Address;Subnet Mask;MAC Address;Role;IO Controller;Vendor;Order Number;Firmware\n"
    a = parse(head + "1;plc;CPU 1516;192.168.0.1;255.255.255.0;28:63:36:aa:00:01;Controller;;Siemens AG;6ES7 516-3AN02-0AB0;V3.0.1\n"
                     "2;pfc;PFC200;192.168.0.3;255.255.255.0;00:30:DE:CC:00:03;Device;plc;WAGO;750-8212;4.2.0\n", "A")
    b = parse(head + "1;plc;CPU 1516;192.168.0.1;255.255.255.0;28:63:36:AA:00:09;Controller;;Siemens AG;6ES7 516-3AN02-0AB0;V3.0.1\n"
                     "2;pfc;PFC200;192.168.0.3;255.255.255.0;00:30:DE:CC:00:03;Device;plc;WAGO;750-8212;4.2.1\n", "B")
    devs, issues = merge([("A", a), ("B", b)])
    assert len(devs) == 3 and a[0]["mac"] == "28:63:36:AA:00:01"            # same name/IP, other MAC -> distinct
    pfc = next(d for d in devs if d["type"] == "PFC200")
    assert pfc["scans"] == ["A", "B"] and pfc["fw"] == "4.2.1"                # same MAC -> one device, later scan wins
    assert any("firmware 4.2.0 → 4.2.1" in i["text"] for i in issues)
    assert any(i["level"] == "info" and i["device"] == "plc" for i in issues)
    bom = to_cdx(devs, "Linea", ["a.csv", "b.csv"])
    assert [c["bom-ref"] for c in bom["components"]] == ["pn-286336AA0001", "pn-0030DECC0003", "pn-286336AA0009"]
    try:
        parse("a;b\n", "X")
        raise AssertionError
    except ValueError:
        pass
    print("proneta ok")
