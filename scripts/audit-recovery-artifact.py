#!/usr/bin/env python3
import argparse
import gzip
import hashlib
import json
import lzma
import re
import stat
import struct
import sys
import zlib
from pathlib import Path

OFFICIAL_GPT_SHA256 = "6decc5e0ac9ef38bc78f4de8d4df825473a248898c24add4252cd74006f2fd20"
OFFICIAL_EMMC_DDR4_PRELOADER_SHA256 = "11cda18f1470b2050a69bcade6653ec5b06bff32c086346a6375e061ab016e15"
DEVICE_NODES = {
    "dev/console": (0o600, 5, 1),
    "dev/null": (0o666, 1, 3),
    "dev/zero": (0o666, 1, 5),
    "dev/tty": (0o666, 5, 0),
    "dev/tty0": (0o660, 4, 0),
    "dev/tty1": (0o660, 4, 1),
    "dev/random": (0o666, 1, 8),
    "dev/urandom": (0o666, 1, 9),
}


def fail(message):
    raise SystemExit("AUDIT FAILED: " + message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def parse_fdt(blob):
    if len(blob) < 40:
        fail("FDT is shorter than its header")
    fields = struct.unpack(">10I", blob[:40])
    magic, total, off_struct, off_strings, _, version, _, _, size_strings, size_struct = fields
    if magic != 0xD00DFEED or total > len(blob):
        fail("Invalid FDT header")
    strings = blob[off_strings:off_strings + size_strings]
    structure = blob[off_struct:off_struct + size_struct]
    nodes = {}
    stack = []
    pos = 0
    while pos + 4 <= len(structure):
        token = struct.unpack_from(">I", structure, pos)[0]
        pos += 4
        if token == 1:  # FDT_BEGIN_NODE
            end = structure.find(b"\\0", pos)
            if end < 0:
                fail("Unterminated FDT node name")
            name = structure[pos:end].decode("utf-8", "replace")
            pos = (end + 4) & ~3
            stack.append(name)
            path = "/".join(x for x in stack if x)
            nodes.setdefault(path, {})
        elif token == 2:  # FDT_END_NODE
            if not stack:
                fail("Unexpected FDT_END_NODE")
            stack.pop()
        elif token == 3:  # FDT_PROP
            if pos + 8 > len(structure):
                fail("Truncated FDT property header")
            length, nameoff = struct.unpack_from(">II", structure, pos)
            pos += 8
            value = structure[pos:pos + length]
            if len(value) != length or nameoff >= len(strings):
                fail("Truncated or invalid FDT property")
            pos = (pos + length + 3) & ~3
            end = strings.find(b"\\0", nameoff)
            if end < 0:
                fail("Invalid FDT property-name offset")
            key = strings[nameoff:end].decode("utf-8", "replace")
            path = "/".join(x for x in stack if x)
            nodes.setdefault(path, {})[key] = value
        elif token == 4:  # FDT_NOP
            continue
        elif token == 9:  # FDT_END
            break
        else:
            fail(f"Unknown FDT token {token}")
    return nodes


def prop_text(props, name):
    value = props.get(name, b"")
    return value.split(b"\\0", 1)[0].decode("utf-8", "replace")


def prop_u32(props, name):
    value = props.get(name)
    if value is None or len(value) != 4:
        return None
    return struct.unpack(">I", value)[0]


def verify_fit(fit_path):
    fit = fit_path.read_bytes()
    nodes = parse_fdt(fit)
    images = {
        path.split("/", 1)[1]: props
        for path, props in nodes.items()
        if path.startswith("images/") and path.count("/") == 1
    }
    configs = {
        path.split("/", 1)[1]: props
        for path, props in nodes.items()
        if path.startswith("configurations/") and path.count("/") == 1
    }
    required_images = {
        "kernel-1", "initrd-1", "fdt-1",
        "fdt-mt7981b-cmcc-rax3000m-emmc",
        "fdt-mt7981b-cmcc-rax3000m-nand",
    }
    missing = required_images - set(images)
    if missing:
        fail("FIT is missing image components: " + ", ".join(sorted(missing)))

    payloads = {}
    for name, props in images.items():
        data = props.get("data")
        if data is None:
            continue
        payloads[name] = data
        for hash_path, hash_props in nodes.items():
            if hash_path.startswith(f"images/{name}/hash-"):
                algo = prop_text(hash_props, "algo")
                value = hash_props.get("value")
                if algo == "sha1" and value != hashlib.sha1(data).digest():
                    fail(f"FIT SHA1 mismatch for {name}")
                if algo == "crc32" and value != struct.pack(">I", zlib.crc32(data) & 0xffffffff):
                    fail(f"FIT CRC32 mismatch for {name}")

    default_config = prop_text(nodes.get("configurations", {}), "default")
    if default_config != "config-1":
        fail(f"Unexpected default FIT configuration: {default_config}")
    base = configs.get("config-1", {})
    for key, expected in (("kernel", "kernel-1"), ("ramdisk", "initrd-1"), ("fdt", "fdt-1")):
        if prop_text(base, key) != expected:
            fail(f"Default FIT configuration has wrong {key} reference")

    for config_name, image_name in (
        ("mt7981b-cmcc-rax3000m-emmc", "fdt-mt7981b-cmcc-rax3000m-emmc"),
        ("mt7981b-cmcc-rax3000m-nand", "fdt-mt7981b-cmcc-rax3000m-nand"),
    ):
        if prop_text(configs.get(config_name, {}), "fdt") != image_name:
            fail(f"FIT configuration {config_name} does not reference {image_name}")
        if prop_text(images[image_name], "type") != "flat_dt":
            fail(f"{image_name} is not a flat_dt image")

    kernel = payloads["kernel-1"]
    initrd = payloads["initrd-1"]
    base_dtb = payloads["fdt-1"]
    if prop_text(images["kernel-1"], "type") != "kernel":
        fail("kernel-1 has the wrong FIT type")
    if prop_text(images["initrd-1"], "type") != "ramdisk":
        fail("initrd-1 has the wrong FIT type")

    if initrd.startswith((b"070701", b"070702")):
        cpio = initrd
    else:
        try:
            cpio = lzma.decompress(initrd, format=lzma.FORMAT_AUTO)
        except lzma.LZMAError:
            try:
                cpio = gzip.decompress(initrd)
            except Exception as exc:
                fail(f"Cannot decompress FIT initrd: {exc}")

    return {
        "fit_size": len(fit),
        "fit_sha256": sha256(fit),
        "kernel_size": len(kernel),
        "initrd_fit_payload_size": len(initrd),
        "cpio": cpio,
        "base_dtb": base_dtb,
        "overlay_sizes": {
            "emmc": len(payloads["fdt-mt7981b-cmcc-rax3000m-emmc"]),
            "nand": len(payloads["fdt-mt7981b-cmcc-rax3000m-nand"]),
        },
        "fit_configurations": sorted(configs),
    }


def verify_cpio(cpio, reports_dir):
    entries = {}
    offset = 0
    while offset + 110 <= len(cpio):
        header = cpio[offset:offset + 110]
        if header[:6] not in (b"070701", b"070702"):
            fail(f"Invalid newc CPIO header at offset {offset}")
        fields = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        mode, filesize = fields[1], fields[6]
        rdevmajor, rdevminor, namesize = fields[9], fields[10], fields[11]
        name_start = offset + 110
        name = cpio[name_start:name_start + namesize].rstrip(b"\\0").decode("utf-8", "replace")
        name = name.removeprefix("./").lstrip("/")
        data_start = (name_start + namesize + 3) & ~3
        data_end = data_start + filesize
        if data_end > len(cpio):
            fail(f"CPIO entry extends beyond archive: {name}")
        if name == "TRAILER!!!":
            break
        entries[name] = (mode, rdevmajor, rdevminor)
        offset = (data_end + 3) & ~3
    else:
        fail("CPIO archive has no TRAILER!!! entry")

    for name, (permissions, major, minor) in DEVICE_NODES.items():
        item = entries.get(name)
        expected_mode = stat.S_IFCHR | permissions
        if item != (expected_mode, major, minor):
            fail(f"Wrong or missing character device in Recovery CPIO: {name}: {item}")
    if "dev/pts" not in entries or not stat.S_ISDIR(entries["dev/pts"][0]):
        fail("Recovery CPIO is missing /dev/pts directory")

    for path in ("init", "sbin/procd", "usr/sbin/dropbear", "sbin/netifd"):
        if path not in entries:
            fail(f"Recovery CPIO is missing required file: /{path}")

    package_file = reports_dir / "recovery-packages.txt"
    db_file = reports_dir / "recovery-apk-installed-db.txt"
    if package_file.is_file() and db_file.is_file():
        installed = set(re.findall(r"^P:(.+)$", db_file.read_text(errors="replace"), re.M))
        required = {
            line.strip() for line in package_file.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        missing = required - installed
        if missing:
            fail("Recovery APK database is missing: " + ", ".join(sorted(missing)))
        package_check = {"required": len(required), "installed": len(required), "missing": []}
    else:
        package_check = {"status": "not available in supplied report artifact"}

    return {
        "cpio_size": len(cpio),
        "cpio_sha256": sha256(cpio),
        "cpio_entries": len(entries),
        "device_nodes": "8/8 correct",
        "dev_pts": "present",
        "recovery_packages": package_check,
    }


def verify_thermal(dtb):
    nodes = parse_fdt(dtb)
    trips = {}
    for path, props in nodes.items():
        if path.startswith("thermal-zones/cpu-thermal/trips/") and path.count("/") == 3:
            name = path.rsplit("/", 1)[1]
            trips[name] = {
                "temperature": prop_u32(props, "temperature"),
                "type": prop_text(props, "type"),
            }
    expected = {
        "active-high": (115000, "active"),
        "active-med": (85000, "active"),
        "active-low": (60000, "active"),
    }
    if trips != {k: {"temperature": v[0], "type": v[1]} for k, v in expected.items()}:
        fail(f"Unexpected CPU thermal trips in final Recovery DTB: {trips}")
    if any(v["temperature"] in (120000, 125000) for v in trips.values()):
        fail("Forbidden 120/125C trip remains in final Recovery DTB")
    return trips


def verify_boot_artifacts(firmware_dir):
    files = {p.name: p.read_bytes() for p in firmware_dir.iterdir() if p.is_file()}
    def find(suffix):
        matches = [name for name in files if name.endswith(suffix)]
        if not matches:
            fail(f"Missing boot artifact *{suffix}")
        return matches[0], files[matches[0]]
    gpt_name, gpt = find("emmc-gpt.bin")
    pre_name, pre = find("emmc-ddr4-preloader.bin")
    fip3_name, fip3 = find("emmc-ddr3-bl31-uboot.fip")
    fip4_name, fip4 = find("emmc-ddr4-bl31-uboot.fip")
    if sha256(gpt) != OFFICIAL_GPT_SHA256:
        fail("Generated eMMC GPT differs from the known official image")
    if sha256(pre) != OFFICIAL_EMMC_DDR4_PRELOADER_SHA256:
        fail("Generated eMMC DDR4 preloader differs from the known official image")
    if sha256(fip3) == sha256(fip4):
        fail("DDR3 and DDR4 FIP outputs are unexpectedly identical")
    return {
        "gpt": {"file": gpt_name, "size": len(gpt), "sha256": sha256(gpt), "official_match": True},
        "emmc_ddr4_preloader": {"file": pre_name, "size": len(pre), "sha256": sha256(pre), "official_match": True},
        "fip_ddr3": {"file": fip3_name, "size": len(fip3), "sha256": sha256(fip3)},
        "fip_ddr4": {"file": fip4_name, "size": len(fip4), "sha256": sha256(fip4)},
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("firmware_dir", type=Path)
    parser.add_argument("reports_dir", type=Path)
    args = parser.parse_args()
    recovery_files = list(args.firmware_dir.glob("*initramfs-recovery.itb"))
    if len(recovery_files) != 1:
        fail(f"Expected exactly one Recovery ITB, found {len(recovery_files)}")
    fit_path = recovery_files[0]
    fit = verify_fit(fit_path)
    cpio_result = verify_cpio(fit["cpio"], args.reports_dir)
    thermal = verify_thermal(fit["base_dtb"])
    boot = verify_boot_artifacts(args.firmware_dir)
    result = {
        "result": "PASS",
        "recovery_file": fit_path.name,
        "recovery_size_bytes": fit["fit_size"],
        "recovery_size_mib": round(fit["fit_size"] / 1024 / 1024, 3),
        "recovery_sha256": fit["fit_sha256"],
        "kernel_size_bytes": fit["kernel_size"],
        "fit_initrd_payload_size_bytes": fit["initrd_fit_payload_size"],
        "overlay_sizes_bytes": fit["overlay_sizes"],
        "fit_configurations": fit["fit_configurations"],
        "cpio": cpio_result,
        "cpu_thermal_trips": thermal,
        "emmc_boot_artifacts": boot,
        "note": "Static artifact audit only; does not establish successful TFTP boot on hardware.",
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
