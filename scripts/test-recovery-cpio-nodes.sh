#!/usr/bin/env bash
set -euo pipefail
ROOT="${GITHUB_WORKSPACE:-$(pwd)}"
SPEC="$ROOT/target/linux/generic/image/initramfs-base-files.txt"
BUILD="$ROOT/scripts/build-recovery-cpio.sh"
test -s "$SPEC"
test -s "$BUILD"
bash -n "$BUILD"

python3 - "$SPEC" "$BUILD" <<'PY'
import re, sys
from pathlib import Path
spec = Path(sys.argv[1]).read_text().splitlines()
build = Path(sys.argv[2]).read_text()
expected = {
    "/dev/console": ("600", "0", "0", "c", "5", "1"),
    "/dev/null": ("666", "0", "0", "c", "1", "3"),
    "/dev/zero": ("666", "0", "0", "c", "1", "5"),
    "/dev/tty": ("666", "0", "0", "c", "5", "0"),
    "/dev/tty0": ("660", "0", "0", "c", "4", "0"),
    "/dev/tty1": ("660", "0", "0", "c", "4", "1"),
    "/dev/random": ("666", "0", "0", "c", "1", "8"),
    "/dev/urandom": ("666", "0", "0", "c", "1", "9"),
}
found = {}
for line in spec:
    fields = line.split()
    if len(fields) == 8 and fields[0] == "nod":
        found[fields[1]] = tuple(fields[2:])
if found != expected:
    raise SystemExit(f"Official initramfs device-node spec changed or unexpected: {found!r}")
for path, values in expected.items():
    name = Path(path).name
    pattern = rf"create_device_node\s+{re.escape(name)}\s+" + r"\s+".join(map(re.escape, values[0:1] + values[4:6]))
    if not re.search(pattern, build):
        raise SystemExit(f"Recovery builder does not create official node {path} with expected mode/major/minor")
if 'test -d "$RECOVERY_ROOT/dev/pts"' not in build:
    raise SystemExit("Recovery builder does not verify /dev/pts")
print("PASS: Recovery builder matches all eight official initramfs device-node definitions.")
PY

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root/dev/pts"
sudo mknod -m 600 "$TMP/root/dev/console" c 5 1
sudo mknod -m 666 "$TMP/root/dev/null" c 1 3
sudo mknod -m 666 "$TMP/root/dev/zero" c 1 5
sudo mknod -m 666 "$TMP/root/dev/tty" c 5 0
sudo mknod -m 660 "$TMP/root/dev/tty0" c 4 0
sudo mknod -m 660 "$TMP/root/dev/tty1" c 4 1
sudo mknod -m 666 "$TMP/root/dev/random" c 1 8
sudo mknod -m 666 "$TMP/root/dev/urandom" c 1 9
for node in console null zero tty tty0 tty1 random urandom; do
  test -c "$TMP/root/dev/$node"
done
(cd "$TMP/root" && find . -print | sort | cpio --reproducible -o -H newc -R 0:0 > "$TMP/rootfs.cpio")
python3 - "$TMP/rootfs.cpio" <<'PY'
import stat, sys
from pathlib import Path
data = Path(sys.argv[1]).read_bytes()
expected = {
    "dev/console": (0o600, 5, 1),
    "dev/null": (0o666, 1, 3),
    "dev/zero": (0o666, 1, 5),
    "dev/tty": (0o666, 5, 0),
    "dev/tty0": (0o660, 4, 0),
    "dev/tty1": (0o660, 4, 1),
    "dev/random": (0o666, 1, 8),
    "dev/urandom": (0o666, 1, 9),
}
found = {}
offset = 0
while offset + 110 <= len(data):
    header = data[offset:offset + 110]
    magic = header[:6]
    if magic not in (b"070701", b"070702"):
        raise SystemExit(f"Invalid newc CPIO magic at offset {offset}: {magic!r}")
    fields = [int(header[6+i*8:14+i*8], 16) for i in range(13)]
    mode, filesize, namesize = fields[1], fields[6], fields[11]
    rdevmajor, rdevminor = fields[9], fields[10]
    name_start = offset + 110
    name = data[name_start:name_start+namesize].rstrip(b"\\0").decode()
    name = name.removeprefix("./")
    data_start = (name_start + namesize + 3) & ~3
    data_end = data_start + filesize
    if name == "TRAILER!!!":
        break
    if name in expected:
        found[name] = (stat.S_IMODE(mode), rdevmajor, rdevminor, stat.S_IFMT(mode))
    offset = (data_end + 3) & ~3
for name, (perm, major, minor) in expected.items():
    actual = found.get(name)
    if actual != (perm, major, minor, stat.S_IFCHR):
        raise SystemExit(f"Wrong CPIO device-node metadata for {name}: {actual!r}")
print("PASS: all eight official character-device nodes are encoded correctly in the newc CPIO archive.")
PY
echo "PASS: /dev/pts directory and official special-node archive metadata verified."
