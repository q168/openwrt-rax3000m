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
mkdir "$TMP/unpacked"
(cd "$TMP/unpacked" && sudo cpio -id --no-absolute-filenames < "$TMP/rootfs.cpio")
for node in console null zero tty tty0 tty1 random urandom; do
  test -c "$TMP/unpacked/dev/$node"
done
test -d "$TMP/unpacked/dev/pts"
echo "PASS: special device nodes survive newc CPIO creation and extraction."
