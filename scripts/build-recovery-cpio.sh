#!/usr/bin/env bash
set -euo pipefail

ROOT="${GITHUB_WORKSPACE:-$(pwd)}"
RUN_TMP="${RUNNER_TEMP:-/tmp}"
PACKAGE_LIST="$ROOT/recovery-packages.txt"
RECOVERY_ROOT="$RUN_TMP/rax3000m-recovery-root"
RECOVERY_ROOTFS_BASE="$RUN_TMP/rax3000m-recovery-rootfs-base"
INSTALL_LIST_DIR="$RUN_TMP/rax3000m-recovery-install-files"
RECOVERY_CPIO="$ROOT/recovery-rootfs.cpio"

test -s "$PACKAGE_LIST"
rm -rf "$RECOVERY_ROOT" "$RECOVERY_ROOTFS_BASE" "$INSTALL_LIST_DIR"
mkdir -p "$RECOVERY_ROOT" "$RECOVERY_ROOTFS_BASE" "$INSTALL_LIST_DIR" "$ROOT/reports"

# OpenWrt package/install reads package names from .install files.
# Generate temporary lists and use the official APK rootfs installer to
# resolve dependencies, package ABI suffixes, and the matching kernel version.
install_files=()
while IFS= read -r pkg || [[ -n "$pkg" ]]; do
  [[ -z "$pkg" || "$pkg" =~ ^[[:space:]]*# ]] && continue
  [[ "$pkg" =~ ^[a-zA-Z0-9+_.-]+$ ]] || {
    echo "::error::Invalid recovery package name: $pkg"
    exit 1
  }
  install_file="$INSTALL_LIST_DIR/$pkg.install"
  printf '%s\n' "$pkg" > "$install_file"
  install_files+=("$install_file")
done < "$PACKAGE_LIST"

(("${#install_files[@]}" > 0)) || {
  echo "::error::Recovery package list is empty."
  exit 1
}

# Use a separate target directory. Clear the package-install stamp before
# this recovery-only install and again afterward, so the normal full rootfs
# installation still runs in the subsequent complete firmware build.
mapfile -t install_stamps < <(find "$ROOT/staging_dir"/target-* -path '*/stamp/.package_install' -type f 2>/dev/null || true)
if (("${#install_stamps[@]}" > 0)); then
  rm -f "${install_stamps[@]}"
fi

PACKAGE_INSTALL_FILES="$(printf '%s ' "${install_files[@]}")"
make -j1 package/install \
  "TARGET_DIR=$RECOVERY_ROOT" \
  "TARGET_ROOTFS_DIR=$RECOVERY_ROOTFS_BASE" \
  "PACKAGE_INSTALL_FILES=$PACKAGE_INSTALL_FILES" \
  V=s

mapfile -t install_stamps < <(find "$ROOT/staging_dir"/target-* -path '*/stamp/.package_install' -type f 2>/dev/null || true)
if (("${#install_stamps[@]}" > 0)); then
  rm -f "${install_stamps[@]}"
fi

# External CPIO replaces the normal initramfs source. Include OpenWrt's
# generic /init entrypoint in the archive itself.
INIT_SOURCE="$ROOT/target/linux/generic/other-files/init"
test -s "$INIT_SOURCE"
install -D -m 0755 "$INIT_SOURCE" "$RECOVERY_ROOT/init"

# Match the official OpenWrt initramfs base device nodes. The external CPIO
# path bypasses the normal initramfs-base-files.txt installation step.
sudo install -d -o 0 -g 0 -m 0755 "$RECOVERY_ROOT/dev/pts"
create_device_node() {
  local name="$1" mode="$2" major="$3" minor="$4"
  local path="$RECOVERY_ROOT/dev/$name"
  if [[ -c "$path" ]]; then
    return
  fi
  if [[ -e "$path" || -L "$path" ]]; then
    sudo rm -f "$path"
  fi
  sudo mknod -m "$mode" "$path" c "$major" "$minor"
}
create_device_node console 600 5 1
create_device_node null 666 1 3
create_device_node zero 666 1 5
create_device_node tty 666 5 0
create_device_node tty0 660 4 0
create_device_node tty1 660 4 1
create_device_node random 666 1 8
create_device_node urandom 666 1 9

for node in console null zero tty tty0 tty1 random urandom; do
  if [[ ! -c "$RECOVERY_ROOT/dev/$node" ]]; then
    echo "::error::Official initramfs device node is missing: /dev/$node"
    exit 1
  fi
done
test -d "$RECOVERY_ROOT/dev/pts"

# Fail early if the essential boot and remote-management files are absent.
for required in \
  "$RECOVERY_ROOT/init" \
  "$RECOVERY_ROOT/sbin/procd" \
  "$RECOVERY_ROOT/etc/init.d/dropbear" \
  "$RECOVERY_ROOT/usr/sbin/dropbear"; do
  if [[ ! -e "$required" ]]; then
    echo "::error::Recovery rootfs is missing required path: $required"
    exit 1
  fi
done

CPIO="$ROOT/staging_dir/host/bin/cpio"
test -x "$CPIO"
rm -f "$RECOVERY_CPIO"
(
  cd "$RECOVERY_ROOT"
  find . -print | LC_ALL=C sort | "$CPIO" --reproducible -o -H newc -R 0:0
) > "$RECOVERY_CPIO"

test -s "$RECOVERY_CPIO"
cp "$PACKAGE_LIST" "$ROOT/reports/recovery-packages.txt"
sha256sum "$RECOVERY_CPIO" | tee "$ROOT/reports/recovery-rootfs-cpio.sha256"
du -h "$RECOVERY_CPIO" | tee "$ROOT/reports/recovery-rootfs-cpio-size.txt"
echo "Recovery CPIO created: $RECOVERY_CPIO"
