#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QSDK_DIR="${QSDK_DIR:-$PROJECT_DIR/qsdk}"
OUTPUT_DIR="${OUTPUT_DIR:-$PROJECT_DIR/output}"
QSDK_REPO="${QSDK_REPO:-https://github.com/FanFansfan/qsdk-5.4.git}"
QSDK_REF="${QSDK_REF:-master}"

if [ ! -d "$QSDK_DIR/.git" ]; then
  git clone --depth 1 --branch "$QSDK_REF" "$QSDK_REPO" "$QSDK_DIR"
fi

cd "$QSDK_DIR"
git rev-parse HEAD | tee "$PROJECT_DIR/source-commit.txt"

# The ath11k backports generator runs a series of `git revert` commands in a
# throwaway clone. The CI container has no git identity, so those reverts die
# with "unable to auto-detect email address". Set a local identity up front.
git config --global user.email "builder@localhost"
git config --global user.name "QSDK Builder"

# QSDK's legacy kernel fragments omit newer symbols. Resolve them with
# olddefconfig during the normal kernel configure stage, after the AArch64
# cross-compiler has been built and added to PATH.
patch --forward -p1 < "$PROJECT_DIR/patches/001-kernel-olddefconfig.patch"
grep -q '\$(KERNEL_MAKE) olddefconfig' include/kernel-defaults.mk

# FanFansfan/qsdk-5.4 ships an incomplete ARM64 vdso directory: its Makefile
# builds note.o and sigreturn.o, but note.S/sigreturn.S/vdso.lds.S are absent,
# so the kernel compile dies with "No rule to make target vdso/note.o".
# Restore the generic Linux v5.4 sources for exactly those missing files.
VDSO_DIR="qca/src/linux-5.4/arch/arm64/kernel/vdso"
for vdso_file in note.S sigreturn.S vdso.lds.S; do
  install -m 0644 "$PROJECT_DIR/kernel-files/arch/arm64/kernel/vdso/$vdso_file" "$VDSO_DIR/$vdso_file"
  test -s "$VDSO_DIR/$vdso_file"
done

# MzWrt upstream config selects no WiFi driver at all. QSDK ships ath11k
# (with its NSS patches) in the local wlan-open feed; register it so AX3600
# actually brings up APs without depending on unreachable Qualcomm git/firmware.
grep -q '^src-link wlan_open ' feeds.conf.default || \
  sed -i '1i src-link wlan_open ../qca/feeds/wlan-open' feeds.conf.default

# source.codeaurora.org was retired on 2023-03-31. The QSDK ath.git tree
# (including backports kernel commit b157d2276) was migrated verbatim to
# git.codelinaro.org/clo/qsdk; the backports generator tree lives on
# git.kernel.org. Rewrite the dead URLs so the ath11k backports tarball can be
# generated instead of failing at "git clone .../kvalo/ath.git".
ATH_MK="qca/feeds/wlan-open/mac80211/Makefile"
sed -i 's|https://source.codeaurora.org/quic/qsdk/kvalo/ath.git|https://git.codelinaro.org/clo/qsdk/kvalo/ath.git|g' "$ATH_MK"
sed -i 's|git://git.kernel.org/pub/scm/linux/kernel/git/backports/backports.git|https://git.kernel.org/pub/scm/linux/kernel/git/backports/backports.git|g' "$ATH_MK"
grep -q 'git.codelinaro.org/clo/qsdk/kvalo/ath.git' "$ATH_MK"

# FastCloneKernel resolves _LINUX_SRC from CONFIG_EXTERNAL_KERNEL_TREE, which
# QSDK's ipq807x target defaults to the in-tree qca/src/linux-5.4. That dir is
# shipped as plain files (no .git), so the generator's local clone fails before
# the (now rewritten) network URL is ever used. Force the generator to clone
# the codelinaro mirror directly: it carries the full history, so the pinned
# b157d2276 checkout and the follow-up reverts all succeed.
ATH_MIRROR='https://git.codelinaro.org/clo/qsdk/kvalo/ath.git'
sed -i "s#git clone \$(_LINUX_SRC) \$(2)#git clone $ATH_MIRROR \$(2)#g" "$ATH_MK"
sed -i "s#git clone \$(1) \$(2)#git clone $ATH_MIRROR \$(2)#g" "$ATH_MK"
grep -q "git clone $ATH_MIRROR" "$ATH_MK"

./scripts/feeds update -a
./scripts/feeds install -a
# Core mac80211 (19.07) has no ath11k; force QSDK's wlan-open version over it
./scripts/feeds install -f -p wlan_open mac80211

mkdir -p files
cp -a "$PROJECT_DIR/overlay/." files/
chmod 0755 files/etc/uci-defaults/99-mzwrt-ax3600

cp "$PROJECT_DIR/configs/ax3600.config" .config
make defconfig

if ! grep -q '^CONFIG_TARGET_ipq807x=y' .config; then
  echo "ipq807x target was not selected" >&2
  exit 1
fi

if ! grep -Eq '^CONFIG_TARGET_ipq807x(_generic)?_DEVICE_xiaomi_ax3600=y' .config; then
  echo "AX3600 device symbol was not accepted. Available AX3600 symbols:" >&2
  grep -R "xiaomi_ax3600" .config target/linux/ipq807x tmp 2>/dev/null | head -100 >&2 || true
  exit 1
fi

echo "=== WLAN_DIAG: feed packages ==="
./scripts/feeds list -r wlan_open 2>/dev/null | grep -i ath11k | head -20 || true
echo "=== WLAN_DIAG: kconfig symbols ==="
grep -i "PACKAGE_kmod-ath11k" tmp/.config-package.in 2>/dev/null | head -20 || true
echo "=== WLAN_DIAG: config ==="
grep -i "ath11k" .config 2>/dev/null | head -20 || true

for package in luci-theme-argon python3 ipset kmod-ath11k wpad-basic; do
  grep -q "^CONFIG_PACKAGE_${package}=y" .config || {
    echo "$package was not selected" >&2
    grep -i "$package" .config 2>/dev/null | head -20 >&2
    exit 1
  }
done

if grep -Eq '^CONFIG_PACKAGE_luci-app-passwall2?=y' .config; then
  echo "PassWall was unexpectedly selected" >&2
  exit 1
fi

./scripts/diffconfig.sh | tee "$PROJECT_DIR/final.config"

make download -j8 V=s
find dl -type f -size -1024c -print -delete || true

if ! make -j"$(nproc)" V=s 2>&1 | tee "$PROJECT_DIR/build.log"; then
  echo "Parallel build failed; retrying serially for a precise error" >&2
  make -j1 V=s 2>&1 | tee -a "$PROJECT_DIR/build.log"
fi

TARGET_DIR="$QSDK_DIR/bin/targets/ipq807x/generic"
FACTORY="$(find "$TARGET_DIR" -maxdepth 1 -type f -iname '*xiaomi*ax3600*nand-factory*.bin' | head -1)"
SYSUPGRADE="$(find "$TARGET_DIR" -maxdepth 1 -type f -iname '*xiaomi*ax3600*nand-sysupgrade*.bin' | head -1)"

if [ -z "$FACTORY" ] || [ -z "$SYSUPGRADE" ]; then
  echo "Expected AX3600 images were not produced" >&2
  find "$TARGET_DIR" -maxdepth 1 -type f -printf '%f\n' >&2 || true
  exit 1
fi

rm -rf "$OUTPUT_DIR"
mkdir -p "$OUTPUT_DIR"
STAMP="$(date -u +%Y%m%d)"
cp "$FACTORY" "$OUTPUT_DIR/MzWRT-AX3600-${STAMP}-nand-factory.bin"
cp "$SYSUPGRADE" "$OUTPUT_DIR/MzWRT-AX3600-${STAMP}-nand-sysupgrade.bin"
cp "$PROJECT_DIR/source-commit.txt" "$PROJECT_DIR/final.config" "$OUTPUT_DIR/"

MANIFEST="$(find "$TARGET_DIR" -maxdepth 1 -type f -name '*.manifest' | head -1)"
if [ -n "$MANIFEST" ]; then
  cp "$MANIFEST" "$OUTPUT_DIR/packages.manifest"
else
  grep '^CONFIG_PACKAGE_.*=y' .config | sort > "$OUTPUT_DIR/packages.manifest"
fi

if grep -Ei '(^|[[:space:]])luci-app-passwall2?([[:space:]]|$)' "$OUTPUT_DIR/packages.manifest"; then
  echo "PassWall found in final manifest" >&2
  exit 1
fi

grep -Ei 'python3' "$OUTPUT_DIR/packages.manifest"
grep -Ei 'ipset' "$OUTPUT_DIR/packages.manifest"
grep -Ei 'luci-theme-argon' "$OUTPUT_DIR/packages.manifest"

(
  cd "$OUTPUT_DIR"
  sha256sum MzWRT-AX3600-* > SHA256SUMS
)

printf 'Build output:\n'
find "$OUTPUT_DIR" -maxdepth 1 -type f -printf '%f %s bytes\n' | sort
