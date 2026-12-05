#!/usr/bin/env bash
# Build patched TopFollow v8.4.6 APK: decode -> patch smali -> rebuild -> (sign handled by CI step)
# Requires: java, curl, unzip. apktool 2.4.1 (bundles smali assembler) fetched from npm.
set -euo pipefail

APK_IN="$1"            # original TopFollow v846 apk
DIST_DIR="$2"          # output dir for unsigned patched apk

mkdir -p "$DIST_DIR" work
cd work

echo "=== fetch apktool 2.4.1 (npm apktool-jar) ==="
if [ ! -f apktool.jar ]; then
  curl -sSL -o apktool-jar.tgz "https://registry.npmjs.org/apktool-jar/-/apktool-jar-2.4.1.tgz"
  tar xzf apktool-jar.tgz
  cp package/bin/apktool_2.4.1.jar apktool.jar
fi
java -jar apktool.jar --version

echo "=== decode ($APK_IN) ==="
rm -rf apk_out
java -Xmx3g -jar apktool.jar d --no-res -f "../$APK_IN" -o apk_out

echo "=== patch smali ==="
python3 ../patch_v846.py apk_out/smali

echo "=== rebuild ==="
java -Xmx3g -jar apktool.jar b apk_out -o patched-unsigned.apk

# sanity: rebuilt dex must contain the patches
rm -rf verify_out
java -jar apktool.jar d --no-res -f patched-unsigned.apk -o verify_out >/dev/null 2>&1
echo "--- verify aa/b.smali const-class (must be 2 Main, 0 Info)"
grep -c "const-class v3, Lcom/nivaroid/topfollow/ui/MainActivity;" verify_out/smali/aa/b.smali
grep -c "const-class v3, Lcom/nivaroid/topfollow/ui/InfoActivity;" verify_out/smali/aa/b.smali || true
echo "--- verify DeviceModel getters"
grep -c "const v0, 0x7fffffff" verify_out/smali/com/nivaroid/topfollow/models/DeviceModel.smali
echo "--- verify display literal (must be 8 total)"
N=$(grep -rc "99999999999999" verify_out/smali/com/nivaroid/topfollow/ui/ | grep -v ':0' | awk -F: '{s+=$NF} END {print s}')
echo "display sites with literal: $N"
if [ "$N" != "8" ]; then echo "VERIFY FAILED"; exit 1; fi

cp patched-unsigned.apk "../$DIST_DIR/TopFollow-v846-Saif-unsigned.apk"
echo "=== OK: unsigned patched APK ready ==="
