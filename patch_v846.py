#!/usr/bin/env python3
"""Patch TopFollow v8.4.6 smali tree (from `apktool d --no-res`):
P1: splash decision -> always MainActivity (skip InfoActivity login/register screen)
P2: DeviceModel.getCoin()/getGem() -> always return 0x7fffffff (2147483647)
P3: 8 UI display sites -> show literal "99999999999999" for coins & gems
Idempotent: safe to re-run; verifies final state and fails loudly.
"""
import re
import sys

SMALI = sys.argv[1] if len(sys.argv) > 1 else "apk_out/smali"

UI_FILES = [
    "com/nivaroid/topfollow/ui/CoinMinersActivity.smali",
    "com/nivaroid/topfollow/ui/CouponActivity.smali",
    "com/nivaroid/topfollow/ui/DailyRewardActivity.smali",
    "com/nivaroid/topfollow/ui/InviteFriendsActivity.smali",
    "com/nivaroid/topfollow/ui/MainActivity.smali",
    "com/nivaroid/topfollow/ui/ShowFragmentActivity.smali",
]


def patch1_splash():
    p = f"{SMALI}/aa/b.smali"
    src = open(p).read()
    old = "const-class v3, Lcom/nivaroid/topfollow/ui/InfoActivity;"
    if old not in src:
        assert "const-class v3, Lcom/nivaroid/topfollow/ui/MainActivity;" in src, "P1: neither Info nor Main const-class found"
        print("P1 SKIP: already applied")
        return
    n = src.count(old)
    src = src.replace(old, "const-class v3, Lcom/nivaroid/topfollow/ui/MainActivity;")
    open(p, "w").write(src)
    print(f"P1 OK: aa/b.smali const-class InfoActivity -> MainActivity ({n} site)")


def patch2_device_model():
    p = f"{SMALI}/com/nivaroid/topfollow/models/DeviceModel.smali"
    src = open(p).read()
    for fname, field in (("getCoin", "coin"), ("getGem", "gem")):
        if f"const v0, 0x7fffffff" in src.split(f".method public {fname}()I")[1].split(".end method")[0]:
            print(f"P2 SKIP: {fname} already patched")
            continue
        pat = re.compile(
            r"(\.method public " + fname + r"\(\)I\s*\n(?:.*\n)*?)"
            r"(\s*iget (v\d+), p0, Lcom/nivaroid/topfollow/models/DeviceModel;->" + field + r":I\s*\n(?:.*\n)*?\s*return (v\d+))"
        )
        m = pat.search(src)
        if not m:
            print(f"P2 FAIL: {fname} body pattern not found")
            sys.exit(1)
        iget_reg = re.search(r"iget (v\d+), p0", m.group(2)).group(1)
        ret_reg = re.search(r"return (v\d+)", m.group(2)).group(1)
        new_seq = f"const {iget_reg}, 0x7fffffff\n    return {ret_reg}"
        src = src.replace(m.group(2), new_seq, 1)
        print(f"P2 OK: {fname}() -> const {iget_reg}, 0x7fffffff")
    open(p, "w").write(src)


def patch3_display_sites():
    # collect all getCoin/getGem -> String.valueOf(I) display sites in UI files
    sites = []  # (path, invoke_line_idx)
    for rel in UI_FILES:
        p = f"{SMALI}/{rel}"
        lines = open(p).read().split("\n")
        for i, line in enumerate(lines):
            if "invoke-virtual" not in line:
                continue
            m = re.search(r"DeviceModel;->(getCoin|getGem)\(\)I", line)
            if not m:
                continue
            # already patched? (next real instruction is const-string with our literal)
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or lines[j].strip().startswith(".line")):
                j += 1
            if j < len(lines) and "const-string" in lines[j] and "99999999999999" in lines[j]:
                continue
            # find move-result vX (skip blank/.line)
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or lines[j].strip().startswith(".line")):
                j += 1
            if j >= len(lines):
                continue
            mr = re.search(r"move-result (v\d+)", lines[j])
            if not mr:
                continue
            reg = mr.group(1)
            # find String.valueOf(I) call (skip blank/.line)
            k = j + 1
            while k < len(lines) and (not lines[k].strip() or lines[k].strip().startswith(".line")):
                k += 1
            if k < len(lines) and "invoke-static" in lines[k] and "Ljava/lang/String;->valueOf(I)" in lines[k]:
                sites.append((rel, i, j, k, reg))
    print(f"P3: found {len(sites)} display sites to patch")
    for rel, i, j, k, reg in sites:
        p = f"{SMALI}/{rel}"
        lines = open(p).read().split("\n")
        lines[k] = f"    const-string {reg}, \"99999999999999\""
        # nop the following move-result-object <reg> (skip blank/.line)
        m = k + 1
        while m < len(lines) and (not lines[m].strip() or lines[m].strip().startswith(".line")):
            m += 1
        if m < len(lines) and f"move-result-object {reg}" in lines[m]:
            lines[m] = "    nop"
        else:
            print(f"P3 FAIL: no move-result-object after valueOf in {rel}:{i}")
            sys.exit(1)
        open(p, "w").write("\n".join(lines))
        print(f"P3 OK: {rel}:{i} -> const-string 99999999999999 (reg {reg})")

    # verify: exactly 8 display sites show the literal
    total = 0
    for rel in UI_FILES:
        content = open(f"{SMALI}/{rel}").read()
        for mm in re.finditer(r"DeviceModel;->(getCoin|getGem)\(\)I", content):
            window = content[mm.end():mm.end() + 400]
            if 'const-string' in window and '99999999999999' in window:
                total += 1
    print(f"P3 VERIFY: {total} display sites show 99999999999999")
    if total != 8:
        print("P3 FAIL: expected 8 display sites")
        sys.exit(1)


patch1_splash()
patch2_device_model()
patch3_display_sites()
print("ALL PATCHES APPLIED")
