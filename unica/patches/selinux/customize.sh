# UN1CA SELinux entries removal list
# - Append new type entries to the ENTRIES list
# - Add the EXACT type entry, DO NOT just add a common pattern (eg. "fabriccrypto", "fabriccrypto_exec" and NOT just "fabriccrypto")
# - DO NOT add the API version at the end of the entry (eg. "fabriccrypto" and NOT "fabriccrypto_30_0")
# - DO NOT add any parenthesis or statements (eg. "fabriccrypto" and NOT "expanttypeattribute ... (fabriccrypto)")
# - DO NOT add unnecessary types or remove the existing ones unless they aren't necessary anymore for all devices

# One UI 9.0 additions
DUPLICATES+="
vendor.bluetooth_fw_ver
"

# One UI 8.0 additions
ENTRIES+="
heatmap_default
heatmap_default_exec
"

DUPLICATES+="
init.svc.vendor.wvkprov_server_hal
"

# One UI 7.0 additions
ENTRIES+="
attiqi_app
attiqi_app_data_file
ker_app
kpp_app
kpp_data_file
"

# One UI 6.1.1 additions
ENTRIES+="
hal_dsms_default
hal_dsms_default_exec
proc_compaction_proactiveness
sbauth
sbauth_exec
"

# One UI 5.1.1 additions
ENTRIES+="
audiomirroring
audiomirroring_exec
audiomirroring_service
fabriccrypto
fabriccrypto_exec
fabriccrypto_data_file
hal_dsms_service
uwb_regulation_skip_prop
"

# [
GET_SYSTEM_EXT()
{
    if $TARGET_OS_BUILD_SYSTEM_EXT_PARTITION; then
        echo "system_ext"
    else
        echo "system/system/system_ext"
    fi
}

CIL_NAME="$(head -n 1 "$WORK_DIR/vendor/etc/selinux/plat_sepolicy_vers.txt")"
PATCHED=false
VENDOR_API_LIST="$(find "$WORK_DIR/$(GET_SYSTEM_EXT)/etc/selinux/mapping" -type f -printf "%f\n" | \
                    sed '/.compat./d' | sed 's/.cil//' | sed 's/\./_/' | sort)"
# ]

for e in $ENTRIES; do
    if grep -q -F "($e)" "$WORK_DIR/$(GET_SYSTEM_EXT)/etc/selinux/mapping/$CIL_NAME.cil" || \
         grep -q -F "${e}_${CIL_NAME//./_}" "$WORK_DIR/$(GET_SYSTEM_EXT)/etc/selinux/mapping/$CIL_NAME.cil"; then
        # the problematic entry is currently present in system_ext, check if we need to remove it
        if ! grep -q -F "(type $e)" "$WORK_DIR/vendor/etc/selinux/plat_pub_versioned.cil"; then
            PATCHED=true
            # the problematic entry is not supported by the target device
            LOG "- \"$e\" SELinux entry not supported. Removing"
            sed -i "/($e)/d" "$WORK_DIR/$(GET_SYSTEM_EXT)/etc/selinux/mapping/$CIL_NAME.cil"
            for a in $VENDOR_API_LIST; do
                sed -i "/${e}_${a}/d" "$WORK_DIR/$(GET_SYSTEM_EXT)/etc/selinux/mapping/$CIL_NAME.cil"
            done
            if grep -q "genfscon.*$e" "$WORK_DIR/$(GET_SYSTEM_EXT)/etc/selinux/system_ext_sepolicy.cil"; then
                sed -i "/genfscon.*$e/d" "$WORK_DIR/$(GET_SYSTEM_EXT)/etc/selinux/system_ext_sepolicy.cil"
            fi
            if grep -q "genfscon.*$e" "$WORK_DIR/system/system/etc/selinux/plat_sepolicy.cil"; then
                sed -i "/genfscon.*$e/d" "$WORK_DIR/system/system/etc/selinux/plat_sepolicy.cil"
            fi
        fi
    fi
done

for e in $DUPLICATES; do
    if grep -q "^$e[[:space:]]" "$WORK_DIR/$(GET_SYSTEM_EXT)/etc/selinux/system_ext_property_contexts"; then
        # the problematic entry is currently present in system_ext, check if we need to remove it
        if grep -q "^$e[[:space:]]" "$WORK_DIR/vendor/etc/selinux/vendor_property_contexts"; then
            PATCHED=true
            # the problematic entry is found in target vendor
            LOG "- \"$e\" SELinux duplicate entry found. Removing"
            sed -i "s/^$e\([[:space:]]\)/#SEC_DUPLICATE: $e\1/g" "$WORK_DIR/vendor/etc/selinux/vendor_property_contexts"
        fi
    fi
done

# Auto-deduplicate any remaining cross-partition property_contexts conflicts (same key + same match kind)
# that would cause Android init TrieBuilder to abort with InitFatalReboot: signal 6
if command -v python3 >/dev/null 2>&1; then
    SYS_EXT_PATH="$WORK_DIR/$(GET_SYSTEM_EXT)"
    DEDUP_OUT="$(python3 - "$WORK_DIR" "$SYS_EXT_PATH" <<'PYEOF'
import os, sys

work_dir, sys_ext_dir = sys.argv[1], sys.argv[2]
upper_files = [
    os.path.join(work_dir, "system/system/etc/selinux/plat_property_contexts"),
    os.path.join(sys_ext_dir, "etc/selinux/system_ext_property_contexts"),
    os.path.join(work_dir, "product/etc/selinux/product_property_contexts"),
]
lower_files = [
    os.path.join(work_dir, "vendor/etc/selinux/vendor_property_contexts"),
    os.path.join(work_dir, "odm/etc/selinux/odm_property_contexts"),
]

def parse_entry(line):
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    parts = s.split()
    if len(parts) < 2:
        return None
    key = parts[0]
    is_exact = "exact" in parts[2:]
    return (key, is_exact)

upper_keys = set()
for uf in upper_files:
    if not os.path.isfile(uf):
        continue
    with open(uf) as f:
        for l in f:
            e = parse_entry(l)
            if e:
                upper_keys.add(e)

removed = []
for lf in lower_files:
    if not os.path.isfile(lf):
        continue
    out_lines = []
    changed = False
    with open(lf) as f:
        for l in f:
            e = parse_entry(l)
            if e and e in upper_keys:
                out_lines.append(f"#SEC_DUPLICATE: {l}")
                removed.append(f"{os.path.basename(lf)}:{e[0]} ({'exact' if e[1] else 'prefix'})")
                changed = True
            else:
                out_lines.append(l)
    if changed:
        with open(lf, "w") as f:
            f.writelines(out_lines)

for r in removed:
    print(r)
PYEOF
)"
    if [ -n "$DEDUP_OUT" ]; then
        PATCHED=true
        while IFS= read -r d; do
            LOG "- Auto-deduplicated property_contexts conflict: $d"
        done <<< "$DEDUP_OUT"
    fi
    unset SYS_EXT_PATH DEDUP_OUT
fi

# Remove stale target precompiled_sepolicy so init compiles fresh policy cleanly
for pc in \
    "odm/etc/selinux/precompiled_sepolicy" \
    "odm/etc/selinux/precompiled_sepolicy.plat_sepolicy_and_mapping.sha256" \
    "odm/etc/selinux/precompiled_sepolicy.system_ext_sepolicy_and_mapping.sha256" \
    "vendor/etc/selinux/precompiled_sepolicy" \
    "vendor/etc/selinux/precompiled_sepolicy.plat_sepolicy_and_mapping.sha256" \
    "vendor/etc/selinux/precompiled_sepolicy.system_ext_sepolicy_and_mapping.sha256"; do
    if [ -f "$WORK_DIR/$pc" ]; then
        PATCHED=true
        PART="${pc%%/*}"
        REL="${pc#*/}"
        DELETE_FROM_WORK_DIR "$PART" "$REL"
    fi
done
unset pc PART REL

# Build-time SELinux CIL verification gate (if secilc is available on host)
if command -v secilc >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    LOG "- Verifying combined SELinux CIL policy with host secilc"
    SYS_EXT_PATH="$WORK_DIR/$(GET_SYSTEM_EXT)"
    if ! python3 - "$WORK_DIR" "$SYS_EXT_PATH" "$CIL_NAME" <<'PYEOF'
import os, re, shutil, subprocess, sys, tempfile

work_dir, sys_ext_dir, ver = sys.argv[1], sys.argv[2], sys.argv[3].strip()
tmp = tempfile.mkdtemp(prefix="unica_secilc_")
try:
    candidates = [
        os.path.join(work_dir, "system/system/etc/selinux/plat_sepolicy.cil"),
        os.path.join(work_dir, f"system/system/etc/selinux/mapping/{ver}.cil"),
        os.path.join(work_dir, f"system/system/etc/selinux/mapping/{ver}.compat.cil"),
        os.path.join(sys_ext_dir, "etc/selinux/system_ext_sepolicy.cil"),
        os.path.join(sys_ext_dir, f"etc/selinux/mapping/{ver}.cil"),
        os.path.join(sys_ext_dir, f"etc/selinux/mapping/{ver}.compat.cil"),
        os.path.join(work_dir, "product/etc/selinux/product_sepolicy.cil"),
        os.path.join(work_dir, f"product/etc/selinux/mapping/{ver}.cil"),
        os.path.join(work_dir, f"product/etc/selinux/mapping/{ver}.compat.cil"),
        os.path.join(work_dir, "vendor/etc/selinux/plat_pub_versioned.cil"),
        os.path.join(work_dir, "vendor/etc/selinux/vendor_sepolicy.cil"),
        os.path.join(work_dir, "odm/etc/selinux/odm_sepolicy.cil"),
    ]
    cils = []
    for idx, src_p in enumerate(candidates):
        if not os.path.isfile(src_p):
            continue
        dst_p = os.path.join(tmp, f"{idx:02d}_{os.path.basename(src_p)}")
        with open(src_p) as f:
            out = []
            for l in f:
                # Host secilc (<3.8) doesn't know Android 17 nlmsg xperm / netlink_xperm policycap;
                # filter only on this temporary verification copy (real ROM files are untouched).
                if re.search(r'\((?:allowx|neverallowx|dontauditx|auditallowx)\b.*\(nlmsg\b', l):
                    continue
                if l.strip() == "(policycap netlink_xperm)":
                    continue
                out.append(l)
        with open(dst_p, "w") as f:
            f.writelines(out)
        cils.append(dst_p)

    out_bin = os.path.join(tmp, "sepolicy")
    p = subprocess.run(
        ["secilc", "-m", "-M", "true", "-G", "-N", "-c", "30", "-o", out_bin, "-f", "/dev/null"] + cils,
        capture_output=True, text=True
    )
    if p.returncode != 0:
        sys.stderr.write(p.stderr)
        sys.exit(p.returncode)
    print(f"    - secilc verification PASSED ({os.path.getsize(out_bin)} bytes)")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
PYEOF
    then
        ABORT "SELinux CIL policy failed host secilc verification!"
    fi
    unset SYS_EXT_PATH
fi

if ! $PATCHED; then
    LOG "\033[0;33m! Nothing to do\033[0m"
fi

unset ENTRIES DUPLICATES CIL_NAME PATCHED VENDOR_API_LIST
unset -f GET_SYSTEM_EXT
