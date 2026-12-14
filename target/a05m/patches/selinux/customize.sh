LOG "- Checking legacy M05 UI 8 vendor_sepolicy patch (optional on newer SM-A055F firmware)"
if LC_ALL=C git apply --check --directory="$WORK_DIR/vendor/etc/selinux" --unsafe-paths "$MODPATH/patches/vendor/etc/selinux/0001-update-vendor-sepolicy-to-M05-UI-8.patch" 2>/dev/null; then
    EVAL "LC_ALL=C git apply --directory='$WORK_DIR/vendor/etc/selinux' --verbose --unsafe-paths '$MODPATH/patches/vendor/etc/selinux/0001-update-vendor-sepolicy-to-M05-UI-8.patch'"
else
    LOG "- Skipping legacy M05 UI 8 patch (target SM-A055F firmware already has newer vendor_sepolicy.cil)"
fi
