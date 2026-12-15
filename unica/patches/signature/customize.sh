CERT_PREFIX="aosp"
$ROM_IS_OFFICIAL && CERT_PREFIX="unica"

if [ ! -f "$SRC_DIR/security/${CERT_PREFIX}_platform.x509.pem" ]; then
    ABORT "File not found: security/${CERT_PREFIX}_platform.x509.pem"
fi

CERT_SIGNATURE="$(sed "/CERTIFICATE/d" "$SRC_DIR/security/${CERT_PREFIX}_platform.x509.pem" | tr -d "\n" | base64 -d | xxd -p -c 0)"
if [ -z "$CERT_SIGNATURE" ]; then
    ABORT "Failed to extract platform certificate signature from security/${CERT_PREFIX}_platform.x509.pem"
fi

if [ "${SOURCE_PLATFORM_SDK_VERSION:-0}" -ge "37" ]; then
    LOG "- Applying One UI 9.0 (SDK $SOURCE_PLATFORM_SDK_VERSION) platform signature spoof to /system/system/framework/services.jar"
    DECODE_APK "system" "system/framework/services.jar"

    SVC_DIR="$APKTOOL_DIR/system/framework/services.jar"
    SPU_FILE="$(find "$SVC_DIR" -name "ScanPackageUtils.smali" | head -n 1)"
    IPH_FILE="$(find "$SVC_DIR" -name "InstallPackageHelper.smali" | head -n 1)"

    if [ ! -f "$SPU_FILE" ] || [ ! -f "$IPH_FILE" ]; then
        ABORT "Could not find ScanPackageUtils.smali or InstallPackageHelper.smali in services.jar"
    fi

    python3 - "$SPU_FILE" "$IPH_FILE" "$CERT_SIGNATURE" <<'PYEOF' || ABORT "One UI 9.0 platform signature spoof patch failed!"
import re, sys

spu_path, iph_path, cert_sig = sys.argv[1], sys.argv[2], sys.argv[3]

# 1. Patch ScanPackageUtils.smali:
#    - Call maybeSpoofCustomPlatformSignature(p0, p2) inside applyPolicy() right before platform signature check
#    - Append getCustomPlatformSignatures() and maybeSpoofCustomPlatformSignature() helpers
spu_txt = open(spu_path).read()

if "maybeSpoofCustomPlatformSignature(" not in spu_txt:
    # Find applyPolicy() and inject hook right before: const-string/jumbo p1, "android"
    m_method = re.search(
        r'(\.method public static applyPolicy\(Lcom/android/internal/pm/parsing/pkg/ParsedPackage;ILcom/android/server/pm/pkg/AndroidPackage;Z\)V.*?^\.end method)',
        spu_txt, flags=re.DOTALL | re.MULTILINE
    )
    if not m_method:
        raise RuntimeError("applyPolicy method not found in ScanPackageUtils.smali")
    method_body = m_method.group(1)
    anchor = '    const-string/jumbo p1, "android"'
    if anchor not in method_body:
        anchor = '    const-string p1, "android"'
    if anchor not in method_body:
        raise RuntimeError('Anchor const-string p1, "android" not found in ScanPackageUtils.applyPolicy')
    hook = (
        '    invoke-static {p0, p2}, Lcom/android/server/pm/ScanPackageUtils;->'
        'maybeSpoofCustomPlatformSignature(Lcom/android/internal/pm/parsing/pkg/ParsedPackage;'
        'Lcom/android/server/pm/pkg/AndroidPackage;)V\n\n'
    )
    new_method_body = method_body.replace(anchor, hook + anchor, 1)
    spu_txt = spu_txt[:m_method.start()] + new_method_body + spu_txt[m_method.end():]

    helpers = f'''

.method public static getCustomPlatformSignatures()[Landroid/content/pm/Signature;
    .locals 3

    const-string v0, "{cert_sig}"

    new-instance v1, Landroid/content/pm/Signature;

    invoke-direct {{v1, v0}}, Landroid/content/pm/Signature;-><init>(Ljava/lang/String;)V

    const/4 v2, 0x1

    new-array v0, v2, [Landroid/content/pm/Signature;

    const/4 v2, 0x0

    aput-object v1, v0, v2

    return-object v0
.end method

.method public static maybeSpoofCustomPlatformSignature(Lcom/android/internal/pm/parsing/pkg/ParsedPackage;Lcom/android/server/pm/pkg/AndroidPackage;)V
    .locals 2

    if-eqz p0, :cond_0

    if-eqz p1, :cond_0

    invoke-interface {{p0}}, Lcom/android/internal/pm/parsing/pkg/ParsedPackage;->getSigningDetails()Landroid/content/pm/SigningDetails;

    move-result-object v0

    if-eqz v0, :cond_0

    invoke-virtual {{v0}}, Landroid/content/pm/SigningDetails;->getSignatures()[Landroid/content/pm/Signature;

    move-result-object v0

    if-eqz v0, :cond_0

    invoke-static {{}}, Lcom/android/server/pm/ScanPackageUtils;->getCustomPlatformSignatures()[Landroid/content/pm/Signature;

    move-result-object v1

    invoke-static {{v1, v0}}, Lcom/android/server/pm/PackageManagerServiceUtils;->compareSignatureArrays([Landroid/content/pm/Signature;[Landroid/content/pm/Signature;)I

    move-result v0

    if-nez v0, :cond_0

    invoke-interface {{p1}}, Lcom/android/server/pm/pkg/AndroidPackage;->getSigningDetails()Landroid/content/pm/SigningDetails;

    move-result-object v0

    if-eqz v0, :cond_0

    invoke-interface {{p0, v0}}, Lcom/android/internal/pm/parsing/pkg/ParsedPackage;->setSigningDetails(Landroid/content/pm/SigningDetails;)Lcom/android/internal/pm/parsing/pkg/ParsedPackage;

    :cond_0
    return-void
.end method
'''
    spu_txt += helpers
    with open(spu_path, "w") as f:
        f.write(spu_txt)
    print("Patched ScanPackageUtils.smali successfully")

# 2. Patch InstallPackageHelper.smali:
#    - In preparePackage(), right after :goto_1a (where both setSigningDetails branches merge),
#      v1 = this (InstallPackageHelper), v3 = ParsedPackage, and v0 is immediately overwritten on next line.
iph_txt = open(iph_path).read()
if "maybeSpoofCustomPlatformSignature(" not in iph_txt:
    pat = re.compile(
        r'(invoke-interface \{v3, v0\}, Lcom/android/internal/pm/parsing/pkg/ParsedPackage;->setSigningDetails\(Landroid/content/pm/SigningDetails;\)Lcom/android/internal/pm/parsing/pkg/ParsedPackage;\s*\n\s*:goto_1a\s*\n)(\s*const-string(?:/jumbo)? v0, "PackageManager")',
        flags=re.MULTILINE
    )
    m_iph = pat.search(iph_txt)
    if not m_iph:
        raise RuntimeError("Could not find preparePackage setSigningDetails merge point in InstallPackageHelper.smali")
    inject = (
        '    iget-object v0, v1, Lcom/android/server/pm/InstallPackageHelper;->mPm:Lcom/android/server/pm/PackageManagerService;\n\n'
        '    iget-object v0, v0, Lcom/android/server/pm/PackageManagerService;->mPlatformPackage:Lcom/android/server/pm/pkg/AndroidPackage;\n\n'
        '    invoke-static {v3, v0}, Lcom/android/server/pm/ScanPackageUtils;->maybeSpoofCustomPlatformSignature(Lcom/android/internal/pm/parsing/pkg/ParsedPackage;Lcom/android/server/pm/pkg/AndroidPackage;)V\n\n'
    )
    iph_txt = iph_txt[:m_iph.start(2)] + inject + iph_txt[m_iph.start(2):]
    with open(iph_path, "w") as f:
        f.write(iph_txt)
    print("Patched InstallPackageHelper.smali successfully")
PYEOF

    unset SVC_DIR SPU_FILE IPH_FILE
else
    APPLY_PATCH "system" "system/framework/services.jar" "$MODPATH/services.jar/0001-Allow-custom-platform-signature.patch"

    SMALI_PATCH "system" "system/framework/services.jar" \
        "smali_classes2/com/android/server/pm/InstallPackageHelper.smali" "replace" \
        '<init>(Lcom/android/server/pm/PackageManagerService;Lcom/android/server/pm/AppDataHelper;Lcom/android/server/pm/RemovePackageHelper;Lcom/android/server/pm/DeletePackageHelper;Lcom/android/server/pm/BroadcastHelper;)V' \
        'CONFIG_CUSTOM_PLATFORM_SIGNATURE' \
        "$CERT_SIGNATURE" \
        > /dev/null
fi

unset CERT_PREFIX CERT_SIGNATURE
