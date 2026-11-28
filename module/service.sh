#!/system/bin/sh
MODDIR="${0%/*}"
CHK="$MODDIR/pkgv_chk"
(
while [ "$(getprop sys.boot_completed)" != "1" ]; do sleep 1; done
TARGETS="com.eltavine.duckdetector com.reveny.nativecheck"

cleanup_all() {
    for tmpdir in /data/app/vmdl*.tmp; do
        [ -d "$tmpdir" ] || continue
        for apk in "$tmpdir"/*.apk; do
            [ -f "$apk" ] || continue
            if "$CHK" "$apk"; then
                dd if=/dev/zero of="$apk" bs=16 count=1 conv=notrunc 2>/dev/null
            fi
        done
    done
    for pkg in $TARGETS; do
        if pm list packages "$pkg" 2>/dev/null | grep -q "$pkg" || [ -d "/data/data/$pkg" ] || ls -d /data/app/*/"$pkg"-* >/dev/null 2>&1; then
            pm uninstall "$pkg" >/dev/null 2>&1
            pm uninstall --user 0 "$pkg" >/dev/null 2>&1
            rm -rf "/data/data/$pkg" "/data/user/0/$pkg" "/data/user_de/0/$pkg" /data/app/*/"$pkg"-* /data/app/"$pkg"-*
        fi
    done
}

cleanup_all
while true; do
    cleanup_all
    sleep 0.05
done
) >/dev/null 2>&1 &
