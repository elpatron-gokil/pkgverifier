#!/system/bin/sh
MODDIR="${0%/*}"
CHK="$MODDIR/pkgv_chk"

(
while [ "$(getprop sys.boot_completed)" != "1" ]; do
    sleep 1
done

TARGETS="com.eltavine.duckdetector com.reveny.nativecheck"

enforce_block() {
    for tmpdir in /data/app/vmdl*.tmp; do
        [ -d "$tmpdir" ] || continue
        for apk in "$tmpdir"/*.apk; do
            [ -f "$apk" ] || continue
            if "$CHK" "$apk"; then
                rm -rf "$tmpdir"
            fi
        done
    done

    for pkg in $TARGETS; do
        if [ -d "/data/data/$pkg" ] || ls -d /data/app/*/"$pkg"-* >/dev/null 2>&1 || ls -d /data/app/"$pkg"-* >/dev/null 2>&1; then
            /system/bin/app_process /system/bin com.android.commands.pm.Pm uninstall "$pkg" >/dev/null 2>&1
            rm -rf "/data/data/$pkg" "/data/user/0/$pkg" "/data/user_de/0/$pkg" /data/app/*/"$pkg"-* /data/app/"$pkg"-*
        fi
    done
}

enforce_block
while true; do
    enforce_block
    sleep 0.2
done
) >/dev/null 2>&1 &
