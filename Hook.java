package com.android.system.packageverifier;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import java.io.File;
import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.List;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Hook implements IXposedHookLoadPackage {

    private static final List<String> BLOCKED_PKGS = Arrays.asList(
            "com.eltavine.duckdetector",
            "com.reveny.nativecheck"
    );

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!"android".equals(lpparam.packageName)) return;

        XC_MethodHook sessionHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                try {
                    checkSessionSafe(param.thisObject, param);
                } catch (Throwable ignored) {}
            }
        };

        try {
            Class<?> sessionCls = Class.forName("com.android.server.pm.PackageInstallerSession", false, lpparam.classLoader);
            XposedBridge.hookAllMethods(sessionCls, "commit", sessionHook);
            XposedBridge.hookAllMethods(sessionCls, "sealAndValidateLocked", sessionHook);
        } catch (Throwable ignored) {}
    }

    private static void checkSessionSafe(Object session, XC_MethodHook.MethodHookParam param) {
        if (session == null) return;

        String pkg = getStringField(session, "mPackageName");
        if (isBlocked(pkg)) {
            param.setThrowable(new SecurityException("Installation blocked by system policy"));
            return;
        }

        Object params = getObjectField(session, "params");
        if (params != null) {
            String appPkg = getStringField(params, "appPackageName");
            if (isBlocked(appPkg)) {
                param.setThrowable(new SecurityException("Installation blocked by system policy"));
                return;
            }
        }

        Object stageDir = getObjectField(session, "stageDir");
        Object ctxObj = getObjectField(session, "mContext");
        if (stageDir instanceof File && ctxObj instanceof Context) {
            File dir = (File) stageDir;
            PackageManager pm = ((Context) ctxObj).getPackageManager();
            if (pm != null && dir.exists() && dir.isDirectory()) {
                File[] files = dir.listFiles();
                if (files != null) {
                    for (File f : files) {
                        if (f.getName().endsWith(".apk")) {
                            PackageInfo info = pm.getPackageArchiveInfo(f.getAbsolutePath(), 0);
                            if (info != null && isBlocked(info.packageName)) {
                                param.setThrowable(new SecurityException("Installation blocked by system policy"));
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    private static boolean isBlocked(String pkg) {
        if (pkg == null) return false;
        return BLOCKED_PKGS.contains(pkg.trim());
    }

    private static String getStringField(Object obj, String name) {
        Object v = getObjectField(obj, name);
        return (v instanceof String) ? (String) v : null;
    }

    private static Object getObjectField(Object obj, String name) {
        Class<?> c = obj.getClass();
        while (c != null) {
            try {
                Field f = c.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(obj);
            } catch (Throwable ignored) {
                c = c.getSuperclass();
            }
        }
        return null;
    }
}
