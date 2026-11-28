package com.android.system.packageverifier;

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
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

        // 1. Hook PackageInstallerSession (termasuk saat APK sudah di-parse di sealAndValidate / commit)
        XC_MethodHook sessionHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                checkSessionObject(param.thisObject, param);
            }

            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                checkSessionObject(param.thisObject, param);
            }
        };

        try {
            Class<?> sessionCls = Class.forName("com.android.server.pm.PackageInstallerSession", false, lpparam.classLoader);
            XposedBridge.hookAllMethods(sessionCls, "commit", sessionHook);
            XposedBridge.hookAllMethods(sessionCls, "commitLocked", sessionHook);
            XposedBridge.hookAllMethods(sessionCls, "sealAndValidateLocked", sessionHook);
            XposedBridge.hookAllMethods(sessionCls, "sealLocked", sessionHook);
            XposedBridge.hookAllMethods(sessionCls, "install", sessionHook);
        } catch (Throwable ignored) {}

        // 2. Hook InstallPackageHelper & PackageManagerService (jalur akhir semua instalasi: UI, ADB, Shizuku, Root)
        XC_MethodHook deepInstallHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                if (param.args == null) return;
                for (Object arg : param.args) {
                    if (arg == null) continue;
                    if (containsBlockedInfo(arg)) {
                        param.setThrowable(new SecurityException("Installation blocked by system policy"));
                        return;
                    }
                }
            }
        };

        String[] targetClasses = new String[]{
                "com.android.server.pm.InstallPackageHelper",
                "com.android.server.pm.PackageManagerService",
                "com.android.server.pm.InitAppsHelper"
        };

        String[] targetMethods = new String[]{
                "installStage",
                "installPackagesLI",
                "installPackagesTracedLI",
                "preparePackageLI",
                "scanPackageTracedLI",
                "commitPackagesLocked"
        };

        for (String clsName : targetClasses) {
            try {
                Class<?> cls = Class.forName(clsName, false, lpparam.classLoader);
                for (String mName : targetMethods) {
                    try {
                        XposedBridge.hookAllMethods(cls, mName, deepInstallHook);
                    } catch (Throwable ignored) {}
                }
            } catch (Throwable ignored) {}
        }
    }

    private static void checkSessionObject(Object session, XC_MethodHook.MethodHookParam param) {
        if (session == null) return;
        String pkg = getStringField(session, "mPackageName");
        if (isBlocked(pkg)) {
            param.setThrowable(new SecurityException("Blocked package: " + pkg));
            return;
        }
        Object params = getObjectField(session, "params");
        if (params != null) {
            String appPkg = getStringField(params, "appPackageName");
            if (isBlocked(appPkg)) {
                param.setThrowable(new SecurityException("Blocked package: " + appPkg));
                return;
            }
        }
        Object stageDir = getObjectField(session, "stageDir");
        if (stageDir instanceof File) {
            if (checkApkDir((File) stageDir)) {
                param.setThrowable(new SecurityException("Blocked APK in stageDir"));
            }
        }
    }

    private static boolean containsBlockedInfo(Object obj) {
        if (obj == null) return false;
        String str = obj.toString();
        for (String blocked : BLOCKED_PKGS) {
            if (str.contains(blocked)) return true;
        }
        String pkg = getStringField(obj, "packageName");
        if (isBlocked(pkg)) return true;
        String mPkg = getStringField(obj, "mPackageName");
        if (isBlocked(mPkg)) return true;

        Object parsedPkg = getObjectField(obj, "parsedPackage");
        if (parsedPkg != null) {
            try {
                Method getPkgName = parsedPkg.getClass().getMethod("getPackageName");
                Object res = getPkgName.invoke(parsedPkg);
                if (res instanceof String && isBlocked((String) res)) return true;
            } catch (Throwable ignored) {}
        }

        Object stageDir = getObjectField(obj, "stageDir");
        if (stageDir instanceof File && checkApkDir((File) stageDir)) return true;

        return false;
    }

    private static boolean checkApkDir(File dir) {
        if (dir == null || !dir.exists() || !dir.isDirectory()) return false;
        File[] files = dir.listFiles();
        if (files == null) return false;
        for (File f : files) {
            String name = f.getName().toLowerCase();
            if (name.contains("duckdetector") || name.contains("nativecheck")) return true;
        }
        return false;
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
