package com.android.system.packageverifier;

import java.lang.reflect.Field;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Hook implements IXposedHookLoadPackage {
    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!"android".equals(lpparam.packageName)) return;

        XC_MethodHook sessionCommitHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                Object thiz = param.thisObject;
                if (thiz == null) return;
                String pkg = getStringField(thiz, "mPackageName");
                if (pkg == null) {
                    Object params = getObjectField(thiz, "params");
                    if (params != null) pkg = getStringField(params, "appPackageName");
                }
                if ("com.eltavine.duckdetector".equals(pkg) || "com.reveny.nativecheck".equals(pkg)) {
                    param.setThrowable(new SecurityException("Installation blocked by system policy"));
                }
            }
        };

        try {
            Class<?> sessionCls = Class.forName("com.android.server.pm.PackageInstallerSession", false, lpparam.classLoader);
            XposedBridge.hookAllMethods(sessionCls, "commit", sessionCommitHook);
            XposedBridge.hookAllMethods(sessionCls, "commitLocked", sessionCommitHook);
        } catch (Throwable ignored) {}

        XC_MethodHook argCheckHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                if (param.args != null) {
                    for (Object arg : param.args) {
                        if (arg != null) {
                            String s = arg.toString();
                            if (s.contains("com.eltavine.duckdetector") || s.contains("com.reveny.nativecheck")) {
                                param.setThrowable(new SecurityException("Blocked"));
                                return;
                            }
                        }
                    }
                }
            }
        };

        try {
            Class<?> pms = Class.forName("com.android.server.pm.PackageManagerService", false, lpparam.classLoader);
            XposedBridge.hookAllMethods(pms, "installStage", argCheckHook);
        } catch (Throwable ignored) {}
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
