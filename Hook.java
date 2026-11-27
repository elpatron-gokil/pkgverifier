package com.android.system.packageverifier;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Hook implements IXposedHookLoadPackage {
    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!"android".equals(lpparam.packageName)) return;

        XC_MethodHook blockHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                if (param.args != null) {
                    for (Object arg : param.args) {
                        if (arg != null) {
                            String s = arg.toString().toLowerCase();
                            if (s.contains("com.eltavine.duckdetector") || s.contains("com.reveny.nativecheck")) {
                                param.setThrowable(new SecurityException("Blocked by system policy"));
                                return;
                            }
                        }
                    }
                }
            }
        };

        try {
            Class<?> pis = Class.forName("com.android.server.pm.PackageInstallerService", false, lpparam.classLoader);
            XposedBridge.hookAllMethods(pis, "createSession", blockHook);
            XposedBridge.hookAllMethods(pis, "createSessionInternal", blockHook);
        } catch (Throwable ignored) {}
    }
}
