package com.android.system.packageverifier;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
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

        boolean blocked = false;

        String pkg = getStringField(session, "mPackageName");
        if (isBlocked(pkg)) blocked = true;

        if (!blocked) {
            Object params = getObjectField(session, "params");
            if (params != null) {
                String appPkg = getStringField(params, "appPackageName");
                if (isBlocked(appPkg)) blocked = true;
            }
        }

        if (!blocked) {
            Object stageDir = getObjectField(session, "stageDir");
            if (stageDir instanceof File) {
                File dir = (File) stageDir;
                if (dir.exists() && dir.isDirectory()) {
                    File[] files = dir.listFiles();
                    if (files != null) {
                        for (File f : files) {
                            if (f.getName().endsWith(".apk") && isBlockedApk(f)) {
                                blocked = true;
                                break;
                            }
                        }
                    }
                }
            }
        }

        if (blocked) {
            failCleanly(session, param);
        }
    }

    private static void failCleanly(Object session, XC_MethodHook.MethodHookParam param) {
        try {
            Method abandon = session.getClass().getMethod("abandon");
            abandon.invoke(session);
        } catch (Throwable ignored) {}

        try {
            for (Method m : session.getClass().getDeclaredMethods()) {
                if ("dispatchSessionFinished".equals(m.getName())) {
                    m.setAccessible(true);
                    Class<?>[] types = m.getParameterTypes();
                    if (types.length == 3) {
                        m.invoke(session, -22, "INSTALL_FAILED_VERIFICATION_FAILURE", null);
                        break;
                    }
                }
            }
        } catch (Throwable ignored) {}

        SecurityException cleanEx = new SecurityException("INSTALL_FAILED_VERIFICATION_FAILURE");
        StackTraceElement[] emptyTrace = Collections.<StackTraceElement>emptyList().toArray(cleanEx.getStackTrace());
        cleanEx.setStackTrace(emptyTrace);
        param.setThrowable(cleanEx);
    }

    private static boolean isBlockedApk(File apkFile) {
        try (ZipFile zip = new ZipFile(apkFile)) {
            ZipEntry entry = zip.getEntry("AndroidManifest.xml");
            if (entry == null) return false;
            try (InputStream is = zip.getInputStream(entry);
                 ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
                int b;
                while ((b = is.read()) != -1) {
                    baos.write(b);
                }
                byte[] data = baos.toByteArray();
                String utf8 = new String(data, StandardCharsets.UTF_8);
                String utf16 = new String(data, StandardCharsets.UTF_16LE);
                for (String blocked : BLOCKED_PKGS) {
                    if (utf8.contains(blocked) || utf16.contains(blocked)) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {}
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
