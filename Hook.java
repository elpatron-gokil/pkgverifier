package com.android.system.packageverifier;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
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

        XC_MethodHook commitHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                try {
                    if (isSessionBlocked(param.thisObject)) {
                        sendCleanFailure(param.thisObject, param);
                    }
                } catch (Throwable ignored) {}
            }
        };

        try {
            Class<?> sessionCls = Class.forName("com.android.server.pm.PackageInstallerSession", false, lpparam.classLoader);
            XposedBridge.hookAllMethods(sessionCls, "commit", commitHook);
        } catch (Throwable ignored) {}
    }

    private static boolean isSessionBlocked(Object session) {
        if (session == null) return false;

        String pkg = getStringField(session, "mPackageName");
        if (isBlocked(pkg)) return true;

        Object params = getObjectField(session, "params");
        if (params != null) {
            String appPkg = getStringField(params, "appPackageName");
            if (isBlocked(appPkg)) return true;
        }

        Object stageDir = getObjectField(session, "stageDir");
        if (stageDir instanceof File) {
            File dir = (File) stageDir;
            if (dir.exists() && dir.isDirectory()) {
                File[] files = dir.listFiles();
                if (files != null) {
                    for (File f : files) {
                        if (f.getName().endsWith(".apk") && isBlockedApk(f)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private static void sendCleanFailure(Object session, XC_MethodHook.MethodHookParam param) {
        Object statusReceiver = null;
        if (param.args != null && Array.getLength(param.args) > 0) {
            statusReceiver = Array.get(param.args, 0);
        }

        boolean sent = false;
        if (statusReceiver != null) {
            try {
                ClassLoader cl = session.getClass().getClassLoader();
                Class<?> intentCls = Class.forName("android.content.Intent", false, cl);
                Object fillIn = intentCls.getConstructor().newInstance();

                Method putExtraInt = intentCls.getMethod("putExtra", String.class, int.class);
                Method putExtraStr = intentCls.getMethod("putExtra", String.class, String.class);

                putExtraInt.invoke(fillIn, "android.content.pm.extra.STATUS", 6);
                putExtraInt.invoke(fillIn, "android.content.pm.extra.LEGACY_STATUS", -22);
                putExtraStr.invoke(fillIn, "android.content.pm.extra.STATUS_MESSAGE", "INSTALL_FAILED_VERIFICATION_FAILURE");

                Object ctx = getObjectField(session, "mContext");
                for (Method m : statusReceiver.getClass().getMethods()) {
                    if ("sendIntent".equals(m.getName()) && m.getParameterTypes().length == 5) {
                        m.invoke(statusReceiver, ctx, 0, fillIn, null, null);
                        sent = true;
                        break;
                    }
                }
            } catch (Throwable ignored) {}
        }

        try {
            Method abandon = session.getClass().getMethod("abandon");
            abandon.invoke(session);
        } catch (Throwable ignored) {}

        if (sent) {
            param.setResult(null);
        } else {
            param.setThrowable(new SecurityException("INSTALL_FAILED_VERIFICATION_FAILURE"));
        }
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
