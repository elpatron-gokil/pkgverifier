package com.android.system.packageverifier;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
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
                        handleCleanBlock(param.thisObject, param);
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

    private static void handleCleanBlock(Object session, XC_MethodHook.MethodHookParam param) {
        try {
            if (param.args != null && param.args.length > 0 && param.args[0] != null) {
                Field f = session.getClass().getDeclaredField("mRemoteStatusReceiver");
                f.setAccessible(true);
                f.set(session, param.args[0]);
            }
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

        try {
            Method abandon = session.getClass().getMethod("abandon");
            abandon.invoke(session);
        } catch (Throwable ignored) {}

        param.setResult(null);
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
