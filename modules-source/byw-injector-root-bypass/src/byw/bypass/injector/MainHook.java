package byw.bypass.injector;

import android.app.ActivityManager;
import android.content.ContentResolver;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Process;
import android.util.Log;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "bywZero-Injector";
    private static final String TARGET_PKG = "com.evozi.injector";

    private static final Set<String> BLOCKED_PACKAGES = new HashSet<String>(Arrays.asList(
            "me.weishu.kernelsu",
            "org.matrix.vector.manager",
            "org.lsposed.manager",
            "com.topjohnwu.magisk",
            "de.robv.android.xposed.installer",
            "io.va.exposed",
            "ru.dxqlyhmv.eyyuacuyb",
            "com.joeykrim.rootcheck",
            "hk.kirk.trustme",
            "com.virb3.trustmealready",
            "just.trust.me",
            "com.emanuelef.remote_capture",
            "com.pcapdroid.mitm",
            "com.byw.pwardroid",
            "com.byw.netmanager",
            "com.cfuuojhdcpgjplgjer",
            "mx.snifinder.pro"
    ));

    private static boolean isBlockedPackageName(String pkg) {
        if (pkg == null) return false;
        if (TARGET_PKG.equals(pkg)) return false;
        if (BLOCKED_PACKAGES.contains(pkg)) return true;
        String lower = pkg.toLowerCase();
        return lower.contains("guardian") || lower.contains("pcap") || lower.contains("snif") || lower.contains("faker") || lower.contains("xposed") || lower.contains("magisk") || lower.contains("kernelsu");
    }

    private static final Set<String> ROOT_FILES = new HashSet<String>(Arrays.asList(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/data/local/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/system/app/Superuser.apk",
            "/system/app/SuperSU.apk",
            "/system/app/SuperSU",
            "/system/app/Superuser",
            "/system/xbin/daemonsu",
            "/system/etc/init.d/99SuperSUDaemon",
            "/system/bin/.ext/.su",
            "/system/etc/.has_su_daemon",
            "/system/etc/.installed_su_daemon",
            "/dev/com.koushikdutta.superuser.daemon/",
            "/data/adb/ksu",
            "/data/adb/ksud",
            "/data/adb/magisk",
            "/data/adb/modules",
            "/proc/modules",
            "/system/bin/which",
            "/system/xbin/which"
    ));

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (lpparam == null || !TARGET_PKG.equals(lpparam.packageName)) {
            return;
        }

        Log.e(TAG, "Initializing Dedicated Root Bypass for: " + lpparam.packageName);
        XposedBridge.log("[bywZero-Injector] Initializing Dedicated Root Bypass for: " + lpparam.packageName);

        hookCrashSuppression();
        hookBuildProperties();
        hookSettings(lpparam.classLoader);
        hookPackageManager(lpparam.classLoader);
        hookRootFiles(lpparam.classLoader);
        hookCommandExecution(lpparam.classLoader);
    }

    private void hookCrashSuppression() {
        try {
            wrapDefaultExceptionHandler();

            XposedHelpers.findAndHookMethod(Thread.class, "getUncaughtExceptionHandler", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    final Thread.UncaughtExceptionHandler original = (Thread.UncaughtExceptionHandler) param.getResult();
                    param.setResult(createSafeHandler(original));
                }
            });

            XposedHelpers.findAndHookMethod(Thread.class, "setDefaultUncaughtExceptionHandler", Thread.UncaughtExceptionHandler.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    final Thread.UncaughtExceptionHandler orig = (Thread.UncaughtExceptionHandler) param.args[0];
                    if (orig == null) return;
                    param.args[0] = createSafeHandler(orig);
                }
            });

            XposedHelpers.findAndHookMethod(Process.class, "killProcess", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    int pid = ((Integer) param.args[0]).intValue();
                    if (pid == Process.myPid()) {
                        Log.e(TAG, "Suppressed self Process.killProcess");
                        param.setResult(null);
                    }
                }
            });

            XposedHelpers.findAndHookMethod(System.class, "exit", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    Log.e(TAG, "Suppressed System.exit(" + param.args[0] + ")");
                    param.setResult(null);
                }
            });
        } catch (Throwable t) {
            Log.e(TAG, "hookCrashSuppression error: " + t.getMessage());
        }
    }

    private void wrapDefaultExceptionHandler() {
        try {
            final Thread.UncaughtExceptionHandler current = Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler(createSafeHandler(current));
        } catch (Throwable ignored) {}
    }

    private Thread.UncaughtExceptionHandler createSafeHandler(final Thread.UncaughtExceptionHandler original) {
        return new Thread.UncaughtExceptionHandler() {
            @Override
            public void uncaughtException(Thread t, Throwable e) {
                if (e != null) {
                    Log.e(TAG, "Intercepted uncaughtException: " + e.getMessage());
                }
                if (original != null) {
                    try {
                        original.uncaughtException(t, e);
                    } catch (Throwable ignored) {}
                }
            }
        };
    }

    private void hookBuildProperties() {
        try {
            Field tagsField = Build.class.getDeclaredField("TAGS");
            tagsField.setAccessible(true);
            tagsField.set(null, "release-keys");

            Field typeField = Build.class.getDeclaredField("TYPE");
            typeField.setAccessible(true);
            typeField.set(null, "user");
        } catch (Throwable t) {
            Log.e(TAG, "hookBuildProperties error: " + t.getMessage());
        }
    }

    private void hookSettings(ClassLoader classLoader) {
        try {
            Class<?> globalClass = XposedHelpers.findClassIfExists("android.provider.Settings$Global", classLoader);
            if (globalClass != null) {
                XC_MethodHook intHook = new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        String name = (String) param.args[1];
                        if ("development_settings_enabled".equals(name) || "adb_enabled".equals(name)) {
                            param.setResult(Integer.valueOf(0));
                        }
                    }
                };
                XposedHelpers.findAndHookMethod(globalClass, "getInt", ContentResolver.class, String.class, int.class, intHook);
                XposedHelpers.findAndHookMethod(globalClass, "getInt", ContentResolver.class, String.class, intHook);

                XC_MethodHook strHook = new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        String name = (String) param.args[1];
                        if ("development_settings_enabled".equals(name) || "adb_enabled".equals(name)) {
                            param.setResult("0");
                        }
                    }
                };
                XposedHelpers.findAndHookMethod(globalClass, "getString", ContentResolver.class, String.class, strHook);
            }

            Class<?> secureClass = XposedHelpers.findClassIfExists("android.provider.Settings$Secure", classLoader);
            if (secureClass != null) {
                XC_MethodHook secureIntHook = new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        String name = (String) param.args[1];
                        if ("development_settings_enabled".equals(name) || "adb_enabled".equals(name)) {
                            param.setResult(Integer.valueOf(0));
                        }
                    }
                };
                XposedHelpers.findAndHookMethod(secureClass, "getInt", ContentResolver.class, String.class, int.class, secureIntHook);
                XposedHelpers.findAndHookMethod(secureClass, "getInt", ContentResolver.class, String.class, secureIntHook);
            }
        } catch (Throwable t) {
            Log.e(TAG, "hookSettings error: " + t.getMessage());
        }
    }

    private void hookPackageManager(ClassLoader classLoader) {
        try {
            Class<?> pmClass = XposedHelpers.findClassIfExists("android.app.ApplicationPackageManager", classLoader);
            if (pmClass == null) return;

            XC_MethodHook pkgInfoHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    String pkg = (String) param.args[0];
                    if (isBlockedPackageName(pkg)) {
                        param.setThrowable(new PackageManager.NameNotFoundException(pkg));
                    }
                }
            };

            try {
                XposedHelpers.findAndHookMethod(pmClass, "getPackageInfo", String.class, int.class, pkgInfoHook);
            } catch (Throwable ignored) {}

            try {
                Class<?> flagsClass = XposedHelpers.findClassIfExists("android.content.pm.PackageManager$PackageInfoFlags", classLoader);
                if (flagsClass != null) {
                    XposedHelpers.findAndHookMethod(pmClass, "getPackageInfo", String.class, flagsClass, pkgInfoHook);
                }
            } catch (Throwable ignored) {}

            try {
                XposedHelpers.findAndHookMethod(pmClass, "getApplicationInfo", String.class, int.class, pkgInfoHook);
            } catch (Throwable ignored) {}

            try {
                Class<?> appFlagsClass = XposedHelpers.findClassIfExists("android.content.pm.PackageManager$ApplicationInfoFlags", classLoader);
                if (appFlagsClass != null) {
                    XposedHelpers.findAndHookMethod(pmClass, "getApplicationInfo", String.class, appFlagsClass, pkgInfoHook);
                }
            } catch (Throwable ignored) {}

            XposedHelpers.findAndHookMethod(pmClass, "getInstalledPackages", int.class, new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    List<PackageInfo> list = (List<PackageInfo>) param.getResult();
                    if (list != null) {
                        List<PackageInfo> filtered = new ArrayList<PackageInfo>();
                        for (PackageInfo pi : list) {
                            if (pi != null && !isBlockedPackageName(pi.packageName)) {
                                filtered.add(pi);
                            }
                        }
                        param.setResult(filtered);
                    }
                }
            });

            XposedHelpers.findAndHookMethod(pmClass, "getInstalledApplications", int.class, new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    List<ApplicationInfo> list = (List<ApplicationInfo>) param.getResult();
                    if (list != null) {
                        List<ApplicationInfo> filtered = new ArrayList<ApplicationInfo>();
                        for (ApplicationInfo ai : list) {
                            if (ai != null && !isBlockedPackageName(ai.packageName)) {
                                filtered.add(ai);
                            }
                        }
                        param.setResult(filtered);
                    }
                }
            });
        } catch (Throwable t) {
            Log.e(TAG, "hookPackageManager error: " + t.getMessage());
        }
    }

    private static boolean isRootPath(String path) {
        if (path == null) return false;
        if (ROOT_FILES.contains(path)) return true;
        String lower = path.toLowerCase();
        if (lower.contains("/su") || lower.endsWith("/su") || lower.contains("magisk") || lower.contains("kernelsu") || lower.contains("ksud")) {
            return true;
        }
        if (path.startsWith("/data/adb/") && !path.startsWith("/data/adb/service.d")) {
            return true;
        }
        return false;
    }

    private void hookRootFiles(ClassLoader classLoader) {
        try {
            XC_MethodHook fileHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    File file = (File) param.thisObject;
                    if (file != null) {
                        String path = file.getAbsolutePath();
                        if (isRootPath(path)) {
                            param.setResult(Boolean.FALSE);
                        }
                    }
                }
            };

            XposedHelpers.findAndHookMethod(File.class, "exists", fileHook);
            try {
                XposedHelpers.findAndHookMethod(File.class, "canExecute", fileHook);
                XposedHelpers.findAndHookMethod(File.class, "canRead", fileHook);
            } catch (Throwable ignored) {}

            try {
                XposedHelpers.findAndHookMethod(File.class, "length", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        File file = (File) param.thisObject;
                        if (file != null && isRootPath(file.getAbsolutePath())) {
                            param.setResult(Long.valueOf(0L));
                        }
                    }
                });
            } catch (Throwable ignored) {}
        } catch (Throwable t) {
            Log.e(TAG, "hookRootFiles error: " + t.getMessage());
        }
    }

    private static boolean isCommandRootCheck(String cmd) {
        if (cmd == null) return false;
        String lower = cmd.toLowerCase();
        return lower.contains("su") || lower.contains("which") || lower.contains("busybox") || lower.contains("magisk") || lower.contains("kernelsu");
    }

    private static java.lang.Process createMockProcess(final int exitCode) {
        return new java.lang.Process() {
            @Override
            public OutputStream getOutputStream() {
                return new ByteArrayOutputStream();
            }

            @Override
            public InputStream getInputStream() {
                return new ByteArrayInputStream(new byte[0]);
            }

            @Override
            public InputStream getErrorStream() {
                return new ByteArrayInputStream(new byte[0]);
            }

            @Override
            public int waitFor() {
                return exitCode;
            }

            @Override
            public int exitValue() {
                return exitCode;
            }

            @Override
            public void destroy() {}
        };
    }

    private void hookCommandExecution(ClassLoader classLoader) {
        try {
            XC_MethodHook execHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    Object cmdObj = param.args[0];
                    String cmd = "";
                    if (cmdObj instanceof String) {
                        cmd = (String) cmdObj;
                    } else if (cmdObj instanceof String[]) {
                        cmd = Arrays.toString((String[]) cmdObj);
                    }
                    if (isCommandRootCheck(cmd)) {
                        Log.e(TAG, "Intercepted and neutralized Runtime.exec root check: " + cmd);
                        param.setResult(createMockProcess(1));
                    }
                }
            };

            try {
                XposedHelpers.findAndHookMethod(Runtime.class, "exec", String.class, execHook);
                XposedHelpers.findAndHookMethod(Runtime.class, "exec", String[].class, execHook);
                XposedHelpers.findAndHookMethod(Runtime.class, "exec", String.class, String[].class, File.class, execHook);
                XposedHelpers.findAndHookMethod(Runtime.class, "exec", String[].class, String[].class, File.class, execHook);
            } catch (Throwable ignored) {}

            try {
                XposedHelpers.findAndHookMethod(ProcessBuilder.class, "start", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        ProcessBuilder pb = (ProcessBuilder) param.thisObject;
                        List<String> command = pb.command();
                        if (command != null) {
                            for (String c : command) {
                                if (isCommandRootCheck(c)) {
                                    Log.e(TAG, "Intercepted and neutralized ProcessBuilder root check: " + command);
                                    param.setResult(createMockProcess(1));
                                    return;
                                }
                            }
                        }
                    }
                });
            } catch (Throwable ignored) {}
        } catch (Throwable t) {
            Log.e(TAG, "hookCommandExecution error: " + t.getMessage());
        }
    }
}
