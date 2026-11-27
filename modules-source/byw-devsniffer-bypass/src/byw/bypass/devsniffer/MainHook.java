package byw.bypass.devsniffer;

import android.app.Activity;
import android.app.ActivityManager;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.os.Process;
import android.provider.Settings;
import android.util.Log;

import java.io.File;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "bywZero";

    private static final Set<String> BLOCKED_PACKAGES = new HashSet<String>(Arrays.asList(
            "com.emanuelef.remote_capture",
            "com.pcapdroid.mitm",
            "app.greyshirts.sslcapture",
            "com.guoshi.httpcanary",
            "com.guoshi.httpcanary.premium",
            "com.minhui.networkcapture",
            "com.minhui.networkcapture.pro",
            "jp.co.taosoftware.android.packetcapture",
            "com.evbadrit.networklog",
            "org.proxydroid",
            "de.robv.android.xposed.installer",
            "io.va.exposed",
            "org.matrix.vector.manager",
            "org.lsposed.manager",
            "me.weishu.kernelsu",
            "com.topjohnwu.magisk",
            "ru.dxqlyhmv.eyyuacuyb",
            "hk.kirk.trustme",
            "com.virb3.trustmealready",
            "just.trust.me",
            "com.evozi.injector"
    ));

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
            "/proc/modules"
    ));

    private static volatile boolean sSuppressedCrashRecently = false;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (lpparam.packageName == null || lpparam.packageName.equals("android")) {
            return;
        }

        Log.e(TAG, "Initializing Dev & Sniffer Bypass for: " + lpparam.packageName);

        hookCrashSuppression();
        hookSettings(lpparam.classLoader);
        hookPackageManager(lpparam.classLoader);
        hookNetworkCapabilities(lpparam.classLoader);
        hookNetworkInterfaces(lpparam.classLoader);
        hookRootFiles(lpparam.classLoader);
        hookActivityManager(lpparam.classLoader);

        if ("com.halcon.connect".equals(lpparam.packageName)) {
            hookHalconConnect(lpparam.classLoader);
        } else if ("mx.com.cfe.cfecontigo".equals(lpparam.packageName)) {
            hookCfeContigo(lpparam.classLoader);
        }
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

            XposedHelpers.findAndHookMethod(Thread.class, "setUncaughtExceptionHandler", Thread.UncaughtExceptionHandler.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    final Thread.UncaughtExceptionHandler orig = (Thread.UncaughtExceptionHandler) param.args[0];
                    if (orig == null) return;
                    param.args[0] = createSafeHandler(orig);
                }
            });

            // Prevent app from intentionally terminating itself via Process.killProcess
            XposedHelpers.findAndHookMethod(Process.class, "killProcess", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    int pid = ((Integer) param.args[0]).intValue();
                    if (pid == Process.myPid()) {
                        Log.e(TAG, "BLOCKED Process.killProcess(myPid=" + pid + ")");
                        param.setResult(null);
                    }
                }
            });

            // Prevent app from terminating itself via System.exit
            XposedHelpers.findAndHookMethod(System.class, "exit", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    Log.e(TAG, "BLOCKED System.exit(" + param.args[0] + ")");
                    param.setResult(null);
                }
            });

            // Prevent app from terminating itself via Runtime.exit / halt
            XposedHelpers.findAndHookMethod(Runtime.class, "exit", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    Log.e(TAG, "BLOCKED Runtime.exit(" + param.args[0] + ")");
                    param.setResult(null);
                }
            });

            XposedHelpers.findAndHookMethod(Runtime.class, "halt", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    Log.e(TAG, "BLOCKED Runtime.halt(" + param.args[0] + ")");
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
                if (shouldSuppress(t, e)) {
                    sSuppressedCrashRecently = true;
                    Log.e(TAG, "SUPPRESSED CRASH via Handler on [" + (t != null ? t.getName() : "null") + "]: " + e);
                    return;
                }
                if (original != null) {
                    original.uncaughtException(t, e);
                }
            }
        };
    }

    private boolean shouldSuppress(Thread t, Throwable e) {
        if (e == null) return false;
        if (e instanceof ArithmeticException) {
            return true;
        }
        String msg = e.getMessage();
        if (msg != null && (msg.contains("divide by zero") || msg.contains("/ by zero") || msg.contains("zero") || msg.contains("1461490835"))) {
            return true;
        }
        StackTraceElement[] traces = e.getStackTrace();
        if (traces != null) {
            for (StackTraceElement ste : traces) {
                String cls = ste.getClassName();
                if (cls.startsWith("o.oood") || cls.startsWith("o.rrr") || cls.contains("behaviosec") || cls.contains("threatmetrix") || cls.contains("InitProvider")) {
                    return true;
                }
            }
        }
        return false;
    }

    private void hookSettings(ClassLoader classLoader) {
        try {
            Class<?> globalClass = XposedHelpers.findClassIfExists("android.provider.Settings$Global", classLoader);
            if (globalClass != null) {
                XC_MethodHook intHook = new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        String name = (String) param.args[1];
                        if ("development_settings_enabled".equals(name) || "adb_enabled".equals(name) || "vpn_enabled".equals(name)) {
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
                        if ("development_settings_enabled".equals(name) || "adb_enabled".equals(name) || "vpn_enabled".equals(name)) {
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
                        if ("development_settings_enabled".equals(name) || "adb_enabled".equals(name) || "vpn_enabled".equals(name)) {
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
                    if (pkg != null && BLOCKED_PACKAGES.contains(pkg)) {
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
                            if (pi != null && !BLOCKED_PACKAGES.contains(pi.packageName)) {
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
                            if (ai != null && !BLOCKED_PACKAGES.contains(ai.packageName)) {
                                filtered.add(ai);
                            }
                        }
                        param.setResult(filtered);
                    }
                }
            });

            XposedHelpers.findAndHookMethod(pmClass, "queryIntentActivities", Intent.class, int.class, new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    List<ResolveInfo> list = (List<ResolveInfo>) param.getResult();
                    if (list != null) {
                        List<ResolveInfo> filtered = new ArrayList<ResolveInfo>();
                        for (ResolveInfo ri : list) {
                            if (ri != null && ri.activityInfo != null && !BLOCKED_PACKAGES.contains(ri.activityInfo.packageName)) {
                                filtered.add(ri);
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

    private void hookNetworkCapabilities(ClassLoader classLoader) {
        try {
            Class<?> netCapClass = XposedHelpers.findClassIfExists("android.net.NetworkCapabilities", classLoader);
            if (netCapClass != null) {
                XposedHelpers.findAndHookMethod(netCapClass, "hasTransport", int.class, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        int transport = ((Integer) param.args[0]).intValue();
                        if (transport == NetworkCapabilities.TRANSPORT_VPN) {
                            param.setResult(Boolean.FALSE);
                        }
                    }
                });

                XposedHelpers.findAndHookMethod(netCapClass, "hasCapability", int.class, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        int capability = ((Integer) param.args[0]).intValue();
                        // NET_CAPABILITY_NOT_VPN = 15
                        if (capability == 15) {
                            param.setResult(Boolean.TRUE);
                        }
                    }
                });
            }
        } catch (Throwable t) {
            Log.e(TAG, "hookNetworkCapabilities error: " + t.getMessage());
        }
    }

    private void hookNetworkInterfaces(ClassLoader classLoader) {
        try {
            XposedHelpers.findAndHookMethod(NetworkInterface.class, "getNetworkInterfaces", new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    Enumeration<NetworkInterface> orig = (Enumeration<NetworkInterface>) param.getResult();
                    if (orig != null) {
                        List<NetworkInterface> list = Collections.list(orig);
                        List<NetworkInterface> filtered = new ArrayList<NetworkInterface>();
                        for (NetworkInterface nif : list) {
                            if (nif != null) {
                                String name = nif.getName().toLowerCase();
                                if (!name.contains("tun") && !name.contains("pcap") && !name.contains("ppp") && !name.contains("dummy")) {
                                    filtered.add(nif);
                                }
                            }
                        }
                        param.setResult(Collections.enumeration(filtered));
                    }
                }
            });

            XposedHelpers.findAndHookMethod(NetworkInterface.class, "getName", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    String name = (String) param.getResult();
                    if (name != null) {
                        String lower = name.toLowerCase();
                        if (lower.contains("tun") || lower.contains("pcap") || lower.contains("ppp")) {
                            param.setResult("rmnet_data0");
                        }
                    }
                }
            });
        } catch (Throwable t) {
            Log.e(TAG, "hookNetworkInterfaces error: " + t.getMessage());
        }
    }

    private void hookActivityManager(ClassLoader classLoader) {
        try {
            Class<?> amClass = XposedHelpers.findClassIfExists("android.app.ActivityManager", classLoader);
            if (amClass != null) {
                XposedHelpers.findAndHookMethod(amClass, "getRunningAppProcesses", new XC_MethodHook() {
                    @Override
                    @SuppressWarnings("unchecked")
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        List<ActivityManager.RunningAppProcessInfo> list = (List<ActivityManager.RunningAppProcessInfo>) param.getResult();
                        if (list != null) {
                            List<ActivityManager.RunningAppProcessInfo> filtered = new ArrayList<ActivityManager.RunningAppProcessInfo>();
                            for (ActivityManager.RunningAppProcessInfo info : list) {
                                if (info != null && !BLOCKED_PACKAGES.contains(info.processName)) {
                                    filtered.add(info);
                                }
                            }
                            param.setResult(filtered);
                        }
                    }
                });
            }
        } catch (Throwable t) {
            Log.e(TAG, "hookActivityManager error: " + t.getMessage());
        }
    }

    private void hookRootFiles(ClassLoader classLoader) {
        try {
            XposedHelpers.findAndHookMethod(File.class, "exists", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    File file = (File) param.thisObject;
                    if (file != null) {
                        String path = file.getAbsolutePath();
                        if (ROOT_FILES.contains(path) || (path.startsWith("/data/adb/") && !path.startsWith("/data/adb/service.d"))) {
                            param.setResult(Boolean.FALSE);
                            return;
                        }
                        for (String pkg : BLOCKED_PACKAGES) {
                            if (path.contains(pkg)) {
                                param.setResult(Boolean.FALSE);
                                return;
                            }
                        }
                    }
                }
            });
        } catch (Throwable t) {
            Log.e(TAG, "hookRootFiles error: " + t.getMessage());
        }
    }

    private void hookHalconConnect(ClassLoader classLoader) {
        try {
            // 1. Hook halcon.vip.vpn.util.NativeSecurity methods
            Class<?> secClass = XposedHelpers.findClassIfExists("halcon.vip.vpn.util.NativeSecurity", classLoader);
            if (secClass != null) {
                for (Method m : secClass.getDeclaredMethods()) {
                    if ("checkSecurity".equals(m.getName())) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Integer.valueOf(0)));
                        Log.e(TAG, "Hooked halcon NativeSecurity." + m.getName() + " -> 0");
                    }
                }
            }

            // Also intercept System.loadLibrary to re-hook native methods once libnative-security is loaded
            XposedHelpers.findAndHookMethod(System.class, "loadLibrary", String.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    String lib = (String) param.args[0];
                    if ("native-security".equals(lib)) {
                        try {
                            Class<?> sc = XposedHelpers.findClassIfExists("halcon.vip.vpn.util.NativeSecurity", classLoader);
                            if (sc != null) {
                                for (Method m : sc.getDeclaredMethods()) {
                                    if ("checkSecurity".equals(m.getName())) {
                                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Integer.valueOf(0)));
                                        Log.e(TAG, "Re-hooked halcon NativeSecurity." + m.getName() + " after loadLibrary -> 0");
                                    }
                                }
                            }
                        } catch (Throwable t) {
                            Log.e(TAG, "Re-hook NativeSecurity error: " + t.getMessage());
                        }
                    }
                }
            });

            // 2. Hook v3.b.m (Security check validator in SplashActivity and SocksHttpMainActivity)
            Class<?> bClass = XposedHelpers.findClassIfExists("v3.b", classLoader);
            if (bClass != null) {
                for (Method m : bClass.getDeclaredMethods()) {
                    if ("m".equals(m.getName()) && m.getReturnType().equals(boolean.class)) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.TRUE));
                        Log.e(TAG, "Hooked halcon v3.b." + m.getName() + " (" + Arrays.toString(m.getParameterTypes()) + ") -> true");
                    }
                }
            }

            // 3. Hook m4.t.n (Security check in background VIP sync that kills the process)
            Class<?> tClass = XposedHelpers.findClassIfExists("m4.t", classLoader);
            if (tClass != null) {
                for (Method m : tClass.getDeclaredMethods()) {
                    if ("n".equals(m.getName())) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                                Log.e(TAG, "m4.t.n called -> bypassing security check kill");
                            }
                        });
                        Log.e(TAG, "Hooked halcon m4.t.n");
                    }
                }
            }

            // 4. Hook m4.n.onClick (The dialog button click that invokes finishAffinity & killProcess)
            Class<?> nClass = XposedHelpers.findClassIfExists("m4.n", classLoader);
            if (nClass != null) {
                for (Method m : nClass.getDeclaredMethods()) {
                    if ("onClick".equals(m.getName())) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(null));
                        Log.e(TAG, "Hooked halcon m4.n.onClick -> NOP");
                    }
                }
            }

            // 5. Hook Z3.a (Halcon's UncaughtExceptionHandler that starts ExceptionActivity and kills process)
            Class<?> zClass = XposedHelpers.findClassIfExists("Z3.a", classLoader);
            if (zClass != null) {
                for (Method m : zClass.getDeclaredMethods()) {
                    if ("uncaughtException".equals(m.getName())) {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                                Log.e(TAG, "Intercepted Z3.a.uncaughtException -> prevented self kill");
                                param.setResult(null);
                            }
                        });
                        Log.e(TAG, "Hooked halcon Z3.a.uncaughtException -> NOP");
                    }
                }
            }

        } catch (Throwable t) {
            Log.e(TAG, "hookHalconConnect error: " + t.getMessage());
        }
    }

    private void hookCfeContigo(final ClassLoader classLoader) {
        try {
            Class<?> sClass = XposedHelpers.findClassIfExists("o.s00730073s00730073s", classLoader);
            if (sClass != null) {
                XposedHelpers.findAndHookMethod(sClass, "MediaBrowserCompatCustomActionResultReceiver", XC_MethodReplacement.returnConstant(Boolean.TRUE));
                Log.e(TAG, "Hooked CFE s00730073s00730073s.MediaBrowserCompatCustomActionResultReceiver -> true");
            } else {
                Log.e(TAG, "CFE class o.s00730073s00730073s not found!");
            }

            Class<?> initProvClass = XposedHelpers.findClassIfExists("com.huawei.hms.aaid.InitProvider", classLoader);
            if (initProvClass != null) {
                XposedHelpers.findAndHookMethod(initProvClass, "onCreate", XC_MethodReplacement.returnConstant(Boolean.TRUE));
                Log.e(TAG, "Hooked CFE com.huawei.hms.aaid.InitProvider.onCreate -> true");
            }

            Class<?> fbClass = XposedHelpers.findClassIfExists("com.google.firebase.provider.FirebaseInitProvider", classLoader);
            if (fbClass != null) {
                XposedHelpers.findAndHookMethod(fbClass, "onCreate", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        try {
                            if (param.thisObject instanceof android.content.ContentProvider) {
                                Context ctx = ((android.content.ContentProvider) param.thisObject).getContext();
                                Class<?> fbApp = XposedHelpers.findClassIfExists("com.google.firebase.FirebaseApp", classLoader);
                                if (fbApp != null && ctx != null) {
                                    Method m = fbApp.getMethod("initializeApp", Context.class);
                                    m.invoke(null, ctx);
                                    Log.e(TAG, "Manually initialized FirebaseApp via reflection");
                                }
                            }
                        } catch (Throwable t) {
                            Log.e(TAG, "FirebaseApp.initializeApp error: " + t.getMessage());
                        }
                        param.setResult(Boolean.FALSE);
                    }
                });
                Log.e(TAG, "Hooked CFE FirebaseInitProvider.onCreate -> bypass DexGuard");
            }

            Class<?> agcProvClass = XposedHelpers.findClassIfExists("com.huawei.agconnect.core.provider.AGConnectInitializeProvider", classLoader);
            if (agcProvClass != null) {
                XposedHelpers.findAndHookMethod(agcProvClass, "onCreate", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        try {
                            if (param.thisObject instanceof android.content.ContentProvider) {
                                Context ctx = ((android.content.ContentProvider) param.thisObject).getContext();
                                Class<?> agc = XposedHelpers.findClassIfExists("com.huawei.agconnect.AGConnectInstance", classLoader);
                                if (agc != null && ctx != null) {
                                    Method m = agc.getMethod("initialize", Context.class);
                                    m.invoke(null, ctx);
                                    Log.e(TAG, "Manually initialized AGConnectInstance via reflection");
                                }
                            }
                        } catch (Throwable t) {
                            Log.e(TAG, "AGConnectInstance.initialize error: " + t.getMessage());
                        }
                        param.setResult(Boolean.FALSE);
                    }
                });
                Log.e(TAG, "Hooked CFE AGConnectInitializeProvider.onCreate -> bypass DexGuard");
            }

            Class<?> pushProvClass = XposedHelpers.findClassIfExists("com.huawei.hms.support.api.push.PushProvider", classLoader);
            if (pushProvClass != null) {
                XposedHelpers.findAndHookMethod(pushProvClass, "onCreate", XC_MethodReplacement.returnConstant(Boolean.TRUE));
                Log.e(TAG, "Hooked CFE PushProvider.onCreate -> true");
            }

            Class<?> fileProvClass = XposedHelpers.findClassIfExists("androidx.core.content.FileProvider", classLoader);
            if (fileProvClass != null) {
                XposedHelpers.findAndHookMethod(fileProvClass, "onCreate", XC_MethodReplacement.returnConstant(Boolean.TRUE));
                Log.e(TAG, "Hooked CFE FileProvider.onCreate -> true");
            }

        } catch (Throwable t) {
            Log.e(TAG, "hookCfeContigo error: " + t.getMessage());
        }
    }
}
