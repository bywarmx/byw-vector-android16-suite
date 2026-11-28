package byw.fake.mobiledata;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.telephony.TelephonyManager;
import android.util.Log;

import java.lang.reflect.Method;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "bywZero-FakeData";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (lpparam.packageName == null || "android".equals(lpparam.packageName) || "byw.fake.mobiledata".equals(lpparam.packageName)) {
            return;
        }

        Log.i(TAG, "Injected Fake Mobile Data into: " + lpparam.packageName);

        hookNetworkCapabilities(lpparam.classLoader);
        hookNetworkInfo(lpparam.classLoader);
        hookConnectivityManager(lpparam.classLoader);
        hookTelephonyManager(lpparam.classLoader);

        if ("com.halcon.connect".equals(lpparam.packageName)) {
            hookHalconConnect(lpparam.classLoader);
        } else {
            hookWifiManager(lpparam.classLoader);
        }
    }

    private void hookNetworkCapabilities(ClassLoader classLoader) {
        try {
            Class<?> netCapClass = XposedHelpers.findClassIfExists("android.net.NetworkCapabilities", classLoader);
            if (netCapClass == null) return;

            // Reportar soporte de datos celulares sin romper WiFi ni VPN existentes
            XposedHelpers.findAndHookMethod(netCapClass, "hasTransport", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    int transport = ((Integer) param.args[0]).intValue();
                    if (transport == NetworkCapabilities.TRANSPORT_CELLULAR) {
                        param.setResult(Boolean.TRUE);
                    }
                    // Preservar TRANSPORT_WIFI y TRANSPORT_VPN para enrutamiento físico
                }
            });

            // Falsificar capacidades: Datos móviles medidos (METERED = true)
            XposedHelpers.findAndHookMethod(netCapClass, "hasCapability", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    int cap = ((Integer) param.args[0]).intValue();
                    if (cap == NetworkCapabilities.NET_CAPABILITY_NOT_METERED) {
                        param.setResult(Boolean.FALSE);
                    } else if (cap == NetworkCapabilities.NET_CAPABILITY_INTERNET
                            || cap == NetworkCapabilities.NET_CAPABILITY_VALIDATED) {
                        param.setResult(Boolean.TRUE);
                    }
                }
            });

        } catch (Throwable t) {
            Log.e(TAG, "hookNetworkCapabilities error: " + t.getMessage());
        }
    }

    private void hookNetworkInfo(ClassLoader classLoader) {
        try {
            Class<?> niClass = XposedHelpers.findClassIfExists("android.net.NetworkInfo", classLoader);
            if (niClass == null) return;

            // Siempre reportar tipo MOBILE y subtipo LTE
            XposedHelpers.findAndHookMethod(niClass, "getType", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(Integer.valueOf(ConnectivityManager.TYPE_MOBILE));
                }
            });

            XposedHelpers.findAndHookMethod(niClass, "getTypeName", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult("MOBILE");
                }
            });

            XposedHelpers.findAndHookMethod(niClass, "getSubtype", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(Integer.valueOf(TelephonyManager.NETWORK_TYPE_LTE));
                }
            });

            XposedHelpers.findAndHookMethod(niClass, "getSubtypeName", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult("LTE");
                }
            });

            XposedHelpers.findAndHookMethod(niClass, "getExtraInfo", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult("internet");
                }
            });

            XposedHelpers.findAndHookMethod(niClass, "isConnected", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(Boolean.TRUE);
                }
            });

            XposedHelpers.findAndHookMethod(niClass, "isConnectedOrConnecting", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(Boolean.TRUE);
                }
            });

            XposedHelpers.findAndHookMethod(niClass, "getState", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(NetworkInfo.State.CONNECTED);
                }
            });

            XposedHelpers.findAndHookMethod(niClass, "getDetailedState", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(NetworkInfo.DetailedState.CONNECTED);
                }
            });

        } catch (Throwable t) {
            Log.e(TAG, "hookNetworkInfo error: " + t.getMessage());
        }
    }

    private void hookConnectivityManager(ClassLoader classLoader) {
        try {
            Class<?> cmClass = XposedHelpers.findClassIfExists("android.net.ConnectivityManager", classLoader);
            if (cmClass == null) return;

            XposedHelpers.findAndHookMethod(cmClass, "isActiveNetworkMetered", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(Boolean.TRUE);
                }
            });

        } catch (Throwable t) {
            Log.e(TAG, "hookConnectivityManager error: " + t.getMessage());
        }
    }

    private void hookWifiManager(ClassLoader classLoader) {
        try {
            Class<?> wmClass = XposedHelpers.findClassIfExists("android.net.wifi.WifiManager", classLoader);
            if (wmClass != null) {
                XposedHelpers.findAndHookMethod(wmClass, "isWifiEnabled", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(Boolean.FALSE);
                    }
                });
            }

            Class<?> wiClass = XposedHelpers.findClassIfExists("android.net.wifi.WifiInfo", classLoader);
            if (wiClass != null) {
                XposedHelpers.findAndHookMethod(wiClass, "getSSID", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult("<unknown ssid>");
                    }
                });

                XposedHelpers.findAndHookMethod(wiClass, "getBSSID", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult("02:00:00:00:00:00");
                    }
                });

                XposedHelpers.findAndHookMethod(wiClass, "getNetworkId", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(Integer.valueOf(-1));
                    }
                });
            }

        } catch (Throwable t) {
            Log.e(TAG, "hookWifiManager error: " + t.getMessage());
        }
    }

    private void hookTelephonyManager(ClassLoader classLoader) {
        try {
            Class<?> tmClass = XposedHelpers.findClassIfExists("android.telephony.TelephonyManager", classLoader);
            if (tmClass == null) return;

            XposedHelpers.findAndHookMethod(tmClass, "getDataState", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(Integer.valueOf(TelephonyManager.DATA_CONNECTED));
                }
            });

            XposedHelpers.findAndHookMethod(tmClass, "getDataNetworkType", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(Integer.valueOf(TelephonyManager.NETWORK_TYPE_LTE));
                }
            });

            XposedHelpers.findAndHookMethod(tmClass, "getNetworkType", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(Integer.valueOf(TelephonyManager.NETWORK_TYPE_LTE));
                }
            });

            XposedHelpers.findAndHookMethod(tmClass, "getSimState", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult(Integer.valueOf(TelephonyManager.SIM_STATE_READY));
                }
            });

        } catch (Throwable t) {
            Log.e(TAG, "hookTelephonyManager error: " + t.getMessage());
        }
    }

    private void hookHalconConnect(ClassLoader classLoader) {
        try {
            // 1. Bypass check de bloqueo WiFi en o4.o.h()
            Class<?> oClass = XposedHelpers.findClassIfExists("o4.o", classLoader);
            if (oClass != null) {
                for (Method m : oClass.getDeclaredMethods()) {
                    if (m.getName().equals("h") && m.getReturnType() == boolean.class) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Boolean.FALSE));
                        Log.i(TAG, "Halcon: Hooked o4.o.h() -> return false (Bypass Bloqueo Wi-Fi)");
                    }
                }
            }

            // 2. Bypass de restricción Wi-Fi en NativeSecurity
            Class<?> secClass = XposedHelpers.findClassIfExists("halcon.vip.vpn.util.NativeSecurity", classLoader);
            if (secClass != null) {
                try {
                    Method getWifiMode = secClass.getDeclaredMethod("getWifiRestrictionMode");
                    XposedBridge.hookMethod(getWifiMode, XC_MethodReplacement.returnConstant(Integer.valueOf(0)));
                    Log.i(TAG, "Halcon: Hooked NativeSecurity.getWifiRestrictionMode() -> 0");
                } catch (Throwable t) {
                    Log.e(TAG, "Error hooking getWifiRestrictionMode: " + t.getMessage());
                }

                try {
                    Method isWhitelisted = secClass.getDeclaredMethod("isWhitelistedDevice", Context.class);
                    XposedBridge.hookMethod(isWhitelisted, XC_MethodReplacement.returnConstant(Boolean.TRUE));
                    Log.i(TAG, "Halcon: Hooked NativeSecurity.isWhitelistedDevice() -> true");
                } catch (Throwable t) {
                    Log.e(TAG, "Error hooking isWhitelistedDevice: " + t.getMessage());
                }

                try {
                    Method verifyToken = secClass.getDeclaredMethod("verifyTimeToken", Context.class, long.class, String.class);
                    XposedBridge.hookMethod(verifyToken, XC_MethodReplacement.returnConstant(Boolean.TRUE));
                    Log.i(TAG, "Halcon: Hooked NativeSecurity.verifyTimeToken() -> true");
                } catch (Throwable t) {
                    Log.e(TAG, "Error hooking verifyTimeToken: " + t.getMessage());
                }
            }

            // 3. Garantizar tiempo de conexión ilimitado en y4.C1475j.i()
            Class<?> jClass = XposedHelpers.findClassIfExists("y4.C1475j", classLoader);
            if (jClass != null) {
                for (Method m : jClass.getDeclaredMethods()) {
                    if (m.getName().equals("i") && m.getReturnType() == long.class) {
                        XposedBridge.hookMethod(m, XC_MethodReplacement.returnConstant(Long.valueOf(86400000L)));
                        Log.i(TAG, "Halcon: Hooked y4.C1475j.i() -> return 86400000 ms (24h)");
                    }
                }
            }

        } catch (Throwable t) {
            Log.e(TAG, "hookHalconConnect error: " + t.getMessage());
        }
    }
}
