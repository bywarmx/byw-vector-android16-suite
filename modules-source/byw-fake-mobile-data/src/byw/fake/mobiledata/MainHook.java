package byw.fake.mobiledata;

import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.telephony.TelephonyManager;
import android.util.Log;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "bywZero-FakeData";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (lpparam.packageName == null || "android".equals(lpparam.packageName) || "byw.fake.mobiledata".equals(lpparam.packageName)) {
            return;
        }

        Log.d(TAG, "Injected Fake Mobile Data into: " + lpparam.packageName);

        hookNetworkCapabilities(lpparam.classLoader);
        hookNetworkInfo(lpparam.classLoader);
        hookConnectivityManager(lpparam.classLoader);
        hookWifiManager(lpparam.classLoader);
        hookTelephonyManager(lpparam.classLoader);
    }

    private void hookNetworkCapabilities(ClassLoader classLoader) {
        try {
            Class<?> netCapClass = XposedHelpers.findClassIfExists("android.net.NetworkCapabilities", classLoader);
            if (netCapClass == null) return;

            // Falsificar transportes: CELLULAR = true, WIFI/ETHERNET/VPN = false
            XposedHelpers.findAndHookMethod(netCapClass, "hasTransport", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    int transport = ((Integer) param.args[0]).intValue();
                    if (transport == NetworkCapabilities.TRANSPORT_CELLULAR) {
                        param.setResult(Boolean.TRUE);
                    } else if (transport == NetworkCapabilities.TRANSPORT_WIFI
                            || transport == NetworkCapabilities.TRANSPORT_ETHERNET
                            || transport == NetworkCapabilities.TRANSPORT_VPN) {
                        param.setResult(Boolean.FALSE);
                    }
                }
            });

            // Falsificar capacidades: Datos móviles siempre tienen límite (METERED = true, NOT_METERED = false)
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

            // Retornar solo transporte CELLULAR en getTransportTypes
            try {
                XposedHelpers.findAndHookMethod(netCapClass, "getTransportTypes", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(new int[]{NetworkCapabilities.TRANSPORT_CELLULAR});
                    }
                });
            } catch (Throwable ignored) {}

        } catch (Throwable t) {
            Log.e(TAG, "hookNetworkCapabilities error: " + t.getMessage());
        }
    }

    private void hookNetworkInfo(ClassLoader classLoader) {
        try {
            Class<?> niClass = XposedHelpers.findClassIfExists("android.net.NetworkInfo", classLoader);
            if (niClass == null) return;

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
                    // NETWORK_TYPE_LTE = 13 (o NETWORK_TYPE_NR = 20 para 5G)
                    param.setResult(Integer.valueOf(TelephonyManager.NETWORK_TYPE_LTE));
                }
            });

            XposedHelpers.findAndHookMethod(niClass, "getSubtypeName", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult("LTE");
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

            XposedHelpers.findAndHookMethod(niClass, "getExtraInfo", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    param.setResult("internet");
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

            XposedHelpers.findAndHookMethod(cmClass, "getNetworkInfo", int.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    int networkType = ((Integer) param.args[0]).intValue();
                    if (networkType == ConnectivityManager.TYPE_WIFI) {
                        param.setResult(null);
                    }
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
                        param.setResult(null);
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
}
