#!/system/bin/sh
# ==============================================================================
# bywZero - Script de Reparación y Activación de Vector / LSPosed en Android 16
# ==============================================================================
# Soluciona los bloqueos de SELinux (avc: denied), reasigna etiquetas de archivo,
# parcha la política en tiempo real con ksud y reinicia el daemon vectord.

echo "[*] Aplicando parches de SELinux en KernelSU..."
KSUD="/data/adb/ksud"
[ -f "/data/adb/ksu/bin/ksud" ] && KSUD="/data/adb/ksu/bin/ksud"

if [ -f "$KSUD" ]; then
    "$KSUD" sepolicy patch "allow untrusted_app adb_data_file file { read open getattr }"
    "$KSUD" sepolicy patch "allow shell adb_data_file file { read open getattr }"
    "$KSUD" sepolicy patch "allow untrusted_app system_file file { read open getattr execute }"
    if [ -f "/data/adb/modules/zygisk_vector/sepolicy.rule" ]; then
        "$KSUD" sepolicy apply /data/adb/modules/zygisk_vector/sepolicy.rule
    fi
    echo "[+] Reglas SELinux aplicadas."
fi

echo "[*] Re-etiquetando directorio del módulo Vector a system_file..."
chcon -R u:object_r:system_file:s0 /data/adb/modules/zygisk_vector/

echo "[*] Reiniciando daemon vectord..."
pkill -9 vectord 2>/dev/null || true
sleep 1
sh /data/adb/modules/zygisk_vector/service.sh

echo "[*] Verificando estado con vector-cli..."
sleep 2
if [ -f "/data/adb/modules/zygisk_vector/cli" ]; then
    /data/adb/modules/zygisk_vector/cli status
fi

echo "[*] Abriendo Administrador de Vector mediante inyección parásita..."
am start -c "org.matrix.vector.manager.LAUNCH_MANAGER" "com.android.shell/.BugreportWarningActivity"

echo "[+] Finalizado con éxito."
