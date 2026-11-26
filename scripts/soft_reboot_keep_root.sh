#!/system/bin/sh
# ==============================================================================
# bywZero - Reinicio Suave (Soft Reboot) preservando Root Temporal (LKM / Boot)
# ==============================================================================
# Reinicia el espacio de usuario (Zygote y System Server) sin reiniciar el kernel,
# permitiendo que las inyecciones de Zygisk se refresquen sin perder el root.

echo "[*] Ejecutando soft-reboot mediante KernelSU..."
KSUD="/data/adb/ksud"
[ -f "/data/adb/ksu/bin/ksud" ] && KSUD="/data/adb/ksu/bin/ksud"

if [ -f "$KSUD" ]; then
    "$KSUD" soft-reboot
else
    setprop ctl.restart zygote
fi
