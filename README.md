# Vector Framework + Módulos & Solución para Android 16 (KernelSU)

Este repositorio contiene el framework **Vector** (fork moderno de LSPosed para Android 8.1 ~ 17), el conjunto completo de **módulos Xposed/LSPosed** configurados en el dispositivo, y la **solución técnica documentada** para el problema de activación y comunicación IPC en **Android 16 (API 36 / Baklava)** bajo **KernelSU**.

---

## 📦 Contenido del Repositorio

### 1. `vector-module/`
Estructura completa del módulo KernelSU/Magisk de Vector Framework v2.2 (Build 3080):
- `daemon` & `daemon.apk`: Servicio daemon del framework.
- `manager.apk`: APK del Administrador de Vector (`org.matrix.vector.manager`).
- `framework/vector.dex`: Implementación del API Xposed en tiempo de ejecución.
- `zygisk/arm64-v8a.so` & `armeabi-v7a.so`: Bibliotecas de inyección Zygisk.
- `service.sh`, `action.sh`, `sepolicy.rule`, `cli`.

### 2. `modules-apks/`
Colección de módulos instalados y respaldados:
- **`byw.fake.mobiledata.apk`**: Módulo `bywZero Fake Mobile Data` v1.0. Simula conexión de datos móviles permanentes (LTE/4G/5G) sobre Wi-Fi. Falsifica `NetworkCapabilities`, `NetworkInfo`, `ConnectivityManager`, `TelephonyManager` y enmascara `WifiManager`.
- **`byw.bypass.devsniffer.apk`**: Módulo `bywZero Dev & Sniffer Bypass` v1.0. Neutraliza detección de opciones de desarrollador, depuración USB, root/KernelSU/Magisk, ContentProviders instrumentados por DexGuard, y oculta sniffers/herramientas de análisis de tráfico (PCAPdroid, HTTP Canary, Packet Capture, etc.) y flags VPN.
- **`ru.dxqlyhmv.eyyuacuyb_hma.apk`**: Hide My Applist (HMA) v12.10.12 con paquete ofuscado.
- **`hk.kirk.trustme.apk`**: TrustMe v1.3.0 (Bypass universal de SSL Certificate Pinning).
- **`just.trust.me.apk`**: JustTrustMe v0.2 (Bypass de validación de certificados SSL).
- **`com.virb3.trustmealready.apk`**: TrustMeAlready v1.11 (Deshabilita verificación SSL a nivel de socket/red).
- **`org.matrix.vector.manager.apk`**: Administrador oficial de Vector.

### 3. `modules-source/`
Código fuente completo listo para compilar con `build.sh`:
- **`byw-fake-mobile-data/`**: Código Java, AndroidManifest, stubs Xposed y script de compilación del simulador de datos móviles.
- **`byw-devsniffer-bypass/`**: Código fuente de bypass de opciones de desarrollador, root y sniffers.

### 4. `scripts/`
- **`fix_vector_android16.sh`**: Corrige en vivo las reglas de SELinux, re-etiqueta directorios y reinicia `vectord` forzando el enlace Binder.
- **`soft_reboot_keep_root.sh`**: Realiza un reinicio suave del espacio de usuario (Zygote + System Server) **sin reiniciar el kernel de Linux**, preservando el **Root Temporal (LKM / Boot live patch)**.

---

## 🛠️ Diagnóstico del Problema y Solución Técnica

### 🔍 El Problema
Al abrir la interfaz de Vector tras instalar módulos, la aplicación mostraba:
> *"Vector no está en marcha, así que la lista de módulos no está disponible. Abre el estado del sistema desde Inicio para ver por qué."*
>
> **Estado:** `Vector: Sin activar`  
> **Política de SELinux:** `No cargada`  
> **Framework del sistema:** `No inyectado`  

### 🔬 Análisis Causa-Raíz

1. **Bloqueo estricto de SELinux en Android 16 (`Enforcing`):**  
   Al inspeccionar los registros internos (`/data/adb/lspd/log/verbose_*.log`), se identificó:
   ```text
   avc: denied { read } for path="/data/adb/modules/zygisk_vector/manager.apk" 
   scontext=u:r:untrusted_app tcontext=u:object_r:adb_data_file:s0 tclass=file permissive=0
   ```
   En Android 16, los módulos en `/data/adb/modules/` heredan contextos `adb_data_file:s0`. Las apps en contexto `untrusted_app` (como el Administrador de Vector) tienen prohibido estrictamente leer archivos con esa etiqueta en modo Enforcing.

2. **Arquitectura parásita y Binder timeout:**  
   Vector no expone un servicio accesible de forma abierta. Se comunica a través de una **inyección parásita** mediante `com.android.shell/.BugreportWarningActivity` o mediante su notificación persistente de sistema.  
   Al abrir la app directamente desde el launcher, el Administrador intentaba solicitar el Binder del daemon `vectord`, pero al no estar inyectado el intermediario, se producía un timeout tras 2.5 segundos:
   ```text
   splash: no daemon binder after 2500ms, continuing unactivated
   ```

3. **Expiración de reintentos (`system-server-max-retry`):**  
   El daemon inicia con `--system-server-max-retry=3`. Si el dispositivo lleva tiempo encendido sin reinicio de Zygote tras manipular módulos, el daemon agota sus reintentos y deja de intentar inyectarse en `system_server`.

---

### 💡 Solución Implementada

1. **Parches de SELinux en KernelSU:**  
   Se inyectaron en el kernel las reglas permisivas necesarias:
   ```bash
   ksud sepolicy patch "allow untrusted_app adb_data_file file { read open getattr }"
   ksud sepolicy patch "allow shell adb_data_file file { read open getattr }"
   ksud sepolicy patch "allow untrusted_app system_file file { read open getattr execute }"
   chcon -R u:object_r:system_file:s0 /data/adb/modules/zygisk_vector/
   ```

2. **Reinicio Suave preservando Root Temporal:**  
   Para evitar perder el root temporal (evitando un reinicio frío completo del dispositivo), se ejecutó el soft reboot nativo de KernelSU:
   ```bash
   ksud soft-reboot
   ```
   Esto reinició Zygote y `system_server` manteniendo el kernel cargado.

3. **Desbloqueo de Credenciales y Activación:**  
   Al introducir el PIN en la pantalla de bloqueo, se desencriptó el almacenamiento del usuario (CE), el daemon restableció la inyección y el Administrador cargó inmediatamente con **`5 de 6 módulos activos`**.

---

## 🚀 Uso de los Scripts

### Reparar Vector si se desactiva:
```bash
adb shell su -c "sh /path/to/scripts/fix_vector_android16.sh"
```

### Reiniciar en caliente sin perder root:
```bash
adb shell su -c "sh /path/to/scripts/soft_reboot_keep_root.sh"
```

---
*Mantenido y respaldado mediante el protocolo de desarrollo bywZero.*
