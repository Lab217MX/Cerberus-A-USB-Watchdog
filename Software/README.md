# Software

Firmware y herramientas de software para el proyecto Cerberus.

---

## Estructura de archivos

```
Software/
├── Cerberus/
│   ├── Cerberus.ino              # Firmware principal (orquestador, menú de arranque, hooks)
│   ├── usb_explorer.ino          # Lector read-only multi-FS + analizador de archivos
│   ├── GUI_Base.h                # Librería de pantallas OLED (todas las vistas)
│   ├── MultiFs.h                 # Interfaz común de los lectores de filesystem
│   ├── fs_ntfs.h / fs_ext.h / fs_iso.h  # Drivers NTFS / ext / ISO9660 (read-only)
│   ├── ramdisk.h / ramdisk.cpp   # Disco RAM FAT de señuelo (README/AUTORUN)
│   ├── usb2shell.h / .cpp        # Núcleo de detección CVE-2026-98232 (C puro)
│   ├── usb2shell_probe.h / .cpp  # Sonda SCSI host sobre TinyUSB MSC
│   ├── sniffer_mode.h / .cpp     # Modo Sniffer: motor de captura + consola serie
│   ├── usb_proxy.h / .cpp        # Proxy transparente MSC/HID del DUT hacia la PC
│   ├── USBSnifferPIO_RP2040.h/.cpp  # Captura PIO+DMA (copia vendorizada)
│   ├── USBPacketDecoder.h/.cpp   # Decodificador USB (tokens, CRC, paquetes)
│   ├── USBProtocol.h             # Tipos y constantes de protocolo USB compartidos
│   ├── usb_sniffer.pio(.h)       # Programa PIO de muestreo del bus
│   ├── Petme8x8.h / Picopixel.h  # Fuentes GFX usadas por la GUI
│   └── hosttest/                 # Harness de host para los drivers de filesystem
├── tests/
│   ├── usb2shell/                # Parser, sonda, CRC y hash del ramdisk
│   └── sniffer/                  # Regresión del decodificador (ASan/UBSan)
├── USB2SHELL.md                  # Documentación de la sonda usb2shell
└── README.md
```

---

## Firmware (Cerberus/)

### Cerberus.ino

Firmware principal que implementa:

- **Menú de arranque**: elige entre el watchdog Cerberus y el modo Sniffer (ver más abajo)
- **Emulación MSC**: Disco RAM virtual que detecta lecturas de README/AUTORUN y escrituras sospechosas
- **Neutralizador de particiones**: Borrado manual de las tablas MBR/GPT del USB montado en el puerto host (portado desde [USB-Neutralizer](https://github.com/novamostra/USB-Neutralizer)). Se dispara desde el menú **Wipe** en pantalla o con el comando serial `WIPE`; nunca de forma automática al montar
- **Host USB (PIO-USB)**: Monitoreo de dispositivos HID, Mass Storage y CDC
- **Detección de amenazas**: USB Killer, dispositivos sospechosos (base de datos VID/PID), tecleo automatizado (BadUSB)
- **Sonda usb2shell**: interroga a cada dispositivo de almacenamiento con la secuencia SCSI del núcleo de Linux y detecta el primitivo de CVE-2026-98232 (ver [`USB2SHELL.md`](USB2SHELL.md))
- **Analizador de archivos**: Lectura read-only multi-FS (FAT/exFAT/NTFS/ext/ISO9660) que lista recursivamente los archivos, los tipifica por magic bytes, revisa dentro de archivos ZIP y detecta firmas/payloads anexados (polyglots). En pantalla (menú **Files**) y por serial (`SCAN` / `INSPECT`)
- **Interfaz OLED**: Librería de pantallas `GUI_Base.h` (home, detección, menú, descriptores, analizador, hex, wipe); se dibuja solo desde Core 0
- **LED NeoPixel**: Indicador visual de estado por colores
- **Comandos serial**: Interface de texto para debugging y forense

### ramdisk.h / ramdisk.cpp

Imagen FAT predefinida con sectores fijos para README.txt y AUTORUN.INF. Permite detectar cuando el host intenta leer estos archivos. Solo se materializan los sectores con contenido (`MSD_BACKING_BLOCKS = 103`); el resto de la capacidad anunciada (`DISK_BLOCK_NUM = 0x150`) se lee como cero. La imagen de datos vive en `ramdisk.cpp`.

### usb2shell.\* / usb2shell_probe.\*

Núcleo de detección y sonda host de CVE-2026-98232. El primero es C puro (compilable sin Arduino); el segundo es la máquina de estados que ejecuta la secuencia SCSI sobre TinyUSB MSC. Documentación completa en [`USB2SHELL.md`](USB2SHELL.md).

### sniffer_mode.\* / usb_proxy.\* / USBSnifferPIO_RP2040.\* / USBPacketDecoder.\*

Implementan el modo Sniffer: captura pasiva del bus con PIO+DMA, decodificación USB y proxy transparente del dispositivo hacia la PC.

---

## Modos de arranque

Al encender, la OLED muestra un **menú de selección de modo durante 8 segundos**:

| Entrada | Acción |
| ------- | ------ |
| Botón **OK** (GP3) o serie `2` / `s` | Arranca en **Sniffer** |
| Botón **BAK** (GP6) o serie `1` / `c` | Arranca en **Cerberus** |
| Sin entrada (timeout) | Arranca en **Cerberus** (por defecto) |

Core 1 espera a que el modo esté elegido antes de levantar el stack host correspondiente. El modo por defecto es Cerberus, de modo que un reset nunca cambia de modo de forma silenciosa.

### Modo Sniffer

- **Captura pasiva PIO** en GP0/GP1, los mismos pines del host. Pico-PIO-USB deja los pads con `INOVER=INVERT`, así que el decodificador complementa cada palabra muestreada (polaridad invertida). Usa DMA ping-pong y decodificación dual-core.
- **Proxy transparente**: la PC que alimenta el RP2040 ve el DUT conectado al puerto host. Se expone Mass Storage (LUN 0) y HID **boot** de teclado/ratón. Sin DUT, la unidad queda **"sin medio"**; nunca se expone el ramdisk en este modo.
- **Reenumeración única** al montar el DUT MSC, para que la PC relea identidad y capacidad.
- **Comandos serie**: `HELP`/`?`, `F` (Full-Speed 12 Mbps), `L` (Low-Speed 1.5 Mbps), `R` (reset de contadores), `S` (estadísticas), `SOF` (toggle de salida SOF), `RAW` (diagnóstico de la cadena de muestreo) y `REBOOT`.
- **Watchdog de hardware de 8 s**, armado solo en este modo (Cerberus nunca lo arma).
- **Limitaciones**: sólo LUN 0 (multi-LUN no soportado); bloques de tamaño distinto de 512 B quedan "sin medio"; HID sólo en modo boot (los reportes no-boot no se reenvían); el explorador, el wipe y la sonda usb2shell están desactivados (el único *pipe* MSC se reserva para el proxy).

---

## Pinout GPIO (RP2040)

| GPIO   | Función          | Notas                                                     |
| ------ | ---------------- | --------------------------------------------------------- |
| GPIO0  | USB Host D+      | PIO-USB (`HOST_PIN_DP`)                                   |
| GPIO1  | USB Host D-      | PIO-USB (`HOST_PIN_DP + 1`)                               |
| GPIO2  | BTN_UP           | "Up": subir selección (INPUT_PULLUP)                      |
| GPIO3  | BTN_ACCEPT       | "Ok": abrir menú / seleccionar; elige Sniffer en el boot  |
| GPIO4  | I2C SDA          | Pantalla OLED SSD1306                                     |
| GPIO5  | I2C SCL          | Pantalla OLED SSD1306                                     |
| GPIO6  | BTN_BAK          | "Bak": retroceder / salir; elige Cerberus en el boot      |
| GPIO7  | BTN_DOWN         | "Down": bajar selección (INPUT_PULLUP)                    |
| GPIO8  | KILLER_PIN       | Detección USB Killer (INPUT_PULLUP, interrupción FALLING) |
| GPIO16 | NEOPIXEL_PIN     | LED RGB de estado (WS2812)                                |

---

## RAM

Tras el recorte del ramdisk y la integración del sniffer y el proxy, el uso de RAM queda en **~55 % (144.300 B de 262.144 B)**. La capacidad anunciada del ramdisk no cambia.

---

## Dependencias (Arduino IDE)

| Librería                 | Versión mínima |
| ------------------------ | -------------- |
| Adafruit TinyUSB Library | >= 3.6.0       |
| Pico-PIO-USB             | >= 0.7.2       |
| Adafruit_GFX             | -              |
| Adafruit_SSD1306         | >= 2.5.14      |
| XxHash_arduino           | -              |
| Adafruit_NeoPixel        | -              |

**Board**: Raspberry Pi RP2040 (4.5.4)
**USB Stack**: Adafruit TinyUSB
**CPU Speed**: 133 MHz (se ajusta a 240 MHz en Core 1 para PIO-USB)

---

## Copia vendorizada del sniffer

`external/USBSnifferPIO_RP2040/` contiene la librería upstream; en `Software/Cerberus/` hay una copia vendorizada que **diverge del upstream** con correcciones propias:

- la ISR no pisa los índices del consumidor (`_dma_rd` / `_dma_rd_c0`);
- `configure()` fija la velocidad y resetea estado/contadores pero **preserva los callbacks**;
- los campos de cada paquete se resetean a cero entre paquetes;
- `resetStats()` resetea **solo contadores** (los overrun previos siguen contabilizándose);
- contador de paquetes truncados (`truncated_errors`);
- validación de argumentos en `feedSamples*`;
- parche de inversión **INOVER** para compensar el `INVERT` que Pico-PIO-USB aplica a los pads compartidos.

---

## Tests

Tres harness de host, todos verdes en esta rama:

```bash
# Detección usb2shell: parser (C99 y C++11 con -Werror), glue TinyUSB,
# máquina de estados de la sonda, CRC de referencia y hash del ramdisk.
make -C Software/tests/usb2shell

# Regresión del decodificador USB con ASan + UBSan.
make -C Software/tests/sniffer

# Drivers de filesystem (ext2/ext4, NTFS, ISO9660) contra las cabeceras reales.
cd Software/Cerberus/hosttest && ./run.sh
```

`hosttest` requiere `g++`, `python3`, `mke2fs`, `mkntfs`/`ntfscp` (ntfsprogs) y `xorriso`.

---

## Companion App (cerberus_listener.py) — descontinuada

> ⚠️ **La app de escritorio ya no tiene soporte y fue eliminada del repositorio.** Todo el monitoreo y análisis ahora ocurre en el propio dispositivo (OLED) y por la consola serial (`HELP`, `STATUS`, `LAST`, `SCAN`, `INSPECT`, …), que funciona con cualquier terminal serial y no requiere software extra. Versiones anteriores de la app quedan en el historial de git, pero están sin mantenimiento y pueden no corresponder al firmware actual.

---

## Uso rápido

1. Abre `Software/Cerberus/Cerberus.ino` en Arduino IDE
2. Configura: `Tools → USB Stack → Adafruit TinyUSB`
3. Sube el firmware a la Pico
4. Conecta al PC y observa mensajes en la OLED y por `SerialTinyUSB`
5. Elige el modo en el menú de 8 s (OK → Sniffer, BAK o timeout → Cerberus)

---

## Créditos

- Emulación MSC y detección de amenazas basadas en [USBvalve](https://github.com/cecio/USBvalve) de [Cecio](https://github.com/cecio)
- Neutralizador de particiones (borrado de tablas MBR/GPT) portado desde [USB-Neutralizer](https://github.com/novamostra/USB-Neutralizer) de [novamostra](https://github.com/novamostra)
- Captura PIO del sniffer basada en [USBSnifferPIO_RP2040](https://github.com/angeloINTJ/USBSnifferPIO_RP2040) de angeloINTJ (copia vendorizada con correcciones locales; ver arriba)
