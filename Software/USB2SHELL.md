# Detección de usb2shell — CVE-2026-98232

Cerberus interroga a todo dispositivo de almacenamiento que se conecta al
puerto DUT con la misma secuencia SCSI que usa el núcleo de Linux al
escanearlo, y marca el encabezado MODE SENSE que sólo puede producir un
dispositivo malicioso.

Referencias: <https://usb2shell.com/> · CVE-2026-98232 · Drivesec S.r.l.

---

## 1. El fallo, en corto

- `scsi_cdl_enable()` (Linux 6.5 → 6.12.111, 6.6.157, 6.18.53, 7.2.7) confía
  en los campos de longitud del encabezado que devuelve el dispositivo:

  ```c
  len = min_t(size_t, sizeof(buf),
              data.length - data.header_length -
              data.block_descriptor_length);   /* puede desbordar -> 64 */
  buf_data = buf + data.header_length +
             data.block_descriptor_length;    /* puede apuntar fuera de buf */
  ```

  con `data.length = be16(buf[0..1]) + 2`, `header_length = 8` y
  `block_descriptor_length = be16(buf[6..7])`.

- Un dispositivo que declara `block_descriptor_length > data.length - 8`
  hace que la resta en `size_t` dé la vuelta: la longitud queda en 64 y el
  `MODE SELECT` posterior envía 64 bytes de la pila del núcleo al
  dispositivo. El byte que se limpia en `buf_data[4]` cae fuera del búfer.
- Sólo se llega ahí si el dispositivo es de almacenamiento masivo, expone la
  **VPD page 0x89** (*ATA Information*, `sdev->vpd_pg89`), reporta **SPC-5**
  o superior y contesta que soporta **CDL** en alguno de `READ_16`,
  `WRITE_16`, `READ_32` o `WRITE_32`. El núcleo **no** usa el campo vendor de
  INQUIRY para decidir si un dispositivo es ATA.
- No hace falta montar nada ni que nadie inicie sesión: ocurre durante el
  escaneo automático del dispositivo.

## 2. Por qué Cerberus puede detectarlo

Cerberus ya es el host del puerto DUT (PIO-USB + TinyUSB, a través del
ADuM3160), así que puede hacerle al dispositivo exactamente las mismas
preguntas que le haría el núcleo, antes de que ese dispositivo vea un host
real. La detección es **activa pero de sólo lectura**: nunca se envía un
`MODE SELECT`, no se escribe nada en el dispositivo.

## 3. Secuencia que ejecuta el firmware

Se ejecuta al montar la interfaz MSC (`tuh_msc_mount_cb`) y es incremental:

| # | Comando | Qué se mira | Si no cuadra |
|---|---------|-------------|--------------|
| 1 | `INQUIRY` (36 B) | byte 2 → `scsi_level`; bytes 8–15 → vendor | `scsi_level < 8` → **CLEAN** |
| 2 | `INQUIRY` EVPD página `0x89` (sólo si el vendor no es `ATA     `) | `buf[1] == 0x89` y page length `be16[2..3] != 0` | sin página → **CLEAN** |
| 3 | `REPORT SUPPORTED OP CODES` (`0xA3`/`0x0C`: `READ_16`, `WRITE_16`, `READ_32`, `WRITE_32`) | `buf[1]` bits 1:0 = 11 y CDLP (bits 4:3) = 1 ó 2 | sin CDL en ninguno, se termina: **CLEAN** |
| 4 | `MODE SENSE(10)` (`0x5A`), DBD=1, página `0x0A`, subpágina `0xF2`, 64 B | encabezado: `be16[0..1]`, `be16[6..7]` | ver §4 |
| 5 | `MODE SENSE(6)` (`0x1A`), DBD=1, página `0x0A`, 64 B (sólo si el paso 4 no fue `HOSTILE`) | encabezado: `buf[0]`, `buf[3]` | ver §4 |

El paso 1 es también el atajo: si el vendor ya es `ATA     ` no se envía el
paso 2. Cualquier otro dispositivo SPC-5 recibe un único `INQUIRY` EVPD
estándar (inocuo) para comprobar la página 0x89, que es exactamente lo que
usa el núcleo (`sdev->vpd_pg89`) para considerar el dispositivo ATA. Los
pasos 3 a 5 sólo se envían a dispositivos ATA + SPC-5, de modo que una
memoria USB normal no recibe más que ese `INQUIRY` extra. Se prueban las dos
variantes de MODE SENSE porque el núcleo elige `MODE SENSE(6)` o `(10)` según
`sdev->use_10_for_ms`, y un dispositivo hostil puede portarse bien en una y
mal en la otra; gana el veredicto más grave.

## 4. Veredictos

| Veredicto | Significado | Qué muestra |
|-----------|-------------|-------------|
| `HOSTILE` | El encabezado de MODE SENSE desborda la resta del núcleo: es el primitivo del exploit | OLED `USB2SHELL!`, LED rojo, aviso serial |
| `CAPABLE` | ATA + SPC-5 + CDL con respuesta bien formada: **llega** al camino vulnerable en un host sin parche | OLED `ATA+CDL dev`, LED ámbar |
| `SUSPECT` | Respuesta no conforme (descriptor de bloque con DBD=1, página distinta, longitud > 64, respuesta corta) | OLED `CDL anomaly`, LED ámbar |
| `CLEAN` | No es ATA, no es SPC-5 o no reclama CDL: no puede disparar el fallo | nada |
| `UNKNOWN` | No hubo respuesta (timeout, CHECK CONDITION, desmontaje) | nada |

`HOSTILE` no tiene falsos positivos razonables: ningún dispositivo conforme
devuelve un `block_descriptor_length` mayor que la longitud total del modo.

## 5. Uso

- Automático: al conectar el dispositivo, el informe completo sale por el
  puerto serie nativo; la OLED muestra la alerta (`USB2SHELL!`, `ATA+CDL dev`
  o `CDL anomaly`) y el LED NeoPixel cambia de color. La alerta se pinta en el
  core 0 a partir de un flag volátil, igual que el resto de avisos del
  firmware (I2C sólo se toca desde core 0).
- Forense: un veredicto `HOSTILE` o `CAPABLE` marca el dispositivo en
  `last_device` (visible con el comando `LAST`).
- Manual: comando `U2S` en la consola serie; reimprime el último resultado.
- La sonda comparte el *pipe* MSC con el explorador de archivos. En esta rama
  `loop1()` la serializa: no se lanza el explorador ni un wipe mientras hay un
  comando de la sonda en vuelo, y la sonda espera si hay un wipe en curso.
- El modo Sniffer pone `g_u2sProbeEnabled` (en `Cerberus.ino`) a `false`: el
  único *pipe* MSC host queda reservado para el proxy y la sonda no se lanza.

Ejemplo de salida:

```
=== usb2shell (CVE-2026-98232) dev 1 ===
  verdict       : HOSTILE
  flags         : UNDERFLOW,OOB_CLEAR,OOB_LEAK
  INQUIRY ver   : 0x07 (kernel scsi_level 8)
  vendor        : 'C7AB    '  (ATA via VPD 0x89)
  VPD 0x89      : present (page len 512)
  CDL claimed   : yes (CDLP 1)
  MODE SENSE(10): 64 bytes, mode data 0 (= 2), block descr 56
  vulnerable kr : offset 64, len 64  <- length wraps to 64
                  stack byte clobbered outside the 64-byte buffer
                  MODE SELECT would return kernel stack to the device
```

## 6. Limitaciones

- **UAS**: un dispositivo que sólo expone UAS (`bInterfaceProtocol 0x62`) no
  monta en el host MSC de TinyUSB, así que no se sondea. El camino del núcleo
  también existe con `uas`; un atacante que lo use queda fuera del alcance de
  esta sonda (aunque también queda fuera de un PC al que nunca se conecta).
- **Un solo LUN**: se interroga el LUN 0.
- **No bloquea**: la sonda no conmuta la ruta de datos; el veredicto es
  informativo. La protección real es no conectar el dispositivo a un host sin
  parchear.
- **`CAPABLE` no es malicioso por sí mismo**: los SSD SATA con CDL detrás de
  un puente USB-SATA también lo cumplen. Significa "este dispositivo llega
  al código vulnerable en un kernel sin el parche".
- **`SUSPECT`** puede ser firmware mediocre, no malicia.
- Requiere `Adafruit TinyUSB >= 3.6.0` (API de `tuh_msc_scsi_command` con
  `msc_cbw_t`), que es el mínimo que ya pide el README.
- En TinyUSB 3.8.1 un `CHECK CONDITION` del dispositivo no bloquea la
  interfaz: la pila vuelve a IDLE y la sonda sigue. Las cabeceras de `master`
  documentan un "fencing" tras un CBW/CSW fallido; si se actualiza la
  librería, un dispositivo que rechace la sonda podría dejar la interfaz
  pidiendo `tuh_msc_reset()`.

## 7. Lado host

Si el veredicto es `HOSTILE` o `CAPABLE`, el PC de destino está en riesgo si
corre Linux 6.5 o posterior sin el arreglo:

- kernels corregidos: 6.6.158, 6.12.112, 6.18.54, 7.2.8 y 7.3;
- commit `3d676e458fe0` (*scsi: core: Validate MODE SENSE lengths in
  `scsi_cdl_enable()`*);
- mientras tanto: no cargar `usb-storage`/`uas` donde no haga falta, o
  `USBGuard` / `authorized_default=0`.

## 8. Pruebas

```bash
cd Software/tests/usb2shell
make
```

Compila el núcleo de detección como C99 y como C++11 con `-Werror` y ejecuta
113 comprobaciones del parser (dispositivo conforme, tres variantes de
encabezado malicioso, respuestas cortas, páginas equivocadas, CDLP, VPD 0x89,
MODE SENSE(6) y (10)).

Además:

- `probe_sim_test` conduce la máquina de estados real contra un TinyUSB falso
  y modelos de dispositivo (stick normal sin VPD, PoC real `C7AB` con VPD
  0x89 y MODE SENSE hostil, vendor ATA que omite el INQUIRY VPD, SPC-4, ATA
  sin CDL, CDL sólo en WRITE_16/WRITE_32, CDL honesto, hostil en (10), hostil
  sólo en (6), (10) rechazado en ambas variantes): 129 comprobaciones,
  incluido que nunca se emite un `MODE SELECT` ni ningún otro comando, y que
  el INQUIRY VPD extra sólo se envía cuando el vendor no es `ATA     `.
- `crc_test` contrasta la implementación bit-a-bit de referencia con la
  versión table-driven (exhaustivo para CRC5, vectores deterministas para
  CRC16). El decodificador del sniffer ya está integrado
  (`USBPacketDecoder.*`) y `Software/tests/sniffer` comprueba que sus tablas
  CRC5/CRC16 reales coinciden con la referencia.
- `ramdisk_hash_test` protege el hash del ramdisk recortado de esta rama.
- El glue de TinyUSB se compila con `-Werror` contra cabeceras stub que
  replican las declaraciones de Adafruit_TinyUSB.

Los vectores se escribieron desde el código del núcleo
(`scsi_cdl_check()` / `scsi_cdl_enable()`) y desde el análisis publicado, no
desde el parser propio.

## 9. Archivos

```
Software/Cerberus/usb2shell.h        protocolo SCSI, veredictos, simulación del núcleo
Software/Cerberus/usb2shell.cpp      parser y clasificación (C puro, sin Arduino)
Software/Cerberus/usb2shell_probe.h  API de la sonda
Software/Cerberus/usb2shell_probe.cpp máquina de estados TinyUSB MSC host
Software/Cerberus/Cerberus.ino       hooks, informe serie y alerta OLED/LED
Software/tests/usb2shell/            pruebas de host + stubs + ramdisk hash
```
