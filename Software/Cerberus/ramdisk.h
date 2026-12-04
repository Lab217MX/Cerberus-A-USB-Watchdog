/*
  USBvalve

  RAMDISK file written by Cesare Pizzi
*/

/*
   The MIT License (MIT)

   Copyright (c) 2019 Ha Thach for Adafruit Industries

   Permission is hereby granted, free of charge, to any person obtaining a copy
   of this software and associated documentation files (the "Software"), to deal
   in the Software without restriction, including without limitation the rights
   to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included in
   all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
   THE SOFTWARE.
*/

#ifndef RAMDISK_H_
#define RAMDISK_H_

//
// The filesystem contains 3 files at specific blocks (see also USBvalve.ino)
//    AUTORUN.INF
//    README.TXT
//    System Volume Information
//
// Files information are saved at Block 7
//

// Keep 11 chars
#define DISK_LABEL 'C', 'e', 'r', 'b', 'e', 'r', 'u', 's', ' ', ' ', ' '

// Do not change this here, it is just for reference
#define README_CONTENTS \
  "...nuke the entire site from orbit. It's the only way to be sure."

// Do not change this here, it is just for reference
#define AUTORUN_CONTENTS \
  "[autorun]\r\nopen=calc.exe\r\nicon=icon.ico\r\n"

#include <stdint.h>

// Backing store for the emulated FAT12 disk. Only the sectors that carry
// content are materialised; the rest of the announced capacity reads as zero.
#ifndef DISK_BLOCK_SIZE
#define DISK_BLOCK_SIZE 0x200
#endif
#ifndef DISK_BLOCK_NUM
#define DISK_BLOCK_NUM 0x150
#endif
#define MSD_BACKING_BLOCKS 103

extern uint8_t msc_disk[MSD_BACKING_BLOCKS][DISK_BLOCK_SIZE];

#endif /* RAMDISK_H_ */

