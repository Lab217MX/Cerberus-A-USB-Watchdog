/**
 * @file    USBSnifferPIO_RP2040.h
 * @brief   Top-level passive USB sniffer for RP2040.
 * @license MIT
 *
 * @details
 *   Integrates three hardware/software subsystems into a single,
 *   easy-to-use class:
 *
 *   | Layer       | Role                                                   |
 *   |-------------|--------------------------------------------------------|
 *   | **PIO**     | Deterministic line sampling at 8× oversampling         |
 *   | **DMA**     | Zero-copy ping-pong transfer from PIO FIFO to RAM      |
 *   | **Decoder** | NRZI / unstuffing / framing / CRC → USBPacket          |
 *
 * @section arch Architecture
 *
 *   @verbatim
 *    D+ -+  +----------+  DMA Chan 0  +----------------+
 *    D- -+--+  PIO SM   +------------>+  Double Buffer  +--> USBPacketDecoder
 *            +----------+  ping-pong  +----------------+         |
 *                                                         callback(USBPacket)
 *   @endverbatim
 *
 * @section usage Quick Start
 *
 *   @code
 *     #include <USBSnifferPIO_RP2040.h>
 *
 *     USBSnifferPIO sniffer;
 *
 *     void onPacket(const USBPacket& pkt) { ... }
 *
 *     void setup()  { Serial.begin(115200); }
 *     void setup1() { sniffer.begin(2); sniffer.onPacket(onPacket); }
 *     void loop()   { }
 *     void loop1()  { sniffer.task(); }
 *   @endcode
 *
 * @section hw Hardware
 *
 *   @verbatim
 *     USB Cable             Pico
 *     ────────────          ──────────
 *     D+  --[100R]----------> GPx       (pin_dp)
 *     D-  --[100R]----------> GPx+1     (pin_dp + 1)
 *     GND ------------------> GND
 *     VBUS                  (do not connect)
 *   @endverbatim
 *
 * @warning Series resistors (100 Ω) are mandatory to avoid
 *          loading the USB bus differential impedance.
 *
 * @author Ângelo Moisés Alves
 */

#ifndef USB_SNIFFER_PIO_RP2040_H
#define USB_SNIFFER_PIO_RP2040_H

#include <Arduino.h>

/*
 * When the Arduino-Pico core is configured with the "Adafruit TinyUSB"
 * USB stack, Serial becomes an Adafruit_USBD_CDC object whose symbols
 * live inside the TinyUSB library.  The Arduino build system only
 * compiles and links libraries whose headers are #included somewhere
 * in the translation unit.  Without this include the linker fails with
 *   undefined reference to `Adafruit_USBD_CDC::begin(unsigned long)'
 *   undefined reference to `Serial'
 *
 * The guard ensures zero impact when TinyUSB is not selected.
 */
#ifdef USE_TINYUSB
#include <Adafruit_TinyUSB.h>
#endif

#include "hardware/pio.h"
#include "hardware/dma.h"
#include "USBProtocol.h"
#include "USBPacketDecoder.h"

/* ═══════════════════════════════════════════════════════════════════════════
 *  DMA CONFIGURATION
 * ═══════════════════════════════════════════════════════════════════════════ */

/**
 * @brief Size of each DMA buffer in 32-bit words (override before #include if needed).
 *
 * 2048 words = 8 KB = 32 768 clock-recovered USB bits (1x PIO DPLL).
 *   - Full-Speed (12 Mbps): ~2.73 ms per buffer
 *   - Low-Speed  (1.5 Mbps): ~21.85 ms per buffer
 * Larger values lower the IRQ rate at the cost of RAM.
 *
 * @warning Every translation unit that includes this header MUST see the same
 *          SNIFFER_DMA_BUF_WORDS and SNIFFER_DMA_BUF_COUNT. The class layout
 *          (the inline ring array) depends on them: a TU compiled with another
 *          value silently corrupts memory. sniffer_abi_buf_words() exports the
 *          value the .cpp was built with so a mismatch can be detected.
 */
#ifndef SNIFFER_DMA_BUF_WORDS
#define SNIFFER_DMA_BUF_WORDS  2048
#endif

/** @brief Number of DMA ring buffers (power of two; 4 required for dual-core). */
#ifndef SNIFFER_DMA_BUF_COUNT
#define SNIFFER_DMA_BUF_COUNT  4
#endif
#define SNIFFER_DMA_BUF_MASK   (SNIFFER_DMA_BUF_COUNT - 1)

static_assert((SNIFFER_DMA_BUF_WORDS & (SNIFFER_DMA_BUF_WORDS - 1)) == 0,
              "SNIFFER_DMA_BUF_WORDS must be a power of two");
static_assert(SNIFFER_DMA_BUF_WORDS >= 64 && SNIFFER_DMA_BUF_WORDS <= 16384,
              "SNIFFER_DMA_BUF_WORDS out of the supported range (64..16384)");
static_assert((SNIFFER_DMA_BUF_COUNT & (SNIFFER_DMA_BUF_COUNT - 1)) == 0
              && SNIFFER_DMA_BUF_COUNT >= 2 && SNIFFER_DMA_BUF_COUNT <= 16,
              "SNIFFER_DMA_BUF_COUNT must be a power of two in 2..16");

/**
 * @brief Return the SNIFFER_DMA_BUF_WORDS value this translation unit of the
 *        library was compiled with (ABI sanity check).
 */
uint32_t sniffer_abi_buf_words();

/**
 * @brief Words read from the end of the previous buffer and from the start of the next one
 *        to resolve packets that cross a buffer boundary in dual-core mode.
 */
#ifndef SNIFFER_DUALCORE_TAIL_WORDS
#define SNIFFER_DUALCORE_TAIL_WORDS  48
#endif
static_assert(SNIFFER_DUALCORE_TAIL_WORDS * 16 >= USB_MAX_PACKET_BITS + 16,
              "SNIFFER_DUALCORE_TAIL_WORDS must cover the longest packet");
static_assert(SNIFFER_DUALCORE_TAIL_WORDS < SNIFFER_DMA_BUF_WORDS,
              "SNIFFER_DUALCORE_TAIL_WORDS must be smaller than SNIFFER_DMA_BUF_WORDS");

/**
 * @brief DMA IRQ line used for ping-pong reload (0 = DMA_IRQ_0, 1 = DMA_IRQ_1).
 *
 * Defaults to DMA_IRQ_1 with a shared handler so it coexists with libraries
 * using DMA_IRQ_0 or shared DMA_IRQ_1. Override to 0 if another library claims
 * DMA_IRQ_1 exclusively.
 */
#ifndef SNIFFER_DMA_IRQ_INDEX
#define SNIFFER_DMA_IRQ_INDEX  1
#endif
#if (SNIFFER_DMA_IRQ_INDEX != 0) && (SNIFFER_DMA_IRQ_INDEX != 1)
#error "SNIFFER_DMA_IRQ_INDEX must be 0 (DMA_IRQ_0) or 1 (DMA_IRQ_1)"
#endif

/**
 * @brief Aggregated runtime statistics and active configuration snapshot.
 */
struct USBSnifferStats {
    uint32_t packets_decoded;  ///< Combined packets decoded (Core 1 + Core 0)
    uint32_t crc_errors;       ///< Combined CRC5/CRC16 errors
    uint32_t sync_errors;      ///< Combined SYNC errors
    uint32_t stuffing_errors;  ///< Combined bit-stuffing errors
    uint32_t overflow_errors;  ///< Combined packet overflow errors
    uint32_t truncated_errors; ///< Combined EOP-before-byte-complete errors
    uint32_t fifo_overruns;    ///< PIO RX FIFO stall or DMA ring overrun events
    uint32_t sys_clock_hz;     ///< Detected RP2040 clk_sys frequency (Hz)
    float    pio_clock_div;    ///< Active PIO clock divider
    uint16_t dma_buf_words;    ///< Configured words per DMA buffer
    uint8_t  dma_buf_count;    ///< Configured DMA ring buffer count
    bool     dual_core;        ///< Whether dual-core striped decoding is active
    bool     running;          ///< Whether capture is active
};

/* ═══════════════════════════════════════════════════════════════════════════
 *  CLASS USBSnifferPIO
 * ═══════════════════════════════════════════════════════════════════════════ */

/**
 * @class USBSnifferPIO
 * @brief High-level passive USB packet capture engine.
 *
 * Manages PIO, DMA, and the software decoder.  Call @ref begin()
 * once, then @ref task() in a tight loop.  Decoded packets are
 * delivered through a user-registered callback.
 *
 * @par Resources
 *   - 1 PIO state machine and 22 instruction slots
 *   - 2 DMA channels (chained ping-pong, see setupDMA())
 *   - 32 KB DMA ring with the default 2048-word buffers (4 slots), plus
 *     the two decoders
 */
class USBSnifferPIO {
public:

    /* ── Construction / destruction ───────────────────────────── */

    USBSnifferPIO();
    ~USBSnifferPIO();

    /* ── Initialization ───────────────────────────────────────── */

    /**
     * @brief Start capturing USB traffic.
     *
     * Allocates PIO, DMA, and decoder resources.
     * Capture begins immediately upon successful return.
     *
     * @param[in] pin_dp       GPIO number of D+ (D- must be pin_dp + 1).
     * @param[in] speed        Bus speed to capture.
     * @param[in] pio_instance PIO block index (0 = pio0, 1 = pio1).
     * @return @c true on success, @c false if resources unavailable.
     */
    bool begin(
        uint     pin_dp,
        USBSpeed speed        = USBSpeed::LOW_SPEED,
        uint     pio_instance = 1
    );

    /**
     * @brief Stop capture and release all hardware resources.
     *
     * Safe to call even if @ref begin() was never called or already
     * returned @c false.
     */
    void end();

    /* ── Processing loop ──────────────────────────────────────── */

    /**
     * @brief Process pending DMA buffers.
     *
     * Feeds every DMA buffer that is complete into the decoder: all of
     * them in single-core mode, the even ones in dual-core mode (the odd
     * ones go to taskCore0()). The DMA interrupt, not this function,
     * re-arms the channels.
     *
     * The first buffers after begin() are discarded and the decoder is
     * reset, so that a packet cut at startup does not count as an error
     * (setWarmupBuffers()).
     *
     * @b Must be called often: a buffer holds ~2.73 ms of Full-Speed or
     * ~21.85 ms of Low-Speed traffic with the default 2048 words, and the
     * ring has four. fifo_overruns counts every buffer refilled before it
     * was decoded.
     *
     * @note Callbacks registered via @ref onPacket() fire
     *       @b inside this function.
     */
    void task();

    /**
     * @brief Process odd-numbered DMA buffers on Core 0 (dual-core mode).
     *
     * Enable via @ref enableDualCore(true), then call @ref task() on Core 1
     * and @ref taskCore0() on Core 0 for 2x parallel Full-Speed decoding.
     */
    void taskCore0();

    /**
     * @brief Enable or disable dual-core striped parallel decoding.
     *
     * When enabled, Core 1 decodes even buffers (0, 2) and Core 0 decodes
     * odd buffers (1, 3). A packet is decoded by the core of the buffer where
     * its SYNC starts; each core also reads the end of the previous buffer and
     * the start of the next one to handle packets that cross a boundary.
     */
    void enableDualCore(bool enable = true);
    bool isDualCore() const { return _dual_core; }

    /* ── Callback ─────────────────────────────────────────────── */

    void onPacket(USBPacketCallback callback);

    /**
     * @brief Optional dedicated callback for Core 0 in dual-core mode
     *        (avoids cross-core contention; defaults to onPacket() callback).
     */
    void onPacketCore0(USBPacketCallback callback);

    /* ── Accessors ────────────────────────────────────────────── */

    USBPacketDecoder&       decoder()            { return _decoder; }
    const USBPacketDecoder& decoder() const      { return _decoder; }
    USBPacketDecoder&       decoderCore0()       { return _decoder_c0; }
    const USBPacketDecoder& decoderCore0() const { return _decoder_c0; }

    /**
     * @brief Return combined statistics (Core 1 + Core 0) and active config.
     */
    USBSnifferStats stats() const;

    /**
     * @brief Reset the statistics counters on both Core 1 and Core 0.
     *
     * Only counters are cleared; the decoder state machines keep running, so a
     * packet in flight is not corrupted. Pending ring-overrun events are left
     * untouched and will still be folded into fifo_overruns.
     */
    void resetStats();

    /**
     * @brief Configure how many initial DMA buffers are discarded on begin() (default: 2).
     */
    void setWarmupBuffers(uint8_t count) { _warmup_config = count; }

    /**
     * @brief Check whether capture is active.
     * @return @c true if @ref begin() succeeded and @ref end()
     *         has not been called.
     */
    bool isRunning() const { return _running; }

    /* ── Diagnostics (field troubleshooting) ──────────────────── */

    /** @brief State machine index owned by this instance (0..3). */
    uint smIndex() const { return _sm; }

    /** @brief PIO block index (0 = pio0, 1 = pio1), or 0xFF before begin(). */
    uint pioIndex() const {
        if (_pio == nullptr) return 0xFFu;
        return (_pio == pio0) ? 0u : 1u;
    }

    /** @brief DMA buffers completed since begin() (monotonic). */
    uint32_t completedBuffers() const { return _dma_wr; }

    /** @brief Next even buffer Core 1 (task()) will decode. */
    uint32_t nextDecodeIndex() const { return _dma_rd; }

    /** @brief Next odd buffer Core 0 (taskCore0()) will decode. */
    uint32_t nextDecodeIndexCore0() const { return _dma_rd_c0; }

    /**
     * @brief Copy the first words of the most recently completed DMA buffer.
     *
     * Raw words as the PIO wrote them (before any polarity correction).
     * Returns the number of words copied, or 0 if capture is not running.
     */
    uint16_t debugReadLastBuffer(uint32_t* out, uint16_t max_words) const;

private:

    /* ── State ────────────────────────────────────────────────── */
    bool             _running;
    USBSpeed         _speed;

    /* ── PIO ──────────────────────────────────────────────────── */
    PIO              _pio;
    uint             _sm;
    uint             _pio_offset;

    /* ── DMA ──────────────────────────────────────────────────── */

    /**
     * @brief DMA channel handles: two channels chained (ch0 -> ch1 -> ch0)
     *        over the four ring slots; the IRQ reloads each before it restarts.
     */
    int              _dma_chan[2];

    /** @brief Index of the buffer currently being filled by DMA (0..COUNT-1). */
    volatile uint32_t _dma_wr;

    /** @brief Index of the next completed buffer for Core 1 task() to decode. */
    volatile uint32_t _dma_rd;

    /** @brief Index of the next completed odd buffer for Core 0 taskCore0(). */
    volatile uint32_t _dma_rd_c0;

    /** @brief Next slot toggle for ch0 (0/2) and ch1 (1/3). */
    volatile uint8_t  _ch0_next_slot;
    volatile uint8_t  _ch1_next_slot;

    /** @brief Completion time (us) of each slot, written by the DMA IRQ. */
    volatile uint32_t _dma_buf_ts[SNIFFER_DMA_BUF_COUNT];

    /** @brief Dual-core parallel decode flag. */
    volatile bool     _dual_core;

    /** @brief Ring-buffer overwrites seen by Core 1 (single or dual mode). */
    volatile uint32_t _ring_overruns;

    /** @brief Ring-buffer overwrites seen by Core 0 (dual mode). */
    volatile uint32_t _ring_overruns_c0;

    /**
     * @brief Capture ring buffers filled by 2-channel hardware ping-pong DMA.
     */
    uint32_t         _dma_buf[SNIFFER_DMA_BUF_COUNT][SNIFFER_DMA_BUF_WORDS]
                         __attribute__((aligned(4)));

    /** @brief Active singleton pointer for DMA_IRQ_1 handler. */
    static USBSnifferPIO* _irq_instance;

    /** @brief SRAM-resident DMA_IRQ_1 handler for zero-gap 4-slot rotation. */
    static void dmaIrqHandler();

    uint8_t          _warmup_remaining;
    uint8_t          _warmup_remaining_c0;
    uint8_t          _warmup_config;

    /* ── Decoders (Core 1 + optional Core 0) ──────────────────── */
    USBPacketDecoder _decoder;
    USBPacketDecoder _decoder_c0;
    bool             _has_c0_cb;

    /* ── Internal helpers ─────────────────────────────────────── */

    /**
     * @brief Configure the two chained DMA channels for the 4-slot ring.
     *
     * ch1 is configured but not started; ch0 starts writing slot 0, and each
     * channel chains to the other (channel_config_set_chain_to()) so the next
     * one starts the moment the current one completes. Before it is restarted,
     * the completion IRQ reloads its write_addr (next slot) and transfer_count.
     * The rotation is slot 0 -> 1 -> 2 -> 3 -> 0 with no gap.
     *
     * @return @c true on success.
     */
    bool setupDMA();

    /**
     * @brief Per-consumer stall/warmup handling shared by task() and taskCore0().
     *
     * Accounts a PIO RX FIFO stall, discards warmup buffers (resetting the
     * decoder's state machine when the last one is dropped) and folds any
     * pending ring-overrun count into the decoder's fifo_overruns.
     *
     * @param[in,out] dec      Decoder that owns these counters.
     * @param[in,out] warmup   Warmup buffers still to drop for this core.
     * @param[in,out] ring_ovr This core's pending ring-overrun count.
     * @return @c true if the current buffer must be skipped (warmup).
     */
    bool serviceStallAndWarmup(USBPacketDecoder& dec, uint8_t& warmup,
                               volatile uint32_t& ring_ovr);

    /**
     * @brief Abort and release DMA channels.
     */
    void teardownDMA();

    /**
     * @brief Compute the PIO clock divider for the active speed.
     *
     * @return Floating-point divider for sm_config_set_clkdiv().
     */
    float calcClockDiv() const;
};

#endif /* USB_SNIFFER_PIO_RP2040_H */
