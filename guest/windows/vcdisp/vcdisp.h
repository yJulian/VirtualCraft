/*
 * vcdisp – VirtualCraft display-only driver (WDDM 1.2 KMDOD) for the VMware
 * SVGA II adapter (PCI 15AD:0405) of the native VirtualCraft VMM.
 *
 * One video present source and one target. The desktop is copied into the
 * framebuffer at the start of the video memory (the host tracks writes to
 * it); modes are set through the SVGA registers. The guest agent adds a
 * custom mode with a private escape and then switches to it.
 */

#pragma once

#include <ntddk.h>
#include <dispmprt.h>

#define VC_POOL_TAG 'psDV'

/* SVGA II registers (svga_reg.h, MIT, VMware) */
#define SVGA_INDEX_PORT 0x0
#define SVGA_VALUE_PORT 0x1
#define SVGA_ID_2 0x90000002u

#define SVGA_REG_ID 0
#define SVGA_REG_ENABLE 1
#define SVGA_REG_WIDTH 2
#define SVGA_REG_HEIGHT 3
#define SVGA_REG_MAX_WIDTH 4
#define SVGA_REG_MAX_HEIGHT 5
#define SVGA_REG_BITS_PER_PIXEL 7
#define SVGA_REG_BYTES_PER_LINE 12
#define SVGA_REG_FB_START 13
#define SVGA_REG_FB_OFFSET 14
#define SVGA_REG_VRAM_SIZE 15
#define SVGA_REG_CAPABILITIES 17
#define SVGA_REG_MEM_START 18
#define SVGA_REG_MEM_SIZE 19
#define SVGA_REG_CONFIG_DONE 20
#define SVGA_REG_GUEST_ID 23
#define SVGA_REG_MEM_REGS 30

#define SVGA_FIFO_MIN 0
#define SVGA_FIFO_MAX 1
#define SVGA_FIFO_NEXT_CMD 2
#define SVGA_FIFO_STOP 3

/* Private escape shared with the guest agent (vc-agent). */
#define VC_ESCAPE_MAGIC 0x56434450u /* 'VCDP' */
#define VC_ESCAPE_SET_CUSTOM_MODE 1

typedef struct _VC_ESCAPE {
    ULONG Magic;
    ULONG Command;
    ULONG Width;
    ULONG Height;
} VC_ESCAPE;

#define VC_MAX_MODES 24

typedef struct _VC_MODE {
    ULONG Width;
    ULONG Height;
} VC_MODE;

typedef struct _VC_DEVICE {
    PDEVICE_OBJECT Pdo;
    DXGKRNL_INTERFACE Dxgk;
    DXGK_START_INFO StartInfo;
    DXGK_DISPLAY_INFORMATION PostDisplay;
    BOOLEAN Started;

    /* SVGA resources */
    ULONG_PTR IoBase;
    PHYSICAL_ADDRESS FbPhys;
    ULONG FbLength;
    PUCHAR Fb;
    PHYSICAL_ADDRESS FifoPhys;
    ULONG FifoLength;
    volatile ULONG *Fifo;
    ULONG MaxWidth;
    ULONG MaxHeight;

    /* Current mode */
    ULONG Width;
    ULONG Height;
    ULONG Pitch;
    BOOLEAN SourceVisible;

    /* Mode list; the custom mode (if any) is the preferred one. */
    VC_MODE Modes[VC_MAX_MODES];
    ULONG ModeCount;
    VC_MODE Custom;
} VC_DEVICE;
