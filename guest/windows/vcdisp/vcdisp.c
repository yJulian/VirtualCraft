/*
 * vcdisp – VirtualCraft display-only driver for the VMware SVGA II adapter.
 * See vcdisp.h.
 */

#include "vcdisp.h"
#include <ntstrsafe.h>
#include <stdarg.h>

DRIVER_INITIALIZE DriverEntry;

/* Debug output to the VMM's debug console port (shown with VC_BIOS_LOG). */
static VOID VcLog(_Printf_format_string_ PCSTR fmt, ...)
{
    CHAR buf[256];
    va_list args;
    PCSTR p;
    va_start(args, fmt);
    RtlStringCbVPrintfA(buf, sizeof(buf), fmt, args);
    va_end(args);
    for (p = "[vcdisp] "; *p; p++) {
        WRITE_PORT_UCHAR((PUCHAR)0x402, (UCHAR)*p);
    }
    for (p = buf; *p; p++) {
        WRITE_PORT_UCHAR((PUCHAR)0x402, (UCHAR)*p);
    }
    WRITE_PORT_UCHAR((PUCHAR)0x402, '\n');
}

/* Standard modes offered besides the firmware's and the custom one. */
static const VC_MODE StandardModes[] = {
    {800, 600},   {1024, 768},  {1152, 864},  {1280, 720},  {1280, 800},
    {1280, 1024}, {1366, 768},  {1440, 900},  {1600, 900},  {1600, 1200},
    {1680, 1050}, {1920, 1080}, {1920, 1200}, {2560, 1440}, {2560, 1600},
};

/* ------------------------------------------------------------------ */
/* SVGA registers                                                      */
/* ------------------------------------------------------------------ */

static ULONG SvgaRead(VC_DEVICE *dev, ULONG index)
{
    WRITE_PORT_ULONG((PULONG)(dev->IoBase + SVGA_INDEX_PORT), index);
    return READ_PORT_ULONG((PULONG)(dev->IoBase + SVGA_VALUE_PORT));
}

static VOID SvgaWrite(VC_DEVICE *dev, ULONG index, ULONG value)
{
    WRITE_PORT_ULONG((PULONG)(dev->IoBase + SVGA_INDEX_PORT), index);
    WRITE_PORT_ULONG((PULONG)(dev->IoBase + SVGA_VALUE_PORT), value);
}

static BOOLEAN ModeFits(VC_DEVICE *dev, ULONG width, ULONG height)
{
    return width >= 640 && height >= 480 && width <= dev->MaxWidth && height <= dev->MaxHeight &&
           (ULONGLONG)width * height * 4 <= dev->FbLength;
}

static VOID SvgaSetMode(VC_DEVICE *dev, ULONG width, ULONG height)
{
    SvgaWrite(dev, SVGA_REG_WIDTH, width);
    SvgaWrite(dev, SVGA_REG_HEIGHT, height);
    SvgaWrite(dev, SVGA_REG_BITS_PER_PIXEL, 32);
    SvgaWrite(dev, SVGA_REG_ENABLE, 1);
    dev->Width = width;
    dev->Height = height;
    dev->Pitch = SvgaRead(dev, SVGA_REG_BYTES_PER_LINE);
    if (dev->Pitch < width * 4) {
        dev->Pitch = width * 4;
    }
    RtlZeroMemory(dev->Fb, (SIZE_T)dev->Pitch * height);
}

/* ------------------------------------------------------------------ */
/* Mode list                                                           */
/* ------------------------------------------------------------------ */

static VOID AddMode(VC_DEVICE *dev, ULONG width, ULONG height)
{
    ULONG i;
    if (!ModeFits(dev, width, height) || dev->ModeCount >= VC_MAX_MODES) {
        return;
    }
    for (i = 0; i < dev->ModeCount; i++) {
        if (dev->Modes[i].Width == width && dev->Modes[i].Height == height) {
            return;
        }
    }
    dev->Modes[dev->ModeCount].Width = width;
    dev->Modes[dev->ModeCount].Height = height;
    dev->ModeCount++;
}

static VOID BuildModeList(VC_DEVICE *dev)
{
    ULONG i;
    dev->ModeCount = 0;
    /* The preferred mode first: the custom one, else the firmware's. */
    AddMode(dev, dev->Custom.Width, dev->Custom.Height);
    AddMode(dev, dev->PostDisplay.Width, dev->PostDisplay.Height);
    for (i = 0; i < ARRAYSIZE(StandardModes); i++) {
        AddMode(dev, StandardModes[i].Width, StandardModes[i].Height);
    }
    AddMode(dev, dev->Width, dev->Height);
}

static BOOLEAN HasMode(VC_DEVICE *dev, ULONG width, ULONG height)
{
    ULONG i;
    for (i = 0; i < dev->ModeCount; i++) {
        if (dev->Modes[i].Width == width && dev->Modes[i].Height == height) {
            return TRUE;
        }
    }
    return FALSE;
}

/* ------------------------------------------------------------------ */
/* Device lifetime                                                     */
/* ------------------------------------------------------------------ */

static NTSTATUS APIENTRY VcAddDevice(_In_ const PDEVICE_OBJECT PhysicalDeviceObject, _Outptr_ PVOID *MiniportDeviceContext)
{
    VC_DEVICE *dev = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(VC_DEVICE), VC_POOL_TAG);
    if (dev == NULL) {
        return STATUS_NO_MEMORY;
    }
    dev->Pdo = PhysicalDeviceObject;
    *MiniportDeviceContext = dev;
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcRemoveDevice(_In_ const PVOID MiniportDeviceContext)
{
    ExFreePoolWithTag(MiniportDeviceContext, VC_POOL_TAG);
    return STATUS_SUCCESS;
}

/* Finds the I/O port and the video memory among the device's resources. */
static NTSTATUS FindResources(VC_DEVICE *dev)
{
    DXGK_DEVICE_INFO info;
    PCM_RESOURCE_LIST list;
    PCM_PARTIAL_RESOURCE_DESCRIPTOR d;
    ULONG i, fbStart;
    NTSTATUS status;

    status = dev->Dxgk.DxgkCbGetDeviceInformation(dev->Dxgk.DeviceHandle, &info);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    list = info.TranslatedResourceList;
    if (list == NULL || list->Count == 0) {
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    for (i = 0; i < list->List[0].PartialResourceList.Count; i++) {
        d = &list->List[0].PartialResourceList.PartialDescriptors[i];
        if (d->Type == CmResourceTypePort && dev->IoBase == 0) {
            dev->IoBase = (ULONG_PTR)d->u.Port.Start.QuadPart;
        }
    }
    if (dev->IoBase == 0) {
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    SvgaWrite(dev, SVGA_REG_ID, SVGA_ID_2);
    if (SvgaRead(dev, SVGA_REG_ID) != SVGA_ID_2) {
        return STATUS_NOT_SUPPORTED;
    }
    /* The video memory is the memory range at FB_START. */
    fbStart = SvgaRead(dev, SVGA_REG_FB_START);
    for (i = 0; i < list->List[0].PartialResourceList.Count; i++) {
        d = &list->List[0].PartialResourceList.PartialDescriptors[i];
        if (d->Type == CmResourceTypeMemory && d->u.Memory.Start.LowPart == fbStart) {
            dev->FbPhys = d->u.Memory.Start;
            dev->FbLength = min(d->u.Memory.Length, SvgaRead(dev, SVGA_REG_VRAM_SIZE));
        }
    }
    if (dev->FbLength == 0) {
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcStartDevice(_In_ const PVOID MiniportDeviceContext, _In_ PDXGK_START_INFO DxgkStartInfo,
                                       _In_ PDXGKRNL_INTERFACE DxgkInterface, _Out_ PULONG NumberOfVideoPresentSources,
                                       _Out_ PULONG NumberOfChildren)
{
    VC_DEVICE *dev = MiniportDeviceContext;
    NTSTATUS status;
    PVOID fb;

    dev->StartInfo = *DxgkStartInfo;
    dev->Dxgk = *DxgkInterface;

    status = FindResources(dev);
    VcLog("start: resources %08x io=%llx fb=%llx len=%x", status, (ULONGLONG)dev->IoBase, dev->FbPhys.QuadPart, dev->FbLength);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = dev->Dxgk.DxgkCbMapMemory(dev->Dxgk.DeviceHandle, dev->FbPhys, dev->FbLength, FALSE, FALSE,
                                       MmWriteCombined, &fb);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    dev->Fb = fb;
    dev->MaxWidth = SvgaRead(dev, SVGA_REG_MAX_WIDTH);
    dev->MaxHeight = SvgaRead(dev, SVGA_REG_MAX_HEIGHT);

    /* The firmware's mode stays on screen until the first commit. */
    status = dev->Dxgk.DxgkCbAcquirePostDisplayOwnership(dev->Dxgk.DeviceHandle, &dev->PostDisplay);
    if (!NT_SUCCESS(status) || dev->PostDisplay.Width == 0) {
        RtlZeroMemory(&dev->PostDisplay, sizeof(dev->PostDisplay));
        dev->PostDisplay.Width = 1024;
        dev->PostDisplay.Height = 768;
    }
    VcLog("start: post display %08x %ux%u pitch %u fmt %u", status, dev->PostDisplay.Width, dev->PostDisplay.Height,
          dev->PostDisplay.Pitch, dev->PostDisplay.ColorFormat);
    SvgaWrite(dev, SVGA_REG_GUEST_ID, 0x5000 /* Windows, generic */);
    SvgaSetMode(dev, dev->PostDisplay.Width, dev->PostDisplay.Height);
    BuildModeList(dev);
    dev->SourceVisible = TRUE;
    dev->Started = TRUE;

    VcLog("start: mode %ux%u pitch %u, %u modes", dev->Width, dev->Height, dev->Pitch, dev->ModeCount);
    *NumberOfVideoPresentSources = 1;
    *NumberOfChildren = 1;
    return STATUS_SUCCESS;
}

/* Unmaps the video memory; `keepMode`: the SVGA picture stays for the next driver. */
static VOID StopSvga(VC_DEVICE *dev, BOOLEAN keepMode)
{
    if (!keepMode && dev->IoBase != 0) {
        /* Back to the firmware framebuffer (shown by the VMM until SVGA mode). */
        SvgaWrite(dev, SVGA_REG_ENABLE, 0);
    }
    if (dev->Fb != NULL) {
        dev->Dxgk.DxgkCbUnmapMemory(dev->Dxgk.DeviceHandle, dev->Fb);
        dev->Fb = NULL;
    }
    dev->Started = FALSE;
}

static NTSTATUS APIENTRY VcStopDevice(_In_ const PVOID MiniportDeviceContext)
{
    VcLog("stop device");
    StopSvga(MiniportDeviceContext, FALSE);
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcStopDeviceAndReleasePostDisplayOwnership(_In_ PVOID MiniportDeviceContext,
                                                                    _In_ D3DDDI_VIDEO_PRESENT_TARGET_ID TargetId,
                                                                    _Out_ PDXGK_DISPLAY_INFORMATION DisplayInfo)
{
    VC_DEVICE *dev = MiniportDeviceContext;
    UNREFERENCED_PARAMETER(TargetId);
    /* Hand the current mode to the next driver (e.g. Basic Display). */
    RtlZeroMemory(DisplayInfo, sizeof(*DisplayInfo));
    DisplayInfo->Width = dev->Width;
    DisplayInfo->Height = dev->Height;
    DisplayInfo->Pitch = dev->Pitch;
    DisplayInfo->ColorFormat = D3DDDIFMT_A8R8G8B8;
    DisplayInfo->PhysicAddress = dev->FbPhys;
    DisplayInfo->TargetId = 0;
    DisplayInfo->AcpiId = 0;
    VcLog("stop and release post display ownership");
    StopSvga(dev, TRUE);
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcDispatchIoRequest(_In_ const PVOID MiniportDeviceContext, _In_ ULONG VidPnSourceId,
                                             _In_ PVIDEO_REQUEST_PACKET VideoRequestPacket)
{
    UNREFERENCED_PARAMETER(MiniportDeviceContext);
    UNREFERENCED_PARAMETER(VidPnSourceId);
    UNREFERENCED_PARAMETER(VideoRequestPacket);
    return STATUS_NOT_IMPLEMENTED;
}

static BOOLEAN APIENTRY VcInterruptRoutine(_In_ const PVOID MiniportDeviceContext, _In_ ULONG MessageNumber)
{
    UNREFERENCED_PARAMETER(MiniportDeviceContext);
    UNREFERENCED_PARAMETER(MessageNumber);
    /* The driver leaves SVGA_REG_IRQMASK at 0: the device never interrupts. */
    return FALSE;
}

static VOID APIENTRY VcDpcRoutine(_In_ const PVOID MiniportDeviceContext)
{
    VC_DEVICE *dev = MiniportDeviceContext;
    dev->Dxgk.DxgkCbNotifyDpc(dev->Dxgk.DeviceHandle);
}

static NTSTATUS APIENTRY VcSetPowerState(_In_ const PVOID MiniportDeviceContext, _In_ ULONG DeviceUid,
                                         _In_ DEVICE_POWER_STATE DevicePowerState, _In_ POWER_ACTION ActionType)
{
    UNREFERENCED_PARAMETER(MiniportDeviceContext);
    UNREFERENCED_PARAMETER(DeviceUid);
    UNREFERENCED_PARAMETER(DevicePowerState);
    UNREFERENCED_PARAMETER(ActionType);
    return STATUS_SUCCESS;
}

static VOID APIENTRY VcResetDevice(_In_ const PVOID MiniportDeviceContext)
{
    UNREFERENCED_PARAMETER(MiniportDeviceContext);
}

static VOID APIENTRY VcUnload(VOID)
{
}

/* ------------------------------------------------------------------ */
/* Children (one virtual monitor)                                      */
/* ------------------------------------------------------------------ */

static NTSTATUS APIENTRY VcQueryChildRelations(_In_ const PVOID MiniportDeviceContext,
                                               _Inout_updates_bytes_(ChildRelationsSize) PDXGK_CHILD_DESCRIPTOR ChildRelations,
                                               _In_ ULONG ChildRelationsSize)
{
    UNREFERENCED_PARAMETER(MiniportDeviceContext);
    if (ChildRelationsSize < sizeof(DXGK_CHILD_DESCRIPTOR)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    ChildRelations[0].ChildDeviceType = TypeVideoOutput;
    ChildRelations[0].ChildCapabilities.HpdAwareness = HpdAwarenessInterruptible;
    ChildRelations[0].ChildCapabilities.Type.VideoOutput.InterfaceTechnology = D3DKMDT_VOT_OTHER;
    ChildRelations[0].ChildCapabilities.Type.VideoOutput.MonitorOrientationAwareness = D3DKMDT_MOA_NONE;
    ChildRelations[0].ChildCapabilities.Type.VideoOutput.SupportsSdtvModes = FALSE;
    ChildRelations[0].AcpiUid = 0;
    ChildRelations[0].ChildUid = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcQueryChildStatus(_In_ const PVOID MiniportDeviceContext, _Inout_ PDXGK_CHILD_STATUS ChildStatus,
                                            _In_ BOOLEAN NonDestructiveOnly)
{
    UNREFERENCED_PARAMETER(MiniportDeviceContext);
    UNREFERENCED_PARAMETER(NonDestructiveOnly);
    switch (ChildStatus->Type) {
    case StatusConnection:
        ChildStatus->HotPlug.Connected = TRUE;
        return STATUS_SUCCESS;
    case StatusRotation:
        ChildStatus->Rotation.Angle = 0;
        return STATUS_SUCCESS;
    default:
        return STATUS_NOT_SUPPORTED;
    }
}

static NTSTATUS APIENTRY VcQueryDeviceDescriptor(_In_ const PVOID MiniportDeviceContext, _In_ ULONG ChildUid,
                                                 _Inout_ PDXGK_DEVICE_DESCRIPTOR DeviceDescriptor)
{
    UNREFERENCED_PARAMETER(MiniportDeviceContext);
    UNREFERENCED_PARAMETER(ChildUid);
    UNREFERENCED_PARAMETER(DeviceDescriptor);
    /* No EDID: the modes come from RecommendMonitorModes. */
    return STATUS_MONITOR_NO_MORE_DESCRIPTOR_DATA;
}

/* ------------------------------------------------------------------ */
/* Adapter information and escapes                                     */
/* ------------------------------------------------------------------ */

static NTSTATUS APIENTRY VcQueryAdapterInfo(_In_ const HANDLE hAdapter, _In_ const DXGKARG_QUERYADAPTERINFO *QueryAdapterInfo)
{
    UNREFERENCED_PARAMETER(hAdapter);
    switch (QueryAdapterInfo->Type) {
    case DXGKQAITYPE_DRIVERCAPS: {
        DXGK_DRIVERCAPS *caps = QueryAdapterInfo->pOutputData;
        if (QueryAdapterInfo->OutputDataSize < sizeof(DXGK_DRIVERCAPS)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlZeroMemory(caps, sizeof(*caps));
        caps->WDDMVersion = DXGKDDI_WDDMv1_2;
        caps->HighestAcceptableAddress.QuadPart = -1;
        /* Required for display-only drivers (as in Microsoft's KMDOD sample). */
        caps->SupportNonVGA = TRUE;
        caps->SupportSmoothRotation = TRUE;
        /* No hardware cursor yet: Windows draws the pointer. */
        return STATUS_SUCCESS;
    }
    case DXGKQAITYPE_DISPLAY_DRIVERCAPS_EXTENSION:
        /* No extended display capabilities (HDR, virtual refresh rates, ...). */
        if (QueryAdapterInfo->OutputDataSize < sizeof(DXGK_DISPLAY_DRIVERCAPS_EXTENSION)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlZeroMemory(QueryAdapterInfo->pOutputData, sizeof(DXGK_DISPLAY_DRIVERCAPS_EXTENSION));
        return STATUS_SUCCESS;
    default:
        return STATUS_NOT_SUPPORTED;
    }
}

static NTSTATUS APIENTRY VcSetPointerPosition(_In_ const HANDLE hAdapter, _In_ const DXGKARG_SETPOINTERPOSITION *Args)
{
    UNREFERENCED_PARAMETER(hAdapter);
    UNREFERENCED_PARAMETER(Args);
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcSetPointerShape(_In_ const HANDLE hAdapter, _In_ const DXGKARG_SETPOINTERSHAPE *Args)
{
    UNREFERENCED_PARAMETER(hAdapter);
    UNREFERENCED_PARAMETER(Args);
    return STATUS_NOT_IMPLEMENTED;
}

/* Re-announces the monitor so that Windows queries its modes again. */
static VOID ReplugMonitor(VC_DEVICE *dev)
{
    DXGK_CHILD_STATUS status;
    RtlZeroMemory(&status, sizeof(status));
    status.Type = StatusConnection;
    status.ChildUid = 0;
    status.HotPlug.Connected = FALSE;
    dev->Dxgk.DxgkCbIndicateChildStatus(dev->Dxgk.DeviceHandle, &status);
    status.HotPlug.Connected = TRUE;
    dev->Dxgk.DxgkCbIndicateChildStatus(dev->Dxgk.DeviceHandle, &status);
}

static NTSTATUS APIENTRY VcEscape(_In_ const HANDLE hAdapter, _In_ const DXGKARG_ESCAPE *Escape)
{
    VC_DEVICE *dev = hAdapter;
    VC_ESCAPE *e = Escape->pPrivateDriverData;
    if (Escape->PrivateDriverDataSize < sizeof(VC_ESCAPE) || e->Magic != VC_ESCAPE_MAGIC) {
        return STATUS_INVALID_PARAMETER;
    }
    VcLog("escape %u: %ux%u", e->Command, e->Width, e->Height);
    switch (e->Command) {
    case VC_ESCAPE_SET_CUSTOM_MODE:
        if (!ModeFits(dev, e->Width, e->Height)) {
            return STATUS_INVALID_PARAMETER;
        }
        dev->Custom.Width = e->Width;
        dev->Custom.Height = e->Height;
        BuildModeList(dev);
        ReplugMonitor(dev);
        return STATUS_SUCCESS;
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

/* ------------------------------------------------------------------ */
/* VidPN                                                               */
/* ------------------------------------------------------------------ */

static NTSTATUS AddSourceModes(VC_DEVICE *dev, D3DKMDT_HVIDPNSOURCEMODESET set,
                               const DXGK_VIDPNSOURCEMODESET_INTERFACE *setIf)
{
    ULONG i;
    NTSTATUS status;
    for (i = 0; i < dev->ModeCount; i++) {
        D3DKMDT_VIDPN_SOURCE_MODE *mode;
        status = setIf->pfnCreateNewModeInfo(set, &mode);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        mode->Type = D3DKMDT_RMT_GRAPHICS;
        mode->Format.Graphics.PrimSurfSize.cx = dev->Modes[i].Width;
        mode->Format.Graphics.PrimSurfSize.cy = dev->Modes[i].Height;
        mode->Format.Graphics.VisibleRegionSize = mode->Format.Graphics.PrimSurfSize;
        mode->Format.Graphics.Stride = dev->Modes[i].Width * 4;
        mode->Format.Graphics.PixelFormat = D3DDDIFMT_A8R8G8B8;
        mode->Format.Graphics.ColorBasis = D3DKMDT_CB_SCRGB;
        mode->Format.Graphics.PixelValueAccessMode = D3DKMDT_PVAM_DIRECT;
        status = setIf->pfnAddMode(set, mode);
        if (!NT_SUCCESS(status)) {
            setIf->pfnReleaseModeInfo(set, mode);
            if (status != STATUS_GRAPHICS_MODE_ALREADY_IN_MODESET) {
                return status;
            }
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS AddTargetMode(D3DKMDT_HVIDPNTARGETMODESET set, const DXGK_VIDPNTARGETMODESET_INTERFACE *setIf,
                              ULONG width, ULONG height, BOOLEAN preferred)
{
    D3DKMDT_VIDPN_TARGET_MODE *mode;
    NTSTATUS status = setIf->pfnCreateNewModeInfo(set, &mode);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    mode->VideoSignalInfo.VideoStandard = D3DKMDT_VSS_OTHER;
    mode->VideoSignalInfo.TotalSize.cx = width;
    mode->VideoSignalInfo.TotalSize.cy = height;
    mode->VideoSignalInfo.ActiveSize = mode->VideoSignalInfo.TotalSize;
    mode->VideoSignalInfo.VSyncFreq.Numerator = D3DKMDT_FREQUENCY_NOTSPECIFIED;
    mode->VideoSignalInfo.VSyncFreq.Denominator = D3DKMDT_FREQUENCY_NOTSPECIFIED;
    mode->VideoSignalInfo.HSyncFreq.Numerator = D3DKMDT_FREQUENCY_NOTSPECIFIED;
    mode->VideoSignalInfo.HSyncFreq.Denominator = D3DKMDT_FREQUENCY_NOTSPECIFIED;
    mode->VideoSignalInfo.PixelRate = D3DKMDT_FREQUENCY_NOTSPECIFIED;
    mode->VideoSignalInfo.ScanLineOrdering = D3DDDI_VSSLO_PROGRESSIVE;
    mode->Preference = preferred ? D3DKMDT_MP_PREFERRED : D3DKMDT_MP_NOTPREFERRED;
    status = setIf->pfnAddMode(set, mode);
    if (!NT_SUCCESS(status)) {
        setIf->pfnReleaseModeInfo(set, mode);
        if (status == STATUS_GRAPHICS_MODE_ALREADY_IN_MODESET) {
            status = STATUS_SUCCESS;
        }
    }
    return status;
}

/* The pinned source mode's size, if any. */
static BOOLEAN PinnedSourceSize(const DXGK_VIDPN_INTERFACE *vidpnIf, D3DKMDT_HVIDPN vidpn,
                                D3DDDI_VIDEO_PRESENT_SOURCE_ID source, ULONG *width, ULONG *height)
{
    D3DKMDT_HVIDPNSOURCEMODESET set;
    const DXGK_VIDPNSOURCEMODESET_INTERFACE *setIf;
    const D3DKMDT_VIDPN_SOURCE_MODE *pinned = NULL;
    BOOLEAN found = FALSE;
    if (!NT_SUCCESS(vidpnIf->pfnAcquireSourceModeSet(vidpn, source, &set, &setIf))) {
        return FALSE;
    }
    if (NT_SUCCESS(setIf->pfnAcquirePinnedModeInfo(set, &pinned)) && pinned != NULL) {
        *width = pinned->Format.Graphics.PrimSurfSize.cx;
        *height = pinned->Format.Graphics.PrimSurfSize.cy;
        found = TRUE;
        setIf->pfnReleaseModeInfo(set, pinned);
    }
    vidpnIf->pfnReleaseSourceModeSet(vidpn, set);
    return found;
}

static NTSTATUS APIENTRY VcIsSupportedVidPn(_In_ const HANDLE hAdapter, _Inout_ DXGKARG_ISSUPPORTEDVIDPN *Args)
{
    VC_DEVICE *dev = hAdapter;
    const DXGK_VIDPN_INTERFACE *vidpnIf;
    D3DKMDT_HVIDPNTOPOLOGY topology;
    const DXGK_VIDPNTOPOLOGY_INTERFACE *topoIf;
    const D3DKMDT_VIDPN_PRESENT_PATH *path = NULL, *next;
    ULONG w, h;
    NTSTATUS status;

    Args->IsVidPnSupported = FALSE;
    if (Args->hDesiredVidPn == 0) {
        Args->IsVidPnSupported = TRUE;
        return STATUS_SUCCESS;
    }
    status = dev->Dxgk.DxgkCbQueryVidPnInterface(Args->hDesiredVidPn, DXGK_VIDPN_INTERFACE_VERSION_V1, &vidpnIf);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = vidpnIf->pfnGetTopology(Args->hDesiredVidPn, &topology, &topoIf);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    /* Only the path source 0 → target 0. */
    status = topoIf->pfnAcquireFirstPathInfo(topology, &path);
    while (status == STATUS_SUCCESS && path != NULL) {
        if (path->VidPnSourceId != 0 || path->VidPnTargetId != 0) {
            topoIf->pfnReleasePathInfo(topology, path);
            return STATUS_SUCCESS;
        }
        status = topoIf->pfnAcquireNextPathInfo(topology, path, &next);
        topoIf->pfnReleasePathInfo(topology, path);
        path = next;
    }
    if (PinnedSourceSize(vidpnIf, Args->hDesiredVidPn, 0, &w, &h) && !HasMode(dev, w, h)) {
        return STATUS_SUCCESS;
    }
    Args->IsVidPnSupported = TRUE;
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcRecommendFunctionalVidPn(_In_ const HANDLE hAdapter, _In_ const DXGKARG_RECOMMENDFUNCTIONALVIDPN *const Args)
{
    UNREFERENCED_PARAMETER(hAdapter);
    UNREFERENCED_PARAMETER(Args);
    return STATUS_GRAPHICS_NO_RECOMMENDED_FUNCTIONAL_VIDPN;
}

static NTSTATUS APIENTRY VcEnumVidPnCofuncModality(_In_ const HANDLE hAdapter, _In_ const DXGKARG_ENUMVIDPNCOFUNCMODALITY *const Args)
{
    VC_DEVICE *dev = hAdapter;
    D3DKMDT_HVIDPN vidpn = Args->hConstrainingVidPn;
    const DXGK_VIDPN_INTERFACE *vidpnIf;
    D3DKMDT_HVIDPNTOPOLOGY topology;
    const DXGK_VIDPNTOPOLOGY_INTERFACE *topoIf;
    const D3DKMDT_VIDPN_PRESENT_PATH *path = NULL, *next = NULL;
    const char *step = "query vidpn interface";
    NTSTATUS status;

    status = dev->Dxgk.DxgkCbQueryVidPnInterface(vidpn, DXGK_VIDPN_INTERFACE_VERSION_V1, &vidpnIf);
    if (!NT_SUCCESS(status)) {
        goto out;
    }
    step = "get topology";
    status = vidpnIf->pfnGetTopology(vidpn, &topology, &topoIf);
    if (!NT_SUCCESS(status)) {
        goto out;
    }
    step = "first path";
    status = topoIf->pfnAcquireFirstPathInfo(topology, &path);
    if (!NT_SUCCESS(status) || path == NULL) {
        goto out;
    }
    while (status != STATUS_GRAPHICS_NO_MORE_ELEMENTS_IN_DATASET) {
        D3DKMDT_HVIDPNSOURCEMODESET sset = 0;
        const DXGK_VIDPNSOURCEMODESET_INTERFACE *ssetIf;
        const D3DKMDT_VIDPN_SOURCE_MODE *spinned = NULL;
        D3DKMDT_VIDPN_PRESENT_PATH update;
        BOOLEAN modified = FALSE;

        /* Source mode set and its pinned mode (needed for the target modes). */
        step = "acquire source mode set";
        status = vidpnIf->pfnAcquireSourceModeSet(vidpn, path->VidPnSourceId, &sset, &ssetIf);
        if (!NT_SUCCESS(status)) {
            break;
        }
        step = "pinned source mode";
        status = ssetIf->pfnAcquirePinnedModeInfo(sset, &spinned);
        if (!NT_SUCCESS(status)) {
            vidpnIf->pfnReleaseSourceModeSet(vidpn, sset);
            break;
        }

        if (!(Args->EnumPivotType == D3DKMDT_EPT_VIDPNSOURCE && Args->EnumPivot.VidPnSourceId == path->VidPnSourceId) &&
            spinned == NULL) {
            /* No pinned source mode: offer all of ours. */
            vidpnIf->pfnReleaseSourceModeSet(vidpn, sset);
            sset = 0;
            step = "create source mode set";
            status = vidpnIf->pfnCreateNewSourceModeSet(vidpn, path->VidPnSourceId, &sset, &ssetIf);
            if (!NT_SUCCESS(status)) {
                break;
            }
            step = "add source modes";
            status = AddSourceModes(dev, sset, ssetIf);
            if (NT_SUCCESS(status)) {
                step = "assign source mode set";
                status = vidpnIf->pfnAssignSourceModeSet(vidpn, path->VidPnSourceId, sset);
            }
            if (!NT_SUCCESS(status)) {
                vidpnIf->pfnReleaseSourceModeSet(vidpn, sset);
                break;
            }
            sset = 0;
        }

        if (!(Args->EnumPivotType == D3DKMDT_EPT_VIDPNTARGET && Args->EnumPivot.VidPnTargetId == path->VidPnTargetId)) {
            D3DKMDT_HVIDPNTARGETMODESET tset;
            const DXGK_VIDPNTARGETMODESET_INTERFACE *tsetIf;
            const D3DKMDT_VIDPN_TARGET_MODE *tpinned = NULL;
            step = "acquire target mode set";
            status = vidpnIf->pfnAcquireTargetModeSet(vidpn, path->VidPnTargetId, &tset, &tsetIf);
            if (NT_SUCCESS(status)) {
                step = "pinned target mode";
                status = tsetIf->pfnAcquirePinnedModeInfo(tset, &tpinned);
            }
            if (NT_SUCCESS(status) && tpinned == NULL) {
                /* No pinned target mode: the pinned source size, else all of ours. */
                vidpnIf->pfnReleaseTargetModeSet(vidpn, tset);
                step = "create target mode set";
                status = vidpnIf->pfnCreateNewTargetModeSet(vidpn, path->VidPnTargetId, &tset, &tsetIf);
                if (NT_SUCCESS(status)) {
                    step = "add target modes";
                    if (spinned != NULL) {
                        status = AddTargetMode(tset, tsetIf, spinned->Format.Graphics.PrimSurfSize.cx,
                                               spinned->Format.Graphics.PrimSurfSize.cy, TRUE);
                    } else {
                        ULONG i;
                        for (i = 0; i < dev->ModeCount && NT_SUCCESS(status); i++) {
                            status = AddTargetMode(tset, tsetIf, dev->Modes[i].Width, dev->Modes[i].Height, i == 0);
                        }
                    }
                    if (NT_SUCCESS(status)) {
                        step = "assign target mode set";
                        status = vidpnIf->pfnAssignTargetModeSet(vidpn, path->VidPnTargetId, tset);
                    }
                    if (!NT_SUCCESS(status)) {
                        vidpnIf->pfnReleaseTargetModeSet(vidpn, tset);
                    }
                }
            } else if (NT_SUCCESS(status)) {
                tsetIf->pfnReleaseModeInfo(tset, tpinned);
                vidpnIf->pfnReleaseTargetModeSet(vidpn, tset);
            }
        }
        if (spinned != NULL) {
            ssetIf->pfnReleaseModeInfo(sset, spinned);
        }
        if (sset != 0) {
            vidpnIf->pfnReleaseSourceModeSet(vidpn, sset);
        }
        if (!NT_SUCCESS(status)) {
            break;
        }

        /* Identity (and centered) scaling, no rotation. */
        update = *path;
        if (!(Args->EnumPivotType == D3DKMDT_EPT_SCALING && Args->EnumPivot.VidPnSourceId == path->VidPnSourceId &&
              Args->EnumPivot.VidPnTargetId == path->VidPnTargetId) &&
            path->ContentTransformation.Scaling == D3DKMDT_VPPS_UNPINNED) {
            RtlZeroMemory(&update.ContentTransformation.ScalingSupport, sizeof(update.ContentTransformation.ScalingSupport));
            update.ContentTransformation.ScalingSupport.Identity = 1;
            update.ContentTransformation.ScalingSupport.Centered = 1;
            modified = TRUE;
        }
        if (!(Args->EnumPivotType == D3DKMDT_EPT_ROTATION && Args->EnumPivot.VidPnSourceId == path->VidPnSourceId &&
              Args->EnumPivot.VidPnTargetId == path->VidPnTargetId) &&
            path->ContentTransformation.Rotation == D3DKMDT_VPPR_UNPINNED) {
            RtlZeroMemory(&update.ContentTransformation.RotationSupport, sizeof(update.ContentTransformation.RotationSupport));
            update.ContentTransformation.RotationSupport.Identity = 1;
            update.ContentTransformation.RotationSupport.Offset0 = 1;
            modified = TRUE;
        }
        if (modified) {
            step = "update path support";
            status = topoIf->pfnUpdatePathSupportInfo(topology, &update);
            if (!NT_SUCCESS(status)) {
                break;
            }
        }

        step = "next path";
        status = topoIf->pfnAcquireNextPathInfo(topology, path, &next);
        topoIf->pfnReleasePathInfo(topology, path);
        path = next;
        if (!NT_SUCCESS(status)) {
            break;
        }
    }
    if (status == STATUS_GRAPHICS_NO_MORE_ELEMENTS_IN_DATASET) {
        status = STATUS_SUCCESS;
    } else if (path != NULL) {
        topoIf->pfnReleasePathInfo(topology, path);
    }
out:
    if (!NT_SUCCESS(status)) {
        VcLog("enum cofunc modality: %s failed: %08x", step, status);
    }
    return status;
}


static NTSTATUS APIENTRY VcSetVidPnSourceVisibility(_In_ const HANDLE hAdapter, _In_ const DXGKARG_SETVIDPNSOURCEVISIBILITY *Args)
{
    VC_DEVICE *dev = hAdapter;
    dev->SourceVisible = Args->Visible;
    if (!Args->Visible && dev->Fb != NULL) {
        RtlZeroMemory(dev->Fb, (SIZE_T)dev->Pitch * dev->Height);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcCommitVidPn(_In_ const HANDLE hAdapter, _In_ const DXGKARG_COMMITVIDPN *const Args)
{
    VC_DEVICE *dev = hAdapter;
    const DXGK_VIDPN_INTERFACE *vidpnIf;
    ULONG w, h;
    NTSTATUS status;

    status = dev->Dxgk.DxgkCbQueryVidPnInterface(Args->hFunctionalVidPn, DXGK_VIDPN_INTERFACE_VERSION_V1, &vidpnIf);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (PinnedSourceSize(vidpnIf, Args->hFunctionalVidPn, 0, &w, &h)) {
        VcLog("commit vidpn: %ux%u", w, h);
        if (!ModeFits(dev, w, h)) {
            return STATUS_GRAPHICS_INVALID_VIDEO_PRESENT_SOURCE_MODE;
        }
        if (w != dev->Width || h != dev->Height) {
            SvgaSetMode(dev, w, h);
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcUpdateActiveVidPnPresentPath(_In_ const HANDLE hAdapter,
                                                        _In_ const DXGKARG_UPDATEACTIVEVIDPNPRESENTPATH *const Args)
{
    UNREFERENCED_PARAMETER(hAdapter);
    UNREFERENCED_PARAMETER(Args);
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcRecommendMonitorModes(_In_ const HANDLE hAdapter, _In_ const DXGKARG_RECOMMENDMONITORMODES *const Args)
{
    VC_DEVICE *dev = hAdapter;
    ULONG i;
    for (i = 0; i < dev->ModeCount; i++) {
        D3DKMDT_MONITOR_SOURCE_MODE *mode;
        ULONG w = dev->Modes[i].Width, h = dev->Modes[i].Height;
        NTSTATUS status = Args->pMonitorSourceModeSetInterface->pfnCreateNewModeInfo(Args->hMonitorSourceModeSet, &mode);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        mode->VideoSignalInfo.VideoStandard = D3DKMDT_VSS_OTHER;
        mode->VideoSignalInfo.TotalSize.cx = w;
        mode->VideoSignalInfo.TotalSize.cy = h;
        mode->VideoSignalInfo.ActiveSize = mode->VideoSignalInfo.TotalSize;
        /* Unspecified timings, as for the target modes: the sets must match. */
        mode->VideoSignalInfo.VSyncFreq.Numerator = D3DKMDT_FREQUENCY_NOTSPECIFIED;
        mode->VideoSignalInfo.VSyncFreq.Denominator = D3DKMDT_FREQUENCY_NOTSPECIFIED;
        mode->VideoSignalInfo.HSyncFreq.Numerator = D3DKMDT_FREQUENCY_NOTSPECIFIED;
        mode->VideoSignalInfo.HSyncFreq.Denominator = D3DKMDT_FREQUENCY_NOTSPECIFIED;
        mode->VideoSignalInfo.PixelRate = D3DKMDT_FREQUENCY_NOTSPECIFIED;
        mode->VideoSignalInfo.ScanLineOrdering = D3DDDI_VSSLO_PROGRESSIVE;
        mode->ColorBasis = D3DKMDT_CB_SRGB;
        mode->ColorCoeffDynamicRanges.FirstChannel = 8;
        mode->ColorCoeffDynamicRanges.SecondChannel = 8;
        mode->ColorCoeffDynamicRanges.ThirdChannel = 8;
        mode->ColorCoeffDynamicRanges.FourthChannel = 8;
        mode->Origin = D3DKMDT_MCO_DRIVER;
        mode->Preference = i == 0 ? D3DKMDT_MP_PREFERRED : D3DKMDT_MP_NOTPREFERRED;
        status = Args->pMonitorSourceModeSetInterface->pfnAddMode(Args->hMonitorSourceModeSet, mode);
        if (!NT_SUCCESS(status)) {
            Args->pMonitorSourceModeSetInterface->pfnReleaseModeInfo(Args->hMonitorSourceModeSet, mode);
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS APIENTRY VcQueryVidPnHWCapability(_In_ const HANDLE hAdapter, _Inout_ DXGKARG_QUERYVIDPNHWCAPABILITY *Args)
{
    UNREFERENCED_PARAMETER(hAdapter);
    RtlZeroMemory(&Args->VidPnHWCaps, sizeof(Args->VidPnHWCaps));
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Presentation                                                        */
/* ------------------------------------------------------------------ */

static VOID CopyRect(VC_DEVICE *dev, const DXGKARG_PRESENT_DISPLAYONLY *p, const RECT *r)
{
    LONG left = max(r->left, 0), top = max(r->top, 0);
    LONG right = min(r->right, (LONG)dev->Width), bottom = min(r->bottom, (LONG)dev->Height);
    LONG y;
    if (right <= left || bottom <= top) {
        return;
    }
    for (y = top; y < bottom; y++) {
        const UCHAR *src = (const UCHAR *)p->pSource + (SIZE_T)y * p->Pitch + (SIZE_T)left * 4;
        UCHAR *dst = dev->Fb + (SIZE_T)y * dev->Pitch + (SIZE_T)left * 4;
        RtlCopyMemory(dst, src, (SIZE_T)(right - left) * 4);
    }
}

static NTSTATUS APIENTRY VcPresentDisplayOnly(_In_ const HANDLE hAdapter, _In_ const DXGKARG_PRESENT_DISPLAYONLY *Present)
{
    VC_DEVICE *dev = hAdapter;
    ULONG i;
    if (!dev->Started || !dev->SourceVisible || Present->BytesPerPixel != 4) {
        return STATUS_SUCCESS;
    }
    /* The source holds the complete new frame: moves and dirty
     * rectangles are copied from their destination position. */
    for (i = 0; i < Present->NumMoves; i++) {
        CopyRect(dev, Present, &Present->pMoves[i].DestRect);
    }
    for (i = 0; i < Present->NumDirtyRects; i++) {
        CopyRect(dev, Present, &Present->pDirtyRect[i]);
    }
    return STATUS_SUCCESS;
}

/* Bugcheck screen */
static NTSTATUS APIENTRY VcSystemDisplayEnable(_In_ PVOID MiniportDeviceContext, _In_ D3DDDI_VIDEO_PRESENT_TARGET_ID TargetId,
                                               _In_ PDXGKARG_SYSTEM_DISPLAY_ENABLE_FLAGS Flags, _Out_ UINT *Width,
                                               _Out_ UINT *Height, _Out_ D3DDDIFORMAT *ColorFormat)
{
    VC_DEVICE *dev = MiniportDeviceContext;
    UNREFERENCED_PARAMETER(TargetId);
    UNREFERENCED_PARAMETER(Flags);
    *Width = dev->Width;
    *Height = dev->Height;
    *ColorFormat = D3DDDIFMT_A8R8G8B8;
    return STATUS_SUCCESS;
}

static VOID APIENTRY VcSystemDisplayWrite(_In_ PVOID MiniportDeviceContext, _In_reads_bytes_(SourceHeight *SourceStride) PVOID Source,
                                          _In_ UINT SourceWidth, _In_ UINT SourceHeight, _In_ UINT SourceStride,
                                          _In_ UINT PositionX, _In_ UINT PositionY)
{
    VC_DEVICE *dev = MiniportDeviceContext;
    UINT y, w;
    if (dev->Fb == NULL || PositionX >= dev->Width || PositionY >= dev->Height) {
        return;
    }
    w = min(SourceWidth, dev->Width - PositionX);
    for (y = 0; y < SourceHeight && PositionY + y < dev->Height; y++) {
        RtlCopyMemory(dev->Fb + (SIZE_T)(PositionY + y) * dev->Pitch + (SIZE_T)PositionX * 4,
                      (const UCHAR *)Source + (SIZE_T)y * SourceStride, (SIZE_T)w * 4);
    }
}

/* ------------------------------------------------------------------ */

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    KMDDOD_INITIALIZATION_DATA init;
    VcLog("driver entry");
    RtlZeroMemory(&init, sizeof(init));
    init.Version = DXGKDDI_INTERFACE_VERSION;
    init.DxgkDdiAddDevice = VcAddDevice;
    init.DxgkDdiStartDevice = VcStartDevice;
    init.DxgkDdiStopDevice = VcStopDevice;
    init.DxgkDdiRemoveDevice = VcRemoveDevice;
    init.DxgkDdiDispatchIoRequest = VcDispatchIoRequest;
    init.DxgkDdiInterruptRoutine = VcInterruptRoutine;
    init.DxgkDdiDpcRoutine = VcDpcRoutine;
    init.DxgkDdiQueryChildRelations = VcQueryChildRelations;
    init.DxgkDdiQueryChildStatus = VcQueryChildStatus;
    init.DxgkDdiQueryDeviceDescriptor = VcQueryDeviceDescriptor;
    init.DxgkDdiSetPowerState = VcSetPowerState;
    init.DxgkDdiResetDevice = VcResetDevice;
    init.DxgkDdiUnload = VcUnload;
    init.DxgkDdiQueryAdapterInfo = VcQueryAdapterInfo;
    init.DxgkDdiSetPointerPosition = VcSetPointerPosition;
    init.DxgkDdiSetPointerShape = VcSetPointerShape;
    init.DxgkDdiEscape = VcEscape;
    init.DxgkDdiIsSupportedVidPn = VcIsSupportedVidPn;
    init.DxgkDdiRecommendFunctionalVidPn = VcRecommendFunctionalVidPn;
    init.DxgkDdiEnumVidPnCofuncModality = VcEnumVidPnCofuncModality;
    init.DxgkDdiSetVidPnSourceVisibility = VcSetVidPnSourceVisibility;
    init.DxgkDdiCommitVidPn = VcCommitVidPn;
    init.DxgkDdiUpdateActiveVidPnPresentPath = VcUpdateActiveVidPnPresentPath;
    init.DxgkDdiRecommendMonitorModes = VcRecommendMonitorModes;
    init.DxgkDdiQueryVidPnHWCapability = VcQueryVidPnHWCapability;
    init.DxgkDdiPresentDisplayOnly = VcPresentDisplayOnly;
    init.DxgkDdiStopDeviceAndReleasePostDisplayOwnership = VcStopDeviceAndReleasePostDisplayOwnership;
    init.DxgkDdiSystemDisplayEnable = VcSystemDisplayEnable;
    init.DxgkDdiSystemDisplayWrite = VcSystemDisplayWrite;
    return DxgkInitializeDisplayOnlyDriver(DriverObject, RegistryPath, &init);
}