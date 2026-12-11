#include <ntddk.h>
#include <ws2def.h>
#include <ws2ipdef.h>
#include <fwpsk.h>

static const GUID RedirectV4 = {
    0x01a24c4a, 0xc85e, 0x74cc, {0x8f, 0x87, 0xc6, 0x57, 0xf2, 0x7e, 0x9e, 0x1f}
};
static const GUID RedirectV6 = {
    0x01a24c4a, 0xc861, 0x71b0, {0xbd, 0x3b, 0x4f, 0x09, 0x4c, 0xb1, 0xef, 0xba}
};

typedef struct _ZELTUN_REDIRECT_CONTEXT {
    UCHAR signature[8];
    SOCKADDR_STORAGE destination;
} ZELTUN_REDIRECT_CONTEXT;

C_ASSERT(sizeof(ZELTUN_REDIRECT_CONTEXT) == 136);

static HANDLE RedirectHandle;
static PDEVICE_OBJECT Device;
static UINT32 CalloutV4;
static UINT32 CalloutV6;
static const UCHAR ContextSignature[] = {'Z', 'E', 'L', 'W', 'F', 'P', '0', '1'};

static BOOLEAN AddressIsUnspecified(const SOCKADDR_STORAGE *address)
{
    const SOCKADDR_IN6 *addressV6;
    UINT32 i;

    if (address->ss_family == AF_INET) {
        return ((const SOCKADDR_IN *)address)->sin_addr.S_un.S_addr == 0;
    }

    if (address->ss_family != AF_INET6) {
        return FALSE;
    }
    addressV6 = (const SOCKADDR_IN6 *)address;
    for (i = 0; i < 16; ++i) {
        if (addressV6->sin6_addr.u.Byte[i] != 0) {
            return FALSE;
        }
    }
    return TRUE;
}

static VOID NTAPI ClassifyConnect(
    const FWPS_INCOMING_VALUES0 *values,
    const FWPS_INCOMING_METADATA_VALUES0 *metadata,
    VOID *layerData,
    const VOID *classifyContext,
    const FWPS_FILTER1 *filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0 *out)
{
    UINT64 classifyHandle;
    PVOID writable = NULL;
    FWPS_CONNECT_REQUEST0 *request;
    ZELTUN_REDIRECT_CONTEXT *saved;
    const DWORD proxyPid = (DWORD)(filter->context >> 32);
    const USHORT proxyPort = (USHORT)filter->context;
    SOCKADDR_IN *remoteV4;
    SOCKADDR_IN6 *remoteV6;
    SOCKADDR_IN *savedV4;
    SOCKADDR_IN6 *savedV6;

    UNREFERENCED_PARAMETER(values);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(flowContext);

    if ((out->rights & FWPS_RIGHT_ACTION_WRITE) == 0) {
        return;
    }

    if (FWPS_IS_METADATA_FIELD_PRESENT(metadata, FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE) &&
        FwpsQueryConnectionRedirectState0(metadata->redirectRecords, RedirectHandle, NULL) !=
            FWPS_CONNECTION_NOT_REDIRECTED) {
        out->actionType = FWP_ACTION_PERMIT;
        return;
    }

    // An external connection that matched a proxy rule must not go out
    // unredirected if memory or the local relay is unavailable.
    out->actionType = FWP_ACTION_BLOCK;
    if (proxyPid == 0 || proxyPort == 0 || classifyContext == NULL) {
        return;
    }
    if (!NT_SUCCESS(FwpsAcquireClassifyHandle0((VOID *)classifyContext, 0, &classifyHandle))) {
        return;
    }
    if (!NT_SUCCESS(FwpsAcquireWritableLayerDataPointer0(
            classifyHandle, filter->filterId, 0, &writable, out))) {
        FwpsReleaseClassifyHandle0(classifyHandle);
        return;
    }

    request = (FWPS_CONNECT_REQUEST0 *)writable;
    if (AddressIsUnspecified(&request->localAddressAndPort) &&
        (request->remoteAddressAndPort.ss_family == AF_INET ||
         request->remoteAddressAndPort.ss_family == AF_INET6)) {
        saved = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*saved), 'FpLZ');
        if (saved != NULL) {
            RtlCopyMemory(saved->signature, ContextSignature, sizeof(saved->signature));
            if (request->remoteAddressAndPort.ss_family == AF_INET) {
                remoteV4 = (SOCKADDR_IN *)&request->remoteAddressAndPort;
                savedV4 = (SOCKADDR_IN *)&saved->destination;
                savedV4->sin_family = AF_INET;
                savedV4->sin_port = remoteV4->sin_port;
                savedV4->sin_addr = remoteV4->sin_addr;

                RtlZeroMemory(&request->remoteAddressAndPort, sizeof(request->remoteAddressAndPort));
                remoteV4->sin_family = AF_INET;
                remoteV4->sin_addr.S_un.S_addr = RtlUlongByteSwap(0x7f000001);
                remoteV4->sin_port = RtlUshortByteSwap(proxyPort);
            } else {
                remoteV6 = (SOCKADDR_IN6 *)&request->remoteAddressAndPort;
                savedV6 = (SOCKADDR_IN6 *)&saved->destination;
                savedV6->sin6_family = AF_INET6;
                savedV6->sin6_port = remoteV6->sin6_port;
                savedV6->sin6_addr = remoteV6->sin6_addr;
                savedV6->sin6_scope_id = remoteV6->sin6_scope_id;

                RtlZeroMemory(&request->remoteAddressAndPort, sizeof(request->remoteAddressAndPort));
                remoteV6->sin6_family = AF_INET6;
                remoteV6->sin6_addr.u.Byte[15] = 1;
                remoteV6->sin6_port = RtlUshortByteSwap(proxyPort);
            }

            request->localRedirectTargetPID = proxyPid;
            request->localRedirectHandle = RedirectHandle;
            request->localRedirectContext = saved;
            request->localRedirectContextSize = sizeof(*saved);
            out->actionType = FWP_ACTION_PERMIT;
            out->rights |= FWPS_RIGHT_ACTION_WRITE;
        }
    }

    // WFP owns a context attached to the request after this call.
    FwpsApplyModifiedLayerData0(classifyHandle, writable, 0);
    FwpsReleaseClassifyHandle0(classifyHandle);
}

static NTSTATUS NTAPI Notify(
    FWPS_CALLOUT_NOTIFY_TYPE type,
    const GUID *key,
    FWPS_FILTER1 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static VOID ReleaseCallouts(VOID)
{
    if (CalloutV6 != 0) {
        FwpsCalloutUnregisterById0(CalloutV6);
    }
    if (CalloutV4 != 0) {
        FwpsCalloutUnregisterById0(CalloutV4);
    }
    if (RedirectHandle != NULL) {
        FwpsRedirectHandleDestroy0(RedirectHandle);
    }
    if (Device != NULL) {
        IoDeleteDevice(Device);
    }
}

static VOID Unload(PDRIVER_OBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);
    ReleaseCallouts();
}

DRIVER_INITIALIZE DriverEntry;

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    FWPS_CALLOUT1 callout = {0};
    NTSTATUS status;
    UNREFERENCED_PARAMETER(registryPath);

    status = IoCreateDevice(driver, 0, NULL, FILE_DEVICE_NETWORK, 0, FALSE, &Device);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = FwpsRedirectHandleCreate0(&RedirectV4, 0, &RedirectHandle);
    if (!NT_SUCCESS(status)) {
        ReleaseCallouts();
        return status;
    }

    callout.calloutKey = RedirectV4;
    callout.classifyFn = ClassifyConnect;
    callout.notifyFn = Notify;
    status = FwpsCalloutRegister1(Device, &callout, &CalloutV4);
    if (NT_SUCCESS(status)) {
        callout.calloutKey = RedirectV6;
        status = FwpsCalloutRegister1(Device, &callout, &CalloutV6);
    }
    if (!NT_SUCCESS(status)) {
        ReleaseCallouts();
        return status;
    }

    driver->DriverUnload = Unload;
    Device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
