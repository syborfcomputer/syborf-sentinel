/*
 * Syborf Sentinel™ — Minimal Windows Kernel Sensor (Milestone 1.3)
 *
 * Design invariants:
 *   1. Ring 0 ONLY observes process, image, and file-system metadata events.
 *   2. Zero PE/archive/script parsing or ML evaluation occurs in kernel mode.
 *   3. Communication port is restricted to SYSTEM and Administrators via SDDL.
 *   4. All string copies and IRP buffers are explicitly length-bounded.
 *
 * Requires Windows Driver Kit (WDK) to compile.
 */

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>
#include "sentinel_sensor_shared.h"

#define SENTINEL_POOL_TAG 'tnSS'

typedef struct _SENTINEL_DRIVER_STATE {
    PFLT_FILTER FilterHandle;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;
    EX_PUSH_LOCK PortLock;
    BOOLEAN ProcessNotifyRegistered;
    BOOLEAN ImageNotifyRegistered;
} SENTINEL_DRIVER_STATE;

static SENTINEL_DRIVER_STATE g_State = { 0 };

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath);
NTSTATUS SentinelUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
NTSTATUS SentinelPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID* ConnectionPortCookie);
VOID SentinelPortDisconnect(_In_opt_ PVOID ConnectionCookie);
NTSTATUS SentinelPortMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength);

FLT_POSTOP_CALLBACK_STATUS SentinelPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags);

FLT_POSTOP_CALLBACK_STATUS SentinelPostSetInfo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags);

VOID SentinelProcessNotifyEx(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo);

VOID SentinelLoadImageNotify(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo);

static USHORT CopyUnicodeBounded(
    _Out_writes_(MaxChars) unsigned short* Dest,
    _In_ USHORT MaxChars,
    _In_opt_ PCUNICODE_STRING Src)
{
    USHORT charsToCopy;
    if (Src == NULL || Src->Buffer == NULL || Src->Length == 0 || MaxChars <= 1) {
        if (MaxChars > 0) {
            Dest[0] = 0;
        }
        return 0;
    }
    charsToCopy = Src->Length / sizeof(WCHAR);
    if (charsToCopy >= MaxChars) {
        charsToCopy = MaxChars - 1;
    }
    RtlCopyMemory(Dest, Src->Buffer, charsToCopy * sizeof(WCHAR));
    Dest[charsToCopy] = 0;
    return charsToCopy;
}

static VOID TrySendEventToCore(_In_reads_bytes_(Size) PVOID EventBuffer, _In_ ULONG Size)
{
    PFLT_PORT clientPort = NULL;
    LARGE_INTEGER timeout;

    if (KeGetCurrentIrql() > APC_LEVEL) {
        return;
    }

    FltAcquirePushLockShared(&g_State.PortLock);
    clientPort = g_State.ClientPort;
    if (clientPort != NULL) {
        /* 50ms non-blocking send timeout so kernel I/O never stalls if user mode is busy. */
        timeout.QuadPart = -500000LL;
        (VOID)FltSendMessage(
            g_State.FilterHandle,
            &clientPort,
            EventBuffer,
            Size,
            NULL,
            NULL,
            &timeout);
    }
    FltReleasePushLockShared(&g_State.PortLock);
}

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { IRP_MJ_CREATE,          0, NULL, SentinelPostCreate },
    { IRP_MJ_SET_INFORMATION, 0, NULL, SentinelPostSetInfo },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_Callbacks,
    SentinelUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;
    PSECURITY_DESCRIPTOR sd = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    ExInitializePushLock(&g_State.PortLock);

    status = FltRegisterFilter(DriverObject, &g_FilterRegistration, &g_State.FilterHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* Restrict port access strictly to SYSTEM and Builtin Administrators. */
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    RtlInitUnicodeString(&portName, SENTINEL_PORT_NAME);
    InitializeObjectAttributes(
        &oa,
        &portName,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
        NULL,
        sd);

    status = FltCreateCommunicationPort(
        g_State.FilterHandle,
        &g_State.ServerPort,
        &oa,
        NULL,
        SentinelPortConnect,
        SentinelPortDisconnect,
        SentinelPortMessage,
        1);

    FltFreeSecurityDescriptor(sd);
    sd = NULL;
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    status = PsSetCreateProcessNotifyRoutineEx(SentinelProcessNotifyEx, FALSE);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }
    g_State.ProcessNotifyRegistered = TRUE;

    status = PsSetLoadImageNotifyRoutine(SentinelLoadImageNotify);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }
    g_State.ImageNotifyRegistered = TRUE;

    status = FltStartFiltering(g_State.FilterHandle);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    return STATUS_SUCCESS;

Cleanup:
    (VOID)SentinelUnload(0);
    return status;
}

NTSTATUS SentinelUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    if (g_State.ImageNotifyRegistered) {
        PsRemoveLoadImageNotifyRoutine(SentinelLoadImageNotify);
        g_State.ImageNotifyRegistered = FALSE;
    }
    if (g_State.ProcessNotifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(SentinelProcessNotifyEx, TRUE);
        g_State.ProcessNotifyRegistered = FALSE;
    }
    if (g_State.ServerPort != NULL) {
        FltCloseCommunicationPort(g_State.ServerPort);
        g_State.ServerPort = NULL;
    }
    if (g_State.FilterHandle != NULL) {
        FltUnregisterFilter(g_State.FilterHandle);
        g_State.FilterHandle = NULL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS SentinelPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID* ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);

    *ConnectionPortCookie = NULL;
    FltAcquirePushLockExclusive(&g_State.PortLock);
    g_State.ClientPort = ClientPort;
    FltReleasePushLockExclusive(&g_State.PortLock);
    return STATUS_SUCCESS;
}

VOID SentinelPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);

    FltAcquirePushLockExclusive(&g_State.PortLock);
    if (g_State.ClientPort != NULL) {
        FltCloseClientPort(g_State.FilterHandle, &g_State.ClientPort);
        g_State.ClientPort = NULL;
    }
    FltReleasePushLockExclusive(&g_State.PortLock);
}

NTSTATUS SentinelPortMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(InputBuffer);
    UNREFERENCED_PARAMETER(InputBufferLength);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);

    if (ReturnOutputBufferLength != NULL) {
        *ReturnOutputBufferLength = 0;
    }
    return STATUS_NOT_SUPPORTED;
}

VOID SentinelProcessNotifyEx(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    PSENTINEL_PROCESS_EVENT evt;
    LARGE_INTEGER sysTime;

    UNREFERENCED_PARAMETER(Process);

    evt = (PSENTINEL_PROCESS_EVENT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(SENTINEL_PROCESS_EVENT),
        SENTINEL_POOL_TAG);
    if (evt == NULL) {
        return;
    }

    RtlZeroMemory(evt, sizeof(SENTINEL_PROCESS_EVENT));
    KeQuerySystemTimePrecise(&sysTime);

    evt->Header.Version = SENTINEL_SENSOR_PROTOCOL_VERSION;
    evt->Header.PayloadBytes = sizeof(SENTINEL_PROCESS_EVENT);
    evt->Header.ProcessId = HandleToULong(ProcessId);
    evt->Header.Timestamp100ns = (unsigned long long)sysTime.QuadPart;

    if (CreateInfo != NULL) {
        evt->Header.Kind = SentinelEventProcessCreate;
        evt->Header.ParentProcessId = HandleToULong(CreateInfo->ParentProcessId);
        evt->ImagePathChars = CopyUnicodeBounded(
            evt->ImagePath, SENTINEL_MAX_PATH_CHARS, CreateInfo->ImageFileName);
        evt->CommandLineChars = CopyUnicodeBounded(
            evt->CommandLine, SENTINEL_MAX_CMDLINE_CHARS, CreateInfo->CommandLine);
    } else {
        evt->Header.Kind = SentinelEventProcessExit;
    }

    TrySendEventToCore(evt, sizeof(SENTINEL_PROCESS_EVENT));
    ExFreePoolWithTag(evt, SENTINEL_POOL_TAG);
}

VOID SentinelLoadImageNotify(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo)
{
    PSENTINEL_FILE_EVENT evt;
    LARGE_INTEGER sysTime;

    UNREFERENCED_PARAMETER(ImageInfo);
    if (FullImageName == NULL) {
        return;
    }

    evt = (PSENTINEL_FILE_EVENT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(SENTINEL_FILE_EVENT),
        SENTINEL_POOL_TAG);
    if (evt == NULL) {
        return;
    }

    RtlZeroMemory(evt, sizeof(SENTINEL_FILE_EVENT));
    KeQuerySystemTimePrecise(&sysTime);

    evt->Header.Version = SENTINEL_SENSOR_PROTOCOL_VERSION;
    evt->Header.Kind = SentinelEventImageLoad;
    evt->Header.PayloadBytes = sizeof(SENTINEL_FILE_EVENT);
    evt->Header.ProcessId = HandleToULong(ProcessId);
    evt->Header.Timestamp100ns = (unsigned long long)sysTime.QuadPart;
    evt->FilePathChars = CopyUnicodeBounded(
        evt->FilePath, SENTINEL_MAX_PATH_CHARS, FullImageName);

    TrySendEventToCore(evt, sizeof(SENTINEL_FILE_EVENT));
    ExFreePoolWithTag(evt, SENTINEL_POOL_TAG);
}

FLT_POSTOP_CALLBACK_STATUS SentinelPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PSENTINEL_FILE_EVENT evt = NULL;
    LARGE_INTEGER sysTime;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) ||
        !NT_SUCCESS(Data->IoStatus.Status) ||
        Data->RequestorMode == KernelMode) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!NT_SUCCESS(FltGetFileNameInformation(
            Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &nameInfo))) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    evt = (PSENTINEL_FILE_EVENT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(SENTINEL_FILE_EVENT),
        SENTINEL_POOL_TAG);
    if (evt != NULL) {
        RtlZeroMemory(evt, sizeof(SENTINEL_FILE_EVENT));
        KeQuerySystemTimePrecise(&sysTime);

        evt->Header.Version = SENTINEL_SENSOR_PROTOCOL_VERSION;
        evt->Header.Kind = SentinelEventFileCreate;
        evt->Header.PayloadBytes = sizeof(SENTINEL_FILE_EVENT);
        evt->Header.ProcessId = FltGetRequestorProcessId(Data);
        evt->Header.Timestamp100ns = (unsigned long long)sysTime.QuadPart;
        evt->DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
        evt->CreateDisposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;
        evt->FilePathChars = CopyUnicodeBounded(
            evt->FilePath, SENTINEL_MAX_PATH_CHARS, &nameInfo->Name);

        TrySendEventToCore(evt, sizeof(SENTINEL_FILE_EVENT));
        ExFreePoolWithTag(evt, SENTINEL_POOL_TAG);
    }

    FltReleaseFileNameInformation(nameInfo);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_POSTOP_CALLBACK_STATUS SentinelPostSetInfo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    FILE_INFORMATION_CLASS infoClass;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PSENTINEL_FILE_EVENT evt = NULL;
    LARGE_INTEGER sysTime;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) ||
        !NT_SUCCESS(Data->IoStatus.Status) ||
        Data->RequestorMode == KernelMode) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass != FileRenameInformation && infoClass != FileRenameInformationEx) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!NT_SUCCESS(FltGetFileNameInformation(
            Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &nameInfo))) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    evt = (PSENTINEL_FILE_EVENT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(SENTINEL_FILE_EVENT),
        SENTINEL_POOL_TAG);
    if (evt != NULL) {
        RtlZeroMemory(evt, sizeof(SENTINEL_FILE_EVENT));
        KeQuerySystemTimePrecise(&sysTime);

        evt->Header.Version = SENTINEL_SENSOR_PROTOCOL_VERSION;
        evt->Header.Kind = SentinelEventFileRename;
        evt->Header.PayloadBytes = sizeof(SENTINEL_FILE_EVENT);
        evt->Header.ProcessId = FltGetRequestorProcessId(Data);
        evt->Header.Timestamp100ns = (unsigned long long)sysTime.QuadPart;
        evt->FilePathChars = CopyUnicodeBounded(
            evt->FilePath, SENTINEL_MAX_PATH_CHARS, &nameInfo->Name);

        TrySendEventToCore(evt, sizeof(SENTINEL_FILE_EVENT));
        ExFreePoolWithTag(evt, SENTINEL_POOL_TAG);
    }

    FltReleaseFileNameInformation(nameInfo);
    return FLT_POSTOP_FINISHED_PROCESSING;
}
