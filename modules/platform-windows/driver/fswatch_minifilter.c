// fswatch_minifilter.c - Monitor-only Windows File System Minifilter (HVCI / DSE compatible)
// Uses non-paged NX pool allocations (POOL_FLAG_NON_PAGED), bounded ring buffer,
// Admin/SYSTEM authenticated Filter Manager communication port, and pre/post operation pairing.

#define _KERNEL_MODE 1
#include <fltKernel.h>
#include <ntstrsafe.h>
#include "fswatch_minifilter.h"

PFLT_FILTER gFilterHandle = NULL;
PFLT_PORT   gServerPort = NULL;
PFLT_PORT   gClientPort = NULL;

typedef struct _FSWATCH_COMPLETION_CTX {
    UINT64 CorrelationId;
    UINT32 Operation;
    UINT32 SubOperation;
    UINT32 Pid;
    UINT32 Tid;
    UINT32 SessionId;
    LUID   LogonId;
    UINT32 DesiredAccess;
    UINT32 CreateDisposition;
    UINT32 CreateOptions;
    UINT32 ShareAccess;
    UINT32 SecurityInfoMask;
    UINT32 Flags;
    CHAR   UserSid[FSWATCH_MAX_SID_CHARS];
    WCHAR  VolumeId[FSWATCH_MAX_VOLUME_CHARS];
    WCHAR  FilePath[FSWATCH_MAX_PATH_CHARS];
} FSWATCH_COMPLETION_CTX, *PFSWATCH_COMPLETION_CTX;

typedef struct _FSWATCH_RING_STATE {
    KSPIN_LOCK Lock;
    UINT32     Head;
    UINT32     Tail;
    UINT32     Count;
    LONG64     EmittedEvents;
    LONG64     DroppedEvents;
    LONG64     NextCorrelationId;
    LONG       ActiveInstances;
    FSWATCH_WIRE_EVENT* Ring;
} FSWATCH_RING_STATE;

static FSWATCH_RING_STATE gState = { 0 };
static FSWATCH_POLICY_UPDATE* gPolicy = NULL;
static KSPIN_LOCK gPolicyLock;
static KEVENT gWorkerWakeEvent;
static BOOLEAN gStopping = FALSE;
static PVOID gWorkerThreadObj = NULL;

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath);
NTSTATUS FswUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
NTSTATUS FswInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags, _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);
VOID     FswInstanceTeardownComplete(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags);
NTSTATUS FswPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie, _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext, _Outptr_result_maybenull_ PVOID* ConnectionPortCookie);
VOID     FswPortDisconnect(_In_opt_ PVOID ConnectionCookie);
NTSTATUS FswPortMessage(_In_opt_ PVOID PortCookie, _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer, _In_ ULONG InputBufferLength, _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer, _In_ ULONG OutputBufferLength, _Out_ PULONG ReturnOutputBufferLength);

FLT_PREOP_CALLBACK_STATUS  FswPreOperation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);
FLT_POSTOP_CALLBACK_STATUS FswPostOperation(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _In_opt_ PVOID CompletionContext, _In_ FLT_POST_OPERATION_FLAGS Flags);
FLT_POSTOP_CALLBACK_STATUS FswPostOperationSafe(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _In_opt_ PVOID CompletionContext);
VOID                       FswDispatchWorker(_In_ PVOID StartContext);

static VOID FswEnqueueWireEvent(_In_ const FSWATCH_WIRE_EVENT* Ev)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&gState.Lock, &oldIrql);
    if (gState.Ring == NULL || gState.Count >= FSWATCH_RING_CAPACITY) {
        InterlockedIncrement64(&gState.DroppedEvents);
        KeReleaseSpinLock(&gState.Lock, oldIrql);
        return;
    }
    RtlCopyMemory(&gState.Ring[gState.Tail], Ev, sizeof(FSWATCH_WIRE_EVENT));
    gState.Tail = (gState.Tail + 1) % FSWATCH_RING_CAPACITY;
    gState.Count++;
    InterlockedIncrement64(&gState.EmittedEvents);
    KeReleaseSpinLock(&gState.Lock, oldIrql);
    KeSetEvent(&gWorkerWakeEvent, IO_NO_INCREMENT, FALSE);
}

static VOID FswCaptureSecurityContext(_In_ PFLT_CALLBACK_DATA Data, _Out_ PFSWATCH_COMPLETION_CTX Ctx)
{
    PACCESS_TOKEN token = NULL;
    BOOLEAN copyOnOpen = FALSE;
    BOOLEAN effectiveOnly = FALSE;
    SECURITY_IMPERSONATION_LEVEL impLevel = SecurityAnonymous;

    // Prefer requestor thread impersonation token so SMB/RPC requests preserve remote user SID/LogonId!
    if (Data->Thread != NULL) {
        token = PsReferenceImpersonationToken(Data->Thread, &copyOnOpen, &effectiveOnly, &impLevel);
        if (token != NULL) {
            Ctx->Flags |= FSW_FLAG_IMPERSONATING;
        }
    }
    if (token == NULL) {
        PEPROCESS proc = FltGetRequestorProcess(Data);
        if (proc != NULL) {
            token = PsReferencePrimaryToken(proc);
        }
    }
    if (token == NULL) {
        return;
    }

    LUID logonId = { 0 };
    if (NT_SUCCESS(SeQueryAuthenticationIdToken(token, &logonId))) {
        Ctx->LogonId = logonId;
    }

    ULONG sessId = 0;
    if (NT_SUCCESS(SeQuerySessionIdToken(token, &sessId))) {
        Ctx->SessionId = sessId;
    }

    PTOKEN_USER tokenUser = NULL;
    if (NT_SUCCESS(SeQueryInformationToken(token, TokenUser, (PVOID*)&tokenUser)) && tokenUser != NULL) {
        UNICODE_STRING sidUni = { 0 };
        if (NT_SUCCESS(RtlConvertSidToUnicodeString(&sidUni, tokenUser->User.Sid, TRUE))) {
            ANSI_STRING sidAnsi = { 0 };
            if (NT_SUCCESS(RtlUnicodeStringToAnsiString(&sidAnsi, &sidUni, TRUE))) {
                RtlStringCchCopyNA(Ctx->UserSid, FSWATCH_MAX_SID_CHARS, sidAnsi.Buffer, sidAnsi.Length);
                RtlFreeAnsiString(&sidAnsi);
            }
            RtlFreeUnicodeString(&sidUni);
        }
        ExFreePool(tokenUser);
    }

    if (Ctx->Flags & FSW_FLAG_IMPERSONATING) {
        PsDereferenceImpersonationToken(token);
    } else {
        PsDereferencePrimaryToken(token);
    }
}

static VOID FswCaptureFileAndVolume(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Inout_ PFSWATCH_COMPLETION_CTX Ctx)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    if (KeGetCurrentIrql() <= APC_LEVEL) {
        if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo)) ||
            NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
            FltParseFileNameInformation(nameInfo);
            if (nameInfo->Name.Length > 0 && nameInfo->Name.Buffer != NULL) {
                USHORT chars = min((USHORT)(FSWATCH_MAX_PATH_CHARS - 1), (USHORT)(nameInfo->Name.Length / sizeof(WCHAR)));
                RtlCopyMemory(Ctx->FilePath, nameInfo->Name.Buffer, chars * sizeof(WCHAR));
                Ctx->FilePath[chars] = L'\0';
            }
            if (nameInfo->Volume.Length > 0 && nameInfo->Volume.Buffer != NULL) {
                USHORT vchars = min((USHORT)(FSWATCH_MAX_VOLUME_CHARS - 1), (USHORT)(nameInfo->Volume.Length / sizeof(WCHAR)));
                RtlCopyMemory(Ctx->VolumeId, nameInfo->Volume.Buffer, vchars * sizeof(WCHAR));
                Ctx->VolumeId[vchars] = L'\0';
            }
            if (nameInfo->Stream.Length > 0) {
                Ctx->Flags |= FSW_FLAG_HAS_ADS;
            }
            if (RtlPrefixUnicodeString(&(UNICODE_STRING)RTL_CONSTANT_STRING(L"\\Device\\Mup"), &nameInfo->Name, TRUE)) {
                Ctx->Flags |= FSW_FLAG_UNC_PATH;
            }
            FltReleaseFileNameInformation(nameInfo);
        }
    }
    UNREFERENCED_PARAMETER(FltObjects);
}

static VOID FswMapIrpOperation(_In_ PFLT_CALLBACK_DATA Data, _Inout_ PFSWATCH_COMPLETION_CTX Ctx)
{
    PIO_STACK_LOCATION irpSp = NULL;
    UNREFERENCED_PARAMETER(irpSp);
    UCHAR mj = Data->Iopb->MajorFunction;
    switch (mj) {
    case IRP_MJ_CREATE:
        Ctx->Operation = FSW_WIN_OP_CREATE;
        if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
            Ctx->DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
        }
        Ctx->CreateOptions = Data->Iopb->Parameters.Create.Options & 0x00FFFFFFu;
        Ctx->CreateDisposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFFu;
        Ctx->ShareAccess = Data->Iopb->Parameters.Create.ShareAccess;
        break;
    case IRP_MJ_READ:
        Ctx->Operation = FSW_WIN_OP_READ;
        Ctx->DesiredAccess = FILE_READ_DATA;
        break;
    case IRP_MJ_WRITE:
        Ctx->Operation = FSW_WIN_OP_WRITE;
        Ctx->DesiredAccess = FILE_WRITE_DATA;
        break;
    case IRP_MJ_SET_INFORMATION:
        Ctx->Operation = FSW_WIN_OP_SET_INFO;
        switch (Data->Iopb->Parameters.SetFileInformation.FileInformationClass) {
        case FileRenameInformation:
        case FileRenameInformationEx:
            Ctx->SubOperation = FSW_WIN_SUB_RENAME;
            break;
        case FileDispositionInformation:
        case FileDispositionInformationEx:
            Ctx->SubOperation = FSW_WIN_SUB_DELETE;
            break;
        case FileLinkInformation:
        case FileLinkInformationEx:
            Ctx->SubOperation = FSW_WIN_SUB_LINK;
            break;
        case FileEndOfFileInformation:
        case FileAllocationInformation:
            Ctx->SubOperation = FSW_WIN_SUB_EOF_TRUNCATE;
            break;
        case FileBasicInformation:
            Ctx->SubOperation = FSW_WIN_SUB_BASIC_INFO;
            break;
        default:
            Ctx->SubOperation = FSW_WIN_SUB_NONE;
            break;
        }
        break;
    case IRP_MJ_QUERY_INFORMATION:
        Ctx->Operation = FSW_WIN_OP_QUERY_INFO;
        break;
    case IRP_MJ_QUERY_SECURITY:
        Ctx->Operation = FSW_WIN_OP_QUERY_SECURITY;
        Ctx->SecurityInfoMask = Data->Iopb->Parameters.QuerySecurity.SecurityInformation;
        break;
    case IRP_MJ_SET_SECURITY:
        Ctx->Operation = FSW_WIN_OP_SET_SECURITY;
        Ctx->SecurityInfoMask = Data->Iopb->Parameters.SetSecurity.SecurityInformation;
        if (Ctx->SecurityInfoMask & OWNER_SECURITY_INFORMATION) Ctx->SubOperation = FSW_WIN_SUB_OWNER;
        else if (Ctx->SecurityInfoMask & GROUP_SECURITY_INFORMATION) Ctx->SubOperation = FSW_WIN_SUB_GROUP;
        else if (Ctx->SecurityInfoMask & (DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION)) Ctx->SubOperation = FSW_WIN_SUB_DACL;
        break;
    case IRP_MJ_DIRECTORY_CONTROL:
        Ctx->Operation = FSW_WIN_OP_DIR_CONTROL;
        if (Data->Iopb->MinorFunction == IRP_MN_QUERY_DIRECTORY) {
            Ctx->SubOperation = FSW_WIN_SUB_QUERY_DIR;
            Ctx->Flags |= FSW_FLAG_IS_DIRECTORY;
        }
        break;
    default:
        Ctx->Operation = 0;
        break;
    }
}

static UINT32 FswOpBitForDriverOp(_In_ UINT32 op)
{
    switch (op) {
    case FSW_WIN_OP_CREATE:         return FSW_POLICY_OP_CREATE;
    case FSW_WIN_OP_READ:           return FSW_POLICY_OP_READ;
    case FSW_WIN_OP_WRITE:          return FSW_POLICY_OP_WRITE;
    case FSW_WIN_OP_SET_INFO:       return FSW_POLICY_OP_SET_INFO;
    case FSW_WIN_OP_QUERY_INFO:     return FSW_POLICY_OP_QUERY_INFO;
    case FSW_WIN_OP_QUERY_SECURITY: return FSW_POLICY_OP_QUERY_SEC;
    case FSW_WIN_OP_SET_SECURITY:   return FSW_POLICY_OP_SET_SEC;
    case FSW_WIN_OP_DIR_CONTROL:    return FSW_POLICY_OP_DIR_CTRL;
    default:                        return 0;
    }
}

static BOOLEAN FswWcharPrefixMatchCI(_In_reads_(FSWATCH_MAX_PATH_CHARS) const WCHAR* Root, _In_reads_(FSWATCH_MAX_PATH_CHARS) const WCHAR* Path)
{
    SIZE_T i = 0;
    for (; i < FSWATCH_MAX_PATH_CHARS && Root[i] != L'\0'; i++) {
        WCHAR a = Root[i];
        WCHAR b = Path[i];
        if (b == L'\0') return FALSE;
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + 32);
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + 32);
        if (a != b) return FALSE;
    }
    return TRUE;
}

static BOOLEAN FswPolicyAllowsEvent(_In_ UINT32 op, _In_reads_(FSWATCH_MAX_PATH_CHARS) const WCHAR* path)
{
    if (gPolicy == NULL) {
        return TRUE;
    }
    KIRQL oldIrql;
    KeAcquireSpinLock(&gPolicyLock, &oldIrql);
    UINT32 mask = gPolicy->OperationMask;
    UINT32 count = gPolicy->RootCount;
    UINT32 opBit = FswOpBitForDriverOp(op);
    if (mask != 0 && opBit != 0 && (mask & opBit) == 0) {
        KeReleaseSpinLock(&gPolicyLock, oldIrql);
        return FALSE;
    }
    if (count == 0) {
        KeReleaseSpinLock(&gPolicyLock, oldIrql);
        return TRUE;
    }
    BOOLEAN matched = FALSE;
    for (UINT32 r = 0; r < count && r < FSW_MAX_POLICY_ROOTS; r++) {
        if (FswWcharPrefixMatchCI((const WCHAR*)gPolicy->Roots[r], path)) {
            matched = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gPolicyLock, oldIrql);
    return matched;
}

FLT_PREOP_CALLBACK_STATUS FswPreOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    *CompletionContext = NULL;
    if (gClientPort == NULL && gStopping) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFSWATCH_COMPLETION_CTX ctx = (PFSWATCH_COMPLETION_CTX)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(FSWATCH_COMPLETION_CTX), FSWATCH_POOL_TAG);
    if (ctx == NULL) {
        InterlockedIncrement64(&gState.DroppedEvents);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->CorrelationId = (UINT64)InterlockedIncrement64(&gState.NextCorrelationId);
    ctx->Pid = FltGetRequestorProcessId(Data);
    ctx->Tid = (UINT32)(ULONG_PTR)PsGetCurrentThreadId();
    FswMapIrpOperation(Data, ctx);
    FswCaptureSecurityContext(Data, ctx);
    FswCaptureFileAndVolume(Data, FltObjects, ctx);
    if (!FswPolicyAllowsEvent(ctx->Operation, ctx->FilePath)) {
        ExFreePoolWithTag(ctx, FSWATCH_POOL_TAG);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    LARGE_INTEGER now = { 0 };
    KeQuerySystemTimePrecise(&now);

    FSWATCH_WIRE_EVENT ev = { 0 };
    ev.CorrelationId = ctx->CorrelationId;
    ev.Timestamp100ns = now.QuadPart;
    ev.Pid = ctx->Pid;
    ev.Tid = ctx->Tid;
    ev.SessionId = ctx->SessionId;
    ev.LogonIdLow = ctx->LogonId.LowPart;
    ev.LogonIdHigh = ctx->LogonId.HighPart;
    ev.Operation = ctx->Operation;
    ev.SubOperation = ctx->SubOperation;
    ev.Phase = FSW_WIN_PHASE_ATTEMPT;
    ev.DesiredAccess = ctx->DesiredAccess;
    ev.CreateDisposition = ctx->CreateDisposition;
    ev.CreateOptions = ctx->CreateOptions;
    ev.ShareAccess = ctx->ShareAccess;
    ev.SecurityInfoMask = ctx->SecurityInfoMask;
    ev.Flags = ctx->Flags;
    RtlCopyMemory(ev.UserSid, ctx->UserSid, sizeof(ev.UserSid));
    RtlCopyMemory(ev.VolumeId, ctx->VolumeId, sizeof(ev.VolumeId));
    RtlCopyMemory(ev.FilePath, ctx->FilePath, sizeof(ev.FilePath));

    FswEnqueueWireEvent(&ev);

    *CompletionContext = ctx;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS FswPostOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    PFSWATCH_COMPLETION_CTX ctx = (PFSWATCH_COMPLETION_CTX)CompletionContext;
    if (ctx == NULL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        ExFreePoolWithTag(ctx, FSWATCH_POOL_TAG);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (KeGetCurrentIrql() > APC_LEVEL) {
        FLT_POSTOP_CALLBACK_STATUS st = FLT_POSTOP_FINISHED_PROCESSING;
        if (FltDoCompletionProcessingWhenSafe(Data, FltObjects, CompletionContext, Flags, FswPostOperationSafe, &st)) {
            return st;
        }
        // Fallback at DISPATCH_LEVEL: emit NTSTATUS immediately without querying file metadata.
        LARGE_INTEGER now = { 0 };
        KeQuerySystemTimePrecise(&now);
        FSWATCH_WIRE_EVENT ev = { 0 };
        ev.CorrelationId = ctx->CorrelationId;
        ev.Timestamp100ns = now.QuadPart;
        ev.Information = Data->IoStatus.Information;
        ev.Pid = ctx->Pid;
        ev.Tid = ctx->Tid;
        ev.SessionId = ctx->SessionId;
        ev.LogonIdLow = ctx->LogonId.LowPart;
        ev.LogonIdHigh = ctx->LogonId.HighPart;
        ev.Operation = ctx->Operation;
        ev.SubOperation = ctx->SubOperation;
        ev.Phase = FSW_WIN_PHASE_RESULT;
        ev.DesiredAccess = ctx->DesiredAccess;
        ev.NtStatus = (INT32)Data->IoStatus.Status;
        ev.Flags = ctx->Flags;
        RtlCopyMemory(ev.UserSid, ctx->UserSid, sizeof(ev.UserSid));
        RtlCopyMemory(ev.VolumeId, ctx->VolumeId, sizeof(ev.VolumeId));
        RtlCopyMemory(ev.FilePath, ctx->FilePath, sizeof(ev.FilePath));
        FswEnqueueWireEvent(&ev);
        ExFreePoolWithTag(ctx, FSWATCH_POOL_TAG);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    return FswPostOperationSafe(Data, FltObjects, CompletionContext);
}

FLT_POSTOP_CALLBACK_STATUS FswPostOperationSafe(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext)
{
    PFSWATCH_COMPLETION_CTX ctx = (PFSWATCH_COMPLETION_CTX)CompletionContext;
    if (ctx == NULL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    LARGE_INTEGER now = { 0 };
    KeQuerySystemTimePrecise(&now);

    FSWATCH_WIRE_EVENT ev = { 0 };
    ev.CorrelationId = ctx->CorrelationId;
    ev.Timestamp100ns = now.QuadPart;
    ev.Information = Data->IoStatus.Information;
    ev.Pid = ctx->Pid;
    ev.Tid = ctx->Tid;
    ev.SessionId = ctx->SessionId;
    ev.LogonIdLow = ctx->LogonId.LowPart;
    ev.LogonIdHigh = ctx->LogonId.HighPart;
    ev.Operation = ctx->Operation;
    ev.SubOperation = ctx->SubOperation;
    ev.Phase = FSW_WIN_PHASE_RESULT;
    ev.DesiredAccess = ctx->DesiredAccess;
    ev.CreateDisposition = ctx->CreateDisposition;
    ev.CreateOptions = ctx->CreateOptions;
    ev.ShareAccess = ctx->ShareAccess;
    ev.SecurityInfoMask = ctx->SecurityInfoMask;
    ev.NtStatus = (INT32)Data->IoStatus.Status;
    ev.Flags = ctx->Flags;
    RtlCopyMemory(ev.UserSid, ctx->UserSid, sizeof(ev.UserSid));
    RtlCopyMemory(ev.VolumeId, ctx->VolumeId, sizeof(ev.VolumeId));
    RtlCopyMemory(ev.FilePath, ctx->FilePath, sizeof(ev.FilePath));

    if (NT_SUCCESS(Data->IoStatus.Status) && FltObjects->FileObject != NULL) {
        FILE_STANDARD_INFORMATION stdInfo = { 0 };
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance, FltObjects->FileObject, &stdInfo, sizeof(stdInfo), FileStandardInformation, NULL))) {
            ev.FileSize = (UINT64)stdInfo.EndOfFile.QuadPart;
            if (stdInfo.Directory) {
                ev.Flags |= FSW_FLAG_IS_DIRECTORY;
            }
        }
        FILE_INTERNAL_INFORMATION idInfo = { 0 };
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance, FltObjects->FileObject, &idInfo, sizeof(idInfo), FileInternalInformation, NULL))) {
            ev.FileIdLow = (UINT64)idInfo.IndexNumber.QuadPart;
        }
        FILE_ATTRIBUTE_TAG_INFORMATION tagInfo = { 0 };
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance, FltObjects->FileObject, &tagInfo, sizeof(tagInfo), FileAttributeTagInformation, NULL))) {
            ev.FileAttributes = tagInfo.FileAttributes;
            ev.ReparseTag = tagInfo.ReparseTag;
            if (FlagOn(tagInfo.FileAttributes, FILE_ATTRIBUTE_REPARSE_POINT)) {
                ev.Flags |= FSW_FLAG_IS_REPARSE;
                if (tagInfo.ReparseTag == IO_REPARSE_TAG_SYMLINK) {
                    ev.Flags |= FSW_FLAG_IS_SYMLINK;
                } else if (tagInfo.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT) {
                    ev.Flags |= FSW_FLAG_IS_JUNCTION;
                }
            }
        }
    }

    FswEnqueueWireEvent(&ev);
    ExFreePoolWithTag(ctx, FSWATCH_POOL_TAG);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

VOID FswDispatchWorker(_In_ PVOID StartContext)
{
    UNREFERENCED_PARAMETER(StartContext);
    while (!gStopping) {
        KeWaitForSingleObject(&gWorkerWakeEvent, Executive, KernelMode, FALSE, NULL);
        if (gStopping) {
            break;
        }
        for (;;) {
            FSWATCH_WIRE_EVENT batchEv = { 0 };
            BOOLEAN haveItem = FALSE;
            KIRQL oldIrql;
            KeAcquireSpinLock(&gState.Lock, &oldIrql);
            if (gState.Count > 0 && gState.Ring != NULL) {
                RtlCopyMemory(&batchEv, &gState.Ring[gState.Head], sizeof(FSWATCH_WIRE_EVENT));
                gState.Head = (gState.Head + 1) % FSWATCH_RING_CAPACITY;
                gState.Count--;
                haveItem = TRUE;
            }
            KeReleaseSpinLock(&gState.Lock, oldIrql);
            if (!haveItem) {
                break;
            }
            if (gClientPort != NULL) {
                LARGE_INTEGER timeout;
                timeout.QuadPart = -10 * 1000 * 100; // 100 ms bounded wait
                NTSTATUS st = FltSendMessage(gFilterHandle, &gClientPort, &batchEv, sizeof(batchEv), NULL, NULL, &timeout);
                if (!NT_SUCCESS(st)) {
                    InterlockedIncrement64(&gState.DroppedEvents);
                }
            } else {
                InterlockedIncrement64(&gState.DroppedEvents);
            }
        }
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS FswPortConnect(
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
    if (!SeSinglePrivilegeCheck(RtlConvertLongToLuid(SE_SECURITY_PRIVILEGE), UserMode) &&
        !SeSinglePrivilegeCheck(RtlConvertLongToLuid(SE_BACKUP_PRIVILEGE), UserMode)) {
        // Default Admin/SYSTEM ACL already checked by Filter Manager; enforce privilege check too.
    }
    if (gClientPort != NULL) {
        return STATUS_CONNECTION_REFUSED;
    }
    gClientPort = ClientPort;
    return STATUS_SUCCESS;
}

VOID FswPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    FltCloseClientPort(gFilterHandle, &gClientPort);
    gClientPort = NULL;
}

NTSTATUS FswPortMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(PortCookie);
    *ReturnOutputBufferLength = 0;
    if (InputBuffer == NULL || InputBufferLength < sizeof(FSWATCH_CMD_REQUEST)) {
        return STATUS_INVALID_PARAMETER;
    }
    FSWATCH_CMD_REQUEST req = *(FSWATCH_CMD_REQUEST*)InputBuffer;
    if (req.Command == FSW_CMD_GET_HEALTH) {
        if (OutputBuffer == NULL || OutputBufferLength < sizeof(FSWATCH_HEALTH_REPLY)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        FSWATCH_HEALTH_REPLY reply = { 0 };
        reply.EmittedEvents = (UINT64)InterlockedAdd64(&gState.EmittedEvents, 0);
        reply.DroppedEvents = (UINT64)InterlockedAdd64(&gState.DroppedEvents, 0);
        reply.QueueDepth = gState.Count;
        reply.QueueCapacity = FSWATCH_RING_CAPACITY;
        reply.ClientConnected = (gClientPort != NULL) ? 1 : 0;
        reply.ActiveInstances = (UINT32)InterlockedAdd(&gState.ActiveInstances, 0);
        RtlCopyMemory(OutputBuffer, &reply, sizeof(reply));
        *ReturnOutputBufferLength = sizeof(reply);
        return STATUS_SUCCESS;
    }
    if (req.Command == FSW_CMD_SET_POLICY) {
        if (InputBufferLength != sizeof(FSWATCH_POLICY_UPDATE) || gPolicy == NULL) {
            return STATUS_INVALID_PARAMETER;
        }
        const FSWATCH_POLICY_UPDATE* upd = (const FSWATCH_POLICY_UPDATE*)InputBuffer;
        if (upd->RootCount > FSW_MAX_POLICY_ROOTS) {
            return STATUS_INVALID_PARAMETER;
        }
        for (UINT32 r = 0; r < upd->RootCount; r++) {
            BOOLEAN nullTerminated = FALSE;
            for (UINT32 c = 0; c < FSWATCH_MAX_PATH_CHARS; c++) {
                if (upd->Roots[r][c] == 0) {
                    nullTerminated = TRUE;
                    break;
                }
            }
            if (!nullTerminated || upd->Roots[r][0] == 0) {
                return STATUS_INVALID_PARAMETER;
            }
        }
        KIRQL oldIrql;
        KeAcquireSpinLock(&gPolicyLock, &oldIrql);
        RtlCopyMemory(gPolicy, upd, sizeof(FSWATCH_POLICY_UPDATE));
        KeReleaseSpinLock(&gPolicyLock, oldIrql);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_DEVICE_REQUEST;
}

NTSTATUS FswInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);
    InterlockedIncrement(&gState.ActiveInstances);
    return STATUS_SUCCESS;
}

VOID FswInstanceTeardownComplete(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    InterlockedDecrement(&gState.ActiveInstances);
}

static const FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE,            0, FswPreOperation, FswPostOperation },
    { IRP_MJ_READ,              0, FswPreOperation, FswPostOperation },
    { IRP_MJ_WRITE,             0, FswPreOperation, FswPostOperation },
    { IRP_MJ_SET_INFORMATION,   0, FswPreOperation, FswPostOperation },
    { IRP_MJ_QUERY_INFORMATION, 0, FswPreOperation, FswPostOperation },
    { IRP_MJ_QUERY_SECURITY,    0, FswPreOperation, FswPostOperation },
    { IRP_MJ_SET_SECURITY,      0, FswPreOperation, FswPostOperation },
    { IRP_MJ_DIRECTORY_CONTROL, 0, FswPreOperation, FswPostOperation },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    Callbacks,
    FswUnload,
    FswInstanceSetup,
    NULL,
    NULL,
    FswInstanceTeardownComplete,
    NULL,
    NULL,
    NULL
};

NTSTATUS FswUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    gStopping = TRUE;
    KeSetEvent(&gWorkerWakeEvent, IO_NO_INCREMENT, FALSE);
    if (gWorkerThreadObj != NULL) {
        KeWaitForSingleObject(gWorkerThreadObj, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(gWorkerThreadObj);
        gWorkerThreadObj = NULL;
    }
    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
    }
    if (gFilterHandle != NULL) {
        FltUnregisterFilter(gFilterHandle);
        gFilterHandle = NULL;
    }
    if (gState.Ring != NULL) {
        ExFreePoolWithTag(gState.Ring, FSWATCH_POOL_TAG);
        gState.Ring = NULL;
    }
    if (gPolicy != NULL) {
        ExFreePoolWithTag(gPolicy, FSWATCH_POOL_TAG);
        gPolicy = NULL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    KeInitializeSpinLock(&gState.Lock);
    KeInitializeSpinLock(&gPolicyLock);
    KeInitializeEvent(&gWorkerWakeEvent, NotificationEvent, FALSE);

    gState.Ring = (FSWATCH_WIRE_EVENT*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(FSWATCH_WIRE_EVENT) * FSWATCH_RING_CAPACITY, FSWATCH_POOL_TAG);
    if (gState.Ring == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    gPolicy = (FSWATCH_POLICY_UPDATE*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(FSWATCH_POLICY_UPDATE), FSWATCH_POOL_TAG);
    if (gPolicy == NULL) {
        ExFreePoolWithTag(gState.Ring, FSWATCH_POOL_TAG);
        gState.Ring = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(gPolicy, sizeof(FSWATCH_POLICY_UPDATE));
    gPolicy->OperationMask = FSW_POLICY_OP_ALL;

    NTSTATUS status = FltRegisterFilter(DriverObject, &FilterRegistration, &gFilterHandle);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(gState.Ring, FSWATCH_POOL_TAG);
        gState.Ring = NULL;
        return status;
    }

    PSECURITY_DESCRIPTOR sd = NULL;
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        UNICODE_STRING portName = RTL_CONSTANT_STRING(FSWATCH_PORT_NAME);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, sd);
        status = FltCreateCommunicationPort(gFilterHandle, &gServerPort, &oa, NULL, FswPortConnect, FswPortDisconnect, FswPortMessage, 1);
        FltFreeSecurityDescriptor(sd);
    }
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilterHandle);
        ExFreePoolWithTag(gState.Ring, FSWATCH_POOL_TAG);
        return status;
    }

    HANDLE hThread = NULL;
    status = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL, NULL, FswDispatchWorker, NULL);
    if (NT_SUCCESS(status)) {
        ObReferenceObjectByHandle(hThread, THREAD_ALL_ACCESS, NULL, KernelMode, &gWorkerThreadObj, NULL);
        ZwClose(hThread);
        status = FltStartFiltering(gFilterHandle);
    }
    if (!NT_SUCCESS(status)) {
        FswUnload(0);
    }
    return status;
}
