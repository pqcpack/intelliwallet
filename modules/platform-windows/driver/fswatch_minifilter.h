#pragma once

#ifdef _KERNEL_MODE
#include <fltKernel.h>
#else
#include <stdint.h>
#endif

#define FSWATCH_PORT_NAME           L"\\FSWatchFilterPort"
#define FSWATCH_POOL_TAG            'wsFs'
#define FSWATCH_MAX_PATH_CHARS      512
#define FSWATCH_MAX_VOLUME_CHARS    64
#define FSWATCH_MAX_SID_CHARS       96
#define FSWATCH_RING_CAPACITY       4096

// Event phases
#define FSW_WIN_PHASE_ATTEMPT       1
#define FSW_WIN_PHASE_RESULT        2

// Major / canonical operation identifiers
#define FSW_WIN_OP_CREATE           1
#define FSW_WIN_OP_READ             2
#define FSW_WIN_OP_WRITE            3
#define FSW_WIN_OP_SET_INFO         4
#define FSW_WIN_OP_QUERY_INFO       5
#define FSW_WIN_OP_QUERY_SECURITY   6
#define FSW_WIN_OP_SET_SECURITY     7
#define FSW_WIN_OP_DIR_CONTROL      8

// Sub-operation / info classes
#define FSW_WIN_SUB_NONE            0
#define FSW_WIN_SUB_RENAME          1
#define FSW_WIN_SUB_DELETE          2
#define FSW_WIN_SUB_LINK            3
#define FSW_WIN_SUB_BASIC_INFO      4
#define FSW_WIN_SUB_EOF_TRUNCATE    5
#define FSW_WIN_SUB_QUERY_DIR       6
#define FSW_WIN_SUB_DACL            7
#define FSW_WIN_SUB_OWNER           8
#define FSW_WIN_SUB_GROUP           9

// Flags on FSWATCH_WIRE_EVENT.Flags
#define FSW_FLAG_IMPERSONATING      0x00000001u
#define FSW_FLAG_IS_DIRECTORY       0x00000002u
#define FSW_FLAG_IS_REPARSE         0x00000004u
#define FSW_FLAG_IS_SYMLINK         0x00000008u
#define FSW_FLAG_IS_JUNCTION        0x00000010u
#define FSW_FLAG_HAS_ADS            0x00000020u
#define FSW_FLAG_UNC_PATH           0x00000040u

// Commands sent via FilterSendMessage from Go service
#define FSW_CMD_GET_HEALTH          1
#define FSW_CMD_SET_HEARTBEAT       2
#define FSW_CMD_SET_POLICY          3

#define FSW_MAX_POLICY_ROOTS        32

// IRP callback bitmask corresponding directly to Minifilter callbacks
#define FSW_POLICY_OP_CREATE        0x00000001u
#define FSW_POLICY_OP_READ          0x00000002u
#define FSW_POLICY_OP_WRITE         0x00000004u
#define FSW_POLICY_OP_SET_INFO      0x00000008u
#define FSW_POLICY_OP_QUERY_INFO    0x00000010u
#define FSW_POLICY_OP_QUERY_SEC     0x00000020u
#define FSW_POLICY_OP_SET_SEC       0x00000040u
#define FSW_POLICY_OP_DIR_CTRL      0x00000080u
#define FSW_POLICY_OP_ALL           0x000000FFu

#pragma pack(push, 1)
typedef struct _FSWATCH_POLICY_UPDATE {
    uint32_t Command;
    uint32_t Version;
    uint32_t OperationMask;
    uint32_t RootCount;
    uint16_t Roots[FSW_MAX_POLICY_ROOTS][FSWATCH_MAX_PATH_CHARS];
} FSWATCH_POLICY_UPDATE, *PFSWATCH_POLICY_UPDATE;
typedef struct _FSWATCH_WIRE_EVENT {
    uint64_t CorrelationId;
    int64_t  Timestamp100ns;
    uint64_t FileIdLow;
    uint64_t FileIdHigh;
    uint64_t FileSize;
    uint64_t Information;
    uint32_t Pid;
    uint32_t Tid;
    uint32_t SessionId;
    uint32_t LogonIdLow;
    int32_t  LogonIdHigh;
    uint32_t Operation;
    uint32_t SubOperation;
    uint32_t Phase;
    uint32_t DesiredAccess;
    uint32_t CreateDisposition;
    uint32_t CreateOptions;
    uint32_t ShareAccess;
    uint32_t FileAttributes;
    uint32_t ReparseTag;
    uint32_t SecurityInfoMask;
    int32_t  NtStatus;
    uint32_t Flags;
    uint32_t Reserved;
    char     UserSid[FSWATCH_MAX_SID_CHARS];
    uint16_t VolumeId[FSWATCH_MAX_VOLUME_CHARS];
    uint16_t FilePath[FSWATCH_MAX_PATH_CHARS];
} FSWATCH_WIRE_EVENT, *PFSWATCH_WIRE_EVENT;

typedef struct _FSWATCH_CMD_REQUEST {
    uint32_t Command;
    uint32_t Reserved;
} FSWATCH_CMD_REQUEST;

typedef struct _FSWATCH_HEALTH_REPLY {
    uint64_t EmittedEvents;
    uint64_t DroppedEvents;
    uint32_t QueueDepth;
    uint32_t QueueCapacity;
    uint32_t ClientConnected;
    uint32_t ActiveInstances;
} FSWATCH_HEALTH_REPLY;
#pragma pack(pop)
