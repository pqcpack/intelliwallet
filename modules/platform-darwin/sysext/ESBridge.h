#ifndef FSWATCH_ES_BRIDGE_H
#define FSWATCH_ES_BRIDGE_H

#include <stdint.h>

#define FSW_ES_MAX_PATH      512
#define FSW_ES_MAX_SIGNING   128
#define FSW_ES_MAX_TEAM      32
#define FSW_ES_MAX_CDHASH    65
#define FSW_ES_MAX_REMOTE_IP 64
#define FSW_ES_MAX_USER      64
#define FSW_ES_RING_CAP      4096

#define FSW_ES_PHASE_ATTEMPT 1
#define FSW_ES_PHASE_RESULT  2

// Canonical ES wire event types mapped cleanly to Go contracts
#define FSW_ES_OP_AUTH_OPEN          1
#define FSW_ES_OP_AUTH_CREATE        2
#define FSW_ES_OP_AUTH_READDIR       3
#define FSW_ES_OP_AUTH_READLINK      4
#define FSW_ES_OP_AUTH_RENAME        5
#define FSW_ES_OP_AUTH_UNLINK        6
#define FSW_ES_OP_AUTH_SETACL        7
#define FSW_ES_OP_AUTH_TRUNCATE      8
#define FSW_ES_OP_AUTH_CLONE         9
#define FSW_ES_OP_AUTH_COPYFILE      10
#define FSW_ES_OP_AUTH_EXEC          11
#define FSW_ES_OP_NOTIFY_OPEN        101
#define FSW_ES_OP_NOTIFY_CREATE      102
#define FSW_ES_OP_NOTIFY_READDIR     103
#define FSW_ES_OP_NOTIFY_READLINK    104
#define FSW_ES_OP_NOTIFY_RENAME      105
#define FSW_ES_OP_NOTIFY_UNLINK      106
#define FSW_ES_OP_NOTIFY_SETACL      107
#define FSW_ES_OP_NOTIFY_TRUNCATE    108
#define FSW_ES_OP_NOTIFY_CLONE       109
#define FSW_ES_OP_NOTIFY_COPYFILE    110
#define FSW_ES_OP_NOTIFY_EXEC        111
#define FSW_ES_OP_NOTIFY_SETMODE     112
#define FSW_ES_OP_NOTIFY_SETOWNER    113
#define FSW_ES_OP_NOTIFY_SETFLAGS    114
#define FSW_ES_OP_NOTIFY_SETEXTATTR  115
#define FSW_ES_OP_NOTIFY_WRITE       116
#define FSW_ES_OP_NOTIFY_CLOSE       117
#define FSW_ES_OP_NOTIFY_SSH_LOGIN   201
#define FSW_ES_OP_NOTIFY_SSH_LOGOUT  202
#define FSW_ES_OP_NOTIFY_AUTH        203

#pragma pack(push, 1)
typedef struct _FSWatchESWireEvent {
    uint64_t SeqNum;
    uint64_t GlobalSeqNum;
    int64_t  TimestampSec;
    int64_t  TimestampNsec;
    int64_t  ProcStartSec;
    int64_t  ProcStartNsec;
    uint64_t DeadlineMach;
    uint32_t EventCode;
    uint32_t Phase;
    uint32_t RequestedFlags;
    uint32_t Mode;
    uint32_t PID;
    uint32_t PPID;
    uint32_t OriginalPPID;
    int32_t  PIDVersion;
    uint32_t UID;
    uint32_t EUID;
    uint32_t GID;
    uint32_t EGID;
    uint32_t AuditUID;
    uint32_t SessionID;
    uint32_t ResponsiblePID;
    int32_t  ResponsiblePIDVersion;
    uint32_t CodesigningFlags;
    uint8_t  IsPlatformBinary;
    uint8_t  IsESClient;
    uint8_t  HasRemoteIP;
    uint8_t  Reserved;
    uint64_t DroppedCount;
    char     Executable[FSW_ES_MAX_PATH];
    char     Path[FSW_ES_MAX_PATH];
    char     NewPath[FSW_ES_MAX_PATH];
    char     SigningID[FSW_ES_MAX_SIGNING];
    char     TeamID[FSW_ES_MAX_TEAM];
    char     CDHash[FSW_ES_MAX_CDHASH];
    char     RemoteIP[FSW_ES_MAX_REMOTE_IP];
    char     Username[FSW_ES_MAX_USER];
    uint8_t  TailPad[7];
} FSWatchESWireEvent;

#define FSW_ES_MAX_POLICY_ROOTS  32
#define FSW_ES_POLICY_MAGIC      0x46535750u
#define FSW_ES_SUB_OPEN          0x00000001u
#define FSW_ES_SUB_CREATE        0x00000002u
#define FSW_ES_SUB_READDIR       0x00000004u
#define FSW_ES_SUB_RENAME        0x00000008u
#define FSW_ES_SUB_UNLINK        0x00000010u
#define FSW_ES_SUB_SETACL        0x00000020u
#define FSW_ES_SUB_TRUNCATE      0x00000040u
#define FSW_ES_SUB_COPY_CLONE    0x00000080u
#define FSW_ES_SUB_EXEC          0x00000100u
#define FSW_ES_SUB_META_SECURITY 0x00000200u
#define FSW_ES_SUB_WRITE         0x00000400u
#define FSW_ES_SUB_ALL           0x000007FFu

typedef struct _FSWatchESPolicyUpdate {
    uint32_t Magic;
    uint32_t Version;
    uint32_t SubscriptionMask;
    uint32_t RootCount;
    char     Roots[FSW_ES_MAX_POLICY_ROOTS][FSW_ES_MAX_PATH];
} FSWatchESPolicyUpdate;
#pragma pack(pop)

int fswatch_es_start(const char *socket_path, const char *expected_team_id);
void fswatch_es_stop(void);
uint64_t fswatch_es_dropped_count(void);

#endif
