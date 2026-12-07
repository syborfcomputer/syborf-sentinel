/*
 * Syborf Sentinel™ — Shared Kernel-User Telemetry Contract (Milestone 1.3)
 *
 * Strictly fixed-width, bounded structures exchanged over the Filter Manager
 * communication port. Zero untrusted file contents are ever parsed in Ring 0.
 */

#ifndef SYBORF_SENTINEL_SENSOR_SHARED_H
#define SYBORF_SENTINEL_SENSOR_SHARED_H

#ifdef _KERNEL_MODE
#include <ntdef.h>
#else
#include <stdint.h>
#endif

#define SENTINEL_PORT_NAME L"\\SyborfSentinelPort"
#define SENTINEL_SENSOR_PROTOCOL_VERSION 1u
#define SENTINEL_MAX_PATH_CHARS 260u
#define SENTINEL_MAX_CMDLINE_CHARS 512u

typedef enum _SENTINEL_EVENT_KIND {
    SentinelEventProcessCreate = 1,
    SentinelEventProcessExit   = 2,
    SentinelEventImageLoad     = 3,
    SentinelEventFileCreate    = 4,
    SentinelEventFileRename    = 5
} SENTINEL_EVENT_KIND;

typedef struct _SENTINEL_EVENT_HEADER {
    unsigned int Version;
    unsigned int Kind;
    unsigned int PayloadBytes;
    unsigned int ProcessId;
    unsigned int ParentProcessId;
    unsigned long long Timestamp100ns;
} SENTINEL_EVENT_HEADER, *PSENTINEL_EVENT_HEADER;

typedef struct _SENTINEL_PROCESS_EVENT {
    SENTINEL_EVENT_HEADER Header;
    unsigned short ImagePathChars;
    unsigned short CommandLineChars;
    unsigned short ImagePath[SENTINEL_MAX_PATH_CHARS];
    unsigned short CommandLine[SENTINEL_MAX_CMDLINE_CHARS];
} SENTINEL_PROCESS_EVENT, *PSENTINEL_PROCESS_EVENT;

typedef struct _SENTINEL_FILE_EVENT {
    SENTINEL_EVENT_HEADER Header;
    unsigned int DesiredAccess;
    unsigned int CreateDisposition;
    unsigned short FilePathChars;
    unsigned short TargetPathChars;
    unsigned short FilePath[SENTINEL_MAX_PATH_CHARS];
    unsigned short TargetPath[SENTINEL_MAX_PATH_CHARS];
} SENTINEL_FILE_EVENT, *PSENTINEL_FILE_EVENT;

#endif /* SYBORF_SENTINEL_SENSOR_SHARED_H */
