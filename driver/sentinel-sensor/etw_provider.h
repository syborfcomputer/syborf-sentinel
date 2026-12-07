/*
 * Syborf Sentinel™ — ETW Provider Interface (Milestone 1.3)
 *
 * Defines the TraceLogging / EventRegister provider contract used by the
 * kernel sensor and user-mode telemetry adapters for structured ETW emission.
 */

#ifndef SYBORF_SENTINEL_ETW_PROVIDER_H
#define SYBORF_SENTINEL_ETW_PROVIDER_H

#include "sentinel_sensor_shared.h"

/* {B4A8E210-7C4F-4E31-9B12-5A8D7F10C3E1} */
#define SENTINEL_ETW_PROVIDER_GUID_INIT \
    { 0xb4a8e210u, 0x7c4f, 0x4e31, { 0x9b, 0x12, 0x5a, 0x8d, 0x7f, 0x10, 0xc3, 0xe1 } }

#define SENTINEL_ETW_KEYWORD_PROCESS  0x00000001ULL
#define SENTINEL_ETW_KEYWORD_FILE     0x00000002ULL
#define SENTINEL_ETW_KEYWORD_IMAGE    0x00000004ULL
#define SENTINEL_ETW_KEYWORD_ALERT    0x00000008ULL

typedef struct _SENTINEL_ETW_PROVIDER_CONTEXT {
    unsigned long long RegHandle;
    unsigned long long EnabledKeywords;
    unsigned char      EnabledLevel;
    unsigned char      IsRegistered;
} SENTINEL_ETW_PROVIDER_CONTEXT, *PSENTINEL_ETW_PROVIDER_CONTEXT;

int SentinelEtwInitialize(PSENTINEL_ETW_PROVIDER_CONTEXT Ctx);
int SentinelEtwEmitProcessEvent(
    PSENTINEL_ETW_PROVIDER_CONTEXT Ctx,
    const SENTINEL_PROCESS_EVENT* Event);
int SentinelEtwEmitFileEvent(
    PSENTINEL_ETW_PROVIDER_CONTEXT Ctx,
    const SENTINEL_FILE_EVENT* Event);
void SentinelEtwShutdown(PSENTINEL_ETW_PROVIDER_CONTEXT Ctx);

#endif /* SYBORF_SENTINEL_ETW_PROVIDER_H */
