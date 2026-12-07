/*
 * Syborf Sentinel™ — Event Collector & Telemetry Adapter Interfaces
 *
 * Bridges raw kernel Minifilter / ETW records to normalized user-mode
 * SecurityEvent pipelines over authenticated Filter Manager IPC ports.
 */

#ifndef SYBORF_SENTINEL_EVENT_COLLECTOR_H
#define SYBORF_SENTINEL_EVENT_COLLECTOR_H

#include "sentinel_sensor_shared.h"

typedef struct _SENTINEL_COLLECTOR_STATS {
    unsigned long long EventsCollected;
    unsigned long long EventsForwarded;
    unsigned long long EventsDroppedBackpressure;
    unsigned long long IpcErrors;
} SENTINEL_COLLECTOR_STATS, *PSENTINEL_COLLECTOR_STATS;

typedef int (*SENTINEL_TELEMETRY_SINK_FN)(
    const SENTINEL_EVENT_HEADER* Header,
    const void* Payload,
    unsigned int PayloadBytes,
    void* UserContext);

typedef struct _SENTINEL_TELEMETRY_ADAPTER {
    SENTINEL_TELEMETRY_SINK_FN SinkCallback;
    void* UserContext;
    SENTINEL_COLLECTOR_STATS Stats;
    unsigned int RequireAdminOrSystemAcl;
} SENTINEL_TELEMETRY_ADAPTER, *PSENTINEL_TELEMETRY_ADAPTER;

#endif /* SYBORF_SENTINEL_EVENT_COLLECTOR_H */
