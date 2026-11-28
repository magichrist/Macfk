/*
 * macsoc_bridge.c — C bridge for Endpoint Security data types.
 *
 * audit_token_to_pid() lives in <bsm/libbsm.h> and is part of libSystem, so no
 * extra linking is needed. SwiftPM exposes this target's public header to
 * Swift as the `CMacsocBridge` module.
 */

#include "CMacsocBridge.h"

pid_t macsoc_pid_from_audit_token(audit_token_t token) {
    return audit_token_to_pid(token);
}
