#ifndef CMACSOC_BRIDGE_H
#define CMACSOC_BRIDGE_H

#include <bsm/libbsm.h>

pid_t macsoc_pid_from_audit_token(audit_token_t token);

#endif
