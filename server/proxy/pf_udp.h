/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * FreeRDP Proxy Server, UDP multitransport towards the target
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef FREERDP_SERVER_PROXY_PFUDP_H
#define FREERDP_SERVER_PROXY_PFUDP_H

#include <winpr/wtypes.h>
#include <freerdp/settings.h>
#include <freerdp/server/proxy/proxy_context.h>

/*
 * The client in front of the proxy speaks TCP only, the target sends its dynamic channels over
 * UDP. The proxy ends the multitransport part of the protocol: it answers the Soft-Sync Request,
 * and moves drdynvc PDUs between the UDP tunnel (target side) and the drdynvc static channel
 * (client side).
 *
 * Towards the target it behaves like the drdynvc client (channels/drdynvc/client).
 *
 * Except for pf_udp_new and pf_udp_free everything runs on the thread of the proxy's client, which
 * runs freerdp_check_event_handles(). There is no locking.
 */
typedef struct pf_udp pfUdp;

typedef enum
{
	PF_UDP_PASS,    /* not handled here, forward as usual */
	PF_UDP_HANDLED, /* consumed */
	PF_UDP_ERROR    /* end the session */
} pfUdpResult;

/* Hands a fragment of a drdynvc message from the target to the client in front */
typedef BOOL (*pfUdpForwardFn)(pClientContext* pc, const BYTE* data, size_t size, UINT32 flags,
                               size_t totalSize);

void pf_udp_free(pfUdp* udp);

WINPR_ATTR_MALLOC(pf_udp_free, 1)
WINPR_ATTR_NODISCARD
pfUdp* pf_udp_new(pClientContext* pc, pfUdpForwardFn forward);

/* TRUE if this build can do UDP */
WINPR_ATTR_NODISCARD BOOL pf_udp_supported(void);

/* Never offer UDP to the client in front */
WINPR_ATTR_NODISCARD BOOL pf_udp_disable(rdpSettings* settings);

/* Advertise reliable UDP and Soft-Sync to the target */
WINPR_ATTR_NODISCARD BOOL pf_udp_enable(rdpSettings* settings);

/* Start and stop receiving from the tunnel */
WINPR_ATTR_NODISCARD BOOL pf_udp_start(pfUdp* udp);
void pf_udp_stop(pfUdp* udp);

/* The connection moves on to another target, keep receiving if started */
void pf_udp_redirect(pfUdp* udp);

/* A drdynvc fragment from the target arrived on TCP. After forwarding a fragment that was
 * PF_UDP_PASS call pf_udp_back_forwarded. */
WINPR_ATTR_NODISCARD pfUdpResult pf_udp_back_data(pfUdp* udp, const BYTE* data, size_t size,
                                                  UINT32 flags, size_t totalSize);
WINPR_ATTR_NODISCARD BOOL pf_udp_back_forwarded(pfUdp* udp);

/* A drdynvc fragment from the client in front. Always consumed. */
WINPR_ATTR_NODISCARD BOOL pf_udp_front_data(pfUdp* udp, const BYTE* data, size_t size, UINT32 flags,
                                            size_t totalSize);

/* Answers a Soft-Sync Request that had to wait. Call it after pf_udp_front_data, without holding a
 * lock the client in front might need. */
WINPR_ATTR_NODISCARD BOOL pf_udp_check(pfUdp* udp);

#endif /* FREERDP_SERVER_PROXY_PFUDP_H */
