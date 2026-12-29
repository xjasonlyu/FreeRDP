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

#include <freerdp/config.h>

#include <string.h>

#include <winpr/assert.h>
#include <winpr/cast.h>
#include <winpr/collections.h>
#include <winpr/stream.h>

#include <freerdp/freerdp.h>
#include <freerdp/multitransport.h>
#include <freerdp/channels/channels.h>
#include <freerdp/channels/drdynvc.h>
#include <freerdp/utils/drdynvc.h>
#include <freerdp/server/proxy/proxy_log.h>

#include "pf_client.h"
#include "pf_udp.h"

#define TAG PROXY_TAG("udp")

/* A drdynvc PDU has at most 1600 bytes, be generous but do not let a peer fill the memory */
#define PF_UDP_MAX_PDU (1024ull * 1024ull)
/* Tunnel PDUs that may wait for the Soft-Sync Request, or for a TCP message to complete */
#define PF_UDP_MAX_BACKLOG 4096ull

/* A dynamic channel message of the client in front, of which some DYNVC_DATA PDUs are missing */
typedef struct
{
	UINT64 remaining;
	BOOL onTunnel;
} pfUdpMessage;

struct pf_udp
{
	pClientContext* pc;
	pfUdpForwardFn forward;

	BOOL started;
	BOOL softSyncDone;
	wQueue* backlog;      /* wStream, PDUs from the tunnel that can not be forwarded yet */
	wHashTable* moved;    /* ids of the dynamic channels that live on the tunnel */
	wHashTable* messages; /* pfUdpMessage by channel id, what the client in front has begun */
	wStream* softSync; /* Soft-Sync Request, incomplete or waiting for the tunnel */
	BOOL softSyncRx;   /* fragments of the Soft-Sync Request are still arriving */
	BOOL softSyncBusy; /* the Soft-Sync Request waits for messages of the client in front */
	BOOL backPartial;  /* the client in front got only a part of a TCP message so far */
	wStream* frontPdu; /* PDU from the client in front */
	BOOL frontPartial;
};

WINPR_ATTR_NODISCARD
static rdpContext* udp_context(pfUdp* udp)
{
	WINPR_ASSERT(udp);
	WINPR_ASSERT(udp->pc);
	return &udp->pc->cctx.context;
}

static void udp_stream_release(void* obj)
{
	Stream_Release((wStream*)obj);
}

WINPR_ATTR_NODISCARD
static UINT32 udp_id_hash(const void* key)
{
	return (UINT32)(UINT_PTR)key;
}

WINPR_ATTR_NODISCARD
static BOOL udp_id_equals(const void* a, const void* b)
{
	return a == b;
}

/* Channel id 0 is valid, but a hash table does not take a nullptr as value */
WINPR_ATTR_NODISCARD
static void* udp_id_key(UINT32 id)
{
	return (void*)((UINT_PTR)id + 1u);
}

WINPR_ATTR_NODISCARD
static BOOL udp_is_moved(pfUdp* udp, UINT32 id)
{
	return HashTable_Contains(udp->moved, udp_id_key(id));
}

WINPR_ATTR_NODISCARD
static BOOL udp_set_moved(pfUdp* udp, UINT32 id)
{
	if (udp_is_moved(udp, id))
		return TRUE;
	PROXY_LOG_DBG(TAG, udp->pc, "dynamic channel %" PRIu32 " uses UDP", id);
	return HashTable_Insert(udp->moved, udp_id_key(id), udp_id_key(id));
}

/* The target opens or closes a channel, no message of the client in front continues on it */
static void udp_forget_message(pfUdp* udp, BYTE cmd, UINT32 id)
{
	if ((cmd == CREATE_REQUEST_PDU) || (cmd == CLOSE_REQUEST_PDU))
		HashTable_Remove(udp->messages, udp_id_key(id));
}

/* The header of a dynamic channel PDU. Returns FALSE for a PDU without a channel id. */
WINPR_ATTR_NODISCARD
static BOOL udp_parse_id(const BYTE* data, size_t size, BYTE* cmd, UINT32* id)
{
	WINPR_ASSERT(cmd);
	WINPR_ASSERT(id);
	*cmd = 0;
	*id = 0;
	if (size < 1)
		return FALSE;

	*cmd = data[0] >> 4;
	switch (*cmd)
	{
		case CREATE_REQUEST_PDU:
		case DATA_FIRST_PDU:
		case DATA_PDU:
		case CLOSE_REQUEST_PDU:
		case DATA_FIRST_COMPRESSED_PDU:
		case DATA_COMPRESSED_PDU:
			break;
		default:
			return FALSE;
	}

	const BYTE cbId = data[0] & 0x03;
	if (cbId == 3)
		return FALSE;
	const size_t len = 1ull << cbId;
	if (size < 1 + len)
		return FALSE;
	for (size_t x = 0; x < len; x++)
		*id |= ((UINT32)data[1 + x]) << (8 * x);
	return TRUE;
}

/* What is left of a message after its DYNVC_DATA_FIRST, data was checked by udp_parse_id */
WINPR_ATTR_NODISCARD
static UINT64 udp_parse_remaining(const BYTE* data, size_t size)
{
	const BYTE cbLen = (data[0] >> 2) & 0x03;
	if (cbLen == 3)
		return 0;
	const size_t offset = 1ull + (1ull << (data[0] & 0x03));
	const size_t len = 1ull << cbLen;
	if (size < offset + len)
		return 0;
	UINT64 total = 0;
	for (size_t x = 0; x < len; x++)
		total |= ((UINT64)data[offset + x]) << (8 * x);
	const size_t payload = size - offset - len;
	return (total > payload) ? total - payload : 0;
}

WINPR_ATTR_NODISCARD
static UINT32 udp_fragment_flags(size_t offset, size_t len, size_t total)
{
	UINT32 flags = 0;
	if (offset == 0)
		flags |= CHANNEL_FLAG_FIRST;
	if (offset + len == total)
		flags |= CHANNEL_FLAG_LAST;
	return flags;
}

/* Send a complete PDU to the target on TCP */
WINPR_ATTR_NODISCARD
static BOOL udp_send_tcp(pfUdp* udp, const BYTE* data, size_t size)
{
	freerdp* instance = udp_context(udp)->instance;
	WINPR_ASSERT(instance);
	WINPR_ASSERT(instance->SendChannelPacket);

	const UINT16 id = freerdp_channels_get_id_by_name(instance, DRDYNVC_SVC_CHANNEL_NAME);
	if ((id == 0) || (id == UINT16_MAX))
		return TRUE;

	for (size_t offset = 0; offset < size;)
	{
		const size_t len = MIN(size - offset, CHANNEL_CHUNK_LENGTH);
		if (!instance->SendChannelPacket(instance, id, size, udp_fragment_flags(offset, len, size),
		                                 &data[offset], len))
			return FALSE;
		offset += len;
	}
	return TRUE;
}

/* Forward a complete PDU from the tunnel to the client in front */
WINPR_ATTR_NODISCARD
static BOOL udp_forward_pdu(pfUdp* udp, wStream* s)
{
	const BYTE* data = Stream_Buffer(s);
	const size_t size = Stream_Length(s);

	BYTE cmd = 0;
	UINT32 id = 0;
	if (!udp_parse_id(data, size, &cmd, &id))
	{
		/* Capabilities and Soft-Sync only travel on the static channel */
		PROXY_LOG_ERR(TAG, udp->pc, "unexpected %s on the UDP tunnel",
		              drdynvc_get_packet_type(cmd));
		return FALSE;
	}

	udp_forget_message(udp, cmd, id);

	/* The target reads the channel where it writes it */
	if (!udp_set_moved(udp, id))
		return FALSE;

	for (size_t offset = 0; offset < size;)
	{
		const size_t len = MIN(size - offset, CHANNEL_CHUNK_LENGTH);
		if (!udp->forward(udp->pc, &data[offset], len, udp_fragment_flags(offset, len, size), size))
			return FALSE;
		offset += len;
	}
	return TRUE;
}

WINPR_ATTR_NODISCARD
static BOOL udp_soft_sync_negotiated(pfUdp* udp)
{
	const UINT32 flags =
	    freerdp_settings_get_uint32(udp_context(udp)->settings, FreeRDP_MultitransportFlags);
	return (flags & SOFTSYNC_TCP_TO_UDP) != 0;
}

/* [MS-RDPEDYC] 3.2.5.3.1: nothing is read from the tunnel before the Soft-Sync Request. A message
 * on the static channel must not be interrupted by another one either. */
WINPR_ATTR_NODISCARD
static BOOL udp_must_wait(pfUdp* udp)
{
	return udp->backPartial || (udp_soft_sync_negotiated(udp) && !udp->softSyncDone);
}

WINPR_ATTR_NODISCARD
static BOOL udp_flush_backlog(pfUdp* udp)
{
	BOOL rc = TRUE;
	while (rc && !udp_must_wait(udp))
	{
		wStream* s = Queue_Dequeue(udp->backlog);
		if (!s)
			break;
		rc = udp_forward_pdu(udp, s);
		Stream_Release(s);
	}
	return rc;
}

/* Takes ownership of the stream */
WINPR_ATTR_NODISCARD
static BOOL udp_on_tunnel_data(void* custom, UINT32 tunnelType, wStream* s)
{
	pfUdp* udp = custom;
	WINPR_ASSERT(udp);
	WINPR_ASSERT(s);
	WINPR_UNUSED(tunnelType);

	if (Stream_Length(s) == 0)
	{
		Stream_Release(s);
		return TRUE;
	}

	if (udp_must_wait(udp) || (Queue_Count(udp->backlog) > 0))
	{
		/* The data was acknowledged to the target already, it can not be dropped. There is no limit
		 * while only a message of the client in front is not out yet, however long that takes. */
		if ((!udp->softSyncBusy && (Queue_Count(udp->backlog) >= PF_UDP_MAX_BACKLOG)) ||
		    !Queue_Enqueue(udp->backlog, s))
		{
			PROXY_LOG_ERR(TAG, udp->pc, "too much UDP data is waiting, ending the session");
			Stream_Release(s);
			return FALSE;
		}
		return udp_flush_backlog(udp);
	}

	const BOOL rc = udp_forward_pdu(udp, s);
	Stream_Release(s);
	return rc;
}

WINPR_ATTR_NODISCARD
static BOOL udp_send_soft_sync_response(pfUdp* udp, BOOL accept)
{
	/* [MS-RDPEDYC] 2.2.5.2 DYNVC_SOFT_SYNC_RESPONSE, always on the static channel */
	BYTE buffer[10] = WINPR_C_ARRAY_INIT;
	wStream sbuffer = WINPR_C_ARRAY_INIT;
	wStream* s = Stream_StaticInit(&sbuffer, buffer, sizeof(buffer));

	Stream_Write_UINT8(s, SOFT_SYNC_RESPONSE_PDU << 4);
	Stream_Write_UINT8(s, 0); /* Pad */
	Stream_Write_UINT32(s, accept ? 1 : 0);
	if (accept)
		Stream_Write_UINT32(s, TUNNELTYPE_UDPFECR);
	return udp_send_tcp(udp, buffer, Stream_GetPosition(s));
}

/* [MS-RDPEDYC] 2.2.5.1 DYNVC_SOFT_SYNC_REQUEST, udp->softSync holds the complete PDU */
WINPR_ATTR_NODISCARD
static BOOL udp_process_soft_sync(pfUdp* udp)
{
	rdpContext* context = udp_context(udp);
	wStream sbuffer = WINPR_C_ARRAY_INIT;

	/* Length counts from the Length field on */
	wStream* s = Stream_StaticConstInit(&sbuffer, Stream_Buffer(udp->softSync),
	                                    Stream_GetPosition(udp->softSync));
	if (!Stream_CheckAndLogRequiredLength(TAG, s, 10))
		return FALSE;
	Stream_Seek(s, 2); /* header, Pad */
	const size_t available = Stream_GetRemainingLength(s);
	const UINT32 length = Stream_Get_UINT32(s);
	if ((length < 8) || (length > available))
	{
		PROXY_LOG_ERR(TAG, udp->pc, "invalid Soft-Sync Request length %" PRIu32, length);
		return FALSE;
	}
	const UINT16 flags = Stream_Get_UINT16(s);
	const UINT16 tunnels = Stream_Get_UINT16(s);
	size_t remaining = length - 8;

	const FreeRDP_MultitransportTunnelState state =
	    freerdp_multitransport_get_tunnel_state(context, TUNNELTYPE_UDPFECR);
	BOOL accept = (state == FREERDP_MULTITRANSPORT_TUNNEL_READY) && (flags & SOFT_SYNC_TCP_FLUSHED);
	if ((flags & SOFT_SYNC_TCP_FLUSHED) && (flags & SOFT_SYNC_CHANNEL_LIST_PRESENT))
	{
		const size_t lists = Stream_GetPosition(s);
		BOOL listed = FALSE;
		BOOL busy = FALSE;
		for (UINT16 x = 0; x < tunnels; x++)
		{
			if (remaining < 6)
				return FALSE;
			const UINT32 type = Stream_Get_UINT32(s);
			const UINT16 count = Stream_Get_UINT16(s);
			remaining -= 6;
			if (remaining / 4 < count)
				return FALSE;
			remaining -= 4ull * count;
			if (type == TUNNELTYPE_UDPFECR)
				listed = TRUE;
			Stream_Seek(s, 4ull * count);
		}

		/* The response must follow the Initiate Multitransport Response */
		if (listed && (state == FREERDP_MULTITRANSPORT_TUNNEL_PENDING))
		{
			PROXY_LOG_DBG(TAG, udp->pc, "UDP tunnel is not up yet, answering Soft-Sync later");
			return TRUE;
		}

		accept = accept && listed;
		if (!Stream_SetPosition(s, lists))
			return FALSE;
		for (UINT16 x = 0; accept && (x < tunnels); x++)
		{
			const UINT32 type = Stream_Get_UINT32(s);
			const UINT16 count = Stream_Get_UINT16(s);
			for (UINT16 y = 0; y < count; y++)
			{
				const UINT32 id = Stream_Get_UINT32(s);
				if (type != TUNNELTYPE_UDPFECR)
					continue;

				/* Like the drdynvc client: each channel moves between two of its messages, never
				 * within one. What was begun on TCP goes out there before the response. */
				const pfUdpMessage* message =
				    HashTable_GetItemValue(udp->messages, udp_id_key(id));
				if (message && !message->onTunnel)
					busy = TRUE;
				else if (!udp_set_moved(udp, id))
					return FALSE;
			}
		}

		if (busy)
		{
			if (!udp->softSyncBusy)
				PROXY_LOG_DBG(TAG, udp->pc, "a message is being sent, answering Soft-Sync later");
			udp->softSyncBusy = TRUE;
			return TRUE;
		}
	}

	Stream_Free(udp->softSync, TRUE);
	udp->softSync = nullptr;
	udp->softSyncBusy = FALSE;

	if (!udp_send_soft_sync_response(udp, accept))
		return FALSE;
	udp->softSyncDone = TRUE;
	if (accept)
		PROXY_LOG_INFO(TAG, udp->pc, "Soft-Sync done, %" PRIuz " dynamic channel(s) moved to UDP",
		               HashTable_Count(udp->moved));
	else
		PROXY_LOG_WARN(TAG, udp->pc, "Soft-Sync declined, all channels stay on TCP");
	return udp_flush_backlog(udp);
}

WINPR_ATTR_NODISCARD
static BOOL udp_on_tunnel_state(void* custom, UINT32 tunnelType,
                                FreeRDP_MultitransportTunnelState state)
{
	pfUdp* udp = custom;
	WINPR_ASSERT(udp);
	WINPR_UNUSED(tunnelType);

	PROXY_LOG_INFO(TAG, udp->pc, "UDP tunnel to the target is %s",
	               (state == FREERDP_MULTITRANSPORT_TUNNEL_READY) ? "ready" : "not available");
	if (udp->softSync && !udp->softSyncRx)
		return udp_process_soft_sync(udp);
	return TRUE;
}

BOOL pf_udp_check(pfUdp* udp)
{
	WINPR_ASSERT(udp);
	if (!udp->softSyncBusy || !udp->softSync || udp->softSyncRx)
		return TRUE;
	return udp_process_soft_sync(udp);
}

/* Forget the target, its dynamic channels and what it sent */
static void udp_reset_target(pfUdp* udp)
{
	WINPR_ASSERT(udp);
	udp->softSyncDone = FALSE;
	udp->softSyncRx = FALSE;
	udp->softSyncBusy = FALSE;
	udp->backPartial = FALSE;
	Stream_Free(udp->softSync, TRUE);
	udp->softSync = nullptr;
	HashTable_Clear(udp->moved);
	HashTable_Clear(udp->messages);

	wStream* s = nullptr;
	while ((s = Queue_Dequeue(udp->backlog)))
		Stream_Release(s);
}

static void udp_reset(pfUdp* udp)
{
	udp_reset_target(udp);
	udp->frontPartial = FALSE;
	Stream_ResetPosition(udp->frontPdu);
}

BOOL pf_udp_supported(void)
{
#if defined(WITH_RDPEUDP)
	return TRUE;
#else
	return FALSE;
#endif
}

BOOL pf_udp_disable(rdpSettings* settings)
{
	return freerdp_settings_set_bool(settings, FreeRDP_SupportMultitransport, FALSE) &&
	       freerdp_settings_set_bool(settings, FreeRDP_SupportMultitransportUdp, FALSE) &&
	       freerdp_settings_set_uint32(settings, FreeRDP_MultitransportFlags, 0);
}

BOOL pf_udp_enable(rdpSettings* settings)
{
	/* No TRANSPORT_TYPE_UDP_PREFERRED: that moves static channels into dynamic ones, which only
	 * a client that asked for it understands. */
	return freerdp_settings_set_bool(settings, FreeRDP_SupportMultitransport, TRUE) &&
	       freerdp_settings_set_bool(settings, FreeRDP_SupportMultitransportUdp, TRUE) &&
	       freerdp_settings_set_uint32(settings, FreeRDP_MultitransportFlags,
	                                   (UINT32)TRANSPORT_TYPE_UDP_FECR |
	                                       (UINT32)SOFTSYNC_TCP_TO_UDP);
}

BOOL pf_udp_start(pfUdp* udp)
{
	WINPR_ASSERT(udp);
	udp_reset(udp);

	const FreeRDP_MultitransportDvcCallbacks callbacks = {
		.TunnelDataReceived = udp_on_tunnel_data,
		.TunnelStateChanged = udp_on_tunnel_state,
		.DataOnTunnelThread = FALSE,
	};
	udp->started = freerdp_multitransport_set_dvc_callbacks(udp_context(udp), &callbacks, udp);
	return udp->started;
}

void pf_udp_stop(pfUdp* udp)
{
	if (!udp || !udp->started)
		return;
	udp->started = FALSE;
	if (!freerdp_multitransport_set_dvc_callbacks(udp_context(udp), nullptr, nullptr))
		PROXY_LOG_DBG(TAG, udp->pc, "no UDP tunnel hooks to remove");
	udp_reset(udp);
}

void pf_udp_redirect(pfUdp* udp)
{
	/* The old tunnel is gone already. The hooks stay: PostConnect, that calls pf_udp_start, does
	 * not run again for a session that is redirected once it is up. The client in front stays
	 * connected, so a message it has sent in part continues. */
	if (udp)
		udp_reset_target(udp);
}

pfUdpResult pf_udp_back_data(pfUdp* udp, const BYTE* data, size_t size, UINT32 flags,
                             size_t totalSize)
{
	WINPR_ASSERT(udp);
	WINPR_ASSERT(data || (size == 0));

	if ((flags & CHANNEL_FLAG_FIRST) && (size > 0))
	{
		BYTE cmd = 0;
		UINT32 id = 0;
		const BOOL haveId = udp_parse_id(data, size, &cmd, &id);

		if (haveId)
			udp_forget_message(udp, cmd, id);
		/* The id is used for a new channel, that one starts on TCP */
		if (haveId && (cmd == CREATE_REQUEST_PDU))
			HashTable_Remove(udp->moved, udp_id_key(id));

		if (cmd == SOFT_SYNC_REQUEST_PDU)
		{
			if (udp->softSyncRx || (totalSize > PF_UDP_MAX_PDU))
				return PF_UDP_ERROR;
			Stream_Free(udp->softSync, TRUE);
			udp->softSync = Stream_New(nullptr, MAX(size, totalSize));
			if (!udp->softSync)
				return PF_UDP_ERROR;
			udp->softSyncRx = TRUE;
		}
	}

	if (!udp->softSyncRx)
	{
		udp->backPartial = (flags & CHANNEL_FLAG_LAST) == 0;
		return PF_UDP_PASS;
	}

	/* The client in front never negotiated Soft-Sync, it must not see the request */
	if (size > Stream_GetRemainingCapacity(udp->softSync))
		return PF_UDP_ERROR;
	Stream_Write(udp->softSync, data, size);
	if (flags & CHANNEL_FLAG_LAST)
	{
		udp->softSyncRx = FALSE;
		if (!udp_process_soft_sync(udp))
			return PF_UDP_ERROR;
	}
	return PF_UDP_HANDLED;
}

BOOL pf_udp_back_forwarded(pfUdp* udp)
{
	WINPR_ASSERT(udp);
	return udp_flush_backlog(udp);
}

WINPR_ATTR_NODISCARD
static BOOL udp_route_front_pdu(pfUdp* udp, const BYTE* data, size_t size)
{
	BYTE cmd = 0;
	UINT32 id = 0;
	if (!udp_parse_id(data, size, &cmd, &id))
		return udp_send_tcp(udp, data, size);

	/* All PDUs of a message take the same way, see drdynvc_write_data and drdynvc_send_on. The
	 * length of a compressed message is not that of its PDUs, they are not followed. */
	pfUdpMessage* message = HashTable_GetItemValue(udp->messages, udp_id_key(id));
	if (message && (cmd == DATA_PDU))
	{
		const size_t payload = size - 1ull - (1ull << (data[0] & 0x03));
		const BOOL onTunnel = message->onTunnel;
		if (message->remaining > payload)
			message->remaining -= payload;
		else
			HashTable_Remove(udp->messages, udp_id_key(id));

		if (!onTunnel)
			return udp_send_tcp(udp, data, size);
		if (freerdp_multitransport_send_dvc(udp_context(udp), TUNNELTYPE_UDPFECR, data, size))
			return TRUE;

		PROXY_LOG_ERR(TAG, udp->pc,
		              "the UDP tunnel failed in the middle of a message, ending the session");
		freerdp_set_last_error_if_not(udp_context(udp), FREERDP_ERROR_CONNECT_TRANSPORT_FAILED);
		return FALSE;
	}
	HashTable_Remove(udp->messages, udp_id_key(id));

	/* A tunnel that is gone falls back to TCP */
	const BOOL onTunnel =
	    udp_is_moved(udp, id) &&
	    freerdp_multitransport_send_dvc(udp_context(udp), TUNNELTYPE_UDPFECR, data, size);

	const UINT64 remaining = (cmd == DATA_FIRST_PDU) ? udp_parse_remaining(data, size) : 0;
	if (remaining > 0)
	{
		message = calloc(1, sizeof(pfUdpMessage));
		if (!message)
			return FALSE;
		message->remaining = remaining;
		message->onTunnel = onTunnel;
		if (!HashTable_Insert(udp->messages, udp_id_key(id), message))
		{
			free(message);
			return FALSE;
		}
	}
	return onTunnel || udp_send_tcp(udp, data, size);
}

BOOL pf_udp_front_data(pfUdp* udp, const BYTE* data, size_t size, UINT32 flags, size_t totalSize)
{
	WINPR_ASSERT(udp);
	WINPR_ASSERT(data || (size == 0));

	const BOOL first = (flags & CHANNEL_FLAG_FIRST) != 0;
	const BOOL last = (flags & CHANNEL_FLAG_LAST) != 0;

	if (first == udp->frontPartial)
	{
		PROXY_LOG_ERR(TAG, udp->pc, "invalid fragment of a drdynvc message from the client");
		return FALSE;
	}

	if (first && last)
		return udp_route_front_pdu(udp, data, size);

	if (first)
		Stream_ResetPosition(udp->frontPdu);
	if ((Stream_GetPosition(udp->frontPdu) + size > MIN(totalSize, PF_UDP_MAX_PDU)) ||
	    !Stream_EnsureRemainingCapacity(udp->frontPdu, size))
	{
		PROXY_LOG_ERR(TAG, udp->pc, "drdynvc message from the client is too long");
		return FALSE;
	}
	Stream_Write(udp->frontPdu, data, size);
	udp->frontPartial = !last;
	if (!last)
		return TRUE;
	return udp_route_front_pdu(udp, Stream_Buffer(udp->frontPdu),
	                           Stream_GetPosition(udp->frontPdu));
}

pfUdp* pf_udp_new(pClientContext* pc, pfUdpForwardFn forward)
{
	WINPR_ASSERT(pc);
	WINPR_ASSERT(forward);

	pfUdp* udp = calloc(1, sizeof(pfUdp));
	if (!udp)
		return nullptr;
	udp->pc = pc;
	udp->forward = forward;
	udp->frontPdu = Stream_New(nullptr, 2 * CHANNEL_CHUNK_LENGTH);
	udp->backlog = Queue_New(FALSE, -1, -1);
	udp->moved = HashTable_New(FALSE);
	udp->messages = HashTable_New(FALSE);
	if (!udp->frontPdu || !udp->backlog || !udp->moved || !udp->messages)
		goto fail;
	Queue_Object(udp->backlog)->fnObjectFree = udp_stream_release;
	if (!HashTable_SetHashFunction(udp->moved, udp_id_hash))
		goto fail;
	HashTable_KeyObject(udp->moved)->fnObjectEquals = udp_id_equals;
	if (!HashTable_SetHashFunction(udp->messages, udp_id_hash))
		goto fail;
	HashTable_KeyObject(udp->messages)->fnObjectEquals = udp_id_equals;
	HashTable_ValueObject(udp->messages)->fnObjectFree = free;
	return udp;

fail:
	WINPR_PRAGMA_DIAG_PUSH
	WINPR_PRAGMA_DIAG_IGNORED_MISMATCHED_DEALLOC
	pf_udp_free(udp);
	WINPR_PRAGMA_DIAG_POP
	return nullptr;
}

void pf_udp_free(pfUdp* udp)
{
	if (!udp)
		return;
	Stream_Free(udp->softSync, TRUE);
	Stream_Free(udp->frontPdu, TRUE);
	Queue_Free(udp->backlog);
	HashTable_Free(udp->moved);
	HashTable_Free(udp->messages);
	free(udp);
}
