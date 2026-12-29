/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * What the module's workers do (§11.10): the event tessera:tessera_work.
 * `tess-tools check-trace` holds it against the rules of tess_core::queues.
 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM tessera

#if !defined(_TESSERA_TRACE_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TESSERA_TRACE_H

#include <linux/tracepoint.h>

#ifndef _TESSERA_TRACE_DID
#define _TESSERA_TRACE_DID
enum tess_did {
	TESS_DID_QUEUE,		/* `id` is queued on `queue` */
	TESS_DID_START,		/* this thread runs it */
	TESS_DID_LEAVE,		/* it leaves its worker, to run again */
	TESS_DID_WAIT,		/* this thread waits for a `work` */
	TESS_DID_GO,		/* no more */
	TESS_DID_END,		/* `id` is done */
};
#endif

TRACE_EVENT(tessera_work,
	TP_PROTO(u32 did, u32 work, u32 queue, u64 id),
	TP_ARGS(did, work, queue, id),
	TP_STRUCT__entry(
		__field(u32, did)
		__field(u32, work)
		__field(u32, queue)
		__field(u64, id)
	),
	TP_fast_assign(
		__entry->did = did;
		__entry->work = work;
		__entry->queue = queue;
		__entry->id = id;
	),
	TP_printk("did=%u work=%u queue=%u id=%llx", __entry->did,
		  __entry->work, __entry->queue, __entry->id)
);

#endif

#undef TRACE_INCLUDE_PATH
#define TRACE_INCLUDE_PATH .
#undef TRACE_INCLUDE_FILE
#define TRACE_INCLUDE_FILE trace
#include <trace/define_trace.h>
