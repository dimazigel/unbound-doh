/*
 * daemon/worker.c - worker that handles a pending list of requests.
 *
 * Copyright (c) 2007, NLnet Labs. All rights reserved.
 *
 * This software is open source.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 *
 * Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * Neither the name of the NLNET LABS nor the names of its contributors may
 * be used to endorse or promote products derived from this software without
 * specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/**
 * \file
 *
 * This file implements the worker that handles callbacks on events, for
 * pending requests.
 */
#include "config.h"
#include "util/log.h"
#include "util/net_help.h"
#include "util/random.h"
#include "daemon/worker.h"
#include "daemon/daemon.h"
#include "daemon/remote.h"
#include "daemon/acl_list.h"
#include "util/netevent.h"
#include "util/config_file.h"
#include "util/module.h"
#include "util/regional.h"
#include "util/storage/slabhash.h"
#include "services/listen_dnsport.h"
#include "services/outside_network.h"
#include "services/outbound_list.h"
#include "services/cache/rrset.h"
#include "services/cache/infra.h"
#include "services/cache/dns.h"
#include "services/authzone.h"
#include "adblock/adblock.h"
#include "services/cache_refresh.h"
#include "services/captive.h"
#include "services/captive_trigger.h"
#include "services/captive_detect.h"
#include "daemon/captive_trigger_sys.h"
#include "adblock/adb_regex.h"
#include "services/mesh.h"
#include "services/localzone.h"
#include "services/rpz.h"
#include "util/data/msgparse.h"
#include "util/data/msgencode.h"
#include "util/data/dname.h"
#include "util/fptr_wlist.h"
#include "util/proxy_protocol.h"
#include "util/tube.h"
#include "util/edns.h"
#include "util/timeval_func.h"
#include "iterator/iter_fwd.h"
#include "iterator/iter_hints.h"
#include "iterator/iter_utils.h"
#include "iterator/iterator.h"
#include "iterator/iter_donotq.h"
#include "validator/autotrust.h"
#include "validator/val_kcache.h"
#include "validator/val_kentry.h"
#include "validator/val_anchor.h"
#include "respip/respip.h"
#include "libunbound/context.h"
#include "libunbound/libworker.h"
#include "sldns/sbuffer.h"
#include "sldns/wire2str.h"
#include "util/shm_side/shm_main.h"
#include "dnscrypt/dnscrypt.h"
#include "dnstap/dtstream.h"
#ifdef USE_CACHEDB
#include "cachedb/cachedb.h"
#endif

#ifdef HAVE_SYS_TYPES_H
#  include <sys/types.h>
#endif
#ifdef HAVE_NET_IF_H
#include <net/if.h>
#endif
#ifdef HAVE_NETDB_H
#include <netdb.h>
#endif
#include <signal.h>
#ifdef UB_ON_WINDOWS
#include "winrc/win_svc.h"
#endif

/** ratelimit for error responses */
#define ERROR_RATELIMIT 100 /* qps */

/**
 * The join window (captive-join): whether the message cache has an entry
 * that answers a name at once, as answer_from_cache would in cafe mode: a
 * cached NXDOMAIN or failure is no answer, an expired entry is one only
 * with serve-expired. The look touches the entry in the LRU, as the normal
 * lookup that follows does.
 * @param worker: the worker.
 * @param qinfo: the question.
 * @param flags: the flags of the query.
 * @return 1 if the cache has it.
 */
static int
worker_join_cached(struct worker* worker, struct query_info* qinfo,
	uint16_t flags)
{
	hashvalue_type h = query_info_hash(qinfo, flags);
	struct lruhash_entry* e = slabhash_lookup(worker->env.msg_cache, h,
		qinfo, 0);
	struct reply_info* rep;
	int rc, ok;
	if(!e)
		return 0;
	rep = (struct reply_info*)e->data;
	rc = FLAGS_GET_RCODE(rep->flags);
	ok = rc != LDNS_RCODE_NXDOMAIN && rc != LDNS_RCODE_SERVFAIL &&
		(!TTL_IS_EXPIRED(rep->ttl, *worker->env.now) ||
		(worker->env.cfg->serve_expired &&
		reply_info_can_answer_expired(rep, *worker->env.now)));
	lock_rw_unlock(&e->lock);
	return ok;
}

/**
 * The gate of the join window (captive-join) for a client's question, after
 * the local answers (adblock, local zones, access control) and before the
 * cache refresher counts it and the cache answers it. In a window only the
 * probe names go on to the captive resolver; with captive-join-cached serve a
 * name that has a cache entry is answered at once, any other name is held:
 * dropped, no reply, the client asks again (nothing is parked). A shadow
 * window (log-only) judges and counts, and lets everything go on.
 * @param worker: the worker.
 * @param qinfo: the question.
 * @param flags: the flags of the query.
 * @return 1 if the question is dropped, 0 to go on.
 */
static int
worker_join_gate(struct worker* worker, struct query_info* qinfo,
	uint16_t flags)
{
	struct captive_gate_result r;
	unsigned int ng = captive_net_gen(worker->env.captive);
	if(ng != worker->join_net_gen) {
		/* a new network since this worker last looked (the thread
		 * that handled the edge closed its own idle connections
		 * then): its idle upstream connections are no path in it */
		worker->join_net_gen = ng;
		outnet_network_changed(worker->back);
	}
	captive_join_gate(worker->env.captive, *worker->env.now, qinfo->qname,
		qinfo->qname_len, &r);
	if(r.kind == cgk_none)
		return 0;
	if(r.kind == cgk_probe) {
		captive_join_note(worker->env.captive, cjn_probe);
		if(verbosity >= VERB_ALGO)
			log_nametypeclass(VERB_ALGO, r.shadow?
				"captive-join: a probe name, would go on":
				"captive-join: a probe name goes on",
				qinfo->qname, qinfo->qtype, qinfo->qclass);
		return 0;
	}
	if(r.kind == cgk_serve && worker_join_cached(worker, qinfo, flags)) {
		captive_join_note(worker->env.captive, cjn_served);
		return 0;
	}
	captive_join_note(worker->env.captive, cjn_held);
	if(verbosity >= VERB_ALGO)
		log_nametypeclass(VERB_ALGO, r.shadow?
			"captive-join: would hold (log-only)":
			"captive-join: held, no reply",
			qinfo->qname, qinfo->qtype, qinfo->qclass);
	return !r.shadow;
}

/** Report on memory usage by this thread and global */
static void
worker_mem_report(struct worker* ATTR_UNUSED(worker),
	struct serviced_query* ATTR_UNUSED(cur_serv))
{
#ifdef UNBOUND_ALLOC_STATS
	/* measure memory leakage */
	extern size_t unbound_mem_alloc, unbound_mem_freed;
	/* debug func in validator module */
	size_t total, front, back, mesh, msg, rrset, infra, ac, superac;
	size_t me, iter, val, anch;
	int i;
#ifdef CLIENT_SUBNET
	size_t subnet = 0;
#endif /* CLIENT_SUBNET */
	if(verbosity < VERB_ALGO)
		return;
	front = listen_get_mem(worker->front);
	back = outnet_get_mem(worker->back);
	msg = slabhash_get_mem(worker->env.msg_cache);
	rrset = slabhash_get_mem(&worker->env.rrset_cache->table);
	infra = infra_get_mem(worker->env.infra_cache);
	mesh = mesh_get_mem(worker->env.mesh);
	ac = alloc_get_mem(worker->alloc);
	superac = alloc_get_mem(&worker->daemon->superalloc);
	anch = anchors_get_mem(worker->env.anchors);
	iter = 0;
	val = 0;
	for(i=0; i<worker->env.mesh->mods.num; i++) {
		fptr_ok(fptr_whitelist_mod_get_mem(worker->env.mesh->
			mods.mod[i]->get_mem));
		if(strcmp(worker->env.mesh->mods.mod[i]->name, "validator")==0)
			val += (*worker->env.mesh->mods.mod[i]->get_mem)
				(&worker->env, i);
#ifdef CLIENT_SUBNET
		else if(strcmp(worker->env.mesh->mods.mod[i]->name,
			"subnetcache")==0)
			subnet += (*worker->env.mesh->mods.mod[i]->get_mem)
				(&worker->env, i);
#endif /* CLIENT_SUBNET */
		else	iter += (*worker->env.mesh->mods.mod[i]->get_mem)
				(&worker->env, i);
	}
	me = sizeof(*worker) + sizeof(*worker->base) + sizeof(*worker->comsig)
		+ comm_point_get_mem(worker->cmd_com)
		+ sizeof(worker->rndstate)
		+ regional_get_mem(worker->scratchpad)
		+ sizeof(*worker->env.scratch_buffer)
		+ sldns_buffer_capacity(worker->env.scratch_buffer);
	if(worker->daemon->env->fwds)
		log_info("forwards=%u", (unsigned)forwards_get_mem(worker->env.fwds));
	if(worker->daemon->env->hints)
		log_info("hints=%u", (unsigned)hints_get_mem(worker->env.hints));
	if(worker->thread_num == 0)
		me += acl_list_get_mem(worker->daemon->acl);
	if(cur_serv) {
		me += serviced_get_mem(cur_serv);
	}
	total = front+back+mesh+msg+rrset+infra+iter+val+ac+superac+me;
#ifdef CLIENT_SUBNET
	total += subnet;
	log_info("Memory conditions: %u front=%u back=%u mesh=%u msg=%u "
		"rrset=%u infra=%u iter=%u val=%u subnet=%u anchors=%u "
		"alloccache=%u globalalloccache=%u me=%u",
		(unsigned)total, (unsigned)front, (unsigned)back,
		(unsigned)mesh, (unsigned)msg, (unsigned)rrset, (unsigned)infra,
		(unsigned)iter, (unsigned)val,
		(unsigned)subnet, (unsigned)anch, (unsigned)ac,
		(unsigned)superac, (unsigned)me);
#else /* no CLIENT_SUBNET */
	log_info("Memory conditions: %u front=%u back=%u mesh=%u msg=%u "
		"rrset=%u infra=%u iter=%u val=%u anchors=%u "
		"alloccache=%u globalalloccache=%u me=%u",
		(unsigned)total, (unsigned)front, (unsigned)back,
		(unsigned)mesh, (unsigned)msg, (unsigned)rrset,
		(unsigned)infra, (unsigned)iter, (unsigned)val, (unsigned)anch,
		(unsigned)ac, (unsigned)superac, (unsigned)me);
#endif /* CLIENT_SUBNET */
	log_info("Total heap memory estimate: %u  total-alloc: %u  "
		"total-free: %u", (unsigned)total,
		(unsigned)unbound_mem_alloc, (unsigned)unbound_mem_freed);
#else /* no UNBOUND_ALLOC_STATS */
	size_t val = 0;
#ifdef CLIENT_SUBNET
	size_t subnet = 0;
#endif /* CLIENT_SUBNET */
	int i;
	if(verbosity < VERB_QUERY)
		return;
	for(i=0; i<worker->env.mesh->mods.num; i++) {
		fptr_ok(fptr_whitelist_mod_get_mem(worker->env.mesh->
			mods.mod[i]->get_mem));
		if(strcmp(worker->env.mesh->mods.mod[i]->name, "validator")==0)
			val += (*worker->env.mesh->mods.mod[i]->get_mem)
				(&worker->env, i);
#ifdef CLIENT_SUBNET
		else if(strcmp(worker->env.mesh->mods.mod[i]->name,
			"subnetcache")==0)
			subnet += (*worker->env.mesh->mods.mod[i]->get_mem)
				(&worker->env, i);
#endif /* CLIENT_SUBNET */
	}
#ifdef CLIENT_SUBNET
	verbose(VERB_QUERY, "cache memory msg=%u rrset=%u infra=%u val=%u "
		"subnet=%u",
		(unsigned)slabhash_get_mem(worker->env.msg_cache),
		(unsigned)slabhash_get_mem(&worker->env.rrset_cache->table),
		(unsigned)infra_get_mem(worker->env.infra_cache),
		(unsigned)val, (unsigned)subnet);
#else /* no CLIENT_SUBNET */
	verbose(VERB_QUERY, "cache memory msg=%u rrset=%u infra=%u val=%u",
		(unsigned)slabhash_get_mem(worker->env.msg_cache),
		(unsigned)slabhash_get_mem(&worker->env.rrset_cache->table),
		(unsigned)infra_get_mem(worker->env.infra_cache),
		(unsigned)val);
#endif /* CLIENT_SUBNET */
#endif /* UNBOUND_ALLOC_STATS */
}

void
worker_send_cmd(struct worker* worker, enum worker_commands cmd)
{
	uint32_t c = (uint32_t)htonl(cmd);
	if(!tube_write_msg(worker->cmd, (uint8_t*)&c, sizeof(c), 0)) {
		log_err("worker send cmd %d failed", (int)cmd);
	}
}

int
worker_handle_service_reply(struct comm_point* c, void* arg, int error,
	struct comm_reply* reply_info)
{
	struct outbound_entry* e = (struct outbound_entry*)arg;
	struct worker* worker = e->qstate->env->worker;
	struct serviced_query *sq = e->qsent;

	verbose(VERB_ALGO, "worker svcd callback for qstate %p", e->qstate);
	if(error != 0) {
		mesh_report_reply(worker->env.mesh, e, reply_info, error);
		worker_mem_report(worker, sq);
		return 0;
	}
	/* sanity check. */
	if(sldns_buffer_limit(c->buffer) < LDNS_HEADER_SIZE
		|| !LDNS_QR_WIRE(sldns_buffer_begin(c->buffer))
		|| LDNS_OPCODE_WIRE(sldns_buffer_begin(c->buffer)) !=
			LDNS_PACKET_QUERY
		|| LDNS_QDCOUNT(sldns_buffer_begin(c->buffer)) > 1) {
		/* error becomes timeout for the module as if this reply
		 * never arrived. */
		verbose(VERB_ALGO, "worker: bad reply handled as timeout");
		mesh_report_reply(worker->env.mesh, e, reply_info,
			NETEVENT_TIMEOUT);
		worker_mem_report(worker, sq);
		return 0;
	}
	mesh_report_reply(worker->env.mesh, e, reply_info, NETEVENT_NOERROR);
	worker_mem_report(worker, sq);
	return 0;
}

/** ratelimit error replies
 * @param worker: the worker struct with ratelimit counter
 * @param err: error code that would be wanted.
 * @return value of err if okay, or -1 if it should be discarded instead.
 */
static int
worker_err_ratelimit(struct worker* worker, int err)
{
	if(worker->err_limit_time == *worker->env.now) {
		/* see if limit is exceeded for this second */
		if(worker->err_limit_count++ > ERROR_RATELIMIT)
			return -1;
	} else {
		/* new second, new limits */
		worker->err_limit_time = *worker->env.now;
		worker->err_limit_count = 1;
	}
	return err;
}

/**
 * Reply with an error.
 * This reply includes the qname if it has been parsed.
 * For error ratelimiting, the err ratelimit routine should be checked
 * beforehand. The reply is without EDNS, and copies RD and sets QR flag.
 * @param pkt: the packet buffer from the comm point.
 * @param err: the error code that would be wanted.
 * @param qname_len: 0 if not parsed, and the qname length in packet.
 */
static void
query_error(sldns_buffer* pkt, int err, size_t qname_len)
{
	/* Preserve the RD flag.
	 * The CD flag must be cleared in authoritative answers,
	 * also the AD flag need not be copied into answers.
	 * The other flags need not be copied into the answer. */
	sldns_buffer_write_u16_at(pkt, 2,
		sldns_buffer_read_u16_at(pkt, 2)&0x0100U);
	LDNS_QR_SET(sldns_buffer_begin(pkt)); /* Set QR flag. */
	LDNS_RCODE_SET(sldns_buffer_begin(pkt), err); /* Set rcode */

	if(qname_len && LDNS_QDCOUNT(sldns_buffer_begin(pkt))>=1 &&
		qname_len <= LDNS_MAX_DOMAINLEN) {
		/* Copy query into the answer. */
		LDNS_QDCOUNT_SET(sldns_buffer_begin(pkt), 1);
		sldns_buffer_set_position(pkt, LDNS_HEADER_SIZE +
			qname_len + 2 /* type */ + 2 /* class */ );
	} else {
		/* No query section in answer. */
		LDNS_QDCOUNT_SET(sldns_buffer_begin(pkt), 0);
		sldns_buffer_set_position(pkt, LDNS_HEADER_SIZE);
	}
	LDNS_ANCOUNT_SET(sldns_buffer_begin(pkt), 0);
	LDNS_NSCOUNT_SET(sldns_buffer_begin(pkt), 0);
	LDNS_ARCOUNT_SET(sldns_buffer_begin(pkt), 0);
	sldns_buffer_flip(pkt);
}

/**
 * Structure holding the result of the worker_check_request function.
 * Based on configuration it could be called up to four times; ideally should
 * be called once.
 */
struct check_request_result {
	int checked;
	int value;
};
/** check request sanity.
 * @param pkt: the wire packet to examine for sanity.
 * @param worker: parameters for checking.
 * @param out: struct to update with the result.
*/
static void
worker_check_request(sldns_buffer* pkt, struct worker* worker,
	struct check_request_result* out)
{
	if(out->checked) return;
	out->checked = 1;
	if(sldns_buffer_limit(pkt) < LDNS_HEADER_SIZE) {
		verbose(VERB_QUERY, "request too short, discarded");
		out->value = -1;
		return;
	}
	if(sldns_buffer_limit(pkt) > NORMAL_UDP_SIZE &&
		worker->daemon->cfg->harden_large_queries) {
		verbose(VERB_QUERY, "request too large, discarded");
		out->value = -1;
		return;
	}
	if(LDNS_QR_WIRE(sldns_buffer_begin(pkt))) {
		verbose(VERB_QUERY, "request has QR bit on, discarded");
		out->value = -1;
		return;
	}
	if(LDNS_TC_WIRE(sldns_buffer_begin(pkt))) {
		verbose(VERB_QUERY, "request bad, has TC bit on");
		out->value = worker_err_ratelimit(worker, LDNS_RCODE_FORMERR);
		return;
	}
	if(LDNS_OPCODE_WIRE(sldns_buffer_begin(pkt)) != LDNS_PACKET_QUERY &&
		LDNS_OPCODE_WIRE(sldns_buffer_begin(pkt)) != LDNS_PACKET_NOTIFY) {
		verbose(VERB_QUERY, "request unknown opcode %d",
			LDNS_OPCODE_WIRE(sldns_buffer_begin(pkt)));
		out->value = worker_err_ratelimit(worker, LDNS_RCODE_NOTIMPL);
		return;
	}
	if(LDNS_QDCOUNT(sldns_buffer_begin(pkt)) != 1) {
		verbose(VERB_QUERY, "request wrong nr qd=%d",
			LDNS_QDCOUNT(sldns_buffer_begin(pkt)));
		out->value = worker_err_ratelimit(worker, LDNS_RCODE_FORMERR);
		return;
	}
	if(LDNS_ANCOUNT(sldns_buffer_begin(pkt)) != 0 &&
		(LDNS_ANCOUNT(sldns_buffer_begin(pkt)) != 1 ||
		LDNS_OPCODE_WIRE(sldns_buffer_begin(pkt)) != LDNS_PACKET_NOTIFY)) {
		verbose(VERB_QUERY, "request wrong nr an=%d",
			LDNS_ANCOUNT(sldns_buffer_begin(pkt)));
		out->value = worker_err_ratelimit(worker, LDNS_RCODE_FORMERR);
		return;
	}
	if(LDNS_NSCOUNT(sldns_buffer_begin(pkt)) != 0) {
		verbose(VERB_QUERY, "request wrong nr ns=%d",
			LDNS_NSCOUNT(sldns_buffer_begin(pkt)));
		out->value = worker_err_ratelimit(worker, LDNS_RCODE_FORMERR);
		return;
	}
	if(LDNS_ARCOUNT(sldns_buffer_begin(pkt)) > 1) {
		verbose(VERB_QUERY, "request wrong nr ar=%d",
			LDNS_ARCOUNT(sldns_buffer_begin(pkt)));
		out->value = worker_err_ratelimit(worker, LDNS_RCODE_FORMERR);
		return;
	}
	out->value = 0;
	return;
}

/**
 * Send fast-reload acknowledgement to the mainthread in one byte.
 * This signals that this worker has received the previous command.
 * The worker is waiting if that is after a reload_stop command.
 * Or the worker has briefly processed the event itself, and in doing so
 * released data pointers to old config, after a reload_poll command.
 */
static void
worker_send_reload_ack(struct worker* worker)
{
	/* If this is clipped to 8 bits because thread_num>255, then that
	 * is not a problem, the receiver counts the number of bytes received.
	 * The number is informative only. */
	uint8_t c = (uint8_t)worker->thread_num;
	ssize_t ret;
	while(1) {
		ret = send(worker->daemon->fast_reload_thread->commreload[1],
			(void*)&c, 1, 0);
		if(ret == -1) {
			if(
#ifndef USE_WINSOCK
				errno == EINTR || errno == EAGAIN
#  ifdef EWOULDBLOCK
				|| errno == EWOULDBLOCK
#  endif
#else
				WSAGetLastError() == WSAEINTR ||
				WSAGetLastError() == WSAEINPROGRESS ||
				WSAGetLastError() == WSAEWOULDBLOCK
#endif
				)
				continue; /* Try again. */
			log_err("worker reload ack reply: send failed: %s",
				sock_strerror(errno));
			break;
		}
		break;
	}
}

/** stop and wait to resume the worker */
static void
worker_stop_and_wait(struct worker* worker)
{
	uint8_t* buf = NULL;
	uint32_t len = 0, cmd;
	worker_send_reload_ack(worker);
	/* wait for reload */
	if(!tube_read_msg(worker->cmd, &buf, &len, 0)) {
		log_err("worker reload read reply failed");
		return;
	}
	if(len != sizeof(uint32_t)) {
		log_err("worker reload reply, bad control msg length %d",
			(int)len);
		free(buf);
		return;
	}
	cmd = sldns_read_uint32(buf);
	free(buf);
	if(cmd == worker_cmd_quit) {
		/* quit anyway */
		verbose(VERB_ALGO, "reload reply, control cmd quit");
		comm_base_exit(worker->base);
		return;
	}
	if(cmd != worker_cmd_reload_start) {
		log_err("worker reload reply, wrong reply command");
	}
	if(worker->daemon->fast_reload_drop_mesh) {
		verbose(VERB_ALGO, "worker: drop mesh queries after reload");
		mesh_delete_all(worker->env.mesh);
	}
	fast_reload_worker_pickup_changes(worker);
	worker_send_reload_ack(worker);
	verbose(VERB_ALGO, "worker resume after reload");
}

void
worker_handle_control_cmd(struct tube* ATTR_UNUSED(tube), uint8_t* msg,
	size_t len, int error, void* arg)
{
	struct worker* worker = (struct worker*)arg;
	enum worker_commands cmd;
	if(error != NETEVENT_NOERROR) {
		free(msg);
		if(error == NETEVENT_CLOSED)
			comm_base_exit(worker->base);
		else	log_info("control event: %d", error);
		return;
	}
	if(len != sizeof(uint32_t)) {
		verbose(VERB_ALGO, "bad control msg length %d", (int)len);
		free(msg);
		return;
	}
	cmd = sldns_read_uint32(msg);
	free(msg);
	switch(cmd) {
	case worker_cmd_quit:
		verbose(VERB_ALGO, "got control cmd quit");
		comm_base_exit(worker->base);
		break;
	case worker_cmd_stats:
		verbose(VERB_ALGO, "got control cmd stats");
		server_stats_reply(worker, 1);
		break;
	case worker_cmd_stats_noreset:
		verbose(VERB_ALGO, "got control cmd stats_noreset");
		server_stats_reply(worker, 0);
		break;
	case worker_cmd_remote:
		verbose(VERB_ALGO, "got control cmd remote");
		daemon_remote_exec(worker);
		break;
	case worker_cmd_reload_stop:
		verbose(VERB_ALGO, "got control cmd reload_stop");
		worker_stop_and_wait(worker);
		break;
	case worker_cmd_reload_poll:
		verbose(VERB_ALGO, "got control cmd reload_poll");
		if(worker->daemon->fast_reload_drop_mesh) {
			verbose(VERB_ALGO, "worker: drop mesh queries after reload");
			mesh_delete_all(worker->env.mesh);
		}
		fast_reload_worker_pickup_changes(worker);
		worker_send_reload_ack(worker);
		break;
	default:
		log_err("bad command %d", (int)cmd);
		break;
	}
}

/** check if a delegation is secure */
static enum sec_status
check_delegation_secure(struct reply_info *rep)
{
	/* return smallest security status */
	size_t i;
	enum sec_status sec = sec_status_secure;
	enum sec_status s;
	size_t num = rep->an_numrrsets + rep->ns_numrrsets;
	/* check if answer and authority are OK */
	for(i=0; i<num; i++) {
		s = ((struct packed_rrset_data*)rep->rrsets[i]->entry.data)
			->security;
		if(s < sec)
			sec = s;
	}
	/* in additional, only unchecked triggers revalidation */
	for(i=num; i<rep->rrset_count; i++) {
		s = ((struct packed_rrset_data*)rep->rrsets[i]->entry.data)
			->security;
		if(s == sec_status_unchecked)
			return s;
	}
	return sec;
}

/** remove nonsecure from a delegation referral additional section */
static void
deleg_remove_nonsecure_additional(struct reply_info* rep)
{
	/* we can simply edit it, since we are working in the scratch region */
	size_t i;
	enum sec_status s;

	for(i = rep->an_numrrsets+rep->ns_numrrsets; i<rep->rrset_count; i++) {
		s = ((struct packed_rrset_data*)rep->rrsets[i]->entry.data)
			->security;
		if(s != sec_status_secure) {
			memmove(rep->rrsets+i, rep->rrsets+i+1,
				sizeof(struct ub_packed_rrset_key*)*
				(rep->rrset_count - i - 1));
			rep->ar_numrrsets--;
			rep->rrset_count--;
			i--;
		}
	}
}

/** the adblock engine, if there are adblock lists */
static struct adblock*
worker_adblock(struct worker* worker)
{
	if(!worker->env.auth_zones ||
		!adblock_active(worker->env.auth_zones->adblock))
		return NULL;
	return worker->env.auth_zones->adblock;
}

/**
 * Check a client query against the adblock lists by its name and answer
 * it when it is blocked.
 * @return 1 if answered (in c->buffer).
 */
static int
worker_adblock_query(struct worker* worker, struct query_info* qinfo,
	struct edns_data* edns, struct comm_reply* repinfo,
	struct comm_point* c)
{
	struct adblock* ab = worker_adblock(worker);
	struct adblock_match m;
	struct reply_info* rep;
	uint16_t udpsize = edns->udp_size;
	uint16_t id = *(uint16_t*)sldns_buffer_begin(c->buffer);
	uint16_t flags = sldns_buffer_read_u16_at(c->buffer, 2);
	if(!ab || adblock_check_query(ab, qinfo, &repinfo->client_addr,
		repinfo->client_addrlen, &worker->env.adblock_scratch, &m)
		!= adblock_block)
		return 0;
	adblock_log_block(ab, &m, qinfo, &repinfo->client_addr,
		repinfo->client_addrlen);
	rep = adblock_blocked_reply(ab, qinfo, &m, worker->scratchpad, 0);
	edns->edns_version = EDNS_ADVERTISED_VERSION;
	edns->udp_size = EDNS_ADVERTISED_SIZE;
	edns->ext_rcode = 0;
	edns->bits &= EDNS_DO;
	if(adblock_use_ede(ab))
		EDNS_OPT_LIST_APPEND_EDE(&edns->opt_list_out,
			worker->scratchpad, LDNS_EDE_BLOCKED, "");
	if(!rep || !inplace_cb_reply_local_call(&worker->env, qinfo, NULL,
		rep, LDNS_RCODE_NOERROR, edns, repinfo, worker->scratchpad,
		worker->env.now_tv) || !reply_info_answer_encode(qinfo, rep,
		id, flags, c->buffer, 0, 0, worker->scratchpad, udpsize, edns,
		(int)(edns->bits & EDNS_DO), 0)) {
		error_encode(c->buffer, LDNS_RCODE_SERVFAIL, qinfo, id, flags,
			edns);
	}
	return 1;
}

/**
 * Check the answer to a client query against the adblock lists.
 * @param flags: query flags (the CD bit counts for cache refresh).
 * @param rep: the answer; replaced with the blocked answer if blocked.
 * @param timenow: time base of the TTLs in rep (now for the cache, 0
 *	for a message with relative TTLs).
 * @return 0 on malloc failure.
 */
static int
worker_adblock_reply(struct worker* worker, struct query_info* qinfo,
	uint16_t flags, struct reply_info** rep, time_t timenow,
	struct edns_data* edns, struct comm_reply* repinfo, int* blocked)
{
	struct adblock* ab = worker_adblock(worker);
	struct adblock_match m;
	struct reply_info* b;
	*blocked = 0;
	if(!ab || !*rep || !adblock_check_reply(ab, qinfo, *rep,
		&repinfo->client_addr, repinfo->client_addrlen,
		&worker->env.adblock_scratch, &m))
		return 1;
	adblock_log_block(ab, &m, qinfo, &repinfo->client_addr,
		repinfo->client_addrlen);
	if(worker->env.cache_refresh)
		cache_refresh_blocked(worker->env.cache_refresh, qinfo,
			flags);
	if(!(b = adblock_blocked_reply(ab, qinfo, &m, worker->scratchpad,
		timenow)))
		return 0;
	if(adblock_use_ede(ab))
		EDNS_OPT_LIST_APPEND_EDE(&edns->opt_list_out,
			worker->scratchpad, LDNS_EDE_BLOCKED, "");
	*rep = b;
	*blocked = 1;
	return 1;
}

/** answer nonrecursive query from the cache */
static int
answer_norec_from_cache(struct worker* worker, struct query_info* qinfo,
	uint16_t id, uint16_t flags, struct comm_reply* repinfo,
	struct edns_data* edns)
{
	/* for a nonrecursive query return either:
	 * 	o an error (servfail; we try to avoid this)
	 * 	o a delegation (closest we have; this routine tries that)
	 * 	o the answer (checked by answer_from_cache)
	 *
	 * So, grab a delegation from the rrset cache.
	 * Then check if it needs validation, if so, this routine fails,
	 * so that iterator can prime and validator can verify rrsets.
	 */
	uint16_t udpsize = edns->udp_size;
	int secure = 0;
	time_t timenow = *worker->env.now;
	int has_cd_bit = (flags&BIT_CD);
	int must_validate = (!has_cd_bit || worker->env.cfg->ignore_cd)
		&& worker->env.need_to_validate;
	struct dns_msg *msg = NULL;
	struct delegpt *dp;

	dp = dns_cache_find_delegation(&worker->env, qinfo->qname,
		qinfo->qname_len, qinfo->qtype, qinfo->qclass,
		worker->scratchpad, &msg, timenow, 0, NULL, 0);
	if(!dp) { /* no delegation, need to reprime */
		return 0;
	}
	/* In case we have a local alias, copy it into the delegation message.
	 * Shallow copy should be fine, as we'll be done with msg in this
	 * function. */
	msg->qinfo.local_alias = qinfo->local_alias;
	if(must_validate) {
		switch(check_delegation_secure(msg->rep)) {
		case sec_status_unchecked:
			/* some rrsets have not been verified yet, go and
			 * let validator do that */
			return 0;
		case sec_status_bogus:
		case sec_status_secure_sentinel_fail:
			/* some rrsets are bogus, reply servfail */
			edns->edns_version = EDNS_ADVERTISED_VERSION;
			edns->udp_size = EDNS_ADVERTISED_SIZE;
			edns->ext_rcode = 0;
			edns->bits &= EDNS_DO;
			if(!inplace_cb_reply_servfail_call(&worker->env, qinfo, NULL,
				msg->rep, LDNS_RCODE_SERVFAIL, edns, repinfo, worker->scratchpad,
				worker->env.now_tv))
					return 0;
			/* Attach the cached EDE (RFC8914) */
			if(worker->env.cfg->ede &&
				msg->rep->reason_bogus != LDNS_EDE_NONE) {
				edns_opt_list_append_ede(&edns->opt_list_out,
					worker->scratchpad, msg->rep->reason_bogus,
					msg->rep->reason_bogus_str);
			}
			error_encode(repinfo->c->buffer, LDNS_RCODE_SERVFAIL,
				&msg->qinfo, id, flags, edns);
			if(worker->stats.extended) {
				worker->stats.ans_bogus++;
				worker->stats.ans_rcode[LDNS_RCODE_SERVFAIL]++;
			}
			return 1;
		case sec_status_secure:
			/* all rrsets are secure */
			/* remove non-secure rrsets from the add. section*/
			if(worker->env.cfg->val_clean_additional)
				deleg_remove_nonsecure_additional(msg->rep);
			secure = 1;
			break;
		case sec_status_indeterminate:
		case sec_status_insecure:
		default:
			/* not secure */
			secure = 0;
			break;
		}
	}
	/* return this delegation from the cache */
	edns->edns_version = EDNS_ADVERTISED_VERSION;
	edns->udp_size = EDNS_ADVERTISED_SIZE;
	edns->ext_rcode = 0;
	edns->bits &= EDNS_DO;
	if(worker->env.cfg->disable_edns_do && (edns->bits & EDNS_DO))
		edns->edns_present = 0;
	{
		int blocked = 0;
		if(!worker_adblock_reply(worker, qinfo, flags, &msg->rep, 0,
			edns, repinfo, &blocked))
			return 0;
		if(blocked)
			secure = 0;
	}
	if(!inplace_cb_reply_cache_call(&worker->env, qinfo, NULL, msg->rep,
		(int)(flags&LDNS_RCODE_MASK), edns, repinfo, worker->scratchpad,
		worker->env.now_tv))
			return 0;
	msg->rep->flags |= BIT_QR|BIT_RA;
	/* Attach the cached EDE (RFC8914) if CD bit is set and the answer is
	 * bogus. */
	if(worker->env.cfg->ede && has_cd_bit &&
		(check_delegation_secure(msg->rep) == sec_status_bogus ||
		check_delegation_secure(msg->rep) == sec_status_secure_sentinel_fail) &&
		msg->rep->reason_bogus != LDNS_EDE_NONE) {
		edns_opt_list_append_ede(&edns->opt_list_out,
			worker->scratchpad, msg->rep->reason_bogus,
			msg->rep->reason_bogus_str);
	}
	if(!reply_info_answer_encode(&msg->qinfo, msg->rep, id, flags,
		repinfo->c->buffer, 0, 1, worker->scratchpad,
		udpsize, edns, (int)(edns->bits & EDNS_DO), secure)) {
		if(!inplace_cb_reply_servfail_call(&worker->env, qinfo, NULL, NULL,
			LDNS_RCODE_SERVFAIL, edns, repinfo, worker->scratchpad,
			worker->env.now_tv))
				edns->opt_list_inplace_cb_out = NULL;
		error_encode(repinfo->c->buffer, LDNS_RCODE_SERVFAIL,
			&msg->qinfo, id, flags, edns);
	}
	if(worker->stats.extended) {
		if(secure) worker->stats.ans_secure++;
		server_stats_insrcode(&worker->stats, repinfo->c->buffer);
	}
	return 1;
}

/** Apply, if applicable, a response IP action to a cached answer.
 * If the answer is rewritten as a result of an action, '*encode_repp' will
 * point to the reply info containing the modified answer.  '*encode_repp' will
 * be intact otherwise.
 * It returns 1 on success, 0 otherwise. */
static int
apply_respip_action(struct worker* worker, const struct query_info* qinfo,
	struct respip_client_info* cinfo, struct reply_info* rep,
	struct sockaddr_storage* addr, socklen_t addrlen,
	struct ub_packed_rrset_key** alias_rrset,
	struct reply_info** encode_repp, struct auth_zones* az,
	int* rpz_passthru)
{
	struct respip_action_info actinfo = {0, 0, 0, 0, NULL, 0, NULL};
	actinfo.action = respip_none;

	if(qinfo->qtype != LDNS_RR_TYPE_A &&
		qinfo->qtype != LDNS_RR_TYPE_AAAA &&
		qinfo->qtype != LDNS_RR_TYPE_ANY)
		return 1;

	if(!respip_rewrite_reply(qinfo, cinfo, rep, encode_repp, &actinfo,
		alias_rrset, 0, worker->scratchpad, az, rpz_passthru,
		worker->env.views, worker->env.respip_set))
		return 0;

	/* xxx_deny actions mean dropping the reply, unless the original reply
	 * was redirected to response-ip data. */
	if(actinfo.action == respip_always_deny ||
		((actinfo.action == respip_deny ||
		actinfo.action == respip_inform_deny) &&
		*encode_repp == rep))
		*encode_repp = NULL;

	/* If address info is returned, it means the action should be an
	 * 'inform' variant and the information should be logged. */
	if(actinfo.addrinfo) {
		respip_inform_print(&actinfo, qinfo->qname,
			qinfo->qtype, qinfo->qclass, qinfo->local_alias,
			addr, addrlen);

		if(worker->stats.extended && actinfo.rpz_used) {
			if(actinfo.rpz_disabled)
				worker->stats.rpz_action[RPZ_DISABLED_ACTION]++;
			if(actinfo.rpz_cname_override)
				worker->stats.rpz_action[RPZ_CNAME_OVERRIDE_ACTION]++;
			else
				worker->stats.rpz_action[
					respip_action_to_rpz_action(actinfo.action)]++;
		}
	}

	return 1;
}

/** answer query from the cache.
 * Normally, the answer message will be built in repinfo->c->buffer; if the
 * answer is supposed to be suppressed or the answer is supposed to be an
 * incomplete CNAME chain, the buffer is explicitly cleared to signal the
 * caller as such.  In the latter case *partial_rep will point to the incomplete
 * reply, and this function is (possibly) supposed to be called again with that
 * *partial_rep value to complete the chain.  In addition, if the query should
 * be completely dropped, '*need_drop' will be set to 1. */
static int
answer_from_cache(struct worker* worker, struct query_info* qinfo,
	struct respip_client_info* cinfo, int* need_drop, int* is_expired_answer,
	time_t* expired_age,
	int* is_secure_answer, struct ub_packed_rrset_key** alias_rrset,
	struct reply_info** partial_repp,
	struct reply_info* rep, uint16_t id, uint16_t flags,
	struct comm_reply* repinfo, struct edns_data* edns, int* rpz_passthru)
{
	time_t timenow = *worker->env.now;
	uint16_t udpsize = edns->udp_size;
	struct reply_info* encode_rep = rep;
	struct reply_info* partial_rep = *partial_repp;
	int has_cd_bit = (flags&BIT_CD);
	int must_validate = (!has_cd_bit || worker->env.cfg->ignore_cd)
		&& worker->env.need_to_validate;
	int captive = 0;
	*partial_repp = NULL;  /* avoid accidental further pass */

	/* cafe mode (unbound-control captive): read only for an expired
	 * entry or one that is not NOERROR */
	if(worker->env.captive && (TTL_IS_EXPIRED(rep->ttl, timenow) ||
		FLAGS_GET_RCODE(rep->flags) != LDNS_RCODE_NOERROR)) {
		captive = captive_active(worker->env.captive, timenow, NULL);
		/* a cached NXDOMAIN or failure is no answer for a client's
		 * question; the iterator sends it to the captive resolver if
		 * the name is of the default upstream, and answers from the
		 * cache otherwise */
		if(captive && (flags&BIT_RD) &&
			(FLAGS_GET_RCODE(rep->flags) == LDNS_RCODE_NXDOMAIN ||
			FLAGS_GET_RCODE(rep->flags) == LDNS_RCODE_SERVFAIL))
			return 0;
	}

	/* Check TTL */
	if(TTL_IS_EXPIRED(rep->ttl, timenow)) {
		/* Check if we need to serve expired now */
		if(worker->env.cfg->serve_expired &&
			/* if serve-expired-client-timeout is set, serve
			 * an expired record without attempting recursion
			 * if the serve_expired_norec_ttl is set for the record
			 * as we know that recursion is currently failing.
			 * In cafe mode a cached answer wins at once: the
			 * lookup would go to the captive resolver */
			(!worker->env.cfg->serve_expired_client_timeout ||
			 timenow < rep->serve_expired_norec_ttl || captive)
#ifdef USE_CACHEDB
			&& !(worker->env.cachedb_enabled &&
			  worker->env.cfg->cachedb_check_when_serve_expired)
#endif
			) {
				if(!reply_info_can_answer_expired(rep, timenow))
					return 0;
				if(!rrset_array_lock(rep->ref, rep->rrset_count, 0))
					return 0;
				*is_expired_answer = 1;
				*expired_age = timenow - rep->ttl;
		} else {
			/* the rrsets may have been updated in the meantime.
			 * we will refetch the message format from the
			 * authoritative server
			 */
			return 0;
		}
	} else {
		if(!rrset_array_lock(rep->ref, rep->rrset_count, timenow))
			return 0;
	}
	/* locked and ids and ttls are OK. */

	/* check CNAME chain (if any) */
	if(rep->an_numrrsets > 0 && (rep->rrsets[0]->rk.type ==
		htons(LDNS_RR_TYPE_CNAME) || rep->rrsets[0]->rk.type ==
		htons(LDNS_RR_TYPE_DNAME))) {
		if(!reply_check_cname_chain(qinfo, rep)) {
			/* cname chain invalid, redo iterator steps */
			verbose(VERB_ALGO, "Cache reply: cname chain broken");
			goto bail_out;
		}
	}
	/* check security status of the cached answer */
	if(must_validate && (rep->security == sec_status_bogus ||
		rep->security == sec_status_secure_sentinel_fail)) {
		/* BAD cached */
		edns->edns_version = EDNS_ADVERTISED_VERSION;
		edns->udp_size = EDNS_ADVERTISED_SIZE;
		edns->ext_rcode = 0;
		edns->bits &= EDNS_DO;
		if(worker->env.cfg->disable_edns_do && (edns->bits & EDNS_DO))
			edns->edns_present = 0;
		if(!inplace_cb_reply_servfail_call(&worker->env, qinfo, NULL, rep,
			LDNS_RCODE_SERVFAIL, edns, repinfo, worker->scratchpad,
			worker->env.now_tv))
			goto bail_out;
		/* Attach the cached EDE (RFC8914) */
		if(worker->env.cfg->ede && rep->reason_bogus != LDNS_EDE_NONE) {
			edns_opt_list_append_ede(&edns->opt_list_out,
					worker->scratchpad, rep->reason_bogus,
					rep->reason_bogus_str);
		}
		error_encode(repinfo->c->buffer, LDNS_RCODE_SERVFAIL,
			qinfo, id, flags, edns);
		rrset_array_unlock_touch(worker->env.rrset_cache,
			worker->scratchpad, rep->ref, rep->rrset_count);
		if(worker->stats.extended) {
			worker->stats.ans_bogus ++;
			worker->stats.ans_rcode[LDNS_RCODE_SERVFAIL] ++;
		}
		return 1;
	} else if(rep->security == sec_status_unchecked && must_validate) {
		verbose(VERB_ALGO, "Cache reply: unchecked entry needs "
			"validation");
		goto bail_out; /* need to validate cache entry first */
	} else if(rep->security == sec_status_secure) {
		if(reply_an_ns_rrsets_secure(rep)) {
			*is_secure_answer = 1;
		} else {
			if(must_validate) {
				verbose(VERB_ALGO, "Cache reply: secure entry"
					" changed status");
				goto bail_out; /* rrset changed, re-verify */
			}
			*is_secure_answer = 0;
		}
	} else *is_secure_answer = 0;

	edns->edns_version = EDNS_ADVERTISED_VERSION;
	edns->udp_size = EDNS_ADVERTISED_SIZE;
	edns->ext_rcode = 0;
	edns->bits &= EDNS_DO;
	if(worker->env.cfg->disable_edns_do && (edns->bits & EDNS_DO))
		edns->edns_present = 0;
	*alias_rrset = NULL; /* avoid confusion if caller set it to non-NULL */
	if((worker->daemon->use_response_ip || worker->daemon->use_rpz) &&
		!partial_rep && !apply_respip_action(worker, qinfo, cinfo, rep,
		&repinfo->client_addr, repinfo->client_addrlen, alias_rrset,
		&encode_rep, worker->env.auth_zones, rpz_passthru)) {
		goto bail_out;
	} else if(partial_rep &&
		!respip_merge_cname(partial_rep, qinfo, rep, cinfo,
		must_validate, &encode_rep, worker->scratchpad,
		worker->env.auth_zones, worker->env.views,
		worker->env.respip_set)) {
		goto bail_out;
	}
	if(encode_rep != rep) {
		/* if rewritten, it can't be considered "secure" */
		*is_secure_answer = 0;
	}
	if(!encode_rep || *alias_rrset) {
		if(!encode_rep)
			*need_drop = 1;
		else {
			/* If a partial CNAME chain is found, we first need to
			 * make a copy of the reply in the scratchpad so we
			 * can release the locks and lookup the cache again. */
			*partial_repp = reply_info_copy(encode_rep, NULL,
				worker->scratchpad);
			if(!*partial_repp)
				goto bail_out;
		}
	} else {
		int blocked = 0;
		if(!worker_adblock_reply(worker, qinfo, flags, &encode_rep,
			timenow, edns, repinfo, &blocked))
			goto bail_out;
		if(blocked) {
			*is_secure_answer = 0;
			*is_expired_answer = 0;
			*expired_age = 0;
		}
		if(*is_expired_answer == 1 &&
			worker->env.cfg->ede_serve_expired && worker->env.cfg->ede) {
			EDNS_OPT_LIST_APPEND_EDE(&edns->opt_list_out,
				worker->scratchpad, LDNS_EDE_STALE_ANSWER, "");
		}
		/* Attach the cached EDE (RFC8914) if CD bit is set and the
		 * answer is bogus. */
		if(*is_secure_answer == 0 &&
			worker->env.cfg->ede && has_cd_bit &&
			encode_rep->reason_bogus != LDNS_EDE_NONE) {
			edns_opt_list_append_ede(&edns->opt_list_out,
				worker->scratchpad, encode_rep->reason_bogus,
				encode_rep->reason_bogus_str);
		}
		if(!inplace_cb_reply_cache_call(&worker->env, qinfo, NULL, encode_rep,
			(int)(flags&LDNS_RCODE_MASK), edns, repinfo, worker->scratchpad,
			worker->env.now_tv))
			goto bail_out;
		if(!reply_info_answer_encode(qinfo, encode_rep, id, flags,
			repinfo->c->buffer, timenow, 1, worker->scratchpad,
			udpsize, edns, (int)(edns->bits & EDNS_DO),
			*is_secure_answer)) {
			if(!inplace_cb_reply_servfail_call(&worker->env, qinfo,
				NULL, NULL, LDNS_RCODE_SERVFAIL, edns, repinfo,
				worker->scratchpad, worker->env.now_tv))
					edns->opt_list_inplace_cb_out = NULL;
			error_encode(repinfo->c->buffer, LDNS_RCODE_SERVFAIL,
				qinfo, id, flags, edns);
		}
	}
	/* cannot send the reply right now, because blocking network syscall
	 * is bad while holding locks. */
	rrset_array_unlock_touch(worker->env.rrset_cache, worker->scratchpad,
		rep->ref, rep->rrset_count);
	/* go and return this buffer to the client */
	return 1;

bail_out:
	rrset_array_unlock_touch(worker->env.rrset_cache,
		worker->scratchpad, rep->ref, rep->rrset_count);
	return 0;
}

/** Reply to client and perform prefetch to keep cache up to date. */
static void
reply_and_prefetch(struct worker* worker, struct query_info* qinfo,
	uint16_t flags, struct comm_reply* repinfo, time_t leeway, int noreply,
	int rpz_passthru, struct edns_option* opt_list)
{
	(void)opt_list;
	/* first send answer to client to keep its latency
	 * as small as a cachereply */
	if(!noreply) {
		if(repinfo->c->tcp_req_info) {
			sldns_buffer_copy(
				repinfo->c->tcp_req_info->spool_buffer,
				repinfo->c->buffer);
		}
		comm_point_send_reply(repinfo);
	}
	server_stats_prefetch(&worker->stats, worker);
#ifdef CLIENT_SUBNET
	/* Check if the subnet module is enabled. In that case pass over the
	 * comm_reply information for ECS generation later. The mesh states are
	 * unique when subnet is enabled. */
	if(modstack_find(&worker->env.mesh->mods, "subnetcache") != -1
		&& worker->env.unique_mesh) {
		mesh_new_prefetch(worker->env.mesh, qinfo, flags, leeway +
			PREFETCH_EXPIRY_ADD, rpz_passthru,
			&repinfo->client_addr, opt_list);
		return;
	}
#endif
	/* create the prefetch in the mesh as a normal lookup without
	 * client addrs waiting, which has the cache blacklisted (to bypass
	 * the cache and go to the network for the data). */
	/* this (potentially) runs the mesh for the new query */
	mesh_new_prefetch(worker->env.mesh, qinfo, flags, leeway +
		PREFETCH_EXPIRY_ADD, rpz_passthru, NULL, NULL);
}

/**
 * Fill CH class answer into buffer. Keeps query.
 * @param pkt: buffer
 * @param str: string to put into text record (<255).
 * 	array of strings, every string becomes a text record.
 * @param num: number of strings in array.
 * @param edns: edns reply information.
 * @param worker: worker with scratch region.
 * @param repinfo: reply information for a communication point.
 */
static void
chaos_replystr(sldns_buffer* pkt, char** str, int num, struct edns_data* edns,
	struct worker* worker, struct comm_reply* repinfo)
{
	int i;
	unsigned int rd = LDNS_RD_WIRE(sldns_buffer_begin(pkt));
	unsigned int cd = LDNS_CD_WIRE(sldns_buffer_begin(pkt));
	size_t udpsize = edns->udp_size;
	edns->edns_version = EDNS_ADVERTISED_VERSION;
	edns->udp_size = EDNS_ADVERTISED_SIZE;
	edns->ext_rcode = 0;
	edns->bits &= EDNS_DO;
	if(!inplace_cb_reply_local_call(&worker->env, NULL, NULL, NULL,
		LDNS_RCODE_NOERROR, edns, repinfo, worker->scratchpad,
		worker->env.now_tv))
			edns->opt_list_inplace_cb_out = NULL;
	sldns_buffer_clear(pkt);
	sldns_buffer_skip(pkt, (ssize_t)sizeof(uint16_t)); /* skip id */
	sldns_buffer_write_u16(pkt, (uint16_t)(BIT_QR|BIT_RA));
	if(rd) LDNS_RD_SET(sldns_buffer_begin(pkt));
	if(cd) LDNS_CD_SET(sldns_buffer_begin(pkt));
	sldns_buffer_write_u16(pkt, 1); /* qdcount */
	sldns_buffer_write_u16(pkt, (uint16_t)num); /* ancount */
	sldns_buffer_write_u16(pkt, 0); /* nscount */
	sldns_buffer_write_u16(pkt, 0); /* arcount */
	(void)query_dname_len(pkt); /* skip qname */
	sldns_buffer_skip(pkt, (ssize_t)sizeof(uint16_t)); /* skip qtype */
	sldns_buffer_skip(pkt, (ssize_t)sizeof(uint16_t)); /* skip qclass */
	for(i=0; i<num; i++) {
		size_t len = strlen(str[i]);
		if(len>255) len=255; /* cap size of TXT record */
		if(sldns_buffer_position(pkt)+2+2+2+4+2+1+len+
			calc_edns_field_size(edns) > udpsize) {
			sldns_buffer_write_u16_at(pkt, 6, i); /* ANCOUNT */
			LDNS_TC_SET(sldns_buffer_begin(pkt));
			break;
		}
		sldns_buffer_write_u16(pkt, 0xc00c); /* compr ptr to query */
		sldns_buffer_write_u16(pkt, LDNS_RR_TYPE_TXT);
		sldns_buffer_write_u16(pkt, LDNS_RR_CLASS_CH);
		sldns_buffer_write_u32(pkt, 0); /* TTL */
		sldns_buffer_write_u16(pkt, sizeof(uint8_t) + len);
		sldns_buffer_write_u8(pkt, len);
		sldns_buffer_write(pkt, str[i], len);
	}
	sldns_buffer_flip(pkt);
	if(sldns_buffer_capacity(pkt) >=
		sldns_buffer_limit(pkt)+calc_edns_field_size(edns))
		attach_edns_record(pkt, edns);
}

/** Reply with one string */
static void
chaos_replyonestr(sldns_buffer* pkt, const char* str, struct edns_data* edns,
	struct worker* worker, struct comm_reply* repinfo)
{
	chaos_replystr(pkt, (char**)&str, 1, edns, worker, repinfo);
}

/**
 * Create CH class trustanchor answer.
 * @param pkt: buffer
 * @param edns: edns reply information.
 * @param w: worker with scratch region.
 * @param repinfo: reply information for a communication point.
 */
static void
chaos_trustanchor(sldns_buffer* pkt, struct edns_data* edns, struct worker* w,
	struct comm_reply* repinfo)
{
#define TA_RESPONSE_MAX_TXT 16 /* max number of TXT records */
#define TA_RESPONSE_MAX_TAGS 32 /* max number of tags printed per zone */
	char* str_array[TA_RESPONSE_MAX_TXT];
	uint16_t tags[TA_RESPONSE_MAX_TAGS];
	int num = 0;
	struct trust_anchor* ta;

	if(!w->env.need_to_validate) {
		/* no validator module, reply no trustanchors */
		chaos_replystr(pkt, NULL, 0, edns, w, repinfo);
		return;
	}

	/* fill the string with contents */
	lock_basic_lock(&w->env.anchors->lock);
	RBTREE_FOR(ta, struct trust_anchor*, w->env.anchors->tree) {
		char* str;
		size_t i, numtag, str_len = 255;
		if(num == TA_RESPONSE_MAX_TXT) continue;
		str = (char*)regional_alloc(w->scratchpad, str_len);
		if(!str) continue;
		lock_basic_lock(&ta->lock);
		numtag = anchor_list_keytags(ta, tags, TA_RESPONSE_MAX_TAGS);
		if(numtag == 0) {
			/* empty, insecure point */
			lock_basic_unlock(&ta->lock);
			continue;
		}
		str_array[num] = str;
		num++;

		/* spool name of anchor */
		(void)sldns_wire2str_dname_buf(ta->name, ta->namelen, str, str_len);
		str_len -= strlen(str); str += strlen(str);
		/* spool tags */
		for(i=0; i<numtag; i++) {
			snprintf(str, str_len, " %u", (unsigned)tags[i]);
			str_len -= strlen(str); str += strlen(str);
		}
		lock_basic_unlock(&ta->lock);
	}
	lock_basic_unlock(&w->env.anchors->lock);

	chaos_replystr(pkt, str_array, num, edns, w, repinfo);
	regional_free_all(w->scratchpad);
}

/**
 * Answer CH class queries.
 * @param w: worker
 * @param qinfo: query info. Pointer into packet buffer.
 * @param edns: edns info from query.
 * @param repinfo: reply information for a communication point.
 * @param pkt: packet buffer.
 * @return: true if a reply is to be sent.
 */
static int
answer_chaos(struct worker* w, struct query_info* qinfo,
	struct edns_data* edns, struct comm_reply* repinfo, sldns_buffer* pkt)
{
	struct config_file* cfg = w->env.cfg;
	if(qinfo->qtype != LDNS_RR_TYPE_ANY && qinfo->qtype != LDNS_RR_TYPE_TXT)
		return 0;
	if(query_dname_compare(qinfo->qname,
		(uint8_t*)"\002id\006server") == 0 ||
		query_dname_compare(qinfo->qname,
		(uint8_t*)"\010hostname\004bind") == 0)
	{
		if(cfg->hide_identity)
			return 0;
		if(cfg->identity==NULL || cfg->identity[0]==0) {
			char buf[MAXHOSTNAMELEN+1];
			if (gethostname(buf, MAXHOSTNAMELEN) == 0) {
				buf[MAXHOSTNAMELEN] = 0;
				chaos_replyonestr(pkt, buf, edns, w, repinfo);
			} else 	{
				log_err("gethostname: %s", strerror(errno));
				chaos_replyonestr(pkt, "no hostname", edns, w, repinfo);
			}
		}
		else 	chaos_replyonestr(pkt, cfg->identity, edns, w, repinfo);
		return 1;
	}
	if(query_dname_compare(qinfo->qname,
		(uint8_t*)"\007version\006server") == 0 ||
		query_dname_compare(qinfo->qname,
		(uint8_t*)"\007version\004bind") == 0)
	{
		if(cfg->hide_version)
			return 0;
		if(cfg->version==NULL || cfg->version[0]==0)
			chaos_replyonestr(pkt, PACKAGE_STRING, edns, w, repinfo);
		else 	chaos_replyonestr(pkt, cfg->version, edns, w, repinfo);
		return 1;
	}
	if(query_dname_compare(qinfo->qname,
		(uint8_t*)"\013trustanchor\007unbound") == 0)
	{
		if(cfg->hide_trustanchor)
			return 0;
		chaos_trustanchor(pkt, edns, w, repinfo);
		return 1;
	}

	return 0;
}

/**
 * Answer notify queries.  These are notifies for authoritative zones,
 * the reply is an ack that the notify has been received.  We need to check
 * access permission here.
 * @param w: worker
 * @param qinfo: query info. Pointer into packet buffer.
 * @param edns: edns info from query.
 * @param addr: client address.
 * @param addrlen: client address length.
 * @param pkt: packet buffer.
 */
static void
answer_notify(struct worker* w, struct query_info* qinfo,
	struct edns_data* edns, sldns_buffer* pkt,
	struct sockaddr_storage* addr, socklen_t addrlen)
{
	int refused = 0;
	int rcode = LDNS_RCODE_NOERROR;
	uint32_t serial = 0;
	int has_serial;
	if(!w->env.auth_zones) return;
	has_serial = auth_zone_parse_notify_serial(pkt, &serial);
	if(auth_zones_notify(w->env.auth_zones, &w->env, qinfo->qname,
		qinfo->qname_len, qinfo->qclass, addr,
		addrlen, has_serial, serial, &refused)) {
		rcode = LDNS_RCODE_NOERROR;
	} else {
		if(refused)
			rcode = LDNS_RCODE_REFUSED;
		else	rcode = LDNS_RCODE_SERVFAIL;
	}

	if(verbosity >= VERB_DETAIL) {
		char buf[380];
		char zname[LDNS_MAX_DOMAINLEN];
		char sr[25];
		dname_str(qinfo->qname, zname);
		sr[0]=0;
		if(has_serial)
			snprintf(sr, sizeof(sr), "serial %u ",
				(unsigned)serial);
		if(rcode == LDNS_RCODE_REFUSED)
			snprintf(buf, sizeof(buf),
				"refused NOTIFY %sfor %s from", sr, zname);
		else if(rcode == LDNS_RCODE_SERVFAIL)
			snprintf(buf, sizeof(buf),
				"servfail for NOTIFY %sfor %s from", sr, zname);
		else	snprintf(buf, sizeof(buf),
				"received NOTIFY %sfor %s from", sr, zname);
		log_addr(VERB_DETAIL, buf, addr, addrlen);
	}
	edns->edns_version = EDNS_ADVERTISED_VERSION;
	edns->udp_size = EDNS_ADVERTISED_SIZE;
	edns->ext_rcode = 0;
	edns->bits &= EDNS_DO;
	error_encode(pkt, rcode, qinfo,
		*(uint16_t*)(void *)sldns_buffer_begin(pkt),
		sldns_buffer_read_u16_at(pkt, 2), edns);
	LDNS_OPCODE_SET(sldns_buffer_begin(pkt), LDNS_PACKET_NOTIFY);
}

static int
deny_refuse(struct comm_point* c, enum acl_access acl,
	enum acl_access deny, enum acl_access refuse,
	struct worker* worker, struct comm_reply* repinfo,
	struct acl_addr* acladdr, int ede,
	struct check_request_result* check_result)
{
	if(acl == deny) {
		if(verbosity >= VERB_ALGO) {
			log_acl_action("dropped", &repinfo->client_addr,
				repinfo->client_addrlen, acl, acladdr);
			log_buf(VERB_ALGO, "dropped", c->buffer);
		}
		comm_point_drop_reply(repinfo);
		if(worker->stats.extended)
			worker->stats.unwanted_queries++;
		return 0;
	} else if(acl == refuse) {
		size_t opt_rr_mark;

		if(verbosity >= VERB_ALGO) {
			log_acl_action("refused", &repinfo->client_addr,
				repinfo->client_addrlen, acl, acladdr);
			log_buf(VERB_ALGO, "refuse", c->buffer);
		}

		if(worker->stats.extended)
			worker->stats.unwanted_queries++;
		worker_check_request(c->buffer, worker, check_result);
		if(check_result->value != 0) {
			if(check_result->value != -1) {
				query_error(c->buffer, check_result->value, 0);
				return 1;
			}
			comm_point_drop_reply(repinfo);
			return 0;
		}
		/* worker_check_request() above guarantees that the buffer contains at
		 * least a header and that qdcount == 1
		 */
		log_assert(sldns_buffer_limit(c->buffer) >= LDNS_HEADER_SIZE
			&& LDNS_QDCOUNT(sldns_buffer_begin(c->buffer)) == 1);

		sldns_buffer_set_position(c->buffer, LDNS_HEADER_SIZE); /* skip header */

		/* check additional section is present and that we respond with EDEs */
		if(LDNS_ARCOUNT(sldns_buffer_begin(c->buffer)) != 1
			|| !ede) {
			query_error(c->buffer, LDNS_RCODE_REFUSED, 0);
			return 1;
		}

		if (!query_dname_len(c->buffer)) {
			query_error(c->buffer, LDNS_RCODE_FORMERR, 0);
			return 1;
		}
		/* space available for query type and class? */
		if (sldns_buffer_remaining(c->buffer) < 2 * sizeof(uint16_t)) {
			query_error(c->buffer, LDNS_RCODE_FORMERR, 0);
			return 1;
		}
		LDNS_QR_SET(sldns_buffer_begin(c->buffer));
		LDNS_RCODE_SET(sldns_buffer_begin(c->buffer),
			LDNS_RCODE_REFUSED);

		sldns_buffer_skip(c->buffer, (ssize_t)sizeof(uint16_t)); /* skip qtype */

		sldns_buffer_skip(c->buffer, (ssize_t)sizeof(uint16_t)); /* skip qclass */

		/* The OPT RR to be returned should come directly after
		 * the query, so mark this spot.
		 */
		opt_rr_mark = sldns_buffer_position(c->buffer);

		/* Skip through the RR records */
		if(LDNS_ANCOUNT(sldns_buffer_begin(c->buffer)) != 0 ||
			LDNS_NSCOUNT(sldns_buffer_begin(c->buffer)) != 0) {
			if(!skip_pkt_rrs(c->buffer,
				((int)LDNS_ANCOUNT(sldns_buffer_begin(c->buffer)))+
				((int)LDNS_NSCOUNT(sldns_buffer_begin(c->buffer))))) {
				query_error(c->buffer, LDNS_RCODE_FORMERR,
					opt_rr_mark - LDNS_HEADER_SIZE
					- 2 /* qtype */ - 2 /* qclass */);
				return 1;
			}
		}
		/* Do we have a valid OPT RR here? If not return REFUSED (could be a valid TSIG or something so no FORMERR) */
		/* domain name must be the root of length 1. */
		if(sldns_buffer_remaining(c->buffer) < 1 || *sldns_buffer_current(c->buffer) != 0) {
			query_error(c->buffer, LDNS_RCODE_REFUSED,
				opt_rr_mark - LDNS_HEADER_SIZE
				- 2 /* qtype */ - 2 /* qclass */);
			return 1;
		} else {
			sldns_buffer_skip(c->buffer, 1); /* skip root label */
		}
		if(sldns_buffer_remaining(c->buffer) < 2 ||
			sldns_buffer_read_u16(c->buffer) != LDNS_RR_TYPE_OPT) {
			query_error(c->buffer, LDNS_RCODE_REFUSED,
				opt_rr_mark - LDNS_HEADER_SIZE
				- 2 /* qtype */ - 2 /* qclass */);
			return 1;
		}
		/* Write OPT RR directly after the query,
		 * so without the (possibly skipped) Answer and NS RRs
		 */
		LDNS_ANCOUNT_SET(sldns_buffer_begin(c->buffer), 0);
		LDNS_NSCOUNT_SET(sldns_buffer_begin(c->buffer), 0);
		sldns_buffer_clear(c->buffer); /* reset write limit */
		sldns_buffer_set_position(c->buffer, opt_rr_mark);

		/* Check if OPT record can be written
		 * 17 == root label (1) + RR type (2) + UDP Size (2)
		 *     + Fields (4) + rdata len (2) + EDE Option code (2)
		 *     + EDE Option length (2) + EDE info-code (2)
		 */
		if (sldns_buffer_available(c->buffer, 17) == 0) {
			LDNS_ARCOUNT_SET(sldns_buffer_begin(c->buffer), 0);
			sldns_buffer_flip(c->buffer);
			return 1;
		}

		LDNS_ARCOUNT_SET(sldns_buffer_begin(c->buffer), 1);

		/* root label */
		sldns_buffer_write_u8(c->buffer, 0);
		sldns_buffer_write_u16(c->buffer, LDNS_RR_TYPE_OPT);
		sldns_buffer_write_u16(c->buffer, EDNS_ADVERTISED_SIZE);

		/* write OPT Record TTL Field */
		sldns_buffer_write_u32(c->buffer, 0);

		/* write rdata len: EDE option + length + info-code */
		sldns_buffer_write_u16(c->buffer, 6);

		/* write OPTIONS; add EDE option code */
		sldns_buffer_write_u16(c->buffer, LDNS_EDNS_EDE);

		/* write single EDE option length (for just 1 info-code) */
		sldns_buffer_write_u16(c->buffer, 2);

		/* write single EDE info-code */
		sldns_buffer_write_u16(c->buffer, LDNS_EDE_PROHIBITED);

		sldns_buffer_flip(c->buffer);

		verbose(VERB_ALGO, "attached EDE code: %d", LDNS_EDE_PROHIBITED);

		return 1;

	}

	return -1;
}

static int
deny_refuse_all(struct comm_point* c, enum acl_access* acl,
	struct worker* worker, struct comm_reply* repinfo,
	struct acl_addr** acladdr, int ede, int check_proxy,
	struct check_request_result* check_result)
{
	if(check_proxy) {
		*acladdr = acl_addr_lookup(worker->daemon->acl,
			&repinfo->remote_addr, repinfo->remote_addrlen);
	} else {
		*acladdr = acl_addr_lookup(worker->daemon->acl,
			&repinfo->client_addr, repinfo->client_addrlen);
	}
	/* If there is no ACL based on client IP use the interface ACL. */
	if(!(*acladdr) && c->socket) {
		*acladdr = c->socket->acl;
	}
	*acl = acl_get_control(*acladdr);
	return deny_refuse(c, *acl, acl_deny, acl_refuse, worker, repinfo,
		*acladdr, ede, check_result);
}

static int
deny_refuse_non_local(struct comm_point* c, enum acl_access acl,
	struct worker* worker, struct comm_reply* repinfo,
	struct acl_addr* acladdr, int ede,
	struct check_request_result* check_result)
{
	return deny_refuse(c, acl, acl_deny_non_local, acl_refuse_non_local,
		worker, repinfo, acladdr, ede, check_result);
}

/* Check if the query is blocked by source IP rate limiting.
 * Returns 1 if it passes the check, 0 otherwise. */
static int
check_ip_ratelimit(struct worker* worker, struct sockaddr_storage* addr,
	socklen_t addrlen, int has_cookie, sldns_buffer* pkt)
{
	if(!infra_ip_ratelimit_inc(worker->env.infra_cache, addr, addrlen,
			*worker->env.now, has_cookie,
			worker->env.cfg->ip_ratelimit_backoff, pkt)) {
		/* See if we can pass through with slip factor */
		if(!has_cookie && worker->env.cfg->ip_ratelimit_factor != 0 &&
			ub_random_max(worker->env.rnd,
			worker->env.cfg->ip_ratelimit_factor) == 0) {
			char addrbuf[128];
			addr_to_str(addr, addrlen, addrbuf, sizeof(addrbuf));
			verbose(VERB_QUERY, "ip_ratelimit allowed through for "
				"ip address %s because of slip in "
				"ip_ratelimit_factor", addrbuf);
			return 1;
		}
		return 0;
	}
	return 1;
}

/*
 * This is the callback function when a request arrives. It is passed
 * the packet and user argument. Return true to send a reply.
 * This is of type comm_point_callback_type. The struct comm_point contains
 * more comments on the comm_point.callback member about the function.
 * @param c: the comm_point where the request arrives on.
 * @param arg: the user argument for the callback, the worker.
 * @param error: This can be NETEVENT_NOERROR, NETEVENT_TIMEOUT,
 *	NETEVENT_CLOSED or other comm point callback error values.
 * @param repinfo: The reply info, use it to send a reply. If the reply
 *	is immediate, return 1. If the reply is later on return 0 and save
 *	the repinfo, to call comm_point_send_reply on.
 * @return 1 to sent a reply straight away, for like cache response so that
 *	no allocation needs to be done. And only internal preallocated buffers
 *	are used. Return 0 and save the repinfo to reply later, for responses
 *	that need to be looked up. Return 0 and call comm_point_drop_reply on
 *	the repinfo to drop the response.
 */
int
worker_handle_request(struct comm_point* c, void* arg, int error,
	struct comm_reply* repinfo)
{
	struct worker* worker = (struct worker*)arg;
	int ret;
	hashvalue_type h;
	struct lruhash_entry* e;
	struct query_info qinfo;
	struct edns_data edns;
	struct edns_option* original_edns_list = NULL;
	enum acl_access acl;
	struct acl_addr* acladdr;
	int pre_edns_ip_ratelimit = 1;
	int rc = 0;
	int need_drop = 0;
	int is_expired_answer = 0;
	time_t expired_age = 0;
	int is_secure_answer = 0;
	int rpz_passthru = 0;
	long long wait_queue_time = 0;
	/* We might have to chase a CNAME chain internally, in which case
	 * we'll have up to two replies and combine them to build a complete
	 * answer.  These variables control this case. */
	struct ub_packed_rrset_key* alias_rrset = NULL;
	struct reply_info* partial_rep = NULL;
	struct query_info* lookup_qinfo = &qinfo;
	struct query_info qinfo_tmp; /* placeholder for lookup_qinfo */
	uint8_t* alias_orig_qname = NULL; /* original qname for logs, if
		a local_alias is used to change the qname. */
	struct respip_client_info* cinfo = NULL, cinfo_tmp;
	struct timeval wait_time;
	struct check_request_result check_result = {0,0};
	memset(&qinfo, 0, sizeof(qinfo));

	if((error != NETEVENT_NOERROR && error != NETEVENT_DONE)|| !repinfo) {
		/* some bad tcp query DNS formats give these error calls */
		verbose(VERB_ALGO, "handle request called with err=%d", error);
		return 0;
	}

	if (worker->env.cfg->sock_queue_timeout && timeval_isset(&c->recv_tv)) {
		timeval_subtract(&wait_time, worker->env.now_tv, &c->recv_tv);
		wait_queue_time = wait_time.tv_sec * 1000000 +  wait_time.tv_usec;
		if (worker->stats.max_query_time_us < wait_queue_time)
			worker->stats.max_query_time_us = wait_queue_time;
		if(wait_queue_time >
			(long long)worker->env.cfg->sock_queue_timeout * 1000000) {
			/* count and drop queries that were sitting in the socket queue too long */
			worker->stats.num_queries_timed_out++;
			return 0;
		}
	}

#ifdef USE_DNSCRYPT
	repinfo->max_udp_size = worker->daemon->cfg->max_udp_size;
	if(!dnsc_handle_curved_request(worker->daemon->dnscenv, repinfo)) {
		worker->stats.num_query_dnscrypt_crypted_malformed++;
		return 0;
	}
	if(c->dnscrypt && !repinfo->is_dnscrypted) {
		char buf[LDNS_MAX_DOMAINLEN];
		/* Check if this is unencrypted and asking for certs */
		worker_check_request(c->buffer, worker, &check_result);
		if(check_result.value != 0) {
			verbose(VERB_ALGO,
				"dnscrypt: worker check request: bad query.");
			log_addr(VERB_CLIENT,"from",&repinfo->client_addr,
				repinfo->client_addrlen);
			if(check_result.value != -1) {
				query_error(c->buffer, check_result.value, 0);
				sldns_buffer_copy(c->dnscrypt_buffer, c->buffer);
				return 1;
			}
			comm_point_drop_reply(repinfo);
			return 0;
		}
		if(!query_info_parse(&qinfo, c->buffer)) {
			verbose(VERB_ALGO,
				"dnscrypt: worker parse request: formerror.");
			log_addr(VERB_CLIENT, "from", &repinfo->client_addr,
				repinfo->client_addrlen);
			if(worker_err_ratelimit(worker, LDNS_RCODE_FORMERR) == -1) {
				comm_point_drop_reply(repinfo);
				return 0;
			}
			query_error(c->buffer, LDNS_RCODE_FORMERR, 0);
			sldns_buffer_copy(c->dnscrypt_buffer, c->buffer);
			return 1;
		}
		dname_str(qinfo.qname, buf);
		if(!(qinfo.qtype == LDNS_RR_TYPE_TXT &&
			strcasecmp(buf,
			worker->daemon->dnscenv->provider_name) == 0)) {
			verbose(VERB_ALGO,
				"dnscrypt: not TXT \"%s\". Received: %s \"%s\"",
				worker->daemon->dnscenv->provider_name,
				sldns_rr_descript(qinfo.qtype)->_name,
				buf);
			if(worker_err_ratelimit(worker, LDNS_RCODE_SERVFAIL) == -1) {
				comm_point_drop_reply(repinfo);
				return 0;
			}
			query_error(c->buffer, LDNS_RCODE_SERVFAIL,
				qinfo.qname_len);
			worker->stats.num_query_dnscrypt_cleartext++;
			sldns_buffer_copy(c->dnscrypt_buffer, c->buffer);
			return 1;
		}
		worker->stats.num_query_dnscrypt_cert++;
		sldns_buffer_rewind(c->buffer);
	} else if(c->dnscrypt && repinfo->is_dnscrypted) {
		worker->stats.num_query_dnscrypt_crypted++;
	}
#endif
#ifdef USE_DNSTAP
	/*
	 * sending src (client)/dst (local service) addresses over DNSTAP from incoming request handler
	 */
	if(worker->dtenv.log_client_query_messages) {
		log_addr(VERB_ALGO, "request from client", &repinfo->client_addr, repinfo->client_addrlen);
		log_addr(VERB_ALGO, "to local addr", (void*)repinfo->c->socket->addr, repinfo->c->socket->addrlen);
		dt_msg_send_client_query(&worker->dtenv, &repinfo->client_addr, (void*)repinfo->c->socket->addr, c->type, c->ssl, c->buffer,
		((worker->env.cfg->sock_queue_timeout && timeval_isset(&c->recv_tv))?&c->recv_tv:NULL));
	}
#endif
	/* Check deny/refuse ACLs */
	if(repinfo->is_proxied) {
		if((ret=deny_refuse_all(c, &acl, worker, repinfo, &acladdr,
			worker->env.cfg->ede, 1, &check_result)) != -1) {
			if(ret == 1)
				goto send_reply;
			return ret;
		}
	}
	if((ret=deny_refuse_all(c, &acl, worker, repinfo, &acladdr,
		worker->env.cfg->ede, 0, &check_result)) != -1) {
		if(ret == 1)
			goto send_reply;
		return ret;
	}

	worker_check_request(c->buffer, worker, &check_result);
	if(check_result.value != 0) {
		verbose(VERB_ALGO, "worker check request: bad query.");
		log_addr(VERB_CLIENT,"from",&repinfo->client_addr, repinfo->client_addrlen);
		if(check_result.value != -1) {
			query_error(c->buffer, check_result.value, 0);
			return 1;
		}
		comm_point_drop_reply(repinfo);
		return 0;
	}

	worker->stats.num_queries++;
	pre_edns_ip_ratelimit = !worker->env.cfg->do_answer_cookie
		|| sldns_buffer_limit(c->buffer) < LDNS_HEADER_SIZE
		|| LDNS_ARCOUNT(sldns_buffer_begin(c->buffer)) == 0;

	/* If the IP rate limiting check needs extra EDNS information (e.g.,
	 * DNS Cookies) postpone the check until after EDNS is parsed. */
	if(pre_edns_ip_ratelimit) {
		/* NOTE: we always check the repinfo->client_address.
		 *       IP ratelimiting is implicitly disabled for proxies. */
		if(!check_ip_ratelimit(worker, &repinfo->client_addr,
			repinfo->client_addrlen, 0, c->buffer)) {
			worker->stats.num_queries_ip_ratelimited++;
			comm_point_drop_reply(repinfo);
			return 0;
		}
	}

	if(!query_info_parse(&qinfo, c->buffer)) {
		verbose(VERB_ALGO, "worker parse request: formerror.");
		log_addr(VERB_CLIENT, "from", &repinfo->client_addr,
			repinfo->client_addrlen);
		memset(&qinfo, 0, sizeof(qinfo)); /* zero qinfo.qname */
		if(worker_err_ratelimit(worker, LDNS_RCODE_FORMERR) == -1) {
			comm_point_drop_reply(repinfo);
			return 0;
		}
		query_error(c->buffer, LDNS_RCODE_FORMERR, 0);
		goto send_reply;
	}
	if(worker->env.cfg->log_queries) {
		char ip[128];
		addr_to_str(&repinfo->client_addr, repinfo->client_addrlen, ip, sizeof(ip));
		log_query_in(ip, qinfo.qname, qinfo.qtype, qinfo.qclass);
	}
	if(qinfo.qtype == LDNS_RR_TYPE_AXFR ||
		qinfo.qtype == LDNS_RR_TYPE_IXFR) {
		verbose(VERB_ALGO, "worker request: refused zone transfer.");
		log_addr(VERB_CLIENT, "from", &repinfo->client_addr,
			repinfo->client_addrlen);
		if(worker_err_ratelimit(worker, LDNS_RCODE_REFUSED) == -1) {
			comm_point_drop_reply(repinfo);
			return 0;
		}
		query_error(c->buffer, LDNS_RCODE_REFUSED, qinfo.qname_len);
		if(worker->stats.extended) {
			worker->stats.qtype[qinfo.qtype]++;
		}
		goto send_reply;
	}
	if(qinfo.qtype == LDNS_RR_TYPE_OPT ||
		qinfo.qtype == LDNS_RR_TYPE_TSIG ||
		qinfo.qtype == LDNS_RR_TYPE_TKEY ||
		qinfo.qtype == LDNS_RR_TYPE_MAILA ||
		qinfo.qtype == LDNS_RR_TYPE_MAILB ||
		(qinfo.qtype >= 128 && qinfo.qtype <= 248)) {
		verbose(VERB_ALGO, "worker request: formerror for meta-type.");
		log_addr(VERB_CLIENT, "from", &repinfo->client_addr,
			repinfo->client_addrlen);
		if(worker_err_ratelimit(worker, LDNS_RCODE_FORMERR) == -1) {
			comm_point_drop_reply(repinfo);
			return 0;
		}
		query_error(c->buffer, LDNS_RCODE_FORMERR, qinfo.qname_len);
		if(worker->stats.extended) {
			worker->stats.qtype[qinfo.qtype]++;
		}
		goto send_reply;
	}
	if((ret=parse_edns_from_query_pkt(
			c->buffer, &edns, worker->env.cfg, c, repinfo,
			*worker->env.now, worker->scratchpad,
			worker->daemon->cookie_secrets)) != 0) {
		struct edns_data reply_edns;
		verbose(VERB_ALGO, "worker parse edns: formerror.");
		log_addr(VERB_CLIENT, "from", &repinfo->client_addr,
			repinfo->client_addrlen);
		if(worker_err_ratelimit(worker, ret) == -1) {
			comm_point_drop_reply(repinfo);
			regional_free_all(worker->scratchpad);
			return 0;
		}
		memset(&reply_edns, 0, sizeof(reply_edns));
		reply_edns.edns_present = 1;
		reply_edns.edns_version = EDNS_ADVERTISED_VERSION;
		reply_edns.udp_size = EDNS_ADVERTISED_SIZE;
		error_encode(c->buffer, ret, &qinfo,
			*(uint16_t*)(void *)sldns_buffer_begin(c->buffer),
			sldns_buffer_read_u16_at(c->buffer, 2), &reply_edns);
		regional_free_all(worker->scratchpad);
		goto send_reply;
	}
	if(edns.edns_present) {
		if(edns.edns_version != 0) {
			edns.opt_list_in = NULL;
			edns.opt_list_out = NULL;
			edns.opt_list_inplace_cb_out = NULL;
			verbose(VERB_ALGO, "query with bad edns version.");
			log_addr(VERB_CLIENT, "from", &repinfo->client_addr,
				repinfo->client_addrlen);
			if(worker_err_ratelimit(worker, EDNS_RCODE_BADVERS) == -1) {
				comm_point_drop_reply(repinfo);
				regional_free_all(worker->scratchpad);
				return 0;
			}
			extended_error_encode(c->buffer, EDNS_RCODE_BADVERS, &qinfo,
				*(uint16_t*)(void *)sldns_buffer_begin(c->buffer),
				sldns_buffer_read_u16_at(c->buffer, 2), 0, &edns);
			regional_free_all(worker->scratchpad);
			goto send_reply;
		}
		if(edns.udp_size < NORMAL_UDP_SIZE &&
		   worker->daemon->cfg->harden_short_bufsize) {
			verbose(VERB_QUERY, "worker request: EDNS bufsize %d ignored",
				(int)edns.udp_size);
			log_addr(VERB_CLIENT, "from", &repinfo->client_addr,
				repinfo->client_addrlen);
			edns.udp_size = NORMAL_UDP_SIZE;
		}
	}

	/* Get stats for cookies */
	server_stats_downstream_cookie(&worker->stats, &edns);

	/* If the IP rate limiting check was postponed, check now. */
	if(!pre_edns_ip_ratelimit) {
		/* NOTE: we always check the repinfo->client_address.
		 *       IP ratelimiting is implicitly disabled for proxies. */
		if(!check_ip_ratelimit(worker, &repinfo->client_addr,
			repinfo->client_addrlen, edns.cookie_valid,
			c->buffer)) {
			worker->stats.num_queries_ip_ratelimited++;
			regional_free_all(worker->scratchpad);
			comm_point_drop_reply(repinfo);
			return 0;
		}
	}

	/* "if, else if" sequence below deals with downstream DNS Cookies */
	if(acl != acl_allow_cookie)
		; /* pass; No cookie downstream processing whatsoever */

	else if(edns.cookie_valid)
		; /* pass; Valid cookie is good! */

	else if(c->type != comm_udp)
		; /* pass; Stateful transport */

	else if(edns.cookie_present) {
		/* Cookie present, but not valid: Cookie was bad! */
		if(worker_err_ratelimit(worker, LDNS_EXT_RCODE_BADCOOKIE) == -1) {
			comm_point_drop_reply(repinfo);
			regional_free_all(worker->scratchpad);
			return 0;
		}
		extended_error_encode(c->buffer,
			LDNS_EXT_RCODE_BADCOOKIE, &qinfo,
			*(uint16_t*)(void *)
			sldns_buffer_begin(c->buffer),
			sldns_buffer_read_u16_at(c->buffer, 2),
			0, &edns);
		regional_free_all(worker->scratchpad);
		goto send_reply;
	} else {
		/* Cookie required, but no cookie present on UDP */
		verbose(VERB_ALGO, "worker request: "
			"need cookie or stateful transport");
		log_addr(VERB_ALGO, "from",&repinfo->remote_addr
		                          , repinfo->remote_addrlen);
		if(worker_err_ratelimit(worker, LDNS_RCODE_REFUSED) == -1) {
			comm_point_drop_reply(repinfo);
			regional_free_all(worker->scratchpad);
			return 0;
		}
		EDNS_OPT_LIST_APPEND_EDE(&edns.opt_list_out,
			worker->scratchpad, LDNS_EDE_OTHER,
			"DNS Cookie needed for UDP replies");
		error_encode(c->buffer,
			(LDNS_RCODE_REFUSED|BIT_TC), &qinfo,
			*(uint16_t*)(void *)
			sldns_buffer_begin(c->buffer),
			sldns_buffer_read_u16_at(c->buffer, 2),
			&edns);
		regional_free_all(worker->scratchpad);
		goto send_reply;
	}

	if(edns.udp_size > worker->daemon->cfg->max_udp_size &&
		c->type == comm_udp) {
		verbose(VERB_QUERY,
			"worker request: max UDP reply size modified"
			" (%d to max-udp-size)", (int)edns.udp_size);
		log_addr(VERB_CLIENT, "from", &repinfo->client_addr,
			repinfo->client_addrlen);
		edns.udp_size = worker->daemon->cfg->max_udp_size;
	}
	if(edns.udp_size < LDNS_HEADER_SIZE) {
		verbose(VERB_ALGO, "worker request: edns is too small.");
		log_addr(VERB_CLIENT, "from", &repinfo->client_addr,
			repinfo->client_addrlen);
		if(worker_err_ratelimit(worker, LDNS_RCODE_SERVFAIL) == -1) {
			comm_point_drop_reply(repinfo);
			regional_free_all(worker->scratchpad);
			return 0;
		}
		/* A small error without qname, and TC flag on. */
		query_error(c->buffer, LDNS_RCODE_SERVFAIL, 0);
		LDNS_TC_SET(sldns_buffer_begin(c->buffer));
		regional_free_all(worker->scratchpad);
		goto send_reply;
	}
	if(worker->stats.extended)
		server_stats_insquery(&worker->stats, c, qinfo.qtype,
			qinfo.qclass, &edns, repinfo);
	if(c->type != comm_udp)
#ifdef USE_DNSCRYPT
		edns.udp_size = (c->dnscrypt && repinfo->is_dnscrypted)
			? sldns_buffer_capacity(c->buffer) - DNSCRYPT_REPLY_HEADER_SIZE
			: 65535;
#else
		edns.udp_size = 65535; /* max size for TCP replies */
#endif
	if(qinfo.qclass == LDNS_RR_CLASS_CH && answer_chaos(worker, &qinfo,
		&edns, repinfo, c->buffer)) {
		regional_free_all(worker->scratchpad);
		goto send_reply;
	}
	if(LDNS_OPCODE_WIRE(sldns_buffer_begin(c->buffer)) ==
		LDNS_PACKET_NOTIFY) {
		answer_notify(worker, &qinfo, &edns, c->buffer,
			&repinfo->client_addr, repinfo->client_addrlen);
		regional_free_all(worker->scratchpad);
		goto send_reply;
	}
	if(local_zones_answer(worker->daemon->local_zones, &worker->env, &qinfo,
		&edns, c->buffer, worker->scratchpad, repinfo, acladdr->taglist,
		acladdr->taglen, acladdr->tag_actions,
		acladdr->tag_actions_size, acladdr->tag_datas,
		acladdr->tag_datas_size, worker->daemon->cfg->tagname,
		worker->daemon->cfg->num_tags, acladdr->view)) {
		regional_free_all(worker->scratchpad);
		if(sldns_buffer_limit(c->buffer) == 0) {
			comm_point_drop_reply(repinfo);
			return 0;
		}
		goto send_reply;
	}
	if(worker->env.auth_zones &&
		rpz_callback_from_worker_request(worker->env.auth_zones,
		&worker->env, &qinfo, &edns, c->buffer, worker->scratchpad,
		repinfo, acladdr->taglist, acladdr->taglen, &worker->stats,
		&rpz_passthru)) {
		regional_free_all(worker->scratchpad);
		if(sldns_buffer_limit(c->buffer) == 0) {
			comm_point_drop_reply(repinfo);
			return 0;
		}
		goto send_reply;
	}
	if(worker->env.auth_zones &&
		auth_zones_downstream_answer(worker->env.auth_zones,
		&worker->env, &qinfo, &edns, repinfo, c->buffer,
		worker->scratchpad)) {
		regional_free_all(worker->scratchpad);
		if(sldns_buffer_limit(c->buffer) == 0) {
			comm_point_drop_reply(repinfo);
			return 0;
		}
		/* set RA for everyone that can have recursion (based on
		 * access control list) */
		if(LDNS_RD_WIRE(sldns_buffer_begin(c->buffer)) &&
		   acl != acl_deny_non_local && acl != acl_refuse_non_local)
			LDNS_RA_SET(sldns_buffer_begin(c->buffer));
		goto send_reply;
	}

	/* We've looked in our local zones. If the answer isn't there, we
	 * might need to bail out based on ACLs now. */
	if((ret=deny_refuse_non_local(c, acl, worker, repinfo, acladdr,
		worker->env.cfg->ede, &check_result)) != -1)
	{
		regional_free_all(worker->scratchpad);
		if(ret == 1)
			goto send_reply;
		return ret;
	}

	/* If this request does not have the recursion bit set, verify
	 * ACLs allow the recursion bit to be treated as set. */
	if(!(LDNS_RD_WIRE(sldns_buffer_begin(c->buffer))) &&
		acl == acl_allow_setrd ) {
		LDNS_RD_SET(sldns_buffer_begin(c->buffer));
	}

	/* If this request does not have the recursion bit set, verify
	 * ACLs allow the snooping. */
	if(!(LDNS_RD_WIRE(sldns_buffer_begin(c->buffer))) &&
		acl != acl_allow_snoop ) {
		log_addr(VERB_ALGO, "refused nonrec (cache snoop) query from",
			&repinfo->client_addr, repinfo->client_addrlen);
		/* This ratelimited error query is accounted in the stats,
		 * as an incoming query. */
		if(worker_err_ratelimit(worker, LDNS_RCODE_REFUSED) == -1) {
			comm_point_drop_reply(repinfo);
			regional_free_all(worker->scratchpad);
			return 0;
		}
		if(worker->env.cfg->ede) {
			EDNS_OPT_LIST_APPEND_EDE(&edns.opt_list_out,
				worker->scratchpad, LDNS_EDE_NOT_AUTHORITATIVE, "");
		}
		error_encode(c->buffer, LDNS_RCODE_REFUSED, &qinfo,
			*(uint16_t*)(void *)sldns_buffer_begin(c->buffer),
			sldns_buffer_read_u16_at(c->buffer, 2), &edns);
		regional_free_all(worker->scratchpad);
		goto send_reply;
	}

	/* adblock lists: a blocked query name is answered here */
	if(worker_adblock_query(worker, &qinfo, &edns, repinfo, c)) {
		regional_free_all(worker->scratchpad);
		goto send_reply;
	}

	/* If we've found a local alias, replace the qname with the alias
	 * target before resolving it. */
	if(qinfo.local_alias) {
		if(qinfo.local_alias->rrset &&
			qinfo.local_alias->rrset->rk.dname)
			/* Store the original qname, used for logs, since
			 * local_alias can be removed by region_free_all. */
			alias_orig_qname = qinfo.local_alias->rrset->rk.dname;
		if(!local_alias_shallow_copy_qname(qinfo.local_alias, &qinfo.qname,
			&qinfo.qname_len)) {
			regional_free_all(worker->scratchpad);
			return 0; /* drop it */
		}
	}

	/* If we may apply IP-based actions to the answer, build the client
	 * information.  As this can be expensive, skip it if there is
	 * absolutely no possibility of it. */
	if((worker->daemon->use_response_ip || worker->daemon->use_rpz) &&
		(qinfo.qtype == LDNS_RR_TYPE_A ||
		qinfo.qtype == LDNS_RR_TYPE_AAAA ||
		qinfo.qtype == LDNS_RR_TYPE_ANY)) {
		cinfo_tmp.taglist = acladdr->taglist;
		cinfo_tmp.taglen = acladdr->taglen;
		cinfo_tmp.tag_actions = acladdr->tag_actions;
		cinfo_tmp.tag_actions_size = acladdr->tag_actions_size;
		cinfo_tmp.tag_datas = acladdr->tag_datas;
		cinfo_tmp.tag_datas_size = acladdr->tag_datas_size;
		cinfo_tmp.view = acladdr->view;
		cinfo_tmp.view_name = NULL;
		cinfo = &cinfo_tmp;
	}

	/* Keep the original edns list around. The pointer could change if there is
	 * a cached answer (through the inplace callback function there).
	 * No need to actually copy the contents as they shouldn't change.
	 * Used while prefetching and subnet is enabled. */
	original_edns_list = edns.opt_list_in;
	/* the join window (captive-join): a branch on a flag of this worker
	 * when the option is no. Only a question that may recurse can leak */
	if(worker->join_gate && LDNS_RD_WIRE(sldns_buffer_begin(c->buffer)) &&
		worker_join_gate(worker, &qinfo,
		sldns_buffer_read_u16_at(c->buffer, 2))) {
		comm_point_drop_reply(repinfo);
		regional_free_all(worker->scratchpad);
		return 0;
	}
lookup_cache:
	/* Lookup the cache.  In case we chase an intermediate CNAME chain
	 * this is a two-pass operation, and lookup_qinfo is different for
	 * each pass.  We should still pass the original qinfo to
	 * answer_from_cache(), however, since it's used to build the reply. */
	if(!edns_bypass_cache_stage(edns.opt_list_in, &worker->env)) {
		is_expired_answer = 0;
		expired_age = 0;
		is_secure_answer = 0;
		h = query_info_hash(lookup_qinfo, sldns_buffer_read_u16_at(c->buffer, 2));
		/* cache refresh: count client recursion queries, hits and
		 * misses, on the first pass only (not the CNAME pass) */
		if(worker->env.cache_refresh && lookup_qinfo == &qinfo &&
			LDNS_RD_WIRE(sldns_buffer_begin(c->buffer))
			&& cache_refresh_trackable(&qinfo) &&
			cache_refresh_hit(worker->env.cache_refresh, &qinfo,
			sldns_buffer_read_u16_at(c->buffer, 2), (uint32_t)h,
			*worker->env.now) && worker->thread_num == 0)
			worker_cache_refresh_kick(worker);
		if((e=slabhash_lookup(worker->env.msg_cache, h, lookup_qinfo, 0))) {
			struct reply_info* rep = (struct reply_info*)e->data;
			/* answer from cache - we have acquired a readlock on it */
			if(answer_from_cache(worker, &qinfo, cinfo, &need_drop,
				&is_expired_answer, &expired_age, &is_secure_answer,
				&alias_rrset, &partial_rep, rep,
				*(uint16_t*)(void *)sldns_buffer_begin(c->buffer),
				sldns_buffer_read_u16_at(c->buffer, 2), repinfo,
				&edns, &rpz_passthru)) {
				/* prefetch it if the prefetch TTL expired.
				 * Note that if there is more than one pass
				 * its qname must be that used for cache
				 * lookup. */
				if((worker->env.cfg->prefetch &&
					rep->prefetch_ttl <= *worker->env.now) ||
					(worker->env.cfg->serve_expired &&
					TTL_IS_EXPIRED(rep->ttl, *worker->env.now) &&
					!(*worker->env.now < rep->serve_expired_norec_ttl))) {
					time_t leeway =
						TTL_IS_EXPIRED(rep->ttl, *worker->env.now)
						? 0 : rep->ttl - *worker->env.now;
					lock_rw_unlock(&e->lock);

					reply_and_prefetch(worker, lookup_qinfo,
						sldns_buffer_read_u16_at(c->buffer, 2),
						repinfo, leeway,
						(partial_rep || need_drop),
						rpz_passthru,
						original_edns_list);
					if(!partial_rep) {
						rc = 0;
						regional_free_all(worker->scratchpad);
						goto send_reply_rc;
					}
				} else if(!partial_rep) {
					lock_rw_unlock(&e->lock);
					regional_free_all(worker->scratchpad);
					goto send_reply;
				} else {
					/* Note that we've already released the
					 * lock if we're here after prefetch. */
					lock_rw_unlock(&e->lock);
				}
				/* We've found a partial reply ending with an
				 * alias.  Replace the lookup qinfo for the
				 * alias target and lookup the cache again to
				 * (possibly) complete the reply.  As we're
				 * passing the "base" reply, there will be no
				 * more alias chasing. */
				memset(&qinfo_tmp, 0, sizeof(qinfo_tmp));
				get_cname_target(alias_rrset, &qinfo_tmp.qname,
					&qinfo_tmp.qname_len);
				if(!qinfo_tmp.qname) {
					log_err("unexpected: invalid answer alias");
					regional_free_all(worker->scratchpad);
					return 0; /* drop query */
				}
				qinfo_tmp.qtype = qinfo.qtype;
				qinfo_tmp.qclass = qinfo.qclass;
				lookup_qinfo = &qinfo_tmp;
				goto lookup_cache;
			}
			verbose(VERB_ALGO, "answer from the cache failed");
			lock_rw_unlock(&e->lock);
		}

		if(!LDNS_RD_WIRE(sldns_buffer_begin(c->buffer))) {
			if(answer_norec_from_cache(worker, &qinfo,
				*(uint16_t*)(void *)sldns_buffer_begin(c->buffer),
				sldns_buffer_read_u16_at(c->buffer, 2), repinfo,
				&edns)) {
				regional_free_all(worker->scratchpad);
				goto send_reply;
			}
			verbose(VERB_ALGO, "answer norec from cache -- "
				"need to validate or not primed");
		}
	}
	sldns_buffer_rewind(c->buffer);
	server_stats_querymiss(&worker->stats, worker);

	if(verbosity >= VERB_CLIENT) {
		if(c->type == comm_udp)
			log_addr(VERB_CLIENT, "udp request from",
				&repinfo->client_addr, repinfo->client_addrlen);
		else	log_addr(VERB_CLIENT, "tcp request from",
				&repinfo->client_addr, repinfo->client_addrlen);
	}

	/* grab a work request structure for this new request */
	mesh_new_client(worker->env.mesh, &qinfo, cinfo,
		sldns_buffer_read_u16_at(c->buffer, 2),
		&edns, repinfo, *(uint16_t*)(void *)sldns_buffer_begin(c->buffer),
		rpz_passthru);
	regional_free_all(worker->scratchpad);
	worker_mem_report(worker, NULL);
	return 0;

send_reply:
	rc = 1;
send_reply_rc:
	if(need_drop) {
		comm_point_drop_reply(repinfo);
		return 0;
	}
	if(is_expired_answer) {
		worker->stats.ans_expired++;
		/* how long past its expiry, for the cache refresh report */
		if(expired_age > 600)
			worker->stats.ans_expired_over_10m++;
		if(expired_age > 3600)
			worker->stats.ans_expired_over_1h++;
		if(expired_age > 7200)
			worker->stats.ans_expired_over_2h++;
	}
	server_stats_insrcode(&worker->stats, c->buffer);
	if(worker->stats.extended) {
		if(is_secure_answer) worker->stats.ans_secure++;
	}
#ifdef USE_DNSTAP
	/*
	 * sending src (client)/dst (local service) addresses over DNSTAP from send_reply code label (when we serviced local zone for ex.)
	 */
	if(worker->dtenv.log_client_response_messages && rc !=0) {
		log_addr(VERB_ALGO, "from local addr", (void*)repinfo->c->socket->addr, repinfo->c->socket->addrlen);
		log_addr(VERB_ALGO, "response to client", &repinfo->client_addr, repinfo->client_addrlen);
		dt_msg_send_client_response(&worker->dtenv, &repinfo->client_addr, (void*)repinfo->c->socket->addr, c->type, c->ssl, c->buffer);
	}
#endif
	if(worker->env.cfg->log_replies)
	{
		struct timeval tv;
		memset(&tv, 0, sizeof(tv));
		if(alias_orig_qname) {
			/* log original qname, before the local alias was
			 * used to resolve that CNAME to something else */
			qinfo.qname = alias_orig_qname;
			log_reply_info(NO_VERBOSE, &qinfo,
				&repinfo->client_addr, repinfo->client_addrlen,
				tv, 1, c->buffer,
				(worker->env.cfg->log_destaddr?(void*)repinfo->c->socket->addr:NULL),
				c->type, c->ssl);
		} else {
			log_reply_info(NO_VERBOSE, &qinfo,
				&repinfo->client_addr, repinfo->client_addrlen,
				tv, 1, c->buffer,
				(worker->env.cfg->log_destaddr?(void*)repinfo->c->socket->addr:NULL),
				c->type, c->ssl);
		}
	}
#ifdef USE_DNSCRYPT
	if(!dnsc_handle_uncurved_request(repinfo, c->buffer)) {
		return 0;
	}
#endif
	return rc;
}

void
worker_sighandler(int sig, void* arg)
{
	/* note that log, print, syscalls here give race conditions.
	 * And cause hangups if the log-lock is held by the application. */
	struct worker* worker = (struct worker*)arg;
	switch(sig) {
#ifdef SIGHUP
		case SIGHUP:
			comm_base_exit(worker->base);
			break;
#endif
#ifdef SIGBREAK
		case SIGBREAK:
#endif
		case SIGINT:
			worker->need_to_exit = 1;
			comm_base_exit(worker->base);
			break;
#ifdef SIGQUIT
		case SIGQUIT:
			worker->need_to_exit = 1;
			comm_base_exit(worker->base);
			break;
#endif
		case SIGTERM:
			worker->need_to_exit = 1;
			comm_base_exit(worker->base);
			break;
		default:
			/* unknown signal, ignored */
			break;
	}
}

/** restart statistics timer for worker, if enabled */
static void
worker_restart_timer(struct worker* worker)
{
	if(worker->env.cfg->stat_interval > 0) {
		struct timeval tv;
		if(worker->daemon->stat_time_specific) {
			struct timeval dest, now;
			int interval = worker->env.cfg->stat_interval;
			int offset = worker->daemon->stat_time_offset;
			int nows, spec;
			if(gettimeofday(&now, NULL) < 0)
				log_err("gettimeofday: %s", strerror(errno));
#ifndef S_SPLINT_S
			nows = (int)now.tv_sec;
			/* The next time is on the timer interval, at the
			 * specific offset, time value % interval = offset. */
			/* It relies on the integer division below to drop the
			 * remainder in order to calculate the expected
			 * result. */
			spec = ((nows-offset)/interval+1)*interval+offset;
			/* This is instead of an assertion, and should not
			 * be needed. So assert(spec > nows), tv is going to
			 * be positive. */
			if(spec<=nows) spec += interval;
			dest.tv_sec = spec;
			dest.tv_usec = 0;
#endif
			/* Subtract in timeval, so the fractions of a second
			 * are rounded to the whole specific time. */
			timeval_subtract(&tv, &dest, &now);
		} else {
#ifndef S_SPLINT_S
			tv.tv_sec = worker->env.cfg->stat_interval;
			tv.tv_usec = 0;
#endif
		}
		comm_timer_set(worker->stat_timer, &tv);
	}
}

void worker_stat_timer_cb(void* arg)
{
	struct worker* worker = (struct worker*)arg;
	server_stats_log(&worker->stats, worker, worker->thread_num);
	mesh_stats(worker->env.mesh, "mesh has");
	worker_mem_report(worker, NULL);
	/* SHM is enabled, process data to SHM */
	if (worker->daemon->cfg->shm_enable) {
		shm_main_run(worker);
	}
	if(!worker->daemon->cfg->stat_cumulative) {
		worker_stats_clear(worker);
	}
	/* start next timer */
	worker_restart_timer(worker);
}

/** hand worker 0's served-expired counts to the cache refresher, for its
 * summary line */
static void
worker_cache_refresh_stale(struct worker* worker)
{
	long long over[3];
	over[0] = worker->stats.ans_expired_over_10m +
		(long long)worker->env.mesh->ans_expired_over[0];
	over[1] = worker->stats.ans_expired_over_1h +
		(long long)worker->env.mesh->ans_expired_over[1];
	over[2] = worker->stats.ans_expired_over_2h +
		(long long)worker->env.mesh->ans_expired_over[2];
	cache_refresh_stale_counts(worker->env.cache_refresh, over);
}

void worker_cache_refresh_timer_cb(void* arg)
{
	struct worker* worker = (struct worker*)arg;
	struct timeval tv;
	long long ms;
	if(!worker->env.cache_refresh || !worker->refresh_timer)
		return;
	worker_cache_refresh_stale(worker);
	ms = cache_refresh_tick(worker->env.cache_refresh, &worker->env,
		worker->daemon->local_zones);
#ifndef S_SPLINT_S
	tv.tv_sec = (time_t)(ms / 1000);
	tv.tv_usec = (int)((ms % 1000) * 1000);
#endif
	comm_timer_set(worker->refresh_timer, &tv);
}

void worker_cache_refresh_kick(struct worker* worker)
{
	struct timeval tv;
	long long now_ms, ms;
	if(!worker->refresh_timer)
		return;
	now_ms = (long long)worker->env.now_tv->tv_sec*1000 +
		(long long)worker->env.now_tv->tv_usec/1000;
	ms = cache_refresh_kick(worker->env.cache_refresh, now_ms);
	if(ms < 0)
		return;
#ifndef S_SPLINT_S
	tv.tv_sec = (time_t)(ms / 1000);
	tv.tv_usec = (int)((ms % 1000) * 1000);
#endif
	comm_timer_set(worker->refresh_timer, &tv);
}

/** the arguments of worker_flush_bogus for the traverse callbacks */
struct flush_bogus_info {
	/** the worker */
	struct worker* worker;
	/** the time to set the entries expired to */
	time_t expired;
	/** remove the messages from cachedb too */
	int remcachedb;
	/** number of rrsets, messages and key entries set expired */
	size_t num_rrsets, num_msgs, num_keys;
};

/** callback to set bogus rrsets expired */
static void
bogus_del_rrset(struct lruhash_entry* e, void* arg)
{
	/* entry is locked */
	struct flush_bogus_info* inf = (struct flush_bogus_info*)arg;
	struct packed_rrset_data* d = (struct packed_rrset_data*)e->data;
	if(d->security == sec_status_bogus && d->ttl > inf->expired) {
		d->ttl = inf->expired;
		inf->num_rrsets++;
	}
}

/** callback to set bogus messages expired */
static void
bogus_del_msg(struct lruhash_entry* e, void* arg)
{
	/* entry is locked */
	struct flush_bogus_info* inf = (struct flush_bogus_info*)arg;
	struct reply_info* d = (struct reply_info*)e->data;
	if(d->security == sec_status_bogus && d->ttl > inf->expired) {
		d->ttl = inf->expired;
		d->prefetch_ttl = inf->expired;
		d->serve_expired_ttl = inf->expired;
		inf->num_msgs++;
#ifdef USE_CACHEDB
		if(inf->remcachedb && inf->worker->env.cachedb_enabled)
			cachedb_msg_remove_qinfo(&inf->worker->env,
				&((struct msgreply_entry*)e->key)->key);
#endif
	}
}

/** callback to set bad keys expired */
static void
bogus_del_kcache(struct lruhash_entry* e, void* arg)
{
	/* entry is locked */
	struct flush_bogus_info* inf = (struct flush_bogus_info*)arg;
	struct key_entry_data* d = (struct key_entry_data*)e->data;
	if(d->isbad && d->ttl > inf->expired) {
		d->ttl = inf->expired;
		inf->num_keys++;
	}
}

void worker_flush_bogus(struct worker* worker, int remcachedb,
	size_t* num_rrsets, size_t* num_msgs, size_t* num_keys)
{
	struct flush_bogus_info inf;
	/* what we do is to set them all expired */
	inf.worker = worker;
	inf.expired = *worker->env.now;
	inf.expired -= 3; /* handle 3 seconds skew between threads */
	inf.remcachedb = remcachedb;
	inf.num_rrsets = 0;
	inf.num_msgs = 0;
	inf.num_keys = 0;
	slabhash_traverse(&worker->env.rrset_cache->table, 1,
		&bogus_del_rrset, &inf);
	slabhash_traverse(worker->env.msg_cache, 1, &bogus_del_msg, &inf);
	/* and validator cache */
	if(worker->env.key_cache) {
		slabhash_traverse(worker->env.key_cache->slab, 1,
			&bogus_del_kcache, &inf);
	}
	if(num_rrsets) *num_rrsets = inf.num_rrsets;
	if(num_msgs) *num_msgs = inf.num_msgs;
	if(num_keys) *num_keys = inf.num_keys;
}

/** cafe mode: the first address the iterator would not send to, as
 * iter_filter_unsuitable decides: it is on the do-not-query list
 * (do-not-query-address, and with do-not-query-localhost: yes also
 * loopback, 0.0.0.0/8, :: and IPv4-mapped IPv6), or its address family is
 * off (do-ip6: no; do-ip4: no without NAT64). The iterator lets an address
 * of the NAT64 prefix through the list; the command does not. Returns 0
 * and the error text if there is one */
static int
worker_captive_unsuitable(struct worker* worker, struct captive_args* a,
	char* err, size_t errlen)
{
	int m = modstack_find(&worker->env.mesh->mods, "iterator"), i;
	struct iter_env* ie;
	char s[128];
	if(m == -1 || !worker->env.modinfo[m])
		return 1;
	ie = (struct iter_env*)worker->env.modinfo[m];
	for(i=0; i<a->num; i++) {
		int ip6 = addr_is_ip6(&a->addr[i], a->addrlen[i]);
		if(ie->donotq && donotq_lookup(ie->donotq, &a->addr[i],
			a->addrlen[i])) {
			addr_to_str(&a->addr[i], a->addrlen[i], s, sizeof(s));
			snprintf(err, errlen, "error: address on the "
				"do-not-query list: %s", s);
			return 0;
		}
		if((ip6 && !ie->supports_ipv6) || (!ip6 &&
			!ie->supports_ipv4 && !ie->nat64.use_nat64)) {
			addr_to_str(&a->addr[i], a->addrlen[i], s, sizeof(s));
			snprintf(err, errlen, "error: address family is off "
				"(%s: no): %s", ip6?"do-ip6":"do-ip4", s);
			return 0;
		}
	}
	return 1;
}

static void worker_join_closed(struct worker* worker,
	const struct captive_window_end* e);
static void worker_join_rearm(struct worker* worker);

/** cafe mode that a login verdict of the detector entered (captive-detect:
 * yes) is on, or its lease ran out and nobody cleaned up yet
 * @param ifname: only for this interface, or NULL for any. */
static int
worker_detect_on(struct worker* worker, const char* ifname)
{
	return worker->detect_lease_ms != 0 &&
		captive_join_ours(worker->env.captive, ifname);
}

/** a join is still being asked about: a request for the test page is under
 * way, or (captive-detect: yes) the next one is due later
 * @param ifname: only for this interface, or NULL for any. */
static int
worker_detect_asking(struct worker* worker, const char* ifname)
{
	if(!worker->captive_detect)
		return 0;
	return captive_detect_busy(worker->captive_detect, ifname) ||
		(worker->detect_ask_ms != 0 && (!ifname ||
		strcmp(worker->detect_args.ifname, ifname) == 0));
}

/** the test page of this join is not asked for (any more), and the request
 * under way ends with no verdict: it is of a network that is gone, or cafe
 * mode begins or ends. The state itself is not changed; the caller sets the
 * timer of the window again */
static void
worker_detect_cancel(struct worker* worker)
{
	int asking = worker_detect_asking(worker, NULL);
	worker->detect_tries = 0;
	worker->detect_limit_ms = 0;
	worker->detect_ask_ms = 0;
	worker->detect_left = 0;
	worker->detect_args.num = 0;
	if(!asking)
		return;
	captive_detect_cancel(worker->captive_detect);
	captive_join_page(worker->env.captive, "dropped");
}

int worker_captive_set(struct worker* worker, struct captive_args* a,
	char* err, size_t errlen)
{
	time_t now = *worker->env.now;
	enum captive_change ch;
	const char* m;
	char buf[512];
	int window;
	if(!worker->env.captive) {
		snprintf(err, errlen, "error: no cafe mode state");
		return 0;
	}
	if((m = captive_unsupported_module(&worker->env.mesh->mods))) {
		snprintf(err, errlen, "error: captive mode does not support "
			"the %s module", m);
		return 0;
	}
	if(!worker_captive_unsuitable(worker, a, err, errlen))
		return 0;
	worker_detect_cancel(worker);
	/* cafe mode of a login verdict is the command's from here on */
	worker->detect_lease_ms = 0;
	/* the hold first: the refreshes in flight are released as aborted
	 * before the request list goes */
	if(worker->env.cache_refresh)
		cache_refresh_hold(worker->env.cache_refresh, now + a->secs,
			now);
	window = captive_join_next_ms(worker->env.captive) >= 0;
	ch = captive_set(worker->env.captive, a, now);
	/* the command ended an open join window, the one of log-only too: the
	 * retry of its join probe goes with it. In cafe mode nothing is sent
	 * to the normal upstreams, and the join probe asks them. The request
	 * list, and a probe that is under way with it, goes only when cafe
	 * mode is entered (its callback finds no window then and asks for no
	 * retry). When the state was on already (a real window is, the
	 * addresses are replaced) the probe lives on: the iterator sends
	 * nothing more for it (iter_captive_fits) */
	worker->join_retry_seq = 0;
	worker_join_rearm(worker);
	if(window)
		verbose(VERB_OPS, "captive-join: window closed%s: cafe mode "
			"was set by a command", captive_join_is_real(
			worker->env.captive) ? "" : " (log-only)");
	if(ch == captive_entered)
		mesh_delete_all(worker->env.mesh);
	captive_status(worker->env.captive, now, buf, sizeof(buf));
	if(ch == captive_renewed)
		verbose(VERB_ALGO, "captive: renewed, %s", buf);
	else	verbose(VERB_OPS, "captive: %s, %s", ch == captive_entered ?
			"entered" : "addresses replaced", buf);
	return 1;
}

/** captive off ended an open join window: the log has a line for it, as
 * for every other end of a window (the counts of the window are in the
 * status, join: last window ended: off) */
static void
worker_join_off_log(struct worker* worker)
{
	verbose(VERB_OPS, "captive-join: window closed%s: captive off",
		captive_join_is_real(worker->env.captive) ? "" :
		" (log-only)");
}

/** the upstream servers can be reached again: clear what is stored of their
 * failures, so that they are asked at once, and let the cache refresher go.
 * The request list stays */
static void
worker_captive_retry(struct worker* worker)
{
	time_t now = *worker->env.now;
	slabhash_clear(worker->env.infra_cache->hosts);
	/* a lookup that validated with a held DNSKEY or DS fetch stored a
	 * bad key and a bogus answer, for val-bogus-ttl; as flush_bogus,
	 * all bogus entries and bad keys are set expired, not only those */
	worker_flush_bogus(worker, 0, NULL, NULL, NULL);
	if(worker->env.cache_refresh) {
		cache_refresh_hold(worker->env.cache_refresh, 0, now);
		(void)cache_refresh_servers_flushed(worker->env.cache_refresh,
			now);
		worker_cache_refresh_kick(worker);
	}
}

/** cafe mode ended: drop and clear what it left in this thread and in the
 * caches, and let the cache refresher go */
static void
worker_captive_cleanup(struct worker* worker)
{
	mesh_delete_all(worker->env.mesh);
	worker_captive_retry(worker);
}

/** leave cafe mode, as worker_captive_off, but the asking for the test page
 * goes on, if there is any */
static int
worker_captive_leave(struct worker* worker)
{
	time_t now = *worker->env.now;
	/* one that a login verdict entered is cleaned up after also when its
	 * lease ran out just now, before its timer saw it */
	int window, ours = worker_detect_on(worker, NULL);
	worker->detect_lease_ms = 0;
	if(!ours && !captive_active(worker->env.captive, now, NULL)) {
		struct captive_window_end e;
		/* off, or its lease ran out: nothing is dropped or
		 * cleared; a lapsed state is marked off. A real join window
		 * can be past its deadline and still open, when the timer of
		 * worker 0 is late: it ends as its timer would have ended it
		 * (no verdict, with its cleanup), not silently */
		if(captive_join_expire(worker->env.captive, now, &e, NULL))
			worker_join_closed(worker, &e);
		/* read after that: a window that ended there has its line */
		window = captive_join_next_ms(worker->env.captive) >= 0;
		(void)captive_leave(worker->env.captive, now);
		if(window)
			worker_join_off_log(worker);
		/* a window of log-only that was open ended here: the retry
		 * of its join probe goes with it, and the timer of the
		 * window is not left set */
		worker->join_retry_seq = 0;
		worker_join_rearm(worker);
		return 0;
	}
	/* the state ends first, and an open join window and the retry of its
	 * join probe with it; the request list goes after that. The join
	 * probe is dropped with the list and its callback is called: it
	 * finds no window, so it asks for no retry (in the other order it
	 * found its window open and set a retry for a window that the
	 * next line ended) */
	window = captive_join_next_ms(worker->env.captive) >= 0;
	(void)captive_leave(worker->env.captive, now);
	worker->join_retry_seq = 0;
	worker_join_rearm(worker);
	if(window)
		worker_join_off_log(worker);
	worker_captive_cleanup(worker);
	verbose(VERB_OPS, "captive: left");
	return 1;
}

int worker_captive_off(struct worker* worker)
{
	if(!worker->env.captive)
		return 0;
	worker_detect_cancel(worker);
	return worker_captive_leave(worker);
}

/* ---- the join window (captive-join): worker 0 ---- */

/** the argument of the join probe's callback: on the heap, freed by the
 * callback once (it is called once, also with SERVFAIL when the mesh is
 * cleared). Its number is the window it began for: the answer of an older
 * window's probe is no verdict of this one. */
struct join_probe_arg {
	/** the worker */
	struct worker* worker;
	/** the window */
	unsigned int seq;
	/** this is the retry: there is no other */
	int retried;
};

/** when the join probe got no answer, it is asked once more after this long
 * (ms), if the window still has at least JOIN_PROBE_RETRY_ROOM_MS after it:
 * the hold time of 3 s covers one retry of the probe */
#define JOIN_PROBE_RETRY_MS 1000
/** the least time a retry of the join probe is given to answer, ms */
#define JOIN_PROBE_RETRY_ROOM_MS 500

/** with captive-detect: yes the test page is asked again this long after a
 * verdict, while there is a login page, ms */
#define DETECT_AGAIN_MS 10000
/** ... for this long after the first login verdict of a join, ms: a network
 * cannot keep cafe mode on for longer */
#define DETECT_LIMIT_MS (30*60*1000)
/** ... and when the first ask of a join had no usable answer (a login network
 * that is slow to start), this long after each such verdict, ms */
#define DETECT_EARLY_MS 3000
/** ... at most this many more times */
#define DETECT_EARLY_TRIES 5

/** the ms to the sooner of two times
 * @param ms: the ms to the first, -1 for none.
 * @param due: the second on the clock of the join window, 0 for none. */
static long long
worker_join_sooner(long long ms, long long due)
{
	long long r;
	if(due == 0)
		return ms;
	r = due - captive_join_now_ms();
	if(r < 0)
		r = 0;
	return (ms < 0 || r < ms) ? r : ms;
}

/** the timer of the window's hold time: set to when it is over, or off.
 * With captive-detect: yes also for the next ask for the test page, and for
 * the end of the lease of cafe mode */
static void
worker_join_rearm(struct worker* worker)
{
	struct timeval tv;
	long long ms;
	if(!worker->captive_join_timer || !worker->env.captive)
		return;
	if(worker->join_timer_stalled) {
		/* tests only: the thread is late */
		if(comm_timer_is_set(worker->captive_join_timer))
			comm_timer_disable(worker->captive_join_timer);
		return;
	}
	ms = captive_join_next_ms(worker->env.captive);
	if(worker->join_retry_seq != 0) {
		/* the retry of the join probe is due before the hold time ends */
		long long r = worker->join_retry_ms - captive_join_now_ms();
		if(r < 0)
			r = 0;
		if(ms < 0 || r < ms)
			ms = r;
	}
	ms = worker_join_sooner(ms, worker->detect_ask_ms);
	ms = worker_join_sooner(ms, worker->detect_lease_ms);
	if(ms < 0) {
		if(comm_timer_is_set(worker->captive_join_timer))
			comm_timer_disable(worker->captive_join_timer);
		return;
	}
	if(ms < 1)
		ms = 1;
#ifndef S_SPLINT_S
	tv.tv_sec = (time_t)(ms / 1000);
	tv.tv_usec = (int)((ms % 1000) * 1000);
#endif
	comm_timer_set(worker->captive_join_timer, &tv);
}

/** the words of how a window ended */
static const char*
worker_join_end_word(const struct captive_window_end* e, int hold_secs,
	char* buf, size_t len)
{
	if(e->login && e->did == cld_could_not)
		return "a login page, cafe mode was not entered";
	if(e->login)
		return e->shadow && e->did == cld_would ? "a login page, "
			"would enter cafe mode" : "a login page, cafe mode";
	switch(e->why) {
	case cje_open:
		if(e->by == cje_page)
			return e->shadow ? "the network is open, would go on "
				"as normal (the test page was the expected "
				"one)" : "the network is open (the test page "
				"was the expected one)";
		if(e->by != cje_doh)
			return e->shadow ? "the network is open, would go on "
				"as normal" : "the network is open";
		return e->shadow ? "the network is open, would go on as "
			"normal (a connection opened before the window may "
			"have carried the probe)" : "the network is open";
	case cje_timeout:
		/* a shadow window asks its probe the normal way, not scoped
		 * to the interface (only the test page is, in log-only): on a
		 * network whose interface has no default route a real
		 * window's scoped probe could have been answered */
		snprintf(buf, len, "no verdict in %d s, unknown, %sfail "
			"closed%s", hold_secs, e->shadow ? "would " : "",
			e->shadow ? " (the probe was not scoped to the "
			"interface: a lower bound for open)" : "");
		return buf;
	case cje_link_lost: return "the link or the lease is gone";
	case cje_tunnel: return "a tunnel holds the default route";
	case cje_off: return "captive off";
	case cje_replaced: return "a new network";
	default: break;
	}
	return "the network is open";
}

/** a window ended: say how, and for a real one that went back to normal
 * undo what it held: the infra cache (the DoH servers were backed off while
 * the interface had no route), the bad keys of a held fetch, the cache
 * refresher */
static void
worker_join_closed(struct worker* worker, const struct captive_window_end* e)
{
	time_t now = *worker->env.now;
	char w[192];
	/* a shadow window whose login verdict changed nothing, or only
	 * could have, is log-only; with captive-detect: yes it is not */
	int would = e->shadow && e->did == cld_would;
	/* the retry of the join probe ends with the window; an answer that
	 * comes later is no verdict (its number is not the open one's) */
	worker->join_retry_seq = 0;
	verbose(VERB_OPS, "captive-join: window closed%s: %s after %lld ms; "
		"%s %u questions, %s %u probe-name questions through, %s "
		"%u from the cache%s",
		would ? " (log-only)" : "",
		worker_join_end_word(e, worker->env.cfg->captive_join_hold, w,
		sizeof(w)), e->ms, e->shadow ? "would have held" : "held",
		(unsigned)e->held, e->shadow ? "would have let" : "let",
		(unsigned)e->answered, e->shadow ? "would have answered" :
		"answered", (unsigned)e->served,
		would ? "; nothing was held or changed" :
		e->shadow ? "; nothing was held in the window" : "");
	/* the test page has the same time. It outlives a window that the join
	 * probe ended: its answer says more than the DNS one */
	if(e->why == cje_timeout && worker->captive_detect)
		captive_detect_expire(worker->captive_detect);
	if(e->shadow || e->login)
		return;
	slabhash_clear(worker->env.infra_cache->hosts);
	worker_flush_bogus(worker, 0, NULL, NULL, NULL);
	if(worker->env.cache_refresh) {
		cache_refresh_hold(worker->env.cache_refresh, 0, now);
		(void)cache_refresh_servers_flushed(worker->env.cache_refresh,
			now);
		worker_cache_refresh_kick(worker);
	}
}

/** end the open window (seq 0), or the one of this number: a verdict
 * @return 1 if one ended */
static int
worker_join_end(struct worker* worker, unsigned int seq,
	enum captive_join_end why)
{
	struct captive_window_end e;
	if(!worker->env.captive || !captive_join_end(worker->env.captive,
		*worker->env.now, seq, why, &e))
		return 0;
	worker_join_closed(worker, &e);
	worker_join_rearm(worker);
	return 1;
}

/** a login verdict: cafe mode with the same generation, nothing dropped */
static int
worker_join_login(struct worker* worker, unsigned int seq)
{
	struct captive_window_end e;
	time_t now = *worker->env.now;
	if(!worker->env.captive || !captive_join_to_cafe(worker->env.captive,
		now, seq, &e))
		return 0;
	/* the refresher's hold goes on for the lease of cafe mode */
	if(!e.shadow && worker->env.cache_refresh)
		cache_refresh_hold(worker->env.cache_refresh,
			now + CAPTIVE_LOGIN_SECS, now);
	worker_join_closed(worker, &e);
	worker_join_rearm(worker);
	return 1;
}

/** the join probe of the window of this number got no answer: ask once more
 * soon, if the window is still open and has the time (a network that is
 * not ready in its first second, a server that failed at once). The retry
 * is due on the hold timer; it ends with the window
 * @param worker: worker 0.
 * @param seq: the window. */
static void
worker_join_probe_retry(struct worker* worker, unsigned int seq)
{
	long long left;
	if(!worker->captive_join_timer || !worker->env.captive)
		return;
	left = captive_join_seq_left_ms(worker->env.captive, seq);
	if(left < 0)
		return; /* that window is over */
	if(left < JOIN_PROBE_RETRY_MS + JOIN_PROBE_RETRY_ROOM_MS) {
		verbose(VERB_ALGO, "captive-join: the join probe got no "
			"answer, no time for a retry");
		return;
	}
	worker->join_retry_seq = seq;
	worker->join_retry_ms = captive_join_now_ms() + JOIN_PROBE_RETRY_MS;
	worker->join_retries_set++;
	worker_join_rearm(worker);
	verbose(VERB_ALGO, "captive-join: the join probe got no answer, "
		"asking again in %d ms", JOIN_PROBE_RETRY_MS);
}

void
worker_captive_join_probe_cb(void* arg, int rcode, sldns_buffer* buf,
	enum sec_status ATTR_UNUSED(sec), char* ATTR_UNUSED(why_bogus),
	int ATTR_UNUSED(was_ratelimited))
{
	struct join_probe_arg* pa = (struct join_probe_arg*)arg;
	struct worker* worker = pa->worker;
	unsigned int seq = pa->seq;
	int retried = pa->retried;
	free(pa);
	/* SERVFAIL with no message is also what the mesh calls when it is
	 * cleared (a new window, captive off, the end of the daemon): no
	 * verdict. An answer is a positive one: NXDOMAIN, an error or no
	 * answer is no sign that the network passes DNS */
	if(rcode != LDNS_RCODE_NOERROR || !buf ||
		sldns_buffer_limit(buf) < LDNS_HEADER_SIZE ||
		LDNS_RCODE_WIRE(sldns_buffer_begin(buf)) != LDNS_RCODE_NOERROR
		|| LDNS_ANCOUNT(sldns_buffer_begin(buf)) == 0) {
		/* a reply that says there is no such name (NXDOMAIN, or no
		 * data) is the network's answer, not a failure: asking
		 * again would give the same one, so there is no retry */
		int negative = (rcode == LDNS_RCODE_NOERROR && buf &&
			sldns_buffer_limit(buf) >=
			LDNS_HEADER_SIZE && (LDNS_RCODE_WIRE(
			sldns_buffer_begin(buf)) == LDNS_RCODE_NXDOMAIN ||
			(LDNS_RCODE_WIRE(sldns_buffer_begin(buf)) ==
			LDNS_RCODE_NOERROR &&
			LDNS_ANCOUNT(sldns_buffer_begin(buf)) == 0)));
		verbose(VERB_ALGO, "captive-join: the join probe got no "
			"answer (no verdict)%s", negative ? ", a negative "
			"reply" : retried ? ", the retry too":"");
		if(!retried && !negative)
			worker_join_probe_retry(worker, seq);
		return;
	}
	verbose(VERB_ALGO, "captive-join: the join probe was answered");
	(void)worker_join_end(worker, seq, cje_doh);
}

/** whether a configured upstream covers the name: a forward zone or a stub
 * zone (not the root hints: the root servers are no configured upstream).
 * Without one the join probe has nobody to ask, and is not started. The
 * iterator makes the same test for each name that the probe leads to (a CNAME
 * target, the name of a server), and sends nothing for one that is not
 * covered (iter_join_probe_stub).
 * @param worker: the worker.
 * @param name: the probe name, wire format.
 * @return 1 if a forward or a stub zone covers the name. */
static int
worker_join_probe_covered(struct worker* worker, uint8_t* name)
{
	int covered = 0;
	if(worker->env.fwds) {
		lock_rw_rdlock(&worker->env.fwds->lock);
		covered = forwards_lookup(worker->env.fwds, name,
			LDNS_RR_CLASS_IN, 1) != NULL;
		lock_rw_unlock(&worker->env.fwds->lock);
	}
	if(!covered && worker->env.hints) {
		lock_rw_rdlock(&worker->env.hints->lock);
		covered = hints_lookup_stub(worker->env.hints, name,
			LDNS_RR_CLASS_IN, NULL, 1) != NULL;
		lock_rw_unlock(&worker->env.hints->lock);
	}
	return covered;
}

/** whether cafe mode that is not a join window's own is on: one that a
 * command entered (by hand, or a guard), or that a login verdict left. In
 * it nothing is sent to the normal upstreams, and the join probe asks
 * them. The state of an open real window (join) is its own. A window of
 * log-only changes no state, so a state that is on next to it is never
 * its own. This is asked before a probe is started; a probe that is under
 * way when its window becomes cafe mode is stopped by the iterator at its
 * next send (iter_captive_fits).
 * @param worker: the worker.
 * @return 1 if cafe mode is on. */
static int
worker_join_cafe_on(struct worker* worker)
{
	int mode = captive_mode_normal;
	return captive_current(worker->env.captive, *worker->env.now, NULL,
		&mode) && mode != captive_mode_join;
}

/** the join probe of a window: a lookup of the first probe
 * name, type A, CD set, no cache lookup, through the configured upstreams
 * (a forward or stub zone that covers the name, DoH or not) and nobody
 * else: join_probe makes the iterator send it in the normal state and in
 * the join state, and only to the servers of such a zone, also after a CNAME
 * and for its sub-lookups. It is not validated. Without a
 * forward or stub zone for the name no probe is sent, the window runs to
 * its hold time. In cafe mode that is not the window's own no probe is
 * started here (the first one and the retry both start here), and the
 * iterator sends nothing more for one that is under way. It is the last
 * call of a window's start: the callback may run at once (an error) */
static void
worker_join_probe_start(struct worker* worker, unsigned int seq, int retried)
{
	uint8_t name[CAPTIVE_NAME_MAX];
	size_t len = sizeof(name);
	struct query_info qinfo;
	struct edns_data edns;
	struct join_probe_arg* pa;
	sldns_buffer* buf = worker->env.scratch_buffer;
	if(worker_join_cafe_on(worker)) {
		/* the edge opens no window of log-only in cafe mode and a
		 * command that enters it ends the window, so this is a
		 * guard: no probe is started in cafe mode. One that was
		 * started before is the iterator's (iter_captive_fits) */
		verbose(VERB_OPS, "captive-join: cafe mode is on, no join "
			"probe is sent");
		return;
	}
	if(!captive_join_probe_name(worker->env.captive, name, &len))
		return;
	if(!worker_join_probe_covered(worker, name)) {
		log_info("captive-join: no forward or stub zone covers the "
			"join probe name, no join probe");
		return;
	}
	pa = (struct join_probe_arg*)malloc(sizeof(*pa));
	if(!pa) {
		log_err("captive-join: out of memory, no join probe");
		return;
	}
	pa->worker = worker;
	pa->seq = seq;
	pa->retried = retried;
	memset(&qinfo, 0, sizeof(qinfo));
	qinfo.qname = name;
	qinfo.qname_len = len;
	qinfo.qtype = LDNS_RR_TYPE_A;
	qinfo.qclass = LDNS_RR_CLASS_IN;
	memset(&edns, 0, sizeof(edns));
	edns.edns_present = 1;
	edns.udp_size = sldns_buffer_capacity(buf) < 65535 ?
		(uint16_t)sldns_buffer_capacity(buf) : 65535;
	if(!mesh_new_join_probe(worker->env.mesh, &qinfo, BIT_RD|BIT_CD, &edns,
		buf, worker_captive_join_probe_cb, pa)) {
		/* the callback was not registered */
		free(pa);
		log_err("captive-join: could not start the join probe");
		return;
	}
	if(verbosity >= VERB_ALGO)
		log_nametypeclass(VERB_ALGO, "captive-join: join probe",
			name, qinfo.qtype, qinfo.qclass);
}

/** why cafe mode cannot be entered with the servers and the interface of
 * this join, in fixed words, or NULL if it can. As the command, and as the
 * real window: nothing is sent unscoped instead */
static const char*
worker_detect_cannot(struct worker* worker)
{
	struct captive_args* a = &worker->detect_args;
	if(captive_unsupported_module(&worker->env.mesh->mods))
		return "a module does not support it";
	if(a->num == 0)
		return "the lease has no usable server";
	if(worker->env.cfg->captive_scope && (a->ifindex == 0 ||
		!captive_scope_supported() ||
		captive_scope_probe(a->ifindex) != 0))
		return "no socket can be bound to the interface";
	return NULL;
}

/** the lease of cafe mode that a login verdict entered starts, or starts
 * again. It ends on a whole second of the wall clock, as captive_active
 * takes it; the timer does not depend on a step of that clock */
static void
worker_detect_leased(struct worker* worker)
{
	worker->detect_lease_ms = captive_join_now_ms() +
		CAPTIVE_LOGIN_SECS*1000 - worker->env.now_tv->tv_usec/1000;
}

/** a login verdict with captive-detect: yes: enter cafe mode from the normal
 * state, in the order of worker_captive_set, or renew what an earlier one
 * entered. Runs in the callback of the detector, which is done with its
 * request, and in the event loop: no lookup is running
 * @return 0 if cafe mode is not on by it: the page is not asked again. */
static int
worker_detect_enter(struct worker* worker)
{
	struct captive* c = worker->env.captive;
	time_t now = *worker->env.now;
	int on = captive_active(c, now, NULL);
	struct captive_window_end e;
	const char* why;
	char buf[512];
	if(on && !captive_join_ours(c, NULL))
		return 0; /* of a command: it is left alone */
	if(!on && (why = worker_detect_cannot(worker)) != NULL) {
		(void)captive_detect_login(c, NULL, now, &e);
		if(e.valid)
			worker_join_closed(worker, &e);
		verbose(VERB_OPS, "captive-detect: a login page, cafe mode is "
			"not entered: %s", why);
		return 0;
	}
	if(worker->env.cache_refresh)
		cache_refresh_hold(worker->env.cache_refresh,
			now + CAPTIVE_LOGIN_SECS, now);
	switch(captive_detect_login(c, &worker->detect_args, now, &e)) {
	case clc_entered:
		worker_detect_leased(worker);
		worker->detect_since_ms = captive_join_now_ms();
		/* the window is closed: the join probe that goes with the
		 * request list sets no retry */
		if(e.valid)
			worker_join_closed(worker, &e);
		mesh_delete_all(worker->env.mesh);
		captive_status(c, now, buf, sizeof(buf));
		verbose(VERB_OPS, "captive-detect: a login page, cafe mode "
			"entered, %s", buf);
		return 1;
	case clc_renewed:
		worker_detect_leased(worker);
		return 1;
	case clc_none:
	default:
		break;
	}
	return 0;
}

/** 30 minutes after the first login verdict of a join: the page is not asked
 * again, so the lease is not renewed. The timer cleans up when it runs out
 * @return 1 if so. */
static int
worker_detect_limit(struct worker* worker)
{
	if(captive_join_now_ms() < worker->detect_limit_ms)
		return 0;
	verbose(VERB_OPS, "captive-detect: no open network %d minutes after "
		"the login page, limit reached: the test page is not asked for "
		"any more and cafe mode is not renewed", DETECT_LIMIT_MS/60000);
	worker_detect_cancel(worker);
	captive_join_page(worker->env.captive, "login page, not asked any "
		"more");
	return 1;
}

/** the first login verdict of a join, with captive-detect: yes */
static void
worker_detect_login(struct worker* worker, unsigned int seq)
{
	struct captive* c = worker->env.captive;
	/* a real window (tests only) becomes cafe mode as without the
	 * detector: the same generation, nothing dropped */
	if(captive_join_is_real(c) && worker_join_login(worker, seq)) {
		worker_detect_leased(worker);
		worker->detect_since_ms = captive_join_now_ms();
	} else if(!worker_detect_enter(worker)) {
		captive_join_page(c, "login page, cafe mode was not entered");
		worker_join_rearm(worker);
		return;
	}
	worker->detect_last = cpv_login;
	worker->detect_limit_ms = captive_join_now_ms() + DETECT_LIMIT_MS;
	worker->detect_ask_ms = captive_join_now_ms() + DETECT_AGAIN_MS;
	captive_join_page(c, "login page, asked again");
	worker_join_rearm(worker);
}

/** the verdict of a later ask, after a login verdict of the same join */
static void
worker_detect_again(struct worker* worker, enum captive_page_verdict v)
{
	struct captive* c = worker->env.captive;
	worker->detect_last = v;
	if(v == cpv_open) {
		if(worker_detect_on(worker, NULL)) {
			verbose(VERB_OPS, "captive-detect: the network is "
				"open, cafe mode ends after %lld s",
				(captive_join_now_ms() -
				worker->detect_since_ms)/1000);
			(void)worker_captive_off(worker);
		} else {
			/* it lapsed before, with its cleanup: the upstream
			 * servers did not answer since then, and are asked
			 * again at once. The lookups under way are those of
			 * the normal state, they stay */
			verbose(VERB_OPS, "captive-detect: the network is "
				"open, cafe mode had ended before");
			worker_detect_cancel(worker);
			worker_captive_retry(worker);
		}
		captive_join_page(c, "open");
	} else if(!worker_detect_limit(worker)) {
		if(v == cpv_login && !worker_detect_enter(worker)) {
			worker_detect_cancel(worker);
			captive_join_page(c, "login page, cafe mode was not "
				"entered");
		} else {
			captive_join_page(c, v == cpv_login ? "login page, "
				"asked again" : "no usable answer after a "
				"login page, asked again");
			worker->detect_ask_ms = captive_join_now_ms() +
				DETECT_AGAIN_MS;
		}
	}
	worker_join_rearm(worker);
}

/** with captive-detect: yes, no ask of this join had a usable answer yet:
 * count the join as none if that was the last try, else ask again soon.
 * Named: with a long hold time a later ask can be under way when the window
 * ends, and has less time to answer then
 * @param word: what the status says until then, fixed words. */
static void
worker_detect_early(struct worker* worker, const char* word)
{
	struct captive* c = worker->env.captive;
	if(worker->detect_tries == 0) {
		captive_count_join(c, CAPTIVE_JC_DETECT_NONE, 1);
		captive_join_page(c, "no usable answer");
		if(worker->detect_enter)
			verbose(VERB_OPS, "captive-detect: still no usable "
				"answer, the test page is not asked for any "
				"more");
		return;
	}
	worker->detect_tries--;
	worker->detect_ask_ms = captive_join_now_ms() + DETECT_EARLY_MS;
	captive_join_page(c, word);
	worker_join_rearm(worker);
}

/** the page is due to be asked again, and the default route leaves through a
 * tunnel or another physical interface: the page is not asked for, cafe mode
 * of the login page ends with the cleanup of a leave, and the route is looked
 * at again later: a login page can enter again when it is back. A tunnel also
 * ends an open window and forgets an unknown network, as its edge does (rule
 * J8).
 * Named, not engineered around: this is late by up to 10 s and the time of an
 * answer, and a route that is away and back between two asks is not seen */
static void
worker_detect_away(struct worker* worker, int tunnel)
{
	static const char* const word = "not asked now, the default route "
		"leaves elsewhere";
	int on = worker_detect_on(worker, NULL);
	if(worker->detect_limit_ms != 0) {
		worker->detect_ask_ms = captive_join_now_ms() +
			DETECT_AGAIN_MS;
		captive_join_page(worker->env.captive, word);
	} else	worker_detect_early(worker, word);
	if(tunnel) {
		(void)worker_join_end(worker, 0, cje_tunnel);
		if(captive_join_forget(worker->env.captive, *worker->env.now,
			NULL))
			on = 1;
	}
	verbose(on ? VERB_OPS : VERB_ALGO, "captive-detect: %s, the test page "
		"is not asked for now%s", tunnel ? "a tunnel holds the default "
		"route" : "the default route leaves through another interface",
		on ? ", cafe mode ends" : "");
	if(on)
		(void)worker_captive_leave(worker);
}

/** the interface of the join left its network, as the trigger sees it. That
 * can be its IPv6 address only, taken off by a VPN client: the IPv4 lease
 * stays, and no edge comes when the address is back. So after a login verdict
 * cafe mode ends at once, and the asking waits: from here on
 * worker_detect_tick looks at the lease before each ask. The request under
 * way is dropped, a late login page does not enter again. The 30 minutes run
 * on. Another leave while it waits changes nothing, so that it cannot put off
 * the next look; one after cafe mode was entered again ends it at once too.
 * Named, not engineered around: the trigger does not know the lease any more.
 * So the delete of only the IPv4 address is not reported, nor is a leave of
 * Wi-Fi on macOS while the interface has no IPv6 address (a tunnel that needs
 * more than 10 s to come up took it off, and cafe mode was entered again).
 * Cafe mode ends then at the next look that finds the lease gone or the
 * default route elsewhere, up to 10 s and the time of an answer late, and
 * after the limit there is no look, it ends with its lease. And lost routing
 * messages or a repeated IPv4 address give a join edge of the same network,
 * which ends the waiting for good if a tunnel has the default route
 * @return 0 if this leave stops the asking for good. */
static int
worker_detect_leave(struct worker* worker, const char* ifname)
{
	int on = worker_detect_on(worker, ifname);
	if(!worker->detect_enter || worker->detect_limit_ms == 0 ||
		strcmp(worker->detect_args.ifname, ifname) != 0)
		return 0;
	if(worker->detect_left && !on && worker->detect_ask_ms != 0) {
		verbose(VERB_ALGO, "captive-detect: %s left its network "
			"again, its lease is looked at as planned", ifname);
		return 1;
	}
	captive_detect_cancel(worker->captive_detect);
	worker->detect_left = 1;
	worker->detect_ask_ms = captive_join_now_ms() + DETECT_AGAIN_MS;
	captive_join_page(worker->env.captive, "not asked now, the interface "
		"left its network");
	verbose(VERB_OPS, "captive-detect: %s left its network%s, the test "
		"page is asked for again if the lease is unchanged in %d s",
		ifname, on ? ", cafe mode ends" : "", DETECT_AGAIN_MS/1000);
	if(on)
		(void)worker_captive_leave(worker);
	worker_join_rearm(worker);
	return 1;
}

/** the timer of the window, for captive-detect: yes: the lease of cafe mode
 * ran out (no login verdict renewed it), and the page is due to be asked
 * again, in this order. A lease that runs out is cleaned up after as a leave
 * is, and the asking goes on. A default route that moved since the join
 * raised no edge: it is looked at before each ask, with a store read that the
 * event loop waits for, as at a join. The limit comes first, so that a tunnel
 * that stays is not looked for without end.
 * After a leave (worker_detect_leave) the same read has to find the lease of
 * the join too, else the asking stops: the servers would be those of another
 * network, and cafe mode that a later login page entered ends. Named: another
 * network that gives the very same lease (address, router and DHCP server)
 * looks the same until its join edge; and one read that fails, or finds a
 * part of the lease missing, stops the asking for this join, also while a
 * tunnel is waited for */
static void
worker_detect_tick(struct worker* worker)
{
	struct captive* c = worker->env.captive;
	long long ms = captive_join_now_ms();
	if(worker->detect_lease_ms != 0 && (ms >= worker->detect_lease_ms ||
		!captive_active(c, *worker->env.now, NULL))) {
		int ours = worker_detect_on(worker, NULL);
		worker->detect_lease_ms = 0;
		if(ours) {
			(void)captive_leave(c, *worker->env.now);
			worker_captive_cleanup(worker);
			verbose(VERB_OPS, "captive-detect: the lease ran out, "
				"cafe mode ended after %lld s",
				(ms - worker->detect_since_ms)/1000);
		}
	}
	if(worker->detect_ask_ms != 0 && ms >= worker->detect_ask_ms) {
		enum captive_join_verdict v;
		worker->detect_ask_ms = 0;
		if(worker->detect_limit_ms != 0 && worker_detect_limit(worker))
			return;
		if(!worker->detect_left)
			v = captive_trigger_path(worker->captive_trigger,
				worker->detect_args.ifname);
		else if(!captive_trigger_same_lease(worker->captive_trigger,
			&worker->detect_join, &v)) {
			verbose(VERB_OPS, "captive-detect: %s has another "
				"lease than at the login page, or none that "
				"can be read: the test page is not asked for "
				"any more",
				worker->detect_args.ifname);
			if(worker_detect_on(worker, NULL))
				(void)worker_captive_off(worker);
			else	worker_detect_cancel(worker);
			captive_join_page(c, "dropped");
			return;
		}
		if(v == cjv_tunnel || v == cjv_secondary) {
			worker_detect_away(worker, v == cjv_tunnel);
			return;
		}
		if(worker->detect_left && !worker_detect_on(worker, NULL)) {
			verbose(VERB_ALGO, "captive-detect: the lease is "
				"unchanged, the test page is asked for again");
			captive_join_page(c, "waiting");
		}
		/* the callback can come before this returns */
		captive_detect_start(worker->captive_detect,
			worker->detect_seq, worker->detect_args.ifname,
			worker->detect_args.ifindex, (long long)
			worker->env.cfg->captive_join_hold*1000);
	}
}

/** the test page of a join has its verdict: log and count it, and end the
 * window that it is for, if that is still open. Only the status number, the
 * time and the interface are logged, nothing else of the answer. With
 * captive-detect: yes a login page enters cafe mode, and the page is asked
 * again; those verdicts are not counted, and logged when they change. A join
 * without a usable answer is asked about a few times more, and counted once,
 * with the verdict that ends that */
static void
worker_detect_done(void* arg, const struct captive_detect_result* r)
{
	struct worker* worker = (struct worker*)arg;
	struct captive* c = worker->env.captive;
	int none = (r->verdict == cpv_none);
	int again = worker->detect_limit_ms != 0;
	verbose((int)r->verdict == worker->detect_last ? VERB_ALGO : VERB_OPS,
		"captive-detect:%s %s, status %d, after %lld ms, "
		"interface %s%s%s%s", captive_join_is_real(c) ||
		worker->detect_enter ? "" :
		" (log-only)", captive_page_verdict_str(r->verdict), r->status,
		r->ms, r->ifname[0] ? r->ifname : "unknown", none ? " (" : "",
		none ? r->why : "", none ? ")" : "");
	if(again) {
		worker_detect_again(worker, r->verdict);
		return;
	}
	switch(r->verdict) {
	case cpv_open:
		captive_count_join(c, CAPTIVE_JC_DETECT_OPEN, 1);
		captive_join_page(c, "open");
		(void)worker_join_end(worker, r->seq, cje_page);
		break;
	case cpv_login:
		captive_count_join(c, CAPTIVE_JC_DETECT_LOGIN, 1);
		captive_join_page(c, "login page");
		if(worker->detect_enter) {
			worker_detect_login(worker, r->seq);
			break;
		}
		/* a login page that comes after the join probe closed the
		 * window: only said and counted, there is no window to end */
		if(!worker_join_login(worker, r->seq))
			verbose(VERB_OPS, "captive-detect:%s a login page "
				"after the join probe was answered, would "
				"enter cafe mode", captive_join_is_real(c) ?
				"" : " (log-only)");
		break;
	default:
		if(worker->detect_enter)
			worker->detect_last = cpv_none;
		worker_detect_early(worker, "no usable answer, asked again");
		break;
	}
}

/** the interface of a lease, and its servers that cafe mode can use: what the
 * command would refuse is left out, one server at a time */
static void
worker_join_lease_args(struct worker* worker, const struct captive_lease* lease,
	struct captive_args* a)
{
	int i;
	memset(a, 0, sizeof(*a));
	a->ifindex = lease->ifindex;
	snprintf(a->ifname, sizeof(a->ifname), "%s", lease->ifname);
#ifdef HAVE_IF_NAMETOINDEX
	if(a->ifindex == 0 && a->ifname[0])
		a->ifindex = if_nametoindex(a->ifname);
#endif
	for(i=0; i<lease->num_servers; i++) {
		struct captive_args one;
		char err[160], server[CAPTIVE_JOIN_ADDR_MAX+8];
		if(lease->server_port[i] != 0)
			snprintf(server, sizeof(server), "%s@%d",
				lease->servers[i], lease->server_port[i]);
		else	snprintf(server, sizeof(server), "%s",
				lease->servers[i]);
		memset(&one, 0, sizeof(one));
		one.ifindex = a->ifindex;
		if(!captive_args_add_server(&one, server))
			continue;
		if(!worker_captive_unsuitable(worker, &one, err,
			sizeof(err))) {
			verbose(VERB_OPS, "captive-join: server %s "
				"left out: %s", lease->servers[i], err);
			continue;
		}
		(void)captive_args_add_server(a, server);
	}
}

/** ask for the test page of a join, with captive-detect. The request is
 * bound to the interface of the lease, in log-only too: it is about that
 * network. It has the time of the window. With captive-detect: yes the
 * servers of the lease are kept for its verdict */
static void
worker_detect_start(struct worker* worker, const struct captive_join_info* info,
	unsigned int seq)
{
	unsigned int ifindex = info->lease.ifindex;
	long long left;
	if(!worker->captive_detect || worker_join_cafe_on(worker))
		return;
	left = captive_join_seq_left_ms(worker->env.captive, seq);
	if(left < 0)
		return;
#ifdef HAVE_IF_NAMETOINDEX
	if(ifindex == 0 && info->lease.ifname[0])
		ifindex = if_nametoindex(info->lease.ifname);
#endif
	if(worker->detect_enter) {
		worker_join_lease_args(worker, &info->lease,
			&worker->detect_args);
		worker->detect_join = info->lease;
		worker->detect_seq = seq;
		worker->detect_last = cpv_undecided;
		worker->detect_tries = DETECT_EARLY_TRIES;
	}
	captive_join_page(worker->env.captive, "waiting");
	captive_detect_start(worker->captive_detect, seq, info->lease.ifname,
		ifindex, left);
}

void
worker_captive_join_timer_cb(void* arg)
{
	struct worker* worker = (struct worker*)arg;
	struct captive_window_end e;
	if(!worker->env.captive)
		return;
	if(captive_join_expire(worker->env.captive, *worker->env.now, &e,
		NULL))
		worker_join_closed(worker, &e);
	if(worker->join_retry_seq != 0 &&
		captive_join_now_ms() >= worker->join_retry_ms) {
		/* the retry of the join probe is due: if its window is still
		 * the open one (a close or a new window clears or replaces
		 * it), ask once more, as the first time */
		unsigned int seq = worker->join_retry_seq;
		worker->join_retry_seq = 0;
		if(captive_join_seq_left_ms(worker->env.captive, seq) >= 0)
			worker_join_probe_start(worker, seq, 1);
	}
	worker_detect_tick(worker);
	worker_join_rearm(worker);
}

/** the servers of a lease as a line of words */
static void
worker_join_servers_text(const struct captive_join_info* info, char* buf,
	size_t len)
{
	int i;
	size_t n = 0;
	buf[0] = 0;
	for(i=0; i<info->lease.num_servers && n < len; i++)
		n += (size_t)snprintf(buf+n, len-n, "%s%s", i?" ":"",
			info->lease.servers[i]);
}

/** the link of an interface is gone, or a tunnel took the default route
 * (rule J8), after the open window ended: the unknown network is
 * forgotten, and cafe mode that the login verdict of a real window entered
 * (the window is closed then) ends as 'captive off': its scoped sends go
 * to a vanished interface, or around a tunnel. So does one that
 * captive-detect: yes entered, also when its lease ran out just now. Cafe
 * mode set by a command, and a log-only run, are left alone
 * @param ifname: the interface, or NULL for a tunnel edge. */
static void
worker_join_forget(struct worker* worker, const char* ifname)
{
	if(!captive_join_forget(worker->env.captive, *worker->env.now,
		ifname) && !worker_detect_on(worker, ifname))
		return;
	verbose(VERB_OPS, "captive-join: %s, cafe mode ends", ifname ?
		"the link is gone" : "a tunnel holds the default route");
	(void)worker_captive_off(worker);
}

/** a tunnel took the default route (rule J8): an open window ends, cafe
 * mode that a login verdict entered ends, an unknown network is forgotten */
static void
worker_join_tunnel(struct worker* worker)
{
	worker_detect_cancel(worker);
	(void)worker_join_end(worker, 0, cje_tunnel);
	worker_join_forget(worker, NULL);
	worker_join_rearm(worker);
}

/** the edge of the join trigger: a new network on an interface, a lease
 * open the window, real or shadow. Runs in worker 0 */
static void
worker_join_edge_cb(void* arg, const struct captive_join_info* info,
	enum captive_join_verdict v)
{
	struct worker* worker = (struct worker*)arg;
	struct captive* c = worker->env.captive;
	time_t now = *worker->env.now;
	int real, page = 0, unrestricted = 0;
	unsigned int seq;
	char uri[CAPTIVE_JOIN_OPT114_MAX+1], servers[256];
	const char* mod;
	if(!c)
		return;
	real = captive_join_is_real(c);
	if(v == cjv_tunnel) {
		/* a tunnel holds the default route: no join (the
		 * trigger counted it); a window that is open ends */
		verbose(VERB_OPS, "captive-join: no window%s: a tunnel holds "
			"the default route", real ? "" : " (log-only)");
		worker_join_tunnel(worker);
		return;
	}
	if(v == cjv_secondary) {
		/* no join for a second interface: only the interface of
		 * the default route has a window */
		const char* ifname = info->lease.ifname;
		int on = worker_detect_on(worker, ifname);
		verbose(VERB_OPS, "captive-join: no window%s: the default "
			"route leaves through another interface",
			real ? "" : " (log-only)");
		/* with captive-detect: yes, the network that was asked about
		 * on this interface was replaced with no leave: its servers
		 * are not those of the new one. A window stays open */
		if(worker->detect_enter && (on ||
			worker_detect_asking(worker, ifname))) {
			verbose(VERB_OPS, "captive-detect: a new network on "
				"%s, the test page is not asked for any more%s",
				ifname, on ? ", cafe mode of the one before "
				"ends" : "");
			if(on)
				(void)worker_captive_off(worker);
			else {
				worker_detect_cancel(worker);
				worker_join_rearm(worker);
			}
		}
		return;
	}
	/* a new network: the test page of the one before says nothing now */
	worker_detect_cancel(worker);
	if(!real && worker_detect_on(worker, NULL)) {
		/* the trigger does not always see the old network go: a new
		 * lease can replace the one it knew */
		verbose(VERB_OPS, "captive-join: a new network, cafe mode of "
			"the one before ends");
		(void)worker_captive_off(worker);
	}
	worker_join_rearm(worker);
	if(worker->captive_detect)
		captive_join_page(c, "not asked");
	switch(captive_opt114_parse(info->lease.opt114, info->lease.opt114_len,
		uri, sizeof(uri))) {
	case cjo_unrestricted: unrestricted = 1; break;
	case cjo_uri: page = 1; break;
	default: break;
	}
	worker_join_servers_text(info, servers, sizeof(servers));
	if(!real) {
		/* the shadow window: judges, counts and logs; no state of
		 * cafe mode changes, nothing is dropped, held or scoped (a
		 * login page can enter cafe mode later, worker_detect_done) */
		if(worker_join_cafe_on(worker)) {
			/* its join probe asks the normal upstreams, and the
			 * test page is not asked for: not in cafe mode. A
			 * window without them would only run to its hold time
			 * and count as one that timed out */
			verbose(VERB_OPS, "captive-join: no window (log-only): "
				"cafe mode is on, the join probe would ask the "
				"normal upstreams");
			return;
		}
		seq = captive_join_shadow_open(c, info->lease.ifname, servers,
			page);
		if(seq == 0)
			return;
		worker->join_retry_seq = 0; /* of the window that was replaced */
		verbose(VERB_OPS, "captive-join: window opened (log-only): "
			"interface %s, would hold all but the probe names for "
			"%d s, nothing is held or changed; the join probe asks "
			"the upstream servers the normal way, not scoped to the "
			"interface%s",
			info->lease.ifname[0]?info->lease.ifname:"unknown",
			worker->env.cfg->captive_join_hold, page ? "; option "
			"114 gave a URI: a page verdict would be required" :
			"");
		if(unrestricted)
			(void)worker_join_end(worker, seq, cje_open);
		else {
			worker_join_rearm(worker);
			worker_detect_start(worker, info, seq);
			worker_join_probe_start(worker, seq, 0);
		}
		return;
	}
	/* the real window */
	if((mod = captive_unsupported_module(&worker->env.mesh->mods))) {
		verbose(VERB_OPS, "captive-join: no window: the %s module is "
			"not supported", mod);
		return;
	}
	{
		struct captive_args a;
		worker_join_lease_args(worker, &info->lease, &a);
		/* the hold first: the refreshes in flight are released as
		 * aborted before the request list goes */
		if(worker->env.cache_refresh)
			cache_refresh_hold(worker->env.cache_refresh,
				now + worker->env.cfg->captive_join_hold + 1,
				now);
		seq = captive_join_enter(c, &a, now, page);
		worker->detect_lease_ms = 0; /* it replaced cafe mode too */
		worker->join_retry_seq = 0; /* of the window that was replaced */
		/* the lookups in flight belong to the old network */
		mesh_delete_all(worker->env.mesh);
		/* the servers may be in backoff from the time the interface
		 * had no route, and the resolver of this network from
		 * another one with the same address: that is no sign about
		 * this network (the end of the window clears the cache
		 * too) */
		slabhash_clear(worker->env.infra_cache->hosts);
		/* a pooled connection to the old network's servers is no
		 * path in the new one (the scoped sends use none) */
		worker->join_net_gen = captive_net_gen(c);
		outnet_network_changed(worker->back);
		verbose(VERB_OPS, "captive-join: window opened: interface %s, "
			"servers %s, all but the probe names held for %d s%s",
			a.ifname[0]?a.ifname:"unknown", servers[0]?servers:
			"none", worker->env.cfg->captive_join_hold, page ?
			"; option 114 gave a URI: a page verdict is required" :
			"");
	}
	if(unrestricted) {
		verbose(VERB_OPS, "captive-join: option 114 says the network "
			"is not captive");
		(void)worker_join_end(worker, seq, cje_open);
		return;
	}
	worker_join_rearm(worker);
	worker_detect_start(worker, info, seq);
	worker_join_probe_start(worker, seq, 0);
}

/** the lease of an interface is gone, or it looks so: its window ends */
static void
worker_join_leave_cb(void* arg, const char* ifname)
{
	struct worker* worker = (struct worker*)arg;
	if(!worker->env.captive)
		return;
	/* first, while the login verdict is known: cafe mode of it is off
	 * after this, so that worker_join_forget leaves the asking alone. Else
	 * the asking stops, also when its window ended before, and between two
	 * asks */
	if(!worker_detect_leave(worker, ifname) &&
		worker_detect_asking(worker, ifname)) {
		worker_detect_cancel(worker);
		worker_join_rearm(worker);
	}
	if(captive_join_window_on(worker->env.captive, ifname)) {
		verbose(VERB_OPS, "captive-join: %s left, the window ends",
			ifname);
		(void)worker_join_end(worker, 0, cje_link_lost);
	}
	worker_join_forget(worker, ifname);
}

void
worker_captive_join_status(struct worker* worker, char* buf, size_t len)
{
	buf[0] = 0;
	if(!worker->env.captive || !worker->captive_trigger)
		return;
	captive_join_status(worker->env.captive, *worker->env.now, buf, len);
}

int
worker_captive_join_verdict(struct worker* worker, const char* word,
	char* err, size_t errlen)
{
	if(!worker->env.captive || !worker->captive_trigger) {
		snprintf(err, errlen, "error: captive-join is not on");
		return 0;
	}
	if(strcmp(word, "doh") == 0)
		return worker_join_end(worker, 0, cje_doh);
	if(strcmp(word, "open") == 0)
		return worker_join_end(worker, 0, cje_open);
	if(strcmp(word, "login") == 0)
		return worker_join_login(worker, 0);
	if(strcmp(word, "timeout") == 0)
		return worker_join_end(worker, 0, cje_timeout);
	if(strcmp(word, "none") == 0) {
		/* no verdict: the page says nothing yet, the window goes on */
		verbose(VERB_ALGO, "captive-join: no verdict");
		return 0;
	}
	snprintf(err, errlen, "error: unknown verdict %s", word);
	return 0;
}

int
worker_captive_join_test_page(struct worker* worker, const char* word)
{
	enum captive_page_verdict v;
	if(!worker->captive_detect)
		return 0;
	if(strcmp(word, "open") == 0)
		v = cpv_open;
	else if(strcmp(word, "login") == 0)
		v = cpv_login;
	else if(strcmp(word, "none") == 0)
		v = cpv_none;
	else	return 0;
	return captive_detect_test_verdict(worker->captive_detect, v);
}

void
worker_captive_join_test_real(struct worker* worker, int real)
{
	if(!worker->env.captive)
		return;
	worker->env.cfg->captive_join = real ? CFG_CAPTIVE_JOIN_YES :
		CFG_CAPTIVE_JOIN_LOGONLY;
	captive_join_configure(worker->env.captive, worker->env.cfg);
}

void
worker_captive_join_test_timer(struct worker* worker, int on)
{
	if(!worker->env.captive || !worker->captive_join_timer)
		return;
	worker->join_timer_stalled = !on;
	worker_join_rearm(worker);
}

int
worker_captive_join_test_timer_set(struct worker* worker)
{
	return worker->captive_join_timer &&
		comm_timer_is_set(worker->captive_join_timer);
}

unsigned int
worker_captive_join_test_retries(struct worker* worker)
{
	return worker->join_retries_set;
}

void
worker_captive_join_test_leave(struct worker* worker, const char* ifname)
{
	if(!worker->env.captive)
		return;
	if(ifname)
		worker_join_leave_cb(worker, ifname);
	else {
		/* a tunnel took the default route */
		worker_join_tunnel(worker);
	}
}

/** set the timer of the join trigger to the next thing it has to do, or
 * stop it if there is none */
static void
worker_captive_rearm(struct worker* worker)
{
	struct timeval tv;
	long long ms;
	if(!worker->captive_trigger || !worker->captive_timer)
		return;
	ms = captive_trigger_next(worker->captive_trigger, captive_now_ms());
	if(ms < 0) {
		if(comm_timer_is_set(worker->captive_timer))
			comm_timer_disable(worker->captive_timer);
		return;
	}
#ifndef S_SPLINT_S
	tv.tv_sec = (time_t)(ms / 1000);
	tv.tv_usec = (int)((ms % 1000) * 1000);
#endif
	comm_timer_set(worker->captive_timer, &tv);
}

void worker_captive_timer_cb(void* arg)
{
	struct worker* worker = (struct worker*)arg;
	if(!worker->captive_trigger)
		return;
	captive_trigger_run(worker->captive_trigger, captive_now_ms());
	worker_captive_rearm(worker);
}

int worker_captive_route_cb(struct comm_point* ATTR_UNUSED(c), void* arg,
	int error, struct comm_reply* ATTR_UNUSED(reply))
{
	struct worker* worker = (struct worker*)arg;
	struct captive_rtm_event ev;
	int i;
	if(!worker->captive_trigger || error != NETEVENT_NOERROR)
		return 0;
	/* a bounded number of messages per wake-up: the event loop is not
	 * held up by a burst of routing messages */
	for(i=0; i<64; i++) {
		int r = captive_sys_route_read(worker->captive_route_fd, &ev);
		if(r == 0)
			break;
		if(r < 0) {
			/* a broken socket would be readable for ever */
			log_err("captive-join: the routing socket is closed; "
				"only unbound-control captive join works now");
			/* the socket is closed here, so that the status line
			 * says it is not open (the callback returns at once,
			 * nothing reads the comm point after it) */
			if(worker->captive_route) {
				comm_point_delete(worker->captive_route);
				worker->captive_route = NULL;
			}
			if(worker->captive_route_fd != -1) {
				sock_close(worker->captive_route_fd);
				worker->captive_route_fd = -1;
			}
			break;
		}
		captive_trigger_event(worker->captive_trigger, &ev,
			captive_now_ms());
	}
	worker_captive_rearm(worker);
	return 0;
}

/** make the join trigger of this worker (worker 0, captive-join is on):
 * the routing socket and the timer where the mode needs them. A part that
 * cannot be made is logged and left out; the daemon starts either way. */
static void
worker_captive_trigger_start(struct worker* worker)
{
	struct config_file* cfg = worker->env.cfg;
	struct captive_trigger_ops ops;
	int mode, degraded;
	if(!worker->env.captive)
		return;
	mode = captive_trigger_resolve(cfg->captive_join_trigger,
		captive_trigger_has_route(), captive_trigger_has_store(),
		&degraded);
	if(degraded)
		log_warn("captive-join-trigger: %s is not available on this "
			"system, using %s", cfg_captive_join_trigger_str(
			cfg->captive_join_trigger),
			cfg_captive_join_trigger_str(mode));
	worker->captive_sys = captive_sys_ops_create(&ops);
	worker->captive_trigger = captive_trigger_create(worker->env.captive,
		mode, cfg->captive_join_poll, &ops);
	if(!worker->captive_trigger) {
		log_err("captive-join: could not create the trigger");
		captive_sys_ops_free(worker->captive_sys);
		worker->captive_sys = NULL;
		return;
	}
	worker->captive_route_fd = -1;
	/* the join window's hold timer, with the hooks of the trigger. A
	 * timer that cannot be made leaves the window to the monotonic
	 * deadline of the gate (a real one) */
	worker->captive_join_timer = comm_timer_create(worker->base,
		worker_captive_join_timer_cb, worker);
	if(!worker->captive_join_timer)
		log_err("captive-join: could not create the window's timer");
	captive_trigger_set_hooks(worker->captive_trigger,
		worker_join_edge_cb, worker_join_leave_cb, worker);
	if(cfg->captive_detect != CFG_CAPTIVE_JOIN_NO)
		worker->captive_detect = captive_detect_create(worker->base,
			cfg, worker->env.rrset_cache, captive_sys_page_connect,
			worker_detect_done, worker);
	/* as it is now: set_option changes the configuration without a
	 * reload */
	worker->detect_enter = worker->captive_detect &&
		cfg->captive_detect == CFG_CAPTIVE_JOIN_YES;
	if(worker->captive_detect)
		captive_join_page(worker->env.captive, "not asked yet");
	if(mode == CFG_CAPTIVE_TRIG_ROUTE) {
		worker->captive_route_fd = captive_sys_route_open();
		if(worker->captive_route_fd != -1) {
			worker->captive_route = comm_point_create_raw(
				worker->base, worker->captive_route_fd, 0,
				worker_captive_route_cb, worker);
			if(!worker->captive_route) {
				log_err("captive-join: could not listen to "
					"the routing socket");
				sock_close(worker->captive_route_fd);
				worker->captive_route_fd = -1;
			} else	captive_count_join(worker->env.captive,
					CAPTIVE_JC_ROUTE_SOCKETS, 1);
		}
	}
	if(mode == CFG_CAPTIVE_TRIG_ROUTE || mode == CFG_CAPTIVE_TRIG_POLL) {
		worker->captive_timer = comm_timer_create(worker->base,
			worker_captive_timer_cb, worker);
		if(!worker->captive_timer)
			log_err("captive-join: could not create the timer");
		else	captive_count_join(worker->env.captive,
				CAPTIVE_JC_TIMERS, 1);
		captive_trigger_seed(worker->captive_trigger,
			captive_now_ms());
		worker_captive_rearm(worker);
	}
	verbose(VERB_OPS, "captive-join: log-only, trigger %s%s",
		cfg_captive_join_trigger_str(mode),
		worker->captive_route ? ", routing socket open" : "");
}

/** stop the join trigger of this worker */
static void
worker_captive_trigger_stop(struct worker* worker)
{
	/* cafe mode of a login verdict ends with its detector (a reload, the
	 * end of the daemon), with the cleanup of a leave: a reload can keep
	 * the caches. The mesh is still there */
	if(worker->env.captive && worker_detect_on(worker, NULL))
		(void)worker_captive_off(worker);
	if(worker->captive_detect) {
		/* a request that is under way goes with no verdict */
		captive_detect_delete(worker->captive_detect);
		worker->captive_detect = NULL;
		captive_join_page(worker->env.captive, NULL);
	}
	if(worker->captive_route) {
		comm_point_delete(worker->captive_route);
		worker->captive_route = NULL;
	}
	if(worker->captive_route_fd != -1 && worker->captive_trigger) {
		/* a raw comm point leaves the descriptor open */
		sock_close(worker->captive_route_fd);
		worker->captive_route_fd = -1;
	}
	if(worker->captive_timer) {
		comm_timer_delete(worker->captive_timer);
		worker->captive_timer = NULL;
	}
	if(worker->captive_join_timer) {
		comm_timer_delete(worker->captive_join_timer);
		worker->captive_join_timer = NULL;
	}
	captive_trigger_delete(worker->captive_trigger);
	worker->captive_trigger = NULL;
	captive_sys_ops_free(worker->captive_sys);
	worker->captive_sys = NULL;
}

int worker_captive_join(struct worker* worker, struct captive_args* a,
	char* err, size_t errlen)
{
	if(worker->env.cfg->captive_join == CFG_CAPTIVE_JOIN_NO) {
		snprintf(err, errlen, "error: captive join needs captive-join: "
			"log-only in the configuration");
		return 0;
	}
	if(!worker->captive_trigger) {
		snprintf(err, errlen, "error: the join trigger is not running "
			"in this thread");
		return 0;
	}
	captive_trigger_join(worker->captive_trigger, a, captive_now_ms());
	return 1;
}

void worker_captive_trigger_status(struct worker* worker, char* buf,
	size_t len)
{
	if(!worker->captive_trigger) {
		snprintf(buf, len, "captive-join: no");
		return;
	}
	captive_trigger_status(worker->captive_trigger,
		worker->captive_route != NULL, worker->captive_timer != NULL,
		buf, len);
}

void worker_probe_timer_cb(void* arg)
{
	struct worker* worker = (struct worker*)arg;
	struct timeval tv;
#ifndef S_SPLINT_S
	tv.tv_sec = (time_t)autr_probe_timer(&worker->env);
	tv.tv_usec = 0;
#endif
	if(tv.tv_sec != 0)
		comm_timer_set(worker->env.probe_timer, &tv);
}

struct worker*
worker_create(struct daemon* daemon, int id)
{
	unsigned int seed;
	struct worker* worker = (struct worker*)calloc(1,
		sizeof(struct worker));
	if(!worker)
		return NULL;
	worker->daemon = daemon;
	worker->thread_num = id;
	if(!(worker->cmd = tube_create())) {
		free(worker);
		return NULL;
	}
	/* create random state here to avoid locking trouble in RAND_bytes */
	if(!(worker->rndstate = ub_initstate(daemon->rand))) {
		log_err("could not init random numbers.");
		tube_delete(worker->cmd);
		free(worker);
		return NULL;
	}
	explicit_bzero(&seed, sizeof(seed));
	return worker;
}

int
worker_init(struct worker* worker, struct config_file *cfg,
	struct listen_port* ports, int do_sigs)
{
#ifdef USE_DNSTAP
	struct dt_env* dtenv = &worker->dtenv;
#else
	void* dtenv = NULL;
#endif
	worker->need_to_exit = 0;
	worker->base = comm_base_create(do_sigs);
	if(!worker->base) {
		log_err("could not create event handling base");
		worker_delete(worker);
		return 0;
	}
	comm_base_set_slow_accept_handlers(worker->base, &worker_stop_accept,
		&worker_start_accept, worker);
	if(do_sigs) {
#ifdef SIGHUP
		ub_thread_sig_unblock(SIGHUP);
#endif
#ifdef SIGBREAK
		ub_thread_sig_unblock(SIGBREAK);
#endif
		ub_thread_sig_unblock(SIGINT);
#ifdef SIGQUIT
		ub_thread_sig_unblock(SIGQUIT);
#endif
		ub_thread_sig_unblock(SIGTERM);
#ifndef LIBEVENT_SIGNAL_PROBLEM
		worker->comsig = comm_signal_create(worker->base,
			worker_sighandler, worker);
		if(!worker->comsig
#ifdef SIGHUP
			|| !comm_signal_bind(worker->comsig, SIGHUP)
#endif
#ifdef SIGQUIT
			|| !comm_signal_bind(worker->comsig, SIGQUIT)
#endif
			|| !comm_signal_bind(worker->comsig, SIGTERM)
#ifdef SIGBREAK
			|| !comm_signal_bind(worker->comsig, SIGBREAK)
#endif
			|| !comm_signal_bind(worker->comsig, SIGINT)) {
			log_err("could not create signal handlers");
			worker_delete(worker);
			return 0;
		}
#endif /* LIBEVENT_SIGNAL_PROBLEM */
		if(!daemon_remote_open_accept(worker->daemon->rc,
			worker->daemon->rc_ports, worker)) {
			worker_delete(worker);
			return 0;
		}
#ifdef UB_ON_WINDOWS
		wsvc_setup_worker(worker);
#endif /* UB_ON_WINDOWS */
	} else { /* !do_sigs */
		worker->comsig = NULL;
	}
#ifdef USE_DNSTAP
	if(cfg->dnstap) {
		log_assert(worker->daemon->dtenv != NULL);
		memcpy(&worker->dtenv, worker->daemon->dtenv, sizeof(struct dt_env));
		if(!dt_init(&worker->dtenv, worker->base))
			fatal_exit("dt_init failed");
	}
#endif
	worker->front = listen_create(worker->base, ports,
		cfg->msg_buffer_size, (int)cfg->incoming_num_tcp,
		cfg->do_tcp_keepalive
			? cfg->tcp_keepalive_timeout
			: cfg->tcp_idle_timeout,
		cfg->harden_large_queries, cfg->http_max_streams,
		cfg->http_endpoint, cfg->http_notls_downstream,
		worker->daemon->tcl, worker->daemon->listen_dot_sslctx,
		worker->daemon->listen_doh_sslctx,
		worker->daemon->listen_quic_sslctx,
		dtenv, worker->daemon->doq_table, worker->env.rnd,
		cfg, worker_handle_request, worker);
	if(!worker->front) {
		log_err("could not create listening sockets");
		worker_delete(worker);
		return 0;
	}
	worker->back = outside_network_create(worker->base,
		cfg->msg_buffer_size, (size_t)cfg->outgoing_num_ports,
		cfg->out_ifs, cfg->num_out_ifs, cfg->do_ip4, cfg->do_ip6,
		cfg->do_tcp?cfg->outgoing_num_tcp:0, cfg->ip_dscp,
		worker->daemon->env->infra_cache, worker->rndstate,
		cfg->use_caps_bits_for_id,
		cfg->unwanted_threshold, cfg->outgoing_tcp_mss,
		&worker_alloc_cleanup, worker,
		cfg->do_udp || cfg->udp_upstream_without_downstream,
		worker->daemon->connect_dot_sslctx, cfg->delay_close,
		cfg->tls_use_sni, dtenv, cfg->udp_connect,
		cfg->max_reuse_tcp_queries, cfg->tcp_reuse_timeout,
		cfg->tcp_auth_query_timeout, worker->daemon->shared_ports);
	if(!worker->back) {
		log_err("could not create outgoing sockets");
		worker_delete(worker);
		return 0;
	}
	/* cafe mode: the state that scopes the sockets to an interface */
	worker->back->captive = worker->daemon->env->captive;
	/* DNS-over-HTTPS upstream settings */
	if(!outnet_doh_set_user_agent(worker->back, cfg)) {
		worker_delete(worker);
		return 0;
	}
	worker->back->https_upstream_connect_timeout =
		cfg->https_upstream_connect_timeout;
	worker->back->https_upstream_idle_timeout =
		cfg->https_upstream_idle_timeout;
	iterator_set_ip46_support(&worker->daemon->mods, worker->daemon->env,
		worker->back);
	/* start listening to commands */
	if(!tube_setup_bg_listen(worker->cmd, worker->base,
		&worker_handle_control_cmd, worker)) {
		log_err("could not create control compt.");
		worker_delete(worker);
		return 0;
	}
	worker->stat_timer = comm_timer_create(worker->base,
		worker_stat_timer_cb, worker);
	if(!worker->stat_timer) {
		log_err("could not create statistics timer");
		worker_delete(worker);
		return 0;
	}

	/* we use the msg_buffer_size as a good estimate for what the
	 * user wants for memory usage sizes */
	worker->scratchpad = regional_create_custom(cfg->msg_buffer_size);
	if(!worker->scratchpad) {
		log_err("malloc failure");
		worker_delete(worker);
		return 0;
	}

	server_stats_init(&worker->stats, cfg);
	worker->alloc = worker->daemon->worker_allocs[worker->thread_num];
	alloc_set_id_cleanup(worker->alloc, &worker_alloc_cleanup, worker);
	worker->env = *worker->daemon->env;
#ifdef THREADS_DISABLED
	/* the workers are processes, each with its own copy of the cache
	 * refresher; only the first one runs its scheduler. The others do
	 * not use theirs: what they count or mark would go nowhere */
	if(worker->thread_num != 0)
		worker->env.cache_refresh = NULL;
#endif
	comm_base_timept(worker->base, &worker->env.now, &worker->env.now_tv);
	worker->env.worker = worker;
	worker->env.worker_base = worker->base;
	worker->env.send_query = &worker_send_query;
	worker->env.alloc = worker->alloc;
	worker->env.outnet = worker->back;
	worker->env.rnd = worker->rndstate;
	/* If case prefetch is triggered, the corresponding mesh will clear
	 * the scratchpad for the module env in the middle of request handling.
	 * It would be prone to a use-after-free kind of bug, so we avoid
	 * sharing it with worker's own scratchpad at the cost of having
	 * one more pad per worker. */
	worker->env.scratch = regional_create_custom(cfg->msg_buffer_size);
	if(!worker->env.scratch) {
		log_err("malloc failure");
		worker_delete(worker);
		return 0;
	}
	worker->env.mesh = mesh_create(&worker->daemon->mods, &worker->env);
	if(!worker->env.mesh) {
		log_err("malloc failure");
		worker_delete(worker);
		return 0;
	}
	/* Pass on daemon variables that we would need in the mesh area */
	worker->env.mesh->use_response_ip = worker->daemon->use_response_ip;
	worker->env.mesh->use_rpz = worker->daemon->use_rpz;

	worker->env.detach_subs = &mesh_detach_subs;
	worker->env.attach_sub = &mesh_attach_sub;
	worker->env.add_sub = &mesh_add_sub;
	worker->env.kill_sub = &mesh_state_delete;
	worker->env.detect_cycle = &mesh_detect_cycle;
	worker->env.scratch_buffer = sldns_buffer_new(cfg->msg_buffer_size);
	if(!worker->env.scratch_buffer) {
		log_err("malloc failure");
		worker_delete(worker);
		return 0;
	}
	/* one probe timer per process -- if we have 5011 anchors */
	if(autr_get_num_anchors(worker->env.anchors) > 0
#ifndef THREADS_DISABLED
		&& worker->thread_num == 0
#endif
		) {
		struct timeval tv;
		tv.tv_sec = 0;
		tv.tv_usec = 0;
		worker->env.probe_timer = comm_timer_create(worker->base,
			worker_probe_timer_cb, worker);
		if(!worker->env.probe_timer) {
			log_err("could not create 5011-probe timer");
		} else {
			/* let timer fire, then it can reset itself */
			comm_timer_set(worker->env.probe_timer, &tv);
		}
	}
	/* the cache refresher's scheduler runs on the first thread only;
	 * without threads, in the first process only */
	if(worker->env.cache_refresh && worker->thread_num == 0) {
		struct timeval tv;
		tv.tv_sec = 1;
		tv.tv_usec = 0;
		worker->refresh_timer = comm_timer_create(worker->base,
			worker_cache_refresh_timer_cb, worker);
		if(!worker->refresh_timer) {
			log_err("could not create cache refresh timer");
		} else {
			cache_refresh_timer_started(worker->env.cache_refresh,
				(long long)worker->env.now_tv->tv_sec*1000 +
				(long long)worker->env.now_tv->tv_usec/1000 +
				1000);
			comm_timer_set(worker->refresh_timer, &tv);
		}
	}
	/* the join trigger of cafe mode (captive-join): worker 0 only, and
	 * nothing at all while it is off */
	worker->captive_route_fd = -1;
	worker->join_gate = worker->env.captive &&
		cfg->captive_join != CFG_CAPTIVE_JOIN_NO;
#ifdef THREADS_DISABLED
	if(worker->join_gate && worker->daemon->num > 1) {
		/* a state in one process does not reach the others: no
		 * window, no gate (as for unbound-control captive) */
		if(worker->thread_num == 0)
			log_err("captive-join: needs threads: with num-threads "
				"%d the workers run as processes, the join "
				"window is off", worker->daemon->num);
		worker->join_gate = 0;
	}
#endif
	if(worker->thread_num == 0 && worker->join_gate)
		worker_captive_trigger_start(worker);
	else if(worker->thread_num == 0 &&
		cfg->captive_detect != CFG_CAPTIVE_JOIN_NO)
		log_warn("captive-detect does nothing without captive-join: "
			"the test page is asked for when a join window opens");
	/* zone transfer tasks, setup once per process, if any */
	if(worker->env.auth_zones
#ifndef THREADS_DISABLED
		&& worker->thread_num == 0
#endif
		) {
		auth_xfer_pickup_initial(worker->env.auth_zones, &worker->env);
		auth_zones_pickup_zonemd_verify(worker->env.auth_zones,
			&worker->env);
	}
#ifdef USE_DNSTAP
	if(worker->daemon->cfg->dnstap
#ifndef THREADS_DISABLED
		&& worker->thread_num == 0
#endif
		) {
		if(!dt_io_thread_start(dtenv->dtio, comm_base_internal(
			worker->base), worker->daemon->num)) {
			log_err("could not start dnstap io thread");
			worker_delete(worker);
			return 0;
		}
	}
#endif /* USE_DNSTAP */
	worker_mem_report(worker, NULL);
	/* if statistics enabled start timer */
	if(worker->env.cfg->stat_interval > 0) {
		verbose(VERB_ALGO, "set statistics interval %d secs",
			worker->env.cfg->stat_interval);
		worker_restart_timer(worker);
	}
	pp_init(&sldns_write_uint16, &sldns_write_uint32);
	return 1;
}

void
worker_work(struct worker* worker)
{
	comm_base_dispatch(worker->base);
}

void
worker_delete(struct worker* worker)
{
	if(!worker)
		return;
	if(worker->env.mesh && verbosity >= VERB_OPS) {
		server_stats_log(&worker->stats, worker, worker->thread_num);
		mesh_stats(worker->env.mesh, "mesh has");
		worker_mem_report(worker, NULL);
	}
	outside_network_quit_prepare(worker->back);
	/* the join trigger and the timer of the join window go before the
	 * mesh: a join probe that is under way is dropped with the mesh and
	 * its callback is called, and without the timer it sets no retry
	 * (it found its window open, the state ends after the workers) */
	worker_captive_trigger_stop(worker);
	mesh_delete(worker->env.mesh);
	sldns_buffer_free(worker->env.scratch_buffer);
	listen_delete(worker->front);
	outside_network_delete(worker->back);
	comm_signal_delete(worker->comsig);
	tube_delete(worker->cmd);
	comm_timer_delete(worker->stat_timer);
	comm_timer_delete(worker->env.probe_timer);
	if(worker->refresh_timer) {
		comm_timer_delete(worker->refresh_timer);
		worker->refresh_timer = NULL;
		if(worker->env.cache_refresh)
			cache_refresh_timer_started(worker->env.cache_refresh,
				-1);
	}
	if(worker->thread_num == 0) {
#ifdef UB_ON_WINDOWS
		wsvc_desetup_worker(worker);
#endif /* UB_ON_WINDOWS */
	}
#ifdef USE_DNSTAP
	if(worker->daemon->cfg->dnstap
#ifndef THREADS_DISABLED
		&& worker->thread_num == 0
#endif
		) {
		dt_io_thread_stop(worker->dtenv.dtio);
	}
	dt_deinit(&worker->dtenv);
#endif /* USE_DNSTAP */
	comm_base_delete(worker->base);
	ub_randfree(worker->rndstate);
	/* don't touch worker->alloc, as it's maintained in daemon */
	adb_regex_scratch_delete(worker->env.adblock_scratch);
	regional_destroy(worker->env.scratch);
	regional_destroy(worker->scratchpad);
	/* The thread id can reference this worker's id value, so clear it. */
	log_thread_set(NULL);
	free(worker);
}

struct outbound_entry*
worker_send_query(struct query_info* qinfo, uint16_t flags, int dnssec,
	int want_dnssec, int nocaps, int check_ratelimit,
	struct sockaddr_storage* addr, socklen_t addrlen, uint8_t* zone,
	size_t zonelen, int tcp_upstream, int ssl_upstream, char* tls_auth_name,
	char* https_path, struct module_qstate* q, int* was_ratelimited,
	int* ratelimit_incremented)
{
	struct worker* worker = q->env->worker;
	struct outbound_entry* e = (struct outbound_entry*)regional_alloc(
		q->region, sizeof(*e));
	if(!e)
		return NULL;
	e->qstate = q;
	e->qsent = outnet_serviced_query(worker->back, qinfo, flags, dnssec,
		want_dnssec, nocaps, check_ratelimit, tcp_upstream,
		ssl_upstream, tls_auth_name, https_path, addr, addrlen, zone,
		zonelen, q,
		worker_handle_service_reply, e, worker->back->udp_buff, q->env,
		was_ratelimited, ratelimit_incremented);
	if(!e->qsent) {
		return NULL;
	}
	return e;
}

void
worker_alloc_cleanup(void* arg)
{
	struct worker* worker = (struct worker*)arg;
	slabhash_clear(&worker->env.rrset_cache->table);
	slabhash_clear(worker->env.msg_cache);
}

void worker_stats_clear(struct worker* worker)
{
	/* the cache refresher's summary counts what was served expired
	 * since its last tick, and then from zero */
	int refresh = worker->env.cache_refresh && worker->thread_num == 0;
	if(refresh)
		worker_cache_refresh_stale(worker);
	server_stats_init(&worker->stats, worker->env.cfg);
	mesh_stats_clear(worker->env.mesh);
	if(refresh) {
		worker_cache_refresh_stale(worker);
		cache_refresh_stats_reset(worker->env.cache_refresh);
	}
#ifdef USE_DNSTAP
	worker->dtenv.congestion_count = 0;
#endif
	worker->back->unwanted_replies = 0;
	worker->back->num_tcp_outgoing = 0;
	worker->back->num_udp_outgoing = 0;
}

void worker_start_accept(void* arg)
{
	struct worker* worker = (struct worker*)arg;
	listen_start_accept(worker->front);
	if(worker->thread_num == 0)
		daemon_remote_start_accept(worker->daemon->rc);
}

void worker_stop_accept(void* arg)
{
	struct worker* worker = (struct worker*)arg;
	listen_stop_accept(worker->front);
	if(worker->thread_num == 0)
		daemon_remote_stop_accept(worker->daemon->rc);
}

/* --- fake callbacks for fptr_wlist to work --- */
struct outbound_entry* libworker_send_query(
	struct query_info* ATTR_UNUSED(qinfo),
	uint16_t ATTR_UNUSED(flags), int ATTR_UNUSED(dnssec),
	int ATTR_UNUSED(want_dnssec), int ATTR_UNUSED(nocaps),
	int ATTR_UNUSED(check_ratelimit),
	struct sockaddr_storage* ATTR_UNUSED(addr), socklen_t ATTR_UNUSED(addrlen),
	uint8_t* ATTR_UNUSED(zone), size_t ATTR_UNUSED(zonelen), int ATTR_UNUSED(tcp_upstream),
	int ATTR_UNUSED(ssl_upstream), char* ATTR_UNUSED(tls_auth_name),
	char* ATTR_UNUSED(https_path),
	struct module_qstate* ATTR_UNUSED(q), int* ATTR_UNUSED(was_ratelimited),
	int* ATTR_UNUSED(ratelimit_incremented))
{
	log_assert(0);
	return 0;
}

int libworker_handle_service_reply(struct comm_point* ATTR_UNUSED(c),
	void* ATTR_UNUSED(arg), int ATTR_UNUSED(error),
        struct comm_reply* ATTR_UNUSED(reply_info))
{
	log_assert(0);
	return 0;
}

void libworker_handle_control_cmd(struct tube* ATTR_UNUSED(tube),
        uint8_t* ATTR_UNUSED(buffer), size_t ATTR_UNUSED(len),
        int ATTR_UNUSED(error), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void libworker_fg_done_cb(void* ATTR_UNUSED(arg), int ATTR_UNUSED(rcode),
	sldns_buffer* ATTR_UNUSED(buf), enum sec_status ATTR_UNUSED(s),
	char* ATTR_UNUSED(why_bogus), int ATTR_UNUSED(was_ratelimited))
{
	log_assert(0);
}

void libworker_bg_done_cb(void* ATTR_UNUSED(arg), int ATTR_UNUSED(rcode),
	sldns_buffer* ATTR_UNUSED(buf), enum sec_status ATTR_UNUSED(s),
	char* ATTR_UNUSED(why_bogus), int ATTR_UNUSED(was_ratelimited))
{
	log_assert(0);
}

void libworker_event_done_cb(void* ATTR_UNUSED(arg), int ATTR_UNUSED(rcode),
	sldns_buffer* ATTR_UNUSED(buf), enum sec_status ATTR_UNUSED(s),
	char* ATTR_UNUSED(why_bogus), int ATTR_UNUSED(was_ratelimited))
{
	log_assert(0);
}

void libworker_alloc_cleanup(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

int context_query_cmp(const void* ATTR_UNUSED(a), const void* ATTR_UNUSED(b))
{
	log_assert(0);
	return 0;
}

int order_lock_cmp(const void* ATTR_UNUSED(e1), const void* ATTR_UNUSED(e2))
{
	log_assert(0);
	return 0;
}

int codeline_cmp(const void* ATTR_UNUSED(a), const void* ATTR_UNUSED(b))
{
	log_assert(0);
	return 0;
}

#ifdef USE_DNSTAP
void dtio_tap_callback(int ATTR_UNUSED(fd), short ATTR_UNUSED(ev),
	void* ATTR_UNUSED(arg))
{
	log_assert(0);
}
#endif

#ifdef USE_DNSTAP
void dtio_mainfdcallback(int ATTR_UNUSED(fd), short ATTR_UNUSED(ev),
	void* ATTR_UNUSED(arg))
{
	log_assert(0);
}
#endif

#ifdef HAVE_NGTCP2
void doq_client_event_cb(int ATTR_UNUSED(fd), short ATTR_UNUSED(ev),
	void* ATTR_UNUSED(arg))
{
	log_assert(0);
}
#endif

#ifdef HAVE_NGTCP2
void doq_client_timer_cb(int ATTR_UNUSED(fd), short ATTR_UNUSED(ev),
	void* ATTR_UNUSED(arg))
{
	log_assert(0);
}
#endif
