/*
 * testcode/fake_event.c - fake event handling that replays existing scenario.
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
 * Event service that replays a scenario.
 * This implements the same exported symbols as the files:
 * util/netevent.c
 * services/listen_dnsport.c
 * services/outside_network.c
 * But these do not actually access the network or events, instead
 * the scenario is played.
 */

#include "config.h"
#include "testcode/fake_event.h"
#include "util/netevent.h"
#include "util/net_help.h"
#include "util/data/msgparse.h"
#include "util/data/msgreply.h"
#include "util/data/msgencode.h"
#include "util/data/dname.h"
#include "util/storage/slabhash.h"
#include "util/edns.h"
#include "util/config_file.h"
#include "services/listen_dnsport.h"
#include "services/outside_network.h"
#include "services/cache/infra.h"
#include "testcode/replay.h"
#include "testcode/testpkts.h"
#include "util/log.h"
#include "util/fptr_wlist.h"
#include "sldns/sbuffer.h"
#include "sldns/wire2str.h"
#include "sldns/str2wire.h"
#include "daemon/remote.h"
#include "daemon/daemon.h"
#include "daemon/worker.h"
#include "services/cache_refresh.h"
#include "services/captive.h"
#include "services/captive_trigger.h"
#include "daemon/captive_trigger_sys.h"
#ifdef HAVE_NET_IF_H
#include <net/if.h>
#endif
#include "iterator/iter_fwd.h"
#include "iterator/iter_delegpt.h"
#include "iterator/iter_utils.h"
#include "services/cache/rrset.h"
#include "util/timeval_func.h"
#include <signal.h>
struct worker;
struct daemon_remote;

/** unique code to check that fake_commpoint is that structure */
#define FAKE_COMMPOINT_TYPECODE 97347923
/** fake commpoint, stores information */
struct fake_commpoint {
	/** typecode */
	int typecode;
	/** if this is a udp outgoing type of commpoint */
	int type_udp_out;
	/** if this is a tcp outgoing type of commpoint */
	int type_tcp_out;
	/** if this is a http outgoing type of commpoint. */
	int type_http_out;

	/** the callback, stored for usage */
	comm_point_callback_type* cb;
	/** the callback userarg, stored for usage */
	void* cb_arg;
	/** runtime ptr */
	struct replay_runtime* runtime;
	/** the pending entry for this commpoint (if any) */
	uint8_t* pkt;
	/** the length of pkt */
	size_t pkt_len;
};

/** Global variable: the scenario. Saved here for when event_init is done. */
static struct replay_scenario* saved_scenario = NULL;

void
fake_temp_file(const char* adj, const char* id, char* buf, size_t len)
{
#ifdef USE_WINSOCK
	snprintf(buf, len, "testbound_%u%s%s.tmp",
		(unsigned)getpid(), adj, id);
#else
	snprintf(buf, len, "/tmp/testbound_%u%s%s.tmp",
		(unsigned)getpid(), adj, id);
#endif
}

void
fake_event_init(struct replay_scenario* scen)
{
	saved_scenario = scen;
}

void
fake_event_cleanup(void)
{
	replay_scenario_delete(saved_scenario);
	saved_scenario = NULL;
}

/** helper function that logs a sldns_pkt packet to logfile */
static void
log_pkt(const char* desc, uint8_t* pkt, size_t len)
{
	char* str = sldns_wire2str_pkt(pkt, len);
	if(!str)
		fatal_exit("%s: (failed out of memory wire2str_pkt)", desc);
	else {
		log_info("%s%s", desc, str);
		free(str);
	}
}

/**
 * Returns a string describing the event type.
 */
static const char*
repevt_string(enum replay_event_type t)
{
	switch(t) {
	case repevt_nothing:	 return "NOTHING";
	case repevt_front_query: return "QUERY";
	case repevt_front_reply: return "CHECK_ANSWER";
	case repevt_timeout:	 return "TIMEOUT";
	case repevt_time_passes: return "TIME_PASSES";
	case repevt_back_reply:  return "REPLY";
	case repevt_back_query:  return "CHECK_OUT_QUERY";
	case repevt_autotrust_check: return "CHECK_AUTOTRUST";
	case repevt_tempfile_check: return "CHECK_TEMPFILE";
	case repevt_error:	 return "ERROR";
	case repevt_assign:	 return "ASSIGN";
	case repevt_traffic:	 return "TRAFFIC";
	case repevt_infra_rtt:	 return "INFRA_RTT";
	case repevt_flush_infra: return "FLUSH_INFRA";
	case repevt_flush_message: return "FLUSH_MESSAGE";
	case repevt_expire_message: return "EXPIRE_MESSAGE";
	case repevt_back_noquery: return "CHECK_NO_OUT_QUERY";
	case repevt_cache_refresh_reload: return "CACHE_REFRESH_RELOAD";
	case repevt_check_expired_over: return "CHECK_EXPIRED_OVER";
	case repevt_check_refresh_stale: return "CHECK_REFRESH_STALE";
	case repevt_check_refresh_tracked: return "CHECK_REFRESH_TRACKED";
	case repevt_cache_refresh_fwd_add: return "CACHE_REFRESH_FORWARD_ADD";
	case repevt_cache_refresh_fwd_remove:
		return "CACHE_REFRESH_FORWARD_REMOVE";
	case repevt_check_refresh_group: return "CHECK_REFRESH_GROUP";
	case repevt_check_refresh_stat: return "CHECK_REFRESH_STAT";
	case repevt_captive: return "CAPTIVE";
	case repevt_captive_state: return "CAPTIVE_STATE";
	case repevt_check_captive: return "CHECK_CAPTIVE";
	case repevt_check_captive_exact: return "CHECK_CAPTIVE_EXACT";
	case repevt_check_captive_join: return "CHECK_CAPTIVE_JOIN";
	case repevt_join: return "JOIN";
	case repevt_join_verdict: return "JOIN_VERDICT";
	case repevt_join_page: return "JOIN_PAGE";
	case repevt_join_real: return "JOIN_REAL";
	case repevt_join_leave: return "JOIN_LEAVE";
	case repevt_join_default: return "JOIN_DEFAULT";
	case repevt_join_lease: return "JOIN_LEASE";
	case repevt_join_timer: return "JOIN_TIMER";
	case repevt_check_join_timer: return "CHECK_JOIN_TIMER";
	case repevt_check_join_retries: return "CHECK_JOIN_RETRIES";
	case repevt_check_captive_window: return "CHECK_CAPTIVE_WINDOW";
	default:		 return "UNKNOWN";
	}
}

/** delete a fake pending */
static void
delete_fake_pending(struct fake_pending* pend)
{
	if(!pend)
		return;
	free(pend->zone);
	sldns_buffer_free(pend->buffer);
	free(pend->pkt);
	free(pend);
}

/** delete a replay answer */
static void
delete_replay_answer(struct replay_answer* a)
{
	if(!a)
		return;
	if(a->repinfo.c) {
		sldns_buffer_free(a->repinfo.c->buffer);
		free(a->repinfo.c);
	}
	free(a->pkt);
	free(a);
}

/** Log the packet for a reply_packet from testpkts. */
static void
log_testpkt_reply_pkt(const char* txt, struct reply_packet* reppkt)
{
	if(!reppkt) {
		log_info("%s <null>", txt);
		return;
	}
	if(reppkt->reply_from_hex) {
		log_pkt(txt, sldns_buffer_begin(reppkt->reply_from_hex),
			sldns_buffer_limit(reppkt->reply_from_hex));
		return;
	}
	log_pkt(txt, reppkt->reply_pkt, reppkt->reply_len);
}

/**
 * return: true if pending query matches the now event.
 */
static int
pending_matches_current(struct replay_runtime* runtime,
	struct entry** entry, struct fake_pending **pend)
{
	struct fake_pending* p;
	struct entry* e;
	if(!runtime->now || runtime->now->evt_type != repevt_back_query
		|| !runtime->pending_list)
		return 0;
	/* see if any of the pending queries matches */
	for(p = runtime->pending_list; p; p = p->next) {
		if(runtime->now->addrlen != 0 &&
			sockaddr_cmp(&p->addr, p->addrlen, &runtime->now->addr,
			runtime->now->addrlen) != 0)
			continue;
		if((e=find_match(runtime->now->match, p->pkt, p->pkt_len,
			p->transport))) {
			*entry = e;
			*pend = p;
			return 1;
		}
	}
	return 0;
}

/**
 * Find the range that matches this pending message.
 * @param runtime: runtime with current moment, and range list.
 * @param entry: returns the pointer to entry that matches.
 * @param pend: the pending that the entry must match.
 * @return: true if a match is found.
 */
static int
pending_find_match(struct replay_runtime* runtime, struct entry** entry,
	struct fake_pending* pend)
{
	int timenow = runtime->now->time_step;
	struct replay_range* p = runtime->scenario->range_list;
	while(p) {
		if(p->start_step <= timenow && timenow <= p->end_step &&
		  (p->addrlen == 0 || sockaddr_cmp(&p->addr, p->addrlen,
		  	&pend->addr, pend->addrlen) == 0) &&
		  (*entry = find_match(p->match, pend->pkt, pend->pkt_len,
		 	 pend->transport))) {
			log_info("matched query time %d in range [%d, %d] "
				"with entry line %d", timenow,
				p->start_step, p->end_step, (*entry)->lineno);
			if(p->addrlen != 0)
				log_addr(0, "matched ip", &p->addr, p->addrlen);
			log_testpkt_reply_pkt("matched pkt: ",
				(*entry)->reply_list);
			return 1;
		}
		p = p->next_range;
	}
	return 0;
}

/**
 * See if outgoing pending query matches an entry.
 * @param runtime: runtime.
 * @param entry: if true, the entry that matches is returned.
 * @param pend: if true, the outgoing message that matches is returned.
 * @return: true if pending query matches the now event.
 */
static int
pending_matches_range(struct replay_runtime* runtime,
	struct entry** entry, struct fake_pending** pend)
{
	struct fake_pending* p = runtime->pending_list;
	/* slow, O(N*N), but it works as advertised with weird matching */
	while(p) {
		if(p->tcp_pkt_counter != 0) {
			/* continue tcp transfer */
			*pend = p;
			return 1;
		}
		if(pending_find_match(runtime, entry, p)) {
			*pend = p;
			return 1;
		}
		p = p->next;
	}
	return 0;
}

/**
 * Remove the item from the pending list.
 */
static void
pending_list_delete(struct replay_runtime* runtime, struct fake_pending* pend)
{
	struct fake_pending** prev = &runtime->pending_list;
	struct fake_pending* p = runtime->pending_list;

	while(p) {
		if(p == pend) {
			*prev = p->next;
			delete_fake_pending(pend);
			return;
		}

		prev = &p->next;
		p = p->next;
	}
}

/**
 * Remove the item from the pending list, by packet content.
 */
static void
pending_list_delete_pkt(struct replay_runtime* runtime, uint8_t* pkt,
	size_t pkt_len)
{
	struct fake_pending** prev = &runtime->pending_list;
	struct fake_pending* p = runtime->pending_list;

	while(p) {
		if(p->pkt_len == pkt_len &&
			memcmp(pkt, p->pkt, p->pkt_len) == 0) {
			*prev = p->next;
			delete_fake_pending(p);
			return;
		}

		prev = &p->next;
		p = p->next;
	}
}

/** number of replies in entry */
static int
count_reply_packets(struct entry* entry)
{
	int count = 0;
	struct reply_packet* reppkt = entry->reply_list;
	while(reppkt) {
		count++;
		reppkt = reppkt->next;
	}
	return count;
}

/**
 * Fill buffer with reply from the entry.
 */
static void
fill_buffer_with_reply(sldns_buffer* buffer, struct entry* entry, uint8_t* q,
	size_t qlen, int tcp_pkt_counter)
{
	struct reply_packet* reppkt;
	uint8_t* c;
	size_t clen;
	log_assert(entry && entry->reply_list);
	sldns_buffer_clear(buffer);
	reppkt = entry->reply_list;
	if(tcp_pkt_counter > 0) {
		int i = tcp_pkt_counter;
		while(reppkt && i--)
			reppkt = reppkt->next;
		if(!reppkt) fatal_exit("extra packet read from TCP stream but none is available");
		log_testpkt_reply_pkt("extra packet ", reppkt);
	}
	if(reppkt->reply_from_hex) {
		c = sldns_buffer_begin(reppkt->reply_from_hex);
		clen = sldns_buffer_limit(reppkt->reply_from_hex);
		if(!c) fatal_exit("out of memory");
	} else {
		c = reppkt->reply_pkt;
		clen = reppkt->reply_len;
	}
	if(c) {
		if(q) adjust_packet(entry, &c, &clen, q, qlen);
		sldns_buffer_write(buffer, c, clen);
		if(q) free(c);
	}
	sldns_buffer_flip(buffer);
}

/** The probe of the cache refresher is answered: the infra cache learns that
 * the server works, as in serviced_udp_callback. The other queries do not
 * update it here. */
static void
fake_probe_answered(struct replay_runtime* runtime, struct fake_pending* pend)
{
	if(!pend->no_backoff)
		return;
	if(!infra_rtt_update(runtime->infra, &pend->addr, pend->addrlen,
		pend->zone, pend->zonelen, pend->qtype, 50, 0,
		runtime->now_secs))
		fatal_exit("infra_rtt_update failed");
}

/**
 * Perform range entry on pending message.
 * @param runtime: runtime buffer size preference.
 * @param entry: entry that codes for the reply to do.
 * @param pend: pending query that is answered, callback called.
 */
static void
answer_callback_from_entry(struct replay_runtime* runtime,
        struct entry* entry, struct fake_pending* pend)
{
	struct comm_point c;
	struct comm_reply repinfo;
	void* cb_arg = pend->cb_arg;
	comm_point_callback_type* cb = pend->callback;

	memset(&c, 0, sizeof(c));
	c.fd = -1;
	c.buffer = sldns_buffer_new(runtime->bufsize);
	c.type = comm_udp;
	if(pend->transport == transport_tcp) {
		c.type = comm_tcp;
		c.tcp_timeout_msec = 30000;
		c.tcp_keepalive = runtime->tcp_seen_keepalive;
	}
	fill_buffer_with_reply(c.buffer, entry, pend->pkt, pend->pkt_len,
		pend->tcp_pkt_counter);
	repinfo.c = &c;
	repinfo.remote_addrlen = pend->addrlen;
	memcpy(&repinfo.remote_addr, &pend->addr, pend->addrlen);
	fake_probe_answered(runtime, pend);
	if(!pend->serviced) {
		if(entry && entry->reply_list->next &&
			pend->tcp_pkt_counter < count_reply_packets(entry)) {
			/* go to next packet next time */
			pend->tcp_pkt_counter++;
		} else {
			pending_list_delete(runtime, pend);
		}
	}
	if((*cb)(&c, cb_arg, NETEVENT_NOERROR, &repinfo)) {
		fatal_exit("testbound: unexpected: callback returned 1");
	}
	sldns_buffer_free(c.buffer);
}

/** Check the now moment answer check event */
static void
answer_check_it(struct replay_runtime* runtime)
{
	struct replay_answer* ans = runtime->answer_list,
		*prev = NULL;
	log_assert(runtime && runtime->now &&
		runtime->now->evt_type == repevt_front_reply);
	while(ans) {
		enum transport_type tr = transport_tcp;
		if(ans->repinfo.c->type == comm_udp)
			tr = transport_udp;
		if((runtime->now->addrlen == 0 || sockaddr_cmp(
			&runtime->now->addr, runtime->now->addrlen,
			&ans->repinfo.remote_addr, ans->repinfo.remote_addrlen) == 0) &&
			find_match(runtime->now->match, ans->pkt,
				ans->pkt_len, tr)) {
			log_info("testbound matched event entry from line %d",
				runtime->now->match->lineno);
			log_info("testbound: do STEP %d %s",
				runtime->now->time_step,
				repevt_string(runtime->now->evt_type));
			if(prev)
				prev->next = ans->next;
			else 	runtime->answer_list = ans->next;
			if(!ans->next)
				runtime->answer_last = prev;
			if(ans->repinfo.c->tcp_keepalive)
				runtime->tcp_seen_keepalive = 1;
			delete_replay_answer(ans);
			return;
		} else {
			prev = ans;
			ans = ans->next;
		}
	}
	log_info("testbound: do STEP %d %s", runtime->now->time_step,
		repevt_string(runtime->now->evt_type));
	fatal_exit("testbound: not matched");
}

/**
 * Create commpoint (as return address) for a fake incoming query.
 */
static void
fake_front_query(struct replay_runtime* runtime, struct replay_moment *todo)
{
	struct comm_reply repinfo;
	memset(&repinfo, 0, sizeof(repinfo));
	repinfo.c = (struct comm_point*)calloc(1, sizeof(struct comm_point));
	if(!repinfo.c)
		fatal_exit("out of memory in fake_front_query");
	repinfo.remote_addrlen = (socklen_t)sizeof(struct sockaddr_in);
	if(todo->addrlen != 0) {
		repinfo.remote_addrlen = todo->addrlen;
		memcpy(&repinfo.remote_addr, &todo->addr, todo->addrlen);
		repinfo.client_addrlen = todo->addrlen;
		memcpy(&repinfo.client_addr, &todo->addr, todo->addrlen);
	}
	repinfo.c->fd = -1;
	repinfo.c->ev = (struct internal_event*)runtime;
	repinfo.c->buffer = sldns_buffer_new(runtime->bufsize);
	if(todo->match->match_transport == transport_tcp) {
		repinfo.c->type = comm_tcp;
		repinfo.c->tcp_timeout_msec = 30000;
		repinfo.c->tcp_keepalive = runtime->tcp_seen_keepalive;
	} else
		repinfo.c->type = comm_udp;
	fill_buffer_with_reply(repinfo.c->buffer, todo->match, NULL, 0, 0);
	log_info("testbound: incoming QUERY");
	log_testpkt_reply_pkt("query pkt ", todo->match->reply_list);
	/* call the callback for incoming queries */
	if((*runtime->callback_query)(repinfo.c, runtime->cb_arg,
		NETEVENT_NOERROR, &repinfo)) {
		/* send immediate reply */
		comm_point_send_reply(&repinfo);
	}
	/* clear it again, in case copy not done properly */
	memset(&repinfo, 0, sizeof(repinfo));
}

/**
 * Perform callback for fake pending message.
 */
static void
fake_pending_callback(struct replay_runtime* runtime,
	struct replay_moment* todo, int error)
{
	struct fake_pending* p = runtime->pending_list;
	struct comm_reply repinfo;
	struct comm_point c;
	void* cb_arg;
	comm_point_callback_type* cb;

	memset(&c, 0, sizeof(c));
	if(!p) fatal_exit("No pending queries.");
	cb_arg = p->cb_arg;
	cb = p->callback;
	c.buffer = sldns_buffer_new(runtime->bufsize);
	c.type = comm_udp;
	if(p->transport == transport_tcp) {
		c.type = comm_tcp;
		c.tcp_timeout_msec = 30000;
		c.tcp_keepalive = runtime->tcp_seen_keepalive;
	}
	if(todo->evt_type == repevt_back_reply && todo->match) {
		fill_buffer_with_reply(c.buffer, todo->match, p->pkt,
			p->pkt_len, p->tcp_pkt_counter);
	}
	repinfo.c = &c;
	repinfo.remote_addrlen = p->addrlen;
	memcpy(&repinfo.remote_addr, &p->addr, p->addrlen);
	if(!error)
		fake_probe_answered(runtime, p);
	if(!p->serviced) {
		if(todo->match && todo->match->reply_list->next && !error &&
			p->tcp_pkt_counter < count_reply_packets(todo->match)) {
			/* go to next packet next time */
			p->tcp_pkt_counter++;
		} else {
			pending_list_delete(runtime, p);
		}
	}
	if((*cb)(&c, cb_arg, error, &repinfo)) {
		fatal_exit("unexpected: pending callback returned 1");
	}
	/* delete the pending item. */
	sldns_buffer_free(c.buffer);
}

/** pass time */
static void
moment_assign(struct replay_runtime* runtime, struct replay_moment* mom)
{
	char* value = macro_process(runtime->vars, runtime, mom->string);
	if(!value)
		fatal_exit("could not process macro step %d", mom->time_step);
	log_info("assign %s = %s", mom->variable, value);
	if(!macro_assign(runtime->vars, mom->variable, value))
		fatal_exit("out of memory storing macro");
	free(value);
	if(verbosity >= VERB_ALGO)
		macro_print_debug(runtime->vars);
}

/** pass time */
static void
time_passes(struct replay_runtime* runtime, struct replay_moment* mom)
{
	struct fake_timer *t;
	struct timeval tv = mom->elapse;
	if(mom->string) {
		char* xp = macro_process(runtime->vars, runtime, mom->string);
		double sec;
		if(!xp) fatal_exit("could not macro expand %s", mom->string);
		verbose(VERB_ALGO, "EVAL %s", mom->string);
		sec = atof(xp);
		free(xp);
#ifndef S_SPLINT_S
		tv.tv_sec = sec;
		tv.tv_usec = (int)((sec - (double)tv.tv_sec) *1000000. + 0.5);
#endif
	}
	timeval_add(&runtime->now_tv, &tv);
	runtime->now_secs = (time_t)runtime->now_tv.tv_sec;
#ifndef S_SPLINT_S
	log_info("elapsed %d.%6.6d  now %d.%6.6d",
		(int)tv.tv_sec, (int)tv.tv_usec,
		(int)runtime->now_tv.tv_sec, (int)runtime->now_tv.tv_usec);
#endif
	/* see if any timers have fired; and run them */
	while( (t=replay_get_oldest_timer(runtime)) ) {
		t->enabled = 0;
		log_info("fake_timer callback");
		fptr_ok(fptr_whitelist_comm_timer(t->cb));
		(*t->cb)(t->cb_arg);
	}
}

/** check autotrust file contents */
static void
autotrust_check(struct replay_runtime* runtime, struct replay_moment* mom)
{
	char name[1024], line[1024];
	FILE *in;
	int lineno = 0, oke=1;
	char* expanded;
	struct config_strlist* p;
	line[sizeof(line)-1] = 0;
	log_assert(mom->autotrust_id);
	fake_temp_file("_auto_", mom->autotrust_id, name, sizeof(name));
	in = fopen(name, "r");
	if(!in) fatal_exit("could not open %s: %s", name, strerror(errno));
	for(p=mom->file_content; p; p=p->next) {
		lineno++;
		if(!fgets(line, (int)sizeof(line)-1, in)) {
			log_err("autotrust check failed, could not read line");
			log_err("file %s, line %d", name, lineno);
			log_err("should be: %s", p->str);
			fatal_exit("autotrust_check failed");
		}
		strip_end_white(line);
		expanded = macro_process(runtime->vars, runtime, p->str);
		if(!expanded)
			fatal_exit("could not expand macro line %d", lineno);
		if(verbosity >= 7 && strcmp(p->str, expanded) != 0)
			log_info("expanded '%s' to '%s'", p->str, expanded);
		if(strcmp(expanded, line) != 0) {
			log_err("mismatch in file %s, line %d", name, lineno);
			log_err("file has : %s", line);
			log_err("should be: %s", expanded);
			free(expanded);
			oke = 0;
			continue;
		}
		free(expanded);
		fprintf(stderr, "%s:%2d ok : %s\n", name, lineno, line);
	}
	if(fgets(line, (int)sizeof(line)-1, in)) {
		log_err("autotrust check failed, extra lines in %s after %d",
			name, lineno);
		do {
			fprintf(stderr, "file has: %s", line);
		} while(fgets(line, (int)sizeof(line)-1, in));
		oke = 0;
	}
	fclose(in);
	if(!oke)
		fatal_exit("autotrust_check STEP %d failed", mom->time_step);
	log_info("autotrust %s is OK", mom->autotrust_id);
}

/** check tempfile file contents */
static void
tempfile_check(struct replay_runtime* runtime, struct replay_moment* mom)
{
	char name[1024], line[1024];
	FILE *in;
	int lineno = 0, oke=1;
	char* expanded;
	struct config_strlist* p;
	line[sizeof(line)-1] = 0;
	log_assert(mom->autotrust_id);
	fake_temp_file("_temp_", mom->autotrust_id, name, sizeof(name));
	in = fopen(name, "r");
	if(!in) fatal_exit("could not open %s: %s", name, strerror(errno));
	for(p=mom->file_content; p; p=p->next) {
		lineno++;
		if(!fgets(line, (int)sizeof(line)-1, in)) {
			log_err("tempfile check failed, could not read line");
			log_err("file %s, line %d", name, lineno);
			log_err("should be: %s", p->str);
			fatal_exit("tempfile_check failed");
		}
		strip_end_white(line);
		expanded = macro_process(runtime->vars, runtime, p->str);
		if(!expanded)
			fatal_exit("could not expand macro line %d", lineno);
		if(verbosity >= 7 && strcmp(p->str, expanded) != 0)
			log_info("expanded '%s' to '%s'", p->str, expanded);
		if(strcmp(expanded, line) != 0) {
			log_err("mismatch in file %s, line %d", name, lineno);
			log_err("file has : %s", line);
			log_err("should be: %s", expanded);
			free(expanded);
			oke = 0;
			continue;
		}
		free(expanded);
		fprintf(stderr, "%s:%2d ok : %s\n", name, lineno, line);
	}
	if(fgets(line, (int)sizeof(line)-1, in)) {
		log_err("tempfile check failed, extra lines in %s after %d",
			name, lineno);
		do {
			fprintf(stderr, "file has: %s", line);
		} while(fgets(line, (int)sizeof(line)-1, in));
		oke = 0;
	}
	fclose(in);
	if(!oke)
		fatal_exit("tempfile_check STEP %d failed", mom->time_step);
	log_info("tempfile %s is OK", mom->autotrust_id);
}

/** Store RTT in infra cache */
static void
do_infra_rtt(struct replay_runtime* runtime)
{
	struct replay_moment* now = runtime->now;
	int rto;
	size_t dplen = 0;
	uint8_t* dp = sldns_str2wire_dname(now->variable, &dplen);
	if(!dp) fatal_exit("cannot parse %s", now->variable);
	rto = infra_rtt_update(runtime->infra, &now->addr, now->addrlen,
		dp, dplen, LDNS_RR_TYPE_A, atoi(now->string),
		-1, runtime->now_secs);
	log_addr(0, "INFRA_RTT for", &now->addr, now->addrlen);
	log_info("INFRA_RTT(%s roundtrip %d): rto of %d", now->variable,
		atoi(now->string), rto);
	if(rto == 0) fatal_exit("infra_rtt_update failed");
	free(dp);
}

/** Flush message from message cache. */
static void
do_flush_message(struct replay_runtime* runtime)
{
	struct replay_moment* now = runtime->now;
	uint8_t rr[1024];
	size_t rr_len = sizeof(rr), dname_len = 0;
	hashvalue_type h;
	struct query_info k;

	if(sldns_str2wire_rr_question_buf(now->string, rr, &rr_len,
		&dname_len, NULL, 0, NULL, 0) != 0)
		fatal_exit("could not parse '%s'", now->string);

	log_info("remove message %s", now->string);
	k.qname = rr;
	k.qname_len = dname_len;
	k.qtype = sldns_wirerr_get_type(rr, rr_len, dname_len);
	k.qclass = sldns_wirerr_get_class(rr, rr_len, dname_len);
	k.local_alias = NULL;
	h = query_info_hash(&k, 0);
	slabhash_remove(runtime->daemon->env->msg_cache, h, &k);
}

/** Expire message from message cache. */
static void
do_expire_message(struct replay_runtime* runtime)
{
	struct replay_moment* now = runtime->now;
	uint8_t rr[1024];
	size_t rr_len = sizeof(rr), dname_len = 0;
	hashvalue_type h;
	struct query_info k;
	struct lruhash_entry* e;

	if(sldns_str2wire_rr_question_buf(now->string, rr, &rr_len,
		&dname_len, NULL, 0, NULL, 0) != 0)
		fatal_exit("could not parse '%s'", now->string);

	log_info("expire message %s", now->string);
	k.qname = rr;
	k.qname_len = dname_len;
	k.qtype = sldns_wirerr_get_type(rr, rr_len, dname_len);
	k.qclass = sldns_wirerr_get_class(rr, rr_len, dname_len);
	k.local_alias = NULL;
	h = query_info_hash(&k, 0);

	e = slabhash_lookup(runtime->daemon->env->msg_cache, h, &k, 0);
	if(e) {
		struct msgreply_entry* msg = (struct msgreply_entry*)e->key;
		struct reply_info* rep = (struct reply_info*)msg->entry.data;
		time_t expired = runtime->now_secs;
		expired -= 3;
		rep->ttl = expired;
		rep->prefetch_ttl = expired;
		rep->serve_expired_ttl = expired;
		lock_rw_unlock(&msg->entry.lock);
	}
}

/** What a reload that clears the cache does to the cache refresher: the
 * table stays, the caches are emptied, the refill event runs, the timer
 * is set again and the breaker starts with a probe. The workers and
 * their meshes stay, so nothing may be in flight. */
static void
do_cache_refresh_reload(struct replay_runtime* runtime)
{
	struct daemon* d = runtime->daemon;
	struct timeval tv;
	long long now_ms;
	if(!d || !d->cache_refresh || d->num < 1 || !d->workers ||
		!d->workers[0]->refresh_timer)
		fatal_exit("testbound: CACHE_REFRESH_RELOAD without "
			"cache-refresh");
	if(d->cache_refresh->inflight != 0)
		fatal_exit("testbound: CACHE_REFRESH_RELOAD with refreshes "
			"in flight");
	log_info("testbound: cache refresh reload, cache cleared");
	slabhash_clear(&d->env->rrset_cache->table);
	slabhash_clear(d->env->msg_cache);
	now_ms = (long long)runtime->now_tv.tv_sec*1000 +
		(long long)runtime->now_tv.tv_usec/1000;
	cache_refresh_timer_started(d->cache_refresh, -1);
	cache_refresh_reload(d->cache_refresh, 1, runtime->now_secs);
	cache_refresh_timer_started(d->cache_refresh, now_ms + 1000);
	tv.tv_sec = 1;
	tv.tv_usec = 0;
	comm_timer_set(d->workers[0]->refresh_timer, &tv);
}

/** what unbound-control flush_infra all does: empty the infra cache, tell
 * the cache refresher and bring its timer forward */
static void
do_flush_infra_all(struct replay_runtime* runtime)
{
	struct daemon* d = runtime->daemon;
	log_info("testbound: flush_infra all");
	slabhash_clear(runtime->infra->hosts);
	if(d && d->cache_refresh && d->num >= 1 && d->workers) {
		cache_refresh_servers_flushed(d->cache_refresh,
			runtime->now_secs);
		worker_cache_refresh_kick(d->workers[0]);
	}
}

/** cafe mode: the name of the loopback interface differs between systems
 * (lo0, lo); a replay writes if=@LOOPBACK@ and gets the host's own */
static void
captive_loopback_name(char* args, size_t len)
{
	char* p = strstr(args, "@LOOPBACK@"), rest[1024], name[64];
	if(!p)
		return;
#ifdef HAVE_IF_NAMETOINDEX
	if(!if_indextoname(1, name))
#endif
		(void)strlcpy(name, "lo0", sizeof(name));
	(void)strlcpy(rest, p+strlen("@LOOPBACK@"), sizeof(rest));
	*p = 0;
	(void)strlcat(args, name, len);
	(void)strlcat(args, rest, len);
}

/** cafe mode: the captive command on worker 0, with the parser and the
 * routines of unbound-control captive; with state_only, only the shared
 * state changes, as another thread sees it */
static void
do_captive(struct replay_runtime* runtime, struct replay_moment* mom,
	int state_only)
{
	struct daemon* d = runtime->daemon;
	struct captive_args a;
	char args[1024], err[256];
	struct worker* w;
	if(!d || d->num < 1 || !d->workers || !d->captive)
		fatal_exit("testbound: STEP %d CAPTIVE: no daemon",
			mom->time_step);
	w = d->workers[0];
	(void)strlcpy(args, mom->string?mom->string:"", sizeof(args));
	captive_loopback_name(args, sizeof(args));
	log_info("testbound: captive%s %s", state_only?" (state only)":"",
		args);
	switch(captive_parse(args, &a, err, sizeof(err))) {
	case captive_cmd_set:
		/* a refusal (an unsupported module, an address on the
		 * do-not-query list) is logged; the steps after it check
		 * the state */
		if(state_only)
			(void)captive_set(d->captive, &a, runtime->now_secs);
		else if(!worker_captive_set(w, &a, err, sizeof(err)))
			log_info("testbound: captive refused: %s", err);
		break;
	case captive_cmd_off:
		if(state_only)
			(void)captive_leave(d->captive, runtime->now_secs);
		else	(void)worker_captive_off(w);
		break;
	case captive_cmd_join:
		/* the join trigger by hand; a refusal is logged */
		if(!state_only && !worker_captive_join(w, &a, err, sizeof(err)))
			log_info("testbound: captive join refused: %s", err);
		break;
	case captive_cmd_show:
	case captive_cmd_error:
	default:
		fatal_exit("testbound: STEP %d CAPTIVE %s: %s", mom->time_step,
			mom->string?mom->string:"", err[0]?err:"no change");
	}
}

/** cafe mode: check the state line */
static void
do_check_captive(struct replay_runtime* runtime, struct replay_moment* mom,
	int exact)
{
	struct daemon* d = runtime->daemon;
	char buf[512], want[512];
	if(!d || !d->captive || !mom->string)
		fatal_exit("testbound: STEP %d CHECK_CAPTIVE: no daemon or "
			"no text", mom->time_step);
	(void)strlcpy(want, mom->string, sizeof(want));
	captive_loopback_name(want, sizeof(want));
	captive_status(d->captive, runtime->now_secs, buf, sizeof(buf));
	log_info("testbound: CHECK_CAPTIVE %s", buf);
	if(exact ? strcmp(buf, want) != 0 :
		strncmp(buf, want, strlen(want)) != 0)
		fatal_exit("testbound: STEP %d CHECK_CAPTIVE%s: got '%s', "
			"wanted '%s'", mom->time_step, exact?"_EXACT":"", buf,
			want);
}

/** the join trigger's system calls: a replay never opens the routing socket
 * or reads the network store of the host; the store is empty. The stand-in
 * of the routing socket fails, so it is the count of the attempts to open
 * one that a replay can check (the daemon's own counter of the sockets
 * created stays 0). */
static unsigned int captive_route_open_tries = 0;

/** the socket of the test page: a socket that is not connected, its verdict
 * comes with JOIN_PAGE */
int captive_sys_page_connect(struct sockaddr_storage* ATTR_UNUSED(addr),
	socklen_t ATTR_UNUSED(addrlen), unsigned int ATTR_UNUSED(ifindex))
{
	return socket(AF_INET, SOCK_STREAM, 0);
}

int captive_sys_route_open(void)
{
	captive_route_open_tries++;
	return -1;
}

int captive_sys_route_read(int ATTR_UNUSED(fd), struct captive_rtm_event* ev)
{
	memset(ev, 0, sizeof(*ev));
	return -1;
}

/** what the store has for the next read, set by the JOIN hook (a lease with
 * option 114, a default route), by JOIN_DEFAULT and by JOIN_LEASE: without
 * them an empty store, no lease, no default route */
static struct captive_snapshot fake_store;

/** the store has one lease, all there, on this interface */
static struct captive_lease*
fake_store_lease(const char* ifname)
{
	struct captive_lease* l = &fake_store.lease[0];
	memset(l, 0, sizeof(*l));
	(void)strlcpy(l->ifname, ifname, sizeof(l->ifname));
	l->have_ipv4 = l->have_dns = l->have_dhcp = 1;
	(void)strlcpy(l->addr, "192.0.2.10", sizeof(l->addr));
	(void)strlcpy(l->router, "192.0.2.1", sizeof(l->router));
	(void)strlcpy(l->server_id, "192.0.2.1", sizeof(l->server_id));
	fake_store.num = 1;
	return l;
}

/** the store of the replay */
static int
fake_captive_snapshot(void* ATTR_UNUSED(arg), struct captive_snapshot* snap)
{
	memmove(snap, &fake_store, sizeof(*snap));
	return 1;
}

void* captive_sys_ops_create(struct captive_trigger_ops* ops)
{
	memset(ops, 0, sizeof(*ops));
	ops->snapshot = fake_captive_snapshot;
	return NULL;
}

void captive_sys_ops_free(void* ATTR_UNUSED(arg))
{
}

/** cafe mode: check the join trigger's line, with what was created */
static void
do_check_captive_join(struct replay_runtime* runtime,
	struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	char buf[512], line[640], want[512];
	size_t jc[CAPTIVE_JC_NUM];
	if(!d || !d->captive || !d->workers || !mom->string)
		fatal_exit("testbound: STEP %d CHECK_CAPTIVE_JOIN: no daemon "
			"or no text", mom->time_step);
	(void)strlcpy(want, mom->string, sizeof(want));
	captive_loopback_name(want, sizeof(want));
	worker_captive_trigger_status(d->workers[0], buf, sizeof(buf));
	captive_get_join(d->captive, jc);
	snprintf(line, sizeof(line), "%s, route socket opens tried %u, "
		"created %u, timers created %u", buf, captive_route_open_tries,
		(unsigned)jc[CAPTIVE_JC_ROUTE_SOCKETS],
		(unsigned)jc[CAPTIVE_JC_TIMERS]);
	log_info("testbound: CHECK_CAPTIVE_JOIN %s", line);
	if(strncmp(line, want, strlen(want)) != 0)
		fatal_exit("testbound: STEP %d CHECK_CAPTIVE_JOIN: got '%s', "
			"wanted '%s'", mom->time_step, line, want);
}

/** the clock of the join window: the time of the replay, in ms */
static struct replay_runtime* join_clock_runtime;
static long long
fake_join_clock(void)
{
	return (long long)join_clock_runtime->now_tv.tv_sec*1000 +
		(long long)join_clock_runtime->now_tv.tv_usec/1000;
}

/** the join window: a join edge by hand (JOIN iface addr ... [default=IF]
 * [opt114=urn|URI]); the store of the replay has the lease the options
 * describe, for this one edge */
static void
do_join(struct replay_runtime* runtime, struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	char in[1024], args[1024], err[256], *tok, *save = NULL;
	struct captive_args a;
	const char* dflt = NULL;
	const char* o114 = NULL;
	char iface[CAPTIVE_IFNAME_MAX] = "";
	int first = 1, state_only = 0;
	if(!d || d->num < 1 || !d->workers || !d->captive)
		fatal_exit("testbound: STEP %d JOIN: no daemon",
			mom->time_step);
	(void)strlcpy(in, mom->string?mom->string:"", sizeof(in));
	captive_loopback_name(in, sizeof(in));
	(void)strlcpy(args, "join", sizeof(args));
	for(tok = strtok_r(in, " \t", &save); tok;
		tok = strtok_r(NULL, " \t", &save)) {
		if(strncmp(tok, "default=", 8) == 0)
			dflt = tok+8;
		else if(strncmp(tok, "opt114=", 7) == 0)
			o114 = tok+7;
		else if(strcmp(tok, "state-only") == 0)
			state_only = 1;
		else {
			if(first)
				(void)strlcpy(iface, tok, sizeof(iface));
			first = 0;
			(void)strlcat(args, " ", sizeof(args));
			(void)strlcat(args, tok, sizeof(args));
		}
	}
	memset(&fake_store, 0, sizeof(fake_store));
	if(dflt || o114) {
		struct captive_lease* l = fake_store_lease(iface);
		if(dflt)
			(void)strlcpy(fake_store.default_if, dflt,
				sizeof(fake_store.default_if));
		if(o114) {
			const char* v = strcmp(o114, "urn") == 0 ?
				"urn:ietf:params:capport:unrestricted" : o114;
			l->opt114_len = (int)strlen(v);
			if(l->opt114_len > CAPTIVE_JOIN_OPT114_MAX)
				l->opt114_len = CAPTIVE_JOIN_OPT114_MAX;
			memmove(l->opt114, v, (size_t)l->opt114_len);
		}
	}
	log_info("testbound: join %s", args);
	if(captive_parse(args, &a, err, sizeof(err)) != captive_cmd_join)
		fatal_exit("testbound: STEP %d JOIN %s: %s", mom->time_step,
			mom->string?mom->string:"", err);
	if(state_only) {
		/* only the shared state, as another thread sees it: no
		 * request list is dropped, nothing else is told */
		(void)captive_join_enter(d->captive, &a, runtime->now_secs, 0);
	} else if(!worker_captive_join(d->workers[0], &a, err, sizeof(err)))
		log_info("testbound: join refused: %s", err);
	memset(&fake_store, 0, sizeof(fake_store));
}

/** the join window: a verdict by hand */
static void
do_join_verdict(struct replay_runtime* runtime, struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	char err[256] = "";
	int r;
	if(!d || d->num < 1 || !d->workers || !d->captive || !mom->string)
		fatal_exit("testbound: STEP %d JOIN_VERDICT: no daemon or no "
			"word", mom->time_step);
	r = worker_captive_join_verdict(d->workers[0], mom->string, err,
		sizeof(err));
	log_info("testbound: join verdict %s: %s%s", mom->string,
		r ? "the window ended" : "no window ended", err);
}

/** the request for the test page ends with a verdict */
static void
do_join_page(struct replay_runtime* runtime, struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	int r;
	if(!d || d->num < 1 || !d->workers || !d->captive || !mom->string)
		fatal_exit("testbound: STEP %d JOIN_PAGE: no daemon or no "
			"word", mom->time_step);
	log_info("testbound: join page %s", mom->string);
	r = worker_captive_join_test_page(d->workers[0], mom->string);
	if(!r)
		log_info("testbound: no request for the test page is under "
			"way");
}

/** the lease of an interface is gone, or (no name) a tunnel took the
 * default route */
static void
do_join_leave(struct replay_runtime* runtime, struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	char in[256];
	if(!d || d->num < 1 || !d->workers || !d->captive)
		fatal_exit("testbound: STEP %d JOIN_LEAVE: no daemon",
			mom->time_step);
	(void)strlcpy(in, mom->string?mom->string:"", sizeof(in));
	captive_loopback_name(in, sizeof(in));
	log_info("testbound: join leave %s", in[0]?in:"(a tunnel)");
	worker_captive_join_test_leave(d->workers[0], in[0]?in:NULL);
}

/** the lease in the store changes, or goes, with no edge and no leave */
static void
do_join_lease(struct replay_moment* mom)
{
	char in[256], *tok, *save = NULL;
	struct captive_lease* l = NULL;
	int n = 0;
	(void)strlcpy(in, mom->string?mom->string:"", sizeof(in));
	captive_loopback_name(in, sizeof(in));
	log_info("testbound: join lease %s", in[0]?in:"(none)");
	fake_store.num = 0;
	for(tok = strtok_r(in, " \t", &save); tok;
		tok = strtok_r(NULL, " \t", &save), n++) {
		if(n == 0)
			l = fake_store_lease(tok);
		else if(strcmp(tok, "incomplete") == 0)
			l->have_dhcp = 0;
		else if(n == 1)
			(void)strlcpy(l->addr, tok, sizeof(l->addr));
		else if(n == 2)
			(void)strlcpy(l->router, tok, sizeof(l->router));
		else if(n == 3)
			(void)strlcpy(l->server_id, tok, sizeof(l->server_id));
		else	fatal_exit("testbound: STEP %d JOIN_LEASE: too many "
				"words", mom->time_step);
	}
}

/** the hold timer of the join window is stalled, or runs: tests only */
static void
do_join_timer(struct replay_runtime* runtime, struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	int on;
	if(!d || d->num < 1 || !d->workers || !d->captive || !mom->string)
		fatal_exit("testbound: STEP %d JOIN_TIMER: no daemon or no "
			"word", mom->time_step);
	if(strcmp(mom->string, "on") == 0)
		on = 1;
	else if(strcmp(mom->string, "off") == 0)
		on = 0;
	else	fatal_exit("testbound: STEP %d JOIN_TIMER: on or off",
			mom->time_step);
	log_info("testbound: join timer %s", mom->string);
	worker_captive_join_test_timer(d->workers[0], on);
}

/** check whether the hold timer of the join window is set */
static void
do_check_join_timer(struct replay_runtime* runtime, struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	int want, is;
	if(!d || d->num < 1 || !d->workers || !d->captive || !mom->string)
		fatal_exit("testbound: STEP %d CHECK_JOIN_TIMER: no daemon or "
			"no word", mom->time_step);
	if(strcmp(mom->string, "on") == 0)
		want = 1;
	else if(strcmp(mom->string, "off") == 0)
		want = 0;
	else	fatal_exit("testbound: STEP %d CHECK_JOIN_TIMER: on or off",
			mom->time_step);
	is = worker_captive_join_test_timer_set(d->workers[0]);
	log_info("testbound: CHECK_JOIN_TIMER the hold timer is %s",
		is?"on":"off");
	if(is != want)
		fatal_exit("testbound: STEP %d CHECK_JOIN_TIMER: the hold timer "
			"of the join window is %s, expected %s", mom->time_step,
			is?"on":"off", mom->string);
}

/** check how many retries of the join probe were set */
static void
do_check_join_retries(struct replay_runtime* runtime,
	struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	unsigned int is;
	if(!d || d->num < 1 || !d->workers || !d->captive || !mom->string)
		fatal_exit("testbound: STEP %d CHECK_JOIN_RETRIES: no daemon "
			"or no number", mom->time_step);
	is = worker_captive_join_test_retries(d->workers[0]);
	log_info("testbound: CHECK_JOIN_RETRIES %u retries of the join probe "
		"were set", is);
	if(is != (unsigned int)atoi(mom->string))
		fatal_exit("testbound: STEP %d CHECK_JOIN_RETRIES: %u retries "
			"of the join probe were set, expected %s",
			mom->time_step, is, mom->string);
}

/** the join window is real or a shadow: tests only */
static void
do_join_real(struct replay_runtime* runtime, struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	if(!d || d->num < 1 || !d->workers || !d->captive || !mom->string)
		fatal_exit("testbound: STEP %d JOIN_REAL: no daemon or no "
			"word", mom->time_step);
	worker_captive_join_test_real(d->workers[0],
		strcmp(mom->string, "on") == 0);
	log_info("testbound: the join window is %s", mom->string);
}

/** check the words and counts of the join window */
static void
do_check_captive_window(struct replay_runtime* runtime,
	struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	char buf[1024], line[1536], want[512], *p;
	size_t jc[CAPTIVE_JC_NUM];
	if(!d || !d->captive || !mom->string)
		fatal_exit("testbound: STEP %d CHECK_CAPTIVE_WINDOW: no daemon "
			"or no text", mom->time_step);
	(void)strlcpy(want, mom->string, sizeof(want));
	captive_loopback_name(want, sizeof(want));
	captive_join_status(d->captive, runtime->now_secs, buf, sizeof(buf));
	while((p = strchr(buf, '\n')) != NULL) {
		memmove(p+3, p+1, strlen(p+1)+1);
		memmove(p, " | ", 3);
	}
	captive_get_join(d->captive, jc);
	snprintf(line, sizeof(line), "%s; joins %u open %u login %u timeout "
		"%u held %u probe_answered %u tunnel_skipped %u detect open %u "
		"login %u none %u", buf,
		(unsigned)jc[CAPTIVE_JC_JOINS], (unsigned)jc[CAPTIVE_JC_OPEN],
		(unsigned)jc[CAPTIVE_JC_LOGIN], (unsigned)jc[CAPTIVE_JC_TIMEOUT],
		(unsigned)jc[CAPTIVE_JC_HELD],
		(unsigned)jc[CAPTIVE_JC_PROBE_ANSWERED],
		(unsigned)jc[CAPTIVE_JC_TUNNEL_SKIPPED],
		(unsigned)jc[CAPTIVE_JC_DETECT_OPEN],
		(unsigned)jc[CAPTIVE_JC_DETECT_LOGIN],
		(unsigned)jc[CAPTIVE_JC_DETECT_NONE]);
	log_info("testbound: CHECK_CAPTIVE_WINDOW %s", line);
	if(strncmp(line, want, strlen(want)) != 0)
		fatal_exit("testbound: STEP %d CHECK_CAPTIVE_WINDOW: got '%s', "
			"wanted '%s'", mom->time_step, line, want);
}

/** check the counts of answers served expired, by how long past their
 * expiry: worker 0 (the cache path) plus its mesh (the client timeout
 * path), as the num.expired.over_* statistics add them */
static void
do_check_expired_over(struct replay_runtime* runtime,
	struct replay_moment* mom, int refresh)
{
	struct daemon* d = runtime->daemon;
	const char* what = refresh ? "CHECK_REFRESH_STALE" :
		"CHECK_EXPIRED_OVER";
	struct worker* w;
	long long want[3], got[3];
	int i;
	if(!d || d->num < 1 || !d->workers || !mom->string ||
		sscanf(mom->string, "%lld %lld %lld", &want[0], &want[1],
		&want[2]) != 3)
		fatal_exit("testbound: STEP %d %s: needs three counts",
			mom->time_step, what);
	if(refresh && !d->cache_refresh)
		fatal_exit("testbound: STEP %d %s without cache-refresh",
			mom->time_step, what);
	w = d->workers[0];
	got[0] = w->stats.ans_expired_over_10m +
		(long long)w->env.mesh->ans_expired_over[0];
	got[1] = w->stats.ans_expired_over_1h +
		(long long)w->env.mesh->ans_expired_over[1];
	got[2] = w->stats.ans_expired_over_2h +
		(long long)w->env.mesh->ans_expired_over[2];
	if(refresh) {
		/* as a tick of the refresher hands them over */
		cache_refresh_stale_counts(d->cache_refresh, got);
		for(i=0; i<3; i++)
			got[i] = d->cache_refresh->stale_cur[i];
	}
	log_info("testbound: %s 10m %lld 1h %lld 2h %lld", what, got[0],
		got[1], got[2]);
	if(got[0] != want[0] || got[1] != want[1] || got[2] != want[2])
		fatal_exit("testbound: STEP %d %s: got %lld %lld %lld, "
			"wanted %lld %lld %lld", mom->time_step, what,
			got[0], got[1], got[2], want[0], want[1], want[2]);
}

/** check the number of names the cache refresher tracks */
static void
do_check_refresh_tracked(struct replay_runtime* runtime,
	struct replay_moment* mom)
{
	struct daemon* d = runtime->daemon;
	size_t got;
	long long want;
	if(!d || !d->cache_refresh || !mom->string ||
		sscanf(mom->string, "%lld", &want) != 1)
		fatal_exit("testbound: STEP %d CHECK_REFRESH_TRACKED: needs "
			"cache-refresh and a count", mom->time_step);
	lock_basic_lock(&d->cache_refresh->lock);
	got = d->cache_refresh->count;
	lock_basic_unlock(&d->cache_refresh->lock);
	log_info("testbound: CHECK_REFRESH_TRACKED %d", (int)got);
	if((long long)got != want)
		fatal_exit("testbound: STEP %d CHECK_REFRESH_TRACKED: got %d, "
			"wanted %lld", mom->time_step, (int)got, want);
}

/** the daemon and worker 0 for a cache refresher step */
static struct worker*
cr_step_worker(struct replay_runtime* runtime, struct replay_moment* mom,
	const char* what)
{
	struct daemon* d = runtime->daemon;
	if(!d || !d->cache_refresh || d->num < 1 || !d->workers ||
		!mom->string)
		fatal_exit("testbound: STEP %d %s: needs cache-refresh and "
			"arguments", mom->time_step, what);
	return d->workers[0];
}

/** add or remove a forward zone at run time, as forward_add and
 * forward_remove do, under the forwards write lock */
static void
do_cache_refresh_fwd(struct replay_runtime* runtime,
	struct replay_moment* mom, int add)
{
	const char* what = add ? "CACHE_REFRESH_FORWARD_ADD" :
		"CACHE_REFRESH_FORWARD_REMOVE";
	struct worker* w = cr_step_worker(runtime, mom, what);
	struct iter_forwards* fwd = w->env.fwds;
	char buf[1024], *p, *tok;
	uint8_t* nm;
	size_t nmlen = 0;
	struct delegpt* dp;
	(void)strlcpy(buf, mom->string, sizeof(buf));
	p = buf;
	tok = strsep(&p, " \t");
	if(!tok || !*tok || !(nm = sldns_str2wire_dname(tok, &nmlen)))
		fatal_exit("testbound: STEP %d %s: bad zone", mom->time_step,
			what);
	if(!add) {
		log_info("testbound: forward_remove %s", tok);
		lock_rw_wrlock(&fwd->lock);
		forwards_delete_zone(fwd, LDNS_RR_CLASS_IN, nm, 1);
		lock_rw_unlock(&fwd->lock);
		free(nm);
		return;
	}
	if(!(dp = delegpt_create_mlc(nm)))
		fatal_exit("out of memory");
	while((tok = strsep(&p, " \t")) != NULL) {
		struct sockaddr_storage addr;
		socklen_t addrlen;
		if(!*tok)
			continue;
		if(!extstrtoaddr(tok, &addr, &addrlen, UNBOUND_DNS_PORT))
			fatal_exit("testbound: STEP %d %s: bad address %s",
				mom->time_step, what, tok);
		if(!delegpt_add_addr_mlc(dp, &addr, addrlen, 0, 0, NULL, -1))
			fatal_exit("out of memory");
	}
	dp->has_parent_side_NS = 1;
	log_info("testbound: forward_add %s", mom->string);
	lock_rw_wrlock(&fwd->lock);
	if(!forwards_add_zone(fwd, LDNS_RR_CLASS_IN, dp, 1))
		fatal_exit("out of memory");
	lock_rw_unlock(&fwd->lock);
	free(nm);
}

/** check an upstream group of the cache refresher */
static void
do_check_refresh_group(struct replay_runtime* runtime,
	struct replay_moment* mom)
{
	static const char* states[] = { "closed", "open", "probe", "ramp" };
	struct worker* w = cr_step_worker(runtime, mom, "CHECK_REFRESH_GROUP");
	struct cache_refresh* cr = runtime->daemon->cache_refresh;
	char zone[256], state[32], sent[32], opens[32], late[32];
	int n, gi = -1, i;
	struct query_info qi;
	struct iter_upstream up;
	struct cr_group* g;
	sent[0] = 0;
	late[0] = 0;
	n = sscanf(mom->string, "%255s %31s %31s %31s %31s", zone, state,
		opens, sent, late);
	if(n < 3)
		fatal_exit("testbound: STEP %d CHECK_REFRESH_GROUP: needs a "
			"zone, a state and a count", mom->time_step);
	memset(&qi, 0, sizeof(qi));
	qi.qname = sldns_str2wire_dname(zone, &qi.qname_len);
	if(!qi.qname)
		fatal_exit("testbound: bad zone %s", zone);
	qi.qtype = LDNS_RR_TYPE_A;
	qi.qclass = LDNS_RR_CLASS_IN;
	iter_stub_fwd_upstream_env(&w->env, &qi, 0, NULL, &up);
	free(qi.qname);
	lock_basic_lock(&cr->lock);
	if(up.key == 0)
		gi = CR_GROUP_DEFAULT;
	else {
		for(i=1; i<CR_GROUPS-1; i++)
			if(cr->grp[i].used && cr->grp[i].key == up.key)
				gi = i;
		if(gi < 0 && cr->grp[CR_GROUPS-1].used)
			gi = CR_GROUPS-1;
	}
	if(gi < 0) {
		lock_basic_unlock(&cr->lock);
		fatal_exit("testbound: STEP %d CHECK_REFRESH_GROUP: no group "
			"for %s", mom->time_step, zone);
	}
	g = &cr->grp[gi];
	log_info("testbound: CHECK_REFRESH_GROUP %s group %d state %s opens "
		"%d sent %d ok %d fail %d late %d resumed %d members %d", zone,
		gi, states[g->br->state], (int)g->opens, (int)g->sent,
		(int)g->ok, (int)g->fail, (int)g->late, (int)g->resumed,
		(int)g->members);
	/* "*" matches anything (a generator's first run logs the values) */
	if((strcmp(state, "*") != 0 &&
		strcmp(states[g->br->state], state) != 0) ||
		(strcmp(opens, "*") != 0 && (long long)g->opens != atoll(opens)) ||
		(n >= 4 && strcmp(sent, "-") != 0 && strcmp(sent, "*") != 0 &&
		 (long long)g->sent != atoll(sent)) ||
		(n >= 5 && strcmp(late, "-") != 0 && strcmp(late, "*") != 0 &&
		 (long long)g->late != atoll(late))) {
		lock_basic_unlock(&cr->lock);
		fatal_exit("testbound: STEP %d CHECK_REFRESH_GROUP %s: wanted "
			"%s", mom->time_step, zone, mom->string);
	}
	lock_basic_unlock(&cr->lock);
}

/** check one counter of the cache refresher */
static void
do_check_refresh_stat(struct replay_runtime* runtime,
	struct replay_moment* mom)
{
	struct cache_refresh* cr;
	char name[64], wantstr[32];
	long long got;
	struct cr_stats* st;
	(void)cr_step_worker(runtime, mom, "CHECK_REFRESH_STAT");
	cr = runtime->daemon->cache_refresh;
	if(sscanf(mom->string, "%63s %31s", name, wantstr) != 2)
		fatal_exit("testbound: STEP %d CHECK_REFRESH_STAT: needs a "
			"name and a value", mom->time_step);
	lock_basic_lock(&cr->lock);
	st = &cr->st;
	if(strcmp(name, "backoff") == 0) got = (long long)st->backoff;
	else if(strcmp(name, "backoff_group") == 0)
		got = (long long)st->backoff_group;
	else if(strcmp(name, "late") == 0) got = (long long)st->late;
	else if(strcmp(name, "late_breaker") == 0)
		got = (long long)st->late_breaker;
	else if(strcmp(name, "resumed") == 0) got = (long long)st->resumed;
	else if(strcmp(name, "fail_group") == 0)
		got = (long long)st->fail_group;
	else if(strcmp(name, "done_group") == 0)
		got = (long long)st->done_group;
	else if(strcmp(name, "sent") == 0) got = (long long)st->sent;
	else if(strcmp(name, "ok") == 0) got = (long long)st->ok;
	else if(strcmp(name, "fail") == 0) got = (long long)st->fail;
	else if(strcmp(name, "fail_cname") == 0)
		got = (long long)st->fail_cname;
	else if(strcmp(name, "timeout") == 0) got = (long long)st->timeout;
	else if(strcmp(name, "late_inflight") == 0)
		got = (long long)st->late_inflight;
	else if(strcmp(name, "factor") == 0) got = (long long)cr->factor_eff;
	else if(strcmp(name, "groups") == 0)
		got = (long long)cr->ngroups_used;
	else if(strcmp(name, "dead") == 0) {
		struct cr_entry* e;
		size_t b;
		got = 0;
		for(b=0; b<cr->nbins; b++)
			for(e = cr->bins[b]; e; e = e->hnext)
				got += cr_entry_dead(e);
	}
	else {
		lock_basic_unlock(&cr->lock);
		fatal_exit("testbound: STEP %d CHECK_REFRESH_STAT: unknown "
			"counter %s", mom->time_step, name);
	}
	lock_basic_unlock(&cr->lock);
	log_info("testbound: CHECK_REFRESH_STAT %s %lld", name, got);
	if(strcmp(wantstr, "*") != 0 && got != atoll(wantstr))
		fatal_exit("testbound: STEP %d CHECK_REFRESH_STAT %s: got %lld, "
			"wanted %s", mom->time_step, name, got, wantstr);
}

/** perform exponential backoff on the timeout */
static void
expon_timeout_backoff(struct replay_runtime* runtime)
{
	struct fake_pending* p = runtime->pending_list;
	int rtt, vs;
	uint8_t edns_lame_known;
	int last_rtt, rto;
	if(!p) return; /* no pending packet to backoff */
	if(p->no_backoff) return; /* as serviced_udp_callback */
	if(!infra_host(runtime->infra, &p->addr, p->addrlen, p->zone,
		p->zonelen, runtime->now_secs, &vs, &edns_lame_known, &rtt))
		return;
	last_rtt = rtt;
	rto = infra_rtt_update(runtime->infra, &p->addr, p->addrlen, p->zone,
		p->zonelen, p->qtype, -1, last_rtt, runtime->now_secs);
	log_info("infra_rtt_update returned rto %d", rto);
}

/**
 * Advance to the next moment.
 */
static void
advance_moment(struct replay_runtime* runtime)
{
	if(!runtime->now)
		runtime->now = runtime->scenario->mom_first;
	else 	runtime->now = runtime->now->mom_next;
}

/**
 * Check that no query to the network is pending (that matches the entry
 * of the moment, if it has one). Pending queries that a RANGE answers
 * are answered before the step is done.
 * @param runtime: scenario runtime information.
 * @param mom: the moment.
 */
static void
check_no_out_query(struct replay_runtime* runtime, struct replay_moment* mom)
{
	struct fake_pending* p;
	for(p = runtime->pending_list; p; p = p->next) {
		if(mom->match && !find_match(mom->match, p->pkt, p->pkt_len,
			p->transport))
			continue;
		log_pkt("pending msg", p->pkt, p->pkt_len);
		log_addr(0, "pending to", &p->addr, p->addrlen);
		fatal_exit("testbound: STEP %d CHECK_NO_OUT_QUERY: a query "
			"was sent", mom->time_step);
	}
}

/**
 * Perform actions or checks determined by the moment.
 * Also advances the time by one step.
 * @param runtime: scenario runtime information.
 */
static void
do_moment_and_advance(struct replay_runtime* runtime)
{
	struct replay_moment* mom;
	if(!runtime->now) {
		advance_moment(runtime);
		return;
	}
	log_info("testbound: do STEP %d %s", runtime->now->time_step,
		repevt_string(runtime->now->evt_type));
	switch(runtime->now->evt_type) {
	case repevt_nothing:
		advance_moment(runtime);
		break;
	case repevt_front_query:
		/* advance moment before doing the step, so that the next
		   moment which may check some result of the mom step
		   can catch those results. */
		mom = runtime->now;
		advance_moment(runtime);
		fake_front_query(runtime, mom);
		break;
	case repevt_front_reply:
		if(runtime->answer_list)
			log_err("testbound: There are unmatched answers.");
		fatal_exit("testbound: query answer not matched");
		break;
	case repevt_timeout:
		mom = runtime->now;
		advance_moment(runtime);
		expon_timeout_backoff(runtime);
		fake_pending_callback(runtime, mom, NETEVENT_TIMEOUT);
		break;
	case repevt_back_reply:
		mom = runtime->now;
		advance_moment(runtime);
		fake_pending_callback(runtime, mom, NETEVENT_NOERROR);
		break;
	case repevt_back_query:
		/* Back queries are matched when they are sent out. */
		log_err("No query matching the current moment was sent.");
		fatal_exit("testbound: back query not matched");
		break;
	case repevt_back_noquery:
		check_no_out_query(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_error:
		mom = runtime->now;
		advance_moment(runtime);
		if(runtime->pending_list)
			runtime->pending_list->unsent = 1;
		fake_pending_callback(runtime, mom, NETEVENT_CLOSED);
		break;
	case repevt_time_passes:
		time_passes(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_autotrust_check:
		autotrust_check(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_tempfile_check:
		tempfile_check(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_assign:
		moment_assign(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_traffic:
		advance_moment(runtime);
		break;
	case repevt_cache_refresh_reload:
		do_cache_refresh_reload(runtime);
		advance_moment(runtime);
		break;
	case repevt_check_expired_over:
		do_check_expired_over(runtime, runtime->now, 0);
		advance_moment(runtime);
		break;
	case repevt_check_refresh_stale:
		do_check_expired_over(runtime, runtime->now, 1);
		advance_moment(runtime);
		break;
	case repevt_check_refresh_tracked:
		do_check_refresh_tracked(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_cache_refresh_fwd_add:
		do_cache_refresh_fwd(runtime, runtime->now, 1);
		advance_moment(runtime);
		break;
	case repevt_cache_refresh_fwd_remove:
		do_cache_refresh_fwd(runtime, runtime->now, 0);
		advance_moment(runtime);
		break;
	case repevt_check_refresh_group:
		do_check_refresh_group(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_check_refresh_stat:
		do_check_refresh_stat(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_infra_rtt:
		do_infra_rtt(runtime);
		advance_moment(runtime);
		break;
	case repevt_flush_infra:
		do_flush_infra_all(runtime);
		advance_moment(runtime);
		break;
	case repevt_captive:
		do_captive(runtime, runtime->now, 0);
		advance_moment(runtime);
		break;
	case repevt_captive_state:
		do_captive(runtime, runtime->now, 1);
		advance_moment(runtime);
		break;
	case repevt_check_captive:
		do_check_captive(runtime, runtime->now, 0);
		advance_moment(runtime);
		break;
	case repevt_check_captive_exact:
		do_check_captive(runtime, runtime->now, 1);
		advance_moment(runtime);
		break;
	case repevt_check_captive_join:
		do_check_captive_join(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_join:
		do_join(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_join_verdict:
		do_join_verdict(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_join_page:
		do_join_page(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_join_real:
		do_join_real(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_join_leave:
		do_join_leave(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_join_default:
		(void)strlcpy(fake_store.default_if, runtime->now->string ?
			runtime->now->string : "",
			sizeof(fake_store.default_if));
		advance_moment(runtime);
		break;
	case repevt_join_lease:
		do_join_lease(runtime->now);
		advance_moment(runtime);
		break;
	case repevt_join_timer:
		do_join_timer(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_check_join_timer:
		do_check_join_timer(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_check_join_retries:
		do_check_join_retries(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_check_captive_window:
		do_check_captive_window(runtime, runtime->now);
		advance_moment(runtime);
		break;
	case repevt_flush_message:
		do_flush_message(runtime);
		advance_moment(runtime);
		break;
	case repevt_expire_message:
		do_expire_message(runtime);
		advance_moment(runtime);
		break;
	default:
		fatal_exit("testbound: unknown event type %d",
			runtime->now->evt_type);
	}
}

/** run the scenario in event callbacks */
static void
run_scenario(struct replay_runtime* runtime)
{
	struct entry* entry = NULL;
	struct fake_pending* pending = NULL;
	int max_rounds = 20000;
	int rounds = 0;
	runtime->now = runtime->scenario->mom_first;
	log_info("testbound: entering fake runloop");
	do {
		/* if moment matches pending query do it. */
		/* else if moment matches given answer, do it */
		/* else if precoded_range matches pending, do it */
		/* else do the current moment */
		if(pending_matches_current(runtime, &entry, &pending)) {
			log_info("testbound: do STEP %d CHECK_OUT_QUERY",
				runtime->now->time_step);
			advance_moment(runtime);
			if(entry->copy_id)
				answer_callback_from_entry(runtime, entry,
				pending);
		} else if(runtime->answer_list && runtime->now &&
			runtime->now->evt_type == repevt_front_reply) {
			answer_check_it(runtime);
			advance_moment(runtime);
		} else if(runtime->now && pending_matches_range(runtime,
			&entry, &pending)) {
			if(entry)
				answer_callback_from_entry(runtime, entry, pending);
		} else {
			do_moment_and_advance(runtime);
		}
		log_info("testbound: end of event stage");
		rounds++;
		if(rounds > max_rounds)
			fatal_exit("testbound: too many rounds, it loops.");
	} while(runtime->now);

	if(runtime->pending_list) {
		struct fake_pending* p;
		log_err("testbound: there are still messages pending.");
		for(p = runtime->pending_list; p; p=p->next) {
			log_pkt("pending msg", p->pkt, p->pkt_len);
			log_addr(0, "pending to", &p->addr, p->addrlen);
		}
		fatal_exit("testbound: there are still messages pending.");
	}
	if(runtime->answer_list) {
		fatal_exit("testbound: there are unmatched answers.");
	}
	log_info("testbound: exiting fake runloop.");
	runtime->exit_cleanly = 1;
}

/*********** Dummy routines ***********/

struct listen_dnsport*
listen_create(struct comm_base* base, struct listen_port* ATTR_UNUSED(ports),
	size_t bufsize, int ATTR_UNUSED(tcp_accept_count),
	int ATTR_UNUSED(tcp_idle_timeout),
	int ATTR_UNUSED(harden_large_queries),
	uint32_t ATTR_UNUSED(http_max_streams),
	char* ATTR_UNUSED(http_endpoint),
	int ATTR_UNUSED(http_notls),
	struct tcl_list* ATTR_UNUSED(tcp_conn_limit),
	void* ATTR_UNUSED(dot_sslctx), void* ATTR_UNUSED(doh_sslctx),
	void* ATTR_UNUSED(quic_ssl),
	struct dt_env* ATTR_UNUSED(dtenv),
	struct doq_table* ATTR_UNUSED(table),
	struct ub_randstate* ATTR_UNUSED(rnd),
	struct config_file* ATTR_UNUSED(cfg),
	comm_point_callback_type* cb, void *cb_arg)
{
	struct replay_runtime* runtime = (struct replay_runtime*)base;
	struct listen_dnsport* l= calloc(1, sizeof(struct listen_dnsport));
	if(!l)
		return NULL;
	l->base = base;
	l->udp_buff = sldns_buffer_new(bufsize);
	if(!l->udp_buff) {
		free(l);
		return NULL;
	}
	runtime->callback_query = cb;
	runtime->cb_arg = cb_arg;
	runtime->bufsize = bufsize;
	return l;
}

void
listen_delete(struct listen_dnsport* listen)
{
	if(!listen)
		return;
	sldns_buffer_free(listen->udp_buff);
	free(listen);
}

struct comm_base*
comm_base_create(int ATTR_UNUSED(sigs))
{
	/* we return the runtime structure instead. */
	struct replay_runtime* runtime = (struct replay_runtime*)
		calloc(1, sizeof(struct replay_runtime));
	if(!runtime)
		fatal_exit("out of memory in fake_event.c:comm_base_create");
	runtime->scenario = saved_scenario;
	runtime->vars = macro_store_create();
	if(!runtime->vars) fatal_exit("out of memory");
	return (struct comm_base*)runtime;
}

void
comm_base_delete(struct comm_base* b)
{
	struct replay_runtime* runtime = (struct replay_runtime*)b;
	struct fake_pending* p, *np;
	struct replay_answer* a, *na;
	struct fake_timer* t, *nt;
	if(!runtime)
		return;
	runtime->scenario= NULL;
	p = runtime->pending_list;
	while(p) {
		np = p->next;
		delete_fake_pending(p);
		p = np;
	}
	a = runtime->answer_list;
	while(a) {
		na = a->next;
		delete_replay_answer(a);
		a = na;
	}
	t = runtime->timer_list;
	while(t) {
		nt = t->next;
		free(t);
		t = nt;
	}
	macro_store_delete(runtime->vars);
	/* the clock of the join window must not outlive the runtime */
	if(join_clock_runtime == runtime) {
		captive_set_clock(NULL);
		join_clock_runtime = NULL;
	}
	free(runtime);
}

void
comm_base_timept(struct comm_base* b, time_t** tt, struct timeval** tv)
{
	struct replay_runtime* runtime = (struct replay_runtime*)b;
	*tt = &runtime->now_secs;
	*tv = &runtime->now_tv;
	/* the clock of the join window is the time of the replay */
	join_clock_runtime = runtime;
	captive_set_clock(&fake_join_clock);
}

void
comm_base_dispatch(struct comm_base* b)
{
	struct replay_runtime* runtime = (struct replay_runtime*)b;
	run_scenario(runtime);
	if(runtime->sig_cb)
		(*runtime->sig_cb)(SIGTERM, runtime->sig_cb_arg);
	else	exit(0); /* OK exit when LIBEVENT_SIGNAL_PROBLEM exists */
}

void
comm_base_exit(struct comm_base* b)
{
	struct replay_runtime* runtime = (struct replay_runtime*)b;
	if(!runtime->exit_cleanly) {
		/* some sort of failure */
		fatal_exit("testbound: comm_base_exit was called.");
	}
}

struct comm_signal*
comm_signal_create(struct comm_base* base,
        void (*callback)(int, void*), void* cb_arg)
{
	struct replay_runtime* runtime = (struct replay_runtime*)base;
	runtime->sig_cb = callback;
	runtime->sig_cb_arg = cb_arg;
	return calloc(1, sizeof(struct comm_signal));
}

int
comm_signal_bind(struct comm_signal* ATTR_UNUSED(comsig), int
	ATTR_UNUSED(sig))
{
	return 1;
}

void
comm_signal_delete(struct comm_signal* comsig)
{
	free(comsig);
}

void
comm_point_send_reply(struct comm_reply* repinfo)
{
	struct replay_answer* ans = (struct replay_answer*)calloc(1,
		sizeof(struct replay_answer));
	struct replay_runtime* runtime = (struct replay_runtime*)repinfo->c->ev;
	log_info("testbound: comm_point_send_reply fake");
	/* dump it into the todo list */
	log_assert(ans);
	memcpy(&ans->repinfo, repinfo, sizeof(struct comm_reply));
	ans->next = NULL;
	if(runtime->answer_last)
		runtime->answer_last->next = ans;
	else 	runtime->answer_list = ans;
	runtime->answer_last = ans;

	/* try to parse packet */
	ans->pkt = memdup(sldns_buffer_begin(ans->repinfo.c->buffer),
		sldns_buffer_limit(ans->repinfo.c->buffer));
	ans->pkt_len = sldns_buffer_limit(ans->repinfo.c->buffer);
	if(!ans->pkt) fatal_exit("out of memory");
	log_pkt("reply pkt: ", ans->pkt, ans->pkt_len);
}

void
comm_point_drop_reply(struct comm_reply* repinfo)
{
	log_info("comm_point_drop_reply fake");
	if(repinfo->c) {
		sldns_buffer_free(repinfo->c->buffer);
		free(repinfo->c);
	}
}

struct outside_network*
outside_network_create(struct comm_base* base, size_t bufsize,
	size_t ATTR_UNUSED(num_ports), char** ATTR_UNUSED(ifs),
	int ATTR_UNUSED(num_ifs), int ATTR_UNUSED(do_ip4),
	int ATTR_UNUSED(do_ip6), size_t ATTR_UNUSED(num_tcp),
	int ATTR_UNUSED(dscp),
	struct infra_cache* infra,
	struct ub_randstate* ATTR_UNUSED(rnd),
	int ATTR_UNUSED(use_caps_for_id),
	size_t ATTR_UNUSED(unwanted_threshold),
	int ATTR_UNUSED(outgoing_tcp_mss),
	void (*unwanted_action)(void*), void* ATTR_UNUSED(unwanted_param),
	int ATTR_UNUSED(do_udp), void* ATTR_UNUSED(sslctx),
	int ATTR_UNUSED(delayclose), int ATTR_UNUSED(tls_use_sni),
	struct dt_env* ATTR_UNUSED(dtenv), int ATTR_UNUSED(udp_connect),
	int ATTR_UNUSED(max_reuse_tcp_queries), int ATTR_UNUSED(tcp_reuse_timeout),
	int ATTR_UNUSED(tcp_auth_query_timeout),
	struct shared_ports* ATTR_UNUSED(shared_ports))
{
	struct replay_runtime* runtime = (struct replay_runtime*)base;
	struct outside_network* outnet =  calloc(1,
		sizeof(struct outside_network));
	(void)unwanted_action;
	if(!outnet)
		return NULL;
	runtime->infra = infra;
	outnet->base = base;
	outnet->udp_buff = sldns_buffer_new(bufsize);
	if(!outnet->udp_buff) {
		free(outnet);
		return NULL;
	}
	return outnet;
}

void
outside_network_delete(struct outside_network* outnet)
{
	if(!outnet)
		return;
	sldns_buffer_free(outnet->udp_buff);
	free(outnet);
}

int
outnet_doh_set_user_agent(struct outside_network* ATTR_UNUSED(outnet),
	struct config_file* ATTR_UNUSED(cfg))
{
	/* DNS-over-HTTPS is not replayed */
	return 1;
}

void
outside_network_quit_prepare(struct outside_network* ATTR_UNUSED(outnet))
{
}

struct pending*
pending_udp_query(struct serviced_query* sq, sldns_buffer* packet,
	int timeout, comm_point_callback_type* callback, void* callback_arg)
{
	struct replay_runtime* runtime = (struct replay_runtime*)
		sq->outnet->base;
	struct fake_pending* pend = (struct fake_pending*)calloc(1,
		sizeof(struct fake_pending));
	log_assert(pend);
	pend->buffer = sldns_buffer_new(sldns_buffer_capacity(packet));
	log_assert(pend->buffer);
	sldns_buffer_write(pend->buffer, sldns_buffer_begin(packet),
		sldns_buffer_limit(packet));
	sldns_buffer_flip(pend->buffer);
	memcpy(&pend->addr, &sq->addr, sq->addrlen);
	pend->addrlen = sq->addrlen;
	pend->callback = callback;
	pend->cb_arg = callback_arg;
	pend->timeout = timeout/1000;
	pend->transport = transport_udp;
	pend->pkt = NULL;
	pend->zone = NULL;
	pend->serviced = 0;
	pend->runtime = runtime;
	pend->pkt_len = sldns_buffer_limit(packet);
	pend->pkt = memdup(sldns_buffer_begin(packet), pend->pkt_len);
	if(!pend->pkt) fatal_exit("out of memory");
	log_pkt("pending udp pkt: ", pend->pkt, pend->pkt_len);

	/* see if it matches the current moment */
	if(runtime->now && runtime->now->evt_type == repevt_back_query &&
		(runtime->now->addrlen == 0 || sockaddr_cmp(
			&runtime->now->addr, runtime->now->addrlen,
			&pend->addr, pend->addrlen) == 0) &&
		find_match(runtime->now->match, pend->pkt, pend->pkt_len,
			pend->transport)) {
		log_info("testbound: matched pending to event. "
			"advance time between events.");
		log_info("testbound: do STEP %d %s", runtime->now->time_step,
			repevt_string(runtime->now->evt_type));
		advance_moment(runtime);
		/* still create the pending, because we need it to callback */
	}
	log_info("testbound: created fake pending");
	/* add to list */
	pend->next = runtime->pending_list;
	runtime->pending_list = pend;
	return (struct pending*)pend;
}

struct waiting_tcp*
pending_tcp_query(struct serviced_query* sq, sldns_buffer* packet,
	int timeout, comm_point_callback_type* callback, void* callback_arg)
{
	struct replay_runtime* runtime = (struct replay_runtime*)
		sq->outnet->base;
	struct fake_pending* pend = (struct fake_pending*)calloc(1,
		sizeof(struct fake_pending));
	log_assert(pend);
	pend->buffer = sldns_buffer_new(sldns_buffer_capacity(packet));
	log_assert(pend->buffer);
	sldns_buffer_write(pend->buffer, sldns_buffer_begin(packet),
		sldns_buffer_limit(packet));
	sldns_buffer_flip(pend->buffer);
	memcpy(&pend->addr, &sq->addr, sq->addrlen);
	pend->addrlen = sq->addrlen;
	pend->callback = callback;
	pend->cb_arg = callback_arg;
	pend->timeout = timeout/1000;
	pend->transport = transport_tcp;
	pend->pkt = NULL;
	pend->zone = NULL;
	pend->runtime = runtime;
	pend->serviced = 0;
	pend->pkt_len = sldns_buffer_limit(packet);
	pend->pkt = memdup(sldns_buffer_begin(packet), pend->pkt_len);
	if(!pend->pkt) fatal_exit("out of memory");
	log_pkt("pending tcp pkt: ", pend->pkt, pend->pkt_len);

	/* see if it matches the current moment */
	if(runtime->now && runtime->now->evt_type == repevt_back_query &&
		(runtime->now->addrlen == 0 || sockaddr_cmp(
			&runtime->now->addr, runtime->now->addrlen,
			&pend->addr, pend->addrlen) == 0) &&
		find_match(runtime->now->match, pend->pkt, pend->pkt_len,
			pend->transport)) {
		log_info("testbound: matched pending to event. "
			"advance time between events.");
		log_info("testbound: do STEP %d %s", runtime->now->time_step,
			repevt_string(runtime->now->evt_type));
		advance_moment(runtime);
		/* still create the pending, because we need it to callback */
	}
	log_info("testbound: created fake pending");
	/* add to list */
	pend->next = runtime->pending_list;
	runtime->pending_list = pend;
	return (struct waiting_tcp*)pend;
}

struct serviced_query* outnet_serviced_query(struct outside_network* outnet,
	struct query_info* qinfo, uint16_t flags, int dnssec,
	int ATTR_UNUSED(want_dnssec), int ATTR_UNUSED(nocaps),
	int ATTR_UNUSED(check_ratelimit),
	int tcp_upstream, int ATTR_UNUSED(ssl_upstream),
	char* ATTR_UNUSED(tls_auth_name),
	char* ATTR_UNUSED(https_path), struct sockaddr_storage* addr,
	socklen_t addrlen, uint8_t* zone, size_t zonelen,
	struct module_qstate* qstate, comm_point_callback_type* callback,
	void* callback_arg, sldns_buffer* ATTR_UNUSED(buff),
	struct module_env* env, int* ATTR_UNUSED(was_ratelimited),
	int* ATTR_UNUSED(ratelimit_incremented))
{
	struct replay_runtime* runtime = (struct replay_runtime*)outnet->base;
	struct fake_pending* pend = (struct fake_pending*)calloc(1,
		sizeof(struct fake_pending));
	char z[LDNS_MAX_DOMAINLEN];
	log_assert(pend);
	log_nametypeclass(VERB_OPS, "pending serviced query",
		qinfo->qname, qinfo->qtype, qinfo->qclass);
	dname_str(zone, z);
	verbose(VERB_OPS, "pending serviced query zone %s flags%s%s%s%s",
		z, (flags&BIT_RD)?" RD":"", (flags&BIT_CD)?" CD":"",
		(flags&~(BIT_RD|BIT_CD))?" MORE":"", (dnssec)?" DO":"");

	/* create packet with EDNS */
	pend->buffer = sldns_buffer_new(4096);
	log_assert(pend->buffer);
	sldns_buffer_write_u16(pend->buffer, 0); /* id */
	sldns_buffer_write_u16(pend->buffer, flags);
	sldns_buffer_write_u16(pend->buffer, 1); /* qdcount */
	sldns_buffer_write_u16(pend->buffer, 0); /* ancount */
	sldns_buffer_write_u16(pend->buffer, 0); /* nscount */
	sldns_buffer_write_u16(pend->buffer, 0); /* arcount */
	sldns_buffer_write(pend->buffer, qinfo->qname, qinfo->qname_len);
	sldns_buffer_write_u16(pend->buffer, qinfo->qtype);
	sldns_buffer_write_u16(pend->buffer, qinfo->qclass);
	sldns_buffer_flip(pend->buffer);
	if(1) {
		struct edns_data edns;
		struct edns_string_addr* client_string_addr;
		struct edns_option* backed_up_opt_list =
			qstate->edns_opts_back_out;
		struct edns_option* per_upstream_opt_list = NULL;
		/* If we have an already populated EDNS option list make a copy
		 * since we may now add upstream specific EDNS options. */
		if(qstate->edns_opts_back_out) {
			per_upstream_opt_list = edns_opt_copy_region(
				qstate->edns_opts_back_out, qstate->region);
			if(!per_upstream_opt_list) {
				free(pend);
				fatal_exit("out of memory");
			}
			qstate->edns_opts_back_out = per_upstream_opt_list;
		}
		if(!inplace_cb_query_call(env, qinfo, flags, addr, addrlen,
			zone, zonelen, qstate, qstate->region)) {
			free(pend);
			return NULL;
		}
		/* Restore the option list; we can explicitly use the copied
		 * one from now on. */
		per_upstream_opt_list = qstate->edns_opts_back_out;
		qstate->edns_opts_back_out = backed_up_opt_list;
		if((client_string_addr = edns_string_addr_lookup(
			&env->edns_strings->client_strings,
			addr, addrlen))) {
			edns_opt_list_append(&per_upstream_opt_list,
				env->edns_strings->client_string_opcode,
				client_string_addr->string_len,
				client_string_addr->string, qstate->region);
		}
		/* add edns */
		edns.edns_present = 1;
		edns.ext_rcode = 0;
		edns.edns_version = EDNS_ADVERTISED_VERSION;
		edns.udp_size = EDNS_ADVERTISED_SIZE;
		edns.bits = 0;
		if((dnssec & EDNS_DO))
			edns.bits = EDNS_DO;
		edns.padding_block_size = 0;
		edns.cookie_present = 0;
		edns.cookie_valid = 0;
		edns.opt_list_in = NULL;
		edns.opt_list_out = per_upstream_opt_list;
		edns.opt_list_inplace_cb_out = NULL;
		if(sldns_buffer_capacity(pend->buffer) >=
			sldns_buffer_limit(pend->buffer)
			+calc_edns_field_size(&edns)) {
			attach_edns_record(pend->buffer, &edns);
		} else {
			verbose(VERB_ALGO, "edns field too large to fit");
		}
	}
	memcpy(&pend->addr, addr, addrlen);
	pend->addrlen = addrlen;
	pend->zone = memdup(zone, zonelen);
	pend->zonelen = zonelen;
	pend->qtype = (int)qinfo->qtype;
	log_assert(pend->zone);
	pend->callback = callback;
	pend->cb_arg = callback_arg;
	pend->timeout = UDP_AUTH_QUERY_TIMEOUT/1000;
	pend->transport = tcp_upstream?transport_tcp:transport_udp;
	pend->pkt = NULL;
	pend->runtime = runtime;
	pend->serviced = 1;
	pend->no_backoff = qstate->refresh_no_backoff;
	pend->pkt_len = sldns_buffer_limit(pend->buffer);
	pend->pkt = memdup(sldns_buffer_begin(pend->buffer), pend->pkt_len);
	if(!pend->pkt) fatal_exit("out of memory");
	/*log_pkt("pending serviced query: ", pend->pkt, pend->pkt_len);*/

	/* see if it matches the current moment */
	if(runtime->now && runtime->now->evt_type == repevt_back_query &&
		(runtime->now->addrlen == 0 || sockaddr_cmp(
			&runtime->now->addr, runtime->now->addrlen,
			&pend->addr, pend->addrlen) == 0) &&
		find_match(runtime->now->match, pend->pkt, pend->pkt_len,
			pend->transport)) {
		log_info("testbound: matched pending to event. "
			"advance time between events.");
		log_info("testbound: do STEP %d %s", runtime->now->time_step,
			repevt_string(runtime->now->evt_type));
		advance_moment(runtime);
		/* still create the pending, because we need it to callback */
	}
	log_info("testbound: created fake pending");
	/* add to list */
	pend->next = runtime->pending_list;
	runtime->pending_list = pend;
	return (struct serviced_query*)pend;
}

int outnet_serviced_query_sent(struct serviced_query* sq)
{
	return !((struct fake_pending*)sq)->unsent;
}

void outnet_serviced_query_stop(struct serviced_query* sq, void* cb_arg)
{
	struct fake_pending* pend = (struct fake_pending*)sq;
	struct replay_runtime* runtime = pend->runtime;
	/* delete from the list */
	struct fake_pending* p = runtime->pending_list, *prev=NULL;
	while(p) {
		if(p == pend) {
			log_assert(p->cb_arg == cb_arg);
			(void)cb_arg;
			log_info("serviced pending delete");
			if(prev)
				prev->next = p->next;
			else 	runtime->pending_list = p->next;
			sldns_buffer_free(p->buffer);
			free(p->pkt);
			free(p->zone);
			free(p);
			return;
		}
		prev = p;
		p = p->next;
	}
	log_info("double delete of pending serviced query");
}

int resolve_interface_names(char** ATTR_UNUSED(ifs), int ATTR_UNUSED(num_ifs),
	struct config_strlist* ATTR_UNUSED(list), char*** ATTR_UNUSED(resif),
	int* ATTR_UNUSED(num_resif))
{
	return 1;
}

struct listen_port* listening_ports_open(struct config_file* ATTR_UNUSED(cfg),
	char** ATTR_UNUSED(ifs), int ATTR_UNUSED(num_ifs),
	int* ATTR_UNUSED(reuseport),
	struct rbtree_type* ATTR_UNUSED(allow_proxy_tree))
{
	return calloc(1, sizeof(struct listen_port));
}

void listening_ports_free(struct listen_port* list)
{
	free(list);
}

struct comm_point* comm_point_create_local(struct comm_base* ATTR_UNUSED(base),
        int ATTR_UNUSED(fd), size_t ATTR_UNUSED(bufsize),
        comm_point_callback_type* ATTR_UNUSED(callback),
	void* ATTR_UNUSED(callback_arg))
{
	struct fake_commpoint* fc = (struct fake_commpoint*)calloc(1,
		sizeof(*fc));
	if(!fc) return NULL;
	fc->typecode = FAKE_COMMPOINT_TYPECODE;
	return (struct comm_point*)fc;
}

struct comm_point* comm_point_create_raw(struct comm_base* ATTR_UNUSED(base),
        int ATTR_UNUSED(fd), int ATTR_UNUSED(writing),
        comm_point_callback_type* ATTR_UNUSED(callback),
	void* ATTR_UNUSED(callback_arg))
{
	/* no pipe comm possible */
	struct fake_commpoint* fc = (struct fake_commpoint*)calloc(1,
		sizeof(*fc));
	if(!fc) return NULL;
	fc->typecode = FAKE_COMMPOINT_TYPECODE;
	return (struct comm_point*)fc;
}

int comm_point_start_listening(struct comm_point* ATTR_UNUSED(c),
	int ATTR_UNUSED(newfd), int ATTR_UNUSED(sec))
{
	/* no bg write pipe comm possible */
	return 1;
}

int comm_point_listen_for_rw(struct comm_point* ATTR_UNUSED(c),
	int ATTR_UNUSED(rd), int ATTR_UNUSED(wr))
{
	/* no raw comm possible */
	return 1;
}

void comm_point_stop_listening(struct comm_point* ATTR_UNUSED(c))
{
	/* no bg write pipe comm possible */
}

/* only cmd com _local gets deleted */
void comm_point_delete(struct comm_point* c)
{
	struct fake_commpoint* fc = (struct fake_commpoint*)c;
	if(c == NULL) return;
	log_assert(fc->typecode == FAKE_COMMPOINT_TYPECODE);
	if(fc->type_tcp_out) {
		/* remove tcp pending, so no more callbacks to it */
		if(fc->pkt)
			pending_list_delete_pkt(fc->runtime, fc->pkt, fc->pkt_len);
	}
	if(fc->pkt) {
		free(fc->pkt);
		fc->pkt = NULL;
	}
	free(c);
}

size_t listen_get_mem(struct listen_dnsport* ATTR_UNUSED(listen))
{
	return 0;
}

size_t outnet_get_mem(struct outside_network* ATTR_UNUSED(outnet))
{
	return 0;
}

size_t comm_point_get_mem(struct comm_point* ATTR_UNUSED(c))
{
	return 0;
}

size_t comm_timer_get_mem(struct comm_timer* ATTR_UNUSED(timer))
{
	return 0;
}

size_t serviced_get_mem(struct serviced_query* ATTR_UNUSED(c))
{
	return 0;
}

/* fake for fptr wlist */
int outnet_udp_cb(struct comm_point* ATTR_UNUSED(c),
	void* ATTR_UNUSED(arg), int ATTR_UNUSED(error),
        struct comm_reply *ATTR_UNUSED(reply_info))
{
	log_assert(0);
	return 0;
}

int outnet_tcp_cb(struct comm_point* ATTR_UNUSED(c),
	void* ATTR_UNUSED(arg), int ATTR_UNUSED(error),
        struct comm_reply *ATTR_UNUSED(reply_info))
{
	log_assert(0);
	return 0;
}

void pending_udp_timer_cb(void *ATTR_UNUSED(arg))
{
	log_assert(0);
}

void serviced_timer_cb(void *ATTR_UNUSED(arg))
{
	log_assert(0);
}

void pending_udp_timer_delay_cb(void *ATTR_UNUSED(arg))
{
	log_assert(0);
}

void outnet_tcptimer(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void outnet_network_changed(struct outside_network* ATTR_UNUSED(outnet))
{
}

void outnet_doh_drain_all(struct outside_network* ATTR_UNUSED(outnet))
{
}

int outnet_doh_cb(struct comm_point* ATTR_UNUSED(c),
	void* ATTR_UNUSED(arg), int ATTR_UNUSED(error),
	struct comm_reply* ATTR_UNUSED(rep))
{
	log_assert(0);
	return 0;
}

void doh_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void doh_connect_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void doh_fail_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void doh_start_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void doh_done_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

int doh_h2_key_cmp(const void* ATTR_UNUSED(key1),
	const void* ATTR_UNUSED(key2))
{
	log_assert(0);
	return 0;
}

#ifdef USE_DOH_UPSTREAM_H2
int doh_h2_io_cb(struct comm_point* ATTR_UNUSED(c),
	void* ATTR_UNUSED(arg), int ATTR_UNUSED(error),
	struct comm_reply* ATTR_UNUSED(rep))
{
	log_assert(0);
	return 0;
}

void doh_h2_connect_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void doh_h2_idle_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void doh_h2_read_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void doh_h2_ping_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void doh_h2_write_timer_cb(void* ATTR_UNUSED(arg))
{
	log_assert(0);
}
#endif /* USE_DOH_UPSTREAM_H2 */

void comm_point_udp_callback(int ATTR_UNUSED(fd), short ATTR_UNUSED(event),
	void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void comm_point_udp_ancil_callback(int ATTR_UNUSED(fd),
	short ATTR_UNUSED(event), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void comm_point_tcp_accept_callback(int ATTR_UNUSED(fd),
	short ATTR_UNUSED(event), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void comm_point_tcp_handle_callback(int ATTR_UNUSED(fd),
	short ATTR_UNUSED(event), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void comm_timer_callback(int ATTR_UNUSED(fd),
	short ATTR_UNUSED(event), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void comm_signal_callback(int ATTR_UNUSED(fd),
	short ATTR_UNUSED(event), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void comm_point_http_handle_callback(int ATTR_UNUSED(fd),
	short ATTR_UNUSED(event), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void comm_point_local_handle_callback(int ATTR_UNUSED(fd),
	short ATTR_UNUSED(event), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void comm_point_raw_handle_callback(int ATTR_UNUSED(fd),
	short ATTR_UNUSED(event), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void comm_base_handle_slow_accept(int ATTR_UNUSED(fd),
	short ATTR_UNUSED(event), void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

int serviced_udp_callback(struct comm_point* ATTR_UNUSED(c),
	void* ATTR_UNUSED(arg), int ATTR_UNUSED(error),
        struct comm_reply* ATTR_UNUSED(reply_info))
{
	log_assert(0);
	return 0;
}

int serviced_tcp_callback(struct comm_point* ATTR_UNUSED(c),
	void* ATTR_UNUSED(arg), int ATTR_UNUSED(error),
        struct comm_reply* ATTR_UNUSED(reply_info))
{
	log_assert(0);
	return 0;
}

int pending_cmp(const void* ATTR_UNUSED(a), const void* ATTR_UNUSED(b))
{
	log_assert(0);
	return 0;
}

int serviced_cmp(const void* ATTR_UNUSED(a), const void* ATTR_UNUSED(b))
{
	log_assert(0);
	return 0;
}

int reuse_cmp(const void* ATTR_UNUSED(a), const void* ATTR_UNUSED(b))
{
	log_assert(0);
	return 0;
}

int reuse_id_cmp(const void* ATTR_UNUSED(a), const void* ATTR_UNUSED(b))
{
	log_assert(0);
	return 0;
}

/* timers in testbound for autotrust. statistics tested in tdir. */
struct comm_timer* comm_timer_create(struct comm_base* base,
	void (*cb)(void*), void* cb_arg)
{
	struct replay_runtime* runtime = (struct replay_runtime*)base;
	struct fake_timer* t = (struct fake_timer*)calloc(1, sizeof(*t));
	if(!t)
		fatal_exit("out of memory in fake_event.c:comm_timer_create");
	t->cb = cb;
	t->cb_arg = cb_arg;
	fptr_ok(fptr_whitelist_comm_timer(t->cb)); /* check in advance */
	t->runtime = runtime;
	t->next = runtime->timer_list;
	runtime->timer_list = t;
	return (struct comm_timer*)t;
}

void comm_timer_disable(struct comm_timer* timer)
{
	struct fake_timer* t = (struct fake_timer*)timer;
	log_info("fake timer disabled");
	t->enabled = 0;
}

void comm_timer_set(struct comm_timer* timer, struct timeval* tv)
{
	struct fake_timer* t = (struct fake_timer*)timer;
	t->enabled = 1;
	t->tv = *tv;
	log_info("fake timer set %d.%6.6d",
		(int)t->tv.tv_sec, (int)t->tv.tv_usec);
	timeval_add(&t->tv, &t->runtime->now_tv);
}

int comm_timer_is_set(struct comm_timer* timer)
{
	struct fake_timer* t = (struct fake_timer*)timer;
	return t->enabled;
}

void comm_timer_delete(struct comm_timer* timer)
{
	struct fake_timer* t = (struct fake_timer*)timer;
	struct fake_timer** pp, *p;
	if(!t) return;

	/* remove from linked list */
	pp = &t->runtime->timer_list;
	p = t->runtime->timer_list;
	while(p) {
		if(p == t) {
			/* snip from list */
			*pp = p->next;
			break;
		}
		pp = &p->next;
		p = p->next;
	}

	free(timer);
}

void comm_base_set_slow_accept_handlers(struct comm_base* ATTR_UNUSED(b),
	void (*stop_acc)(void*), void (*start_acc)(void*),
	void* ATTR_UNUSED(arg))
{
	/* ignore this */
	(void)stop_acc;
	(void)start_acc;
}

struct ub_event_base* comm_base_internal(struct comm_base* ATTR_UNUSED(b))
{
	/* no pipe comm possible in testbound */
	return NULL;
}

void daemon_remote_exec(struct worker* ATTR_UNUSED(worker))
{
}

void listen_start_accept(struct listen_dnsport* ATTR_UNUSED(listen))
{
}

void listen_stop_accept(struct listen_dnsport* ATTR_UNUSED(listen))
{
}

void daemon_remote_start_accept(struct daemon_remote* ATTR_UNUSED(rc))
{
}

void daemon_remote_stop_accept(struct daemon_remote* ATTR_UNUSED(rc))
{
}

int create_udp_sock(int ATTR_UNUSED(family), int ATTR_UNUSED(socktype),
	struct sockaddr* ATTR_UNUSED(addr), socklen_t ATTR_UNUSED(addrlen),
	int ATTR_UNUSED(v6only), int* ATTR_UNUSED(inuse),
	int* ATTR_UNUSED(noproto), int ATTR_UNUSED(rcv), int ATTR_UNUSED(snd),
	int ATTR_UNUSED(listen), int* ATTR_UNUSED(reuseport),
	int ATTR_UNUSED(transparent), int ATTR_UNUSED(freebind),
	int ATTR_UNUSED(use_systemd), int ATTR_UNUSED(dscp))
{
	/* if you actually print to this, it'll be stdout during test */
	return 1;
}

struct comm_point* comm_point_create_udp(struct comm_base *ATTR_UNUSED(base),
	int ATTR_UNUSED(fd), sldns_buffer* ATTR_UNUSED(buffer),
	int ATTR_UNUSED(pp2_enabled),
	comm_point_callback_type* ATTR_UNUSED(callback),
	void* ATTR_UNUSED(callback_arg),
	struct unbound_socket* ATTR_UNUSED(socket))
{
	log_assert(0);
	return NULL;
}

struct comm_point* comm_point_create_tcp_out(struct comm_base*
	ATTR_UNUSED(base), size_t ATTR_UNUSED(bufsize),
	comm_point_callback_type* ATTR_UNUSED(callback),
	void* ATTR_UNUSED(callback_arg))
{
	log_assert(0);
	return NULL;
}

struct comm_point* outnet_comm_point_for_udp(struct outside_network* outnet,
	comm_point_callback_type* cb, void* cb_arg,
	struct sockaddr_storage* ATTR_UNUSED(to_addr),
	socklen_t ATTR_UNUSED(to_addrlen))
{
	struct replay_runtime* runtime = (struct replay_runtime*)
		outnet->base;
	struct fake_commpoint* fc = (struct fake_commpoint*)calloc(1,
		sizeof(*fc));
	if(!fc) return NULL;
	fc->typecode = FAKE_COMMPOINT_TYPECODE;
	fc->type_udp_out = 1;
	fc->cb = cb;
	fc->cb_arg = cb_arg;
	fc->runtime = runtime;
	/* used by authzone transfers */
	return (struct comm_point*)fc;
}

struct comm_point* outnet_comm_point_for_tcp(struct outside_network* outnet,
	comm_point_callback_type* cb, void* cb_arg,
	struct sockaddr_storage* to_addr, socklen_t to_addrlen,
	struct sldns_buffer* query, int timeout, int ATTR_UNUSED(ssl),
	char* ATTR_UNUSED(host))
{
	struct replay_runtime* runtime = (struct replay_runtime*)
		outnet->base;
	struct fake_commpoint* fc = (struct fake_commpoint*)calloc(1,
		sizeof(*fc));
	struct fake_pending* pend = (struct fake_pending*)calloc(1,
		sizeof(struct fake_pending));
	if(!fc || !pend) {
		free(fc);
		free(pend);
		return NULL;
	}
	fc->typecode = FAKE_COMMPOINT_TYPECODE;
	fc->type_tcp_out = 1;
	fc->cb = cb;
	fc->cb_arg = cb_arg;
	fc->runtime = runtime;

	/* used by authzone transfers */
	/* create pending item */
	pend->buffer = sldns_buffer_new(sldns_buffer_limit(query)+10);
	if(!pend->buffer) {
		free(fc);
		free(pend);
		return NULL;
	}
	sldns_buffer_copy(pend->buffer, query);
	memcpy(&pend->addr, to_addr, to_addrlen);
	pend->addrlen = to_addrlen;
	pend->zone = NULL;
	pend->zonelen = 0;
	if(LDNS_QDCOUNT(sldns_buffer_begin(query)) > 0) {
		char buf[512];
		char addrbuf[128];
		(void)sldns_wire2str_rrquestion_buf(sldns_buffer_at(query, LDNS_HEADER_SIZE), sldns_buffer_limit(query)-LDNS_HEADER_SIZE, buf, sizeof(buf));
		addr_to_str((struct sockaddr_storage*)to_addr, to_addrlen,
			addrbuf, sizeof(addrbuf));
		if(verbosity >= VERB_ALGO) {
			strip_end_white(buf);
			log_info("tcp to %s: %s", addrbuf, buf);
		}
		log_assert(sldns_buffer_limit(query)-LDNS_HEADER_SIZE >= 2);
		pend->qtype = (int)sldns_buffer_read_u16_at(query,
			LDNS_HEADER_SIZE+
			dname_valid(sldns_buffer_at(query, LDNS_HEADER_SIZE),
				sldns_buffer_limit(query)-LDNS_HEADER_SIZE));
	}
	pend->callback = cb;
	pend->cb_arg = cb_arg;
	pend->timeout = timeout;
	pend->transport = transport_tcp;
	pend->pkt = NULL;
	pend->runtime = runtime;
	pend->serviced = 0;
	pend->pkt_len = sldns_buffer_limit(pend->buffer);
	pend->pkt = memdup(sldns_buffer_begin(pend->buffer), pend->pkt_len);
	if(!pend->pkt) fatal_exit("out of memory");
	fc->pkt_len = pend->pkt_len;
	fc->pkt = memdup(pend->pkt, pend->pkt_len);
	if(!fc->pkt) fatal_exit("out of memory");

	log_info("testbound: created fake pending for tcp_out");

	/* add to list */
	pend->next = runtime->pending_list;
	runtime->pending_list = pend;

	return (struct comm_point*)fc;
}

struct comm_point* outnet_comm_point_for_http(struct outside_network* outnet,
	comm_point_callback_type* cb, void* cb_arg,
	struct sockaddr_storage* to_addr, socklen_t to_addrlen, int timeout,
	int ssl, char* host, char* path, struct config_file* cfg, char* etag)
{
	struct replay_runtime* runtime = (struct replay_runtime*)
		outnet->base;
	struct fake_commpoint* fc = (struct fake_commpoint*)calloc(1,
		sizeof(*fc));
	if(!fc) {
		return NULL;
	}
	fc->typecode = FAKE_COMMPOINT_TYPECODE;
	fc->type_http_out = 1;
	fc->cb = cb;
	fc->cb_arg = cb_arg;
	fc->runtime = runtime;

	(void)to_addr;
	(void)to_addrlen;
	(void)timeout;

	(void)ssl;
	(void)host;
	(void)path;
	(void)cfg;
	(void)etag;

	/* handle http comm point and return contents from test script */
	return (struct comm_point*)fc;
}

int comm_point_send_udp_msg(struct comm_point *c, sldns_buffer* packet,
	struct sockaddr* addr, socklen_t addrlen, int ATTR_UNUSED(is_connected))
{
	struct fake_commpoint* fc = (struct fake_commpoint*)c;
	struct replay_runtime* runtime = fc->runtime;
	struct fake_pending* pend = (struct fake_pending*)calloc(1,
		sizeof(struct fake_pending));
	if(!pend) {
		log_err("malloc failure");
		return 0;
	}
	/* used by authzone transfers */
	/* create pending item */
	pend->buffer = sldns_buffer_new(sldns_buffer_limit(packet) + 10);
	if(!pend->buffer) {
		free(pend);
		return 0;
	}
	sldns_buffer_copy(pend->buffer, packet);
	memcpy(&pend->addr, addr, addrlen);
	pend->addrlen = addrlen;
	pend->zone = NULL;
	pend->zonelen = 0;
	if(LDNS_QDCOUNT(sldns_buffer_begin(packet)) > 0) {
		char buf[512];
		char addrbuf[128];
		(void)sldns_wire2str_rrquestion_buf(sldns_buffer_at(packet, LDNS_HEADER_SIZE), sldns_buffer_limit(packet)-LDNS_HEADER_SIZE, buf, sizeof(buf));
		addr_to_str((struct sockaddr_storage*)addr, addrlen,
			addrbuf, sizeof(addrbuf));
		if(verbosity >= VERB_ALGO) {
			strip_end_white(buf);
			log_info("udp to %s: %s", addrbuf, buf);
		}
		log_assert(sldns_buffer_limit(packet)-LDNS_HEADER_SIZE >= 2);
		pend->qtype = (int)sldns_buffer_read_u16_at(packet,
			LDNS_HEADER_SIZE+
			dname_valid(sldns_buffer_at(packet, LDNS_HEADER_SIZE),
				sldns_buffer_limit(packet)-LDNS_HEADER_SIZE));
	}
	pend->callback = fc->cb;
	pend->cb_arg = fc->cb_arg;
	pend->timeout = UDP_AUTH_QUERY_TIMEOUT/1000;
	pend->transport = transport_udp;
	pend->pkt = NULL;
	pend->runtime = runtime;
	pend->serviced = 0;
	pend->pkt_len = sldns_buffer_limit(pend->buffer);
	pend->pkt = memdup(sldns_buffer_begin(pend->buffer), pend->pkt_len);
	if(!pend->pkt) fatal_exit("out of memory");
	fc->pkt_len = pend->pkt_len;
	fc->pkt = memdup(pend->pkt, pend->pkt_len);
	if(!fc->pkt) fatal_exit("out of memory");

	log_info("testbound: created fake pending for send_udp_msg");

	/* add to list */
	pend->next = runtime->pending_list;
	runtime->pending_list = pend;

	return 1;
}

int outnet_get_tcp_fd(struct sockaddr_storage* ATTR_UNUSED(addr),
	socklen_t ATTR_UNUSED(addrlen), int ATTR_UNUSED(tcp_mss),
	int ATTR_UNUSED(dscp), int ATTR_UNUSED(nodelay))
{
	log_assert(0);
	return -1;
}

int outnet_tcp_connect(int ATTR_UNUSED(s), struct sockaddr_storage* ATTR_UNUSED(addr),
	socklen_t ATTR_UNUSED(addrlen))
{
	log_assert(0);
	return 0;
}

struct shared_ports* shared_ports_create(char** ATTR_UNUSED(ifs),
	int ATTR_UNUSED(num_ifs), int ATTR_UNUSED(do_ip4),
        int ATTR_UNUSED(do_ip6), int* ATTR_UNUSED(availports),
	int ATTR_UNUSED(numavailports))
{
	return calloc(1, sizeof(struct shared_ports));
}

void shared_ports_delete(struct shared_ports* shp)
{
	if(!shp) return;
	free(shp);
}

int tcp_req_info_add_meshstate(struct tcp_req_info* ATTR_UNUSED(req),
        struct mesh_area* ATTR_UNUSED(mesh), struct mesh_state* ATTR_UNUSED(m))
{
	log_assert(0);
	return 0;
}

void
tcp_req_info_remove_mesh_state(struct tcp_req_info* ATTR_UNUSED(req),
	struct mesh_state* ATTR_UNUSED(m))
{
	log_assert(0);
}

size_t
tcp_req_info_get_stream_buffer_size(void)
{
	return 0;
}

size_t
http2_get_query_buffer_size(void)
{
	return 0;
}

size_t
http2_get_response_buffer_size(void)
{
	return 0;
}

void http2_stream_add_meshstate(struct http2_stream* ATTR_UNUSED(h2_stream),
	struct mesh_area* ATTR_UNUSED(mesh), struct mesh_state* ATTR_UNUSED(m))
{
}

void http2_stream_remove_mesh_state(struct http2_stream* ATTR_UNUSED(h2_stream))
{
}

void doq_stream_add_meshstate(struct doq_stream* ATTR_UNUSED(stream),
	struct mesh_area* ATTR_UNUSED(mesh), struct mesh_state* ATTR_UNUSED(m))
{
}

void doq_stream_remove_mesh_state(struct doq_stream* ATTR_UNUSED(stream))
{
}

void doq_find_stream_remove_mesh_state(struct comm_reply* ATTR_UNUSED(repinfo))
{
}

void fast_reload_service_cb(int ATTR_UNUSED(fd), short ATTR_UNUSED(event),
	void* ATTR_UNUSED(arg))
{
	log_assert(0);
}

void fast_reload_thread_stop(
	struct fast_reload_thread* ATTR_UNUSED(fast_reload_thread))
{
	/* nothing */
}

int fast_reload_client_callback(struct comm_point* ATTR_UNUSED(c),
	void* ATTR_UNUSED(arg), int ATTR_UNUSED(error),
        struct comm_reply* ATTR_UNUSED(repinfo))
{
	log_assert(0);
	return 0;
}

struct rbtree_type* allow_proxy_tree_create(void)
{
	return calloc(1, sizeof(struct rbtree_type));
}

void allow_proxy_tree_delete(struct rbtree_type* allow_proxy_tree)
{
	if(!allow_proxy_tree)
		return;
	free(allow_proxy_tree);
}

/** Apply config to the allow proxy tree. */
int allow_proxy_tree_apply_cfg(
	struct rbtree_type* ATTR_UNUSED(allow_proxy_tree),
	struct config_file* ATTR_UNUSED(cfg))
{
	/* nothing */
	return 1;
}

/*********** End of Dummy routines ***********/
