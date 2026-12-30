/*
 * daemon/worker.h - worker that handles a pending list of requests.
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
 * This file describes the worker structure that holds a list of 
 * pending requests and handles them.
 */

#ifndef DAEMON_WORKER_H
#define DAEMON_WORKER_H

#include "libunbound/worker.h"
#include "util/netevent.h"
#include "services/captive.h"
#include "services/captive_trigger.h"
#include "util/locks.h"
#include "util/alloc.h"
#include "util/data/msgreply.h"
#include "util/data/msgparse.h"
#include "daemon/stats.h"
#include "util/module.h"
#include "dnstap/dnstap.h"
struct listen_dnsport;
struct outside_network;
struct config_file;
struct daemon;
struct listen_port;
struct ub_randstate;
struct regional;
struct tube;
struct daemon_remote;
struct query_info;

/** worker commands */
enum worker_commands {
	/** make the worker quit */
	worker_cmd_quit,
	/** obtain statistics */
	worker_cmd_stats,
	/** obtain statistics without statsclear */
	worker_cmd_stats_noreset,
	/** execute remote control command */
	worker_cmd_remote,
	/** for fast-reload, perform stop */
	worker_cmd_reload_stop,
	/** for fast-reload, start again */
	worker_cmd_reload_start,
	/** for fast-reload, poll to make sure worker has released data */
	worker_cmd_reload_poll
};

/**
 * Structure holding working information for unbound.
 * Holds globally visible information.
 */
struct worker {
	/** the thread number (in daemon array). First in struct for debug. */
	int thread_num;
	/** global shared daemon structure */
	struct daemon* daemon;
	/** thread id */
	ub_thread_type thr_id;
#ifdef HAVE_GETTID
	/** thread tid, the LWP id. */
	pid_t thread_tid;
#endif
	/** pipe, for commands for this worker */
	struct tube* cmd;
	/** the event base this worker works with */
	struct comm_base* base;
	/** the frontside listening interface where request events come in */
	struct listen_dnsport* front;
	/** the backside outside network interface to the auth servers */
	struct outside_network* back;
	/** the signal handler */
	struct comm_signal* comsig;
	/** commpoint to listen to commands. */
	struct comm_point* cmd_com;
	/** timer for statistics */
	struct comm_timer* stat_timer;
	/** timer of the cache refresher, worker 0 only, or NULL */
	struct comm_timer* refresh_timer;
	/** the join window is built into this daemon's queries
	 * (captive-join is not no): the gate of worker_handle_request is
	 * tested. A copy of the option for the query path, one branch */
	int join_gate;
	/** the number of the network (captive_net_gen) that this worker's
	 * outside network last closed its idle connections for */
	unsigned int join_net_gen;
	/** the join trigger (captive-join), worker 0 only, or NULL: with
	 * captive-join: no it is NULL, and so are the three below */
	struct captive_trigger* captive_trigger;
	/** the routing socket of the trigger (route mode), or NULL */
	struct comm_point* captive_route;
	/** its descriptor, closed by the worker (a raw comm point does not) */
	int captive_route_fd;
	/** the timer of the trigger (the retries of a store read, the poll),
	 * or NULL */
	struct comm_timer* captive_timer;
	/** the timer of the join window's hold time (worker 0, with the
	 * trigger), or NULL */
	struct comm_timer* captive_join_timer;
	/** the retry of the join probe (worker 0): the number of the window
	 * that it is for, or 0 for none, and when it is due (the monotonic
	 * clock of the join window, ms). The hold timer also wakes for it */
	unsigned int join_retry_seq;
	/** when the retry is due */
	long long join_retry_ms;
	/** TESTS ONLY (testbound, JOIN_TIMER off): the hold timer is stalled,
	 * as when this thread is late: it is not set, so that nothing ends
	 * the window but a command or the deadline of the gate */
	int join_timer_stalled;
	/** TESTS ONLY (testbound, CHECK_JOIN_RETRIES): how many times a
	 * retry of the join probe was set since the start */
	unsigned int join_retries_set;
	/** the login page detector (captive-detect), worker 0 with the
	 * trigger, or NULL: with captive-detect: no */
	struct captive_detect* captive_detect;
	/** captive-detect is yes, as it was at the start: a login page enters
	 * cafe mode. All below is only used with it. The hold timer also wakes
	 * for the two times; the clock is the one of the join window, in ms,
	 * and 0 is none */
	int detect_enter;
	/** the usable servers and the interface of the last join, to enter
	 * cafe mode with */
	struct captive_args detect_args;
	/** the lease of that join, to see after a leave whether the interface
	 * still has it: the trigger forgets its own then */
	struct captive_lease detect_join;
	/** after a login verdict the interface left its network, as the trigger
	 * sees it: from then on the page is asked again at detect_ask_ms only
	 * if the lease is still detect_join */
	int detect_left;
	/** the number of its window */
	unsigned int detect_seq;
	/** while no ask of this join had a usable answer: how many more there
	 * can be */
	int detect_tries;
	/** a login verdict was given for this join, and the page is asked
	 * again: until when */
	long long detect_limit_ms;
	/** when it is asked next, 0 also while it is asked */
	long long detect_ask_ms;
	/** the verdict before (enum captive_page_verdict), 0 for none yet */
	int detect_last;
	/** when the lease ends of cafe mode that a login verdict entered; set
	 * until that is left and cleaned up, or a command took it over */
	long long detect_lease_ms;
	/** when that was entered */
	long long detect_since_ms;
	/** what the system reader of the trigger needs, or NULL */
	void* captive_sys;
	/** ratelimit for errors, time value */
	time_t err_limit_time;
	/** ratelimit for errors, packet count */
	unsigned int err_limit_count;

	/** random() table for this worker. */
	struct ub_randstate* rndstate;
	/** do we need to restart or quit (on signal) */
	int need_to_exit;
	/** allocation cache for this thread */
	struct alloc_cache *alloc;
	/** per thread statistics */
	struct ub_server_stats stats;
	/** thread scratch regional */
	struct regional* scratchpad;

	/** module environment passed to modules, changed for this thread */
	struct module_env env;

#ifdef USE_DNSTAP
	/** dnstap environment, changed for this thread */
	struct dt_env dtenv;
#endif
	/** reuse existing cache on reload if other conditions allow it. */
	int reuse_cache;
};

/**
 * Create the worker structure. Bare bones version, zeroed struct,
 * with backpointers only. Use worker_init on it later.
 * @param daemon: the daemon that this worker thread is part of.
 * @param id: the thread number from 0.. numthreads-1.
 * @return: the new worker or NULL on alloc failure.
 */
struct worker* worker_create(struct daemon* daemon, int id);

/**
 * Initialize worker.
 * Allocates event base, listens to ports
 * @param worker: worker to initialize, created with worker_create.
 * @param cfg: configuration settings.
 * @param ports: list of shared query ports.
 * @param do_sigs: if true, worker installs signal handlers.
 * @return: false on error.
 */
int worker_init(struct worker* worker, struct config_file *cfg, 
	struct listen_port* ports, int do_sigs);

/**
 * Make worker work.
 */
void worker_work(struct worker* worker);

/**
 * Delete worker.
 */
void worker_delete(struct worker* worker);

/**
 * Send a command to a worker. Uses blocking writes.
 * @param worker: worker to send command to.
 * @param cmd: command to send.
 */
void worker_send_cmd(struct worker* worker, enum worker_commands cmd);

/**
 * Init worker stats - includes server_stats_init, outside network and mesh.
 * @param worker: the worker to init
 */
void worker_stats_clear(struct worker* worker);

/**
 * A client query on worker 0 pushed a cache refresh entry: bring the
 * refresher's timer forward when it sleeps longer than a second.
 * @param worker: worker 0.
 */
void worker_cache_refresh_kick(struct worker* worker);

/**
 * Set the bogus rrsets and messages and the bad keys in the caches
 * expired (unbound-control flush_bogus).
 * @param worker: the worker.
 * @param remcachedb: also remove the messages from cachedb.
 * @param num_rrsets: if not NULL, the number of rrsets is returned.
 * @param num_msgs: if not NULL, the number of messages is returned.
 * @param num_keys: if not NULL, the number of key entries is returned.
 */
void worker_flush_bogus(struct worker* worker, int remcachedb,
	size_t* num_rrsets, size_t* num_msgs, size_t* num_keys);

struct captive_args;
struct captive_trigger;
/**
 * Cafe mode (unbound-control captive SECS ADDR): enter it, renew its lease
 * or replace its addresses. The cache refresher is held to the end of the
 * lease. Entering drops this thread's request list: the lookups on their
 * way to the upstream servers (other threads end theirs at their next
 * send). Refused, with nothing changed, when the module stack has a
 * module cafe mode does not support (captive_unsupported_module), or an
 * address the iterator would not send to: on its do-not-query list, or of
 * an address family that is off (do-ip6: no, do-ip4: no without NAT64).
 * @param worker: the worker of the control connection.
 * @param a: the parsed arguments.
 * @param err: the error text when refused.
 * @param errlen: size of err.
 * @return 0 if refused.
 */
int worker_captive_set(struct worker* worker, struct captive_args* a,
	char* err, size_t errlen);

/**
 * Leave cafe mode (unbound-control captive off): end the state (and with
 * it an open join window and the retry of its join probe), drop this
 * thread's request list (the lookups that wait on the captive resolver),
 * end the hold of the cache refresher, and clear the infra cache, as
 * flush_infra all does, so that the upstream servers that did not answer
 * while the network was closed are asked at once. All bogus entries and
 * bad keys are set expired, as flush_bogus does, also those a validation
 * left whose DNSKEY or DS fetch was held.
 * @param worker: the worker of the control connection.
 * @return 0 if cafe mode was not in effect: then nothing is dropped or
 *	cleared, and a lease that ran out is only marked off.
 */
int worker_captive_off(struct worker* worker);

/**
 * The join trigger by hand (unbound-control captive join IFACE ADDR ...):
 * an edge, as an automatic one. Logging only: nothing else changes.
 * Refused when captive-join is no.
 * @param worker: the worker of the control connection (worker 0).
 * @param a: the parsed arguments (captive_cmd_join).
 * @param err: the error text when refused.
 * @param errlen: size of err.
 * @return 0 if refused.
 */
int worker_captive_join(struct worker* worker, struct captive_args* a,
	char* err, size_t errlen);

/**
 * The join trigger as one line, without a newline (captive_trigger_status).
 * "captive-join: no" when this worker has none.
 * @param worker: the worker.
 * @param buf: the buffer.
 * @param len: its size.
 */
void worker_captive_trigger_status(struct worker* worker, char* buf,
	size_t len);

/**
 * The words of the join window for unbound-control captive, lines separated
 * by newlines, no newline at the end (captive_join_status). Empty when this
 * worker has no trigger (captive-join: no).
 * @param worker: the worker.
 * @param buf: the buffer.
 * @param len: its size.
 */
void worker_captive_join_status(struct worker* worker, char* buf, size_t len);

/**
 * A verdict of the join window by hand: for the replay tests (JOIN_VERDICT).
 * In the daemon the join probe and the detector of the test page give them.
 * @param worker: the worker (worker 0).
 * @param word: doh (the join probe was answered), open (the network is
 *	open), login (a login page: cafe mode), none (no verdict, nothing
 *	changes) or timeout (the hold time is over).
 * @param err: the error text if refused.
 * @param errlen: size of err.
 * @return 0 if refused or no window ended.
 */
int worker_captive_join_verdict(struct worker* worker, const char* word,
	char* err, size_t errlen);

/**
 * TESTS ONLY (testbound, JOIN_PAGE): the request for the test page that is
 * under way ends with this verdict.
 * @param worker: the worker (worker 0).
 * @param word: open, login or none (which asks once more, as the daemon
 *	does, if there is time).
 * @return 0 if no request is under way, or the word is none of these.
 */
int worker_captive_join_test_page(struct worker* worker, const char* word);

/**
 * TESTS ONLY (testbound, JOIN_REAL): switch the join window between a real
 * and a shadow one at run time. Nothing in the daemon calls it, and
 * captive-join: yes cannot be set in unbound.conf (the parser refuses it,
 * CFG_CAPTIVE_JOIN_YES is internal): the step that makes the window real
 * only has to let the parser take yes.
 * @param worker: the worker.
 * @param real: 1 for a real window, 0 for a shadow one.
 */
void worker_captive_join_test_real(struct worker* worker, int real);

/**
 * TESTS ONLY (testbound, JOIN_LEAVE): the lease of an interface is gone, as
 * the join trigger reports it, or a tunnel took the default route.
 * @param worker: the worker.
 * @param ifname: the interface, or NULL for a tunnel.
 */
void worker_captive_join_test_leave(struct worker* worker,
	const char* ifname);

/**
 * TESTS ONLY (testbound, JOIN_TIMER): stall the hold timer of the join
 * window (off), as when worker 0 is late, or let it run again (on).
 * @param worker: the worker.
 * @param on: 0 to stall it (the timer is disabled and not set again), 1 to
 *	let it run (it is set at the next event of the window).
 */
void worker_captive_join_test_timer(struct worker* worker, int on);

/**
 * TESTS ONLY (testbound, CHECK_JOIN_TIMER): whether the hold timer of the
 * join window is set. The retry of the join probe is due on the same timer.
 * @param worker: the worker.
 * @return 1 if the timer is set, 0 if it is not, or if there is none.
 */
int worker_captive_join_test_timer_set(struct worker* worker);

/**
 * TESTS ONLY (testbound, CHECK_JOIN_RETRIES): how many times a retry of the
 * join probe was set since the start: once for each probe that failed while
 * its window was open and had the time for a retry.
 * @param worker: the worker.
 * @return the count.
 */
unsigned int worker_captive_join_test_retries(struct worker* worker);

#endif /* DAEMON_WORKER_H */
