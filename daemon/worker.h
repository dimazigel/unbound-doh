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
 * Leave cafe mode (unbound-control captive off): drop this thread's
 * request list (the lookups that wait on the captive resolver), end the
 * state and the hold of the cache refresher, and clear the infra cache, as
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

#endif /* DAEMON_WORKER_H */
