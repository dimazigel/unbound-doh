/*
 * services/captive.h - cafe mode: resolve through the resolver of a
 * network with a login page, without storing what it says.
 *
 * Copyright (c) 2026, NLnet Labs. All rights reserved.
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
 * Cafe mode (unbound-control captive). On a network that shows a login
 * page before it lets traffic out, the upstream servers cannot be reached
 * until the user signs in. Cafe mode keeps serving the cache and sends a
 * client's question that has no cached answer to the resolver of that
 * network, in plain DNS, so that the login page can load.
 *
 * The rules, carried out by the worker, the iterator, the validator, the
 * scrubber and the cache refresher:
 *  1. a cached answer wins, an expired one is served at once;
 *  2. a cached NXDOMAIN or failure is no answer for a client's question
 *     about a name of the default upstream (a cached NODATA is);
 *  3. such a question without a cached answer goes to the captive
 *     resolver: nothing is stored, nothing is validated, TTLs are capped,
 *     private addresses stay, and nobody else is asked. A client's
 *     question that joined a lookup that something else started (a
 *     prefetch, a callback, a subquery) makes that lookup one too;
 *  4. every other lookup without a cached answer is held: SERVFAIL,
 *     nothing sent. A validator's DNSKEY or DS fetch is held too: a
 *     cached answer that must be validated again while its key is not
 *     cached is SERVFAIL, and the validator keeps a bad key and that
 *     failed answer for val-bogus-ttl. Leaving sets them expired;
 *  5. the cache refresher is held until the end of the lease, and no
 *     zone transfer or SOA probe is started (authzone.c): the attempt
 *     fails and the zone's retry timer tries again;
 *  6. a lookup sends a query only while it fits the state: one sent to
 *     the captive resolver needs the state on with the generation it was
 *     sent under, any other one needs the state off. One that does not
 *     fit any more (the state was entered or left on another thread, its
 *     lease ran out, its addresses were replaced) starts over with its
 *     question, as a new lookup would, and goes where the state now says;
 *     each start over counts as a query restart, and at the limit it is
 *     SERVFAIL, not stored. Only a change of the state since the iterator
 *     decided (captive_epoch) starts it over: one that the state on sent
 *     the normal way (an auth zone answered the name at the decision, as
 *     the root mirror does for a stub zone's name) and that would send is
 *     SERVFAIL as held, not stored. A captive lookup that would send
 *     anywhere but the captive resolver is SERVFAIL;
 *  7. a client's question (mesh_new_client) and a lookup of Unbound's
 *     own (mesh_new_callback) do not join a lookup that the iterator
 *     decided under another state (captive_epoch): that lookup is left as
 *     it is and goes on for those already waiting on it, and the question
 *     gets a new lookup, made unique, under the state in effect when it
 *     arrives;
 *  8. a client's question at the captive resolver that ran out of
 *     addresses after queries were sent of which none left the host (each
 *     send failed at once, as with no route just after joining the
 *     network) gets no reply, not a SERVFAIL that the client would keep:
 *     it asks again. One whose queries left and were not answered is
 *     SERVFAIL, and so is one that sent nothing (every address in backoff
 *     in the infra cache). No reply also skips the mesh's serve-expired
 *     fallback for that question.
 *  9. scoping: when the command names an interface (captive SECS if=NAME
 *     ADDR ...) and captive-scope is yes, every socket that Unbound opens
 *     to a destination that is not loopback while the state is in effect
 *     (UDP, TCP, DNS-over-HTTPS and the HTTP and zone-transfer clients) is
 *     bound to that interface (IP_BOUND_IF and IPV6_BOUND_IF on macOS,
 *     SO_BINDTODEVICE on Linux; other systems refuse if=) before it connects
 *     or sends, so that a query leaves through the network's own
 *     interface even when that interface has no default route (macOS
 *     keeps a login network at rank Never until the user signs in, and
 *     sends nothing unscoped there). A scoped UDP socket is opened for its query, never taken
 *     from or returned to the pool of shared sockets, and a connection
 *     opened before the state, or scoped, is not reused for the other kind
 *     of send. FAIL CLOSED: a socket that cannot be scoped is a failed
 *     send (rule 8 applies), never sent unscoped. Without an interface,
 *     or with captive-scope: no, nothing changes: sends are as before.
 * The join trigger (captive-join, services/captive_trigger.h) is not a rule
 * of this list yet: in this step it only reads and logs. It runs in worker 0
 * (the routing socket and its timer in the event loop; the store read is
 * synchronous), sees a join edge (a new lease on a physical interface) and
 * writes one log line with the verdict the join window would take; it does
 * not enter the state, hold a query or open anything, and the counters
 * under num.captive.join.* say what it saw. NAMED, NOT BUILT: the Linux
 * rtnetlink trigger, the DHCP client hook (the command "captive join" is
 * its stand-in), the join window, the worker gate, the join probe and the
 * detector. Where this step and the rules above would meet, the rules win.
 * An auth zone for upstream (also a root mirror) counts only where it has
 * an authoritative answer, found as in the normal state (with a forward
 * zone, the auth zone of its name); otherwise it is passed over. The
 * modules dns64, subnetcache, cachedb, ipsecmod and ipset are not
 * supported: the command is refused.
 *
 * The state is on for a lease of at most CAPTIVE_MAX_SECS seconds. It is
 * renewed with the same command; when nobody renews it, it ends by itself,
 * and so does the hold of the refresher. A reload or a restart ends it.
 * There is one state for all threads, under one leaf lock.
 *
 * Named, not engineered around: the interface is looked up once, when the
 * command is given (an interface that goes away and comes back with
 * another number is not followed: sends fail, the next renewal resolves
 * it again); the state is read when the socket is opened, so a send
 * that was decided just before the state changed goes the way the state
 * then says; a DNS-over-HTTPS/2 connection that is opened scoped because
 * the state changed between the decision and the connect is not marked
 * scoped, so a later unscoped query may attach to it (a window of
 * microseconds at a change of state); a scoped send walks around a split routing setup on purpose
 * (the user chose the interface); on Linux the option is set after the
 * socket is bound to its local address, and whether an unprivileged
 * process may do that depends on the kernel (not verified); a lease that
 * runs out is not a leave
 * (nothing is dropped, the infra cache and the bogus entries are not
 * cleared); a step of the clock
 * backwards lengthens the lease and the hold; a lookup of Unbound's own
 * (mesh_new_callback) can join a client's lookup at the captive resolver; a
 * CNAME from the captive resolver into a for-upstream auth zone is answered
 * by that zone where it has an authoritative answer, and a zone that
 * changes between that check and its use ends the lookup in SERVFAIL; a
 * query already handed to the network layer may be repeated once to its
 * old address; a zone transfer already connected when the state began
 * goes on, and its ZONEMD check, whose DS or DNSKEY lookup is held, can
 * fail it until the zone's retry timer; the state is checked at send, not
 * at reply: a reply to a query sent to the upstream servers before the
 * state began, that arrives on another thread after it began, is handled
 * and stored as in the normal state; likewise a late reply of the old
 * servers answers the clients that waited on that lookup before the state
 * changed, never a client that asked after it (rule 7); until the old
 * lookup starts over or ends it is still the one found, so each repeat of
 * the question gets a new lookup of its own, not one shared with the
 * repeats before it; a lookup that starts over leaves its queries under
 * way, their replies are not taken, and if the state keeps changing it
 * ends in SERVFAIL at the limit of query restarts (not stored); for the
 * cache refresher a lookup that starts over is a first hop again, but a
 * reply or an answer of the zone's servers before it stays noted; a
 * lookup that a client joined and that is also a subquery of another
 * lookup gives that one the captive resolver's answer, which starts over
 * at its own next send (rule 6); no reply when nothing
 * left the host (rule 8) repeats as long as there is no route: a client
 * then times out instead of getting a quick SERVFAIL, and a lookup whose
 * sends fail at once for another reason (a refused address) gets no reply
 * too; the cache refresher and a prefetch can still find a lookup decided
 * under another state (the refresher does not join one at the captive
 * resolver, a prefetch is left out), and so can a subquery of the
 * iterator or the validator (mesh_add_sub, mesh_attach_sub), which waits
 * on that lookup until it starts over at its next send (rule 6) or ends.
 */

#ifndef SERVICES_CAPTIVE_H
#define SERVICES_CAPTIVE_H
#include "util/locks.h"
struct regional;
struct delegpt;
struct module_env;
struct module_stack;
struct query_info;

/** the most captive resolver addresses */
#define CAPTIVE_MAX_ADDRS 4
/** the longest lease of one command, in seconds */
#define CAPTIVE_MAX_SECS 600
/** the TTL cap of an answer from the captive resolver, in seconds */
#define CAPTIVE_TTL_CAP 10
/** the most characters of an interface name, with the end */
#define CAPTIVE_IFNAME_MAX 32

/** the counters of the join trigger (services/captive_trigger.h), kept in
 * the shared state so that every thread's statistics can read them */
enum captive_join_count {
	/** join edges seen (one per new lease, whatever the verdict) */
	CAPTIVE_JC_EDGES = 0,
	/** edges whose join window would not open: a tunnel holds the default
	 * route, or the lease is on another interface than the default route */
	CAPTIVE_JC_TUNNEL_SKIPPED,
	/** store reads that failed, and routing messages the kernel dropped */
	CAPTIVE_JC_READ_ERRORS,
	/** store reads repeated because the lease, or the default route that
	 * goes with it, was not there yet */
	CAPTIVE_JC_RETRIES,
	/** routing sockets the trigger opened since the daemon started */
	CAPTIVE_JC_ROUTE_SOCKETS,
	/** timers the trigger created since the daemon started */
	CAPTIVE_JC_TIMERS,
	/** store reads that took CAPTIVE_JOIN_SLOW_MS or longer (the event
	 * loop waited for them) */
	CAPTIVE_JC_SLOW_READS,
	/** the number of counters */
	CAPTIVE_JC_NUM
};

/**
 * The cafe mode state, one for the daemon.
 */
struct captive {
	/** lock on the fields below; a leaf lock: no other lock is taken
	 * while it is held */
	lock_basic_type lock;
	/** entered and not left. In effect while now < until */
	int on;
	/** the end of the lease */
	time_t until;
	/** generation: changes when it is entered and when the addresses
	 * are replaced. A lookup sent to the captive resolver carries it */
	unsigned int gen;
	/** number of addresses */
	int num;
	/** the captive resolver addresses */
	struct sockaddr_storage addr[CAPTIVE_MAX_ADDRS];
	/** their lengths */
	socklen_t addrlen[CAPTIVE_MAX_ADDRS];
	/** lookups sent to the captive resolver since it was entered */
	size_t asked;
	/** lookups held (SERVFAIL, nothing sent) since it was entered */
	size_t held;
	/** the interface that sockets are bound to, its number (0: none,
	 * sends are not scoped), and its name for the status line */
	unsigned int ifindex;
	/** the name of the interface */
	char ifname[CAPTIVE_IFNAME_MAX];
	/** captive-scope: yes. Set at start and at every reload, read under
	 * the lock; no effect without an interface */
	int scope;
	/** lock-free hint for captive_scope_for: set, under the lock, when
	 * on, an interface is set and scope is yes; cleared when any of them
	 * is cleared. May be stale-set after a lease ran out (the locked
	 * check then decides), never stale-clear. Read without the lock */
	volatile int scope_hint;
	/** sockets bound to the interface since the daemon started */
	size_t scoped_sends;
	/** sockets that could not be bound, since the daemon started */
	size_t scoped_errors;
	/** the join trigger's counters (enum captive_join_count), since the
	 * daemon started */
	size_t join_count[CAPTIVE_JC_NUM];
};

/** the arguments of the captive command */
struct captive_args {
	/** the lease, in seconds */
	int secs;
	/** number of addresses */
	int num;
	/** the addresses, each once: captive_parse drops a repeat */
	struct sockaddr_storage addr[CAPTIVE_MAX_ADDRS];
	/** their lengths */
	socklen_t addrlen[CAPTIVE_MAX_ADDRS];
	/** the interface number from if=NAME, 0 if none was given */
	unsigned int ifindex;
	/** its name */
	char ifname[CAPTIVE_IFNAME_MAX];
};

/** what a captive command asks for */
enum captive_cmd {
	/** the arguments are wrong; the error text is filled in */
	captive_cmd_error = 0,
	/** show the state (no arguments) */
	captive_cmd_show,
	/** leave (off) */
	captive_cmd_off,
	/** enter or renew (SECS ADDR [ADDR ...]) */
	captive_cmd_set,
	/** the join trigger by hand (join IFACE ADDR [ADDR ...]): the
	 * interface and the addresses are in ifindex, ifname and addr, secs
	 * is 0 */
	captive_cmd_join
};

/** what captive_set did */
enum captive_change {
	/** it was off and is on now, with a new generation */
	captive_entered = 0,
	/** it was on with the same addresses, in any order: the lease is
	 * renewed, the new order kept */
	captive_renewed,
	/** it was on with other addresses: they are replaced, with a new
	 * generation */
	captive_replaced
};

/**
 * Create the cafe mode state, off.
 * @return the state or NULL on malloc failure.
 */
struct captive* captive_create(void);

/**
 * Delete the cafe mode state.
 * @param c: the state, or NULL.
 */
void captive_delete(struct captive* c);

/**
 * Parse the arguments of the captive command: SECS [if=NAME] ADDR [ADDR
 * ...], off, join IFACE ADDR [ADDR ...] or nothing. The join form is the
 * join trigger by hand (services/captive_trigger.h): it runs in worker 0,
 * logs and counts, and changes nothing else. The token if=NAME may stand
 * anywhere after SECS, once; NAME is looked up (if_nametoindex) now, and
 * an unknown one is an error, so cafe mode is not entered. An interface
 * is refused on a system that cannot bind a socket to one
 * (captive_scope_supported), and when a trial bind fails
 * (captive_scope_probe).
 * Refuses the unspecified address, multicast, and a link-local IPv6
 * address without the name or number of an interface the host has. An
 * address on the do-not-query list, or of a family that is off (do-ip6,
 * do-ip4), is refused by worker_captive_set.
 * @param str: the arguments, after the command word; changed.
 * @param a: filled in for captive_cmd_set.
 * @param err: the error text for captive_cmd_error.
 * @param errlen: size of err.
 * @return what the command asks for.
 */
enum captive_cmd captive_parse(char* str, struct captive_args* a,
	char* err, size_t errlen);

/**
 * The first module of the stack that cafe mode does not support: dns64,
 * subnetcache and cachedb store and look up answers by their own rules,
 * which cafe mode does not cover; ipsecmod stores the A and AAAA answer
 * in the cache itself, and ipset adds its addresses to a system set,
 * where they stay after cafe mode. The stack changes only at a reload,
 * which ends cafe mode (fast_reload keeps the modules).
 * @param mods: the module stack.
 * @return the name of the module, or NULL if all are supported.
 */
const char* captive_unsupported_module(struct module_stack* mods);

/**
 * Enter cafe mode, renew its lease or replace its addresses.
 * @param c: the state.
 * @param a: the arguments, from captive_parse.
 * @param now: the time.
 * @return what changed.
 */
enum captive_change captive_set(struct captive* c, struct captive_args* a,
	time_t now);

/**
 * Leave cafe mode.
 * @param c: the state.
 * @param now: the time.
 * @return 1 if it was in effect, 0 if it was off or its lease was over.
 */
int captive_leave(struct captive* c, time_t now);

/**
 * Whether cafe mode is in effect. Takes the lock, a mutex shared by all
 * threads: the iterator asks at the start of every lookup and before every
 * query it sends, and the worker for every cache hit that is expired or
 * not NOERROR (answer_from_cache; with serve-expired every expired hit),
 * also when the command was never given. With several
 * threads that is contention on one more lock on the path of every lookup
 * (it already takes the forwards and auth zones read locks there). An
 * unlocked read would be a data race.
 * @param c: the state.
 * @param now: the time.
 * @param gen: if not NULL, the generation is returned (when in effect).
 * @return 1 if in effect.
 */
int captive_active(struct captive* c, time_t now, unsigned int* gen);

/** The state as one number, from captive_active: it changes when cafe
 * mode is entered, when it is left or its lease runs out, and when its
 * addresses are replaced. Never 0 */
#define CAPTIVE_EPOCH(on, gen) (((((unsigned int)(gen))<<1) | \
	((on)?1u:0u)) + 1u)

/**
 * The state as one number (CAPTIVE_EPOCH). A lookup notes it when the
 * iterator decides where it goes (module_qstate captive_epoch); a client's
 * question does not join a lookup decided under another one.
 * @param c: the state.
 * @param now: the time.
 * @return the number.
 */
unsigned int captive_epoch(struct captive* c, time_t now);

/**
 * A delegation point for the captive resolver, named ".", with its
 * addresses, plain DNS.
 * @param c: the state.
 * @param now: the time.
 * @param region: where to allocate it.
 * @param gen: the generation it belongs to is returned.
 * @return the delegation point; NULL if the state is not in effect, or on
 *	malloc failure.
 */
struct delegpt* captive_delegpt(struct captive* c, time_t now,
	struct regional* region, unsigned int* gen);

/**
 * Count a lookup that was sent to the captive resolver or was held.
 * @param c: the state.
 * @param held: 1 for a held lookup, 0 for one sent.
 */
void captive_count(struct captive* c, int held);

/**
 * The state as one line of text, without a newline:
 * "captive: off", or "captive: on ADDR [ADDR ...], N s left, N asked,
 * N held".
 * @param c: the state.
 * @param now: the time.
 * @param buf: the buffer.
 * @param len: its size.
 */
void captive_status(struct captive* c, time_t now, char* buf, size_t len);

/**
 * Whether a name resolves through the default upstream: no forward or stub
 * zone covers it, or only the root one, or one with the root's servers.
 * The same definition as the default group of the cache refresher. Only
 * class IN has a default upstream: another class never does.
 * Takes the forwards and hints locks.
 * @param env: the module environment.
 * @param qinfo: the question.
 * @return 1 if it does.
 */
int captive_default_upstream(struct module_env* env, struct query_info* qinfo);

/**
 * Whether this system can bind a socket to an interface (IP_BOUND_IF,
 * IPV6_BOUND_IF or SO_BINDTODEVICE).
 * @return 1 if it can.
 */
int captive_scope_supported(void);

/**
 * Whether a socket can be bound to this interface by this process: tries
 * it on a throwaway UDP socket that is not connected. Fails where the
 * option needs a privilege that Unbound dropped (SO_BINDTODEVICE on Linux
 * before 5.7) and for a stale interface number.
 * @param ifindex: the interface.
 * @return 0 if it can, else -1 with errno set.
 */
int captive_scope_probe(unsigned int ifindex);

/**
 * Set captive-scope. Called at start and at every reload.
 * @param c: the state.
 * @param scope: 1 for yes.
 */
void captive_set_scope(struct captive* c, int scope);

/**
 * The pure decision: the interface to bind a socket to this destination
 * to. 0 when there is none: no interface, captive-scope: no, or a
 * loopback destination (127.0.0.0/8, ::1, ::ffff:127.0.0.0/104), which
 * never leaves the host.
 * @param ifindex: the interface of the state, 0 if none.
 * @param scope: captive-scope.
 * @param addr: the destination.
 * @param addrlen: its length.
 * @return the interface number or 0.
 */
unsigned int captive_scope_decide(unsigned int ifindex, int scope,
	struct sockaddr_storage* addr, socklen_t addrlen);

/**
 * The interface to bind a socket to this destination to, from the state:
 * captive_scope_decide for the state in effect. Takes the lock (a leaf
 * lock, as captive_active); callers must hold no lock that the rules
 * above forbid, as for captive_active.
 * @param c: the state.
 * @param now: the time.
 * @param addr: the destination.
 * @param addrlen: its length.
 * @return the interface number or 0.
 */
unsigned int captive_scope_for(struct captive* c, time_t now,
	struct sockaddr_storage* addr, socklen_t addrlen);

/**
 * Bind a socket to an interface, before it connects or sends.
 * @param fd: the socket, not yet connected.
 * @param addr: the destination (its family picks the option).
 * @param addrlen: its length.
 * @param ifindex: the interface.
 * @return 0 on success, -1 on failure with errno set.
 */
int captive_bind_socket(int fd, struct sockaddr_storage* addr,
	socklen_t addrlen, unsigned int ifindex);

/**
 * Count something of the join trigger.
 * @param c: the state.
 * @param what: which counter.
 * @param n: how many to add.
 */
void captive_count_join(struct captive* c, enum captive_join_count what,
	size_t n);

/**
 * The counters of the join trigger.
 * @param c: the state.
 * @param out: filled in, CAPTIVE_JC_NUM numbers.
 */
void captive_get_join(struct captive* c, size_t* out);

/**
 * Count a socket that was bound to the interface, or that could not be.
 * @param c: the state.
 * @param error: 1 if the bind failed.
 */
void captive_count_scoped(struct captive* c, int error);

/**
 * The counters of scoped sockets.
 * @param c: the state.
 * @param sends: filled in.
 * @param errors: filled in.
 */
void captive_get_scoped(struct captive* c, size_t* sends, size_t* errors);

#endif /* SERVICES_CAPTIVE_H */
