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
 * The join window (captive-join). When the join
 * trigger (services/captive_trigger.h) sees a new lease on a physical
 * interface, the mode of the state becomes "join" for the hold time
 * (captive-join-hold, 3 s): a new network, environment not known yet. It is
 * cafe mode with a gate. The rules above apply as they are (the state is
 * on, scoped to the interface of the lease, the lease's servers are the
 * captive resolver), with these additions:
 *  J1. Only a probe name (captive-join-names, exact match, case-insensitive;
 *      the connectivity check hosts of the operating systems and browsers
 *      by default) goes to the captive resolver. The worker lets only such
 *      a question in (worker_handle_request, after the local answers and
 *      before the cache refresher's accounting and the cache), and the
 *      iterator tests the name again for a lookup that is already under way
 *      (another thread, or begun before the window): a lookup of another
 *      name is dropped, never sent, never SERVFAIL.
 *  J2. A name that has a cache entry is answered at once (captive-join-
 *      cached: serve, the default) or held like the others (hold). A cached
 *      NXDOMAIN or failure is no answer, as in rule 2.
 *  J3. HELD means no reply and no SERVFAIL: the question is dropped and the
 *      client asks again (no parking). Nothing is queued.
 *  J4. A probe name's lookup that does not end in a positive answer or
 *      NODATA is dropped too: no relayed NXDOMAIN, SERVFAIL or REFUSED.
 *  J5. The window ends in one of: a verdict that the network is open (the
 *      join probe, a DoH question for the first probe name, answered; or
 *      the lease's DHCP option 114 says unrestricted), a login verdict (to
 *      cafe mode with the same generation, no request list dropped), the
 *      hold time (fail closed: normal again, the network is "unknown"),
 *      the link lost, a tunnel taking the default route, a new network, or
 *      "captive off". Every end except a login verdict clears the bad keys
 *      that a held fetch can have stored, and releases the cache
 *      refresher. A login verdict keeps both held for the cafe lease, and
 *      "captive off" clears them when it ends cafe mode.
 *  J6. The deadline is also kept on the monotonic clock, hold + 1 s: a step
 *      of the wall clock cannot lengthen the hold, and the gate stops
 *      holding by itself if the timer of worker 0 never runs.
 *  J7. A real window is a new network: the connections that were opened
 *      before it are no path in it. The worker that handles the edge closes
 *      the idle upstream connections of its outside network at once (the
 *      DoH HTTP/2 ones and the idle pooled TCP and DoT ones); every other
 *      worker has its own outside network and does it at its next client
 *      question, when it sees the new number of the network (net_gen). A
 *      query that is in flight finishes on its connection or fails by
 *      itself.
 *  J8. The link of the interface going away, or a tunnel taking the default
 *      route, ends an open window, ends cafe mode that a login verdict
 *      entered (as "captive off": the lookups in flight, the infra cache,
 *      the bad keys, the refresher), and forgets an unknown network.
 *  J9. The window is one state for all threads. Without thread support and
 *      with num-threads above 1 the workers are processes that do not
 *      share it: there captive-join is off (checkconf refuses it).
 *  J10. The join probe is a lookup of the first probe name (type A, CD set,
 *      no cache lookup) through the configured upstreams and nobody else: the
 *      servers of the forward or stub zone that covers the name. That holds
 *      for each step of it, also for the target of a CNAME and for the
 *      address of a forward-host or stub-host, which is taken from the
 *      cache if it is there: a name that no such zone covers (a stub zone
 *      for the root does not count) is not asked, and the probe fails if it
 *      needs it. It takes its servers from the configuration only: no
 *      fallback to iteration, no stub priming, no referral, no cached
 *      delegation, no auth zone, no root hints. It is not validated (its
 *      verdict needs no DNSSEC, and a key that could not be fetched for it
 *      would be a bad key for the clients). It and its sub-lookups store
 *      nothing, no message, no rrset and no failure, in no module's cache
 *      (no_cache_store from the start; a module that stores by itself
 *      looks at join_probe), and the cache refresher is not told of its
 *      answer: with the log-only shadow the caches hold for the clients what
 *      they hold without it. A server that is in backoff in the infra
 *      cache is asked too (a backoff from the network before is no sign
 *      about this one), after the others, and that leaves its entry as it
 *      is unless it answers. What is learned about the servers (the infra
 *      cache: timing, that EDNS works, backoff) stays, but a server that is
 *      lame for the probe, or recursive and not authoritative, or that
 *      answers it only without EDNS, is not marked so (the probe keeps the
 *      second for itself, join_rd in the iterator, and asks again with RD),
 *      and its queries are not counted for the ratelimit. The sub-lookups
 *      are shared with no other lookup (they have join_probe in the key of
 *      the mesh state), and no query of the probe to a server is shared
 *      either (join_probe in the key of the serviced query). TCP, TLS and
 *      HTTPS connections are shared, as those of any lookup, and it counts
 *      for the limits as any lookup does (with all of outgoing-num-tcp in
 *      use a new TCP or TLS connection closes the oldest one, and a query on
 *      that one can fail). The upstream servers are asked in the join state and in the normal state,
 *      scoped like every other socket of the state, and not in cafe mode:
 *      the worker starts no probe then, and for a probe that is under way
 *      when its window
 *      becomes cafe mode (a login verdict, or a command; neither drops the
 *      lookups in flight of a state that was on) the iterator starts no
 *      further send: it ends with no verdict and no retry. If it
 *      fails (no answer, SERVFAIL; a negative reply is not retried) and
 *      the window has at least 1.5 s left, it is asked once more a second
 *      later (on the timer of worker 0; the end of the window or a new
 *      window cancels it). A real window clears the infra
 *      cache when it opens (a backoff from the time the interface had no
 *      route is no sign about this network) as well as when it ends. In a
 *      shadow window (log-only) the probe is not scoped, so it goes out
 *      the normal way, a connection that was open before may carry it, and
 *      a failed probe stays in the infra cache: its verdict is a lower
 *      bound for "open", and the log and the man page say so. That probe
 *      is a question to the normal upstreams, so it is not sent in cafe
 *      mode (rules 4 and 6 hold for it: a lookup that is not a client's
 *      question at the captive resolver sends nothing): while cafe mode
 *      that a command entered is on, a join edge opens no shadow window,
 *      and a command that enters cafe mode ends an open one, with the
 *      retry of its probe.
 * The verdicts of the test page (open, login, none) come from the detector
 * (captive-detect, services/captive_detect.h) and use captive_join_end and
 * captive_join_to_cafe. Its request is bound to the interface, also in a
 * shadow window.
 * With captive-detect: yes a login verdict enters cafe mode (the window
 * itself stays a shadow, nothing is held in it):
 *  D1. It is an entry from the normal state, as the command makes it: a new
 *      generation, the request list dropped, the refresher held
 *      (captive_detect_login), with the usable servers and the interface of
 *      the lease, for CAPTIVE_LOGIN_SECS; also when the join probe ended the
 *      window as open before. Without a usable server, or when no socket can
 *      be bound to the interface, it is not entered.
 *  D2. After a login verdict the page is asked again 10 s after each verdict.
 *      login: the lease is renewed, or cafe mode entered again; open: it is
 *      left at once; none: nothing changes, the lease runs out by itself. 30
 *      minutes after the first login verdict of a join the asking and the
 *      renewals stop. After a first verdict of none (a login network that is
 *      slow to start) the page is asked again 3 s after each verdict, 5 times
 *      at most; login and open then count as a first verdict. A join is
 *      counted once, with the verdict that decides, and not if it ends
 *      before that.
 *  D3. Every end has the cleanup of "captive off". These stop the asking too,
 *      also between two asks: open, the link or the lease of the network
 *      gone before a login verdict, an edge with a tunnel on the default
 *      route, a new join (it is left first, then the window opens), a new
 *      lease on its interface that is not the one of the default route (no
 *      window opens), captive off, a reload, the end of the daemon. The end
 *      of the lease does not, nor does a default route that moved with no
 *      edge: it is read before each ask after the first, and judged as at a
 *      join (captive_trigger_path). While it leaves through a tunnel or
 *      another physical interface cafe mode is off, the page is not asked,
 *      and the route is read again when the next ask is due, inside the
 *      limits of D2. So it is late by up to about 10 s and the time of an
 *      answer, a route that is away and back between two asks is not seen,
 *      nor one where the system has no store, nor one after the limit.
 *      After a login verdict a leave ends cafe mode at once and drops the
 *      request under way, but it can be the IPv6 address only, that a VPN
 *      client took off, with no edge when it is back: 10 s later the store
 *      is read for the route and the lease (captive_trigger_same_lease). The
 *      same lease: as above, the page is asked when the route is ours.
 *      From then on it is looked at before each ask. Cafe mode that was
 *      entered again ends at once when the link, the interface or its IPv6
 *      link-local address goes. When only the IPv4 address goes, or Wi-Fi is
 *      left on macOS while there is no IPv6 address, it ends at the next
 *      look, up to 10 s and the time of an answer late, or after the limit of
 *      D2 with its lease.
 *      Another one, none, not all there, no store or a failed read: the
 *      asking stops, since the servers would be those of the network before.
 *  D4. Cafe mode of a command, also one that took over from a login verdict,
 *      is never renewed, changed or ended by a verdict or an edge.
 *  D5. A network can bring this about: it answers the test page with a login
 *      page, and the names of the default upstream that are not cached are
 *      then asked at its resolver in plain DNS, for up to 30 minutes and one
 *      lease for each join (a new join starts a new count), and after the
 *      sign-in until an ask gets the expected page, about 10 s if the next
 *      one does. So does one that lets DNS over HTTPS through and intercepts
 *      HTTP.
 * Until the window is switched on (captive-join: yes
 * is refused by the parser; testbound turns it on), captive-join: log-only
 * runs a SHADOW window: separate fields (never on, gen, until, interface),
 * no effect on any lookup, only the counts and the log of what the window
 * would have done. With captive-join: no no window is ever opened, and what
 * the join code adds to the path of a question and its reply is two tests
 * that read a flag and take no lock: the worker's flag of the gate for each
 * question that asks for recursion (worker_handle_request), and one relaxed
 * load of the window hint for each reply to a client (mesh_query_done),
 * plus a few plain tests of the lookup's own flags in the iterator and the
 * mesh (none takes a lock). The state
 * (struct captive) itself is created as before (cafe mode and the
 * unbound-control command use it), and so is the lock that the iterator
 * takes for each new lookup (captive_current, which the state of cafe
 * mode already needed).
 * NAMED, NOT BUILT: a limit for the login verdicts over several joins, a check
 * of the page after a reload until the next join, the Linux rtnetlink trigger,
 * the DHCP client hook, option 114 beyond "unrestricted" and the URI flag,
 * parking of questions, the parallel asking of the lease's servers.
 * Where this step and the rules above would meet, the rules win.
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
 * cleared; it is one for cafe mode of a login verdict, D3); a default route
 * that moves with no edge ends cafe mode of a login verdict only when the
 * page is due again, and not at all if it is back by then (D3); a step of the
 * clock backwards lengthens the lease and the hold; a lookup of Unbound's own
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
struct config_file;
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
/** the most probe names (captive-join-names) */
#define CAPTIVE_JOIN_NAMES_MAX 32
/** the most names a window adds from a CNAME (captive-join-follow-cname) */
#define CAPTIVE_JOIN_DERIVED_MAX 8
/** the longest wire format name */
#define CAPTIVE_NAME_MAX 256
/** the monotonic deadline of a window is the hold time and this much more,
 * in ms: the timer of worker 0 normally ends the window first */
#define CAPTIVE_JOIN_SLACK_MS 1000
/** the lease of cafe mode after a login verdict, in seconds */
#define CAPTIVE_LOGIN_SECS 60

/** The hints that are read without the lock (scope_hint, window_hint,
 * net_gen) are written under it and read and written with relaxed atomics,
 * so that the unlocked read is no data race; they order nothing else (a
 * stale value is checked again under the lock, or caught at the next
 * question). */
#if defined(__GNUC__) || defined(__clang__)
#define CAPTIVE_HINT_LOAD(p) __atomic_load_n((p), __ATOMIC_RELAXED)
#define CAPTIVE_HINT_STORE(p, v) __atomic_store_n((p), (v), __ATOMIC_RELAXED)
#else
#define CAPTIVE_HINT_LOAD(p) (*(p))
#define CAPTIVE_HINT_STORE(p, v) (*(p) = (v))
#endif

/** Whether a join window (real or shadow) was opened and is not closed: the
 * lock-free hint, one relaxed load, for a caller that does nothing at all
 * when there is none (it may be set a little after the window opened and
 * stays set until it is closed, even after its deadline).
 * @param c: the state, not NULL. */
#define CAPTIVE_JOIN_WINDOW_HINT(c) CAPTIVE_HINT_LOAD(&(c)->window_hint)

/** the mode of the state */
enum captive_mode {
	/** no cafe mode, no join window */
	captive_mode_normal = 0,
	/** the join window: a new network, nothing is known about it yet */
	captive_mode_join,
	/** cafe mode */
	captive_mode_cafe
};

/** why a join window ended */
enum captive_join_end {
	/** the network is open: a DoH answer to the join probe, the page, or
	 * option 114 unrestricted */
	cje_open = 0,
	/** the join probe was answered; the window closes only if no page is
	 * required (option 114 gave a URI), else it waits */
	cje_doh,
	/** the test page was the expected one: open, also when a page is
	 * required */
	cje_page,
	/** the hold time passed with no verdict: fail closed */
	cje_timeout,
	/** the link or the lease is gone */
	cje_link_lost,
	/** a tunnel took the default route */
	cje_tunnel,
	/** captive off, a reload, or a manual command */
	cje_off,
	/** another new network began (a hop): the window starts again */
	cje_replaced
};

/** what a login verdict did for a shadow window */
enum captive_login_did {
	/** nothing, it is only said (captive-detect: log-only) */
	cld_would = 0,
	/** it entered cafe mode (captive-detect: yes) */
	cld_entered,
	/** it could not enter it (captive-detect: yes, no usable server) */
	cld_could_not
};

/** what captive_detect_login did to the state */
enum captive_login_change {
	/** nothing: cafe mode of a command is on, or a real window, or it was
	 * not to be entered */
	clc_none = 0,
	/** cafe mode was off, or its lease was over, and is on now, with a new
	 * generation */
	clc_entered,
	/** cafe mode of an earlier login verdict is on: the lease is renewed,
	 * with the same generation */
	clc_renewed
};

/** one join window, real or shadow */
struct captive_window {
	/** open (not yet ended) */
	int open;
	/** it is a shadow window: nothing but this struct is set */
	int shadow;
	/** its number, counted from 1 over all windows, real and shadow */
	unsigned int seq;
	/** the start and the hold time, ms, on the monotonic clock */
	long long start_ms;
	/** the end of the hold time */
	long long end_ms;
	/** the deadline of the gate (the end of the hold time and the
	 * slack), 0 for a shadow window, which has none */
	long long deadline_ms;
	/** the interface, its name */
	char ifname[CAPTIVE_IFNAME_MAX];
	/** the servers of the lease, as text, for the status */
	char servers[192];
	/** the join probe was answered while a page is required */
	int doh_answered;
	/** a page verdict is required (DHCP option 114 gave a URI): a DoH
	 * answer alone does not close the window */
	int page_required;
	/** client questions of probe names let through, held, answered from
	 * the cache */
	size_t answered, held, served;
};

/** how the last window ended, for the status line */
struct captive_window_end {
	/** there was one */
	int valid;
	/** it was a shadow window */
	int shadow;
	/** one of enum captive_join_end, or -1 for a login verdict. cje_doh
	 * and cje_page are cje_open here */
	int why;
	/** the reason as it was given: which check said open */
	int by;
	/** the verdict was login */
	int login;
	/** with login, for a shadow window: whether cafe mode was entered
	 * (enum captive_login_did) */
	int did;
	/** how long it lasted, ms */
	long long ms;
	/** its counts */
	size_t answered, held, served;
};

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
	/** join windows opened (real or shadow) */
	CAPTIVE_JC_JOINS,
	/** ... closed because the network is open (a DoH answer, option 114) */
	CAPTIVE_JC_OPEN,
	/** ... ended in cafe mode on a login verdict (or would have) */
	CAPTIVE_JC_LOGIN,
	/** ... ended at the hold time with no verdict (or would have) */
	CAPTIVE_JC_TIMEOUT,
	/** client questions held (no reply) in a window, or that a shadow
	 * window would have held */
	CAPTIVE_JC_HELD,
	/** client questions for a probe name let through the gate */
	CAPTIVE_JC_PROBE_ANSWERED,
	/** verdicts of the test page (captive-detect), one for each join that
	 * asked for it: the expected page */
	CAPTIVE_JC_DETECT_OPEN,
	/** ... a login page */
	CAPTIVE_JC_DETECT_LOGIN,
	/** ... no usable answer, after the retry and the later asks (D2) */
	CAPTIVE_JC_DETECT_NONE,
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
	 * check then decides), never stale-clear. Read without the lock,
	 * with relaxed atomics (CAPTIVE_HINT_LOAD), as window_hint */
	volatile int scope_hint;
	/** sockets bound to the interface since the daemon started */
	size_t scoped_sends;
	/** sockets that could not be bound, since the daemon started */
	size_t scoped_errors;
	/** the join trigger's counters (enum captive_join_count), since the
	 * daemon started */
	size_t join_count[CAPTIVE_JC_NUM];
	/** the mode (enum captive_mode). on is set exactly for join and cafe;
	 * it is read only through captive_on_locked, which also ends a window
	 * whose deadline passed */
	int mode;
	/** the real join window, or, with window.shadow, the shadow one:
	 * only one is open at a time */
	struct captive_window window;
	/** how the last window ended */
	struct captive_window_end last_end;
	/** the test page of the last join, for the status: a constant string,
	 * or NULL with captive-detect: no */
	const char* page;
	/** the number of the last window */
	unsigned int join_seq;
	/** the last real window ended with no verdict: asked again, not held */
	int join_unknown;
	/** cafe mode was entered by a login verdict, of a real window or with
	 * captive-detect: yes (and not by a command): the only cafe mode that a
	 * lost link, a tunnel, a new network or another verdict ends
	 * (captive_join_forget). It stays set after the lease ran out, until
	 * somebody leaves the state or enters it again */
	int join_cafe;
	/** the number of the network: counted up, under the lock, at each
	 * real window (a new network, J7). Read without the lock by each
	 * worker (captive_net_gen), which closes the idle upstream
	 * connections of its own outside network when it sees a new number */
	volatile unsigned int net_gen;
	/** lock-free hint for captive_join_gate: set, under the lock, when a
	 * window (real or shadow) is open. May be stale-set after a deadline
	 * passed (the locked check decides); a reader that misses the first
	 * moments of a window that opens from none is the cost of the
	 * unlocked read. It stays set while a window is replaced by the next
	 * (a new network during a window): it is never cleared and set again
	 * under one hold of the lock. Written and
	 * read with relaxed atomics (no data race), never with the lock
	 * only. The same for net_gen */
	volatile int window_hint;
	/** options, from captive_join_configure. join_real: the window is real
	 * (CFG_CAPTIVE_JOIN_YES); else a window is a shadow */
	int join_real;
	/** captive-join-cached is serve */
	int join_serve;
	/** captive-join-hold, in ms */
	long long join_hold_ms;
	/** captive-join-follow-cname */
	int join_follow_cname;
	/** the probe names, wire format */
	int join_num_names;
	/** one name */
	uint8_t join_name[CAPTIVE_JOIN_NAMES_MAX][CAPTIVE_NAME_MAX];
	/** its length */
	size_t join_namelen[CAPTIVE_JOIN_NAMES_MAX];
	/** the names of the CNAME targets added in this window */
	int join_num_derived;
	/** one name */
	uint8_t join_derived[CAPTIVE_JOIN_DERIVED_MAX][CAPTIVE_NAME_MAX];
	/** its length */
	size_t join_derivedlen[CAPTIVE_JOIN_DERIVED_MAX];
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
 * Enter cafe mode, renew its lease or replace its addresses. An open join
 * window ends (as "off"), a real one (it becomes cafe mode) and the shadow
 * one of log-only (its join probe asks the normal upstreams, which cafe
 * mode does not allow).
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

/** what the gate of the join window does with a question */
enum captive_gate_kind {
	/** no window is open: the question goes on as always */
	cgk_none = 0,
	/** a probe name: let through */
	cgk_probe,
	/** another name, and captive-join-cached is hold: dropped */
	cgk_hold,
	/** another name, and captive-join-cached is serve: let through if it
	 * has a cache entry, else dropped */
	cgk_serve
};

/** the answer of the gate */
struct captive_gate_result {
	/** what to do (enum captive_gate_kind) */
	int kind;
	/** the window is a shadow: count and log, change nothing */
	int shadow;
};

/** what the worker counts at the gate */
enum captive_join_note {
	/** a probe name was let through */
	cjn_probe = 0,
	/** a question was held (dropped, or would have been) */
	cjn_held,
	/** a question was answered from the cache */
	cjn_served
};

/**
 * Add a DNS server of a lease (an address as text, port 53) to the
 * arguments. What the command parser would refuse, a repeat and more than
 * CAPTIVE_MAX_ADDRS are left out; a link-local IPv6 address without a scope
 * gets the interface of the arguments.
 * @param a: the arguments; ifindex is the interface of the lease.
 * @param text: the address.
 * @return 1 if it was added.
 */
int captive_args_add_server(struct captive_args* a, const char* text);

/**
 * The name the join probe asks: the first probe name, wire format.
 * @param c: the state.
 * @param buf: the buffer.
 * @param len: its size on entry, the length of the name on return.
 * @return 0 if there is none or it does not fit.
 */
int captive_join_probe_name(struct captive* c, uint8_t* buf, size_t* len);

/**
 * The monotonic clock of the join window, in ms. A test sets its own.
 * @param fn: the clock, or NULL for the system's.
 */
void captive_set_clock(long long (*fn)(void));

/**
 * The clock of the join window.
 * @return ms.
 */
long long captive_join_now_ms(void);

/**
 * Take the options of the join window from the configuration: the mode
 * (real for CFG_CAPTIVE_JOIN_YES), the hold time, cached, the probe names
 * (those built in when none is configured) and follow-cname. Called at
 * start and at every reload.
 * @param c: the state.
 * @param cfg: the configuration.
 */
void captive_join_configure(struct captive* c, struct config_file* cfg);

/**
 * The probe names built into the program: the connectivity check hosts that
 * the operating systems and browsers publish. Public protocol constants.
 * @param num: the number of names is returned.
 * @return the names as text.
 */
const char* const* captive_join_builtin_names(int* num);

/**
 * Whether the window is real (captive-join: yes), else it is a shadow.
 * @param c: the state.
 * @return 1 if real.
 */
int captive_join_is_real(struct captive* c);

/**
 * Whether cafe mode is in effect, with the generation and the mode.
 * @param c: the state.
 * @param now: the time.
 * @param gen: the generation (when in effect), or NULL.
 * @param mode: the mode, enum captive_mode, captive_mode_normal if not in
 *	effect, or NULL.
 * @return 1 if in effect.
 */
int captive_current(struct captive* c, time_t now, unsigned int* gen,
	int* mode);

/**
 * Whether a name is one that the join window lets through: a probe name or,
 * with captive-join-follow-cname, one added from a CNAME in this window.
 * Exact match, case-insensitive.
 * @param c: the state.
 * @param qname: the name, wire format.
 * @param qlen: its length.
 * @return 1 if it is allowed.
 */
int captive_join_allows(struct captive* c, uint8_t* qname, size_t qlen);

/**
 * Add the target of a CNAME of an answered probe name to the names the
 * window lets through (captive-join-follow-cname: yes only, at most
 * CAPTIVE_JOIN_DERIVED_MAX, for this window only).
 * @param c: the state.
 * @param name: the target, wire format.
 * @param len: its length.
 */
void captive_join_derive(struct captive* c, uint8_t* name, size_t len);

/**
 * Open the real join window: the new network. Replaces a window or cafe mode
 * that was open (a new generation, so lookups under the old state start
 * over). The caller drops the request list of its thread (mesh_delete_all)
 * and holds the cache refresher. The lease's servers, the interface and
 * what scoping needs are in a. The deadline is hold + CAPTIVE_JOIN_SLACK_MS
 * on the monotonic clock.
 * @param c: the state.
 * @param a: the servers and the interface of the lease; secs is not used.
 * @param now: the time.
 * @param page_required: DHCP option 114 gave a URI: a page verdict is
 *	needed, a DoH answer alone does not close the window.
 * @return the number of the window.
 */
unsigned int captive_join_enter(struct captive* c, struct captive_args* a,
	time_t now, int page_required);

/**
 * Open the shadow window of captive-join: log-only: the same hold time and
 * counts, no effect on the state. A shadow window replaces a shadow one; it
 * is not opened while a real one is.
 * @param c: the state.
 * @param ifname: the interface of the lease, for the status.
 * @param servers: the servers of the lease as text, for the status.
 * @param page_required: as captive_join_enter.
 * @return the number of the window, 0 if a real window is open.
 */
unsigned int captive_join_shadow_open(struct captive* c, const char* ifname,
	const char* servers, int page_required);

/**
 * End the open window (real or shadow) of this number. A real window goes
 * back to normal; with cje_timeout the network is marked unknown. The
 * caller does what a real end needs on its thread (the infra cache, the
 * bogus keys, the refresher).
 * @param c: the state.
 * @param now: the time.
 * @param seq: the window it applies to; 0 for the one that is open.
 * @param why: the reason.
 * @param out: how it ended, may be NULL.
 * @return 1 if a window ended, 0 if none was open, the number does not
 *	match, or (cje_doh) a page is required and the window stays open.
 */
int captive_join_end(struct captive* c, time_t now, unsigned int seq,
	enum captive_join_end why, struct captive_window_end* out);

/**
 * Set the words for the test page in the status (captive_join_status).
 * @param c: the state.
 * @param word: a constant string, never something the network sent; NULL
 *	for no line.
 */
void captive_join_page(struct captive* c, const char* word);

/**
 * A login verdict: the real window becomes cafe mode, with the same
 * generation, for CAPTIVE_LOGIN_SECS; nothing is dropped. A shadow window
 * only ends, counted as login.
 * @param c: the state.
 * @param now: the time.
 * @param seq: the window, 0 for the one that is open.
 * @param out: how it ended, may be NULL.
 * @return 1 if a window ended, 0 if none matched.
 */
int captive_join_to_cafe(struct captive* c, time_t now, unsigned int seq,
	struct captive_window_end* out);

/**
 * A login verdict with captive-detect: yes, for a shadow window or after it:
 * enter cafe mode from the normal state, as the captive command does (a new
 * generation; the caller drops the request list and holds the cache
 * refresher), for CAPTIVE_LOGIN_SECS, or renew it if an earlier login verdict
 * entered it. Cafe mode that a command entered, and a real window, are left
 * alone. The shadow window, if one is open, ends as login.
 * @param c: the state.
 * @param a: the servers and the interface of the lease; secs is not used.
 *	NULL if cafe mode cannot be entered: only the window ends.
 * @param now: the time.
 * @param out: how the window ended; valid is 0 if none was open.
 * @return what changed.
 */
enum captive_login_change captive_detect_login(struct captive* c,
	struct captive_args* a, time_t now, struct captive_window_end* out);

/**
 * Whether cafe mode that a login verdict entered is on, or its lease ran out
 * and nobody left it since (captive_leave, a new entry).
 * @param c: the state.
 * @param ifname: only for this interface, or NULL for any.
 * @return 1 if so.
 */
int captive_join_ours(struct captive* c, const char* ifname);

/**
 * The timer of worker 0: end the window whose hold time has passed, fail
 * closed (cje_timeout).
 * @param c: the state.
 * @param now: the time.
 * @param out: how it ended, may be NULL.
 * @param shadow: set to 1 if it was a shadow window, may be NULL.
 * @return 1 if a window ended.
 */
int captive_join_expire(struct captive* c, time_t now,
	struct captive_window_end* out, int* shadow);

/**
 * When the timer must run: the ms to the end of the hold time of the open
 * window.
 * @param c: the state.
 * @return ms (0 if due), or -1 if no window is open.
 */
long long captive_join_next_ms(struct captive* c);

/**
 * The time left of the window of this number, for the retry of its join
 * probe: the number says which window the probe began for.
 * @param c: the state.
 * @param seq: the number of the window, from captive_join_enter or
 *	captive_join_shadow_open.
 * @return the milliseconds until its hold time is over (not below 0), or -1
 *	if no window of this number is open.
 */
long long captive_join_seq_left_ms(struct captive* c, unsigned int seq);

/**
 * The gate of the worker: what to do with a client question. Takes no lock
 * when no window was ever opened or none is open.
 * @param c: the state.
 * @param now: the time.
 * @param qname: the question's name, wire format.
 * @param qlen: its length.
 * @param res: filled in.
 */
void captive_join_gate(struct captive* c, time_t now, uint8_t* qname,
	size_t qlen, struct captive_gate_result* res);

/**
 * Whether a window (real or shadow) is open on this interface.
 * @param c: the state.
 * @param ifname: the interface name.
 * @return 1 if so.
 */
int captive_join_window_on(struct captive* c, const char* ifname);

/**
 * Whether captive-join-cached is serve (a name with a cache entry is
 * answered at once in the window), else hold.
 * @param c: the state.
 * @return 1 for serve.
 */
int captive_join_serve(struct captive* c);

/**
 * Count something at the gate, in the window and in the totals.
 * @param c: the state.
 * @param what: which.
 */
void captive_join_note(struct captive* c, enum captive_join_note what);

/**
 * The state of the network: the last real window ended with no verdict.
 * @param c: the state.
 * @return 1 if unknown.
 */
int captive_join_unknown(struct captive* c);

/**
 * The number of the network: it grows at each real join window. Each
 * worker has its own outside network with its own idle connections; the
 * one that handles the edge closes its own at once, the others, when they
 * see a new number at their next client question. Without the lock.
 * @param c: the state.
 * @return the number.
 */
unsigned int captive_net_gen(struct captive* c);

/**
 * The link of an interface is gone, or a tunnel holds the default route
 * (rule J8): the network that was
 * unknown is forgotten (the flag of captive_join_unknown is cleared), and
 * the caller learns whether cafe mode that the login verdict of a real
 * window entered is on for the interface: it ends it as 'captive off'
 * does. Cafe mode set by a command, and any state of a shadow window, are
 * left alone (returns 0). An open window is ended by the caller
 * (captive_join_end) before.
 * @param c: the state.
 * @param now: the time.
 * @param ifname: the interface that lost its lease, or NULL for a tunnel
 *	edge (any interface).
 * @return 1 if cafe mode of a login verdict is on for the interface (or
 *	any, with NULL).
 */
int captive_join_forget(struct captive* c, time_t now, const char* ifname);

/**
 * The words about the join window for unbound-control captive, lines
 * separated by newlines, no newline at the end: "detect: ..." and the
 * interface line while a window is open, and how the last one ended.
 * @param c: the state.
 * @param now: the time.
 * @param buf: the buffer.
 * @param len: its size.
 */
void captive_join_status(struct captive* c, time_t now, char* buf, size_t len);

/**
 * The shared state is fine: a self check for tests (the window and the mode
 * agree).
 * @param c: the state.
 * @return 1 if consistent.
 */
int captive_join_consistent(struct captive* c);

#endif /* SERVICES_CAPTIVE_H */
