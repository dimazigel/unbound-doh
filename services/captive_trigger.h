/*
 * services/captive_trigger.h - cafe mode: the join trigger. Notices that a
 * physical interface got a new lease, reads what the new network gave, and
 * logs what the join window would do.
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
 * The join trigger of cafe mode (captive-join: log-only). When a physical
 * interface gets a new lease (a "join edge"), it reads what the new network
 * gave: the interface and its number, our address, the router, all DNS
 * servers, DHCP option 114, the DHCP server id, and whether the interface of
 * the default route is a tunnel. It writes one log line that says what the
 * join window would do. The trigger itself only reads and logs: it holds,
 * drops and scopes nothing. What an edge or a leave leads to is up to its
 * hooks (daemon/worker.c): with captive-detect: yes they end cafe mode of the
 * network before, and an edge gives the servers and the interface that a
 * login page enters it with; the default route is then also read before the
 * test page is asked again (captive_trigger_path), and after a leave the lease
 * with it (captive_trigger_same_lease). With captive-join: no (the default)
 * nothing of this exists: no routing socket, no timer, no thread, no
 * allocation.
 *
 * Where it runs. All state is owned by worker 0 (the thread that the
 * control connection also uses), and is touched from that thread only, in
 * the event loop of that thread; the counters are in the shared cafe mode
 * state (services/captive.h). The routing socket is read when it is
 * readable, and the retries of a store read and the poll are timers, not
 * sleeps. One thing does block: a store read is a call to the system's
 * network configuration daemon with no time limit, normally 0.2 to 2.4 ms,
 * and a daemon that is busy or stalled (it is busiest exactly when the
 * network changes) stalls the event loop of worker 0 for as long as the
 * call lasts. A read that takes CAPTIVE_JOIN_SLOW_MS or longer is logged
 * (verbosity 1) and counted (num.captive.join.slow_reads), so a test can
 * see whether it happens. A thread of its own for the read is not part of
 * this version.
 *
 * Where the edge comes from (captive-join-trigger):
 *   route    a PF_ROUTE routing socket in the event loop, no privilege
 *            needed (macOS and the BSDs): RTM_NEWADDR of an IPv4 address of
 *            a physical interface starts a store read; RTM_DELADDR of its
 *            IPv4 address, RTM_IFINFO that says the link is down, and
 *            RTM_IFANNOUNCE of a departing interface make the next lease
 *            new again. On macOS Wi-Fi none of these is sent when the Mac
 *            leaves a network (measured on 4 switches between two
 *            networks and on 2 leaves with 1 same-network rejoin, 22 Dec
 *            2026, on en0: no RTM_DELADDR of the IPv4 address and no
 *            RTM_IFINFO for en0, only for awdl0); the only signal is the
 *            RTM_DELADDR of the IPv6 link-local address (fe80::/10) of the
 *            interface, followed 290 to 390 ms later by the join of the
 *            next network, whose RTM_NEWADDR of the link-local address
 *            comes 20 to 127 ms before the one of the IPv4 lease. So the
 *            delete of the interface's current link-local address is taken
 *            as "it lost its network", and so is the add of a link-local
 *            address that is not the one known (another network); the next
 *            lease is new even if it is the same one. The delete of any
 *            other IPv6 address (privacy addresses rotate) is not. A burst
 *            of events of one interface is one edge (the debounce). The log
 *            holds those 4 switches and Wi-Fi switched off and on again
 *            on the same network with the same IPv4 lease (user nobody):
 *            the only leave message was the RTM_DELADDR of the link-local
 *            address, which came back 4.8 s later (RTM_NEWADDR), the IPv4
 *            RTM_NEWADDR 66 ms after it; a second same-network leave in
 *            that run looked the same. A radio off for longer, or a
 *            disassociation by the access point, are the same signal, but
 *            only the off and on case was captured. It is also what comes
 *            when IPv6 is taken off the interface while it stays on its
 *            network, as a VPN client can do: the IPv4 lease does not
 *            change then, so no edge follows. The trigger cannot tell the
 *            two apart; with captive-detect: yes, after a login page, its
 *            leave hook looks at the lease again later
 *            (captive_trigger_same_lease).
 *   poll     a timer reads the network store (macOS) every
 *            captive-join-poll ms while the network changes, and every
 *            second otherwise, and compares the lease. It has no routing
 *            socket, so it cannot see the link-local delete, and has the
 *            same-network rejoin gap: a leave and rejoin that is shorter
 *            than the poll interval, or in which the store keeps the
 *            lease, raises no edge. On macOS auto picks route, so poll
 *            there is an explicit choice.
 *   command  only "unbound-control captive join IFACE ADDR [ADDR ...]".
 *   auto     route where the system has a routing socket, else poll where it
 *            has a network store, else command.
 * NAMED, NOT BUILT: on Linux there is no rtnetlink trigger in this version,
 * so auto means command there; and a DHCP client hook is the command. The
 * switch that turns the window on (captive-join: yes, refused by the parser
 * for now) is not built; the join window itself, the worker gate, the join
 * probe (see services/captive.h) and the detector of the test page
 * (services/captive_detect.h) are, and run as a shadow with captive-join:
 * log-only.
 *
 * The store read exists on macOS only (SCDynamicStore, plain reads, no run
 * loop, no root): State:/Network/Service/ID/{IPv4,DNS,DHCP} and
 * State:/Network/Global/IPv4. The routing event of the IPv4 address comes
 * first and the three keys of the service appear together 9.5 to 74 ms later
 * (measured on macOS Wi-Fi, 22 Dec 2026, 5 joins), so the read at the event
 * itself is expected to miss and the read is repeated at +20, +50, +100 and
 * +200 ms after the event until the lease is all there (IPv4 with the
 * address of the event, DNS and DHCP) and the default route names an
 * interface (the global key is written by another part of the system and
 * can lag behind: while the default interface is empty or is not the
 * interface of the lease, the reads go on, and the log line says if it
 * changed between them); the log line says how many reads and how many ms
 * it took. A lease that is still not all there after the last read (a
 * manual address has no DHCP entity) is logged as incomplete: that is not
 * a read error. The poll does the same without the timers of a job: it
 * waits for a lease to be all there, and takes one that has not changed
 * for two reads as it is.
 *
 * What is a new network: the interface, our address, the router and the
 * DHCP server id. A renewal that changes none of them is not an edge, unless
 * the address was deleted or the link went down in between (an interface
 * that is gone is forgotten by its number when its name can no longer be
 * found; the delete of an address that is not the lease's, an alias, does
 * not make the lease forgotten; the new address of an alias is not an edge;
 * the delete of an address drops only the read job of that address, a job of
 * the new network's address stays; self-assigned, loopback and unspecified
 * addresses are not leases, in the messages and in the store alike).
 * IPv6 leases are not read in this version (named, not built); the IPv6
 * link-local address is only followed to see the interface leave. If the
 * kernel drops routing messages (ENOBUFS), one store read after it is
 * compared with the leases known, so that a lost join of a lease that is
 * different is not a lost edge; that is logged and counted as a read
 * error. The limit: a dropped link-local DELADDR, the leave of a network
 * that is then joined again with the same lease, is NOT recovered by it
 * (the store looks like the lease known, so the resync sees no change).
 *
 * Everything that has no system call is a pure function, tested with
 * injected data: the decoder of a routing message (captive_rtm_decode), the
 * name filter, the debounce, the lease comparison, the option 114 parse,
 * the poll interval, the trigger choice and the log line.
 */

#ifndef SERVICES_CAPTIVE_TRIGGER_H
#define SERVICES_CAPTIVE_TRIGGER_H
#include "services/captive.h"

/** the seconds the join window would hold, in the log line of a trigger
 * that has no shared state (a test); else captive-join-hold counts */
#define CAPTIVE_JOIN_HOLD_SECS 3
/** the most DNS servers of one lease that are read and logged */
#define CAPTIVE_JOIN_MAX_SERVERS 8
/** the most bytes of DHCP option 114 (a URI) that are kept */
#define CAPTIVE_JOIN_OPT114_MAX 255
/** the most leases of one store read */
#define CAPTIVE_JOIN_MAX_LEASES 8
/** the longest text of an address, with the end */
#define CAPTIVE_JOIN_ADDR_MAX 46
/** the number of retries of a store read */
#define CAPTIVE_JOIN_RETRIES 4
/** the debounce: events of one interface closer than this are one edge */
#define CAPTIVE_DEBOUNCE_MS 300
/** the interfaces the debounce remembers */
#define CAPTIVE_DEBOUNCE_SLOTS 16
/** the read jobs that can wait at the same time */
#define CAPTIVE_JOIN_MAX_JOBS 4
/** a store read this slow (ms) is logged and counted */
#define CAPTIVE_JOIN_SLOW_MS 50
/** after a lost routing message the store is read this long after it (ms) */
#define CAPTIVE_RESYNC_MS 100
/** the poll interval when nothing changes, in ms */
#define CAPTIVE_POLL_STEADY_MS 1000
/** after a change the poll is fast for this long, in ms */
#define CAPTIVE_POLL_FAST_MS 5000

/** what an interface is, from its name and flags */
enum captive_if_kind {
	/** a real interface that can carry a lease: en0, em0, wlan0 ... */
	cif_physical = 0,
	/** loopback, point-to-point and software interfaces that are no way
	 * out by themselves: lo, awdl, llw, bridge, ap, feth, zt ... */
	cif_virtual,
	/** a tunnel: utun, gif, stf, ipsec, ppp, tun, wg ... */
	cif_tunnel
};

/**
 * What kind of interface is this. By name (the name is a prefix and then
 * only digits: "ap1" is access point, "apple0" is not), and, if the flags
 * are known, loopback is virtual and point-to-point is a tunnel.
 * @param name: the interface name; NULL or empty is virtual.
 * @param flags: the IFF_ flags.
 * @param have_flags: 1 if flags are known.
 * @return the kind.
 */
enum captive_if_kind captive_if_kind(const char* name, unsigned int flags,
	int have_flags);

/** what a network gave on one interface (all text: "" is absent) */
struct captive_lease {
	/** the interface name, "" if unknown */
	char ifname[CAPTIVE_IFNAME_MAX];
	/** the interface number, 0 if unknown */
	unsigned int ifindex;
	/** the store service id this came from, "" if none */
	char service[48];
	/** the store had the IPv4, DNS and DHCP entities of the service */
	int have_ipv4, have_dns, have_dhcp;
	/** our address */
	char addr[CAPTIVE_JOIN_ADDR_MAX];
	/** the router */
	char router[CAPTIVE_JOIN_ADDR_MAX];
	/** the DHCP server identifier (option 54) */
	char server_id[CAPTIVE_JOIN_ADDR_MAX];
	/** all DNS servers, in the order of the lease */
	char servers[CAPTIVE_JOIN_MAX_SERVERS][CAPTIVE_JOIN_ADDR_MAX];
	/** the port of each, if captive join gave one, else 0 (53) */
	int server_port[CAPTIVE_JOIN_MAX_SERVERS];
	/** how many */
	int num_servers;
	/** DHCP option 114 as the bytes the server sent, 0 bytes if none */
	unsigned char opt114[CAPTIVE_JOIN_OPT114_MAX];
	/** its length */
	int opt114_len;
};

/** one read of the network store */
struct captive_snapshot {
	/** the interface of the default route ("" if none or not known) */
	char default_if[CAPTIVE_IFNAME_MAX];
	/** the leases of the services that have an IPv4 entity */
	struct captive_lease lease[CAPTIVE_JOIN_MAX_LEASES];
	/** how many */
	int num;
};

/** where an edge came from */
enum captive_join_source {
	/** the routing socket */
	cjs_route = 0,
	/** the poll timer */
	cjs_poll,
	/** unbound-control captive join */
	cjs_command,
	/** the store read after the kernel dropped routing messages */
	cjs_resync
};

/** a join edge: what was read, for the decision and the log line */
struct captive_join_info {
	/** the lease; fields that were not read are "" */
	struct captive_lease lease;
	/** the interface of the default route, "" if not known */
	char default_if[CAPTIVE_IFNAME_MAX];
	/** where it came from */
	enum captive_join_source source;
	/** store reads made, 0 if there is no store or none was needed */
	int tries;
	/** ms from the event to the end of the reads */
	int read_ms;
	/** the lease was not complete in the store when the reads ended */
	int incomplete;
	/** the default interface was not the same in all reads of the job
	 * (the global key of the store lags behind the service keys) */
	int default_changed;
};

/** what the join window would do for an edge */
enum captive_join_verdict {
	/** open the window and hold all but the probe names */
	cjv_open = 0,
	/** the same, and the lease has no DNS servers: probe names from the
	 * cache only */
	cjv_open_no_servers,
	/** the interface of the default route is a tunnel: no window */
	cjv_tunnel,
	/** the default route leaves through another physical interface than
	 * the lease's: no window */
	cjv_secondary
};

/** DHCP option 114 (RFC 8910) as read */
enum captive_opt114 {
	/** not sent */
	cjo_none = 0,
	/** the URN that says the network is not captive */
	cjo_unrestricted,
	/** a URI of the portal API */
	cjo_uri,
	/** bytes that are no URI */
	cjo_invalid
};

/**
 * Parse DHCP option 114. A URI is printable ASCII without a space, and
 * the URN "urn:ietf:params:capport:unrestricted" (any case) means open.
 * @param data: the option data, may be NULL when len is 0.
 * @param len: its length.
 * @param out: the text of a URI is copied here (and "" otherwise).
 * @param outlen: its size.
 * @return the kind.
 */
enum captive_opt114 captive_opt114_parse(const unsigned char* data, int len,
	char* out, size_t outlen);

/**
 * Whether two leases are the same network: the interface, our address,
 * the router and the DHCP server id.
 * @param a: one lease.
 * @param b: the other.
 * @return 1 if the same.
 */
int captive_lease_same(const struct captive_lease* a,
	const struct captive_lease* b);

/**
 * What the join window would do for this edge. A tunnel holding the default
 * route, or the default route leaving through another physical interface,
 * means no window; a virtual default interface (ZeroTier
 * and the like) is no real path and does not stop it.
 * @param info: the edge.
 * @return the verdict.
 */
enum captive_join_verdict captive_join_decide(
	const struct captive_join_info* info);

/**
 * The text of the log line after "captive-join: join edge (log-only): ".
 * @param info: the edge.
 * @param v: the verdict.
 * @param hold_secs: the seconds that the window holds (captive-join-hold).
 * @param buf: the buffer.
 * @param len: its size.
 */
void captive_join_format(const struct captive_join_info* info,
	enum captive_join_verdict v, int hold_secs, char* buf, size_t len);

/**
 * The poll interval now: the configured one while the network is changing
 * (for CAPTIVE_POLL_FAST_MS after a change), CAPTIVE_POLL_STEADY_MS
 * otherwise.
 * @param poll_ms: captive-join-poll.
 * @param now_ms: the time.
 * @param fast_until_ms: when the fast phase ends.
 * @return the interval in ms.
 */
int captive_poll_interval(int poll_ms, long long now_ms,
	long long fast_until_ms);

/** the debounce: when the last event of each interface was */
struct captive_debounce {
	/** the slots */
	struct {
		/** the interface, 0 if the slot is free */
		unsigned int ifindex;
		/** the time of its last event */
		long long last_ms;
	} slot[CAPTIVE_DEBOUNCE_SLOTS];
};

/**
 * An address event of an interface. The first of a burst is an edge, the
 * ones that follow within CAPTIVE_DEBOUNCE_MS of the previous one are
 * absorbed (and extend the burst).
 * @param db: the debounce.
 * @param ifindex: the interface.
 * @param now_ms: the time.
 * @return 1 if this event starts a new burst.
 */
int captive_debounce_event(struct captive_debounce* db, unsigned int ifindex,
	long long now_ms);

/**
 * Forget the burst of an interface: its address was deleted or its link went
 * down, so the next address is new.
 * @param db: the debounce.
 * @param ifindex: the interface.
 */
void captive_debounce_reset(struct captive_debounce* db,
	unsigned int ifindex);

/**
 * Choose where the trigger comes from.
 * @param cfg_mode: CFG_CAPTIVE_TRIG_ (util/config_file.h).
 * @param have_route: the system has a routing socket.
 * @param have_store: the system has a network store.
 * @param degraded: set to 1 if the asked mode is not there, else 0.
 * @return CFG_CAPTIVE_TRIG_ROUTE, _POLL or _COMMAND.
 */
int captive_trigger_resolve(int cfg_mode, int have_route, int have_store,
	int* degraded);

/** 1 if this build can open a routing socket (macOS and the BSDs) */
int captive_trigger_has_route(void);
/** 1 if this build can read a network store (macOS) */
int captive_trigger_has_store(void);

/** what a decoded routing message is */
enum captive_rtm_kind {
	/** not a message the trigger cares about */
	rtm_ignore = 0,
	/** an address was added */
	rtm_addr_new,
	/** an address was removed */
	rtm_addr_del,
	/** the state of an interface changed: flags are set */
	rtm_link,
	/** an interface arrived or left (RTM_IFANNOUNCE, where it exists) */
	rtm_announce,
	/** the kernel dropped routing messages (ENOBUFS): any of them can be
	 * a lost address event */
	rtm_overflow,
	/** truncated, wrong version or garbage */
	rtm_bad
};

/** a decoded routing message */
struct captive_rtm_event {
	/** what it is */
	enum captive_rtm_kind kind;
	/** the interface number */
	unsigned int ifindex;
	/** the interface name if the message carries one, else "" */
	char ifname[CAPTIVE_IFNAME_MAX];
	/** the IFF_ flags (rtm_link) */
	unsigned int flags;
	/** 1 if flags are set */
	int have_flags;
	/** the address family of the address, 0 if none (AF_INET, AF_INET6) */
	int family;
	/** the address as text, "" if none. An IPv6 link-local address has the
	 * scope that macOS embeds in bytes 2 and 3 taken out */
	char addr[CAPTIVE_JOIN_ADDR_MAX];
	/** rtm_announce: the interface left */
	int departed;
};

/**
 * Decode one routing message. No system call: the bytes are all it looks
 * at, so a test can hand it any buffer. Anything that does not fit is
 * rtm_bad, never a read past the end.
 * @param buf: the message.
 * @param len: the bytes read.
 * @param ev: filled in.
 * @return ev->kind.
 */
enum captive_rtm_kind captive_rtm_decode(const unsigned char* buf, size_t len,
	struct captive_rtm_event* ev);

/** reading the network store, or whatever the system has instead */
struct captive_trigger_ops {
	/** fill the snapshot. Returns 1 on success, 0 if the read failed, -1
	 * if there is no store on this system. NULL means -1 */
	int (*snapshot)(void* arg, struct captive_snapshot* snap);
	/** its argument */
	void* arg;
	/** the clock, in the time base of the now_ms the caller gives the
	 * trigger, ms. The trigger takes it after a read returns, to time the
	 * event against the end of the last read. NULL means captive_now_ms */
	long long (*now_ms)(void* arg);
};

/** the IPv6 link-local address of an interface, as text without the scope
 * the system embeds in it (fe80:e::1 is fe80::1 here) */
struct captive_ll {
	/** the interface */
	unsigned int ifindex;
	/** the address */
	char addr[CAPTIVE_JOIN_ADDR_MAX];
};

/** a read that waits for the lease to appear in the store */
struct captive_job {
	/** in use */
	int used;
	/** the interface */
	char ifname[CAPTIVE_IFNAME_MAX];
	/** its number */
	unsigned int ifindex;
	/** the address the kernel announced */
	char kaddr[CAPTIVE_JOIN_ADDR_MAX];
	/** when the event came */
	long long start_ms;
	/** the reads made so far */
	int tries;
	/** a read failed */
	int failed;
	/** when to read next */
	long long due_ms;
	/** the default interface of the last read, "" if none */
	char dflt[CAPTIVE_IFNAME_MAX];
	/** there was a read, so dflt is set */
	int have_dflt;
	/** the default interface changed between two reads */
	int dflt_changed;
};

/** the trigger, owned by worker 0 */
struct captive_trigger {
	/** the shared state, for the counters; may be NULL in a test */
	struct captive* captive;
	/** CFG_CAPTIVE_TRIG_ROUTE, _POLL or _COMMAND, after captive_trigger_
	 * resolve */
	int mode;
	/** captive-join-poll */
	int poll_ms;
	/** the store */
	struct captive_trigger_ops ops;
	/** the debounce */
	struct captive_debounce deb;
	/** the reads that wait */
	struct captive_job job[CAPTIVE_JOIN_MAX_JOBS];
	/** the IPv6 link-local address each interface has now (the last
	 * RTM_NEWADDR of one), to tell the delete of the address of the network
	 * left from a late delete of one that was replaced */
	struct captive_ll ll[CAPTIVE_JOIN_MAX_LEASES];
	/** how many */
	int num_ll;
	/** the leases that were seen, the same-network test */
	struct captive_lease known[CAPTIVE_JOIN_MAX_LEASES];
	/** how many */
	int num_known;
	/** the last poll: the interfaces and leases, for the change test */
	struct captive_snapshot prev;
	/** prev is set */
	int have_prev;
	/** route: when to compare the store with the known leases after a lost
	 * routing message, -1 if never */
	long long resync_ms;
	/** poll: when to read next, -1 if never */
	long long next_poll_ms;
	/** poll: the fast phase ends here */
	long long fast_until_ms;
	/** the last store read failed (a failure is logged once, not on every
	 * poll) */
	int read_failing;
	/** edges seen by this trigger, and the last one's words, for the
	 * status line */
	size_t edges;
	/** the interface of the last edge, its address and the verdict */
	char last[160];
	/** the read time (ms) the last edge logged: from the event to the
	 * end of the last store read */
	int last_read_ms;
	/** the join window: called after each edge has been logged and
	 * counted (the log line and the status line are the trigger's, and
	 * as before); NULL in a test that has no window */
	void (*edge_cb)(void* arg, const struct captive_join_info* info,
		enum captive_join_verdict v);
	/** called when the trigger forgets the lease of an interface: the
	 * link, the address or the interface is gone. Also when the link, the
	 * IPv6 link-local address or the interface goes and no lease is known,
	 * so it can come more than once for a join */
	void (*leave_cb)(void* arg, const char* ifname);
	/** the argument of both */
	void* hook_arg;
};

/**
 * Set the hooks of the join window: what the edge and the leave of an
 * interface lead to. Both may be NULL.
 * @param t: the trigger.
 * @param edge_cb: called after an edge was logged and counted.
 * @param leave_cb: called when the lease of an interface is forgotten, or the
 *	interface is lost with no lease known.
 * @param arg: their argument.
 */
void captive_trigger_set_hooks(struct captive_trigger* t,
	void (*edge_cb)(void*, const struct captive_join_info*,
	enum captive_join_verdict),
	void (*leave_cb)(void*, const char*), void* arg);

/**
 * Create a trigger.
 * @param c: the shared state for the counters, may be NULL.
 * @param mode: CFG_CAPTIVE_TRIG_ROUTE, _POLL or _COMMAND.
 * @param poll_ms: captive-join-poll.
 * @param ops: the store.
 * @return the trigger or NULL on malloc failure.
 */
struct captive_trigger* captive_trigger_create(struct captive* c, int mode,
	int poll_ms, const struct captive_trigger_ops* ops);

/**
 * Delete a trigger.
 * @param t: the trigger, or NULL.
 */
void captive_trigger_delete(struct captive_trigger* t);

/**
 * Remember the leases that are there now, without an edge: the network the
 * daemon starts on is not a join. Counts a failed read.
 * @param t: the trigger.
 * @param now_ms: the time.
 */
void captive_trigger_seed(struct captive_trigger* t, long long now_ms);

/**
 * A decoded routing message (route mode). The caller has filled in the
 * interface name (ifname, from the number) and, for rtm_link, the flags.
 * rtm_addr_new of an IPv4 address of a physical interface starts a read job
 * unless the debounce absorbs it.
 * @param t: the trigger.
 * @param ev: the event.
 * @param now_ms: the time.
 */
void captive_trigger_event(struct captive_trigger* t,
	const struct captive_rtm_event* ev, long long now_ms);

/**
 * When the trigger wants to run next.
 * @param t: the trigger.
 * @param now_ms: the time.
 * @return ms from now (0 if due), or -1 if there is nothing to wait for.
 */
long long captive_trigger_next(struct captive_trigger* t, long long now_ms);

/**
 * Do what is due: the store reads of the jobs, the poll. May raise edges.
 * @param t: the trigger.
 * @param now_ms: the time.
 */
void captive_trigger_run(struct captive_trigger* t, long long now_ms);

/**
 * unbound-control captive join IFACE ADDR ...: an edge by hand, the same
 * function as an automatic one. One store read, if there is a store, for
 * our address, the router and the default route; the servers are the ones
 * given.
 * @param t: the trigger.
 * @param a: the parsed arguments (captive_cmd_join).
 * @param now_ms: the time.
 */
void captive_trigger_join(struct captive_trigger* t, struct captive_args* a,
	long long now_ms);

/**
 * Where the default route leaves now, as captive_join_decide judges it for a
 * join: one store read. A tunnel that comes up on a joined network, and a
 * default route that moves to an interface whose lease is known, raise no
 * edge, so with captive-detect: yes this is asked before the test page is
 * asked again.
 * @param t: the trigger.
 * @param ifname: the interface of the join.
 * @return cjv_tunnel, cjv_secondary (another physical interface), or cjv_open:
 *	neither. That is also the answer for a virtual interface, no default
 *	route, no name in ifname, no store, a failed read and no memory.
 */
enum captive_join_verdict captive_trigger_path(struct captive_trigger* t,
	const char* ifname);

/**
 * Whether the interface of a join still has the lease of that join, and where
 * the default route leaves now, both from one store read. The trigger forgets
 * a lease when the interface leaves its network, and an interface that lost
 * only its IPv6 link-local address keeps the lease with no new edge, so the
 * caller keeps the lease of the edge. Nothing is remembered and no edge is
 * raised: the next join is an edge, also of the same network.
 * @param t: the trigger.
 * @param lease: the lease of the join edge.
 * @param v: as captive_trigger_path, cjv_open when 0 is returned.
 * @return 1 if the store has it, all there and the same (captive_lease_same).
 *	0 if it is another one, gone or not all there, if the join had no
 *	address or no name, and for no store, a failed read and no memory.
 */
int captive_trigger_same_lease(struct captive_trigger* t,
	const struct captive_lease* lease, enum captive_join_verdict* v);

/**
 * The edge itself: decide, count, log. All three sources end here.
 * @param t: the trigger.
 * @param info: what was read.
 * @return the verdict.
 */
enum captive_join_verdict captive_join_edge(struct captive_trigger* t,
	struct captive_join_info* info);

/**
 * The trigger as one line, without a newline, for unbound-control captive
 * (printed only while captive-join is on).
 * @param t: the trigger.
 * @param route_open: 1 if a routing socket is open.
 * @param timer_set: 1 if the timer exists.
 * @param buf: the buffer.
 * @param len: its size.
 */
void captive_trigger_status(struct captive_trigger* t, int route_open,
	int timer_set, char* buf, size_t len);

/**
 * A monotonic clock in ms (the wall clock if there is none).
 * @return ms.
 */
long long captive_now_ms(void);

#endif /* SERVICES_CAPTIVE_TRIGGER_H */
