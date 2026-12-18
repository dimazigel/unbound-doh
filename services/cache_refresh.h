/*
 * services/cache_refresh.h - refresh popular cache entries before expiry.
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
 * Background refresh of popular message cache entries (cache-refresh:).
 *
 * A bounded popularity table, fed only by client queries from one O(1)
 * hook in the worker, counts how often each (qname, qtype, qclass) is
 * asked, in distinct seconds. New names enter a probation segment and
 * names asked in a second distinct second move to a protected segment,
 * so one-off names evict each other and not established names.
 *
 * A name is active while clients ask for it about once per TTL or more
 * often: its smoothed gap between asks and the time since its last ask
 * are both under cache-refresh-active-factor times its TTL. A timer on
 * the first worker refreshes active names in a window at the end of the
 * TTL, earliest deadline first, one lookup per tick, at most
 * cache-refresh-rate lookups a minute with jittered spacing, at most
 * cache-refresh-max-inflight at once (each for at most 15 seconds). A
 * refresh that cannot go out before the entry expires is dropped, never
 * queued.
 *
 * Every candidate is checked again when it fires: adblock lists (query
 * name, and the CNAME targets and addresses of the cached answer), local
 * zones, downstream auth zones and no-cache forward and stub zones, and
 * the real remaining TTL in the message cache. The refresh queries go
 * through the mesh directly and never reach the hook, so they cannot
 * raise the popularity of a name. A name no client asked for in
 * cache-refresh-idle seconds is dropped.
 *
 * Locking: one leaf lock guards the table, the trees, the slots and the
 * counters. No other lock is taken while it is held. Entries are freed
 * only under the lock and never while worker 0 has pinned them (busy).
 */

#ifndef SERVICES_CACHE_REFRESH_H
#define SERVICES_CACHE_REFRESH_H
#include "util/locks.h"
#include "util/rbtree.h"
struct config_file;
struct module_env;
struct query_info;
struct local_zones;
struct comm_timer;
struct ub_randstate;
struct adblock;
struct adb_regex_scratch;

/** maximum number of in-flight slots (cache-refresh-max-inflight cap) */
#define CR_MAX_SLOTS 64
/** the ranges of the cache-refresh settings, as documented and as the
 * config parser checks them; unbound-control set_option does not check,
 * the refresher clamps a value outside and logs a warning */
#define CR_RATE_MAX 6000
#define CR_NAMES_MIN 16
#define CR_NAMES_MAX 1000000
#define CR_HITS_MAX 65535
#define CR_LEAD_MAX 50
#define CR_FACTOR_MAX 100
/** the smallest idle time and half-life, seconds */
#define CR_TIME_MIN 60
/** the largest idle time, half-life, warm interval and quiet time: a
 * year, seconds */
#define CR_TIME_MAX 31536000
#define CR_REFILL_MAX 1000000
/** seconds a refresh may hold its in-flight slot */
#define CR_SLOT_DEADLINE 15
/** entries with a shorter full TTL are never refreshed */
#define CR_MIN_TTL 20
/** the refresh window is never shorter than this, seconds */
#define CR_MIN_LEAD 10
/** fixed point unit of the score: one client ask */
#define CR_SCORE_ONE 1024
/** hash bins walked by the idle drop per tick */
#define CR_IDLE_BINS_PER_TICK 256
/** hash bins walked per tick by the re-mark after a change of
 * cache-refresh-always (fast_reload, set_option) */
#define CR_REMARK_BINS_PER_TICK 4096
/** pending entries drained per tick */
#define CR_DRAIN_PER_TICK 256
/** due entries promoted per tick */
#define CR_PROMOTE_PER_TICK 64
/** due rechecks (a client miss was in flight) moved to the pending
 * list per tick; they do not use up CR_PROMOTE_PER_TICK, so a burst of
 * new names does not hold back the window openings behind them */
#define CR_RECHECK_PER_TICK 1024
/** ready heads looked at (late drops) per tick */
#define CR_LATE_PER_TICK 8
/** rechecks of a name whose client miss is probably in flight */
#define CR_MAX_TRIES 3
/** how long after a client ask the scheduler keeps looking (every 2 s)
 * for the first answer of a name that takes warm refreshes but whose TTL
 * is not known yet: a slow lookup is stored after the ask */
#define CR_FIRST_WAIT 30
/** longest timer sleep, seconds */
#define CR_MAX_SLEEP 60
/** longest timer sleep with more than one thread, seconds */
#define CR_MT_SLEEP 2
/** first backoff after a failed refresh, seconds */
#define CR_BACKOFF_FIRST 30
/** longest backoff after failed refreshes, seconds, when the spare tier
 * is off (cache-refresh-warm-interval: 0); otherwise the longest
 * backoff is the warm interval */
#define CR_BACKOFF_MAX 900
/** the always floor: at most one overdue always name a minute pre-empts
 * the active tier, seconds */
#define CR_FLOOR_EVERY 60
/** cr_pick's spare value when the always floor took the candidate */
#define CR_SPARE_FLOOR 2
/** the late window (a name stock prefetch covers) opens at least this
 * many seconds before the expiry */
#define CR_LATE_LEAD 3
/** outcomes the circuit breaker remembers */
#define CR_BR_RING 20
/** consecutive recorded failures that open the breaker */
#define CR_BR_CONSEC 5
/** recorded failures of the last CR_BR_RING that open the breaker */
#define CR_BR_OF_RING 10
/** first pause of the open breaker, seconds */
#define CR_BR_PAUSE_FIRST 30
/** longest pause of the open breaker, seconds */
#define CR_BR_PAUSE_MAX 900
/** the ramp after a backoff doubles the rate this often, seconds */
#define CR_RAMP_STEP 30
/** ready entries the probe choice looks at */
#define CR_PROBE_LOOK 8
/** the refill entries looked at for a probe that is not an always name */
#define CR_PROBE_LOOK_REFILL 256
/** closed this long since its last recovery, a breaker takes the shortest
 * pause again at its next opening: an upstream that comes and goes keeps its
 * long pauses, seconds */
#define CR_BR_CALM 900
/** breaker epochs in a row in which a name may fail and still count
 * for the breaker; after that it is dead until a success (decision A2):
 * it never counts and is not the probe (but see CR_DEAD_PROBE_EVERY);
 * it keeps its own backoff. A failure without any reply, while its servers
 * answered nobody else, is the network's and does not raise the number (A9) */
#define CR_DEAD_EPOCHS 2
/** a half-open group other than the default with no name but dead ones, or
 * ones the refresher would never fetch, probes the dead one that failed
 * longest ago, at most once in this time, and once at each wake or flush of
 * the infra cache (decisions A5, A8), seconds */
#define CR_DEAD_PROBE_EVERY CR_BR_PAUSE_MAX
/** how soon the table is walked again for a timed probe (cr_dead_pick) when
 * a name that is not dead holds it off, or there is none to send, or the
 * query could not be sent;
 * also how long after a start the first one goes out (a restart loop sends
 * at most one in this time), seconds */
#define CR_DEAD_WAIT 60
/** names of a timed probe passed over at fire time (blocked, local, a lookup
 * failed lately) before the next look waits CR_DEAD_WAIT, or CR_DEAD_PROBE_EVERY
 * if all were dead, and blocked or local */
#define CR_DEAD_SKIPS 8
/** cr_pick_groups, cr_fire: the timed probe of a group with no due name
 * (cr_dead_pick): a name that is not dead (A8), or a dead one (A5) */
#define CR_PROBE_DEAD 2
/** a tick this much later than planned is a forward clock jump, s */
#define CR_JUMP_MARGIN 60
/** seconds an entry stamp may lie ahead of now (clocks are per thread)
 * before it is taken for a backward clock step and clamped */
#define CR_SKEW 60
/** a backward clock step smaller than this is thread clock skew, s */
#define CR_STEP_MIN 5
/** upstream groups: 0 the default, 1..CR_GROUPS-2 keyed by their
 * servers, CR_GROUPS-1 the overflow group (design 35.3) */
#define CR_GROUPS 16
/** the default group: no forward or stub zone, the root zone, or a zone
 * with the same servers as the root zone */
#define CR_GROUP_DEFAULT 0
/** the overflow group: every server set past the keyed slots shares
 * it; never the default */
#define CR_GROUP_OTHER (CR_GROUPS-1)
/** hash bins the regroup walk after a change of the forwards or the
 * hints does per tick */
#define CR_REGROUP_BINS_PER_TICK 512
/** the longest sleep between ticks while a regroup walk is in progress,
 * seconds: an idle refresher would otherwise walk 512 bins a minute */
#define CR_REGROUP_SLEEP 1
/** picks a tick may make when a pick only moves to its new upstream
 * group at fire time (nothing sent) */
#define CR_PICK_TRIES 4
/** cr_fire: a CNAME name held for its target's group (35.13) */
#define CR_FIRE_HELD 2
/** cr_entry.ogrp: a name of another group whose cached answer is a
 * CNAME into a name of the default group (35.14) */
#define CR_OGRP_DEFAULT 0xff
/** cr_entry.ogrp: a default name whose cached answer is a CNAME into a
 * zone with other servers, but no group has that key (no name of it is
 * tracked, or the table overflowed) (35.14) */
#define CR_OGRP_KEYED 0xfe

/** circuit breaker states (refresh.state) */
enum cr_br_state {
	/** refreshes go out at the full rate */
	CR_BR_CLOSED = 0,
	/** paused after systemic failures, until br.until */
	CR_BR_OPEN,
	/** one probe may go out, nothing else until it ends */
	CR_BR_HALF_OPEN,
	/** the probe succeeded after a backoff: the rate ramps up */
	CR_BR_RAMP
};

/** why a ready entry was dropped late */
enum cr_late_cause {
	/** the rate, the spacing or one issue per tick: the budget */
	CR_LATE_BUDGET = 0,
	/** the in-flight cap was full (a slow upstream) */
	CR_LATE_INFLIGHT,
	/** the breaker was not closed, or a quiet pause or clock jump */
	CR_LATE_BREAKER,
	/** the window passed between two ticks (not a budget problem) */
	CR_LATE_MISSED
};

/** where an entry is filed */
enum cr_where {
	/** not filed: waits for a client ask (or not yet drained) */
	CR_NONE = 0,
	/** in the due tree, waits for tkey */
	CR_DUE,
	/** in the ready tree, its window is open, key is its deadline
	 * (a refill: after the others, keyed at its promotion) */
	CR_READY,
	/** a refresh for it is in flight; in no tree */
	CR_INFLIGHT,
	/** in the spare tree: its warm slot (or refill turn) has come, it
	 * waits for a slot the active tier leaves free */
	CR_SPARE
};

/** classes of the spare tree, in issue order */
enum cr_class {
	/** refill after a start or a reload that cleared the cache */
	CR_CLS_REFILL = 0,
	/** under cache-refresh-always */
	CR_CLS_ALWAYS = 1,
	/** every other tracked name */
	CR_CLS_OTHER = 2
};

/** on the pending list, worker 0 (re)evaluates it */
#define CRF_PENDING      0x0001
/** worker 0 works on it with the lock released: never freed */
#define CRF_BUSY         0x0002
/** in the protected LRU segment */
#define CRF_PROTECTED    0x0004
/** refreshed successfully at least once (last_refresh is valid) */
#define CRF_EVER         0x0008
/** a fresh store is expected: measure ttl_full at the next peek */
#define CRF_MEASURE      0x0010
/** last classified as active */
#define CRF_TIER_ACTIVE  0x0020
/** last seen absent or expired, or dropped late */
#define CRF_SEEN_STALE   0x0040
/** its answer was blocked on the reply side */
#define CRF_BLOCKED      0x0080
/** a client asked while its cached answer was absent or expired and its
 * upstream group was not closed: the client's answer, once stored, may
 * end the group's pause (35.5). Cleared when a usable answer is seen */
#define CRF_GMISS        0x0100
/** ttl_full measured, not estimated */
#define CRF_TTL_MEASURED 0x0200
/** filed with no cached entry: refetch, no late check */
#define CRF_REFILL       0x0400
/** filed in due only to be peeked again */
#define CRF_RECHECK      0x0800
/** its window opened during a quiet pause: at the resume it is spread
 * up to its expiry, not sent with the rest of the backlog */
#define CRF_HELD         0x1000
/** the clock epoch of last_hit: it differs from the epoch of the
 * refresher after a backward clock step */
#define CRF_EPOCH        0x2000
/** under cache-refresh-always (min-hits 1, warm refreshes whatever the
 * rank); set when worker 0 looks at the entry */
#define CRF_ALWAYS       0x4000
/** stock prefetch covers it: the window opens at the very end, so that
 * prefetch goes first */
#define CRF_LATE_WINDOW  0x8000
/** refill class after a start or a reload: fetched in score order once,
 * whatever its warm slot and its last refresh */
#define CRF_REFILL_EV    0x10000
/** in the always LRU segment (an always name, set with CRF_ALWAYS by
 * cr_always_mark): no other name pushes it out, only the idle limit
 * drops it (or a table of always names only) */
#define CRF_ALWAYS_LRU   0x20000
/** the last cached answer seen for it was positive (cr_peek.positive),
 * kept while the cache has none (a reload that cleared it, an
 * eviction) or it cannot be told (cr_peek.unsure): a refresh no client
 * asked for does not store a negative answer over it */
#define CRF_POSITIVE     0x40000
/** a refresh of it failed since its last success (a failed answer or a
 * timeout, recorded by the breaker or not): its failure history for the
 * breaker (A2) and the probe choice. A skip because a client's lookup
 * failed lately, or a kept negative answer, raise fails (the backoff)
 * but not this */
#define CRF_RFAIL        0x80000
/** refreshed successfully, no client ask since: the next ask before its
 * expiry counts as useful (num.refresh.useful_*) */
#define CRF_USEFUL       0x100000
/** that refresh was from the spare tier (with CRF_USEFUL) */
#define CRF_USE_SPARE    0x200000
/** the group's own servers answered a lookup of the name from the
 * network (NOERROR, with its own record) after the pause of its group
 * began (cache_refresh_answered); cleared by the drain's next look */
#define CRF_NETOK        0x400000
/** its cached answer may not be from its zone's own servers: a client's
 * lookup used the fallback of forward-first or stub-first
 * (cache_refresh_fell_back, or the drain sees it in the cached answer). It
 * proves nothing about the group, and is fetched again, until a refresh, or
 * a client's lookup, got an answer of the zone's own servers. Not in the state
 * file */
#define CRF_FALLBACK     0x800000
/** passed over at fire time as local or as blocked by its query name, and no
 * client query for it came here since, nor a full reload (fast_reload and
 * local_zone_remove do not clear it): it is not fetched, so it is no
 * candidate for a timed probe (cr_dead_pick) and does not hold one off. Not
 * in the state file */
#define CRF_NOFETCH      0x1000000

/** state file: the flags it keeps, its own bit values (file format v1) */
#define CR_FILE_BLOCKED  0x01
/** state file: refreshed successfully at least once (CRF_EVER) */
#define CR_FILE_EVER     0x02
/** state file: ttl_full measured (CRF_TTL_MEASURED) */
#define CR_FILE_MEASURED 0x04
/** state file: the last answer seen was positive (CRF_POSITIVE) */
#define CR_FILE_POSITIVE 0x08
/** state file: a refresh failed since the last success (CRF_RFAIL) */
#define CR_FILE_RFAIL    0x10
/** state file: every flag bit it knows */
#define CR_FILE_FLAGS    0x1f
/** state file: longest line read, longer ones are skipped */
#define CR_FILE_LINE     1536
/** seconds between two writes of the state file by the scheduler */
#define CR_SAVE_EVERY    1800
/** seconds between two tries to read a state file that could not be
 * opened (other than missing) */
#define CR_LOAD_RETRY    60
/** state file write: room for names added between sizing and copy */
#define CR_WRITE_SLACK   64
/** seconds between two summary lines (statistics-interval when it is
 * set and shorter) */
#define CR_SUMMARY_EVERY 3600
/** summary: a failure share above this, in percent, gives a warning */
#define CR_WARN_FAIL_PCT 5
/** summary: no warning with fewer finished refreshes than this in the
 * period (a short reload or exit period, a quiet hour) */
#define CR_WARN_MIN_DONE 20

/** one tracked name */
struct cr_entry {
	/** hash chain */
	struct cr_entry* hnext;
	/** probation or protected LRU list, by last ask */
	struct cr_entry* lru_prev;
	/** probation or protected LRU list, by last ask */
	struct cr_entry* lru_next;
	/** pending list, doubly linked */
	struct cr_entry* pend_prev;
	/** pending list, doubly linked */
	struct cr_entry* pend_next;
	/** node in the due, the ready or the spare tree; key is this entry */
	rbnode_type node;
	/** tree key: due time or deadline. Written only by worker 0,
	 * under the lock, while the entry is in no tree */
	time_t tkey;
	/** spare tree key: decayed score when it entered the tree. Written
	 * only while the entry is in no tree */
	uint32_t rank;
	/** spare tree key: enum cr_class. Written only while in no tree */
	uint8_t cls;
	/** a cached answer that is a CNAME into a name of another upstream
	 * group, set at each fire: that group's slot index (1 or more),
	 * CR_OGRP_DEFAULT if the target is the default's (the name is in
	 * another group), CR_OGRP_KEYED for a default name whose target
	 * has no group, else 0. Such a name is held while the target's
	 * group is paused, and its late drops are charged by the target
	 * (35.13, 35.14). A reused slot is corrected by the next fire */
	uint8_t ogrp;
	/** next warm slot: last refresh + warm x U[0.75,1.25], a new name
	 * warm x U[0.5,1.0]; 0 if not set yet */
	time_t next_spare;
	/** when it entered the spare tree, for the spread of a wake's
	 * backlog */
	time_t spare_since;
	/** when its current wait for a warm refresh began: the first time
	 * it entered the spare tree since it was last issued, kept across
	 * the re-spread of a wake; 0 if not waiting. Orders the always
	 * class, for the always floor. Written only while in no tree */
	time_t wait_since;
	/** last client ask */
	time_t last_hit;
	/** when the score was last decayed */
	time_t score_time;
	/** expiry of the cached entry at the last peek */
	time_t deadline;
	/** last successful refresh, valid with CRF_EVER */
	time_t last_refresh;
	/** never issued before this time (failure backoff), 0 if none */
	time_t retry_at;
	/** when its last attempt failed (or its turn as a dead name's probe
	 * was passed over): the dead names of a group are probed in this
	 * order, oldest first (A5). 0 if none; negative for a failure from
	 * the state file, which does not keep the time */
	time_t fail_time;
	/** client asks, fixed point (CR_SCORE_ONE), decayed by half-life */
	uint32_t score;
	/** smoothed seconds between asks (EWMA 1/4), 0 if unknown */
	uint32_t gap;
	/** full TTL of the cached entry, 0 if unknown */
	uint32_t ttl_full;
	/** hash, query_info_hash() as for the message cache */
	uint32_t hash;
	/** generation of the slot of its refresh, valid while in flight */
	uint32_t slot_gen;
	/** client asks in distinct seconds, saturating */
	uint16_t hits;
	/** query type */
	uint16_t qtype;
	/** query class */
	uint16_t qclass;
	/** CRF_ flags */
	uint32_t flags;
	/** CD bit, kept only for AAAA, as query_info_hash does */
	uint8_t cd;
	/** enum cr_where */
	uint8_t where;
	/** failed refreshes since the last success, saturating */
	uint8_t fails;
	/** rechecks while a client miss is in flight */
	uint8_t tries;
	/** the breaker ring generation of its last failure */
	uint8_t fail_epoch;
	/** breaker epochs in which it failed since its last success,
	 * saturating at CR_DEAD_EPOCHS (then it is dead) */
	uint8_t fail_epochs;
	/** its upstream group, an index into cr->grp. Written only while
	 * it is in no tree (or in flight), under the lock */
	uint8_t grp;
	/** length of qname */
	uint8_t qname_len;
	/** query name, wire format; allocated with the entry */
	uint8_t qname[1];
};

/** one in-flight refresh; holds a copy of the key, not a pointer */
struct cr_slot {
	/** generation, 0 if the slot is free */
	uint32_t gen;
	/** when it was issued */
	time_t started;
	/** key copy: hash */
	uint32_t hash;
	/** key copy: type */
	uint16_t qtype;
	/** key copy: class */
	uint16_t qclass;
	/** key copy: CD bit */
	uint8_t cd;
	/** issued from the spare tier (warm, refill, always), for the
	 * outcome counters by tier */
	uint8_t spare;
	/** key copy: name length */
	uint8_t qname_len;
	/** the upstream group it was issued for */
	uint8_t grp;
	/** the generation of that group when it was issued */
	uint32_t ggen;
	/** the group key of the CNAME target's upstream when the cached
	 * answer is a CNAME into a name with another upstream (ochain), 0
	 * for the default; 0 without ochain (35.12, 35.14) */
	uint32_t okey;
	/** the cached answer was a CNAME into a name whose upstream group
	 * differs from the name's own: a failure is routed by
	 * cr_slot_failed_chain (35.14) */
	uint8_t ochain;
	/** the probe of a dead name (A5) */
	uint8_t dead;
	/** with dead: the entry was of the refill class; given back when the
	 * probe does not succeed, as wait_since */
	uint8_t refill;
	/** the cached answer was a CNAME chain that stays inside the name's
	 * upstream: its later hops are the group's own too, so an answer to
	 * the first one proves nothing about the failure (hop is not used) */
	uint8_t ichain;
	/** the group's own servers answered the first hop with a CNAME
	 * (cache_refresh_first_hop) */
	uint8_t hop;
	/** a query for the name itself was sent to a server
	 * (cache_refresh_first_hop) */
	uint8_t asked;
	/** it joined a lookup in progress, that may have taken the first hop
	 * from the cache */
	uint8_t joined;
	/** a timed probe (cr_dead_pick) of a name that is not dead (A8) */
	uint8_t timed;
	/** the name is forwarded: also in the default group it shares its
	 * servers with others (cr_slot_outcome_failed) */
	uint8_t fwd;
	/** a server replied to the query for the name itself, with whatever
	 * (cache_refresh_replied) */
	uint8_t replied;
	/** with dead: dead_wake of the group before the issue; put back, as
	 * dead_next, when no query went out */
	uint8_t dead_wake;
	/** with dead: dead_next of the group before the issue */
	time_t dead_next;
	/** with dead: nothing was cached for the name at the issue (the
	 * refill counter) */
	uint8_t empty;
	/** with dead: the server address it asked (cache_refresh_first_hop),
	 * length 0 if none */
	struct sockaddr_storage addr;
	/** length of addr */
	socklen_t addrlen;
	/** with dead: wait_since of the entry before the issue */
	time_t wait_since;
	/** key copy: name */
	uint8_t qname[256];
};

/** numeric settings, copied from the config */
struct cr_settings {
	/** refresh lookups per minute */
	int rate;
	/** in-flight cap */
	int max_inflight;
	/** client asks, distinct seconds, before refreshing */
	int min_hits;
	/** window, percent of the TTL */
	int lead;
	/** seconds without a client ask before a drop */
	time_t idle;
	/** score half-life, seconds */
	time_t half_life;
	/** active factor */
	int factor;
	/** stock prefetch is on */
	int prefetch;
	/** num-threads */
	int threads;
	/** cache-min-ttl, for the ttl_full clamp */
	int min_ttl;
	/** cache-max-ttl, for the ttl_full clamp */
	int max_ttl;
	/** seconds without a client query before a quiet pause, 0 never */
	time_t quiet;
	/** warm interval of the spare tier, seconds, 0 turns it off */
	time_t warm;
	/** names fetched first after a start or a reload */
	int refill;
};

/** counters, num.refresh.* */
struct cr_stats {
	/** refresh lookups started (new, or joined to one in progress) */
	size_t sent;
	/** finished with an answer (NOERROR, NXDOMAIN, YXDOMAIN) */
	size_t ok;
	/** SERVFAIL (bogus included), REFUSED, or slot timeout */
	size_t fail;
	/** skipped: an adblock list blocks the name or its answer */
	size_t skip_blocked;
	/** skipped: local zone, downstream auth zone, no-cache zone */
	size_t skip_local;
	/** skipped: already renewed by a client or prefetch */
	size_t skip_fresh;
	/** dropped: the window closed before a slot was free (rate) */
	size_t late;
	/** dropped: the window closed while the in-flight cap was full */
	size_t late_inflight;
	/** dropped: the window closed while the breaker was not closed,
	 * during a quiet pause or across a clock jump */
	size_t late_breaker;
	/** times the circuit breaker opened */
	size_t backoff;
	/** a refresh no client asked for got a negative answer (NXDOMAIN,
	 * NODATA) for a positive cached one, which it did not store */
	size_t kept;
	/** of sent: merged into a lookup already in progress */
	size_t joined;
	/** of sent: for a name with nothing in the cache */
	size_t refill;
	/** of ok: issued from the spare tier */
	size_t ok_spare;
	/** of fail: still running after CR_SLOT_DEADLINE seconds */
	size_t timeout;
	/** refused by the mesh (no room, out of memory) or aborted */
	size_t dropped;
	/** an outcome after its slot was released (timed out, aborted) */
	size_t late_outcome;
	/** skipped: a negative or short-TTL answer cached, or a lookup
	 * failed in the last seconds */
	size_t skip_other;
	/** refreshed from the active tier, asked by a client before the
	 * entry expired */
	size_t useful_active;
	/** refreshed from the spare tier, asked by a client before the
	 * entry expired */
	size_t useful_spare;
	/** names evicted because the table was full */
	size_t evicted;
	/** times the breaker of an upstream group other than the default
	 * opened (backoff counts the default's) */
	size_t backoff_group;
	/** of fail: failures in groups other than the default */
	size_t fail_group;
	/** outcomes (ok, kept, fail) in groups other than the default */
	size_t done_group;
	/** pauses of a group ended early by a client answer */
	size_t resumed;
	/** of fail_group: failures of default-group names whose answer is
	 * a CNAME into another group, counted there (35.12) */
	size_t fail_cname;
};

/** the circuit breaker, section 6.1 of the design. Under the lock. */
struct cr_breaker {
	/** enum cr_br_state */
	int state;
	/** recorded outcomes, bit i set for a failure, newest in bit 0 */
	uint32_t ring;
	/** the failures in the ring from names with no failure history
	 * (no failure since their last success); a subset of ring. An
	 * opening with none of them does not double the pause (X2) */
	uint32_t ring_new;
	/** outcomes in the ring, up to CR_BR_RING */
	int ring_n;
	/** consecutive recorded failures, newest first */
	int consec;
	/** a refresh failed behind the CNAME of a name whose own servers
	 * answered, with no success recorded since. Not a recorded failure;
	 * only a flush of the infra cache looks at it */
	int hop_fail;
	/** times it opened without CR_BR_CALM in between: pause 30 s x 2^k */
	int k;
	/** open: end of the pause */
	time_t until;
	/** open or half-open: since when, for the log line */
	time_t since;
	/** when the last ramp started, kept after it: the pauses start over
	 * CR_BR_CALM after it (cr_calm) */
	time_t ramp_start;
	/** half-open after a pause it opened for, also when a wake or the
	 * end of a quiet pause ended that pause: a successful probe spreads
	 * the spare backlog of the outage, from its start (since) */
	int from_open;
	/** half-open: a successful probe starts the ramp (after a backoff,
	 * a clock jump or a quiet pause), not the full rate (start) */
	int ramp_after;
	/** half-open: the slot of the probe in flight, or -1 */
	int probe_slot;
	/** half-open: the generation of that slot */
	uint32_t probe_gen;
	/** state for the pause jitter, xorshift32, never 0 */
	uint32_t seed;
	/** generation of the ring (the breaker epoch), advanced whenever
	 * it is cleared (open, half-open, a probe that succeeded): a
	 * name's failure counts once per epoch, so a name that failed
	 * before an outage counts again when it fails after the recovery,
	 * in at most CR_DEAD_EPOCHS epochs in a row */
	uint8_t epoch;
};

/** an upstream group: the names that resolve through the same servers,
 * with their own circuit breaker and trees (design 35). Under the lock */
struct cr_group {
	/** the group key (35.1); 0 for the default and the overflow group */
	uint32_t key;
	/** bumped when the slot gets a new key: an outcome issued for an
	 * older use is dropped */
	uint32_t ggen;
	/** in use: the default always, the others while members > 0 or a
	 * refresh is in flight for it */
	int used;
	/** entries whose grp is this group */
	size_t members;
	/** refreshes in flight that were issued for this group */
	int inflight;
	/** the breaker; the default's is cr->br */
	struct cr_breaker* br;
	/** the ready tree; the default's is cr->ready */
	rbtree_type* ready;
	/** the spare tree; the default's is cr->spare */
	rbtree_type* spare;
	/** start of the spread of a recovery backlog; the default's is
	 * cr->spread_at */
	time_t* spread_at;
	/** length of that spread; the default's is cr->spread_span */
	time_t* spread_span;
	/** storage of br for the other groups */
	struct cr_breaker br_own;
	/** storage of ready for the other groups */
	rbtree_type ready_own;
	/** storage of spare for the other groups */
	rbtree_type spare_own;
	/** storage of spread_at for the other groups */
	time_t spread_at_own;
	/** storage of spread_span for the other groups */
	time_t spread_span_own;
	/** ramp sub-cap: wall clock (ms) of its last issue, -1 if none */
	long long last_issue_ms;
	/** ramp sub-cap: its issues in the current rate minute */
	int minute_count;
	/** refreshes issued for it */
	size_t sent;
	/** its successful outcomes (ok and kept) */
	size_t ok;
	/** its failed outcomes */
	size_t fail;
	/** times it opened */
	size_t opens;
	/** pauses ended by a client answer */
	size_t resumed;
	/** its late drops */
	size_t late;
	/** the probe of a dead name (A5): not before this time,
	 * CR_DEAD_PROBE_EVERY after the last one */
	time_t dead_next;
	/** but at once after a wake: set by a forward clock jump, the end
	 * of a quiet pause and a flush of the infra cache, used up by the next
	 * timed probe (cr_dead_pick), also one of a name that is not dead, so
	 * a burst of them gives one */
	int dead_wake;
	/** the table is not walked for a timed probe before this time */
	time_t dead_look;
	/** names of a timed probe passed over at fire time since the last one
	 * or the last round of CR_DEAD_SKIPS */
	int dead_skips;
	/** one of them was not dead, or a lookup for it failed lately */
	int dead_lately;
	/** the server address that the last failed one asked; the next one
	 * asks the address after it (iter_refresh_turn), so that a server
	 * that is silent or refuses does not use up every one (A10) */
	struct sockaddr_storage dead_addr;
	/** length of dead_addr, 0 if none failed */
	socklen_t dead_addrlen;
	/** the last one was not sent, and that was logged at VERB_OPS */
	int dead_unsent;
	/** when its servers last replied to a refresh, or (not for the
	 * default, whose names need not be forwarded) answered the lookup of
	 * a client for a tracked name */
	time_t heard;
	/** its outage, or the probe of a wake, is over: the next tick fetches
	 * its expired names again (cr_sweep) */
	int sweep;
	/** the first zone seen with this key, wire format */
	uint8_t zone[256];
	/** length of zone, 0 if none */
	uint8_t zone_len;
	/** another zone with the same key was seen */
	uint8_t multi;
};

/** the refresher; lives in struct daemon, survives reloads */
struct cache_refresh {
	/** leaf lock, guards everything except the worker-0-only part */
	lock_basic_type lock;
	/** settings */
	struct cr_settings set;
	/** hash bins, a power of two >= max_names */
	struct cr_entry** bins;
	/** number of bins */
	size_t nbins;
	/** number of entries */
	size_t count;
	/** maximum number of entries */
	size_t max_names;
	/** entries in the protected segment */
	size_t n_protected;
	/** probation segment, most recent first */
	struct cr_entry* prob_head;
	/** probation segment tail */
	struct cr_entry* prob_tail;
	/** protected segment, most recent first */
	struct cr_entry* prot_head;
	/** protected segment tail */
	struct cr_entry* prot_tail;
	/** always segment (CRF_ALWAYS_LRU), most recent first */
	struct cr_entry* al_head;
	/** always segment tail */
	struct cr_entry* al_tail;
	/** pending list head */
	struct cr_entry* pend_head;
	/** entries waiting for a time, by (tkey, pointer) */
	rbtree_type due;
	/** active entries whose window is open, by (deadline, pointer) */
	rbtree_type ready;
	/** entries whose warm slot or refill turn has come, by (class,
	 * rank descending, pointer); only due entries are in it */
	rbtree_type spare;
	/** cache-refresh-always domains, a name tree, or NULL; swapped
	 * under the lock */
	rbtree_type* always;
	/** hash bins the re-mark after a change of the always list still
	 * has to walk, 0 if none runs */
	size_t remark_left;
	/** the next bin of that re-mark */
	size_t remark_cursor;
	/** state for the warm slot and refill spread jitter, xorshift32,
	 * never 0; its own sequence, so the other jitters repeat as before */
	uint32_t wseed;
	/** last issue of the always floor */
	time_t last_floor;
	/** in-flight slots */
	struct cr_slot slots[CR_MAX_SLOTS];
	/** slots in use */
	int inflight;
	/** slots in use for a group other than the default: issued for one,
	 * or for a default name whose answer is a CNAME into a name with
	 * another upstream (ochain, also one with no group of its own).
	 * They may hold at most max_inflight-1 slots while the default has
	 * names, so the default always has one (35.13, 35.14) */
	int inflight_keyed;
	/** last generation handed out */
	uint32_t gen_next;
	/** counters */
	struct cr_stats st;
	/** entries that could not be filed in a tree, a key given twice:
	 * cannot happen (tested by the unit tests) */
	size_t dup_keys;
	/** the circuit breaker */
	struct cr_breaker br;
	/** the counters at the last resetting stats command; st itself
	 * only grows */
	struct cr_stats st_base;
	/** the counters at the last summary line */
	struct cr_stats sum_base;
	/** state file name as the running process opens it (the chroot
	 * stripped), or NULL for none. Set while no worker runs */
	char* state_file;
	/** the state file was read (or there is none); once per process
	 * and file name */
	int loaded;
	/** the next read goes into a table that was filled before (a
	 * reload named another file): a name already tracked keeps the
	 * larger score, not the sum. Main thread at reload, then worker 0 */
	int reread;
	/** the last read of the state file failed (it exists, but could
	 * not be opened): the next try is not before this time; 0 if
	 * none. Worker 0, or the main thread while no worker runs */
	time_t load_retry;
	/** last write of the state file, 0 if none */
	time_t last_save;
	/** seconds between summary lines */
	time_t summary_every;
	/** start of the current summary period, -1 before the first tick */
	time_t sum_start;
	/** worker 0's served-expired answer counts over 10 min, 1 h, 2 h
	 * past expiry: the raw values last given (its statistics, reset
	 * by stats commands and statistics-interval) */
	long long stale_last[3];
	/** the same, summed from the increases, never reset */
	long long stale_cur[3];
	/** stale_cur at the last summary */
	long long stale_base[3];
	/** state for the timer and window jitter, xorshift32, never 0;
	 * seeded from the start time, so a replay repeats */
	uint32_t jseed;
	/** the effective active factor x 100: the configured factor is the
	 * ceiling, lowered while the rate cannot keep up (section 6.2) */
	int factor_eff;
	/** last client query of any name, for the quiet pause */
	time_t last_client;
	/** a quiet pause is on: nothing is issued */
	int quiet_on;
	/** a client query ended the quiet pause: the next tick logs it */
	int resume_note;
	/** last tick of the scheduler, 0 before the first */
	time_t last_tick;
	/** the planned time of the next tick, seconds, 0 if not armed; a
	 * client query long after it means a forward clock jump */
	time_t armed_s;
	/** last forward clock jump: no gap sample spans it */
	time_t last_jump;
	/** the latest time seen by a client query or a tick: one that
	 * lies further ahead of now than CR_STEP_MIN is a backward step */
	time_t stamp_hi;
	/** the clock epoch, 0 or CRF_EPOCH, flipped by a backward step:
	 * no gap sample spans the step */
	uint32_t epoch;
	/** last end of a quiet pause or clock jump: an expired entry is
	 * fetched again only after a client asked for it since */
	time_t resume_at;
	/** the spare entries that waited since before spread_at (the end
	 * of a quiet pause, a clock jump, or the recovery from a breaker
	 * pause) get new slots spread over spread_span seconds (1.5 times
	 * the pause, the sleep or the outage, at most warm/2): the backlog
	 * does not go out at once */
	time_t spread_at;
	/** the length of that spread */
	time_t spread_span;
	/** when the quiet pause started */
	time_t quiet_since;
	/** cafe mode (unbound-control captive) holds the refresher: the
	 * quiet pause is on and stays on until this time; 0 if not held.
	 * When it passes, the pause is an ordinary quiet pause */
	time_t hold_until;
	/** the upstream groups (design 35); grp[0] is the default, its
	 * breaker and trees are br, ready, spare, spread_at, spread_span */
	struct cr_group grp[CR_GROUPS];
	/** groups in use, the default included */
	int ngroups_used;
	/** the key of the group that probed last in the round-robin of
	 * the probes (35.6); the next is the one with the next key */
	uint32_t probe_rr_key;
	/** the regroup walk: hash bins still to look at, 0 if none runs */
	size_t regroup_left;
	/** the next bin of the regroup walk */
	size_t regroup_cursor;
	/** the walk runs for a change of the forwards or hints seen at run
	 * time (not the first look after a start or a reload): its ticks
	 * are at most CR_REGROUP_SLEEP apart */
	int regroup_hurry;
	/** the overflow line was logged */
	int regroup_logged;

	/* worker 0 only, no lock */
	/** the scheduler timer on worker 0, or NULL */
	struct comm_timer* timer;
	/** wall clock (ms) of the planned next tick, -1 if not armed */
	long long armed_ms;
	/** wall clock (ms) of the last issue, -1 if none */
	long long last_issue_ms;
	/** start of the current rate minute */
	time_t minute_start;
	/** issues in the current rate minute */
	int minute_count;
	/** issues of the active tier in the current rate minute: spare
	 * issues are free capacity for the adaptive factor */
	int minute_active;
	/** budget-caused late drops in the current rate minute */
	int minute_late;
	/** the rate allowance of the current minute (ramp included) */
	int minute_allow;
	/** the current rate minute had a tick with the breaker not
	 * closed or the quiet pause on: its low use says nothing about
	 * spare budget */
	int minute_blocked;
	/** idle drop cursor, a bin index */
	size_t idle_cursor;
	/** time of the last idle drop walk, 0 if none */
	time_t idle_last;
	/** the forwards generation last seen by the regroup check */
	uint32_t fwd_gen;
	/** the hints generation last seen by the regroup check */
	uint32_t hints_gen;
	/** fwd_gen and hints_gen were read since the last reload */
	int gens_valid;
	/** cache of the servers key of the root zone: valid */
	int root_valid;
	/** cache of the servers key of the root zone: its class */
	uint16_t root_qclass;
	/** cache of the servers key of the root zone: the forwards
	 * generation */
	uint32_t root_fwd_gen;
	/** cache of the servers key of the root zone: the hints
	 * generation */
	uint32_t root_hints_gen;
	/** cache of the servers key of the root zone: the key */
	uint32_t root_skey;
};

/** outcome of the peek at the message cache */
struct cr_peek {
	/** an entry exists (expired or not) */
	int found;
	/** found, not expired, and its rrsets are current */
	int usable;
	/** expiry (absolute) */
	time_t ttl;
	/** prefetch time (absolute) */
	time_t prefetch_ttl;
	/** serve-expired no-recursion marker (absolute) */
	time_t norec_ttl;
	/** rcode of the cached answer */
	int rcode;
	/** usable NOERROR answer that an adblock list blocks */
	int blocked;
	/** a NOERROR answer with data of the type asked for, after the
	 * CNAMEs, if any (expired or not): a refresh no client asked for
	 * does not store a negative answer over it */
	int positive;
	/** a NOERROR answer with records whose rrsets were evicted or
	 * replaced (the NSEC of a CNAME target, shared by its AAAA and HTTPS
	 * answers, changes with each new signature): positive is not known,
	 * and 0; the last one seen counts (CRF_POSITIVE) */
	int unsure;
	/** the final target of a CNAME chain in the cached answer, wire
	 * format; cname_len is 0 if there is none */
	uint8_t cname[256];
	/** length of cname, 0 if none */
	size_t cname_len;
	/** the final target of cname resolves through another upstream
	 * than the name (set by the drain and by cr_fire, 35.5, 35.15):
	 * the answer may have come without asking the name's own
	 * upstream, so it neither ends a group's pause nor a name's
	 * failure history */
	int ochain;
	/** the name's own answer rrset is in the answer: of its type, or
	 * the CNAME that starts its chain (the first hop). Not when a DNAME
	 * above the name is in the answer (a CNAME synthesized from it is
	 * stored anew without asking anyone) */
	int own_found;
	/** store time (ttl_add) of that rrset, if own_found. Stored after
	 * the pause of the name's group began (and not in the future, a
	 * backward clock step), it shows that the group's own servers
	 * answered (35.16) */
	time_t own_added;
	/** the final target's answer rrset (owned by cname, of the name's
	 * type) is in the answer */
	int tgt_found;
	/** store time (ttl_add) of that rrset, if tgt_found. For a chain
	 * inside the group's upstream (not ochain) its store after the
	 * pause began came from the group's servers (35.17) */
	time_t tgt_added;
	/** the group's own servers answered a lookup of the name from the
	 * network after the pause began (CRF_NETOK, 35.17) */
	int net_ok;
	/** the cached answer came through the fallback of forward-first or
	 * stub-first (PACKED_RRSET_FALLBACK) */
	int fallback;
};

/** fire check verdicts */
enum cr_verdict {
	/** send the refresh */
	CR_FIRE = 0,
	/** an adblock list blocks it */
	CR_SKIP_BLOCKED,
	/** answered locally, or in a no-cache zone */
	CR_SKIP_LOCAL,
	/** renewed already */
	CR_SKIP_FRESH,
	/** NXDOMAIN or YXDOMAIN cached, or a short TTL: wait for a client */
	CR_SKIP_OTHER,
	/** a lookup failed in the last seconds (an error answer still
	 * within its TTL, or the serve-expired no-recursion time): a
	 * failed attempt for the name, retried on its own backoff */
	CR_SKIP_FAILED
};

/** the rcode of a refresh outcome whose negative answer was not stored
 * over the positive cached one (mesh_new_refresh with keep) */
#define CR_RCODE_KEPT -2

/** result of issuing a refresh through the mesh */
enum cr_issue {
	/** the mesh dropped it (no room, out of memory) */
	CR_ISSUE_DROPPED = 0,
	/** a new lookup was started */
	CR_ISSUE_NEW,
	/** merged into a lookup already in progress */
	CR_ISSUE_JOINED
};

/**
 * Create the refresher.
 * @param cfg: config with the cache-refresh options.
 * @return new refresher or NULL on malloc failure.
 */
struct cache_refresh* cache_refresh_create(struct config_file* cfg);

/**
 * Delete the refresher and every entry.
 * @param cr: refresher or NULL.
 */
void cache_refresh_delete(struct cache_refresh* cr);

/**
 * Apply the numeric settings (not max-names) from the config.
 * @param cr: refresher.
 * @param cfg: config.
 */
void cache_refresh_apply_cfg(struct cache_refresh* cr,
	struct config_file* cfg);

/**
 * Is the name tracked at all? Names under .arpa and names with an
 * underscore are not, nor are meta query types.
 * @param qinfo: query.
 * @return 1 if it may be tracked.
 */
int cache_refresh_trackable(struct query_info* qinfo);

/**
 * Hot path: count a client query (cache hit or miss). O(1). The entry
 * is pushed for worker 0 when it was last seen stale, when it became
 * active, or when it is parked and its cached entry has expired since.
 * @param cr: refresher.
 * @param qinfo: query (after local alias replacement).
 * @param flags: query flags, BIT_CD counts for AAAA.
 * @param hash: query_info_hash(qinfo, flags).
 * @param now: time.
 * @return 1 if worker 0 should look soon: the entry was pushed, the
 *	query ended a quiet pause, or the clock stepped back since the
 *	last tick (the caller on worker 0 re-arms the timer).
 */
int cache_refresh_hit(struct cache_refresh* cr, struct query_info* qinfo,
	uint16_t flags, uint32_t hash, time_t now);

/**
 * A lookup that the network answered (not a cache refresh of our own):
 * a forward zone's servers answered NOERROR with the name's own record
 * for the name itself (the first hop, not a CNAME target). For a tracked
 * name of a paused upstream group, marks it (CRF_NETOK) and pushes it to
 * worker 0: its client answer may end the pause although its rrsets were
 * kept from before (35.17). Its answer replaced one of the fallback: clears
 * CRF_FALLBACK, and ends the dead state and the backoff of such a name. O(1).
 * @param cr: refresher.
 * @param qinfo: the query of the lookup.
 * @param flags: its query flags.
 * @param now: time.
 * @return 1 if worker 0 should look soon (the entry was pushed).
 */
int cache_refresh_answered(struct cache_refresh* cr, struct query_info* qinfo,
	uint16_t flags, time_t now);

/**
 * A lookup leaves the servers of its forward-first or stub-first zone, or
 * has left them and is done: the answer of a tracked name may come from
 * elsewhere. Marks it (CRF_FALLBACK), whatever its group (a new name is in
 * the default one until worker 0 looks at it), and pushes it to worker 0. To
 * be called before that answer is stored, too. O(1).
 * @param cr: refresher.
 * @param qinfo: the query of the lookup.
 * @param flags: its query flags.
 */
void cache_refresh_fell_back(struct cache_refresh* cr,
	struct query_info* qinfo, uint16_t flags);

/**
 * The infra cache was flushed for all servers (unbound-control flush_infra
 * all): every paused group probes at once, and so does one other than the
 * default whose last outcome was a failure; their pauses start over with the
 * shortest one. A quiet pause goes on. The caller brings the timer forward.
 * @param cr: refresher.
 * @param now: time.
 * @return how many groups wait for a probe now, for the log line. Not those
 *	that have not sent a refresh since the start or a reload.
 */
int cache_refresh_servers_flushed(struct cache_refresh* cr, time_t now);

/**
 * Cafe mode holds the refresher until a time, or lets it go. The hold is
 * the quiet pause: nothing is issued for any group, and the pause ends with
 * a probe. While held, neither a client query nor cache-refresh-quiet: 0
 * ends it. At the first call the refreshes in flight are released as
 * aborted, not as failures. With until not after now the hold ends at once
 * and so does the pause: every group probes. The caller brings the timer
 * forward then.
 * @param cr: refresher.
 * @param until: the end of the hold (the end of the lease), or 0.
 * @param now: time.
 */
void cache_refresh_hold(struct cache_refresh* cr, time_t until, time_t now);

/**
 * A server replied to the first hop of a refresh in flight, with any answer
 * or error: its failure is the name's own from here on, and that of another
 * refresh that waits for the same servers too (A9). O(1).
 * @param cr: refresher.
 * @param slot: the slot of the refresh.
 * @param gen: its generation; ignored if the slot was released since.
 * @param now: time.
 */
void cache_refresh_replied(struct cache_refresh* cr, int slot, uint32_t gen,
	time_t now);

/**
 * The first hop of a refresh in flight was sent to a server (asked), or it
 * turned out that it did not leave: a probe that was not sent says nothing
 * about the group's servers (35.20, 35.21). Or, with cname,
 * the servers of a forward zone answered it with a CNAME: if it is the
 * probe of a group other than the default, a failure of a later hop does
 * not count against the group, the group's own servers answered (A5). O(1).
 * @param cr: refresher.
 * @param slot: the slot of the refresh.
 * @param gen: its generation; ignored if the slot was released since.
 * @param asked: a query for the name itself is out, or was answered.
 * @param cname: it was answered with a CNAME.
 * @param addr: for the probe of a dead name: the server address its query is
 *	out to. NULL otherwise.
 * @param addrlen: length of addr.
 */
void cache_refresh_first_hop(struct cache_refresh* cr, int slot,
	uint32_t gen, int asked, int cname, struct sockaddr_storage* addr,
	socklen_t addrlen);

/**
 * A client answer was blocked on the reply side (CNAME target or
 * address): remember it for the name, if tracked. O(1).
 * @param cr: refresher.
 * @param qinfo: the client query.
 * @param flags: query flags.
 */
void cache_refresh_blocked(struct cache_refresh* cr,
	struct query_info* qinfo, uint16_t flags);

/**
 * The outcome of a refresh: the mesh state with the slot is deleted.
 * @param cr: refresher.
 * @param slot: slot index.
 * @param gen: slot generation.
 * @param rcode: rcode of the result (bogus as SERVFAIL), -1 if it
 *	was aborted before an answer, or CR_RCODE_KEPT if its negative
 *	answer was not stored over the positive cached one.
 * @param now: time.
 * @return 1 if the entry was pushed for worker 0 to look at (the
 *	caller, on worker 0, brings the timer forward).
 */
int cache_refresh_done(struct cache_refresh* cr, int slot, uint32_t gen,
	int rcode, time_t now);

/**
 * The scheduler tick, run on worker 0 from its timer.
 * @param cr: refresher.
 * @param env: worker 0 environment (caches, mesh, time, adblock).
 * @param zones: the global local zones, or NULL.
 * @return milliseconds until the next tick.
 */
long long cache_refresh_tick(struct cache_refresh* cr,
	struct module_env* env, struct local_zones* zones);

/**
 * A client query on worker 0 pushed an entry: should the timer be
 * brought forward? Records the new wake time when it says yes. A timer
 * already overdue on the wall clock (a monotonic timer clock that
 * stopped during a sleep) fires at once; its planned time is kept, so
 * the tick still sees the clock jump.
 * @param cr: refresher.
 * @param now_ms: wall clock in ms.
 * @return delay in ms to re-arm with, or -1 to leave the timer.
 */
long long cache_refresh_kick(struct cache_refresh* cr, long long now_ms);

/**
 * The timer on worker 0 was armed (at start) or deleted.
 * @param cr: refresher.
 * @param armed_ms: wall clock (ms) of the first tick, or -1 when the
 *	timer is deleted.
 */
void cache_refresh_timer_started(struct cache_refresh* cr,
	long long armed_ms);

/**
 * Get the counters.
 * @param cr: refresher.
 * @param st: copied here.
 * @param tracked: number of names in the table.
 * @param state: 1 running, 2 ramp, 3 probe, 4 backoff, 5 quiet.
 * @param factor: the effective active factor x 100.
 * @param inflight: refreshes in progress.
 */
void cache_refresh_get_stats(struct cache_refresh* cr, struct cr_stats* st,
	size_t* tracked, int* state, int* factor, int* inflight);

/**
 * Zero the counters that get_stats reports (the summary line keeps its
 * own period). Called from worker_stats_clear on the thread that runs
 * the refresher, so they reset exactly when the other counters do.
 * @param cr: refresher.
 */
void cache_refresh_stats_reset(struct cache_refresh* cr);

/**
 * The upstream group gauges.
 * @param cr: refresher.
 * @param groups: returns the groups in use, the default included.
 * @param open: returns the groups other than the default that are open
 *	or half-open.
 */
void cache_refresh_get_groups(struct cache_refresh* cr, int* groups,
	int* open);

/** memory in use, bytes */
size_t cache_refresh_get_mem(struct cache_refresh* cr);

/**
 * Set the state file from the config: the name of cache-refresh-file
 * as the running process opens it (after the chroot, relative to
 * directory:). A name that differs from the one before has the next
 * tick read the file. Call it with no worker running.
 * @param cr: refresher.
 * @param cfg: config.
 */
void cache_refresh_set_file(struct cache_refresh* cr,
	struct config_file* cfg);

/**
 * Is the periodic write of the state file due: CR_SAVE_EVERY seconds
 * after the last one, or after the first tick. Worker 0.
 * @param cr: refresher.
 * @param now: time.
 * @return 1 if due.
 */
int cr_save_due(struct cache_refresh* cr, time_t now);

/**
 * Write the state file, if one is set. Never fatal: errors are logged.
 * The table is copied under the lock, sorted and written without it.
 * Not written before cache_refresh_load read it for this refresher (a
 * stop or reload before the first tick, or a file that exists but could
 * not be opened): the file on disk is newer.
 * @param cr: refresher.
 * @param now: time.
 * @return 1 if written, 0 if not (none set, not read yet, or an error).
 */
int cache_refresh_save(struct cache_refresh* cr, time_t now);

/**
 * Read the state file once per process, if one is set and it was not
 * read yet. Parsed without the lock; the names go into the table under
 * it, the highest scores into the refill class. A file that exists but
 * cannot be opened is tried again CR_LOAD_RETRY seconds later, and is
 * not written until then.
 * @param cr: refresher.
 * @param now: time.
 * @return number of names loaded.
 */
int cache_refresh_load(struct cache_refresh* cr, time_t now);

/**
 * cache_refresh_load with the names grouped by their upstream (design
 * 35.2): the forwards and hints of env are read under their read locks,
 * taken before the refresher lock.
 * @param cr: refresher.
 * @param now: time.
 * @param env: environment with the forwards and hints, or NULL (every
 *	name in the default group).
 * @return as cache_refresh_load.
 */
int cache_refresh_load_env(struct cache_refresh* cr, time_t now,
	struct module_env* env);

/**
 * Write the state file to a stream: a header, then one line per name,
 * highest score first. The table is copied under the lock.
 * @param cr: refresher.
 * @param out: stream.
 * @param now: time; scores are decayed to it.
 * @return number of names written, -1 on a write or malloc error.
 */
int cr_state_write(struct cache_refresh* cr, FILE* out, time_t now);

/** counts of a state file read */
struct cr_load_info {
	/** names loaded */
	int loaded;
	/** lines skipped as idle (no client ask in cache-refresh-idle) */
	int idle;
	/** lines skipped: malformed, too long, out of range, not
	 * trackable */
	int bad;
	/** names already in the table (asked since the start) */
	int dup;
	/** names not added because the table is full */
	int full;
	/** the read stopped at max-names lines */
	int stopped;
	/** names put in the refill class */
	int refill;
};

/**
 * Read a state file from a stream into the table, file treated as
 * untrusted input.
 * @param cr: refresher.
 * @param in: stream.
 * @param now: time.
 * @param info: counts returned.
 * @return 0 if the header is missing or wrong (nothing loaded), else 1.
 */
int cr_state_read(struct cache_refresh* cr, FILE* in, time_t now,
	struct cr_load_info* info);

/** cr_state_read with the names grouped by the forwards and hints of
 * env (NULL: the default group) */
int cr_state_read_env(struct cache_refresh* cr, FILE* in, time_t now,
	struct module_env* env, struct cr_load_info* info);

/**
 * Give worker 0's counts of expired answers served (cumulative, as in
 * its statistics; a reset is seen as a decrease) for the summary line.
 * @param cr: refresher.
 * @param over: counts over 10 min, 1 h and 2 h past expiry.
 */
void cache_refresh_stale_counts(struct cache_refresh* cr,
	const long long* over);

/**
 * Log the summary line of the period since the last one (and the
 * warning line when more than CR_WARN_FAIL_PCT percent of the refreshes
 * failed, of at least CR_WARN_MIN_DONE finished), and start a new
 * period.
 * @param cr: refresher.
 * @param now: time.
 */
void cache_refresh_summary(struct cache_refresh* cr, time_t now);

/**
 * Format the summary of the counters since base. For the log line and
 * the unit tests.
 * @param cr: refresher, lock held.
 * @param now: time.
 * @param buf: output.
 * @param len: size of buf.
 * @param warn: returned: 1 if the failure share is over the limit; the
 *	warning line is then in wbuf.
 * @param wbuf: output for the warning line.
 * @param wlen: size of wbuf.
 */
void cr_summary_format(struct cache_refresh* cr, time_t now, char* buf,
	size_t len, int* warn, char* wbuf, size_t wlen);

/**
 * A reload kept the table: after one that cleared the cache, the most
 * asked names are fetched first (the refill class, in score order, at
 * the paced rate after the probe), every other name that qualifies for
 * the spare tier gets a warm slot spread over one warm interval. Walks
 * the whole table: call it with no worker running.
 * @param cr: refresher.
 * @param cleared: the message cache was cleared.
 * @param now: time.
 */
void cache_refresh_reload(struct cache_refresh* cr, int cleared,
	time_t now);

/** compare function for the due tree: (tkey, pointer) */
int cr_time_cmp(const void* a, const void* b);

/** compare function for the ready tree: (refill last, tkey, pointer).
 * A name whose cached entry is still fresh, keyed at its deadline, goes
 * before every refetch of an expired or evicted one (CRF_REFILL, keyed
 * at its promotion): a refill can no longer be saved, the others can.
 * CRF_REFILL changes only while an entry is in no tree */
int cr_ready_cmp(const void* a, const void* b);

/** compare function for the spare tree: (class, rank descending,
 * pointer) */
int cr_spare_cmp(const void* a, const void* b);

/* The functions below are the steps of the scheduler, with an explicit
 * time and no event loop. They are exported for the unit tests. */

/**
 * Decay a fixed point score over dt seconds with half-life h.
 * @param score: the score.
 * @param dt: seconds, 0 or more.
 * @param h: half-life, seconds, 1 or more.
 * @return the decayed score.
 */
uint32_t cr_decay(uint32_t score, time_t dt, time_t h);

/** find an entry, under the lock; NULL if absent */
struct cr_entry* cr_lookup(struct cache_refresh* cr, uint8_t* qname,
	size_t qname_len, uint16_t qtype, uint16_t qclass, int cd,
	uint32_t hash);

/**
 * The active test: at least min-hits asks, two in distinct seconds, a
 * TTL of 20 s or more, and the smoothed gap and the time since the last
 * ask both under factor x TTL.
 * @param cr: refresher (settings).
 * @param e: entry.
 * @param now: time.
 * @return 1 if active.
 */
int cr_is_active(struct cache_refresh* cr, struct cr_entry* e, time_t now);

/**
 * The refresh window of an entry: when it opens, without jitter.
 * @param cr: refresher (settings).
 * @param ttl_full: full TTL, CR_MIN_TTL or more.
 * @param deadline: expiry.
 * @return the time the window opens, before the deadline.
 */
time_t cr_window_open(struct cache_refresh* cr, uint32_t ttl_full,
	time_t deadline);

/**
 * Classify a pending entry with the result of a peek and file it. The
 * entry is in no tree. Called with the lock held.
 * @param cr: refresher.
 * @param e: entry.
 * @param pk: the peek.
 * @param now: time.
 * @param jitter: random seconds to open the window earlier, 0..5.
 */
void cr_classify(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_peek* pk, time_t now, int jitter);

/**
 * Move due entries whose time has come to the ready tree, or park them
 * when they are no longer active. Lock held.
 * @param cr: refresher.
 * @param now: time.
 */
void cr_promote(struct cache_refresh* cr, time_t now);

/**
 * Drop ready heads whose deadline is too close (late). Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @return the first ready head that is still in time, or NULL.
 */
struct cr_entry* cr_ready_head(struct cache_refresh* cr, time_t now);

/**
 * Walk the next bins of the idle drop. Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @param bins: number of bins to walk.
 */
void cr_idle_drop(struct cache_refresh* cr, time_t now, size_t bins);

/**
 * Walk the next bins of the re-mark after a change of
 * cache-refresh-always: each entry whose match changed is marked and
 * put on the pending list, to be filed again. Lock held.
 * @param cr: refresher.
 * @param bins: the most bins to walk.
 */
void cr_remark(struct cache_refresh* cr, size_t bins);

/**
 * The number of bins the idle drop walks this tick: at least
 * CR_IDLE_BINS_PER_TICK, and enough that the whole table is walked in
 * a tenth of cache-refresh-idle, however far apart the ticks are.
 * Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @return bins to walk.
 */
size_t cr_idle_bins(struct cache_refresh* cr, time_t now);

/**
 * Take a free slot for an entry and mark it in flight. Lock held.
 * @param cr: refresher.
 * @param e: entry, in no tree.
 * @param now: time.
 * @return slot index, or -1 if none is free.
 */
int cr_slot_take(struct cache_refresh* cr, struct cr_entry* e, time_t now);

/**
 * Release slots older than CR_SLOT_DEADLINE as failures. Lock held.
 * @param cr: refresher.
 * @param now: time.
 */
void cr_slot_timeouts(struct cache_refresh* cr, time_t now);

/** unlink an entry from the pending list, lock held */
void cr_pend_remove(struct cache_refresh* cr, struct cr_entry* e);

/** unlink an entry from its tree, lock held */
void cr_unfile(struct cache_refresh* cr, struct cr_entry* e);

/**
 * The fire-time verdict of a candidate from its peek and the adblock
 * query check. Lock held.
 * @param cr: refresher.
 * @param e: entry.
 * @param pk: peek.
 * @param qblocked: an adblock list blocks the query name.
 * @param local: a local zone, auth zone or no-cache zone covers it.
 * @param now: time.
 * @return verdict.
 */
enum cr_verdict cr_verdict(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_peek* pk, int qblocked, int local, time_t now);

/**
 * Remember whether the cached answer seen by a peek is positive (the
 * keep flag of a refresh into an empty cache): a positive answer sets
 * CRF_POSITIVE, an NXDOMAIN or NODATA clears it, a failure or nothing
 * cached leaves it. Lock held.
 * @param e: entry.
 * @param pk: peek.
 */
void cr_note_positive(struct cr_entry* e, struct cr_peek* pk);

/**
 * Is a cached rcode a failure (SERVFAIL, REFUSED, a bogus answer, ...),
 * which error_response_cache stores for NORR_TTL s when nothing good is
 * cached? NOERROR, NXDOMAIN and YXDOMAIN are answers.
 * @param rcode: the rcode of the peek.
 * @return 1 if it is a failure.
 */
int cr_rcode_failed(int rcode);

/**
 * Does an adblock list block the query name of an entry? Checked without
 * a client address, and never logged as a block.
 * @param ab: the adblock engine, or NULL.
 * @param qinfo: the query.
 * @param sc: per-thread regex scratch.
 * @return 1 if blocked.
 */
int cr_query_blocked(struct adblock* ab, struct query_info* qinfo,
	struct adb_regex_scratch** sc);

/**
 * Is a name answered without recursion: a local zone, a downstream auth
 * zone, or a forward or stub zone with no-cache? Checked at fire time,
 * zones can be added at runtime.
 * @param env: worker 0 environment (auth zones, forwards, hints).
 * @param zones: the global local zones, or NULL.
 * @param qi: the query.
 * @return 1 if it is answered locally or never cached.
 */
int cr_name_local(struct module_env* env, struct local_zones* zones,
	struct query_info* qi);

/**
 * May a refresh be issued now? Lock held. The in-flight limit, the hard
 * cap of rate issues per minute, and the spacing of 60000/rate ms.
 * @param cr: refresher.
 * @param now_ms: wall clock in ms.
 * @return 1 if open.
 */
int cr_gate_open(struct cache_refresh* cr, long long now_ms);

/**
 * Record a refresh outcome in the circuit breaker. A failure is
 * recorded only when it counts (cr_fail_first): its name's first in
 * this breaker epoch, and the name is not dead. So one failing name
 * cannot open the breaker, names that failed in an outage count again
 * after it, and a name that keeps failing (a server that is gone, a
 * name that resolves only on a VPN) stops counting after
 * CR_DEAD_EPOCHS epochs. The probe's outcome closes it (or starts the
 * ramp) or opens it again; the pause doubles only when the probe's
 * name had not failed since its last success. Lock held.
 * @param cr: refresher.
 * @param fail: 1 for a failure, 0 for a success.
 * @param first: the failure counts (cr_fail_first).
 * @param probe: it is the outcome of the half-open probe.
 * @param hist: the failing name had failed before, since its last
 *	success: a failed probe then opens the breaker again for the
 *	last pause, not a doubled one, and so does an opening from the
 *	ring whose recorded failures all have hist set (X2).
 * @param now: time.
 */
void cr_breaker_record(struct cache_refresh* cr, int fail, int first,
	int probe, int hist, time_t now);

/**
 * Does the failure of an entry count for the breaker: its first in
 * this breaker epoch, and the name failed in fewer than
 * CR_DEAD_EPOCHS epochs in a row before (decision A2). Marks it
 * counted. Lock held; call before cr_breaker_record and before the
 * entry's failure count goes up.
 * @param cr: refresher.
 * @param e: the entry, or NULL if it is gone (counts).
 * @return 1 if it counts.
 */
int cr_fail_first(struct cache_refresh* cr, struct cr_entry* e);

/**
 * Is the entry dead for the breaker: it failed in CR_DEAD_EPOCHS
 * breaker epochs in a row without a success. A dead name never counts
 * for the breaker and is not the probe (but see cr_dead_pick); it keeps
 * its own backoff.
 * @param e: the entry.
 * @return 1 if dead.
 */
int cr_entry_dead(struct cr_entry* e);

/**
 * Put the breaker in half-open: one probe before anything else.
 * Lock held.
 * @param cr: refresher.
 * @param ramp: a successful probe starts the ramp (after a backoff, a
 *	clock jump or a quiet pause), not the full rate (start, reload).
 *	With ramp (a clock jump, the end of a quiet pause) k returns to 0
 *	and an open pause ends at once.
 * @param now: time.
 */
void cr_breaker_half_open(struct cache_refresh* cr, int ramp, time_t now);

/**
 * The refresh rate per minute that applies now: the configured rate,
 * or during the ramp rate/4 doubling every CR_RAMP_STEP seconds. The
 * ramp ends (breaker closed) when it reaches the rate. Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @return lookups per minute, 1 or more.
 */
int cr_rate_now(struct cache_refresh* cr, time_t now);

/**
 * May a refresh go out at all: the breaker is closed or ramping, or
 * half-open with no probe in flight, and no quiet pause is on. When
 * the end of an open pause has come, the breaker goes half-open.
 * Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @param probe: set to 1 if the next issue is the probe.
 * @return 1 if allowed.
 */
int cr_breaker_allows(struct cache_refresh* cr, time_t now, int* probe);

/**
 * Pick the half-open probe among the first CR_PROBE_LOOK ready
 * entries: the earliest with no failures, else the one with the fewest
 * failures. Late heads are dropped first. Dead entries (cr_entry_dead)
 * are never picked here (see cr_dead_pick): those looked at are filed
 * again for their next retry on their own backoff, so they do not hold the
 * ready tree while the breaker waits for a probe. When nothing active is ready, the
 * same rule among the first CR_PROBE_LOOK spare entries in tree order
 * (always names sort first, and off a VPN those are the ones that
 * fail). Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @return the probe, or NULL if nothing eligible is ready: the
 *	breaker stays half-open and waits for one.
 */
struct cr_entry* cr_probe_pick(struct cache_refresh* cr, time_t now);

/**
 * The once a minute update of the effective active factor (AIMD): a
 * minute with budget-caused late drops multiplies it by 3/4, never
 * below the lead share; a minute whose refreshes used less than 3/4 of
 * the allowance raises it by 0.25, never above the configured factor.
 * Late drops for other causes (in-flight cap, breaker, quiet, a missed
 * window) do not count. Lock held.
 * @param cr: refresher.
 */
void cr_factor_minute(struct cache_refresh* cr);

/**
 * The clock check at the start of a tick. A forward jump (the tick
 * runs more than CR_JUMP_MARGIN seconds after it was planned: sleep or
 * a clock step) resets the rate minute to 0 issues, puts the breaker
 * in half-open with a ramp after the probe, and marks the time so that
 * no gap sample spans it and expired entries of the default group wait
 * for a client ask; those of the other groups are fetched again after the
 * probe (cr_sweep). A backward jump re-bases the spacing and the rate minute on the new
 * time, clamps the stamps that are now in the future to now, and
 * shifts an open pause, the start of the last ramp and the last reply of
 * each group by the step. Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @param now_ms: wall clock in ms.
 * @return 1 for a forward jump, -1 for a backward jump, else 0.
 */
int cr_clock_check(struct cache_refresh* cr, time_t now, long long now_ms);

/**
 * The quiet pause check of a tick: no client query for
 * cache-refresh-quiet seconds starts it. A client query ends it (in the
 * hot path). Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @return 1 if a quiet pause is on.
 */
int cr_quiet_check(struct cache_refresh* cr, time_t now);

/**
 * May an entry whose cached answer is gone or expired be fetched
 * again? Not after a quiet pause or a clock jump until a client asked
 * for it since (serve-expired answers it meanwhile), so the backlog of
 * a sleep does not go out at once. The names of a group other than the
 * default are filed as a refill by cr_sweep instead, once the probe after
 * it is answered, and are not asked about here. Lock held.
 * @param cr: refresher.
 * @param e: entry.
 * @return 1 if it may be fetched.
 */
int cr_may_refetch(struct cache_refresh* cr, struct cr_entry* e);

/**
 * Does the entry qualify for the spare tier: the tier is on, at least
 * min-hits client asks (one for cache-refresh-always names), and a
 * known TTL of CR_MIN_TTL or more. Lock held.
 * @param cr: refresher.
 * @param e: entry.
 * @return 1 if it gets warm refreshes.
 */
int cr_spare_ok(struct cache_refresh* cr, struct cr_entry* e);

/**
 * The largest jitter of the window open, seconds: min(5, lead/4), and
 * for long TTLs lead/2 - 25. The wide one applies to the window after
 * the refresher's own refresh, so that names it refreshed together
 * (after a wake or a refill) drift apart in the following cycles.
 * @param cr: refresher (settings).
 * @param ttl_full: full TTL.
 * @return seconds, 0 or more.
 */
int cr_window_jitter_max(struct cache_refresh* cr, uint32_t ttl_full);

/**
 * The candidate to issue now: the always floor (an always name that
 * waited more than half a warm interval in the spare tree, at most once
 * a minute), else the ready head, else the spare head. With probe, the
 * half-open probe (cr_probe_pick). Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @param probe: pick the half-open probe.
 * @param spare: set to 1 if the candidate comes from the spare tree,
 *	CR_SPARE_FLOOR if the always floor took it (from the spare tree),
 *	0 otherwise.
 * @return candidate, still filed, or NULL.
 */
struct cr_entry* cr_pick(struct cache_refresh* cr, time_t now, int probe,
	int* spare);

/**
 * Is the name at or under a cache-refresh-always domain? Lock held.
 * @param cr: refresher.
 * @param e: entry.
 * @return 1 if so.
 */
int cr_always_match(struct cache_refresh* cr, struct cr_entry* e);

/** what cr_note_issue changed, so that a refresh the mesh dropped
 * is not counted and keeps its class and its wait */
struct cr_issue_undo {
	/** the slot, and its generation */
	int slot;
	/** generation of the slot */
	uint32_t gen;
	/** it came from the spare tree */
	int spare;
	/** it was of the refill class */
	int refill;
	/** its wait_since before the issue */
	time_t wait_since;
	/** last_floor before the issue */
	time_t last_floor;
	/** the group it was issued for */
	int grp;
	/** a timed probe (set by cr_fire): the group's dead_next
	 * and dead_wake before it are put back */
	int dead;
	/** dead_next of the group before the issue */
	time_t dead_next;
	/** dead_wake of the group before the issue */
	int dead_wake;
};

/**
 * Note a refresh issued for an entry, before the mesh call: the rate
 * counters, the always floor's time; the refill class and the wait for
 * a warm refresh are used up. Lock held.
 * @param cr: refresher.
 * @param e: entry, in flight in slot.
 * @param slot: its slot.
 * @param spare: it came from the spare tree (1), or the always floor
 *	took it (CR_SPARE_FLOOR): only then the floor is used up for a
 *	minute. 0 for the ready tree, whose issue ends any spare class.
 * @param now: time.
 * @param now_ms: wall clock in ms.
 * @param is: filled in for cr_issue_dropped, may be NULL.
 */
void cr_note_issue(struct cache_refresh* cr, struct cr_entry* e, int slot,
	int spare, time_t now, long long now_ms, struct cr_issue_undo* is);

/**
 * The mesh dropped a refresh that cr_note_issue counted (no room, or a
 * state that cannot take it): the count is undone, a probe is sent
 * again, and the entry, if the slot is still its own, is looked at again
 * in 2 s with its refill class and its wait. Lock held.
 * @param cr: refresher.
 * @param is: from cr_note_issue.
 * @param now: time.
 */
void cr_issue_dropped(struct cache_refresh* cr, struct cr_issue_undo* is,
	time_t now);

/**
 * Set CRF_ALWAYS from the always tree; an always name is moved to the
 * protected part of the table, so that a burst of new names does not
 * evict it (it may have been asked only once). O(log n) in the size of
 * the list, worker 0. Lock held.
 * @param cr: refresher.
 * @param e: entry.
 */
void cr_always_mark(struct cache_refresh* cr, struct cr_entry* e);

/**
 * The group slot of an upstream group key (design 35.3), created if it
 * is new: key 0 is the default group; past the keyed slots, the
 * overflow group. Lock held.
 * @param cr: refresher.
 * @param key: the group key (iter_upstream key).
 * @param zone: the zone name, for log lines, or NULL.
 * @param zone_len: its length.
 * @param at_load: a new group starts half-open (the state file load),
 *	else closed.
 * @param now: time.
 * @return the group index.
 */
int cr_group_map(struct cache_refresh* cr, uint32_t key, uint8_t* zone,
	size_t zone_len, int at_load, time_t now);

/**
 * Move an entry, in no tree, to another group: the members counts, and
 * its next failure counts as a first in the new group. Lock held.
 * @param cr: refresher.
 * @param e: the entry.
 * @param gi: the new group.
 */
void cr_group_move(struct cache_refresh* cr, struct cr_entry* e, int gi);

/**
 * The regroup check of a tick (35.3): read the forwards and hints
 * generations; after a change (or a reload) walk CR_REGROUP_BINS_PER_TICK
 * hash bins per call and move the entries whose upstream group changed,
 * filed back with their keys. Worker 0, without the refresher lock: it
 * takes the forwards and hints read locks, then the refresher lock.
 * @param cr: refresher.
 * @param env: environment with the forwards and hints.
 * @param now: time.
 */
void cache_refresh_regroup(struct cache_refresh* cr, struct module_env* env,
	time_t now);

/** forget the keyed groups that no entry and no refresh refers to.
 * Lock held. @param cr: refresher. */
void cr_groups_reclaim(struct cache_refresh* cr);

/**
 * The keyed group with this key, never created. Lock held.
 * @param cr: refresher.
 * @param key: the group key, not 0.
 * @return its index, or -1 if no keyed group has it.
 */
int cr_group_find(struct cache_refresh* cr, uint32_t key);

/**
 * The group a key belongs to now, as cr_group_map but without creating
 * one. Lock held.
 * @param cr: refresher.
 * @param key: the group key, 0 for the default group.
 * @return the group; the overflow group when no slot has the key and none
 *	is free; -1 when the key would get a new group.
 */
int cr_group_of_key(struct cache_refresh* cr, uint32_t key);

/**
 * Set minute_blocked for the current rate minute: the budget was not
 * used because of a quiet pause or because the default group is not
 * closed (only the default's state moves the factor, 35.4). Lock held.
 * @param cr: refresher.
 */
void cr_minute_blocked_check(struct cache_refresh* cr);

/**
 * The other groups' share of the in-flight slots is in use (35.13): with
 * more than one group and a default that has names they may hold at most
 * max_inflight-1 slots, counting the slots of default names whose answer
 * is a CNAME into another group. Lock held.
 * @param cr: refresher.
 * @return 1 if a group other than the default may not issue now.
 */
int cr_keyed_full(struct cache_refresh* cr);

/**
 * Run the fire checks on a picked entry and issue it. Lock held on entry
 * and on return; the entry is unfiled. Worker 0.
 * @param cr: refresher.
 * @param env: worker 0's environment.
 * @param zones: local zones, or NULL.
 * @param e: the entry.
 * @param now: time.
 * @param now_ms: time in milliseconds.
 * @param probe: it is its group's probe, CR_PROBE_DEAD if it is the timed
 *	one (cr_dead_pick): sent whatever its cached answer is. Only if its
 *	name is dead it is one query to one server; for a name that is not,
 *	it is an ordinary lookup (A8).
 * @param spare: from the spare tier.
 * @return 1 if the tick is used up (issued or skipped), 0 if the entry
 * only moved to its new upstream group, CR_FIRE_HELD if its answer is
 * a CNAME into a group that is paused or probing, or, for a default
 * name, into the other upstreams while their share of the slots is in
 * use: filed again, not sent (35.13, 35.14).
 */
int cr_fire(struct cache_refresh* cr, struct module_env* env,
	struct local_zones* zones, struct cr_entry* e, time_t now,
	long long now_ms, int probe, int spare);

/**
 * May group g issue now (35.6): its breaker allows it, no quiet pause,
 * and with more than one group in use, a ramping group's own sub-cap.
 * When the end of an open pause has come, it goes half-open. Lock held.
 * @param cr: refresher.
 * @param g: the group.
 * @param now: time.
 * @param now_ms: wall clock in ms.
 * @param probe: set to 1 if its next issue is its probe.
 * @return 1 if allowed.
 */
int cr_group_allows(struct cache_refresh* cr, struct cr_group* g,
	time_t now, long long now_ms, int* probe);

/**
 * Pick the next refresh across the groups (35.6): probes (the default
 * first, then round-robin), the always floor, the ready heads by
 * earliest deadline, the spare heads. With one group in use, cr_pick.
 * Lock held.
 * @param cr: refresher.
 * @param now: time.
 * @param allowed: per group, it may issue.
 * @param probe: per group, its next issue is its probe.
 * @param spare: as cr_pick.
 * @param isprobe: set to 1 if the pick is a probe, CR_PROBE_DEAD if it
 *	is a timed one (cr_dead_pick).
 * @return the entry, or NULL.
 */
struct cr_entry* cr_pick_groups(struct cache_refresh* cr, time_t now,
	const int* allowed, const int* probe, int* spare, int* isprobe);

/**
 * Pick the timed probe of a group that has no due name: of the names that the
 * refresher would fetch, filed or parked, the one that failed longest ago
 * (decisions A5, A8). These are the ones of cr_refill_ok, and those with an
 * answer of the fallback (CRF_FALLBACK), also with no TTL known or asked once.
 * A name that is not dead comes first: after a pause and after an event (a
 * wake, the end of a quiet pause, a flush of the infra cache). After a start
 * it is not taken, but waits for its turn. While there is such a name, or one
 * that is not dead is in flight, no dead one is taken.
 * Else a dead one: at an event, or CR_DEAD_PROBE_EVERY after the last one.
 * Any other name (asked too seldom, blocked, no TTL known), or one passed
 * over as local or blocked (CRF_NOFETCH), does not count.
 * NULL for the default group, when it is not due (cr_dead_due), or when there
 * is none; the next look is then set.
 * Walks the table, only when due. Lock held.
 * @param cr: refresher.
 * @param g: the group, half-open with no probe in flight, for which the
 *	ordinary probe choice found nothing.
 * @param now: time.
 * @return the entry, or NULL.
 */
struct cr_entry* cr_dead_pick(struct cache_refresh* cr, struct cr_group* g,
	time_t now);

/**
 * When cr_dead_pick may look at a group again. Lock held.
 * @param g: the group.
 * @return the time.
 */
time_t cr_dead_due(struct cr_group* g);

/**
 * The groups in use in their fixed order: the default first, the keyed
 * groups by key, the overflow group last. Lock held.
 * @param cr: refresher.
 * @param ord: returns the group indices, CR_GROUPS long.
 * @return the number of groups in use.
 */
int cr_group_order(struct cache_refresh* cr, int* ord);

/**
 * A client answer for a name of a paused group ends the pause, as a
 * successful probe (35.5), when the answer is a usable NOERROR with
 * records and not a CNAME into another upstream (pk->ochain, see
 * cr_chain_own_hop), not
 * stored by our own refresh, newly observed and stored after the pause
 * began (the message, and the name's own rrset or a network answer for
 * the name, cr_own_fresh).
 * Call before cr_classify. Lock held.
 * @param cr: refresher.
 * @param e: the entry, in no tree, its group up to date.
 * @param pk: the peek.
 * @param now: time.
 * @return 1 if the pause ended.
 */
int cr_group_answered(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_peek* pk, time_t now);

/**
 * The drain's look at a name for its group (35.5): cr_group_answered,
 * then CRF_GMISS is set for a name absent or expired while its group is
 * not closed, and cleared by a usable answer. Call before cr_classify.
 * Lock held.
 * @param cr: refresher.
 * @param e: the entry, in no tree, its group up to date.
 * @param pk: the peek.
 * @param now: time.
 * @return 1 if the pause of an outage ended.
 */
int cr_group_seen(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_peek* pk, time_t now);

/**
 * A chain into another upstream (pk->ochain) whose first hop, the CNAME
 * of the name itself, was stored after the pause of the name's group
 * began, or that the network answered for the name since then
 * (cr_own_fresh): the group's own servers answered, so the answer is the
 * group's own (35.16, 35.17) and pk->ochain is cleared. Call after the
 * entry's group is up to date and before cr_group_seen and cr_classify.
 * Lock held.
 * @param cr: refresher.
 * @param e: the entry.
 * @param pk: the peek, own_found and own_added filled under the rrset
 *	locks, net_ok from the entry.
 * @param now: time.
 */
void cr_chain_own_hop(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_peek* pk, time_t now);

/**
 * Whether the peek proves that the group's own servers answered for the
 * name after the pause began: the network answered a lookup of it then
 * (pk->net_ok), or its own rrset was stored after since and not in the
 * future, or, for a chain whose target has the same upstream (not
 * pk->ochain), the target's rrset was (35.16, 35.17).
 * @param pk: the peek.
 * @param since: start of the group's outage.
 * @param now: time.
 * @return 1 if so.
 */
int cr_own_fresh(struct cr_peek* pk, time_t since, time_t now);

struct reply_info;
/**
 * Read the store times of the name's own answer rrset (of its type, or
 * the CNAME that starts its chain) and of its CNAME target's rrset from
 * a cached reply into pk (own_found, own_added, tgt_found, tgt_added);
 * pk->cname is the target. A DNAME above the name in the answer hides
 * its own rrset: the CNAME synthesized from it was stored anew without
 * asking anyone. A DNAME further down the chain does not (35.16).
 * The rrsets are locked by the caller.
 * @param e: the entry.
 * @param rep: the cached reply.
 * @param pk: the peek, filled in.
 */
void cr_peek_own(struct cr_entry* e, struct reply_info* rep,
	struct cr_peek* pk);

#endif /* SERVICES_CACHE_REFRESH_H */
