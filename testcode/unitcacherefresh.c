/*
 * testcode/unitcacherefresh.c - unit test for the cache refresher.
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
 * Tests the table, score, LRU, scheduler steps and fire checks of the
 * cache refresher (services/cache_refresh.c), with an explicit time and
 * no event loop.
 */
#include "config.h"
#include "testcode/unitmain.h"
#include "services/cache_refresh.h"
#include "services/mesh.h"
#include "services/localzone.h"
#include "services/authzone.h"
#include "iterator/iterator.h"
#include "iterator/iter_utils.h"
#include "iterator/iter_donotq.h"
#include "services/cache/infra.h"
#include "iterator/iter_fwd.h"
#include "iterator/iter_hints.h"
#include "iterator/iter_delegpt.h"
#include "util/module.h"
#include "adblock/adblock.h"
#include "adblock/adb_regex.h"
#include "util/log.h"
#include "util/regional.h"
#include "util/alloc.h"
#include "util/net_help.h"
#include "util/config_file.h"
#include "util/fptr_wlist.h"
#include "util/data/msgreply.h"
#include "util/storage/slabhash.h"
#include "util/data/dname.h"
#include "util/data/packed_rrset.h"
#include "sldns/rrdef.h"
#include "sldns/str2wire.h"
#include "sldns/pkthdr.h"
#include "sldns/sbuffer.h"
#include <sys/stat.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

/** every test's table ends with its trees intact: no entry was filed
 * twice ("cache-refresh: duplicate tree key") */
#define cache_refresh_delete(cr) do { \
		struct cache_refresh* cr_del_ = (cr); \
		if(cr_del_) unit_assert(cr_del_->dup_keys == 0); \
		(cache_refresh_delete)(cr_del_); \
	} while(0)

/** a query, with storage for its name */
struct crq {
	/** wire name */
	uint8_t dn[LDNS_MAX_DOMAINLEN+1];
	/** the query */
	struct query_info qi;
};

/** fill a query */
static void
mkq(struct crq* q, const char* name, uint16_t type)
{
	size_t dl = sizeof(q->dn);
	memset(&q->qi, 0, sizeof(q->qi));
	unit_assert(sldns_str2wire_dname_buf(name, q->dn, &dl) == 0);
	q->qi.qname = q->dn;
	q->qi.qname_len = dl;
	q->qi.qtype = type;
	q->qi.qclass = LDNS_RR_CLASS_IN;
}

/** create a refresher. The tests have one thread, and read and write its
 * fields without its lock: the lock checks (--enable-lock-checks) do not
 * watch them */
static struct cache_refresh*
crt_create(struct config_file* cfg)
{
	struct cache_refresh* cr = cache_refresh_create(cfg);
	if(cr) {
		lock_unprotect(&cr->lock, &cr->st);
	}
	return cr;
}

/** a refresher with a small table and a warm interval (0: no spare
 * tier) */
static struct cache_refresh*
mkcr_warm(int max_names, int warm)
{
	struct config_file* cfg = config_create();
	struct cache_refresh* cr;
	unit_assert(cfg);
	cfg->cache_refresh = 1;
	cfg->cache_refresh_max_names = max_names;
	cfg->cache_refresh_idle = 600;
	cfg->cache_refresh_warm_interval = warm;
	cr = crt_create(cfg);
	unit_assert(cr);
	config_delete(cfg);
	return cr;
}

/** a refresher with a small table, the active tier only (the tests of
 * phases 1 and 2) */
static struct cache_refresh*
mkcr(int max_names)
{
	struct config_file* cfg = config_create();
	struct cache_refresh* cr;
	unit_assert(cfg);
	cfg->cache_refresh = 1;
	cfg->cache_refresh_max_names = max_names;
	cfg->cache_refresh_idle = 600;
	cfg->cache_refresh_warm_interval = 0;
	cr = crt_create(cfg);
	unit_assert(cr);
	config_delete(cfg);
	return cr;
}

/** count a client ask */
static int
ask(struct cache_refresh* cr, const char* name, uint16_t type, time_t now)
{
	struct crq q;
	mkq(&q, name, type);
	return cache_refresh_hit(cr, &q.qi, BIT_RD,
		(uint32_t)query_info_hash(&q.qi, BIT_RD), now);
}

/** set an entry's failure count as refresh failures would (its refresh
 * failure history with it; 0 is a success) */
static void
setfails(struct cr_entry* e, int n)
{
	e->fails = (uint8_t)n;
	if(n > 0)
		e->flags |= CRF_RFAIL;
	else	e->flags &= ~CRF_RFAIL;
}

/** find an entry */
static struct cr_entry*
find(struct cache_refresh* cr, const char* name, uint16_t type)
{
	struct crq q;
	mkq(&q, name, type);
	return cr_lookup(cr, q.qi.qname, q.qi.qname_len, q.qi.qtype,
		q.qi.qclass, 0, (uint32_t)query_info_hash(&q.qi, BIT_RD));
}

/** a fresh usable peek */
static void
mkpeek(struct cr_peek* pk, time_t ttl, time_t prefetch_ttl)
{
	memset(pk, 0, sizeof(*pk));
	pk->found = 1;
	pk->usable = 1;
	pk->ttl = ttl;
	pk->prefetch_ttl = prefetch_ttl;
	pk->rcode = LDNS_RCODE_NOERROR;
}

/** take every entry off the pending list */
static void
clear_pending(struct cache_refresh* cr)
{
	while(cr->pend_head)
		cr_pend_remove(cr, cr->pend_head);
}


/* ---------------- upstream groups (design 35) ---------------- */

/** the group of an entry */
#define CR_GRP_T(cr, e) (&(cr)->grp[(e)->grp])

/** a group half-open after a start: one probe, then closed */
static void
cr_breaker_half_open_t(struct cache_refresh* cr, int gi, time_t now)
{
	struct cr_breaker* b = cr->grp[gi].br;
	b->state = CR_BR_HALF_OPEN;
	b->probe_slot = -1;
	b->ramp_after = 0;
	b->from_open = 0;
	b->since = now;
}

/** file an entry, in no tree, in the due tree with its tkey */
static void
cr_file_t(struct cache_refresh* cr, struct cr_entry* e, int where)
{
	unit_assert(where == CR_DUE);
	e->node.key = e;
	unit_assert(rbtree_insert(&cr->due, &e->node));
	e->where = (uint8_t)where;
}

/** add a forward or stub zone with up to three addresses */
static void
grp_zone(struct config_stub** list, const char* name, const char* a1,
	const char* a2, const char* a3, int first)
{
	struct config_stub* s = (struct config_stub*)calloc(1, sizeof(*s));
	const char* a[3];
	int i;
	unit_assert(s);
	a[0] = a1; a[1] = a2; a[2] = a3;
	s->name = strdup(name);
	unit_assert(s->name);
	for(i=0; i<3; i++) {
		char* d;
		if(!a[i])
			continue;
		d = strdup(a[i]);
		unit_assert(d && cfg_strlist_insert(&s->addrs, d));
	}
	s->isfirst = first;
	s->next = *list;
	*list = s;
}

/** a malloced delegation point for name, with one address */
static struct delegpt*
grp_dp(const char* name, const char* addr)
{
	struct sockaddr_storage a;
	socklen_t alen;
	uint8_t* nm;
	size_t nmlen = 0;
	struct delegpt* dp;
	nm = sldns_str2wire_dname(name, &nmlen);
	unit_assert(nm);
	dp = delegpt_create_mlc(nm);
	free(nm);
	unit_assert(dp);
	unit_assert(extstrtoaddr(addr, &a, &alen, UNBOUND_DNS_PORT));
	unit_assert(delegpt_add_addr_mlc(dp, &a, alen, 0, 0, NULL, -1));
	dp->has_parent_side_NS = 1;
	return dp;
}

/** the upstream of a name */
static void
grp_up(struct module_env* env, const char* name, struct iter_upstream* up)
{
	struct crq q;
	mkq(&q, name, LDNS_RR_TYPE_A);
	iter_stub_fwd_upstream_env(env, &q.qi, 0, NULL, up);
}

/** an environment with the forwards and hints of cfg */
static void
grp_env(struct module_env* env, struct config_file* cfg)
{
	memset(env, 0, sizeof(*env));
	env->fwds = forwards_create();
	env->hints = hints_create();
	unit_assert(env->fwds && env->hints);
	unit_assert(forwards_apply_cfg(env->fwds, cfg));
	unit_assert(hints_apply_cfg(env->hints, cfg));
}

/** free the forwards and hints of grp_env */
static void
grp_env_free(struct module_env* env)
{
	forwards_delete(env->fwds);
	hints_delete(env->hints);
}

/** the group key: the servers in any order, the transport, the fallback
 * flag; the default group; the iterator's precedence */
static void
group_key_test(void)
{
	struct config_file* cfg = config_create();
	struct module_env env;
	struct iter_upstream a, b, c, d, e, x, f, y, n;
	unit_show_feature("cache refresh upstream group key");
	unit_assert(cfg);
	grp_zone(&cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "a.corp.test.", "192.0.2.1", "192.0.2.2",
		NULL, 0);
	grp_zone(&cfg->forwards, "b.corp.test.", "192.0.2.2", "192.0.2.1",
		NULL, 0);
	grp_zone(&cfg->forwards, "c.corp.test.", "192.0.2.3", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "d.corp.test.", "192.0.2.1", "192.0.2.2",
		NULL, 1);
	grp_zone(&cfg->forwards, "e.corp.test.", "216.0.0.1", NULL, NULL, 1);
	/* a stub below a forward, a forward below a stub */
	grp_zone(&cfg->forwards, "x.corp.test.", "192.0.2.7", NULL, NULL, 0);
	grp_zone(&cfg->stubs, "y.x.corp.test.", "192.0.2.6", NULL, NULL, 0);
	grp_zone(&cfg->stubs, "s.corp.test.", "192.0.2.9", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "f.s.corp.test.", "192.0.2.8", NULL, NULL,
		0);
	/* the same addresses over TLS */
	grp_zone(&cfg->forwards, "t.corp.test.", "192.0.2.1", "192.0.2.2",
		NULL, 0);
	cfg->forwards->ssl_upstream = 1;
	grp_env(&env, cfg);
	grp_up(&env, "www.a.corp.test.", &a);
	grp_up(&env, "www.b.corp.test.", &b);
	grp_up(&env, "www.c.corp.test.", &c);
	grp_up(&env, "www.d.corp.test.", &d);
	grp_up(&env, "www.e.corp.test.", &e);
	unit_assert(a.key != 0 && a.key == b.key && a.skey == b.skey);
	unit_assert(c.key != 0 && c.key != a.key);
	/* forward-first: same servers, another group */
	unit_assert(d.key != 0 && d.key != a.key && d.skey == a.skey);
	/* the same servers as "." (the flag is ignored): default */
	unit_assert(e.key == 0);
	grp_up(&env, "www.example.org.", &n);
	unit_assert(n.key == 0 && n.zone_len == 0);
	grp_up(&env, "www.y.x.corp.test.", &y);
	grp_up(&env, "www.x.corp.test.", &x);
	unit_assert(y.key != 0 && y.key != x.key);
	grp_up(&env, "www.f.s.corp.test.", &f);
	grp_up(&env, "www.s.corp.test.", &n);
	unit_assert(f.key != 0 && n.key != 0 && f.key != n.key);
	unit_assert(query_dname_compare(f.zone, (uint8_t*)
		"\001f\001s\004corp\004test") == 0);
	/* TLS is part of the transport */
	grp_up(&env, "www.t.corp.test.", &n);
	unit_assert(n.key != 0 && n.key != a.key);
	/* stable: the same answer again, and the same with a root cache */
	{
		struct iter_upstream_root rc;
		struct crq q;
		memset(&rc, 0, sizeof(rc));
		mkq(&q, "www.a.corp.test.", LDNS_RR_TYPE_A);
		iter_stub_fwd_upstream_env(&env, &q.qi, 0, &rc, &n);
		unit_assert(n.key == a.key && rc.valid);
		iter_stub_fwd_upstream_env(&env, &q.qi, 0, &rc, &n);
		unit_assert(n.key == a.key);
	}
	/* no forwards: default */
	{
		struct module_env none;
		memset(&none, 0, sizeof(none));
		grp_up(&none, "www.a.corp.test.", &n);
		unit_assert(n.key == 0);
	}
	/* the generations move with every writer */
	{
		uint32_t g0 = env.fwds->gen, h0 = env.hints->gen;
		uint8_t nm[] = "\001c\004corp\004test";
		forwards_delete_zone(env.fwds, LDNS_RR_CLASS_IN, nm, 0);
		unit_assert(env.fwds->gen != g0);
		{
			uint8_t sn[] = "\001s\004corp\004test";
			hints_delete_stub(env.hints, LDNS_RR_CLASS_IN, sn, 0);
			unit_assert(env.hints->gen != h0);
		}
		grp_up(&env, "www.c.corp.test.", &n);
		unit_assert(n.key == 0); /* removed: through "." */
	}
	/* and every other writer: an added zone or stub (stub_add,
	 * forward_add), a stub hole added and removed (stub_add and
	 * stub_remove), a tree swap (fast_reload), a config applied
	 * (reload) */
	{
		uint32_t g0;
		uint8_t hn[] = "hcorptest";
		struct iter_forwards* f2 = forwards_create();
		struct iter_hints* h2 = hints_create();
		unit_assert(f2 && h2);
		unit_assert(forwards_apply_cfg(f2, cfg));
		unit_assert(hints_apply_cfg(h2, cfg));
		g0 = env.fwds->gen;
		unit_assert(forwards_add_zone(env.fwds, LDNS_RR_CLASS_IN,
			grp_dp("z.corp.test.", "192.0.2.7"), 0));
		unit_assert(env.fwds->gen != g0);
		g0 = env.hints->gen;
		unit_assert(hints_add_stub(env.hints, LDNS_RR_CLASS_IN,
			grp_dp("h.corp.test.", "192.0.2.8"), 0, 0));
		unit_assert(env.hints->gen != g0);
		g0 = env.fwds->gen;
		unit_assert(forwards_add_stub_hole(env.fwds, LDNS_RR_CLASS_IN,
			hn, 0));
		unit_assert(env.fwds->gen != g0);
		g0 = env.fwds->gen;
		forwards_delete_stub_hole(env.fwds, LDNS_RR_CLASS_IN, hn, 0);
		unit_assert(env.fwds->gen != g0);
		g0 = env.fwds->gen;
		forwards_swap_tree(env.fwds, f2);
		unit_assert(env.fwds->gen != g0);
		forwards_swap_tree(env.fwds, f2);
		g0 = env.hints->gen;
		hints_swap_tree(env.hints, h2);
		unit_assert(env.hints->gen != g0);
		hints_swap_tree(env.hints, h2);
		g0 = env.fwds->gen;
		unit_assert(forwards_apply_cfg(env.fwds, cfg));
		unit_assert(env.fwds->gen != g0);
		g0 = env.hints->gen;
		unit_assert(hints_apply_cfg(env.hints, cfg));
		unit_assert(env.hints->gen != g0);
		forwards_delete(f2);
		hints_delete(h2);
	}
	grp_env_free(&env);
	/* forward-host names: a key from the names, stable */
	{
		struct config_file* cfg2 = config_create();
		struct config_stub* sh;
		struct iter_upstream h1, h2;
		char* hn;
		unit_assert(cfg2);
		grp_zone(&cfg2->forwards, "h.corp.test.", NULL, NULL, NULL, 0);
		sh = cfg2->forwards;
		hn = strdup("ns1.corp.test.");
		unit_assert(hn && cfg_strlist_insert(&sh->hosts, hn));
		grp_env(&env, cfg2);
		grp_up(&env, "www.h.corp.test.", &h1);
		grp_up(&env, "www.h.corp.test.", &h2);
		unit_assert(h1.key != 0 && h1.key == h2.key);
		grp_env_free(&env);
		config_delete(cfg2);
	}
	config_delete(cfg);
}

/** put entry e (in no tree) in group gi */
static struct cr_entry*
grp_entry(struct cache_refresh* cr, const char* name, int gi, time_t now)
{
	struct cr_entry* e;
	(void)ask(cr, name, LDNS_RR_TYPE_A, now);
	e = find(cr, name, LDNS_RR_TYPE_A);
	unit_assert(e);
	cr_pend_remove(cr, e);
	cr_group_move(cr, e, gi);
	return e;
}

/** a refresh of e through a slot, answered with rcode */
static void
grp_refresh(struct cache_refresh* cr, struct cr_entry* e, int rcode,
	int probe, time_t now)
{
	int slot;
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now);
	unit_assert(slot >= 0 && cr->slots[slot].grp == e->grp);
	if(probe) {
		CR_GRP_T(cr, e)->br->probe_slot = slot;
		CR_GRP_T(cr, e)->br->probe_gen = cr->slots[slot].gen;
	}
	cache_refresh_done(cr, slot, cr->slots[slot].gen, rcode, now);
	clear_pending(cr);
}

/** the group table: keys, bounds, overflow, reclaim, a reused slot */
static void
group_table_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	int i, gi[20];
	time_t now = 1000;
	struct cr_entry* e;
	unit_show_feature("cache refresh upstream group table");
	unit_assert(cr->ngroups_used == 1 && cr->grp[0].used);
	unit_assert(cr->grp[0].br == &cr->br && cr->grp[0].ready ==
		&cr->ready && cr->grp[0].spare == &cr->spare);
	unit_assert(cr_group_map(cr, 0, NULL, 0, 0, now) == CR_GROUP_DEFAULT);
	for(i=0; i<20; i++)
		gi[i] = cr_group_map(cr, 0x100 + (uint32_t)i, NULL, 0, 0, now);
	for(i=0; i<14; i++)
		unit_assert(gi[i] == i+1 && cr->grp[i+1].key == 0x100u +
			(uint32_t)i && cr->grp[i+1].br->state == CR_BR_CLOSED);
	for(i=14; i<20; i++)
		unit_assert(gi[i] == CR_GROUP_OTHER);
	unit_assert(cr->regroup_logged == 1);
	unit_assert(cr->ngroups_used == 16);
	/* the same key maps to its slot */
	unit_assert(cr_group_map(cr, 0x105, NULL, 0, 0, now) == 6);
	unit_assert(cr_group_find(cr, 0x105) == 6 &&
		cr_group_find(cr, 0x100 + 15) == -1 &&
		cr_group_find(cr, 0) == -1);
	/* nothing refers to them: reclaimed, the default stays */
	cr_groups_reclaim(cr);
	unit_assert(cr->ngroups_used == 1 && cr->grp[0].used &&
		!cr->grp[1].used && !cr->grp[CR_GROUP_OTHER].used);
	/* reuse: a new generation, a fresh breaker; created by the load it
	 * starts half-open */
	{
		uint32_t gg = cr->grp[1].ggen;
		cr->grp[1].br->k = 5;
		unit_assert(cr_group_map(cr, 0x999, NULL, 0, 1, now) == 1);
		unit_assert(cr->grp[1].ggen != gg && cr->grp[1].br->k == 0 &&
			cr->grp[1].br->state == CR_BR_HALF_OPEN &&
			cr->grp[1].br->ramp_after == 0);
	}
	/* members and in flight keep a group */
	e = grp_entry(cr, "a.corp.test.", 1, now);
	unit_assert(cr->grp[1].members == 1 && cr->grp[0].members == 0);
	cr_groups_reclaim(cr);
	unit_assert(cr->grp[1].used);
	/* an outcome for a slot of an older use of its group: recorded
	 * nowhere */
	{
		int slot = cr_slot_take(cr, e, now);
		size_t lo = cr->st.late_outcome;
		unit_assert(slot >= 0 && cr->grp[1].inflight == 1);
		cr->grp[1].ggen++;
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		unit_assert(cr->st.late_outcome == lo + 1);
		unit_assert(cr->grp[1].inflight == 0 && cr->grp[1].fail == 1 &&
			cr->grp[1].br->ring_n == 0);
		clear_pending(cr);
	}
	cache_refresh_delete(cr);
}

/** a keyed slot freed while keys share the overflow group: the next
 * tick walks the table, so an overflowed key gets the free slot */
static void
group_overflow_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* n[CR_GROUPS], *o;
	char nm[32];
	int i;
	time_t now = 1000;
	unit_show_feature("cache refresh overflow group regroups");
	for(i=1; i<CR_GROUP_OTHER; i++) {
		snprintf(nm, sizeof(nm), "k%d.corp.test.", i);
		unit_assert(cr_group_map(cr, 0x200 + (uint32_t)i, NULL, 0, 0,
			now) == i);
		n[i] = grp_entry(cr, nm, i, now);
	}
	unit_assert(cr_group_map(cr, 0x300, NULL, 0, 0, now) ==
		CR_GROUP_OTHER);
	o = grp_entry(cr, "o.corp.test.", CR_GROUP_OTHER, now);
	/* nothing freed: no walk */
	cr->gens_valid = 1;
	cr_groups_reclaim(cr);
	unit_assert(cr->gens_valid == 1 && cr->ngroups_used == CR_GROUPS);
	/* slot 6 freed while the overflow group is in use: walk */
	cr_group_move(cr, n[6], CR_GROUP_DEFAULT);
	cr_groups_reclaim(cr);
	unit_assert(!cr->grp[6].used && cr->grp[CR_GROUP_OTHER].used);
	unit_assert(cr->gens_valid == 0);
	/* the overflow group empty: a freed slot needs no walk */
	cr_group_move(cr, o, CR_GROUP_DEFAULT);
	cr->gens_valid = 1;
	cr_groups_reclaim(cr);
	unit_assert(!cr->grp[CR_GROUP_OTHER].used && cr->gens_valid == 1);
	cr_group_move(cr, n[1], CR_GROUP_DEFAULT);
	cr_groups_reclaim(cr);
	unit_assert(!cr->grp[1].used && cr->gens_valid == 1);
	cache_refresh_delete(cr);
}

/** five first failures in group 1 open group 1 only; A2 and A3 within
 * the group */
static void
group_breaker_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* n[CR_BR_CONSEC+1];
	char nm[32];
	int i, g1, probe;
	time_t now = 1000;
	uint8_t ep0;
	int f0;
	unit_show_feature("cache refresh upstream group breaker");
	g1 = cr_group_map(cr, 0x4242, NULL, 0, 0, now);
	for(i=0; i<=CR_BR_CONSEC; i++) {
		snprintf(nm, sizeof(nm), "v%d.corp.test.", i);
		n[i] = grp_entry(cr, nm, g1, now);
	}
	ep0 = cr->br.epoch;
	f0 = cr->factor_eff;
	for(i=0; i<CR_BR_CONSEC; i++)
		grp_refresh(cr, n[i], LDNS_RCODE_SERVFAIL, 0, now);
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN &&
		cr->grp[g1].opens == 1);
	/* the gauges: two groups in use, group 1 paused */
	{
		int ng, no;
		cache_refresh_get_groups(cr, &ng, &no);
		unit_assert(ng == 2 && no == 1);
	}
	unit_assert(cr->br.state == CR_BR_CLOSED && cr->br.ring == 0 &&
		cr->br.ring_n == 0 && cr->br.epoch == ep0);
	/* the adaptive factor: tick_factor_group_test (only the tick
	 * moves it) */
	unit_assert(cr->factor_eff == f0);
	unit_assert(cr->st.backoff == 0 && cr->st.backoff_group == 1 &&
		cr->st.fail_group == CR_BR_CONSEC &&
		cr->st.done_group == CR_BR_CONSEC);
	/* a default probe success does not touch group 1's epoch */
	{
		uint8_t e1 = cr->grp[g1].br->epoch;
		cr_breaker_half_open(cr, 0, now);
		cr_breaker_record(cr, 0, 0, 1, 0, now);
		unit_assert(cr->grp[g1].br->epoch == e1);
	}
	/* the pause ends: the probe of a name with history fails. No reply
	 * was noted: that is silence, the pause doubles (A9) */
	now = cr->grp[g1].br->until;
	unit_assert(cr_group_allows(cr, &cr->grp[g1], now, (long long)now*1000,
		&probe) && probe);
	{
		int k = cr->grp[g1].br->k;
		grp_refresh(cr, n[0], LDNS_RCODE_SERVFAIL, 1, now);
		unit_assert(cr->grp[g1].br->state == CR_BR_OPEN &&
			cr->grp[g1].br->k == k+1);
		k = cr->grp[g1].br->k;
		/* a clean name as the probe doubles it */
		now = cr->grp[g1].br->until;
		unit_assert(cr_group_allows(cr, &cr->grp[g1], now,
			(long long)now*1000, &probe) && probe);
		grp_refresh(cr, n[CR_BR_CONSEC], LDNS_RCODE_SERVFAIL, 1, now);
		unit_assert(cr->grp[g1].br->k == k+1);
	}
	/* the gauge counts a group waiting for its probe (half-open) as
	 * open, and none once its probe succeeded (unbound-control.rst,
	 * refresh.groups_open) */
	{
		int ng, no;
		now = cr->grp[g1].br->until;
		unit_assert(cr_group_allows(cr, &cr->grp[g1], now,
			(long long)now*1000, &probe) && probe);
		unit_assert(cr->grp[g1].br->state == CR_BR_HALF_OPEN);
		cache_refresh_get_groups(cr, &ng, &no);
		unit_assert(ng == 2 && no == 1);
		grp_refresh(cr, n[1], LDNS_RCODE_NOERROR, 1, now);
		unit_assert(cr->grp[g1].br->state != CR_BR_OPEN &&
			cr->grp[g1].br->state != CR_BR_HALF_OPEN);
		cache_refresh_get_groups(cr, &ng, &no);
		unit_assert(ng == 2 && no == 0);
	}
	unit_assert(cr->br.state == CR_BR_CLOSED && cr->st.backoff == 0);
	/* A2 epochs per group: a name of group 2 that failed in group 2's
	 * epoch is not counted again when the default's epoch moves on (a
	 * successful default probe), only when its own group's does */
	{
		int g2 = cr_group_map(cr, 0x4343, NULL, 0, 0, now);
		struct cr_entry* w = grp_entry(cr, "w0.corp2.test.", g2, now);
		int rn;
		grp_refresh(cr, w, LDNS_RCODE_SERVFAIL, 0, now);
		rn = cr->grp[g2].br->ring_n;
		unit_assert(rn == 1 && cr->grp[g2].br->consec == 1);
		cr->br.epoch++;
		grp_refresh(cr, w, LDNS_RCODE_SERVFAIL, 0, now);
		unit_assert(cr->grp[g2].br->ring_n == rn &&
			cr->grp[g2].br->consec == 1);
		cr->grp[g2].br->epoch++;
		grp_refresh(cr, w, LDNS_RCODE_SERVFAIL, 0, now);
		unit_assert(cr->grp[g2].br->ring_n == rn + 1 &&
			cr->grp[g2].br->consec == 2);
	}
	cache_refresh_delete(cr);
}

/** put e (in no tree) in its group's ready tree by its deadline */
static void
grp_ready(struct cache_refresh* cr, struct cr_entry* e, time_t deadline)
{
	e->deadline = deadline;
	e->tkey = deadline;
	e->node.key = e;
	unit_assert(rbtree_insert(CR_GRP_T(cr, e)->ready, &e->node));
	e->where = CR_READY;
}

/** allowed and probe for every group */
static void
grp_allows(struct cache_refresh* cr, time_t now, int* allowed, int* probe)
{
	int i;
	for(i=0; i<CR_GROUPS; i++)
		allowed[i] = cr_group_allows(cr, &cr->grp[i], now,
			(long long)now*1000, &probe[i]);
}

/** the pick across groups */
static void
group_pick_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* d, *v, *v2, *e;
	int allowed[CR_GROUPS], probe[CR_GROUPS], spare, isprobe, g1;
	time_t now = 1000;
	unit_show_feature("cache refresh pick across upstream groups");
	g1 = cr_group_map(cr, 0x77, NULL, 0, 0, now);
	d = grp_entry(cr, "www.example.com.", CR_GROUP_DEFAULT, now);
	v = grp_entry(cr, "v0.corp.test.", g1, now);
	v2 = grp_entry(cr, "v1.corp.test.", g1, now);
	setfails(d, 0);
	grp_ready(cr, d, now + 50);
	grp_ready(cr, v, now + 20);
	grp_ready(cr, v2, now + 30);
	/* group 1 open: the default's head, though later */
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->until = now + 100;
	grp_allows(cr, now, allowed, probe);
	unit_assert(allowed[0] && !allowed[g1]);
	e = cr_pick_groups(cr, now, allowed, probe, &spare, &isprobe);
	unit_assert(e == d && !isprobe && !spare);
	/* both closed: earliest deadline first across groups */
	cr->grp[g1].br->state = CR_BR_CLOSED;
	grp_allows(cr, now, allowed, probe);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == v);
	/* the default half-open with its probe in flight: group 1 goes */
	cr_breaker_half_open(cr, 0, now);
	cr->br.probe_slot = 3;
	grp_allows(cr, now, allowed, probe);
	unit_assert(!allowed[0] && allowed[g1] && !probe[g1]);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == v && !isprobe);
	/* both half-open: the default's probe first */
	cr->br.probe_slot = -1;
	cr_breaker_half_open_t(cr, g1, now);
	grp_allows(cr, now, allowed, probe);
	unit_assert(probe[0] && probe[g1]);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == d && isprobe);
	cr->br.probe_slot = 5; /* in flight */
	grp_allows(cr, now, allowed, probe);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == v && isprobe);
	/* every candidate of group 1 dead: it waits, the default goes */
	cr->br.probe_slot = -1;
	cr_breaker_record(cr, 0, 0, 1, 0, now); /* default closed */
	v->fails = 1; v->fail_epochs = CR_DEAD_EPOCHS; v->flags |= CRF_RFAIL;
	v2->fails = 1; v2->fail_epochs = CR_DEAD_EPOCHS;
	v2->flags |= CRF_RFAIL;
	grp_allows(cr, now, allowed, probe);
	unit_assert(probe[g1] && !probe[0]);
	e = cr_pick_groups(cr, now, allowed, probe, &spare, &isprobe);
	unit_assert(e == d && !isprobe);
	/* the dead ones were set aside, in their group */
	unit_assert(v->where == CR_DUE && v->grp == g1);
	cache_refresh_delete(cr);
}

/** a ramping group has its own sub-cap; with one group the gate is the
 * one breaker's */
static void
group_ramp_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	int probe, g1, i, n = 0;
	time_t now = 1000;
	long long ms;
	unit_show_feature("cache refresh ramp sub-cap per group");
	/* one group: the gate of the default's ramp, as before */
	cr->br.state = CR_BR_RAMP;
	cr->br.ramp_start = now;
	for(i=0; i<200; i++) {
		long long t = (long long)now*1000 + (long long)i*500;
		/* a copy of the one breaker's ramp rate */
		int q = cr->set.rate/4 < 1 ? 1 : cr->set.rate/4;
		time_t steps = (time_t)(t/1000) - now;
		int old;
		steps /= CR_RAMP_STEP;
		while(steps-- > 0 && q < cr->set.rate)
			q *= 2;
		if(q > cr->set.rate)
			q = cr->set.rate;
		old = cr->inflight < cr->set.max_inflight &&
			cr->minute_count < q && (cr->last_issue_ms < 0 ||
			t >= cr->last_issue_ms + 60000/q);
		unit_assert(cr_gate_open(cr, t) == old);
		if(old) {
			cr->last_issue_ms = t;
			cr->minute_count++;
		}
	}
	cr->br.state = CR_BR_CLOSED;
	cr->minute_count = 0;
	cr->last_issue_ms = -1;
	/* two groups: group 1 ramps at rate/4, the default at full rate */
	g1 = cr_group_map(cr, 0x55, NULL, 0, 0, now);
	cr->grp[g1].br->state = CR_BR_RAMP;
	cr->grp[g1].br->ramp_start = now;
	ms = (long long)now*1000;
	for(i=0; i<60; i++) {
		if(cr_group_allows(cr, &cr->grp[g1], now, ms + i*1000, &probe)) {
			cr->grp[g1].minute_count++;
			cr->grp[g1].last_issue_ms = ms + i*1000;
			n++;
		}
		unit_assert(cr_group_allows(cr, &cr->grp[0], now, ms + i*1000,
			&probe));
	}
	unit_assert(n == cr->set.rate/4);
	/* the global gate runs at the configured rate */
	unit_assert(cr_gate_open(cr, ms));
	/* the default ramping with another group in use: its ramp is its
	 * own sub-cap, the global gate still runs at the configured rate
	 * (35.6, 35.13): rate/4 issues in the minute do not close it, and
	 * group 1 (closed) issues at full-rate spacing over the minute */
	cr->grp[g1].br->state = CR_BR_CLOSED;
	cr->br.state = CR_BR_RAMP;
	cr->br.ramp_start = now;
	cr->minute_count = cr->set.rate/4;
	cr->last_issue_ms = -1;
	unit_assert(cr_gate_open(cr, ms));
	cr->minute_count = 0;
	n = 0;
	for(i=0; i<60000; i += 60000/cr->set.rate) {
		if(cr_gate_open(cr, ms + i) && cr_group_allows(cr,
			&cr->grp[g1], now, ms + i, &probe)) {
			cr->minute_count++;
			cr->last_issue_ms = ms + i;
			n++;
		}
	}
	unit_assert(n == cr->set.rate);
	cache_refresh_delete(cr);
}

/** a client answer ends the pause of a group: each guard */
static void
group_answer_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct cr_peek pk;
	int g1;
	time_t since = 1000, now = 1300;
	unit_show_feature("cache refresh client answer ends a group pause");
	g1 = cr_group_map(cr, 0x31, (uint8_t*)"\004corp\004test", 11, 0,
		since);
	e = grp_entry(cr, "v0.corp.test.", g1, since);
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->since = since;
	cr->grp[g1].br->until = since + 900;
	/* a store at 1290 (ttl 60: expiry 1350, prefetch 1344) */
	mkpeek(&pk, 1350, 1344);
	pk.positive = 1;
	/* the same expiry as at the last peek, no recheck, no miss: not
	 * newly observed */
	e->deadline = 1350;
	e->tries = 0;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	/* the first look at a name (deadline 0) whose cached answer was
	 * stored before the pause began: no (guard 6, 35.13) */
	{
		struct cr_peek old;
		mkpeek(&old, 1214, 1208);
		old.positive = 1;
		cr->grp[g1].br->since = 1155;
		e->deadline = 0;
		e->tries = 0;
		unit_assert(!cr_group_answered(cr, e, &old, 1300));
		unit_assert(cr->grp[g1].br->state == CR_BR_OPEN);
		cr->grp[g1].br->since = since;
	}
	/* NXDOMAIN, an error: no */
	e->tries = 1;
	pk.rcode = LDNS_RCODE_NXDOMAIN;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	pk.rcode = LDNS_RCODE_SERVFAIL;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	pk.rcode = LDNS_RCODE_NOERROR;
	/* no records: no */
	pk.positive = 0;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	pk.positive = 1;
	/* our own refresh stored it: no */
	e->flags |= CRF_MEASURE|CRF_EVER;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	e->flags &= ~(CRF_MEASURE|CRF_EVER);
	/* stored before the pause: prefetched at 154, expiry 214, the pause
	 * from 155 (scaled by 1000) */
	{
		struct cr_peek old;
		mkpeek(&old, 1214, 1208);
		old.positive = 1;
		cr->grp[g1].br->since = 1155;
		e->deadline = 1160;
		e->tries = 0;
		unit_assert(!cr_group_answered(cr, e, &old, 1300));
		cr->grp[g1].br->since = since;
	}
	/* a message built anew (its prefetch time new) from the name's
	 * rrset that the group's servers sent before the pause, with
	 * another name's answer: no (guard 6, 35.16); the rrset stored
	 * after it: yes, below */
	e->tries = 1;
	pk.own_found = 1;
	pk.own_added = since;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN);
	pk.own_added = 900;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	/* stored at time 0 (testbound's clock starts there): before the
	 * pause, not 'none' */
	pk.own_added = 0;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	/* stored in the future, from before a backward clock step: no
	 * proof */
	pk.own_added = now + 5;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	/* the old rrset kept, but the network answered for the name after
	 * the pause began (35.17): guard 6 passes; ended below */
	pk.own_added = 900;
	pk.net_ok = 1;
	unit_assert(cr_own_fresh(&pk, since, now));
	pk.net_ok = 0;
	unit_assert(!cr_own_fresh(&pk, since, now));
	pk.own_added = since + 1;
	/* guard 6's margin: a message stored up to 9 s after since may
	 * be a prefetch from just before the outage (store estimate
	 * from the prefetch time, at most 9 s late): no; 10 s after: yes,
	 * ended further below. ttl 60: store at ttl-60 */
	{
		struct cr_peek m;
		mkpeek(&m, since + 60, since + 54);
		m.positive = 1;
		e->tries = 1;
		unit_assert(!cr_group_answered(cr, e, &m, now));
		mkpeek(&m, since + 9 + 60, since + 9 + 54);
		m.positive = 1;
		unit_assert(!cr_group_answered(cr, e, &m, now));
		unit_assert(cr->grp[g1].br->state == CR_BR_OPEN &&
			cr->grp[g1].resumed == 0);
	}
	/* the default group: no */
	cr_group_move(cr, e, CR_GROUP_DEFAULT);
	cr->br.state = CR_BR_OPEN;
	cr->br.since = since;
	e->tries = 1;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	cr->br.state = CR_BR_CLOSED;
	cr_group_move(cr, e, g1);
	/* a CNAME into a name with another upstream: the chain may have
	 * been built from the rrset cache and its target asked elsewhere,
	 * the group's servers never asked: no (guard 3, 35.5) */
	e->tries = 1;
	pk.ochain = 1;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN &&
		cr->grp[g1].resumed == 0);
	pk.ochain = 0;
	/* a new store after the pause began: ramp, resumed. Also a CNAME
	 * to a name with no data: a record of the group's servers */
	e->tries = 1;
	pk.positive = 0;
	pk.cname_len = 1;
	unit_assert(cr_group_answered(cr, e, &pk, now));
	pk.positive = 1;
	pk.cname_len = 0;
	unit_assert(cr->grp[g1].br->state == CR_BR_RAMP &&
		cr->grp[g1].br->ramp_start == now && cr->grp[g1].resumed == 1 &&
		cr->st.resumed == 1);
	/* a strictly later expiry than at the last peek also counts;
	 * half-open after its pause with a probe in flight: the probe
	 * slot is cleared */
	cr->grp[g1].br->state = CR_BR_HALF_OPEN;
	cr->grp[g1].br->ramp_after = 1;
	cr->grp[g1].br->from_open = 1;
	cr->grp[g1].br->probe_slot = 7;
	e->tries = 0;
	e->deadline = 1340;
	unit_assert(cr_group_answered(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_RAMP &&
		cr->grp[g1].br->probe_slot == -1 && cr->st.resumed == 2 &&
		cr->grp[g1].resumed == 2);
	/* ramping (guard 2): a client answer neither ends anything nor
	 * starts the ramp again */
	cr->grp[g1].br->ramp_start = now - 30;
	e->tries = 1;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_RAMP &&
		cr->grp[g1].br->ramp_start == now - 30 &&
		cr->st.resumed == 2);
	/* closed: nothing to end */
	cr->grp[g1].br->state = CR_BR_CLOSED;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	/* the half-open of a wake, a start or a reload with no outage
	 * before (from_open 0): the answer ends it as a probe would, but
	 * no pause ended, nothing is counted */
	cr->grp[g1].br->state = CR_BR_HALF_OPEN;
	cr->grp[g1].br->ramp_after = 1;
	cr->grp[g1].br->from_open = 0;
	cr->grp[g1].br->probe_slot = -1;
	cr->grp[g1].br->since = since;
	e->tries = 1;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_RAMP &&
		cr->st.resumed == 2 && cr->grp[g1].resumed == 2);
	cr->grp[g1].br->state = CR_BR_HALF_OPEN;
	cr->grp[g1].br->ramp_after = 0;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_CLOSED &&
		cr->st.resumed == 2);
	/* the first look at a name (deadline 0, no recheck, no miss seen:
	 * new to the table, first asked after the resolvers came back), its
	 * answer stored after the pause began: ends the pause (35.13) */
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->since = since;
	cr->grp[g1].br->until = since + 900;
	e->deadline = 0;
	e->tries = 0;
	e->flags &= ~CRF_GMISS;
	unit_assert(cr_group_answered(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_RAMP &&
		cr->st.resumed == 3 && cr->grp[g1].resumed == 3);
	cache_refresh_delete(cr);
}

/** a chained answer of a paused group's name: its first hop, the CNAME
 * of the name itself, stored after the pause began shows the group's
 * own servers answered (35.16) */
static void
group_chain_hop_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct cr_peek pk;
	int g1;
	time_t since = 1000, now = 1300;
	unit_show_feature("cache refresh chained answer, its own CNAME");
	g1 = cr_group_map(cr, 0x33, (uint8_t*)"\004corp\004test", 11, 0,
		since);
	e = grp_entry(cr, "c0.corp.test.", g1, since);
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->since = since;
	cr->grp[g1].br->until = since + 900;
	/* a client answer stored at 1290: a CNAME into another upstream */
	mkpeek(&pk, 1350, 1344);
	pk.positive = 1;
	pk.ochain = 1;
	/* its CNAME is from before the pause, only the target was fetched
	 * again: kept, rejected (guard 3, 35.15) */
	pk.own_found = 1;
	pk.own_added = 900;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 1);
	/* stored in the second the pause began: not after it */
	pk.own_added = since;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 1);
	/* stored at time 0: before the pause */
	pk.own_added = 0;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 1);
	/* in the future (a backward clock step): no proof */
	pk.own_added = now + 1;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 1);
	/* no first hop seen (none, or a DNAME above the name) */
	pk.own_found = 0;
	pk.own_added = since + 1;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 1);
	pk.own_found = 1;
	pk.own_added = 900;
	e->tries = 1;
	unit_assert(!cr_group_seen(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN &&
		cr->grp[g1].resumed == 0);
	/* the name failed in two pauses (dead, A2): the chained answer
	 * built from the old CNAME does not end that (35.15) */
	e->fails = 2;
	e->fail_epochs = 2;
	e->flags |= CRF_RFAIL;
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->fails == 2 && e->fail_epochs == 2 &&
		(e->flags & CRF_RFAIL));
	cr_unfile(cr, e);
	/* a default name's chain: the default does not look at it */
	cr_group_move(cr, e, CR_GROUP_DEFAULT);
	cr->br.since = since;
	pk.own_added = since + 1;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 1);
	pk.net_ok = 1;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 1);
	pk.net_ok = 0;
	cr_group_move(cr, e, g1);
	/* its old CNAME kept, but a refetch from the network answered for
	 * the name after the pause began (35.17): the group's own */
	pk.own_added = 900;
	pk.net_ok = 1;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 0);
	pk.net_ok = 0;
	pk.ochain = 1;
	/* its CNAME stored a second after the pause began: the group's
	 * servers answered; the answer ends the pause and the name's
	 * failure history */
	pk.own_added = since + 1;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 0);
	e->tries = 1;
	unit_assert(cr_group_seen(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_RAMP &&
		cr->grp[g1].resumed == 1 && cr->st.resumed == 1);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->fails == 0 && e->fail_epochs == 0 &&
		!(e->flags & CRF_RFAIL));
	cr_unfile(cr, e);
	/* half-open with every name dead after its pause (35.16): the
	 * same, closed at once as by a probe (no ramp was pending) */
	cr->grp[g1].br->state = CR_BR_HALF_OPEN;
	cr->grp[g1].br->from_open = 1;
	cr->grp[g1].br->ramp_after = 0;
	cr->grp[g1].br->probe_slot = -1;
	e->fails = 2;
	e->fail_epochs = 2;
	e->flags |= CRF_RFAIL;
	mkpeek(&pk, 1360, 1354);
	pk.positive = 1;
	pk.ochain = 1;
	pk.own_found = 1;
	pk.own_added = 1299;
	cr_chain_own_hop(cr, e, &pk, now);
	unit_assert(pk.ochain == 0);
	e->tries = 0;
	unit_assert(cr_group_seen(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_CLOSED &&
		cr->grp[g1].resumed == 2);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->fails == 0 && e->fail_epochs == 0);
	cache_refresh_delete(cr);
}

/** a network answer for a name of a paused group marks it (35.17) */
static void
group_net_answer_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e, *d;
	struct crq q, qd;
	int g1;
	time_t since = 1000, now = 1300;
	unit_show_feature("cache refresh network answer of a paused group");
	g1 = cr_group_map(cr, 0x35, (uint8_t*)"\004corp\004test", 11, 0,
		since);
	e = grp_entry(cr, "n0.corp.test.", g1, since);
	d = grp_entry(cr, "n0.example.com.", CR_GROUP_DEFAULT, since);
	mkq(&q, "n0.corp.test.", LDNS_RR_TYPE_A);
	mkq(&qd, "n0.example.com.", LDNS_RR_TYPE_A);
	/* closed: no outage, nothing marked */
	unit_assert(!cache_refresh_answered(cr, &q.qi, BIT_RD, now));
	unit_assert(!(e->flags & (CRF_NETOK|CRF_PENDING)));
	/* open, in the second the pause began: not after it */
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->since = since;
	unit_assert(!cache_refresh_answered(cr, &q.qi, BIT_RD, since));
	unit_assert(!(e->flags & CRF_NETOK));
	/* ramping: not an outage */
	cr->grp[g1].br->state = CR_BR_RAMP;
	unit_assert(!cache_refresh_answered(cr, &q.qi, BIT_RD, now));
	unit_assert(!(e->flags & CRF_NETOK));
	/* open, after since: marked and pushed */
	cr->grp[g1].br->state = CR_BR_OPEN;
	unit_assert(cache_refresh_answered(cr, &q.qi, BIT_RD, now));
	unit_assert((e->flags & CRF_NETOK) && (e->flags & CRF_PENDING));
	/* already pending: marked, not pushed again */
	e->flags &= ~CRF_NETOK;
	unit_assert(!cache_refresh_answered(cr, &q.qi, BIT_RD, now));
	unit_assert(e->flags & CRF_NETOK);
	clear_pending(cr);
	e->flags &= ~CRF_NETOK;
	/* half-open: marked */
	cr->grp[g1].br->state = CR_BR_HALF_OPEN;
	unit_assert(cache_refresh_answered(cr, &q.qi, BIT_RD, now));
	unit_assert(e->flags & CRF_NETOK);
	clear_pending(cr);
	e->flags &= ~CRF_NETOK;
	/* a default name: never, even in a DoH outage */
	cr->br.state = CR_BR_OPEN;
	cr->br.since = since;
	unit_assert(!cache_refresh_answered(cr, &qd.qi, BIT_RD, now));
	unit_assert(!(d->flags & (CRF_NETOK|CRF_PENDING)));
	cr->br.state = CR_BR_CLOSED;
	/* an untracked name: nothing */
	mkq(&qd, "n9.corp.test.", LDNS_RR_TYPE_A);
	unit_assert(!cache_refresh_answered(cr, &qd.qi, BIT_RD, now));
	/* marked while its refresh is in flight (a second mesh state, a
	 * client query with CD): not pushed, the outcome files it. One
	 * that does not succeed drops the mark, so a later drain, maybe in
	 * another outage, does not use it; a success pushes it and keeps
	 * the mark for that drain */
	cr->grp[g1].br->state = CR_BR_OPEN;
	{
		int rc[4] = {LDNS_RCODE_SERVFAIL, -1, CR_RCODE_KEPT,
			LDNS_RCODE_NOERROR}, i, slot;
		for(i=0; i<5; i++) {
			clear_pending(cr);
			cr_unfile(cr, e);
			e->flags &= ~CRF_NETOK;
			e->fails = 0;
			e->fail_epochs = 0;
			slot = cr_slot_take(cr, e, now);
			unit_assert(slot >= 0 && e->where == CR_INFLIGHT);
			unit_assert(!cache_refresh_answered(cr, &q.qi, BIT_RD,
				now));
			unit_assert((e->flags & CRF_NETOK) &&
				!(e->flags & CRF_PENDING));
			if(i == 4) {
				/* timed out */
				cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
				unit_assert(cr->slots[slot].gen == 0);
				unit_assert(!(e->flags & CRF_NETOK));
				continue;
			}
			cache_refresh_done(cr, slot, cr->slots[slot].gen,
				rc[i], now);
			if(i == 3)
				unit_assert((e->flags & CRF_NETOK) &&
					(e->flags & CRF_PENDING));
			else	unit_assert(!(e->flags & CRF_NETOK));
		}
	}
	clear_pending(cr);
	cache_refresh_delete(cr);
}

/** an answer rrset for peek_own_test */
static void
mkown(struct ub_packed_rrset_key* k, struct packed_rrset_data* d,
	struct crq* n, uint16_t type, time_t added)
{
	memset(k, 0, sizeof(*k));
	memset(d, 0, sizeof(*d));
	k->rk.dname = n->dn;
	k->rk.dname_len = n->qi.qname_len;
	k->rk.type = htons(type);
	k->rk.rrset_class = htons(LDNS_RR_CLASS_IN);
	k->entry.data = d;
	d->ttl_add = added;
}

/** the own rrset of a cached answer, and a DNAME in it (35.16) */
static void
peek_own_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct crq qn, qt, qd;
	struct ub_packed_rrset_key k[3];
	struct packed_rrset_data d[3];
	struct ub_packed_rrset_key* rs[3];
	struct reply_info rep;
	struct cr_peek pk;
	unit_show_feature("cache refresh own rrset of a cached answer");
	(void)ask(cr, "n0.corp.test.", LDNS_RR_TYPE_A, 100);
	e = find(cr, "n0.corp.test.", LDNS_RR_TYPE_A);
	unit_assert(e);
	mkq(&qn, "n0.corp.test.", LDNS_RR_TYPE_A);
	mkq(&qt, "x0.dn.example.com.", LDNS_RR_TYPE_A);
	memset(&rep, 0, sizeof(rep));
	rep.rrsets = rs;
	rs[0] = &k[0]; rs[1] = &k[1]; rs[2] = &k[2];
	/* the CNAME and its target: both found, with their store times */
	mkown(&k[0], &d[0], &qn, LDNS_RR_TYPE_CNAME, 500);
	mkown(&k[1], &d[1], &qt, LDNS_RR_TYPE_A, 600);
	rep.an_numrrsets = 2;
	memset(&pk, 0, sizeof(pk));
	memmove(pk.cname, qt.dn, qt.qi.qname_len);
	pk.cname_len = qt.qi.qname_len;
	cr_peek_own(e, &rep, &pk);
	unit_assert(pk.own_found && pk.own_added == 500);
	unit_assert(pk.tgt_found && pk.tgt_added == 600);
	/* a DNAME in the target's zone, down the chain: the first hop is
	 * still the name's own CNAME */
	mkq(&qd, "dn.example.com.", LDNS_RR_TYPE_DNAME);
	mkown(&k[0], &d[0], &qn, LDNS_RR_TYPE_CNAME, 500);
	mkown(&k[1], &d[1], &qd, LDNS_RR_TYPE_DNAME, 400);
	mkown(&k[2], &d[2], &qt, LDNS_RR_TYPE_A, 600);
	rep.an_numrrsets = 3;
	memset(&pk, 0, sizeof(pk));
	cr_peek_own(e, &rep, &pk);
	unit_assert(pk.own_found && pk.own_added == 500);
	/* a DNAME above the name: its CNAME was synthesized from the
	 * cached DNAME and stored anew, without asking anyone: hidden */
	mkq(&qd, "corp.test.", LDNS_RR_TYPE_DNAME);
	mkown(&k[0], &d[0], &qd, LDNS_RR_TYPE_DNAME, 400);
	mkown(&k[1], &d[1], &qn, LDNS_RR_TYPE_CNAME, 900);
	mkown(&k[2], &d[2], &qt, LDNS_RR_TYPE_A, 600);
	memset(&pk, 0, sizeof(pk));
	cr_peek_own(e, &rep, &pk);
	unit_assert(!pk.own_found && pk.own_added == 0);
	/* the same with the DNAME after the CNAME in the section */
	mkown(&k[0], &d[0], &qn, LDNS_RR_TYPE_CNAME, 900);
	mkown(&k[1], &d[1], &qd, LDNS_RR_TYPE_DNAME, 400);
	memset(&pk, 0, sizeof(pk));
	cr_peek_own(e, &rep, &pk);
	unit_assert(!pk.own_found && pk.own_added == 0);
	/* a DNAME at the name itself (not above it): the name's CNAME
	 * is not synthesized from it */
	mkq(&qd, "n0.corp.test.", LDNS_RR_TYPE_DNAME);
	mkown(&k[1], &d[1], &qd, LDNS_RR_TYPE_DNAME, 400);
	memset(&pk, 0, sizeof(pk));
	cr_peek_own(e, &rep, &pk);
	unit_assert(pk.own_found && pk.own_added == 900);
	cache_refresh_delete(cr);
}

/** guard 5's miss flag: tries reset after CR_MAX_TRIES and an answer
 * whose expiry is not later than the old deadline (stored with a shorter
 * TTL): only the miss seen in the pause makes it newly observed */
static void
group_gmiss_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct cr_peek pk;
	int g1;
	time_t since = 300, now = 401;
	unit_show_feature("cache refresh miss flag, an earlier expiry");
	g1 = cr_group_map(cr, 0x34, (uint8_t*)"\004corp\004test", 11, 0,
		since);
	e = grp_entry(cr, "v1.corp.test.", g1, since);
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->since = since;
	cr->grp[g1].br->until = since + 900;
	/* cached at 0 with TTL 3600, evicted; stored again at 400 with
	 * TTL 60: expiry 460, under the old deadline */
	e->deadline = 3600;
	e->tries = 0;
	mkpeek(&pk, 460, 454);
	pk.positive = 1;
	e->flags &= ~CRF_GMISS;
	unit_assert(!cr_group_answered(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN);
	e->flags |= CRF_GMISS;
	unit_assert(cr_group_answered(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_RAMP &&
		!(e->flags & CRF_GMISS));
	cache_refresh_delete(cr);
}

/** a name asked again and again while its group is paused: its tries
 * run out (reset to 0 after CR_MAX_TRIES rechecks) before the client's
 * answer is stored; the miss flag still lets that answer end the pause
 * (guard 5) */
static void
group_miss_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct cr_peek pk, none;
	int g1, i;
	time_t since = 1000, now = 1300;
	unit_show_feature("cache refresh client miss of a paused group");
	g1 = cr_group_map(cr, 0x32, (uint8_t*)"\004corp\004test", 11, 0,
		since);
	e = grp_entry(cr, "v0.corp.test.", g1, since);
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->since = since;
	cr->grp[g1].br->until = since + 900;
	memset(&none, 0, sizeof(none));
	/* the drain after each ask: absent, rechecked, tries 1, 2, 3, then
	 * reset to 0 (the cold tunnel takes longer than the rechecks) */
	for(i=0; i<=CR_MAX_TRIES; i++) {
		(void)ask(cr, "v0.corp.test.", LDNS_RR_TYPE_A, now);
		clear_pending(cr);
		cr_unfile(cr, e);
		unit_assert(!cr_group_seen(cr, e, &none, now));
		unit_assert(e->flags & CRF_GMISS);
		cr_classify(cr, e, &none, now, 0);
		now += 1;
	}
	unit_assert(e->tries == 0);
	cr_unfile(cr, e);
	/* the client's answer is stored (ttl 60, at now - 1) */
	mkpeek(&pk, now + 59, now + 53);
	pk.positive = 1;
	unit_assert(cr_group_seen(cr, e, &pk, now));
	unit_assert(cr->grp[g1].br->state == CR_BR_RAMP &&
		cr->grp[g1].resumed == 1 && !(e->flags & CRF_GMISS));
	/* a usable answer clears it; a miss in a closed group does not
	 * set it */
	cr->grp[g1].br->state = CR_BR_CLOSED;
	e->flags |= CRF_GMISS;
	unit_assert(!cr_group_seen(cr, e, &pk, now));
	unit_assert(!(e->flags & CRF_GMISS));
	unit_assert(!cr_group_seen(cr, e, &none, now));
	unit_assert(!(e->flags & CRF_GMISS));
	cache_refresh_delete(cr);
}

/** global events reach every group */
static void
group_events_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	int g1, slot;
	time_t now = 1000;
	unit_show_feature("cache refresh global events reach every group");
	g1 = cr_group_map(cr, 0x99, NULL, 0, 0, now);
	e = grp_entry(cr, "v0.corp.test.", g1, now);
	/* both open, k raised; a forward jump: both half-open, k 0 */
	cr->br.state = CR_BR_OPEN; cr->br.k = 3; cr->br.until = now + 500;
	cr->grp[g1].br->state = CR_BR_OPEN; cr->grp[g1].br->k = 4;
	cr->grp[g1].br->until = now + 500;
	/* its probe in flight is aborted by the jump */
	slot = cr_slot_take(cr, e, now);
	cr->grp[g1].br->probe_slot = slot;
	cr->grp[g1].br->probe_gen = cr->slots[slot].gen;
	cr->last_tick = now;
	cr->armed_ms = (long long)now*1000 + 1000;
	unit_assert(cr_clock_check(cr, now + 600, (long long)(now+600)*1000)
		== 1);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.k == 0);
	unit_assert(cr->grp[g1].br->state == CR_BR_HALF_OPEN &&
		cr->grp[g1].br->k == 0 && cr->grp[g1].br->ramp_after == 1 &&
		cr->grp[g1].br->probe_slot == -1 && cr->inflight == 0);
	clear_pending(cr);
	/* a backward step shifts every group */
	now += 600;
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->until = now + 100;
	cr->br.state = CR_BR_RAMP;
	cr->br.ramp_start = now - 10;
	cr->last_tick = now;
	unit_assert(cr_clock_check(cr, now - 50, (long long)(now-50)*1000)
		== -1);
	unit_assert(cr->grp[g1].br->until == now + 50 &&
		cr->br.ramp_start == now - 60);
	/* the quiet pause stops every group, not only the default: the
	 * tick has no other check for a group's names (cr_breaker_allows
	 * is the default's) */
	{
		int probe;
		cr->br.state = CR_BR_CLOSED;
		cr->grp[g1].br->state = CR_BR_CLOSED;
		cr->quiet_on = 1;
		unit_assert(!cr_group_allows(cr, &cr->grp[g1], now,
			(long long)now*1000, &probe));
		unit_assert(!cr_group_allows(cr, &cr->grp[CR_GROUP_DEFAULT],
			now, (long long)now*1000, &probe));
		cr->quiet_on = 0;
		unit_assert(cr_group_allows(cr, &cr->grp[g1], now,
			(long long)now*1000, &probe));
	}
	/* the end of a quiet pause: every group half-open */
	now -= 50;
	cr->br.state = CR_BR_CLOSED;
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->k = 2;
	cr->quiet_on = 1;
	cr->quiet_since = now - 100;
	(void)ask(cr, "www.example.com.", LDNS_RR_TYPE_A, now);
	unit_assert(!cr->quiet_on && cr->br.state == CR_BR_HALF_OPEN &&
		cr->grp[g1].br->state == CR_BR_HALF_OPEN &&
		cr->grp[g1].br->k == 0);
	clear_pending(cr);
	/* start: each group's own outage flag */
	cr->br.state = CR_BR_CLOSED;
	cr->grp[g1].br->state = CR_BR_OPEN;
	cache_refresh_timer_started(cr, (long long)now*1000 + 1000);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && !cr->br.from_open &&
		!cr->br.ramp_after);
	unit_assert(cr->grp[g1].br->state == CR_BR_HALF_OPEN &&
		cr->grp[g1].br->from_open && cr->grp[g1].br->ramp_after);
	cache_refresh_delete(cr);
}

/** the regroup walk after a change of the forwards */
static void
regroup_test(void)
{
	struct config_file* cfg = config_create();
	struct module_env env;
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e, *f;
	struct iter_upstream up;
	int g1, i;
	time_t now = 1000;
	uint8_t nm[] = "\004corp\004test";
	unit_show_feature("cache refresh regroup after forward changes");
	unit_assert(cfg);
	grp_zone(&cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "corp.test.", "192.0.2.53", NULL, NULL, 0);
	grp_env(&env, cfg);
	grp_up(&env, "v0.corp.test.", &up);
	g1 = cr_group_map(cr, up.key, up.zone, up.zone_len, 0, now);
	unit_assert(g1 == 1);
	e = grp_entry(cr, "v0.corp.test.", g1, now);
	f = grp_entry(cr, "v1.corp.test.", g1, now);
	e->tkey = now + 30;
	cr_file_t(cr, e, CR_DUE);
	f->tkey = now + 5;
	grp_ready(cr, f, now + 5);
	e->fails = 1; e->fail_epochs = 1; e->flags |= CRF_RFAIL;
	/* nothing changed: the first call reads the generations and walks
	 * once; nobody moves */
	for(i=0; i<16; i++)
		cache_refresh_regroup(cr, &env, now);
	unit_assert(e->grp == g1 && f->grp == g1 && cr->regroup_left == 0);
	/* forward_remove: they move to the default */
	forwards_delete_zone(env.fwds, LDNS_RR_CLASS_IN, nm, 0);
	for(i=0; i<16 && (i == 0 || cr->regroup_left > 0); i++)
		cache_refresh_regroup(cr, &env, now);
	unit_assert(e->grp == CR_GROUP_DEFAULT && f->grp == CR_GROUP_DEFAULT);
	unit_assert(e->where == CR_DUE && f->where == CR_READY);
	unit_assert(e->fail_epochs == 1 && e->fail_epoch ==
		(uint8_t)(cr->br.epoch - 1));
	unit_assert(cr->grp[g1].members == 0 && cr->grp[0].members == 2);
	unit_assert(rbtree_first(&cr->ready) != RBTREE_NULL &&
		rbtree_first(cr->grp[g1].ready) == RBTREE_NULL);
	/* forward_add with the same servers before the slot is reclaimed:
	 * the same slot, with its state */
	cr->grp[g1].br->state = CR_BR_OPEN;
	{
		struct config_file* c2 = config_create();
		struct iter_forwards* fw2;
		unit_assert(c2);
		grp_zone(&c2->forwards, "corp.test.", "192.0.2.53", NULL, NULL,
			0);
		fw2 = forwards_create();
		unit_assert(fw2 && forwards_apply_cfg(fw2, c2));
		/* move the zone over, as forward_add does */
		forwards_swap_tree(env.fwds, fw2);
		forwards_delete(fw2);
		config_delete(c2);
	}
	for(i=0; i<16 && (i == 0 || cr->regroup_left > 0); i++)
		cache_refresh_regroup(cr, &env, now);
	unit_assert(e->grp == g1 && cr->grp[g1].br->state == CR_BR_OPEN);
	/* an entry in flight is skipped by the walk; its outcome goes to
	 * its slot's group */
	{
		int slot;
		cr->grp[g1].br->state = CR_BR_CLOSED;
		cr->grp[g1].br->ring = cr->grp[g1].br->ring_new = 0;
		cr->grp[g1].br->ring_n = cr->grp[g1].br->consec = 0;
		cr_unfile(cr, e);
		slot = cr_slot_take(cr, e, now);
		unit_assert(slot >= 0 && cr->slots[slot].grp == g1);
		forwards_delete_zone(env.fwds, LDNS_RR_CLASS_IN, nm, 0);
		for(i=0; i<16 && (i == 0 || cr->regroup_left > 0); i++)
			cache_refresh_regroup(cr, &env, now);
		unit_assert(f->grp == CR_GROUP_DEFAULT);
		unit_assert(e->grp == g1 && e->where == CR_INFLIGHT);
		/* moved while in flight (no path does this today, the
		 * drain, the walk, the fire and a reload all leave an entry
		 * in flight alone): its outcome is that of a name with no
		 * history in the slot's group (A2), though it failed before */
		cr_group_move(cr, e, CR_GROUP_DEFAULT);
		unit_assert(e->flags & CRF_RFAIL);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		unit_assert(cr->grp[g1].br->ring_n == 1 &&
			(cr->grp[g1].br->ring & 1) &&
			(cr->grp[g1].br->ring_new & 1) &&
			cr->grp[g1].br->consec == 1);
		unit_assert(cr->br.ring_n == 0 && cr->grp[g1].inflight == 0);
		clear_pending(cr);
	}
	cache_refresh_delete(cr);
	grp_env_free(&env);
	config_delete(cfg);
}

/** a full reload creates the forwards anew: their generation may be the
 * one seen before, and the walk must still run */
static void
regroup_reload_test(void)
{
	struct config_file* cfg = config_create(), *c2 = config_create();
	struct module_env env;
	struct iter_forwards* fw2;
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct iter_upstream up;
	int g1, i;
	time_t now = 1000;
	unit_show_feature("cache refresh regroup after a full reload");
	unit_assert(cfg && c2);
	grp_zone(&cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "corp.test.", "192.0.2.53", NULL, NULL, 0);
	grp_env(&env, cfg);
	grp_up(&env, "v0.corp.test.", &up);
	g1 = cr_group_map(cr, up.key, up.zone, up.zone_len, 0, now);
	e = grp_entry(cr, "v0.corp.test.", g1, now);
	e->tkey = now + 30;
	cr_file_t(cr, e, CR_DUE);
	for(i=0; i<16; i++)
		cache_refresh_regroup(cr, &env, now);
	unit_assert(e->grp == g1 && cr->gens_valid);
	/* the reload: the zone is gone, the new forwards have the same
	 * generation as the old ones */
	grp_zone(&c2->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	fw2 = forwards_create();
	unit_assert(fw2 && forwards_apply_cfg(fw2, c2));
	unit_assert(fw2->gen == env.fwds->gen);
	forwards_delete(env.fwds);
	env.fwds = fw2;
	/* without the reload's reset the walk would not run */
	for(i=0; i<16; i++)
		cache_refresh_regroup(cr, &env, now);
	unit_assert(e->grp == g1);
	cache_refresh_reload(cr, 0, now);
	unit_assert(!cr->gens_valid);
	for(i=0; i<16 && (i == 0 || cr->regroup_left > 0); i++)
		cache_refresh_regroup(cr, &env, now);
	unit_assert(e->grp == CR_GROUP_DEFAULT && e->where == CR_DUE);
	cache_refresh_delete(cr);
	grp_env_free(&env);
	config_delete(cfg);
	config_delete(c2);
}

/** a refresh through a slot whose answer was a CNAME into a name of
 * another upstream (ochain), the target's group key okey (0 for the
 * default), as cr_fire sets it */
static int
ch_slot(struct cache_refresh* cr, struct cr_entry* e, int ochain,
	uint32_t okey, time_t now)
{
	int slot;
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now);
	unit_assert(slot >= 0 && cr->slots[slot].okey == 0 &&
		cr->slots[slot].ochain == 0);
	cr->slots[slot].okey = okey;
	cr->slots[slot].ochain = (uint8_t)ochain;
	if(ochain && e->grp == CR_GROUP_DEFAULT)
		cr->inflight_keyed++; /* as cr_fire */
	return slot;
}

/** a refresh through a slot whose answer was a CNAME into the group with
 * key okey; 0 is a plain refresh */
static int
cn_slot(struct cache_refresh* cr, struct cr_entry* e, uint32_t okey,
	time_t now)
{
	return ch_slot(cr, e, okey != 0, okey, now);
}

/** failures of public names that are CNAMEs into a group count in that
 * group, never in the default (35.12) */
static void
group_cname_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* c[CR_BR_CONSEC+1], *v;
	char nm[32];
	int i, g1, slot, f0;
	time_t now = 1000;
	unit_show_feature("cache refresh CNAME into another group");
	g1 = cr_group_map(cr, 0x5151, NULL, 0, 0, now);
	v = grp_entry(cr, "v0.corp.test.", g1, now);
	for(i=0; i<=CR_BR_CONSEC; i++) {
		snprintf(nm, sizeof(nm), "c%d.example.com.", i);
		c[i] = grp_entry(cr, nm, CR_GROUP_DEFAULT, now);
	}
	f0 = cr->factor_eff;
	/* the same name again and again: once in the group's ring */
	for(i=0; i<CR_BR_CONSEC+1; i++) {
		slot = cn_slot(cr, c[0], 0x5151, now);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
	}
	unit_assert(cr->grp[g1].br->ring_n == 1 &&
		cr->grp[g1].br->state == CR_BR_CLOSED);
	unit_assert(cr->br.ring_n == 0 && cr->st.fail_cname ==
		(size_t)CR_BR_CONSEC+1);
	/* different names: the group opens, the default does not move */
	for(i=1; i<CR_BR_CONSEC; i++) {
		slot = cn_slot(cr, c[i], 0x5151, now);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
	}
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN &&
		cr->st.backoff_group == 1);
	unit_assert(cr->br.state == CR_BR_CLOSED && cr->br.ring_n == 0 &&
		cr->st.backoff == 0 && cr->factor_eff == f0);
	unit_assert(cr->grp[0].fail == 0 && cr->grp[g1].fail ==
		(size_t)2*CR_BR_CONSEC);
	unit_assert(cr->st.fail_group == cr->st.fail);
	/* a timeout goes the same way */
	slot = cn_slot(cr, c[CR_BR_CONSEC], 0x5151, now);
	cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
	unit_assert(cr->st.timeout == 1 && cr->br.ring_n == 0 &&
		cr->grp[g1].fail == (size_t)2*CR_BR_CONSEC+1);
	clear_pending(cr);
	/* the default's probe: released, the default stays half-open */
	cr_breaker_half_open(cr, 0, now);
	c[1]->retry_at = 0;
	slot = cn_slot(cr, c[1], 0x5151, now);
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.probe_slot == -1
		&& cr->st.backoff == 0);
	/* its success is the default's: the probe closes it */
	slot = cn_slot(cr, c[2], 0x5151, now);
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NOERROR, now);
	unit_assert(cr->br.state == CR_BR_CLOSED);
	clear_pending(cr);
	/* a key no group has: recorded in no breaker, not the default */
	slot = cn_slot(cr, c[3], 0x9999, now);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(cr->br.ring_n == 0 && cr->grp[0].fail == 0);
	/* a name of another group keeps its own group's outcome */
	{
		int r = cr->grp[g1].br->ring_n;
		cr->grp[g1].br->state = CR_BR_CLOSED;
		cr->grp[g1].br->ring = cr->grp[g1].br->ring_new = 0;
		cr->grp[g1].br->ring_n = cr->grp[g1].br->consec = 0;
		slot = cn_slot(cr, v, 0x9999, now);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		unit_assert(cr->grp[g1].br->ring_n == 1);
		(void)r;
	}
	/* the default failing itself (its last outcome a failure, a DoH
	 * outage): the CNAME failure is recorded in no breaker, neither
	 * the target's nor the default's (35.13) */
	{
		int r1 = cr->grp[g1].br->ring_n, r0;
		size_t fc = cr->st.fail_cname;
		struct cr_entry* p = grp_entry(cr, "p0.example.com.",
			CR_GROUP_DEFAULT, now);
		clear_pending(cr);
		slot = cn_slot(cr, p, 0, now);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		r0 = cr->br.ring_n;
		unit_assert(cr->br.consec == 1 && r0 >= 1);
		for(i=0; i<CR_BR_CONSEC; i++) {
			c[i]->retry_at = 0;
			c[i]->flags &= ~CRF_RFAIL;
			slot = cn_slot(cr, c[i], 0x5151, now);
			cache_refresh_done(cr, slot, cr->slots[slot].gen,
				LDNS_RCODE_SERVFAIL, now);
		}
		unit_assert(cr->grp[g1].br->ring_n == r1 &&
			cr->grp[g1].br->state == CR_BR_CLOSED);
		unit_assert(cr->br.ring_n == r0 && cr->br.consec == 1 &&
			cr->br.state == CR_BR_CLOSED);
		unit_assert(cr->st.fail_cname == fc + CR_BR_CONSEC);
		/* a default success: the target is charged again */
		slot = cn_slot(cr, p, 0, now);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_NOERROR, now);
		clear_pending(cr);
		unit_assert(cr->br.consec == 0);
		c[0]->retry_at = 0;
		c[0]->flags &= ~CRF_RFAIL;
		slot = cn_slot(cr, c[0], 0x5151, now);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		unit_assert(cr->grp[g1].br->ring_n == r1 + 1);
	}
	unit_assert(cr->inflight == 0 && cr->inflight_keyed == 0);
	cache_refresh_delete(cr);
}

/** the groups other than the default share at most max_inflight-1
 * slots, the slots of CNAME names into them included; their late drops
 * never lower the adaptive factor (35.13) */
static void
group_keyed_cap_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* v[CR_MAX_SLOTS], *p, *q, *x;
	char nm[32];
	int i, g1, g2, s[CR_MAX_SLOTS], spare, isprobe;
	int allowed[CR_GROUPS], probe[CR_GROUPS];
	time_t now = 1000;
	unit_show_feature("cache refresh in-flight share of the other groups");
	cr->set.max_inflight = 4;
	g1 = cr_group_map(cr, 0x7171, NULL, 0, 0, now);
	g2 = cr_group_map(cr, 0x7272, NULL, 0, 0, now);
	for(i=0; i<4; i++) {
		snprintf(nm, sizeof(nm), "v%d.corp.test.", i);
		v[i] = grp_entry(cr, nm, i < 2 ? g1 : g2, now);
	}
	/* no default names: no share, every slot may be used */
	unit_assert(cr->grp[CR_GROUP_DEFAULT].members == 0);
	for(i=0; i<3; i++)
		s[i] = cn_slot(cr, v[i], 0, now);
	unit_assert(cr->inflight_keyed == 3 && !cr_keyed_full(cr));
	p = grp_entry(cr, "p0.example.com.", CR_GROUP_DEFAULT, now);
	q = grp_entry(cr, "c0.example.com.", CR_GROUP_DEFAULT, now);
	/* the two groups together: full at 3 */
	unit_assert(cr->ngroups_used == 3 && cr_keyed_full(cr));
	/* a default slot does not count */
	s[3] = cn_slot(cr, p, 0, now);
	unit_assert(cr->inflight_keyed == 3 && cr->inflight == 4);
	cache_refresh_done(cr, s[3], cr->slots[s[3]].gen, LDNS_RCODE_NOERROR,
		now);
	cache_refresh_done(cr, s[0], cr->slots[s[0]].gen, LDNS_RCODE_NOERROR,
		now);
	unit_assert(cr->inflight_keyed == 2 && !cr_keyed_full(cr));
	/* a CNAME name into a group counts, and is released as one */
	s[0] = cn_slot(cr, q, 0x7171, now);
	unit_assert(cr->inflight_keyed == 3 && cr_keyed_full(cr));
	cache_refresh_done(cr, s[0], cr->slots[s[0]].gen, LDNS_RCODE_NOERROR,
		now);
	unit_assert(cr->inflight_keyed == 2);
	/* a timeout releases its share */
	cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
	unit_assert(cr->inflight == 0 && cr->inflight_keyed == 0);
	clear_pending(cr);
	/* a cap of 1: no share */
	cr->set.max_inflight = 1;
	s[0] = cn_slot(cr, v[3], 0, now);
	unit_assert(cr_keyed_full(cr));
	cache_refresh_done(cr, s[0], cr->slots[s[0]].gen, LDNS_RCODE_NOERROR,
		now);
	unit_assert(!cr_keyed_full(cr) && cr->inflight_keyed == 0);
	cr->set.max_inflight = 4;
	clear_pending(cr);
	/* late drops: a corporate name dropped for the budget does not lower
	 * the factor, a default name does */
	for(i=0; i<CR_GROUPS; i++)
		allowed[i] = probe[i] = 0;
	allowed[g1] = 1;
	x = v[1];
	cr_unfile(cr, x);
	x->flags |= CRF_TIER_ACTIVE;
	grp_ready(cr, x, now + 1);
	cr->minute_late = 0;
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == NULL);
	unit_assert(cr->grp[g1].late == 1 && cr->st.late == 1 &&
		cr->minute_late == 0);
	/* a default name whose answer is a CNAME into g1: charged to g1 */
	allowed[g1] = 0;
	allowed[CR_GROUP_DEFAULT] = 1;
	cr_unfile(cr, q);
	q->ogrp = (uint8_t)g1;
	q->flags |= CRF_TIER_ACTIVE;
	grp_ready(cr, q, now + 1);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == NULL);
	unit_assert(cr->grp[g1].late == 2 && cr->grp[0].late == 0 &&
		cr->minute_late == 0 && cr->st.late == 2);
	/* the target's slots full: its cause is the in-flight share */
	for(i=0; i<3; i++)
		s[i] = cn_slot(cr, v[i == 0 ? 0 : i+1], 0, now);
	unit_assert(cr_keyed_full(cr));
	q->ogrp = (uint8_t)g1;
	q->flags |= CRF_TIER_ACTIVE;
	cr_unfile(cr, q);
	grp_ready(cr, q, now + 1);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == NULL);
	unit_assert(cr->grp[g1].late == 3 && cr->st.late_inflight == 1 &&
		cr->minute_late == 0);
	for(i=0; i<3; i++)
		cache_refresh_done(cr, s[i], cr->slots[s[i]].gen,
			LDNS_RCODE_NOERROR, now);
	clear_pending(cr);
	/* a plain default name: the budget, the factor goes down */
	cr_unfile(cr, p);
	p->flags |= CRF_TIER_ACTIVE;
	grp_ready(cr, p, now + 1);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == NULL);
	unit_assert(cr->grp[0].late == 1 && cr->minute_late == 1);
	cache_refresh_delete(cr);
}

/** failures of names of another group that are CNAMEs into a public
 * name: their own group's, never the default's, and in no breaker while
 * the default fails itself (a DoH outage); held and charged late by the
 * default's pause (35.14) */
static void
group_chain_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* sn[CR_BR_CONSEC+1], *c0, *p;
	char nm[32];
	int i, g1, slot, f0, spare, isprobe, r1, r0;
	int allowed[CR_GROUPS], probe[CR_GROUPS];
	size_t fc, lb, fg, dg;
	time_t now = 1000;
	unit_show_feature("cache refresh CNAME out of a group to a public name");
	g1 = cr_group_map(cr, 0x5252, NULL, 0, 0, now);
	for(i=0; i<=CR_BR_CONSEC; i++) {
		snprintf(nm, sizeof(nm), "s%d.corp.test.", i);
		sn[i] = grp_entry(cr, nm, g1, now);
	}
	c0 = grp_entry(cr, "c0.corp.test.", g1, now);
	p = grp_entry(cr, "p0.example.com.", CR_GROUP_DEFAULT, now);
	f0 = cr->factor_eff;
	/* the default healthy (off the VPN, the first hop is the one that
	 * fails): the name's own group opens, the default never moves */
	for(i=0; i<CR_BR_CONSEC; i++) {
		slot = ch_slot(cr, sn[i], 1, 0, now);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
	}
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN &&
		cr->st.backoff_group == 1);
	unit_assert(cr->br.state == CR_BR_CLOSED && cr->br.ring_n == 0 &&
		cr->br.consec == 0 && cr->st.backoff == 0 &&
		cr->factor_eff == f0);
	unit_assert(cr->grp[0].fail == 0 && cr->grp[g1].fail ==
		(size_t)CR_BR_CONSEC && cr->st.fail_cname ==
		(size_t)CR_BR_CONSEC);
	unit_assert(cr->inflight == 0 && cr->inflight_keyed == 0);
	clear_pending(cr);
	/* closed again; the default fails itself (a DoH outage): the chain
	 * failures are recorded in no breaker */
	cr->grp[g1].br->state = CR_BR_CLOSED;
	cr->grp[g1].br->ring = cr->grp[g1].br->ring_new = 0;
	cr->grp[g1].br->ring_n = cr->grp[g1].br->consec = 0;
	slot = cn_slot(cr, p, 0, now);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	r0 = cr->br.ring_n;
	unit_assert(cr->br.consec == 1 && r0 >= 1);
	fc = cr->st.fail_cname;
	fg = cr->st.fail_group;
	dg = cr->st.done_group;
	for(i=0; i<=CR_BR_CONSEC; i++) {
		sn[i]->retry_at = 0;
		sn[i]->flags &= ~CRF_RFAIL;
		slot = ch_slot(cr, sn[i], 1, 0, now);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
	}
	unit_assert(cr->grp[g1].br->ring_n == 0 &&
		cr->grp[g1].br->state == CR_BR_CLOSED &&
		cr->grp[g1].fail == (size_t)CR_BR_CONSEC);
	unit_assert(cr->br.ring_n == r0 && cr->br.consec == 1 &&
		cr->br.state == CR_BR_CLOSED);
	unit_assert(cr->st.fail_cname == fc + CR_BR_CONSEC + 1);
	/* out of the default's share of the summary warning (35.16) */
	unit_assert(cr->st.fail_group == fg + CR_BR_CONSEC + 1 &&
		cr->st.done_group == dg + CR_BR_CONSEC + 1);
	/* a plain corporate name still counts in its group */
	slot = cn_slot(cr, c0, 0, now);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(cr->grp[g1].br->ring_n == 1);
	clear_pending(cr);
	/* its group's probe, the default failing: released as aborted, the
	 * group stays half-open */
	cr->grp[g1].br->state = CR_BR_HALF_OPEN;
	cr->grp[g1].br->since = now;
	cr->grp[g1].br->probe_slot = -1;
	sn[0]->retry_at = 0;
	slot = ch_slot(cr, sn[0], 1, 0, now);
	cr->grp[g1].br->probe_slot = slot;
	cr->grp[g1].br->probe_gen = cr->slots[slot].gen;
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(cr->grp[g1].br->state == CR_BR_HALF_OPEN &&
		cr->grp[g1].br->probe_slot == -1 &&
		cr->st.backoff_group == 1);
	clear_pending(cr);
	/* a default success: the name's own group is charged again; as its
	 * probe it opens the group again */
	slot = cn_slot(cr, p, 0, now);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NOERROR, now);
	clear_pending(cr);
	unit_assert(cr->br.consec == 0);
	r0 = cr->br.ring_n;
	sn[1]->retry_at = 0;
	sn[1]->flags &= ~CRF_RFAIL;
	slot = ch_slot(cr, sn[1], 1, 0, now);
	cr->grp[g1].br->probe_slot = slot;
	cr->grp[g1].br->probe_gen = cr->slots[slot].gen;
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN &&
		cr->st.backoff_group == 2 && cr->br.ring_n == r0 &&
		cr->br.state == CR_BR_CLOSED);
	/* a timeout goes the same way: the default is closed and healthy,
	 * the group's (open: not recorded, the name backs off) */
	r1 = cr->grp[g1].br->ring_n;
	sn[2]->retry_at = 0;
	slot = ch_slot(cr, sn[2], 1, 0, now);
	cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
	unit_assert(cr->st.timeout == 1 && cr->br.consec == 0 &&
		cr->grp[0].fail == 1 && cr->grp[g1].br->ring_n == r1);
	unit_assert(cr->inflight == 0 && cr->inflight_keyed == 0);
	clear_pending(cr);
	/* late drops: the default paused holds the name; its late drop is
	 * the breaker's, charged to its own group, never the factor */
	cr->grp[g1].br->state = CR_BR_CLOSED;
	cr->br.state = CR_BR_OPEN;
	cr->br.since = now - 10;
	cr->br.until = now + 100;
	for(i=0; i<CR_GROUPS; i++)
		allowed[i] = probe[i] = 0;
	allowed[g1] = 1;
	cr_unfile(cr, sn[3]);
	sn[3]->ogrp = CR_OGRP_DEFAULT;
	sn[3]->flags |= CRF_TIER_ACTIVE;
	grp_ready(cr, sn[3], now + 1);
	cr->minute_late = 0;
	lb = cr->st.late_breaker;
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == NULL);
	unit_assert(cr->grp[g1].late == 1 && cr->grp[0].late == 0 &&
		cr->st.late_breaker == lb + 1 && cr->minute_late == 0);
	/* the default closed: its own group's cause, never the factor */
	cr->br.state = CR_BR_CLOSED;
	cr_unfile(cr, sn[4]);
	sn[4]->ogrp = CR_OGRP_DEFAULT;
	sn[4]->flags |= CRF_TIER_ACTIVE;
	grp_ready(cr, sn[4], now + 1);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == NULL);
	unit_assert(cr->grp[g1].late == 2 && cr->grp[0].late == 0 &&
		cr->st.late_breaker == lb + 1 && cr->minute_late == 0);
	cache_refresh_delete(cr);
}

/** a default name whose answer is a CNAME into an upstream that has no
 * group (no name of it is tracked): its slots count in the share of the
 * other upstreams, also with a single group, and its late drop while
 * that share is in use is the in-flight cause, not the budget (35.14) */
static void
group_chain_untracked_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* c[4], *p;
	char nm[32];
	int i, s[4], spare, isprobe;
	int allowed[CR_GROUPS], probe[CR_GROUPS];
	time_t now = 1000;
	unit_show_feature("cache refresh CNAME into an untracked upstream");
	cr->set.max_inflight = 4;
	for(i=0; i<4; i++) {
		snprintf(nm, sizeof(nm), "app%d.example.com.", i);
		c[i] = grp_entry(cr, nm, CR_GROUP_DEFAULT, now);
	}
	p = grp_entry(cr, "p0.example.com.", CR_GROUP_DEFAULT, now);
	unit_assert(cr->ngroups_used == 1);
	for(i=0; i<3; i++)
		s[i] = ch_slot(cr, c[i], 1, 0x6363, now);
	unit_assert(cr->inflight_keyed == 3 && cr_keyed_full(cr) &&
		cr->inflight == 3);
	/* the late drop of one more such name, held for the share */
	for(i=0; i<CR_GROUPS; i++)
		allowed[i] = probe[i] = 0;
	allowed[CR_GROUP_DEFAULT] = 1;
	cr_unfile(cr, c[3]);
	c[3]->ogrp = CR_OGRP_KEYED;
	c[3]->flags |= CRF_TIER_ACTIVE;
	grp_ready(cr, c[3], now + 1);
	cr->minute_late = 0;
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == NULL);
	unit_assert(cr->grp[0].late == 1 && cr->st.late_inflight == 1 &&
		cr->minute_late == 0);
	/* a plain default name late at the same time: the budget */
	cr_unfile(cr, p);
	p->flags |= CRF_TIER_ACTIVE;
	grp_ready(cr, p, now + 1);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == NULL);
	unit_assert(cr->grp[0].late == 2 && cr->minute_late == 1);
	/* their failures: in no breaker, the default does not move */
	for(i=0; i<3; i++)
		cache_refresh_done(cr, s[i], cr->slots[s[i]].gen,
			LDNS_RCODE_SERVFAIL, now);
	unit_assert(cr->br.ring_n == 0 && cr->br.consec == 0 &&
		cr->st.fail_group == 3 && cr->grp[0].fail == 0);
	unit_assert(cr->inflight == 0 && cr->inflight_keyed == 0 &&
		!cr_keyed_full(cr));
	cache_refresh_delete(cr);
}

/** cr_minute_blocked_check: with several groups, an empty default that
 * is not closed (half-open after a wake, with nothing to probe) does not
 * hold the factor; one default name or slot makes it hold (35.13) */
static void
minute_blocked_empty_default_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* p;
	int g1, slot;
	time_t now = 1000;
	unit_show_feature("cache refresh factor with an empty default group");
	g1 = cr_group_map(cr, 0x6464, NULL, 0, 0, now);
	(void)grp_entry(cr, "v0.corp.test.", g1, now);
	unit_assert(cr->ngroups_used > 1 &&
		cr->grp[CR_GROUP_DEFAULT].members == 0 &&
		cr->grp[CR_GROUP_DEFAULT].inflight == 0);
	cr_breaker_half_open(cr, 1, now);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN);
	cr->minute_blocked = 0;
	cr_minute_blocked_check(cr);
	unit_assert(cr->minute_blocked == 0);
	/* a default name: the default's state holds the factor */
	p = grp_entry(cr, "p0.example.com.", CR_GROUP_DEFAULT, now);
	cr_minute_blocked_check(cr);
	unit_assert(cr->minute_blocked == 1);
	/* no default name, but a default slot in flight (its name moved
	 * to another group since it was issued) */
	cr->minute_blocked = 0;
	slot = cn_slot(cr, p, 0, now);
	cr_group_move(cr, p, g1);
	unit_assert(cr->grp[CR_GROUP_DEFAULT].members == 0 &&
		cr->grp[CR_GROUP_DEFAULT].inflight == 1);
	cr_minute_blocked_check(cr);
	unit_assert(cr->minute_blocked == 1);
	cache_refresh_done(cr, slot, cr->slots[slot].gen, LDNS_RCODE_NOERROR,
		now);
	cr->minute_blocked = 0;
	cr_minute_blocked_check(cr);
	unit_assert(cr->minute_blocked == 0);
	cache_refresh_delete(cr);
}

/** the tick: a paused group that is not the default never holds the
 * adaptive factor down (35.4); the default's pause does */
static void
tick_factor_group_run(int default_open)
{
	struct cache_refresh* cr = mkcr(64);
	struct module_env env;
	struct timeval tv;
	time_t nowv = 50000, now = 50000;
	int g1, lo;
	memset(&env, 0, sizeof(env));
	env.now = &nowv;
	env.now_tv = &tv;
	cr->loaded = 1;
	g1 = cr_group_map(cr, 0x6161, NULL, 0, 0, now);
	(void)grp_entry(cr, "v0.corp.test.", g1, now);
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->since = now - 100;
	cr->grp[g1].br->until = now + 100000;
	if(default_open) {
		(void)grp_entry(cr, "www.example.com.", CR_GROUP_DEFAULT, now);
		cr->br.state = CR_BR_OPEN;
		cr->br.since = now - 100;
		cr->br.until = now + 100000;
	}
	lo = cr->set.lead;
	cr->factor_eff = lo;
	cr->last_tick = now - 1;
	cr->minute_start = now;
	cr->minute_allow = cr->set.rate;
	cr->armed_s = now;
	cr->armed_ms = (long long)now*1000;
	tv.tv_sec = now; tv.tv_usec = 0;
	(void)cache_refresh_tick(cr, &env, NULL);
	unit_assert(cr->minute_blocked == default_open);
	/* the next rate minute: the factor follows the last one */
	now += 60;
	nowv = now;
	tv.tv_sec = now;
	cr->armed_s = now;
	cr->armed_ms = (long long)now*1000;
	(void)cache_refresh_tick(cr, &env, NULL);
	unit_assert(cr->minute_start == now);
	if(default_open)
		unit_assert(cr->factor_eff == lo);
	else	unit_assert(cr->factor_eff == lo + 25);
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN && cr->inflight == 0);
	cache_refresh_delete(cr);
}

/** cr_minute_blocked_check and the tick, with a paused group */
static void
tick_factor_group_test(void)
{
	unit_show_feature("cache refresh factor with a paused group");
	tick_factor_group_run(0);
	tick_factor_group_run(1);
}

/** the fire check of an entry whose upstream group changed since it was
 * filed (the regroup walk has not come to it): it moves to its new
 * group, nothing is sent, and the tick is not used up (35.12 #2) */
static void
fire_mismatch_test(void)
{
	struct config_file* cfg = config_create();
	struct module_env env;
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct iter_upstream up;
	struct timeval tv;
	time_t now = 1000;
	int g1, r;
	size_t sent;
	unit_show_feature("cache refresh fire after an upstream change");
	unit_assert(cfg);
	grp_zone(&cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "corp.test.", "192.0.2.53", NULL, NULL, 0);
	grp_env(&env, cfg);
	env.msg_cache = slabhash_create(1, 4, 1024*1024, msgreply_sizefunc,
		query_info_compare, query_entry_delete, reply_info_delete,
		NULL);
	unit_assert(env.msg_cache);
	env.now = &now;
	tv.tv_sec = now; tv.tv_usec = 0;
	env.now_tv = &tv;
	grp_up(&env, "v0.corp.test.", &up);
	g1 = cr_group_map(cr, up.key, up.zone, up.zone_len, 0, now);
	/* filed in the default group: the zone was added since */
	e = grp_entry(cr, "v0.corp.test.", CR_GROUP_DEFAULT, now);
	grp_ready(cr, e, now + 20);
	sent = cr->st.sent;
	lock_basic_lock(&cr->lock);
	r = cr_fire(cr, &env, NULL, e, now, (long long)now*1000, 1, 0);
	lock_basic_unlock(&cr->lock);
	unit_assert(r == 0);
	unit_assert(e->grp == g1 && e->where == CR_READY &&
		cr->grp[g1].members == 1 && cr->grp[0].members == 0);
	unit_assert(cr->st.sent == sent && cr->inflight == 0 &&
		cr->br.probe_slot == -1 && cr->grp[g1].br->probe_slot == -1);
	cache_refresh_delete(cr);
	slabhash_delete(env.msg_cache);
	grp_env_free(&env);
	config_delete(cfg);
}

/** the drain uses a network answer mark once: it is cleared when the
 * drain looks at the entry, so a later look, maybe in another outage,
 * does not see it (35.17) */
static void
drain_netok_test(void)
{
	struct config_file* cfg = config_create();
	struct module_env env;
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct iter_upstream up;
	struct crq q;
	struct timeval tv;
	time_t now = 50000;
	int g1;
	unit_show_feature("cache refresh drain uses a network answer once");
	unit_assert(cfg);
	grp_zone(&cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "corp.test.", "192.0.2.53", NULL, NULL, 0);
	grp_env(&env, cfg);
	env.msg_cache = slabhash_create(1, 4, 1024*1024, msgreply_sizefunc,
		query_info_compare, query_entry_delete, reply_info_delete,
		NULL);
	unit_assert(env.msg_cache);
	env.now = &now;
	tv.tv_sec = now; tv.tv_usec = 0;
	env.now_tv = &tv;
	cr->loaded = 1;
	grp_up(&env, "v0.corp.test.", &up);
	g1 = cr_group_map(cr, up.key, up.zone, up.zone_len, 0, now);
	e = grp_entry(cr, "v0.corp.test.", g1, now);
	cr->grp[g1].br->state = CR_BR_OPEN;
	cr->grp[g1].br->since = now - 100;
	cr->grp[g1].br->until = now + 100000;
	cr->last_tick = now - 1;
	cr->minute_start = now;
	cr->minute_allow = cr->set.rate;
	cr->armed_s = now;
	cr->armed_ms = (long long)now*1000;
	mkq(&q, "v0.corp.test.", LDNS_RR_TYPE_A);
	unit_assert(cache_refresh_answered(cr, &q.qi, BIT_RD, now));
	unit_assert((e->flags & CRF_NETOK) && (e->flags & CRF_PENDING));
	(void)cache_refresh_tick(cr, &env, NULL);
	unit_assert(!(e->flags & (CRF_NETOK|CRF_PENDING)));
	unit_assert(cr->grp[g1].br->state == CR_BR_OPEN);
	cache_refresh_delete(cr);
	slabhash_delete(env.msg_cache);
	grp_env_free(&env);
	config_delete(cfg);
}

/** a dead name of group gi, parked, that failed at t */
static struct cr_entry*
mkdead(struct cache_refresh* cr, const char* name, int gi, time_t t,
	time_t now)
{
	struct cr_entry* e = grp_entry(cr, name, gi, now);
	cr_unfile(cr, e);
	e->hits = 10;
	e->ttl_full = 60;
	setfails(e, CR_DEAD_EPOCHS);
	e->fail_epochs = CR_DEAD_EPOCHS;
	e->fail_time = t;
	return e;
}

/** e is sent as the probe of a dead name of its group; the slot */
static int
dead_slot(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	struct cr_group* g = CR_GRP_T(cr, e);
	int slot;
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now);
	unit_assert(slot >= 0);
	cr->slots[slot].dead = 1;
	cr->slots[slot].asked = 1;
	g->br->probe_slot = slot;
	g->br->probe_gen = cr->slots[slot].gen;
	g->dead_next = now + CR_DEAD_PROBE_EVERY;
	g->dead_wake = 0;
	return slot;
}

/** the choice and the timing of the probe of a dead name (A5) */
static void
dead_pick_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 3600);
	struct cr_group* g;
	struct cr_entry* a, *b, *c, *d, *l;
	int g1, spare, isprobe, i;
	int allowed[CR_GROUPS], probe[CR_GROUPS];
	time_t now = 10000;
	unit_show_feature("cache refresh probe of a dead name, choice");
	for(i=0; i<CR_GROUPS; i++)
		allowed[i] = probe[i] = 1;
	g1 = cr_group_map(cr, 0x77, NULL, 0, 0, now);
	g = &cr->grp[g1];
	cr_breaker_half_open_t(cr, g1, now);
	cr_breaker_half_open_t(cr, CR_GROUP_DEFAULT, now);
	/* no dead name: the next walk is a while later */
	unit_assert(cr_dead_due(g) <= now);
	unit_assert(cr_dead_pick(cr, g, now) == NULL);
	unit_assert(cr_dead_due(g) == now + CR_DEAD_WAIT);
	a = mkdead(cr, "a.corp.test.", g1, now-300, now);
	b = mkdead(cr, "b.corp.test.", g1, now-500, now);
	c = mkdead(cr, "c.corp.test.", g1, now-400, now);
	d = mkdead(cr, "d.example.com.", CR_GROUP_DEFAULT, now-900, now);
	unit_assert(cr_dead_pick(cr, g, now) == NULL);
	g->dead_look = 0;
	/* the one that failed longest ago, parked or filed; never of the
	 * default group, not even at a wake */
	unit_assert(cr_dead_pick(cr, g, now) == b);
	unit_assert(cr_dead_pick(cr, &cr->grp[0], now) == NULL);
	cr->grp[0].dead_wake = 1;
	unit_assert(cr_dead_pick(cr, &cr->grp[0], now) == NULL);
	cr->grp[0].dead_wake = 0;
	b->tkey = now + 1000;
	cr_file_t(cr, b, CR_DUE);
	unit_assert(cr_pick_groups(cr, now, allowed, probe, &spare,
		&isprobe) == b);
	unit_assert(isprobe == CR_PROBE_DEAD && spare == 1);
	(void)d;
	/* a dead name that only the fallback has answered has no known TTL: it
	 * can be the probe too, but not while it is blocked or found local */
	b->ttl_full = 0;
	unit_assert(cr_dead_pick(cr, g, now) == c);
	b->flags |= CRF_FALLBACK;
	unit_assert(cr_dead_pick(cr, g, now) == b);
	b->flags |= CRF_BLOCKED;
	unit_assert(cr_dead_pick(cr, g, now) == c);
	b->flags &= ~CRF_BLOCKED;
	b->flags |= CRF_NOFETCH;
	unit_assert(cr_dead_pick(cr, g, now) == c);
	b->flags &= ~(CRF_NOFETCH|CRF_FALLBACK);
	b->ttl_full = 60;
	/* equal times: by name, not by the order of the bins */
	b->fail_time = a->fail_time = c->fail_time;
	unit_assert(cr_dead_pick(cr, g, now) == a);
	/* names the refresher would not fetch are passed over */
	a->flags |= CRF_BLOCKED;
	unit_assert(cr_dead_pick(cr, g, now) == b);
	b->ttl_full = 0;
	unit_assert(cr_dead_pick(cr, g, now) == c);
	a->flags &= ~CRF_BLOCKED;
	b->ttl_full = 60;
	/* a failure in the future (the clock stepped back) is now */
	a->fail_time = now + 5000;
	b->fail_time = now - 1;
	c->fail_time = now;
	unit_assert(cr_dead_pick(cr, g, now) == b && a->fail_time == now);
	/* the interval, and a wake in it: one credit */
	g->dead_next = now + 100;
	unit_assert(cr_dead_pick(cr, g, now+99) == NULL);
	unit_assert(cr_dead_pick(cr, g, now+100) == b);
	g->dead_wake = 1;
	unit_assert(cr_dead_due(g) <= now && cr_dead_pick(cr, g, now) == b);
	g->dead_wake = 0;
	g->dead_next = 0;
	/* a name of the group that is not dead, wherever it is: no dead one,
	 * and the next walk a while later (A6); at a wake it is the probe
	 * (A8). But one that the refresher would never fetch (4 blocked, 5
	 * asked once only, 6 no TTL known, 7 found to be local) does not
	 * count, at a wake or not. 8: no TTL known and asked once, but its
	 * answer is the fallback's, so it is fetched */
	l = mkdead(cr, "l.corp.test.", g1, 0, now);
	for(i=0; i<9; i++) {
		int live = (i < 4 || i == 8);
		setfails(l, i ? 1 : 0);
		l->fail_epochs = (uint8_t)(i ? 1 : 0);
		l->hits = (uint16_t)((i == 5 || i == 8) ? 1 : 10);
		l->ttl_full = ((i == 6 || i == 8) ? 0 : 60);
		l->flags &= ~(CRF_BLOCKED|CRF_NOFETCH|CRF_FALLBACK);
		if(i == 4)
			l->flags |= CRF_BLOCKED;
		else if(i == 7)
			l->flags |= CRF_NOFETCH;
		else if(i == 8)
			l->flags |= CRF_FALLBACK;
		cr_unfile(cr, l);
		l->tkey = now + (i == 1 ? 20 : 3000);
		if(i == 1 || i == 2)
			cr_file_t(cr, l, CR_DUE);
		g->dead_look = 0;
		g->dead_wake = 0;
		unit_assert(cr_dead_pick(cr, g, now) == (live ? NULL : b));
		unit_assert(cr_dead_due(g) == (live ? now + CR_DEAD_WAIT : 0));
		g->dead_look = 0;
		g->dead_wake = 1;
		unit_assert(cr_dead_pick(cr, g, now) == (live ? l : b));
		unit_assert(g->dead_wake == 1);
		g->dead_wake = 0;
	}
	/* one of another group does not count, nor once it is dead too */
	cr_group_move(cr, l, CR_GROUP_DEFAULT);
	g->dead_look = 0;
	unit_assert(cr_dead_pick(cr, g, now) == b);
	cr_group_move(cr, l, g1);
	setfails(l, CR_DEAD_EPOCHS);
	l->fail_epochs = CR_DEAD_EPOCHS;
	l->fail_time = now;
	unit_assert(cr_dead_pick(cr, g, now) == b);
	cache_refresh_delete(cr);
}

/** whose turn it is, for the delegation point dp, after the address after:
 * the last number of the address the server selection takes, 0 if none */
static int
turn_next(struct iter_env* ie, struct module_env* env, struct delegpt* dp,
	const char* after, int open_target)
{
	struct sockaddr_storage ss;
	socklen_t len = 0;
	struct delegpt_addr* a;
	int lame = 0, rd = 0, last = 0;
	memset(&ss, 0, sizeof(ss));
	if(after)
		unit_assert(extstrtoaddr(after, &ss, &len, 53));
	iter_refresh_turn(ie, env, dp, LDNS_RR_TYPE_A, open_target, &ss, len);
	a = iter_server_selection(ie, env, dp, dp->name, dp->namelen,
		LDNS_RR_TYPE_A, &lame, &rd, open_target, NULL, 60);
	if(a)
		last = ((uint8_t*)&((struct sockaddr_in*)&a->addr)->
			sin_addr)[3];
	iter_refresh_turn_done(dp);
	for(a = dp->target_list; a; a = a->next_target)
		unit_assert(!a->allow_unresponsive && !a->not_its_turn);
	return last;
}

/** the server address the next probe of a dead name asks (A10) */
static void
dead_turn_test(void)
{
	const char* addrs[4] = { "192.0.2.54", "192.0.2.52", "192.0.2.55",
		"192.0.2.53" };
	struct config_file* cfg = config_create();
	struct regional* region = regional_create();
	struct module_env env;
	struct iter_env ie;
	struct crq z;
	struct timeval tv;
	time_t now = 1000;
	int held, i, k;
	unit_show_feature("cache refresh probe of a dead name, server turn");
	unit_assert(cfg && region);
	config_auto_slab_values(cfg);
	mkq(&z, "corp.test.", LDNS_RR_TYPE_A);
	tv.tv_sec = now; tv.tv_usec = 0;
	memset(&env, 0, sizeof(env));
	memset(&ie, 0, sizeof(ie));
	env.cfg = cfg;
	env.now = &now;
	env.now_tv = &tv;
	env.rnd = ub_initstate(NULL);
	ie.supports_ipv4 = 1;
	ie.outbound_msg_retry = 100;
	ie.donotq = donotq_create();
	unit_assert(env.rnd && ie.donotq);
	/* 192.0.2.55 is on the do-not-query list */
	cfg_strlist_insert(&cfg->donotqueryaddrs, strdup("192.0.2.55"));
	unit_assert(donotq_apply_cfg(ie.donotq, cfg));
	/* which of .52, .53 and .54 the infra cache holds back: a bitmap */
	for(held=0; held<8; held++) {
		struct delegpt* dp[2];
		env.infra_cache = infra_create(cfg);
		unit_assert(env.infra_cache);
		for(k=0; k<2; k++) {
			dp[k] = delegpt_create(region);
			unit_assert(dp[k] && delegpt_set_name(dp[k], region,
				z.qi.qname));
			for(i=0; i<4; i++) {
				struct sockaddr_storage ss;
				socklen_t len;
				/* the other zone has another order */
				unit_assert(extstrtoaddr(addrs[k?3-i:i], &ss,
					&len, 53));
				unit_assert(delegpt_add_addr(dp[k], region,
					&ss, len, 0, 0, NULL, -1, NULL));
			}
			delegpt_add_unused_targets(dp[k]);
		}
		for(i=0; i<3; i++) {
			struct sockaddr_storage ss;
			socklen_t len;
			int vs, rtt, j;
			uint8_t lk;
			char s[32];
			if(!(held & (1<<i)))
				continue;
			snprintf(s, sizeof(s), "192.0.2.%d", 52+i);
			unit_assert(extstrtoaddr(s, &ss, &len, 53));
			unit_assert(infra_host(env.infra_cache, &ss, len,
				dp[0]->name, dp[0]->namelen, now, &vs, &lk,
				&rtt));
			for(j=0; j<12; j++)
				unit_assert(infra_rtt_update(env.infra_cache,
					&ss, len, dp[0]->name, dp[0]->namelen,
					LDNS_RR_TYPE_A, -1, rtt, now) &&
					infra_host(env.infra_cache, &ss, len,
					dp[0]->name, dp[0]->namelen, now, &vs,
					&lk, &rtt));
		}
		for(k=0; k<2; k++) {
			/* the next one, and around; .55 is passed over */
			unit_assert(turn_next(&ie, &env, dp[k], "192.0.2.52",
				0) == 53);
			unit_assert(turn_next(&ie, &env, dp[k], "192.0.2.53",
				0) == 54);
			unit_assert(turn_next(&ie, &env, dp[k], "192.0.2.54",
				0) == 52);
			/* one that is not configured (any more) */
			unit_assert(turn_next(&ie, &env, dp[k], "192.0.2.1",
				0) == 52);
			unit_assert(turn_next(&ie, &env, dp[k], "192.0.2.99",
				0) == 52);
			/* another port is another server */
			unit_assert(turn_next(&ie, &env, dp[k],
				"192.0.2.53@5353", 0) >= 52);
			/* none failed yet: any of them */
			i = turn_next(&ie, &env, dp[k], NULL, 0);
			unit_assert(i >= 52 && i <= 54);
		}
		infra_delete(env.infra_cache);
	}
	{
		/* one server: again the same one. But not while the address
		 * of another server name is not known */
		struct delegpt* dp = delegpt_create(region);
		struct sockaddr_storage ss;
		socklen_t len;
		struct crq n;
		env.infra_cache = infra_create(cfg);
		unit_assert(dp && env.infra_cache && delegpt_set_name(dp,
			region, z.qi.qname));
		unit_assert(extstrtoaddr("192.0.2.52", &ss, &len, 53));
		unit_assert(delegpt_add_addr(dp, region, &ss, len, 0, 0,
			NULL, -1, NULL));
		delegpt_add_unused_targets(dp);
		unit_assert(turn_next(&ie, &env, dp, "192.0.2.52", 0) == 52);
		unit_assert(turn_next(&ie, &env, dp, "192.0.2.52", 1) == 0);
		unit_assert(turn_next(&ie, &env, dp, "192.0.2.51", 1) == 52);
		mkq(&n, "ns.example.com.", LDNS_RR_TYPE_A);
		unit_assert(delegpt_add_ns(dp, region, n.qi.qname, 0, NULL,
			53));
		unit_assert(turn_next(&ie, &env, dp, "192.0.2.52", 0) == 0);
		unit_assert(turn_next(&ie, &env, dp, NULL, 0) == 52);
		infra_delete(env.infra_cache);
	}
	donotq_delete(ie.donotq);
	ub_randfree(env.rnd);
	regional_destroy(region);
	config_delete(cfg);
}

/** the number of log lines in the file that have the text */
static int
log_lines_with(FILE* f, const char* text)
{
	char line[1024];
	int n = 0;
	rewind(f);
	while(fgets(line, (int)sizeof(line), f))
		if(strstr(line, text))
			n++;
	return n;
}

/** the outcomes of the probe of a dead name (A5) */
static void
dead_outcome_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 3600);
	struct cr_group* g;
	struct cr_entry* a, *b;
	int g1, slot, i;
	uint8_t ep;
	size_t dg, fg;
	time_t now = 10000;
	enum verbosity_value oldverb = verbosity;
	FILE* lf;
	unit_show_feature("cache refresh probe of a dead name, outcome");
	g1 = cr_group_map(cr, 0x77, NULL, 0, 0, now);
	g = &cr->grp[g1];
	a = mkdead(cr, "a.corp.test.", g1, now-500, now);
	b = mkdead(cr, "b.corp.test.", g1, now-400, now);
	cr_breaker_half_open_t(cr, g1, now);
	ep = g->br->epoch;
	/* it fails, by its answer and by the slot deadline: half-open as
	 * before, nothing counted, the name last, its class given back */
	for(i=0; i<2; i++) {
		struct cr_entry* e = i ? b : a;
		unit_assert(cr_dead_pick(cr, g, now) == e);
		slot = dead_slot(cr, e, now);
		cr->slots[slot].refill = 1;
		cr->slots[slot].wait_since = 77;
		e->flags &= ~CRF_REFILL_EV;
		e->wait_since = 0;
		if(i == 0)
			cache_refresh_done(cr, slot, cr->slots[slot].gen,
				LDNS_RCODE_SERVFAIL, now);
		else	cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
		unit_assert(g->br->state == CR_BR_HALF_OPEN &&
			g->br->probe_slot == -1 && g->br->epoch == ep &&
			g->br->k == 0 && g->opens == 0 &&
			cr->st.backoff_group == 0);
		unit_assert(g->br->from_open && g->br->ramp_after);
		unit_assert(e->fails == CR_DEAD_EPOCHS && cr_entry_dead(e) &&
			e->fail_time >= now && e->where == CR_DUE);
		unit_assert((e->flags & CRF_REFILL_EV) &&
			e->wait_since == 77);
		unit_assert(cr_dead_pick(cr, g, now + 899) == NULL);
		now += CR_DEAD_PROBE_EVERY;
	}
	unit_assert(g->fail == 2 && cr->st.timeout == 1);
	/* a's turn again. Aborted: still half-open, not an outcome */
	unit_assert(cr_dead_pick(cr, g, now) == a);
	slot = dead_slot(cr, a, now);
	cache_refresh_done(cr, slot, cr->slots[slot].gen, -1, now);
	unit_assert(g->br->state == CR_BR_HALF_OPEN &&
		g->br->probe_slot == -1 && g->fail == 2);
	/* it succeeds: as any probe, here after an outage */
	slot = dead_slot(cr, a, now);
	g->dead_wake = 1;
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NOERROR, now);
	clear_pending(cr);
	unit_assert(g->br->state == CR_BR_RAMP && !cr_entry_dead(a) &&
		a->fail_epochs == 0 && !g->dead_wake);
	/* the other side of its chain fails too: says nothing */
	cr_breaker_half_open_t(cr, g1, now);
	cr->br.consec = 1;
	slot = dead_slot(cr, b, now);
	cr->slots[slot].ochain = 1;
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(g->br->state == CR_BR_HALF_OPEN && !g->br->from_open &&
		g->br->probe_slot == -1);
	/* its first hop answered, a later one failed or hangs: the group
	 * answers, also while the other side fails. The name failed, and
	 * the default's breaker and failure share do not see it */
	for(i=0; i<2; i++) {
		cr_breaker_half_open_t(cr, g1, now);
		slot = dead_slot(cr, b, now);
		cr->slots[slot].ochain = 1;
		b->fail_time = now - 400;
		cache_refresh_first_hop(cr, slot, cr->slots[slot].gen + 1,
			1, 1, NULL, 0);
		unit_assert(!cr->slots[slot].hop);
		cache_refresh_first_hop(cr, slot, cr->slots[slot].gen,
			1, 1, NULL, 0);
		unit_assert(cr->slots[slot].hop);
		dg = cr->st.done_group;
		fg = cr->st.fail_group;
		if(i == 0)
			cache_refresh_done(cr, slot, cr->slots[slot].gen,
				LDNS_RCODE_SERVFAIL, now);
		else	cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
		unit_assert(g->br->state == CR_BR_CLOSED && cr_entry_dead(b) &&
			b->where == CR_DUE && cr->br.consec == 1);
		/* it is the last in turn, and its backoff does not grow */
		unit_assert(b->fails == CR_DEAD_EPOCHS && b->fail_time ==
			now + (i ? CR_SLOT_DEADLINE : 0));
		unit_assert(cr->st.done_group == dg+1 &&
			cr->st.fail_group == fg+1);
	}
	/* a chain inside the group's upstream: its later hops are the
	 * group's own, the first one proves nothing */
	cr_breaker_half_open_t(cr, g1, now);
	slot = dead_slot(cr, b, now);
	cr->slots[slot].ichain = 1;
	cache_refresh_first_hop(cr, slot, cr->slots[slot].gen,
			1, 1, NULL, 0);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(g->br->state == CR_BR_HALF_OPEN);
	/* an ordinary probe whose first hop was answered: the same */
	slot = dead_slot(cr, b, now);
	cr->slots[slot].dead = 0;
	cache_refresh_first_hop(cr, slot, cr->slots[slot].gen,
			1, 1, NULL, 0);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(g->br->state == CR_BR_RAMP && g->opens == 0);
	/* a refresh that is not the probe, or whose group is not half-open:
	 * its first hop does not count, the failure does (35.14). Not if the
	 * target is in another forward or stub zone, also when no group has
	 * that key (i 2) */
	for(i=0; i<3; i++) {
		cr->br.consec = 0;
		cr_breaker_half_open_t(cr, g1, now);
		g->br->state = (i == 1) ? CR_BR_HALF_OPEN : CR_BR_CLOSED;
		g->br->consec = 0;
		setfails(b, 0);
		b->fail_epochs = 0;
		b->flags &= ~CRF_RFAIL;
		slot = dead_slot(cr, b, now);
		cr->slots[slot].dead = 0;
		cr->slots[slot].ochain = 1;
		cr->slots[slot].okey = (i == 2) ? 0x99 : 0;
		cr->slots[slot].replied = 1;
		g->br->probe_slot = -1;
		cache_refresh_first_hop(cr, slot, cr->slots[slot].gen,
			1, 1, NULL, 0);
		dg = g->ok;
		fg = g->fail;
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		unit_assert(g->ok == dg && g->fail == fg+1);
		unit_assert(g->br->state == ((i == 1) ? CR_BR_HALF_OPEN :
			CR_BR_CLOSED) && b->fails == 1);
		if(i != 1)
			unit_assert(g->br->consec == (i == 0));
		unit_assert(b->fail_epochs == (i == 0));
		setfails(b, CR_DEAD_EPOCHS);
		b->fail_epochs = CR_DEAD_EPOCHS;
	}
	/* a probe of the default group with a chain into this one: its first
	 * hop does not count, the failure is not the default's and does not
	 * close it (A4) */
	{
		struct cr_entry* p = mkdead(cr, "p.example.com.",
			CR_GROUP_DEFAULT, now-100, now);
		setfails(p, 0);
		p->fail_epochs = 0;
		cr_breaker_half_open_t(cr, CR_GROUP_DEFAULT, now);
		slot = dead_slot(cr, p, now);
		cr->slots[slot].dead = 0;
		cr->slots[slot].ochain = 1;
		cr->slots[slot].okey = 0x77;
		cache_refresh_first_hop(cr, slot, cr->slots[slot].gen,
			1, 1, NULL, 0);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		unit_assert(cr->br.state == CR_BR_HALF_OPEN &&
			cr->br.probe_slot == -1 && cr->grp[0].opens == 0);
	}
	/* its query never went out: the interval and the wake are put back,
	 * by a failure, the slot deadline and an abort; it says nothing about
	 * an outage. It is logged at verbosity 1 once, the next ones in a
	 * row at verbosity 2 */
	lf = tmpfile();
	unit_assert(lf && !g->dead_unsent);
	log_file(lf);
	for(i=0; i<5; i++) {
		size_t dr = cr->st.dropped, to = cr->st.timeout;
		size_t gs = g->sent, gf = g->fail, fl = cr->st.fail;
		dg = cr->st.done_group;
		fg = cr->st.fail_group;
		verbosity = (i < 4 ? VERB_OPS : VERB_DETAIL);
		cr_breaker_half_open_t(cr, g1, now);
		g->br->from_open = 0;
		g->br->ramp_after = 0;
		slot = dead_slot(cr, b, now);
		/* as counted at the issue */
		cr->st.sent = 5;
		cr->st.refill = 3;
		cr->st.joined = 2;
		g->sent++;
		cr->slots[slot].empty = (uint8_t)(i != 3);
		/* 4: it joined a lookup that was sent before */
		cr->slots[slot].asked = (uint8_t)(i == 4);
		cr->slots[slot].joined = (uint8_t)(i == 4);
		cr->slots[slot].dead_next = now - 7;
		cr->slots[slot].dead_wake = (uint8_t)(i != 3);
		if(i == 1)
			cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
		else	cache_refresh_done(cr, slot, cr->slots[slot].gen,
				i == 2 ? -1 : LDNS_RCODE_SERVFAIL, now);
		unit_assert(g->dead_next == now - 7 &&
			g->dead_wake == (i != 3));
		unit_assert(g->dead_look == now + (i == 2 ? 2 :
			CR_DEAD_WAIT + (i == 1 ? CR_SLOT_DEADLINE : 0)));
		unit_assert(g->br->state == CR_BR_HALF_OPEN &&
			g->br->probe_slot == -1 && !g->br->from_open &&
			!g->br->ramp_after);
		/* counted as dropped, nothing else */
		unit_assert(cr->st.dropped == dr+1 && cr->st.sent == 4 &&
			cr->st.refill == (i != 3 ? 2 : 3) &&
			cr->st.joined == (i == 4 ? 1 : 2));
		unit_assert(g->sent == gs && g->fail == gf &&
			cr->st.fail == fl && cr->st.timeout == to &&
			cr->st.done_group == dg && cr->st.fail_group == fg);
		unit_assert(g->dead_unsent);
		unit_assert(log_lines_with(lf, "not sent") == (i < 4 ? 1 : 2));
	}
	verbosity = oldverb;
	log_file(stderr);
	fclose(lf);
	/* the same after the statistics were reset in between: not below 0 */
	{
		struct cr_stats st;
		size_t tr;
		int x;
		cr_breaker_half_open_t(cr, g1, now);
		slot = dead_slot(cr, b, now);
		cr->slots[slot].asked = 0;
		cr->st.sent = 5;
		cache_refresh_stats_reset(cr);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		cache_refresh_get_stats(cr, &st, &tr, &x, &x, &x);
		unit_assert(cr->st.sent == 4 && st.sent == 0 &&
			st.dropped == 1);
	}
	/* the address asked: kept for the next one when the probe was sent
	 * and failed, by an answer or the deadline. Not when it did not leave
	 * (2: it was on its way), was aborted (3), joined a lookup (4) or
	 * was answered (5). 6: also when the other side of its CNAME chain
	 * fails too, that probe says nothing about an outage only */
	for(i=0; i<7; i++) {
		struct sockaddr_storage ss, old;
		socklen_t len, oldlen;
		unit_assert(extstrtoaddr("192.0.2.53", &old, &oldlen, 53));
		unit_assert(extstrtoaddr("192.0.2.54", &ss, &len, 53));
		memcpy(&g->dead_addr, &old, oldlen);
		g->dead_addrlen = oldlen;
		cr_breaker_half_open_t(cr, g1, now);
		slot = dead_slot(cr, b, now);
		cr->slots[slot].asked = 0;
		cr->slots[slot].joined = (uint8_t)(i == 4);
		if(i == 6) {
			cr->br.consec = 1;
			cr->slots[slot].ochain = 1;
			g->br->from_open = 0;
		}
		unit_assert(cr->slots[slot].addrlen == 0);
		cache_refresh_first_hop(cr, slot, cr->slots[slot].gen, 1, 0,
			&ss, len);
		unit_assert(cr->slots[slot].addrlen == len);
		if(i == 2) {
			cache_refresh_first_hop(cr, slot,
				cr->slots[slot].gen, 0, 0, NULL, 0);
			unit_assert(cr->slots[slot].addrlen == 0);
		}
		g->dead_unsent = 1;
		if(i == 1)
			cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
		else	cache_refresh_done(cr, slot, cr->slots[slot].gen,
				i == 3 ? -1 : (i == 5 ? LDNS_RCODE_NOERROR :
				LDNS_RCODE_SERVFAIL), now);
		clear_pending(cr);
		if(i == 6)
			unit_assert(!g->br->from_open);
		if(i < 2 || i == 6)
			unit_assert(sockaddr_cmp(&g->dead_addr,
				g->dead_addrlen, &ss, len) == 0);
		else	unit_assert(sockaddr_cmp(&g->dead_addr,
				g->dead_addrlen, &old, oldlen) == 0);
		unit_assert(g->dead_unsent == (i == 2 || i == 3 || i == 4));
		setfails(b, CR_DEAD_EPOCHS);
		b->fail_epochs = CR_DEAD_EPOCHS;
	}
	cr_breaker_half_open_t(cr, g1, now);
	/* sent: the interval stands, also when it is aborted */
	slot = dead_slot(cr, b, now);
	cr->slots[slot].asked = 0;
	cr->slots[slot].dead_wake = 1;
	cache_refresh_first_hop(cr, slot, cr->slots[slot].gen, 1, 0,
		NULL, 0);
	unit_assert(cr->slots[slot].asked && !cr->slots[slot].hop);
	cache_refresh_done(cr, slot, cr->slots[slot].gen, -1, now);
	unit_assert(g->dead_next == now + CR_DEAD_PROBE_EVERY &&
		!g->dead_wake);
	/* it was on its way, but did not leave (no route): not sent */
	slot = dead_slot(cr, b, now);
	cr->slots[slot].dead_next = now - 7;
	cr->slots[slot].dead_wake = 1;
	cache_refresh_first_hop(cr, slot, cr->slots[slot].gen, 0, 0,
		NULL, 0);
	unit_assert(!cr->slots[slot].asked);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(g->dead_next == now - 7 && g->dead_wake &&
		g->dead_look == now + CR_DEAD_WAIT);
	/* it joined a client's lookup that took the CNAME from the cache and
	 * asked the target's upstream only: an answer is not the group's. 0
	 * a dead name, 1 an ordinary probe, 2 the chain is not known. But 3
	 * the group's own chain, 4 it was asked: as any success */
	for(i=0; i<5; i++) {
		cr_breaker_half_open_t(cr, g1, now);
		slot = dead_slot(cr, b, now);
		cr->slots[slot].dead = (uint8_t)(i == 0);
		cr->slots[slot].joined = 1;
		cr->slots[slot].ochain = (uint8_t)(i != 2 && i != 3);
		cr->slots[slot].ichain = (uint8_t)(i == 3);
		cr->slots[slot].asked = (uint8_t)(i == 4);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_NOERROR, now);
		clear_pending(cr);
		unit_assert((g->br->state == CR_BR_HALF_OPEN) == (i < 3));
		unit_assert(g->br->probe_slot == -1);
		if(i < 3)
			unit_assert(cr_entry_dead(b) && b->where == CR_DUE);
		setfails(b, CR_DEAD_EPOCHS);
		b->fail_epochs = CR_DEAD_EPOCHS;
	}
	/* the same for a refresh that is not the probe, and for the probe of
	 * the default group: a success */
	for(i=0; i<2; i++) {
		struct cr_entry* p = i ? find(cr, "p.example.com.",
			LDNS_RR_TYPE_A) : b;
		int gi = i ? CR_GROUP_DEFAULT : g1;
		unit_assert(p);
		cr_breaker_half_open_t(cr, gi, now);
		slot = dead_slot(cr, p, now);
		cr->slots[slot].dead = 0;
		cr->slots[slot].joined = 1;
		cr->slots[slot].ochain = 1;
		cr->slots[slot].asked = 0;
		if(i == 0)
			g->br->probe_slot = -1;
		dg = cr->st.ok;
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_NOERROR, now);
		clear_pending(cr);
		unit_assert(cr->st.ok == dg+1);
		if(i == 1)
			unit_assert(cr->br.state != CR_BR_HALF_OPEN);
		setfails(b, CR_DEAD_EPOCHS);
		b->fail_epochs = CR_DEAD_EPOCHS;
	}
	/* dropped by the mesh: the interval and the wake are put back */
	{
		struct cr_issue_undo is;
		cr_breaker_half_open_t(cr, g1, now);
		slot = dead_slot(cr, b, now);
		cr_note_issue(cr, b, slot, 1, now, (long long)now*1000, &is);
		unit_assert(!is.dead);
		is.dead = 1;
		is.dead_next = now - 5;
		is.dead_wake = 1;
		cr_issue_dropped(cr, &is, now);
		unit_assert(g->dead_next == now - 5 && g->dead_wake &&
			cr_dead_due(g) == now + 2 &&
			g->br->probe_slot == -1);
	}
	cache_refresh_delete(cr);
}

/** add a local-zone to a config */
static void
add_lz(struct config_file* cfg, const char* name, const char* type)
{
	char* n = strdup(name), *t = strdup(type);
	unit_assert(n && t);
	unit_assert(cfg_str2list_insert(&cfg->local_zones, n, t));
}

/** an engine with one list */
static struct adblock*
mkab(const char* text)
{
	struct adblock* ab = adblock_create();
	struct adb_list* l;
	struct adblock_stats st;
	unit_assert(ab);
	l = adb_list_create("t", 0);
	unit_assert(l);
	unit_assert(adb_list_feed(l, (const uint8_t*)text, strlen(text)));
	unit_assert(adb_list_finish(l, &st));
	unit_assert(adblock_set_list(ab, l, "t"));
	return ab;
}

/** store a message for name: rcode, and with target a CNAME to it */
static void
dead_msg(struct module_env* env, const char* name, int rcode, time_t ttl,
	const char* target, struct ub_packed_rrset_key* key,
	struct packed_rrset_data* d, uint8_t* rd, time_t now)
{
	static size_t len;
	static time_t rttl;
	struct crq q, t;
	struct query_info kq;
	struct reply_info* rep;
	struct msgreply_entry* m;
	hashvalue_type h;
	mkq(&q, name, LDNS_RR_TYPE_A);
	kq = q.qi;
	kq.qname = memdup(q.qi.qname, q.qi.qname_len);
	unit_assert(kq.qname);
	rep = construct_reply_info_base(NULL, (uint16_t)(BIT_QR|BIT_RD|BIT_RA|
		rcode), 1, ttl, ttl, ttl+100, 0, target?1:0, 0, 0,
		target?1:0, sec_status_unchecked, LDNS_EDE_NONE);
	unit_assert(rep);
	if(target) {
		mkown(key, d, &q, LDNS_RR_TYPE_CNAME, now);
		key->rk.dname = kq.qname;
		lock_rw_init(&key->entry.lock);
		key->id = 1;
		mkq(&t, target, LDNS_RR_TYPE_A);
		sldns_write_uint16(rd, (uint16_t)t.qi.qname_len);
		memcpy(rd+2, t.qi.qname, t.qi.qname_len);
		len = t.qi.qname_len + 2;
		rttl = ttl;
		d->ttl = ttl;
		d->count = 1;
		d->rr_len = &len;
		d->rr_ttl = &rttl;
		d->rr_data = (uint8_t**)(rd + 264);
		d->rr_data[0] = rd;
		rep->rrsets[0] = key;
		rep->ref[0].key = key;
		rep->ref[0].id = 1;
	}
	h = query_info_hash(&kq, BIT_RD);
	m = query_info_entrysetup(&kq, rep, h);
	unit_assert(m);
	slabhash_insert(env->msg_cache, h, &m->entry, rep, NULL);
}

/** pick the probe of a dead name and run its fire checks; the mesh is full,
 * so one that would be sent is dropped there */
static struct cr_entry*
dead_try(struct cache_refresh* cr, struct module_env* env,
	struct local_zones* zones, struct cr_group* g, time_t now)
{
	struct cr_entry* e;
	*env->now = now;
	lock_basic_lock(&cr->lock);
	e = cr_dead_pick(cr, g, now);
	if(e)
		unit_assert(cr_fire(cr, env, zones, e, now,
			(long long)now*1000, CR_PROBE_DEAD, 1) == 1);
	lock_basic_unlock(&cr->lock);
	return e;
}

/** the fire checks of the probe of a dead name: what is passed over, what
 * is sent whatever is cached, and what a drop by the mesh puts back */
static void
dead_fire_test(void)
{
	struct config_file* cfg = config_create();
	struct local_zones* zones = local_zones_create();
	struct module_env env;
	struct module_stack stack;
	struct cache_refresh* cr = mkcr_warm(64, 3600);
	struct cr_group* g;
	struct cr_entry* e[10];
	struct iter_upstream up;
	struct timeval tv;
	struct ub_packed_rrset_key key;
	struct packed_rrset_data d;
	uint64_t rd[64];
	char nm[32];
	int g1, i, r;
	time_t now = 50000, t = now;
	unit_show_feature("cache refresh probe of a dead name, fire checks");
	unit_assert(cfg && zones);
	grp_zone(&cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "corp.test.", "192.0.2.53", NULL, NULL, 0);
	add_lz(cfg, "test.", "nodefault");
	add_lz(cfg, "n0.corp.test.", "static");
	add_lz(cfg, "n1.corp.test.", "static");
	unit_assert(local_zones_apply_cfg(zones, cfg));
	grp_env(&env, cfg);
	env.cfg = cfg;
	env.cache_refresh = cr;
	env.msg_cache = slabhash_create(1, 4, 1024*1024, msgreply_sizefunc,
		query_info_compare, query_entry_delete, reply_info_delete,
		NULL);
	env.auth_zones = auth_zones_create();
	unit_assert(env.msg_cache && env.auth_zones);
	env.auth_zones->adblock = mkab("||ads.example.com^\n");
	env.now = &now;
	tv.tv_sec = now; tv.tv_usec = 0;
	env.now_tv = &tv;
	memset(&stack, 0, sizeof(stack));
	env.mesh = mesh_create(&stack, &env);
	unit_assert(env.mesh);
	env.mesh->max_reply_states = 0;
	grp_up(&env, "n0.corp.test.", &up);
	g1 = cr_group_map(cr, up.key, up.zone, up.zone_len, 0, now);
	g = &cr->grp[g1];
	for(i=0; i<10; i++) {
		snprintf(nm, sizeof(nm), "n%d.corp.test.", i);
		e[i] = mkdead(cr, nm, g1, now-500+i, now);
	}
	cr_breaker_half_open_t(cr, g1, now);
	/* n0 and n1 are local now: passed over, each once, then n2. The mesh
	 * drops it: the interval and the wake are as before */
	g->dead_next = now + 300;
	g->dead_wake = 1;
	unit_assert(dead_try(cr, &env, zones, g, t) == e[0]);
	unit_assert(cr->st.skip_local == 1 && cr_dead_due(g) == t+2);
	t += 2;
	unit_assert(dead_try(cr, &env, zones, g, t) == e[1]);
	t += 2;
	unit_assert(dead_try(cr, &env, zones, g, t) == e[2]);
	unit_assert(cr->st.skip_local == 2 && cr->st.dropped == 1 &&
		cr->st.sent == 0 && cr->st.refill == 0 && g->sent == 0 && cr->inflight == 0);
	unit_assert(g->dead_next == now - 4 + 300 && g->dead_wake == 1 &&
		cr_dead_due(g) == t+2 && g->br->probe_slot == -1);
	/* the slot had them too, for a probe that does not leave; the count
	 * of names passed over starts again */
	unit_assert(cr->slots[0].empty && cr->slots[0].dead &&
		cr->slots[0].dead_wake &&
		cr->slots[0].dead_next == now - 4 + 300);
	unit_assert(g->dead_skips == 0);
	/* an expired negative answer is no reason not to ask */
	g->dead_look = 0;
	for(i=0; i<10; i++)
		e[i]->fail_time = t-100+i;
	e[3]->fail_time = t-200;
	dead_msg(&env, "n3.corp.test.", LDNS_RCODE_NXDOMAIN, t-10, NULL,
		NULL, NULL, NULL, t);
	unit_assert(dead_try(cr, &env, zones, g, t) == e[3]);
	unit_assert(cr->st.dropped == 2 && cr->st.skip_other == 0);
	/* a fresh answer neither, but not one that is blocked now */
	g->dead_look = 0;
	e[4]->fail_time = t-200;
	e[3]->fail_time = t;
	dead_msg(&env, "n4.corp.test.", LDNS_RCODE_NOERROR, t+5000,
		"x.ads.example.com.", &key, &d, (uint8_t*)rd, t);
	unit_assert(dead_try(cr, &env, zones, g, t) == e[4]);
	unit_assert(cr->st.dropped == 2 && cr->st.skip_blocked == 1 &&
		(e[4]->flags & CRF_BLOCKED));
	slabhash_clear(env.msg_cache);
	lock_rw_destroy(&key.entry.lock);
	e[4]->flags &= ~CRF_BLOCKED;
	/* a CNAME into a paused group: not held, its first hop tells */
	g->dead_look = 0;
	e[5]->fail_time = t-200;
	dead_msg(&env, "n5.corp.test.", LDNS_RCODE_NOERROR, t+5000,
		"t.example.com.", &key, &d, (uint8_t*)rd, t);
	cr->br.state = CR_BR_OPEN;
	cr->br.until = t + 500;
	unit_assert(dead_try(cr, &env, zones, g, t) == e[5]);
	unit_assert(cr->st.dropped == 3);
	cr->br.state = CR_BR_CLOSED;
	slabhash_clear(env.msg_cache);
	lock_rw_destroy(&key.entry.lock);
	/* a name found to be local is no candidate until a client query for
	 * it or a reload, also one that keeps the cache */
	unit_assert((e[0]->flags & CRF_NOFETCH) && (e[1]->flags & CRF_NOFETCH)
		&& !(e[2]->flags & CRF_NOFETCH));
	(void)ask(cr, "n0.corp.test.", LDNS_RR_TYPE_A, t);
	clear_pending(cr);
	unit_assert(!(e[0]->flags & CRF_NOFETCH));
	cache_refresh_reload(cr, 0, t);
	unit_assert(!(e[1]->flags & CRF_NOFETCH));
	/* a round of names that cannot be sent: 2 s apart, then the interval
	 * if all are dead and local, a minute if a lookup failed lately (1) or
	 * one was not dead (2); a wake does not wait */
	local_zones_delete(zones);
	zones = local_zones_create();
	unit_assert(zones);
	add_lz(cfg, "corp.test.", "static");
	unit_assert(local_zones_apply_cfg(zones, cfg));
	for(r=0; r<3; r++) {
		size_t sk = cr->st.skip_local + cr->st.skip_other;
		for(i=0; i<10; i++)
			e[i]->flags &= ~CRF_NOFETCH;
		g->br->from_open = (r == 2);
		if(r == 2) {
			/* alone it is picked; passed over, it holds off the
			 * dead ones no more */
			setfails(e[9], 0);
			e[9]->fail_epochs = 0;
			g->dead_look = 0;
			unit_assert(cr_dead_pick(cr, g, t+2) == e[9]);
		}
		g->dead_look = 0;
		g->dead_next = 0;
		g->dead_wake = 0;
		g->dead_skips = 0;
		for(i=0; i<CR_DEAD_SKIPS; i++) {
			t += 2;
			unit_assert(cr_dead_due(g) <= t);
			if(r == 1 && i == 2) {
				struct cr_entry* x = cr_dead_pick(cr, g, t);
				unit_assert(x);
				dname_str(x->qname, nm);
				dead_msg(&env, nm, LDNS_RCODE_SERVFAIL, t+5,
					NULL, NULL, NULL, NULL, t);
				unit_assert(dead_try(cr, &env, NULL, g, t)
					== x);
			} else	unit_assert(dead_try(cr, &env, zones, g, t));
		}
		unit_assert(cr->st.skip_local + cr->st.skip_other ==
			sk + CR_DEAD_SKIPS && cr->st.dropped == 3);
		unit_assert(cr_dead_due(g) == t + (r ? CR_DEAD_WAIT :
			CR_DEAD_PROBE_EVERY));
		unit_assert(dead_try(cr, &env, zones, g, t+59) == NULL);
	}
	lock_basic_lock(&cr->lock);
	cr->last_tick = t;
	cr->armed_ms = (long long)t*1000;
	unit_assert(cr_clock_check(cr, t+1000, (long long)(t+1000)*1000) == 1);
	lock_basic_unlock(&cr->lock);
	unit_assert(g->dead_wake && cr_dead_due(g) <= t);
	env.mesh->num_reply_states = 0;
	mesh_delete(env.mesh);
	cache_refresh_delete(cr);
	slabhash_delete(env.msg_cache);
	auth_zones_delete(env.auth_zones);
	adb_regex_scratch_delete(env.adblock_scratch);
	local_zones_delete(zones);
	grp_env_free(&env);
	config_delete(cfg);
}

/** a lookup of the join probe finds a cycle among the probe's lookups, and
 * other lookups do not find those */
static void
join_probe_cycle_test(void)
{
	struct config_file* cfg = config_create();
	struct module_env env;
	struct module_stack stack;
	struct alloc_cache super, alloc;
	struct mesh_state* p, *s;
	struct crq q;
	time_t now = 1000;
	unit_show_feature("join probe lookups in the mesh cycle test");
	unit_assert(cfg);
	alloc_init(&super, NULL, 0);
	alloc_init(&alloc, &super, 1);
	memset(&env, 0, sizeof(env));
	memset(&stack, 0, sizeof(stack));
	env.cfg = cfg;
	env.alloc = &alloc;
	env.now = &now;
	env.mesh = mesh_create(&stack, &env);
	unit_assert(env.mesh);
	mkq(&q, "ns.example.org.", LDNS_RR_TYPE_A);
	p = mesh_state_create(&env, &q.qi, NULL, BIT_RD, 0, 0);
	unit_assert(p);
	p->s.join_probe = 1;
	unit_assert(rbtree_insert(&env.mesh->all, &p->node));
	env.mesh->num_detached_states++;
	/* a client's lookup of the same name does not wait for it */
	s = mesh_state_create(&env, &q.qi, NULL, BIT_RD, 0, 0);
	unit_assert(s);
	unit_assert(!mesh_area_find(env.mesh, NULL, &q.qi, BIT_RD, 0, 0));
	unit_assert(!mesh_detect_cycle(&s->s, &q.qi, BIT_RD, 0, 0));
	/* it would wait for itself */
	unit_assert(mesh_detect_cycle(&p->s, &q.qi, BIT_RD, 0, 0) == 1);
	/* both are in the mesh, each finds its own */
	unit_assert(rbtree_insert(&env.mesh->all, &s->node));
	env.mesh->num_detached_states++;
	unit_assert(mesh_area_find(env.mesh, NULL, &q.qi, BIT_RD, 0, 0) == s);
	unit_assert(mesh_detect_cycle(&s->s, &q.qi, BIT_RD, 0, 0) == 1);
	unit_assert(mesh_detect_cycle(&p->s, &q.qi, BIT_RD, 0, 0) == 1);
	mesh_delete(env.mesh);
	alloc_clear(&alloc);
	alloc_clear(&super);
	config_delete(cfg);
}

/** a refresh that joins a lookup in progress learns how far that one got:
 * its first hop was sent, or was answered with a CNAME */
static void
dead_join_test(void)
{
	struct config_file* cfg = config_create();
	struct module_env env;
	struct module_stack stack;
	struct alloc_cache super, alloc;
	struct cache_refresh* cr = mkcr(64);
	struct mesh_state* s;
	struct cr_entry* e;
	struct crq q;
	int i, slot;
	time_t now = 1000;
	struct timeval tv;
	struct sockaddr_storage after;
	unit_show_feature("cache refresh joins a lookup past its first hop");
	memset(&after, 0, sizeof(after));
	unit_assert(cfg);
	/* a worker's, with one above it, as in the daemon */
	alloc_init(&super, NULL, 0);
	alloc_init(&alloc, &super, 1);
	memset(&env, 0, sizeof(env));
	memset(&stack, 0, sizeof(stack));
	env.cfg = cfg;
	env.alloc = &alloc;
	env.cache_refresh = cr;
	env.now = &now;
	tv.tv_sec = now; tv.tv_usec = 0;
	env.now_tv = &tv;
	env.mesh = mesh_create(&stack, &env);
	unit_assert(env.mesh);
	mkq(&q, "v0.corp.test.", LDNS_RR_TYPE_A);
	s = mesh_state_create(&env, &q.qi, NULL, BIT_RD, 0, 0);
	unit_assert(s);
	(void)rbtree_insert(&env.mesh->all, &s->node);
	/* nobody waits for it, as mesh_new_refresh counts it */
	env.mesh->num_detached_states++;
	e = grp_entry(cr, "v0.corp.test.", CR_GROUP_DEFAULT, now);
	for(i=0; i<3; i++) {
		cr_unfile(cr, e);
		slot = cr_slot_take(cr, e, now);
		s->s.refresh_asked = (i > 0);
		/* a server replied with an error already */
		s->s.refresh_replied = (i == 1);
		s->s.refresh_answered = i;
		unit_assert(mesh_new_refresh(env.mesh, &q.qi, BIT_RD, 0, 0,
			&after, 0, 0, slot, cr->slots[slot].gen) ==
			CR_ISSUE_JOINED);
		unit_assert(cr->slots[slot].asked == (i > 0) &&
			cr->slots[slot].hop == (i == 2) &&
			cr->slots[slot].replied == (i == 1));
		/* the lookup is not changed */
		unit_assert(!s->s.refresh_allow_probe &&
			!s->s.refresh_probe_addr);
		cache_refresh_done(cr, slot, cr->slots[slot].gen, -1, now);
		s->refresh_slot = 0;
	}
	/* a lookup at the captive resolver (cafe mode, its lease ran out
	 * while it waits) is not joined: it stores nothing */
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now);
	s->s.captive_used = 1;
	unit_assert(mesh_new_refresh(env.mesh, &q.qi, BIT_RD, 0, 0,
		&after, 0, 0, slot, cr->slots[slot].gen) == CR_ISSUE_DROPPED);
	unit_assert(s->refresh_slot == 0);
	cache_refresh_done(cr, slot, cr->slots[slot].gen, -1, now);
	s->s.captive_used = 0;
	/* who waits for it besides the refresher: a client, a callback or
	 * another lookup */
	unit_assert(!mesh_refresh_wanted(&s->s));
	s->reply_list = (struct mesh_reply*)&now;
	unit_assert(mesh_refresh_wanted(&s->s));
	s->reply_list = NULL;
	s->cb_list = (struct mesh_cb*)&now;
	unit_assert(mesh_refresh_wanted(&s->s));
	s->cb_list = NULL;
	s->super_set.count = 1;
	unit_assert(mesh_refresh_wanted(&s->s));
	s->super_set.count = 0;
	unit_assert(!mesh_refresh_wanted(&s->s));
	mesh_delete(env.mesh);
	cache_refresh_delete(cr);
	alloc_clear(&alloc);
	alloc_clear(&super);
	config_delete(cfg);
}

/** when the probe of a dead name is due: wakes, a start, a reload, a
 * backward step, and the timer */
static void
dead_due_test(void)
{
	struct config_file* cfg = config_create();
	struct module_env env;
	struct cache_refresh* cr = mkcr_warm(64, 3600);
	struct cr_group* g;
	struct iter_upstream up;
	struct timeval tv;
	int g1, g2;
	time_t now = 50000;
	unit_show_feature("cache refresh probe of a dead name, timing");
	unit_assert(cfg);
	grp_zone(&cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "corp.test.", "192.0.2.53", NULL, NULL, 0);
	grp_env(&env, cfg);
	env.now = &now;
	tv.tv_sec = now; tv.tv_usec = 0;
	env.now_tv = &tv;
	cr->loaded = 1;
	grp_up(&env, "v0.corp.test.", &up);
	g1 = cr_group_map(cr, up.key, up.zone, up.zone_len, 0, now);
	g = &cr->grp[g1];
	(void)mkdead(cr, "v0.corp.test.", g1, now-500, now);
	/* a group made by the load waits CR_DEAD_WAIT, one seen at run
	 * time does not */
	g2 = cr_group_map(cr, 0x99, NULL, 0, 1, now);
	unit_assert(cr_dead_due(&cr->grp[g2]) == now + CR_DEAD_WAIT);
	unit_assert(cr_dead_due(g) <= now);
	cr_breaker_half_open_t(cr, g1, now);
	/* the timer wakes for it, and not before */
	cr->last_tick = now - 1;
	cr->last_client = now;
	cr->minute_start = now;
	cr->minute_allow = cr->set.rate;
	cr->armed_ms = (long long)now*1000;
	cr->set.threads = 1;
	cr->gens_valid = 1;
	cr->fwd_gen = env.fwds->gen;
	cr->hints_gen = env.hints->gen;
	g->dead_next = now + 7;
	unit_assert(cache_refresh_tick(cr, &env, NULL) == 7000);
	g->dead_next = now + 5000;
	unit_assert(cache_refresh_tick(cr, &env, NULL) == CR_MAX_SLEEP*1000);
	/* nothing dead: one walk, then it sleeps as well */
	cr_group_move(cr, find(cr, "v0.corp.test.", LDNS_RR_TYPE_A), 0);
	cr->grp[g1].members = 1;
	g->dead_next = 0;
	unit_assert(cache_refresh_tick(cr, &env, NULL) == CR_MAX_SLEEP*1000);
	unit_assert(g->dead_look == now + CR_DEAD_WAIT);
	cr->grp[g1].members = 0;
	/* a reload (the timer starts again) gives no probe */
	g->dead_next = now + 500;
	g->dead_look = 0;
	cache_refresh_timer_started(cr, (long long)(now+1)*1000);
	unit_assert(g->dead_next == now + 500 && !g->dead_wake);
	/* a jump does, and the end of a quiet pause right after it does
	 * not add one */
	cr->last_tick = now;
	unit_assert(cr_clock_check(cr, now + 1000, (long long)(now+1000)*1000)
		== 1);
	unit_assert(g->dead_wake == 1 && cr_dead_due(g) <= now);
	cr->quiet_on = 1;
	cr->quiet_since = now + 1000;
	(void)ask(cr, "x.example.com.", LDNS_RR_TYPE_A, now + 1001);
	unit_assert(!cr->quiet_on && g->dead_wake == 1);
	unit_assert(!cr->grp[0].dead_wake);
	/* the end of a quiet pause alone does too */
	g->dead_wake = 0;
	cr->quiet_on = 1;
	(void)ask(cr, "x.example.com.", LDNS_RR_TYPE_A, now + 1002);
	unit_assert(g->dead_wake == 1);
	/* a backward step moves the interval and the next look with the
	 * clock, and what a probe in flight may put back */
	g->dead_wake = 0;
	g->dead_next = now + 1500;
	g->dead_look = now + 1200;
	cr->slots[2].dead_next = now + 1400;
	cr->last_tick = now + 1002;
	unit_assert(cr_clock_check(cr, now + 2, (long long)(now+2)*1000)
		== -1);
	unit_assert(g->dead_next == now + 500 && g->dead_look == now + 200 &&
		cr->slots[2].dead_next == now + 400);
	clear_pending(cr);
	cache_refresh_delete(cr);
	grp_env_free(&env);
	config_delete(cfg);
}

/** the group of a key without creating one, with a full table (the
 * overflow group) */
static void
group_of_key_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	int i;
	time_t now = 1000;
	unit_show_feature("cache refresh group of a key");
	unit_assert(cr_group_of_key(cr, 0) == CR_GROUP_DEFAULT);
	unit_assert(cr_group_of_key(cr, 0x100) == -1);
	for(i=1; i<CR_GROUP_OTHER; i++)
		unit_assert(cr_group_map(cr, (uint32_t)(0x100+i), NULL, 0, 0,
			now) == i);
	unit_assert(cr_group_of_key(cr, 0x103) == 3);
	unit_assert(cr_group_of_key(cr, 0x200) == -1);
	unit_assert(cr_group_map(cr, 0x200, NULL, 0, 0, now) ==
		CR_GROUP_OTHER);
	unit_assert(cr_group_of_key(cr, 0x200) == CR_GROUP_OTHER);
	cr->grp[4].used = 0;
	cr->ngroups_used--;
	unit_assert(cr_group_of_key(cr, 0x200) == -1);
	cache_refresh_delete(cr);
}

/** a network answer mark from the servers of the group the name was in
 * does not end the pause of the group it moves to (35.19) */
static void
netok_move_test(void)
{
	int moved;
	unit_show_feature("cache refresh network answer and a regroup");
	for(moved=0; moved<2; moved++) {
		struct config_file* cfg = config_create();
		struct module_env env;
		struct cache_refresh* cr = mkcr(64);
		struct cr_entry* e;
		struct iter_upstream up;
		struct crq q;
		struct timeval tv;
		struct reply_info* rep;
		struct ub_packed_rrset_key key;
		struct packed_rrset_data d;
		struct query_info kq;
		hashvalue_type h;
		time_t now = 50000;
		int g1, ga;
		unit_assert(cfg);
		grp_zone(&cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
		grp_zone(&cfg->forwards, "corp.test.", "192.0.2.53", NULL,
			NULL, 0);
		grp_env(&env, cfg);
		env.msg_cache = slabhash_create(1, 4, 1024*1024,
			msgreply_sizefunc, query_info_compare,
			query_entry_delete, reply_info_delete, NULL);
		unit_assert(env.msg_cache);
		env.now = &now;
		tv.tv_sec = now; tv.tv_usec = 0;
		env.now_tv = &tv;
		cr->loaded = 1;
		grp_up(&env, "v0.corp.test.", &up);
		g1 = cr_group_map(cr, up.key, up.zone, up.zone_len, 0, now);
		/* the group it was in, when it moves */
		ga = moved ? cr_group_map(cr, 0x4711, NULL, 0, 0, now) : g1;
		e = grp_entry(cr, "v0.corp.test.", ga, now);
		cr->grp[g1].br->state = cr->grp[ga].br->state = CR_BR_OPEN;
		cr->grp[g1].br->since = cr->grp[ga].br->since = now - 100;
		cr->grp[g1].br->until = cr->grp[ga].br->until = now + 100000;
		/* a message stored now from an rrset kept from before */
		mkq(&q, "v0.corp.test.", LDNS_RR_TYPE_A);
		mkown(&key, &d, &q, LDNS_RR_TYPE_A, now - 1000);
		lock_rw_init(&key.entry.lock);
		key.id = 1;
		d.ttl = now + 600;
		rep = construct_reply_info_base(NULL, BIT_QR|BIT_RD|BIT_RA, 1,
			now + 600, now + 540, now + 700, 0, 1, 0, 0, 1,
			sec_status_unchecked, LDNS_EDE_NONE);
		unit_assert(rep);
		rep->rrsets[0] = &key;
		rep->ref[0].key = &key;
		rep->ref[0].id = 1;
		kq = q.qi;
		kq.qname = memdup(q.qi.qname, q.qi.qname_len);
		unit_assert(kq.qname);
		h = query_info_hash(&kq, BIT_RD);
		{
			struct msgreply_entry* m = query_info_entrysetup(&kq,
				rep, h);
			unit_assert(m);
			slabhash_insert(env.msg_cache, h, &m->entry, rep, NULL);
		}
		cr->last_tick = now - 1;
		cr->last_client = now;
		cr->minute_start = now;
		cr->minute_allow = cr->set.rate;
		cr->armed_s = now;
		cr->armed_ms = (long long)now*1000;
		/* the regroup walk has not come to it: the drain moves it */
		cr->gens_valid = 1;
		cr->fwd_gen = env.fwds->gen;
		cr->hints_gen = env.hints->gen;
		unit_assert(cache_refresh_answered(cr, &q.qi, BIT_RD, now));
		(void)cache_refresh_tick(cr, &env, NULL);
		unit_assert(e->grp == g1 && !(e->flags & CRF_NETOK));
		unit_assert(cr->grp[g1].br->state == (moved ? CR_BR_OPEN :
			CR_BR_RAMP));
		/* a mark not used yet does not move with the entry */
		e->flags |= CRF_NETOK;
		cr_unfile(cr, e);
		cr_group_move(cr, e, CR_GROUP_DEFAULT);
		unit_assert(!(e->flags & CRF_NETOK));
		cache_refresh_delete(cr);
		slabhash_delete(env.msg_cache);
		lock_rw_destroy(&key.entry.lock);
		grp_env_free(&env);
		config_delete(cfg);
	}
}

/** the state file load groups the names */
static void
group_load_test(void)
{
	struct config_file* cfg = config_create();
	struct module_env env;
	struct cache_refresh* cr = mkcr(64);
	struct cr_load_info info;
	struct cr_entry* v, *p;
	FILE* f;
	time_t now = 2000;
	const char* text = "; unbound cache-refresh v1\n; saved 1990\n"
		"v0.corp.test. 1 1 0 20 20480 20 1990 - 60 4 0 0\n"
		"v1.corp.test. 1 1 0 20 20480 20 1990 - 60 4 0 0\n"
		"p0.example.com. 1 1 0 20 20480 60 1990 - 120 4 0 0\n";
	unit_show_feature("cache refresh state file load groups the names");
	unit_assert(cfg);
	grp_zone(&cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	grp_zone(&cfg->forwards, "corp.test.", "192.0.2.53", NULL, NULL, 0);
	grp_env(&env, cfg);
	f = tmpfile();
	unit_assert(f);
	fputs(text, f);
	rewind(f);
	unit_assert(cr_state_read_env(cr, f, now, &env, &info) == 1);
	fclose(f);
	unit_assert(info.loaded == 3);
	v = find(cr, "v0.corp.test.", LDNS_RR_TYPE_A);
	p = find(cr, "p0.example.com.", LDNS_RR_TYPE_A);
	unit_assert(v && p && v->grp != CR_GROUP_DEFAULT &&
		p->grp == CR_GROUP_DEFAULT);
	unit_assert(cr->grp[v->grp].members == 2 && cr->grp[0].members == 1);
	/* created by the load: half-open */
	unit_assert(cr->grp[v->grp].br->state == CR_BR_HALF_OPEN);
	/* refilled into their own group's spare tree */
	unit_assert(v->where == CR_SPARE && p->where == CR_SPARE);
	unit_assert(rbtree_first(cr->grp[v->grp].spare) != RBTREE_NULL);
	{
		rbnode_type* n;
		RBTREE_FOR(n, rbnode_type*, &cr->spare)
			unit_assert(((struct cr_entry*)n->key)->grp ==
				CR_GROUP_DEFAULT);
	}
	/* the format is unchanged: written as before */
	f = tmpfile();
	unit_assert(f);
	unit_assert(cr_state_write(cr, f, now));
	rewind(f);
	{
		char line[256];
		unit_assert(fgets(line, sizeof(line), f) &&
			strcmp(line, "; unbound cache-refresh v1\n") == 0);
	}
	fclose(f);
	cache_refresh_delete(cr);
	grp_env_free(&env);
	config_delete(cfg);
}

/** the score maths, fixed point */
static void
score_test(void)
{
	uint32_t s = 1000*CR_SCORE_ONE, d;
	unit_show_feature("cache refresh score decay");
	unit_assert(cr_decay(s, 0, 3600) == s);
	d = cr_decay(s, 3600, 3600);
	unit_assert(d == s/2);
	d = cr_decay(s, 1800, 3600);
	/* 2^-0.5 = 0.7071, within the 64-entry table */
	unit_assert(d > (uint32_t)(s*0.700) && d < (uint32_t)(s*0.715));
	d = cr_decay(s, 3600+1800, 3600);
	unit_assert(d > (uint32_t)(s*0.350) && d < (uint32_t)(s*0.357));
	unit_assert(cr_decay(s, 63*3600, 3600) == 0);
	/* the largest half-life: the table index stays in range */
	d = cr_decay(s, (time_t)0x7ffffffe, (time_t)0x7fffffff);
	unit_assert(d <= s && d > s/2);
	unit_assert(cr_decay(s, 64*3600, 3600) == 0);
	unit_assert(cr_decay(s, 40*3600, 3600) == 0);
	unit_assert(cr_decay(s, 3600, 0) == 0); /* h clamped to 1 */
	unit_assert(cr_decay(0xffffffffU, 1, 86400) <= 0xffffffffU);
	/* decreasing over time */
	unit_assert(cr_decay(s, 10, 3600) <= s);
	unit_assert(cr_decay(s, 100, 3600) <= cr_decay(s, 10, 3600));
}

/** gap, hits, score through the hot path */
static void
hit_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	uint32_t sc;
	unit_show_feature("cache refresh hot path");
	unit_assert(ask(cr, "www.example.com.", LDNS_RR_TYPE_A, 100) == 1);
	e = find(cr, "www.example.com.", LDNS_RR_TYPE_A);
	unit_assert(e && e->hits == 1 && e->gap == 0);
	unit_assert(e->score == CR_SCORE_ONE);
	unit_assert(!(e->flags & CRF_PROTECTED));
	unit_assert(e->flags & CRF_PENDING);
	/* same second: neither gap nor hits, the score adds one */
	(void)ask(cr, "www.example.com.", LDNS_RR_TYPE_A, 100);
	unit_assert(e->hits == 1 && e->gap == 0);
	unit_assert(e->score == 2*CR_SCORE_ONE);
	unit_assert(!(e->flags & CRF_PROTECTED));
	/* a second distinct second: protected, gap 10 */
	(void)ask(cr, "www.example.com.", LDNS_RR_TYPE_A, 110);
	unit_assert(e->hits == 2 && e->gap == 10);
	unit_assert(e->flags & CRF_PROTECTED);
	(void)ask(cr, "www.example.com.", LDNS_RR_TYPE_A, 130);
	unit_assert(e->hits == 3 && e->gap == (3*10+20)/4);
	/* a thread clock behind the entry: no growth from decay, one ask
	 * more (up to CR_STEP_MIN behind is skew, not a clock step) */
	sc = e->score;
	(void)ask(cr, "www.example.com.", LDNS_RR_TYPE_A, 130-CR_STEP_MIN);
	unit_assert(e->score == sc + CR_SCORE_ONE);
	unit_assert(e->last_hit == 130 && e->hits == 3);
	/* gap sample capped at 2 x factor x ttl_full */
	e->ttl_full = 30;
	(void)ask(cr, "www.example.com.", LDNS_RR_TYPE_A, 130+5000);
	unit_assert(e->gap == (3*12 + 2*4*30)/4);
	/* other type, other entry; CD only counts for AAAA */
	(void)ask(cr, "www.example.com.", LDNS_RR_TYPE_AAAA, 200);
	unit_assert(cr->count == 2);
	{
		struct crq q;
		mkq(&q, "www.example.com.", LDNS_RR_TYPE_A);
		(void)cache_refresh_hit(cr, &q.qi, BIT_RD|BIT_CD,
			(uint32_t)query_info_hash(&q.qi, BIT_RD|BIT_CD), 300);
		unit_assert(cr->count == 2);
		mkq(&q, "www.example.com.", LDNS_RR_TYPE_AAAA);
		(void)cache_refresh_hit(cr, &q.qi, BIT_RD|BIT_CD,
			(uint32_t)query_info_hash(&q.qi, BIT_RD|BIT_CD), 300);
		unit_assert(cr->count == 3);
	}
	/* case does not matter */
	(void)ask(cr, "WWW.Example.COM.", LDNS_RR_TYPE_A, 400);
	unit_assert(cr->count == 3);
	cache_refresh_delete(cr);
}

/** which names are tracked */
static void
trackable_test(void)
{
	struct crq q;
	unit_show_feature("cache refresh trackable names");
	mkq(&q, "www.example.com.", LDNS_RR_TYPE_A);
	unit_assert(cache_refresh_trackable(&q.qi));
	mkq(&q, "arpanet.example.", LDNS_RR_TYPE_A);
	unit_assert(cache_refresh_trackable(&q.qi));
	mkq(&q, "_dmarc.example.com.", LDNS_RR_TYPE_TXT);
	unit_assert(!cache_refresh_trackable(&q.qi));
	mkq(&q, "_sip._tcp.example.com.", LDNS_RR_TYPE_SRV);
	unit_assert(!cache_refresh_trackable(&q.qi));
	mkq(&q, "a_b.example.com.", LDNS_RR_TYPE_A);
	unit_assert(!cache_refresh_trackable(&q.qi));
	mkq(&q, "1.2.0.192.in-addr.arpa.", LDNS_RR_TYPE_PTR);
	unit_assert(!cache_refresh_trackable(&q.qi));
	mkq(&q, "ARPA.", LDNS_RR_TYPE_SOA);
	unit_assert(!cache_refresh_trackable(&q.qi));
	mkq(&q, "www.example.com.", LDNS_RR_TYPE_ANY);
	unit_assert(!cache_refresh_trackable(&q.qi));
	mkq(&q, "www.example.com.", LDNS_RR_TYPE_AXFR);
	unit_assert(!cache_refresh_trackable(&q.qi));
	mkq(&q, "www.example.com.", LDNS_RR_TYPE_HTTPS);
	unit_assert(cache_refresh_trackable(&q.qi));
}

/** the active test and the window */
static void
active_window_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	uint32_t ttls[] = {20, 21, 60, 300, 3600, 86400};
	time_t want[] = {10, 10, 10, 30, 360, 8640};
	size_t i;
	unit_show_feature("cache refresh active test and window");
	(void)ask(cr, "a.example.com.", LDNS_RR_TYPE_A, 1000);
	e = find(cr, "a.example.com.", LDNS_RR_TYPE_A);
	unit_assert(e);
	/* asked once: never active */
	e->ttl_full = 60;
	unit_assert(!cr_is_active(cr, e, 1000));
	(void)ask(cr, "a.example.com.", LDNS_RR_TYPE_A, 1001);
	unit_assert(e->gap == 1 && e->hits == 2);
	unit_assert(cr_is_active(cr, e, 1001));
	/* boundaries of max(gap, since) < 4 x 60 */
	e->gap = 239;
	unit_assert(cr_is_active(cr, e, 1001));
	unit_assert(cr_is_active(cr, e, 1001 + 239));
	unit_assert(!cr_is_active(cr, e, 1001 + 240));
	e->gap = 240;
	unit_assert(!cr_is_active(cr, e, 1001));
	e->gap = 0;
	unit_assert(!cr_is_active(cr, e, 1001));
	e->gap = 10;
	e->ttl_full = 19;
	unit_assert(!cr_is_active(cr, e, 1001));
	e->ttl_full = 20;
	unit_assert(cr_is_active(cr, e, 1001));
	/* min-hits */
	cr->set.min_hits = 3;
	unit_assert(!cr_is_active(cr, e, 1001));
	cr->set.min_hits = 2;
	/* windows */
	for(i=0; i<sizeof(ttls)/sizeof(ttls[0]); i++) {
		time_t open = cr_window_open(cr, ttls[i], 100000);
		unit_assert(open < 100000);
		unit_assert(100000 - open == want[i]);
		unit_assert(100000 - open <= (time_t)ttls[i]/2);
	}
	cache_refresh_delete(cr);
}

/** ttl_full: estimated, measured, clamped */
static void
ttl_full_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct cr_peek pk;
	time_t now = 5000;
	unit_show_feature("cache refresh full TTL");
	(void)ask(cr, "t.example.com.", LDNS_RR_TYPE_A, now-20);
	(void)ask(cr, "t.example.com.", LDNS_RR_TYPE_A, now-10);
	e = find(cr, "t.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	/* estimate from the prefetch time: 10 x (300 - 270) */
	mkpeek(&pk, now+300, now+270);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->ttl_full == 300);
	unit_assert(!(e->flags & CRF_TTL_MEASURED));
	unit_assert(e->where == CR_DUE && e->tkey == now+300-30);
	cr_unfile(cr, e);
	/* failed prefetches pushed prefetch_ttl past ttl: the estimate is
	 * negative, the time left wins, no wrap */
	mkpeek(&pk, now+100, now+130);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->ttl_full == 100);
	cr_unfile(cr, e);
	mkpeek(&pk, now+0, now+300);
	e->ttl_full = 0;
	pk.ttl = now+1;
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->ttl_full >= 1 && e->ttl_full < 100);
	if(e->where != CR_NONE)
		cr_unfile(cr, e);
	/* measured after a refresh */
	e->flags |= CRF_MEASURE;
	mkpeek(&pk, now+300, now+270);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->ttl_full == 300 && (e->flags & CRF_TTL_MEASURED));
	unit_assert(!(e->flags & CRF_MEASURE));
	cr_unfile(cr, e);
	/* one short sample lowers it by at most a quarter */
	e->flags |= CRF_MEASURE;
	mkpeek(&pk, now+30, now+27);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->ttl_full == 225);
	if(e->where != CR_NONE)
		cr_unfile(cr, e);
	/* a new store is estimated again; a short one lowers a measured
	 * value by at most a quarter */
	mkpeek(&pk, now+60, now+59);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->ttl_full == 169);
	if(e->where != CR_NONE)
		cr_unfile(cr, e);
	/* the same store looked at again: no new sample */
	mkpeek(&pk, now+60, now+59);
	cr_classify(cr, e, &pk, now+30, 0);
	unit_assert(e->ttl_full == 169);
	if(e->where != CR_NONE)
		cr_unfile(cr, e);
	/* an error answer (cached for seconds) is no TTL sample, and no
	 * expiry either: as if nothing usable were cached */
	mkpeek(&pk, now+5, now+5);
	pk.rcode = LDNS_RCODE_SERVFAIL;
	e->deadline = now+60;
	e->flags |= CRF_REFILL_EV;
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->ttl_full == 169 && e->deadline == now+60);
	/* looked at again when it has expired; a refill is not done */
	unit_assert(e->where == CR_DUE && e->tkey == now+5 &&
		(e->flags & CRF_RECHECK) && (e->flags & CRF_REFILL_EV));
	cr_unfile(cr, e);
	e->flags &= ~(CRF_RECHECK|CRF_REFILL_EV);
	if(e->where != CR_NONE)
		cr_unfile(cr, e);
	mkpeek(&pk, now+5, now+5);
	pk.rcode = LDNS_RCODE_NXDOMAIN;
	e->flags |= CRF_MEASURE;
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->ttl_full == 169 && !(e->flags & CRF_MEASURE));
	if(e->where != CR_NONE)
		cr_unfile(cr, e);
	/* the minimum interval after a refresh with a short TTL left */
	e->flags |= CRF_EVER;
	e->last_refresh = now;
	e->ttl_full = 300;
	e->deadline = now+40; /* not a new store */
	mkpeek(&pk, now+40, now+37);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->where == CR_DUE && e->tkey == now + 150);
	cr_unfile(cr, e);
	/* jitter is bounded by min(5, lead/4) */
	e->flags &= ~CRF_EVER;
	mkpeek(&pk, now+300, now+270);
	cr_classify(cr, e, &pk, now, 99);
	unit_assert(e->tkey == now+300-30-5);
	cr_unfile(cr, e);
	cache_refresh_delete(cr);
}

/** the first answer of a name that takes warm refreshes comes late (a
 * slow lookup): looked for every 2 s up to CR_FIRST_WAIT s after the
 * ask, not parked after the first rechecks; a name that takes no warm
 * refreshes is not looked for that long */
static void
slow_first_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 300);
	struct cr_entry* a, *u;
	struct cr_peek pk;
	time_t now = 9000, t;
	(void)ask(cr, "a.example.com.", LDNS_RR_TYPE_A, now);
	(void)ask(cr, "u.example.com.", LDNS_RR_TYPE_A, now);
	a = find(cr, "a.example.com.", LDNS_RR_TYPE_A);
	u = find(cr, "u.example.com.", LDNS_RR_TYPE_A);
	a->flags |= CRF_ALWAYS;
	clear_pending(cr);
	memset(&pk, 0, sizeof(pk));
	for(t = now+1; t <= now+CR_FIRST_WAIT; t += 2) {
		cr_classify(cr, a, &pk, t, 0);
		unit_assert(a->where == CR_DUE && (a->flags & CRF_RECHECK) &&
			a->tkey == t+2);
		cr_unfile(cr, a);
	}
	/* stored at last: sampled, and the warm slots */
	mkpeek(&pk, now+31+60, now+31+54);
	cr_classify(cr, a, &pk, now+31, 0);
	unit_assert(a->ttl_full >= 55 && a->ttl_full <= 60);
	unit_assert(a->where == CR_DUE && !(a->flags & CRF_RECHECK) &&
		a->next_spare > now+31);
	cr_unfile(cr, a);
	/* never answered: parked after the wait */
	memset(&pk, 0, sizeof(pk));
	a->ttl_full = 0;
	cr_classify(cr, a, &pk, now+CR_FIRST_WAIT+1, 0);
	unit_assert(a->where == CR_NONE && !(a->flags & CRF_RECHECK));
	/* one ask, not always: the first rechecks only */
	cr_classify(cr, u, &pk, now+1, 0);
	unit_assert(u->where == CR_DUE && (u->flags & CRF_RECHECK));
	cr_unfile(cr, u);
	cr_classify(cr, u, &pk, now+3, 0);
	unit_assert(u->where == CR_NONE && !(u->flags & CRF_RECHECK));
	cache_refresh_delete(cr);
}

/** a spare name with a long TTL, refreshed by us: the wide window
 * jitter drawn at the store is kept when its key comes, it enters the
 * spare tree then, not refiled at the window open (where every name of
 * a block fetched together would come due again together) */
static void
spare_jitter_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200);
	struct cr_entry* e;
	struct cr_peek pk;
	time_t t0 = 1000000, now, o;
	int k, kept = 0;
	/* two asks long ago: not active (4 x TTL since the last) */
	(void)ask(cr, "long.example.com.", LDNS_RR_TYPE_A, t0-200000);
	(void)ask(cr, "long.example.com.", LDNS_RR_TYPE_A, t0-190000);
	e = find(cr, "long.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	if(e->where != CR_NONE)
		cr_unfile(cr, e);
	for(k=0; k<20; k++) {
		now = t0 + k*100000;
		e->ttl_full = 36000; /* lead 3600, jitter up to 1775 s */
		e->flags |= CRF_EVER|CRF_MEASURE|CRF_TTL_MEASURED;
		e->last_refresh = now;
		e->next_spare = now + 7200; /* before the window */
		mkpeek(&pk, now+36000, now+32400);
		cr_classify(cr, e, &pk, now, 3);
		unit_assert(!(e->flags & CRF_TIER_ACTIVE));
		o = cr_window_open(cr, e->ttl_full, e->deadline);
		unit_assert(e->where == CR_DUE && e->tkey <= o &&
			e->tkey >= o - 1775);
		if(e->tkey < o)
			kept++;
		now = e->tkey;
		cr_promote(cr, now);
		/* its slot has come: in the spare tree now */
		unit_assert(e->where == CR_SPARE);
		cr_unfile(cr, e);
	}
	unit_assert(kept >= 15);
	/* the same for a name that was active when it was stored and is
	 * not when its key comes */
	kept = 0;
	for(k=0; k<20; k++) {
		now = t0 + 3000000 + k*400000;
		e->last_hit = now - 143000; /* 4 x 36000 = 144000 */
		e->gap = 10000;
		e->ttl_full = 36000;
		e->flags |= CRF_EVER|CRF_MEASURE|CRF_TTL_MEASURED;
		e->last_refresh = now;
		e->next_spare = now + 7200;
		mkpeek(&pk, now+36000, now+32400);
		cr_classify(cr, e, &pk, now, 3);
		unit_assert(e->flags & CRF_TIER_ACTIVE);
		o = cr_window_open(cr, e->ttl_full, e->deadline);
		unit_assert(e->where == CR_DUE && e->tkey <= o);
		if(e->tkey < o)
			kept++;
		now = e->tkey;
		unit_assert(!cr_is_active(cr, e, now));
		cr_promote(cr, now);
		unit_assert(e->where == CR_SPARE);
		cr_unfile(cr, e);
		e->flags &= ~CRF_TIER_ACTIVE;
	}
	unit_assert(kept >= 15);
	cache_refresh_delete(cr);
}

/** a name parked with a short TTL sample is looked at again */
static void
parked_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct cr_peek pk;
	time_t now = 7000;
	unit_show_feature("cache refresh parked names");
	/* first stored with TTL 15, seen while the client miss was in
	 * flight (measured): too short, parked */
	(void)ask(cr, "p.example.com.", LDNS_RR_TYPE_A, now);
	e = find(cr, "p.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	memset(&pk, 0, sizeof(pk));
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->where == CR_DUE && (e->flags & CRF_RECHECK));
	cr_promote(cr, now+2);
	unit_assert(e->where == CR_NONE && (e->flags & CRF_PENDING));
	clear_pending(cr);
	mkpeek(&pk, now+15, now+14);
	cr_classify(cr, e, &pk, now+2, 0);
	unit_assert(e->ttl_full == 13 && (e->flags & CRF_TTL_MEASURED));
	unit_assert(e->where == CR_NONE && !(e->flags & CRF_RECHECK));
	unit_assert(!(e->flags & CRF_SEEN_STALE));
	/* asks while the entry is cached do not push it */
	unit_assert(ask(cr, "p.example.com.", LDNS_RR_TYPE_A, now+10) == 0);
	unit_assert(!(e->flags & CRF_PENDING));
	/* the first ask after it expired does; the new store (TTL 300)
	 * is sampled and the name is active */
	unit_assert(ask(cr, "p.example.com.", LDNS_RR_TYPE_A, now+20) == 1);
	clear_pending(cr);
	mkpeek(&pk, now+320, now+290);
	cr_classify(cr, e, &pk, now+20, 0);
	unit_assert(e->ttl_full == 300);
	unit_assert(e->where == CR_DUE && (e->flags & CRF_TIER_ACTIVE));
	unit_assert(e->tkey == now+320-30);
	cr_unfile(cr, e);
	/* the same with a SERVFAIL first (cached for 5 s): no sample.
	 * Later, the clock never goes back by more than skew */
	now += 30;
	(void)ask(cr, "q.example.com.", LDNS_RR_TYPE_A, now);
	e = find(cr, "q.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	mkpeek(&pk, now+5, now+5);
	pk.rcode = LDNS_RCODE_SERVFAIL;
	cr_classify(cr, e, &pk, now+1, 0);
	/* not an answer: looked at again when it expires, not on the
	 * asks meanwhile */
	unit_assert(e->ttl_full == 0 && e->where == CR_DUE &&
		e->tkey == now+5 && (e->flags & CRF_RECHECK));
	unit_assert(ask(cr, "q.example.com.", LDNS_RR_TYPE_A, now+3) == 0);
	cr_promote(cr, now+5);
	unit_assert(e->where == CR_NONE && (e->flags & CRF_PENDING));
	clear_pending(cr);
	unit_assert(ask(cr, "q.example.com.", LDNS_RR_TYPE_A, now+21) == 1);
	clear_pending(cr);
	mkpeek(&pk, now+321, now+291);
	cr_classify(cr, e, &pk, now+21, 0);
	unit_assert(e->ttl_full == 300 && e->where == CR_DUE);
	/* a recheck flag never outlives its recheck: a recheck entry that
	 * a client ask pushes and that is filed for its window */
	cr_unfile(cr, e);
	e->flags |= CRF_RECHECK;
	cr_classify(cr, e, &pk, now+22, 0);
	unit_assert(e->where == CR_DUE && !(e->flags & CRF_RECHECK));
	cr_unfile(cr, e);
	e->flags |= CRF_RECHECK;
	e->last_hit = now - 100000; /* not active */
	cr_classify(cr, e, &pk, now+22, 0);
	unit_assert(e->where == CR_NONE && !(e->flags & CRF_RECHECK));
	cache_refresh_delete(cr);
}

/** an active entry filed with a deadline */
static struct cr_entry*
mkactive(struct cache_refresh* cr, const char* name, time_t now,
	time_t deadline)
{
	struct cr_entry* e;
	struct cr_peek pk;
	/* tests make many names at times out of order: that is not a
	 * clock step, the gap sample is taken */
	time_t hi = cr->stamp_hi;
	cr->stamp_hi = now-20;
	(void)ask(cr, name, LDNS_RR_TYPE_A, now-20);
	(void)ask(cr, name, LDNS_RR_TYPE_A, now-10);
	if(hi > cr->stamp_hi)
		cr->stamp_hi = hi;
	e = find(cr, name, LDNS_RR_TYPE_A);
	unit_assert(e);
	cr_pend_remove(cr, e);
	cr_unfile(cr, e);
	mkpeek(&pk, deadline, deadline - 30);
	cr_classify(cr, e, &pk, now, 0);
	return e;
}

/** walk a tree: in order, and count */
static size_t
tree_check(rbtree_type* t)
{
	struct cr_entry* e, *prev = NULL;
	rbnode_type* nd;
	size_t n = 0;
	for(nd = rbtree_first(t); nd != RBTREE_NULL; nd = rbtree_next(nd)) {
		e = (struct cr_entry*)nd->key;
		unit_assert(&e->node == nd);
		if(prev)
			unit_assert(t->cmp(prev, e) < 0);
		prev = e;
		n++;
	}
	unit_assert(n == t->count);
	return n;
}

/** trees with equal keys, promote, late drops */
static void
tree_test(void)
{
	struct cache_refresh* cr = mkcr(256);
	struct cr_entry* es[100];
	time_t now = 10000;
	char nm[64];
	int i;
	size_t late;
	unit_show_feature("cache refresh trees");
	unit_assert(fptr_whitelist_rbtree_cmp(&cr_time_cmp));
	for(i=0; i<100; i++) {
		snprintf(nm, sizeof(nm), "n%d.example.com.", i);
		es[i] = mkactive(cr, nm, now, now+300);
		unit_assert(es[i]->where == CR_DUE);
		unit_assert(es[i]->tkey == now+270);
	}
	unit_assert(tree_check(&cr->due) == 100);
	/* the hot path never changes a tree key */
	for(i=0; i<100; i++)
		(void)ask(cr, "n5.example.com.", LDNS_RR_TYPE_A, now+i);
	unit_assert(tree_check(&cr->due) == 100);
	clear_pending(cr);
	/* delete by pointer: exactly that node leaves */
	cr_unfile(cr, es[50]);
	unit_assert(es[50]->where == CR_NONE);
	unit_assert(rbtree_search(&cr->due, es[50]) == NULL);
	unit_assert(rbtree_search(&cr->due, es[51]) != NULL);
	unit_assert(tree_check(&cr->due) == 99);
	es[50]->tkey = now+270;
	es[50]->node.key = es[50];
	unit_assert(rbtree_insert(&cr->due, &es[50]->node));
	es[50]->where = CR_DUE;
	/* not before its time */
	cr_promote(cr, now+269);
	unit_assert(cr->due.count == 100 && cr->ready.count == 0);
	/* promote, 64 per step */
	cr_promote(cr, now+270);
	unit_assert(cr->ready.count == 64 && cr->due.count == 36);
	cr_promote(cr, now+271);
	unit_assert(cr->ready.count == 100 && cr->due.count == 0);
	unit_assert(tree_check(&cr->ready) == 100);
	/* in time */
	unit_assert(cr_ready_head(cr, now+298) != NULL);
	unit_assert(cr->st.late == 0);
	/* too late: dropped, 8 per step, never queued */
	late = cr->st.late;
	unit_assert(cr_ready_head(cr, now+299) == NULL);
	unit_assert(cr->st.late == late + CR_LATE_PER_TICK);
	unit_assert(cr->ready.count == 100 - CR_LATE_PER_TICK);
	for(i=0; i<100; i++) {
		if(es[i]->where == CR_NONE) {
			unit_assert(es[i]->flags & CRF_SEEN_STALE);
			unit_assert(!(es[i]->flags & CRF_TIER_ACTIVE));
		}
	}
	/* a late name is pushed again by its next client ask */
	for(i=0; i<100; i++) {
		if(es[i]->where == CR_NONE) {
			char n2[64];
			snprintf(n2, sizeof(n2), "n%d.example.com.", i);
			unit_assert(ask(cr, n2, LDNS_RR_TYPE_A, now+400) == 1);
			unit_assert(es[i]->flags & CRF_PENDING);
			break;
		}
	}
	cache_refresh_delete(cr);
}

/** names stop being active without client asks; refreshes do not count */
static void
noself_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct cr_peek pk;
	time_t now = 20000;
	int slot;
	unit_show_feature("cache refresh stops without client asks");
	e = mkactive(cr, "p.example.com.", now, now+60);
	unit_assert(e->where == CR_DUE && (e->flags & CRF_TIER_ACTIVE));
	cr_promote(cr, now+50);
	unit_assert(e->where == CR_READY);
	unit_assert(cr_ready_head(cr, now+50) == e);
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now+50);
	unit_assert(slot >= 0 && e->where == CR_INFLIGHT);
	unit_assert(cr->inflight == 1);
	cache_refresh_done(cr, slot, cr->slots[slot].gen, LDNS_RCODE_NOERROR,
		now+51);
	unit_assert(cr->inflight == 0 && cr->st.ok == 1);
	unit_assert(e->flags & CRF_PENDING);
	/* that refreshes are never counted as asks is tested end to end by
	 * testdata/cache_refresh_noself.rpl: the hook is in the client
	 * path only */
	unit_assert(e->hits == 2);
	cr_pend_remove(cr, e);
	/* the next window, still within 4 x TTL of the last ask */
	mkpeek(&pk, now+51+60, now+51+54);
	cr_classify(cr, e, &pk, now+51, 0);
	unit_assert(e->where == CR_DUE);
	cr_promote(cr, now+101);
	unit_assert(e->where == CR_READY);
	cr_unfile(cr, e);
	/* 4 x 60 after the last ask it is no longer active */
	cr_classify(cr, e, &pk, now-10+240, 0);
	unit_assert(e->where == CR_NONE);
	unit_assert(!(e->flags & CRF_TIER_ACTIVE));
	/* and a due entry whose asks stopped is parked at promote */
	e = mkactive(cr, "q.example.com.", now, now+3600);
	unit_assert(e->where == CR_DUE);
	cr_promote(cr, now+3600-360);
	unit_assert(e->where == CR_READY);
	cr_unfile(cr, e);
	e->tkey = now+3600-360;
	e->node.key = e;
	(void)rbtree_insert(&cr->due, &e->node);
	e->where = CR_DUE;
	e->gap = 1;
	cr->set.factor = 1;
	e->ttl_full = 100;
	cr_promote(cr, now+3600-360);
	unit_assert(e->where == CR_NONE);
	cache_refresh_delete(cr);
}

/** table bound, admission, eviction, pins */
static void
bound_test(void)
{
	struct cache_refresh* cr = mkcr(16);
	struct cr_entry* e;
	char nm[64];
	int i, n;
	time_t now = 30000;
	unit_show_feature("cache refresh table bound and admission");
	for(i=0; i<16+100; i++) {
		snprintf(nm, sizeof(nm), "o%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now);
		unit_assert(cr->count <= 16);
	}
	unit_assert(cr->count == 16);
	/* eviction while pending: the pending list holds only live
	 * entries */
	n = 0;
	for(e = cr->pend_head; e; e = e->pend_next) {
		unit_assert(e->flags & CRF_PENDING);
		n++;
	}
	unit_assert(n == 16);
	/* established names survive a flood of one-off names */
	for(i=0; i<10; i++) {
		snprintf(nm, sizeof(nm), "est%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+1);
	}
	unit_assert(cr->n_protected == 10);
	for(i=0; i<160; i++) {
		snprintf(nm, sizeof(nm), "flood%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+2);
	}
	unit_assert(cr->count == 16);
	for(i=0; i<10; i++) {
		snprintf(nm, sizeof(nm), "est%d.example.com.", i);
		unit_assert(find(cr, nm, LDNS_RR_TYPE_A) != NULL);
	}
	/* the protected segment is capped at 80 % */
	for(i=10; i<16; i++) {
		snprintf(nm, sizeof(nm), "est%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+3);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+4);
	}
	unit_assert(cr->n_protected <= 16*4/5);
	unit_assert(cr->count == 16);
	/* a busy tail is not evicted, its predecessor is */
	e = cr->prob_tail;
	unit_assert(e);
	e->flags |= CRF_BUSY;
	(void)ask(cr, "new1.example.com.", LDNS_RR_TYPE_A, now+5);
	unit_assert(cr->count == 16);
	unit_assert(cr->prob_tail == e);
	/* the idle drop skips it too */
	cr_idle_drop(cr, now + 10000, cr->nbins);
	unit_assert(cr->count == 1 && cr->prob_tail == e);
	e->flags &= ~CRF_BUSY;
	cr_idle_drop(cr, now + 10000, cr->nbins);
	unit_assert(cr->count == 0);
	unit_assert(cr->prob_head == NULL && cr->prot_head == NULL);
	unit_assert(cr->pend_head == NULL && cr->n_protected == 0);
	cache_refresh_delete(cr);
}

/** the idle drop (cache-refresh-idle) */
static void
idle_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	time_t t0 = 40000;
	int slot;
	unit_show_feature("cache refresh idle drop");
	unit_assert(cr->set.idle == 600);
	(void)ask(cr, "i.example.com.", LDNS_RR_TYPE_A, t0-1);
	(void)ask(cr, "i.example.com.", LDNS_RR_TYPE_A, t0);
	/* failures, late drops and backoff do not drop it */
	e = find(cr, "i.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	slot = cr_slot_take(cr, e, t0+100);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, t0+100);
	unit_assert(find(cr, "i.example.com.", LDNS_RR_TYPE_A) == e);
	cr_idle_drop(cr, t0 + 599, cr->nbins);
	unit_assert(find(cr, "i.example.com.", LDNS_RR_TYPE_A) == e);
	cr_idle_drop(cr, t0 + 600, cr->nbins);
	unit_assert(find(cr, "i.example.com.", LDNS_RR_TYPE_A) == e);
	cr_idle_drop(cr, t0 + 601, cr->nbins);
	unit_assert(find(cr, "i.example.com.", LDNS_RR_TYPE_A) == NULL);
	/* the walk per tick covers the table in a tenth of the idle
	 * time, however far apart the ticks */
	{
		size_t nb = cr->nbins;
		time_t idle = cr->set.idle;
		cr->nbins = 1<<20;
		cr->set.idle = 3600;
		cr->idle_last = t0;
		/* 60 s apart: 60/360 of the table */
		unit_assert(cr_idle_bins(cr, t0+60) == (size_t)((1<<20)/6
			+ 1));
		unit_assert(cr->idle_last == t0+60);
		/* an hour apart: all of it */
		unit_assert(cr_idle_bins(cr, t0+4000) == (size_t)(1<<20));
		/* the same second counts as one */
		unit_assert(cr_idle_bins(cr, t0+4000) == 2913);
		/* a small table: never less than the minimum */
		cr->nbins = 1024;
		unit_assert(cr_idle_bins(cr, t0+4001) ==
			CR_IDLE_BINS_PER_TICK);
		cr->nbins = nb;
		cr->set.idle = idle;
	}
	unit_assert(cr->count == 0 && cr->due.count == 0);
	/* whatever its score */
	for(slot=0; slot<200; slot++)
		(void)ask(cr, "j.example.com.", LDNS_RR_TYPE_A, t0+slot);
	cr_idle_drop(cr, t0 + 199 + 601, cr->nbins);
	unit_assert(cr->count == 0);
	/* the cursor walks the bins over several ticks */
	(void)ask(cr, "k.example.com.", LDNS_RR_TYPE_A, t0);
	cr_idle_drop(cr, t0 + 1000, 1);
	cr_idle_drop(cr, t0 + 1000, cr->nbins);
	unit_assert(cr->count == 0);
	cache_refresh_delete(cr);
}

/** slots, outcomes, backoff, timeouts */
static void
outcome_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	time_t now = 50000;
	time_t want[] = {30, 60, 120, 240, 480, 900, 900};
	uint32_t gen;
	int slot, i, slot2;
	unit_show_feature("cache refresh outcomes and slots");
	(void)ask(cr, "f.example.com.", LDNS_RR_TYPE_A, now-1);
	(void)ask(cr, "f.example.com.", LDNS_RR_TYPE_A, now);
	e = find(cr, "f.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	for(i=0; i<(int)(sizeof(want)/sizeof(want[0])); i++) {
		if(e->where != CR_NONE)
			cr_unfile(cr, e);
		slot = cr_slot_take(cr, e, now);
		unit_assert(slot >= 0);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		unit_assert(e->fails == i+1);
		/* the backoff times U[0.8,1.2] */
		unit_assert(e->retry_at >= now + want[i]*8/10);
		unit_assert(e->retry_at <= now + want[i]*12/10);
		unit_assert(e->where == CR_DUE && e->tkey == e->retry_at);
		unit_assert(cr->inflight == 0);
	}
	unit_assert(cr->st.fail == sizeof(want)/sizeof(want[0]));
	/* a retry due after the expiry is not a late drop: the entry is
	 * peeked again (and an active one fetched again) */
	{
		size_t late = cr->st.late;
		e->deadline = now + 10;
		e->ttl_full = 60;
		e->last_hit = now + 1000;
		e->gap = 10;
		e->hits = 2;
		cr_promote(cr, e->retry_at);
		unit_assert(cr->st.late == late);
		unit_assert(e->where == CR_NONE && (e->flags & CRF_PENDING));
		cr_pend_remove(cr, e);
		e->tkey = e->retry_at;
		e->node.key = e;
		unit_assert(rbtree_insert(&cr->due, &e->node));
		e->where = CR_DUE;
	}
	/* a client ask cannot bring the next attempt forward (the same
	 * cached answer as at the last peek; a new one stored by a client
	 * query is a success, dead_test) */
	{
		struct cr_peek pk;
		cr_unfile(cr, e);
		e->ttl_full = 300;
		e->deadline = now+300;
		mkpeek(&pk, now+300, now+270);
		cr_classify(cr, e, &pk, now, 0);
		unit_assert(e->tkey == e->retry_at);
	}
	/* bogus counts as a failure (the mesh maps it to SERVFAIL); ok
	 * resets */
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NXDOMAIN, now+1);
	unit_assert(e->fails == 0 && e->retry_at == 0);
	unit_assert(e->flags & CRF_EVER);
	unit_assert(e->last_refresh == now+1);
	unit_assert(e->flags & CRF_PENDING);
	cr_pend_remove(cr, e);
	/* aborted: back in 2 s, fails unchanged */
	setfails(e, 2);
	slot = cr_slot_take(cr, e, now);
	cache_refresh_done(cr, slot, cr->slots[slot].gen, -1, now);
	unit_assert(e->fails == 2 && e->where == CR_DUE);
	unit_assert(e->tkey == now+2 && (e->flags & CRF_RECHECK));
	cr_promote(cr, now+2);
	unit_assert(e->where == CR_NONE && (e->flags & CRF_PENDING));
	cr_pend_remove(cr, e);
	setfails(e, 0);
	/* slot timeout: released as a failure, the late outcome of the
	 * old generation does not release the new occupant */
	slot = cr_slot_take(cr, e, now);
	gen = cr->slots[slot].gen;
	cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE - 1);
	unit_assert(cr->inflight == 1);
	cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
	unit_assert(cr->inflight == 0 && cr->slots[slot].gen == 0);
	unit_assert(e->fails == 1 && e->where == CR_DUE);
	cr_unfile(cr, e);
	slot2 = cr_slot_take(cr, e, now + CR_SLOT_DEADLINE);
	unit_assert(slot2 == slot && cr->slots[slot2].gen != gen);
	cache_refresh_done(cr, slot, gen, LDNS_RCODE_NOERROR, now+20);
	unit_assert(cr->inflight == 1 && cr->slots[slot2].gen != 0);
	cache_refresh_done(cr, slot2, cr->slots[slot2].gen,
		LDNS_RCODE_NOERROR, now+21);
	unit_assert(cr->inflight == 0);
	cr_pend_remove(cr, e);
	/* an in-flight entry that is dropped: the outcome only counts */
	slot = cr_slot_take(cr, e, now);
	cr_idle_drop(cr, now + 100000, cr->nbins);
	unit_assert(cr->count == 0);
	i = (int)cr->st.ok;
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NOERROR, now+100001);
	unit_assert((int)cr->st.ok == i+1 && cr->inflight == 0);
	/* every slot in use */
	for(i=0; i<CR_MAX_SLOTS; i++) {
		char nm[64];
		snprintf(nm, sizeof(nm), "s%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now);
		e = find(cr, nm, LDNS_RR_TYPE_A);
		cr_pend_remove(cr, e);
		unit_assert(cr_slot_take(cr, e, now) == i);
	}
	(void)ask(cr, "x.example.com.", LDNS_RR_TYPE_A, now);
	e = find(cr, "x.example.com.", LDNS_RR_TYPE_A);
	unit_assert(cr_slot_take(cr, e, now) == -1);
	cr_slot_timeouts(cr, now + CR_SLOT_DEADLINE);
	unit_assert(cr->inflight == 0);
	cache_refresh_delete(cr);
}

/** a slot releases only the entry it was taken for; clock steps; the
 * safety net at timer start */
static void
slot_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	time_t now = 55000;
	int a, b;
	uint32_t ga;
	unit_show_feature("cache refresh slot ownership");
	/* in flight, evicted, asked and fired again: the old slot, released
	 * as aborted (a mesh state joined by the new refresh) or timed
	 * out, leaves the new refresh alone */
	(void)ask(cr, "o.example.com.", LDNS_RR_TYPE_A, now);
	e = find(cr, "o.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	a = cr_slot_take(cr, e, now);
	ga = cr->slots[a].gen;
	cr_idle_drop(cr, now + 100000, cr->nbins);
	unit_assert(cr->count == 0);
	(void)ask(cr, "o.example.com.", LDNS_RR_TYPE_A, now+5);
	e = find(cr, "o.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	b = cr_slot_take(cr, e, now+5);
	unit_assert(b != a && cr->inflight == 2);
	cache_refresh_done(cr, a, ga, -1, now+6);
	unit_assert(cr->slots[a].gen == 0 && cr->inflight == 1);
	unit_assert(e->where == CR_INFLIGHT && !(e->flags & CRF_RECHECK));
	cache_refresh_done(cr, b, cr->slots[b].gen, LDNS_RCODE_NOERROR,
		now+7);
	unit_assert(e->where == CR_NONE && (e->flags & CRF_PENDING));
	clear_pending(cr);
	a = cr_slot_take(cr, e, now+10);
	cr_idle_drop(cr, now + 200000, cr->nbins);
	(void)ask(cr, "o.example.com.", LDNS_RR_TYPE_A, now+12);
	e = find(cr, "o.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	b = cr_slot_take(cr, e, now+12);
	cr_slot_timeouts(cr, now + 10 + CR_SLOT_DEADLINE);
	unit_assert(cr->slots[a].gen == 0 && cr->slots[b].gen != 0);
	unit_assert(e->where == CR_INFLIGHT && e->fails == 0);
	/* the clock steps back an hour: the slot keeps its 15 s */
	cr_slot_timeouts(cr, now - 3600);
	unit_assert(cr->slots[b].gen != 0 && cr->slots[b].started == now-3600);
	cr_slot_timeouts(cr, now - 3600 + CR_SLOT_DEADLINE - 1);
	unit_assert(cr->slots[b].gen != 0);
	cr_slot_timeouts(cr, now - 3600 + CR_SLOT_DEADLINE);
	unit_assert(cr->slots[b].gen == 0 && cr->inflight == 0);
	unit_assert(e->where == CR_DUE && e->fails == 1);
	cr_unfile(cr, e);
	/* the timer starts (after a reload) with a slot left: its entry is
	 * looked at again, not stranded in flight */
	a = cr_slot_take(cr, e, now);
	unit_assert(e->where == CR_INFLIGHT && cr->inflight == 1);
	cache_refresh_timer_started(cr, 1000);
	unit_assert(cr->inflight == 0 && cr->slots[a].gen == 0);
	unit_assert(e->where == CR_NONE && (e->flags & CRF_PENDING));
	cache_refresh_delete(cr);
}

/** the fire-time verdict */
static void
verdict_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct cr_peek pk;
	time_t now = 60000;
	unit_show_feature("cache refresh fire checks");
	(void)ask(cr, "v.example.com.", LDNS_RR_TYPE_A, now-1);
	(void)ask(cr, "v.example.com.", LDNS_RR_TYPE_A, now);
	e = find(cr, "v.example.com.", LDNS_RR_TYPE_A);
	e->ttl_full = 300;
	/* in its window: fire */
	mkpeek(&pk, now+20, now-10);
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_FIRE);
	/* renewed by a client or prefetch */
	mkpeek(&pk, now+300, now+270);
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_FRESH);
	/* the window opens up to min(5, lead/4) s early: lead 30 + 5 + 2 */
	mkpeek(&pk, now+37, now+7);
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_FIRE);
	mkpeek(&pk, now+38, now+8);
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_FRESH);
	/* query name blocked */
	mkpeek(&pk, now+20, now-10);
	unit_assert(cr_verdict(cr, e, &pk, 1, 0, now) == CR_SKIP_BLOCKED);
	/* local */
	unit_assert(cr_verdict(cr, e, &pk, 0, 1, now) == CR_SKIP_LOCAL);
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_FIRE);
	/* a negative answer: wait for a client, fresh or expired */
	pk.rcode = LDNS_RCODE_NXDOMAIN;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_OTHER);
	pk.usable = 0;
	pk.ttl = now-200;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_OTHER);
	pk.rcode = LDNS_RCODE_YXDOMAIN;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_OTHER);
	/* a failure cached for NORR_TTL s: within it a failed attempt
	 * (retried on the backoff, never parked), expired as good as
	 * nothing cached */
	unit_assert(!cr_rcode_failed(LDNS_RCODE_NOERROR));
	unit_assert(!cr_rcode_failed(LDNS_RCODE_NXDOMAIN));
	unit_assert(!cr_rcode_failed(LDNS_RCODE_YXDOMAIN));
	unit_assert(cr_rcode_failed(LDNS_RCODE_SERVFAIL));
	unit_assert(cr_rcode_failed(LDNS_RCODE_REFUSED));
	mkpeek(&pk, now+4, now+3);
	pk.rcode = LDNS_RCODE_SERVFAIL;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_FAILED);
	pk.usable = 0;
	pk.ttl = now-1;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_FIRE);
	pk.ttl = now-300;
	pk.rcode = LDNS_RCODE_REFUSED;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_FIRE);
	/* the last answer seen, for the keep flag: positive sets it, a
	 * negative one clears it, a failure or nothing cached leaves it */
	e->flags &= ~CRF_POSITIVE;
	mkpeek(&pk, now+20, now-10);
	pk.positive = 1;
	cr_note_positive(e, &pk);
	unit_assert(e->flags & CRF_POSITIVE);
	memset(&pk, 0, sizeof(pk));
	cr_note_positive(e, &pk);
	unit_assert(e->flags & CRF_POSITIVE);
	mkpeek(&pk, now-60, now-90);
	pk.usable = 0;
	pk.rcode = LDNS_RCODE_SERVFAIL;
	cr_note_positive(e, &pk);
	unit_assert(e->flags & CRF_POSITIVE);
	pk.rcode = LDNS_RCODE_NXDOMAIN;
	cr_note_positive(e, &pk);
	unit_assert(!(e->flags & CRF_POSITIVE));
	pk.positive = 1;
	pk.rcode = LDNS_RCODE_NOERROR;
	cr_note_positive(e, &pk);
	unit_assert(e->flags & CRF_POSITIVE);
	/* records, but the rrsets could not be looked at: as it was */
	pk.positive = 0;
	pk.unsure = 1;
	cr_note_positive(e, &pk);
	unit_assert(e->flags & CRF_POSITIVE);
	pk.unsure = 0; /* NODATA */
	cr_note_positive(e, &pk);
	unit_assert(!(e->flags & CRF_POSITIVE));
	pk.unsure = 1;
	cr_note_positive(e, &pk);
	unit_assert(!(e->flags & CRF_POSITIVE));
	/* a lookup failed in the last seconds (serve-expired kept the
	 * expired answer) */
	mkpeek(&pk, now+20, now-10);
	pk.norec_ttl = now+3;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_FAILED);
	pk.usable = 0;
	pk.ttl = now-30;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_FAILED);
	mkpeek(&pk, now+20, now-10);
	/* the cached answer is blocked: remembered */
	pk.blocked = 1;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_BLOCKED);
	unit_assert(e->flags & CRF_BLOCKED);
	/* and never fetched into an empty cache */
	memset(&pk, 0, sizeof(pk));
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_BLOCKED);
	pk.found = 1;
	pk.ttl = now-5;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_BLOCKED);
	/* a cached answer that passes clears it */
	mkpeek(&pk, now+20, now-10);
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_FIRE);
	unit_assert(!(e->flags & CRF_BLOCKED));
	/* absent: fetch it */
	memset(&pk, 0, sizeof(pk));
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_FIRE);
	/* a short TTL is never refreshed */
	e->ttl_full = 19;
	mkpeek(&pk, now+5, now+3);
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_OTHER);
	/* the reply-side block of a client answer marks the entry */
	e->flags &= ~CRF_BLOCKED;
	{
		struct crq q;
		mkq(&q, "v.example.com.", LDNS_RR_TYPE_A);
		cache_refresh_blocked(cr, &q.qi, BIT_RD);
		unit_assert(e->flags & CRF_BLOCKED);
		mkq(&q, "other.example.com.", LDNS_RR_TYPE_A);
		cache_refresh_blocked(cr, &q.qi, BIT_RD);
		unit_assert(cr->count == 1);
	}
	cache_refresh_delete(cr);
}

/** is a query name blocked, as the fire check sees it */
static int
qb(struct adblock* ab, const char* name, uint16_t type,
	struct adb_regex_scratch** sc)
{
	struct crq q;
	mkq(&q, name, type);
	return cr_query_blocked(ab, &q.qi, sc);
}

/** adblock at fire time, also a name that becomes blocked later */
static void
adblock_fire_test(void)
{
	struct adblock* ab = mkab("||ads.example.com^\n"
		"@@||ok.ads.example.com^\n"
		"||six.example.com^$dnstype=AAAA\n");
	struct adb_regex_scratch* sc = NULL;
	struct adb_list* l;
	struct adblock_stats st;
	const char* t2 = "||ads.example.com^\n||www.example.com^\n";
	unit_show_feature("cache refresh adblock fire check");
	unit_assert(!cr_query_blocked(NULL, NULL, &sc));
	unit_assert(!qb(ab, "www.example.com.", LDNS_RR_TYPE_A, &sc));
	unit_assert(qb(ab, "ads.example.com.", LDNS_RR_TYPE_A, &sc));
	unit_assert(qb(ab, "x.ads.example.com.", LDNS_RR_TYPE_A, &sc));
	unit_assert(!qb(ab, "ok.ads.example.com.", LDNS_RR_TYPE_A, &sc));
	unit_assert(!qb(ab, "six.example.com.", LDNS_RR_TYPE_A, &sc));
	unit_assert(qb(ab, "six.example.com.", LDNS_RR_TYPE_AAAA, &sc));
	/* the list changes (a download, auth_zone_reload): a tracked name
	 * is now blocked when it fires */
	l = adb_list_create("t", 0);
	unit_assert(l);
	unit_assert(adb_list_feed(l, (const uint8_t*)t2, strlen(t2)));
	unit_assert(adb_list_finish(l, &st));
	unit_assert(adblock_set_list(ab, l, "t"));
	unit_assert(qb(ab, "www.example.com.", LDNS_RR_TYPE_A, &sc));
	unit_assert(!qb(ab, "ok.example.com.", LDNS_RR_TYPE_A, &sc));
	adb_regex_scratch_delete(sc);
	adblock_delete(ab);
}

/** does a local zone answer it, as the fire check asks */
static int
lzc(struct local_zones* zones, const char* name, uint16_t type)
{
	struct crq q;
	mkq(&q, name, type);
	return local_zones_covers(zones, &q.qi);
}

/** add a local-data to a config */
static void
add_ld(struct config_file* cfg, const char* rr)
{
	char* r = strdup(rr);
	unit_assert(r);
	unit_assert(cfg_strlist_insert(&cfg->local_data, r));
}

/** the fire check for local zones: which ones answer a name */
static void
localzone_covers_test(void)
{
	struct config_file* cfg = config_create();
	struct local_zones* zones = local_zones_create();
	char* tz;
	uint8_t* tl;
	size_t tlen = 0;
	unit_show_feature("cache refresh local zone check");
	unit_assert(cfg && zones);
	unit_assert(config_add_tag(cfg, "kids"));
	add_lz(cfg, "st.example.com.", "static");
	add_lz(cfg, "tr.example.com.", "transparent");
	add_ld(cfg, "data.tr.example.com. A 192.0.2.1");
	add_lz(cfg, "tt.example.com.", "typetransparent");
	add_ld(cfg, "tt.example.com. TXT \"x\"");
	add_lz(cfg, "at.example.com.", "always_transparent");
	add_ld(cfg, "at.example.com. A 192.0.2.2");
	add_lz(cfg, "ba.example.com.", "block_a");
	/* zones for tagged clients only: an untagged client resolves the
	 * first, the second has an untagged parent */
	add_lz(cfg, "video.example.com.", "static");
	add_lz(cfg, "p.example.com.", "static");
	add_lz(cfg, "v.p.example.com.", "transparent");
	add_ld(cfg, "v.p.example.com. A 192.0.2.3");
	tl = config_parse_taglist(cfg, "kids", &tlen);
	unit_assert(tl && tlen > 0);
	tz = strdup("video.example.com.");
	unit_assert(tz);
	unit_assert(cfg_strbytelist_insert(&cfg->local_zone_tags, tz, tl,
		tlen));
	tl = config_parse_taglist(cfg, "kids", &tlen);
	tz = strdup("v.p.example.com.");
	unit_assert(tl && tz);
	unit_assert(cfg_strbytelist_insert(&cfg->local_zone_tags, tz, tl,
		tlen));
	unit_assert(local_zones_apply_cfg(zones, cfg));

	unit_assert(lzc(zones, "www.st.example.com.", LDNS_RR_TYPE_A));
	unit_assert(lzc(zones, "st.example.com.", LDNS_RR_TYPE_AAAA));
	/* transparent: only names with data */
	unit_assert(lzc(zones, "data.tr.example.com.", LDNS_RR_TYPE_A));
	unit_assert(lzc(zones, "data.tr.example.com.", LDNS_RR_TYPE_AAAA));
	unit_assert(!lzc(zones, "www.tr.example.com.", LDNS_RR_TYPE_A));
	/* typetransparent: only types with data */
	unit_assert(lzc(zones, "tt.example.com.", LDNS_RR_TYPE_TXT));
	unit_assert(!lzc(zones, "tt.example.com.", LDNS_RR_TYPE_A));
	/* always_transparent: resolved, data or not */
	unit_assert(!lzc(zones, "at.example.com.", LDNS_RR_TYPE_A));
	unit_assert(!lzc(zones, "www.at.example.com.", LDNS_RR_TYPE_A));
	/* block_a: type A only */
	unit_assert(lzc(zones, "www.ba.example.com.", LDNS_RR_TYPE_A));
	unit_assert(!lzc(zones, "www.ba.example.com.", LDNS_RR_TYPE_AAAA));
	/* tagged: as an untagged client sees it */
	unit_assert(!lzc(zones, "video.example.com.", LDNS_RR_TYPE_A));
	unit_assert(!lzc(zones, "www.video.example.com.", LDNS_RR_TYPE_A));
	unit_assert(lzc(zones, "v.p.example.com.", LDNS_RR_TYPE_A));
	unit_assert(lzc(zones, "www.v.p.example.com.", LDNS_RR_TYPE_A));
	/* no zone */
	unit_assert(!lzc(zones, "www.example.org.", LDNS_RR_TYPE_A));
	local_zones_delete(zones);
	config_delete(cfg);
}

/** does a downstream auth zone answer it */
static int
azc(struct auth_zones* az, const char* name, uint16_t type)
{
	struct crq q;
	mkq(&q, name, type);
	return auth_zones_downstream_covers(az, &q.qi);
}

/** the fire check for downstream auth zones */
static void
authzone_covers_test(void)
{
	struct auth_zones* az = auth_zones_create();
	struct auth_zone* z;
	struct crq q;
	unit_show_feature("cache refresh auth zone check");
	unit_assert(az);
	mkq(&q, "auth.example.com.", LDNS_RR_TYPE_SOA);
	lock_rw_wrlock(&az->lock);
	z = auth_zone_create(az, q.qi.qname, q.qi.qname_len,
		LDNS_RR_CLASS_IN);
	unit_assert(z);
	z->for_downstream = 1;
	lock_rw_unlock(&z->lock);
	lock_rw_unlock(&az->lock);
	/* no for-downstream zone loaded yet */
	unit_assert(!azc(az, "www.auth.example.com.", LDNS_RR_TYPE_A));
	lock_rw_wrlock(&az->lock);
	az->have_downstream = 1;
	lock_rw_unlock(&az->lock);
	unit_assert(azc(az, "www.auth.example.com.", LDNS_RR_TYPE_A));
	unit_assert(azc(az, "auth.example.com.", LDNS_RR_TYPE_AAAA));
	unit_assert(!azc(az, "www.example.com.", LDNS_RR_TYPE_A));
	/* DS at the apex belongs to the parent, DS below to the zone */
	unit_assert(!azc(az, "auth.example.com.", LDNS_RR_TYPE_DS));
	unit_assert(azc(az, "sub.auth.example.com.", LDNS_RR_TYPE_DS));
	/* expired with fallback: resolved; without fallback: answered */
	lock_rw_wrlock(&z->lock);
	z->zone_expired = 1;
	z->fallback_enabled = 1;
	lock_rw_unlock(&z->lock);
	unit_assert(!azc(az, "www.auth.example.com.", LDNS_RR_TYPE_A));
	lock_rw_wrlock(&z->lock);
	z->fallback_enabled = 0;
	lock_rw_unlock(&z->lock);
	unit_assert(azc(az, "www.auth.example.com.", LDNS_RR_TYPE_A));
	/* not for downstream (for upstream only) */
	lock_rw_wrlock(&z->lock);
	z->zone_expired = 0;
	z->for_downstream = 0;
	lock_rw_unlock(&z->lock);
	unit_assert(!azc(az, "www.auth.example.com.", LDNS_RR_TYPE_A));
	auth_zones_delete(az);
}

/** add a forward or stub zone to a list */
static void
add_stub(struct config_stub** list, const char* name, int no_cache)
{
	struct config_stub* s = (struct config_stub*)calloc(1, sizeof(*s));
	char* a = strdup("192.0.2.53");
	unit_assert(s && a);
	s->name = strdup(name);
	unit_assert(s->name);
	unit_assert(cfg_strlist_insert(&s->addrs, a));
	s->no_cache = no_cache;
	s->next = *list;
	*list = s;
}

/** is it in a no-cache forward or stub zone */
static int
ncc(struct module_env* env, const char* name)
{
	struct crq q;
	mkq(&q, name, LDNS_RR_TYPE_A);
	return iter_stub_fwd_no_cache_env(env, &q.qi);
}

/** the fire check for no-cache forward and stub zones */
static void
nocache_covers_test(void)
{
	struct config_file* cfg = config_create();
	struct module_env env;
	unit_show_feature("cache refresh no-cache zone check");
	unit_assert(cfg);
	memset(&env, 0, sizeof(env));
	add_stub(&cfg->forwards, "nc.example.com.", 1);
	add_stub(&cfg->forwards, "c.example.com.", 0);
	add_stub(&cfg->stubs, "stub.example.com.", 1);
	add_stub(&cfg->stubs, "cs.example.com.", 0);
	add_stub(&cfg->forwards, "f.cs.example.com.", 1);
	env.fwds = forwards_create();
	env.hints = hints_create();
	unit_assert(env.fwds && env.hints);
	unit_assert(forwards_apply_cfg(env.fwds, cfg));
	unit_assert(hints_apply_cfg(env.hints, cfg));
	unit_assert(ncc(&env, "www.nc.example.com."));
	unit_assert(ncc(&env, "nc.example.com."));
	unit_assert(!ncc(&env, "www.c.example.com."));
	unit_assert(ncc(&env, "www.stub.example.com."));
	unit_assert(!ncc(&env, "www.cs.example.com."));
	/* the closer forward zone wins over the stub */
	unit_assert(ncc(&env, "www.f.cs.example.com."));
	unit_assert(!ncc(&env, "www.example.org."));
	forwards_delete(env.fwds);
	hints_delete(env.hints);
	config_delete(cfg);
}

/** the outcome rcode */
static void
rcode_test(void)
{
	struct regional* region = regional_create();
	struct reply_info* rep;
	unit_show_feature("cache refresh outcome rcode");
	unit_assert(region);
	unit_assert(mesh_refresh_rcode(0, NULL) == LDNS_RCODE_SERVFAIL);
	rep = construct_reply_info_base(region, (uint16_t)(BIT_QR|BIT_RA),
		1, 300, 300, 300, 300, 0, 0, 0, 0, sec_status_insecure,
		LDNS_EDE_NONE);
	unit_assert(rep);
	unit_assert(mesh_refresh_rcode(0, rep) == LDNS_RCODE_NOERROR);
	unit_assert(mesh_refresh_rcode(LDNS_RCODE_SERVFAIL, rep) ==
		LDNS_RCODE_SERVFAIL);
	rep->security = sec_status_bogus;
	unit_assert(mesh_refresh_rcode(0, rep) == LDNS_RCODE_SERVFAIL);
	rep->security = sec_status_secure_sentinel_fail;
	unit_assert(mesh_refresh_rcode(0, rep) == LDNS_RCODE_SERVFAIL);
	rep->security = sec_status_secure;
	rep->flags |= LDNS_RCODE_NXDOMAIN;
	unit_assert(mesh_refresh_rcode(0, rep) == LDNS_RCODE_NXDOMAIN);
	regional_destroy(region);
}

/** settings are clamped, rates never divide by zero */
static void
settings_test(void)
{
	struct config_file* cfg = config_create();
	struct cache_refresh* cr;
	unit_show_feature("cache refresh settings");
	unit_assert(cfg);
	unit_assert(cfg->cache_refresh == 0);
	unit_assert(cfg->cache_refresh_idle == 259200);
	unit_assert(config_set_option(cfg, "cache-refresh-rate:", "0") == 0);
	unit_assert(config_set_option(cfg, "cache-refresh:", "yes"));
	unit_assert(config_set_option(cfg, "cache-refresh-lead:", "20"));
	unit_assert(cfg->cache_refresh && cfg->cache_refresh_lead == 20);
	cfg->cache_refresh_rate = 0;
	cfg->cache_refresh_half_life = 0;
	cfg->cache_refresh_max_names = 0;
	cfg->cache_refresh_max_inflight = 1000;
	cfg->cache_refresh_idle = 1;
	cr = crt_create(cfg);
	unit_assert(cr);
	unit_assert(cr->set.rate == 1 && cr->set.half_life == 60);
	unit_assert(cr->max_names == 16 && cr->nbins >= 16);
	unit_assert(cr->set.max_inflight == CR_MAX_SLOTS);
	unit_assert(cr->set.idle == 60);
	unit_assert(cr->set.lead == 20);
	/* set_option does not check the ranges the config parser checks:
	 * the documented ranges hold (Final review: a half-life of 30 was
	 * used as 30 s) */
	cfg->cache_refresh_half_life = 30;
	cfg->cache_refresh_idle = 40000000;
	cfg->cache_refresh_warm_interval = 40000000;
	cfg->cache_refresh_quiet = 40000000;
	cfg->cache_refresh_refill = 2000000;
	cfg->cache_refresh_rate = 10000;
	cache_refresh_apply_cfg(cr, cfg);
	unit_assert(cr->set.half_life == 60 && cr->set.rate == 6000);
	unit_assert(cr->set.idle == 31536000 && cr->set.warm == 31536000 &&
		cr->set.quiet == 31536000 && cr->set.refill == 1000000);
	cfg->cache_refresh_half_life = 86400;
	cache_refresh_apply_cfg(cr, cfg);
	unit_assert(cr->set.half_life == 86400);
	cache_refresh_delete(cr);
	config_delete(cfg);
}

/** fire check: cr_name_local combines the three zone checks */
static void
name_local_test(void)
{
	struct config_file* cfg = config_create();
	struct local_zones* zones = local_zones_create();
	struct module_env env;
	struct auth_zone* z;
	struct crq q;
	unit_show_feature("cache refresh local name check at fire time");
	unit_assert(cfg && zones);
	memset(&env, 0, sizeof(env));
	add_lz(cfg, "lz.example.com.", "static");
	add_lz(cfg, "nd.example.com.", "nodefault");
	add_lz(cfg, "tr.example.com.", "transparent");
	add_ld(cfg, "data.tr.example.com. A 192.0.2.1");
	add_lz(cfg, "ba.example.com.", "block_a");
	unit_assert(local_zones_apply_cfg(zones, cfg));
	add_stub(&cfg->forwards, "nc.example.com.", 1);
	env.fwds = forwards_create();
	env.hints = hints_create();
	env.auth_zones = auth_zones_create();
	unit_assert(env.fwds && env.hints && env.auth_zones);
	unit_assert(forwards_apply_cfg(env.fwds, cfg));
	unit_assert(hints_apply_cfg(env.hints, cfg));
	mkq(&q, "auth.example.com.", LDNS_RR_TYPE_SOA);
	lock_rw_wrlock(&env.auth_zones->lock);
	z = auth_zone_create(env.auth_zones, q.qi.qname, q.qi.qname_len,
		LDNS_RR_CLASS_IN);
	unit_assert(z);
	z->for_downstream = 1;
	lock_rw_unlock(&z->lock);
	env.auth_zones->have_downstream = 1;
	lock_rw_unlock(&env.auth_zones->lock);

	mkq(&q, "www.lz.example.com.", LDNS_RR_TYPE_A);
	unit_assert(cr_name_local(&env, zones, &q.qi));
	unit_assert(!cr_name_local(&env, NULL, &q.qi));
	mkq(&q, "www.auth.example.com.", LDNS_RR_TYPE_A);
	unit_assert(cr_name_local(&env, zones, &q.qi));
	mkq(&q, "www.nc.example.com.", LDNS_RR_TYPE_A);
	unit_assert(cr_name_local(&env, zones, &q.qi));
	mkq(&q, "www.example.org.", LDNS_RR_TYPE_A);
	unit_assert(!cr_name_local(&env, zones, &q.qi));
	/* nodefault: resolved, not local */
	mkq(&q, "www.nd.example.com.", LDNS_RR_TYPE_A);
	unit_assert(!cr_name_local(&env, zones, &q.qi));
	/* transparent: only the names with local data */
	mkq(&q, "www.tr.example.com.", LDNS_RR_TYPE_A);
	unit_assert(!cr_name_local(&env, zones, &q.qi));
	mkq(&q, "data.tr.example.com.", LDNS_RR_TYPE_A);
	unit_assert(cr_name_local(&env, zones, &q.qi));
	/* block_a: A is local, AAAA is resolved */
	mkq(&q, "www.ba.example.com.", LDNS_RR_TYPE_A);
	unit_assert(cr_name_local(&env, zones, &q.qi));
	mkq(&q, "www.ba.example.com.", LDNS_RR_TYPE_AAAA);
	unit_assert(!cr_name_local(&env, zones, &q.qi));
	/* a default local zone (localhost) is local */
	mkq(&q, "localhost.", LDNS_RR_TYPE_A);
	unit_assert(cr_name_local(&env, zones, &q.qi));
	auth_zones_delete(env.auth_zones);
	forwards_delete(env.fwds);
	hints_delete(env.hints);
	local_zones_delete(zones);
	config_delete(cfg);
}

/** the issue gate: in-flight limit, per-minute cap, spacing */
static void
gate_test(void)
{
	struct cache_refresh* cr = mkcr(16);
	long long now_ms = 5000000;
	long long sp;
	unit_show_feature("cache refresh issue gate");
	sp = 60000 / (long long)cr->set.rate;
	cr->last_issue_ms = -1;
	cr->minute_count = 0;
	cr->inflight = 0;
	unit_assert(cr_gate_open(cr, now_ms));
	/* the hard cap holds even when the spacing has passed */
	cr->minute_count = cr->set.rate;
	unit_assert(!cr_gate_open(cr, now_ms));
	cr->minute_count = cr->set.rate - 1;
	unit_assert(cr_gate_open(cr, now_ms));
	/* the in-flight limit */
	cr->inflight = cr->set.max_inflight;
	unit_assert(!cr_gate_open(cr, now_ms));
	cr->inflight = 0;
	/* the spacing */
	cr->last_issue_ms = now_ms;
	unit_assert(!cr_gate_open(cr, now_ms + sp - 1));
	unit_assert(cr_gate_open(cr, now_ms + sp));
	cr->last_issue_ms = -1;
	cr->minute_count = 0;
	cache_refresh_delete(cr);
}

/** a refresh that stores nothing usable (TTL 0) is not repeated */
static void
empty_refresh_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	struct cr_peek pk;
	time_t now = 30000;
	int slot;
	unit_show_feature("cache refresh with nothing stored");
	e = mkactive(cr, "z.example.com.", now, now+60);
	cr_promote(cr, now+50);
	unit_assert(e->where == CR_READY);
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now+50);
	unit_assert(slot >= 0);
	unit_assert(cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NOERROR, now+51) == 1);
	unit_assert(e->flags & CRF_PENDING);
	cr_pend_remove(cr, e);
	/* upstream answered with TTL 0: nothing in the cache */
	memset(&pk, 0, sizeof(pk));
	cr_classify(cr, e, &pk, now+51, 0);
	unit_assert(e->where == CR_NONE);
	unit_assert(!(e->flags & (CRF_REFILL|CRF_TIER_ACTIVE)));
	unit_assert(e->ttl_full == 0);
	unit_assert(!cr_is_active(cr, e, now+52));
	/* a client ask brings it back for a look, it is not active */
	unit_assert(ask(cr, "z.example.com.", LDNS_RR_TYPE_A, now+60) == 1);
	cr_pend_remove(cr, e);
	cr_classify(cr, e, &pk, now+70, 0);
	unit_assert(e->where == CR_NONE);
	/* a cached answer with a TTL again: measured, active again */
	mkpeek(&pk, now+80+60, now+80+54);
	cr_classify(cr, e, &pk, now+80, 0);
	unit_assert(e->ttl_full >= 50);
	unit_assert(e->where == CR_DUE);
	cr_unfile(cr, e);

	/* an entry that vanished later is refilled, not sooner than the
	 * refresh interval after the last refresh */
	e->flags |= CRF_TIER_ACTIVE|CRF_EVER;
	e->ttl_full = 60;
	e->last_refresh = now+80;
	e->last_hit = now+70;
	memset(&pk, 0, sizeof(pk));
	cr_classify(cr, e, &pk, now+85, 0);
	unit_assert(e->where == CR_DUE && (e->flags & CRF_REFILL));
	unit_assert(e->tkey >= now+80+30);
	cr_unfile(cr, e);
	cache_refresh_delete(cr);
}

/** a second outage after a recovery: the names that failed in the
 * first one count again, the breaker opens again */
static void
breaker_wave(struct cache_refresh* cr, time_t now)
{
	struct cr_entry* n[CR_BR_CONSEC];
	char nm[32];
	int i, probe;
	unit_assert(cr->br.state == CR_BR_CLOSED);
	for(i=0; i<CR_BR_CONSEC; i++) {
		snprintf(nm, sizeof(nm), "w%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now);
		n[i] = find(cr, nm, LDNS_RR_TYPE_A);
		unit_assert(n[i] && n[i]->fails == 0);
	}
	clear_pending(cr);
	/* the first wave opens it */
	for(i=0; i<CR_BR_CONSEC; i++) {
		cr_breaker_record(cr, 1, cr_fail_first(cr, n[i]), 0, 0, now);
		setfails(n[i], n[i]->fails+1);
	}
	unit_assert(cr->br.state == CR_BR_OPEN);
	/* the probe, another name, succeeds: ramp, then closed */
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 0, 0, 1, 0, now);
	unit_assert(cr_rate_now(cr, now+60) == cr->set.rate);
	unit_assert(cr->br.state == CR_BR_CLOSED);
	/* the same names fail again, none succeeded in between: still
	 * their first failure since the recovery, it opens again */
	for(i=0; i<CR_BR_CONSEC; i++) {
		unit_assert(cr->br.state == CR_BR_CLOSED);
		cr_breaker_record(cr, 1, cr_fail_first(cr, n[i]), 0, 0, now+70);
		setfails(n[i], n[i]->fails+1);
	}
	unit_assert(cr->br.state == CR_BR_OPEN);
	/* two epochs in a row without a success: dead (A2) */
	for(i=0; i<CR_BR_CONSEC; i++)
		unit_assert(cr_entry_dead(n[i]));
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 0, 0, 1, 0, now);
	unit_assert(cr_rate_now(cr, now+60) == cr->set.rate);
	unit_assert(cr->br.state == CR_BR_CLOSED);
	/* a third wave of the same names: none counts, it stays closed */
	for(i=0; i<CR_BR_CONSEC*3; i++) {
		struct cr_entry* x = n[i%CR_BR_CONSEC];
		unit_assert(cr_fail_first(cr, x) == 0);
		cr_breaker_record(cr, 1, 0, 0, 0, now+70);
		setfails(x, x->fails+1);
	}
	unit_assert(cr->br.state == CR_BR_CLOSED && cr->br.ring_n == 0);
	/* a later epoch does not bring a dead name back */
	cr_breaker_half_open(cr, 1, now+80);
	unit_assert(cr_fail_first(cr, n[1]) == 0 && cr_entry_dead(n[1]));
	cr_breaker_record(cr, 0, 0, 1, 0, now+80);
	/* a success does: within one epoch, a name counts once */
	setfails(n[0], 0);
	unit_assert(!cr_entry_dead(n[0]));
	unit_assert(cr_fail_first(cr, n[0]) == 1);
	setfails(n[0], n[0]->fails+1);
	unit_assert(cr_fail_first(cr, n[0]) == 0);
	unit_assert(cr_fail_first(cr, NULL) == 1);
}

/** put an entry, in no tree, in the ready tree by its deadline */
static void
put_ready(struct cache_refresh* cr, struct cr_entry* e)
{
	cr_unfile(cr, e);
	e->tkey = e->deadline;
	e->node.key = e;
	unit_assert(rbtree_insert(&cr->ready, &e->node));
	e->where = CR_READY;
}

/** one probe through a slot, answered with rcode */
static void
probe_once(struct cache_refresh* cr, struct cr_entry* e, int rcode,
	time_t now)
{
	int slot, probe;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	unit_assert(cr_probe_pick(cr, now) == e);
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now);
	unit_assert(slot >= 0);
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	cache_refresh_done(cr, slot, cr->slots[slot].gen, rcode, now);
	clear_pending(cr);
}

/** one refresh of e through a slot, answered with rcode; probe if the
 * breaker is half-open */
static void
refresh_once(struct cache_refresh* cr, struct cr_entry* e, int rcode,
	int probe, time_t now)
{
	int slot;
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now);
	unit_assert(slot >= 0);
	if(probe) {
		cr->br.probe_slot = slot;
		cr->br.probe_gen = cr->slots[slot].gen;
	}
	cache_refresh_done(cr, slot, cr->slots[slot].gen, rcode, now);
	clear_pending(cr);
}

/** the failure history of A2 (hist, the probe choice) comes from failed
 * refreshes only. A kept negative answer, or a skip because a client's
 * lookup failed lately (CR_SKIP_FAILED), raises fails (the name's own
 * backoff) but is no refresh failure: such a name is still a clean
 * probe, and its failure as the probe doubles the pause */
static void
hist_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* a, *b, *k, *w[CR_BR_CONSEC];
	time_t now = 95000, t;
	char nm[32];
	int i, probe;
	unit_show_feature("cache refresh failure history");
	cache_refresh_timer_started(cr, (long long)now*1000);
	a = mkactive(cr, "ha.example.com.", now, now+3000);
	b = mkactive(cr, "hb.example.com.", now, now+2000);
	k = mkactive(cr, "hk.example.com.", now, now+4000);
	for(i=0; i<CR_BR_CONSEC; i++) {
		snprintf(nm, sizeof(nm), "hw%d.example.com.", i);
		w[i] = mkactive(cr, nm, now, now+5000);
	}
	clear_pending(cr);
	/* the start probe succeeds: closed */
	refresh_once(cr, a, LDNS_RCODE_NOERROR, 1, now);
	unit_assert(cr->br.state == CR_BR_CLOSED);
	/* k gets a kept negative answer: a success for the breaker, a
	 * backoff for the name, but no refresh failure */
	refresh_once(cr, k, CR_RCODE_KEPT, 0, now+1);
	unit_assert(k->fails == 1 && !(k->flags & CRF_RFAIL));
	/* a: as CR_SKIP_FAILED leaves it (cr_entry_failed): fails 1, no
	 * refresh failure */
	a->fails = 1;
	unit_assert(!(a->flags & CRF_RFAIL));
	/* b: a refresh fails */
	refresh_once(cr, b, LDNS_RCODE_SERVFAIL, 0, now+2);
	unit_assert(b->fails == 1 && (b->flags & CRF_RFAIL));
	unit_assert(cr->br.state == CR_BR_CLOSED);
	/* five other names open the breaker: k = 1 */
	for(i=0; i<CR_BR_CONSEC; i++)
		refresh_once(cr, w[i], LDNS_RCODE_SERVFAIL, 0, now+3);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 1);
	/* half-open: b (earliest, a refresh failed) and a (fails 1 from
	 * the skip) are ready: a is the clean probe, not b */
	t = cr->br.until;
	put_ready(cr, b);
	put_ready(cr, a);
	clear_pending(cr);
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	unit_assert((struct cr_entry*)rbtree_first(&cr->ready)->key == b);
	unit_assert(cr_probe_pick(cr, t) == a);
	/* a, as the probe, fails: no failure history, the pause doubles */
	refresh_once(cr, a, LDNS_RCODE_SERVFAIL, 1, t);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 2);
	unit_assert(cr->br.until >= t+48 && cr->br.until <= t+72);
	unit_assert(a->fails == 2 && (a->flags & CRF_RFAIL));
	/* now it has history: its next failure as the probe keeps it */
	t = cr->br.until;
	cr_unfile(cr, b);
	put_ready(cr, a);
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	unit_assert(cr_probe_pick(cr, t) == a);
	refresh_once(cr, a, LDNS_RCODE_SERVFAIL, 1, t);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 2);
	unit_assert(cr->br.until >= t+48 && cr->br.until <= t+72);
	/* the kept name: its first refresh failure is a first one for
	 * the breaker epoch (A2), not hidden by the kept answer's fails */
	t = cr->br.until;
	put_ready(cr, k);
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	refresh_once(cr, k, LDNS_RCODE_NOERROR, 1, t);
	unit_assert(k->fails == 0 && !(k->flags & CRF_RFAIL));
	k->fails = 1; /* kept again */
	k->fail_epoch = cr->br.epoch;
	unit_assert(cr_fail_first(cr, k) == 1 && k->fail_epochs == 1);
	/* a success clears the history */
	refresh_once(cr, b, LDNS_RCODE_NOERROR, 0, t+1);
	unit_assert(b->fails == 0 && !(b->flags & CRF_RFAIL));
	cache_refresh_delete(cr);
}

/** decision A2: a name that keeps failing (a server that is gone, a
 * name that resolves only on a VPN) is dead after two breaker epochs:
 * it never counts, is never the probe, and a failed probe of a name
 * that had failed before does not double the pause */
static void
dead_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* x, *y;
	struct cr_peek pk;
	time_t now = 85000, t, r;
	int probe;
	unit_show_feature("cache refresh dead names");
	x = mkactive(cr, "dx.example.com.", now, now+3000);
	y = mkactive(cr, "dy.example.com.", now, now+4000);
	clear_pending(cr);
	cr_unfile(cr, y);
	/* start: half-open, x is the only candidate and fails. It had
	 * never failed: the pause is the first one, k goes up */
	cache_refresh_timer_started(cr, (long long)now*1000);
	put_ready(cr, x);
	probe_once(cr, x, LDNS_RCODE_SERVFAIL, now);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 1);
	unit_assert(cr->br.until >= now+24 && cr->br.until <= now+36);
	unit_assert(x->fails == 1 && x->fail_epochs == 1);
	unit_assert(!cr_entry_dead(x));
	/* x is the probe again, fails again: its history means the same
	 * pause, not a doubled one (not 60 s); now it is dead */
	t = cr->br.until;
	cr_unfile(cr, x);
	put_ready(cr, x);
	probe_once(cr, x, LDNS_RCODE_SERVFAIL, t);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 1);
	unit_assert(cr->br.until >= t+24 && cr->br.until <= t+36);
	unit_assert(x->fails == 2 && cr_entry_dead(x));
	/* x is never the probe: with nothing else ready the breaker
	 * stays half-open and waits; x is set aside, to be looked at
	 * again in about 30 s or at its retry time, the later; no query
	 * went out, its backoff does not grow nor start again */
	t = cr->br.until;
	cr_unfile(cr, x);
	put_ready(cr, x);
	r = x->retry_at;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	unit_assert(cr_probe_pick(cr, t) == NULL);
	unit_assert(x->where == CR_DUE && x->tkey > t);
	unit_assert(x->tkey == x->retry_at && x->tkey >= r);
	unit_assert(x->tkey >= t + CR_BACKOFF_FIRST*8/10);
	unit_assert(x->tkey <= (r > t + CR_BACKOFF_FIRST*12/10 ? r :
		t + CR_BACKOFF_FIRST*12/10));
	unit_assert(x->fails == 2);
	/* a dead name that waited out a long backoff (off a VPN) and is
	 * looked at again by a wake's probe choice: looked at again in
	 * about 30 s, not after another full backoff of hours */
	cr_unfile(cr, x);
	setfails(x, 8);
	x->retry_at = t - 10;
	put_ready(cr, x);
	unit_assert(cr_probe_pick(cr, t) == NULL);
	unit_assert(x->where == CR_DUE && x->fails == 8);
	unit_assert(x->tkey >= t + CR_BACKOFF_FIRST*8/10 &&
		x->tkey <= t + CR_BACKOFF_FIRST*12/10);
	setfails(x, 2);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.k == 1);
	unit_assert(cr_breaker_allows(cr, t+1000, &probe) && probe);
	/* a dead head does not hide a name that can probe */
	cr_unfile(cr, x);
	put_ready(cr, x);
	y->deadline = x->deadline + 10;
	put_ready(cr, y);
	unit_assert(cr_probe_pick(cr, t) == y);
	unit_assert(x->where == CR_DUE);
	/* y succeeds: the ramp; x fails in it and does not count */
	cr_unfile(cr, y);
	put_ready(cr, y);
	probe_once(cr, y, LDNS_RCODE_NOERROR, t);
	unit_assert(cr->br.state == CR_BR_RAMP);
	cr_unfile(cr, x);
	{
		int slot = cr_slot_take(cr, x, t+1);
		cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, t+1);
	}
	unit_assert(cr->br.state == CR_BR_RAMP && cr->br.ring_n == 0);
	unit_assert(x->fails == 3 && cr_entry_dead(x));
	clear_pending(cr);
	/* the way out when every candidate is dead: a client ask of an
	 * expired dead name waiting for its retry puts it on the pending
	 * list, so the tick peeks it (and sees the answer the client
	 * query stores) without waiting for the retry */
	unit_assert(x->where == CR_DUE && x->tkey > t+2);
	x->flags |= CRF_REFILL|CRF_SEEN_STALE;
	x->deadline = 0;
	(void)ask(cr, "dx.example.com.", LDNS_RR_TYPE_A, t+2);
	unit_assert(x->flags & CRF_PENDING);
	clear_pending(cr);
	/* a new answer stored by a client query is a success: x is not
	 * dead any more, and its backoff ends */
	cr_unfile(cr, x);
	mkpeek(&pk, t+2000, t+1970);
	cr_classify(cr, x, &pk, t+2, 0);
	unit_assert(x->fails == 0 && !cr_entry_dead(x) && x->retry_at == 0);
	unit_assert(cr_fail_first(cr, x) == 1);
	cache_refresh_delete(cr);
}

/** an opening whose recorded failures all come from names that failed
 * before (since their last success) does not double the pause (X2); one
 * with a name that had not failed does */
static void
breaker_hist_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	time_t now = 90000;
	int i, probe;
	/* the first outage: five names, none failed before: 30 s */
	for(i=0; i<5; i++)
		cr_breaker_record(cr, 1, 1, 0, 0, now);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 1);
	unit_assert(cr->br.until >= now + 24 && cr->br.until <= now + 36);
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 0, 0, 1, 0, now);
	unit_assert(cr->br.state == CR_BR_RAMP);
	/* the same names fail again: the last pause, not 60 s */
	for(i=0; i<5; i++)
		cr_breaker_record(cr, 1, 1, 0, 1, now+1);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 1);
	unit_assert(cr->br.until >= now+1 + 24 && cr->br.until <= now+1 + 36);
	/* a failed probe of a name that failed before: the last pause */
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 1, 1, 1, 1, now);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 1);
	unit_assert(cr->br.until >= now + 24 && cr->br.until <= now + 36);
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 0, 0, 1, 0, now);
	unit_assert(cr->br.state == CR_BR_RAMP);
	/* four old ones and one that never failed: a real second outage,
	 * the pause doubles, wherever the new one is in the ring */
	cr_breaker_record(cr, 1, 1, 0, 1, now+1);
	cr_breaker_record(cr, 1, 1, 0, 0, now+1);
	for(i=0; i<3; i++)
		cr_breaker_record(cr, 1, 1, 0, 1, now+1);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 2);
	unit_assert(cr->br.until >= now+1 + 48 && cr->br.until <= now+1 + 72);
	/* ten of twenty from the ring, with successes between: the same
	 * rule, a success leaves no trace in ring_new */
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 0, 0, 1, 0, now);
	for(i=0; i<19; i++)
		cr_breaker_record(cr, (i%2)==0, 1, 0, (i%2)==0, now+1);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 2);
	unit_assert(cr->br.until >= now+1 + 48 && cr->br.until <= now+1 + 72);
	unit_assert(cr->br.ring_new == 0 && cr->br.ring == 0);
	cache_refresh_delete(cr);

	/* k is 0 (a wake, a reload): an opening from names that failed
	 * before takes 30 s, and that pause counts: a failed probe of a
	 * name that never failed then doubles it */
	cr = mkcr(64);
	now = 95000;
	for(i=0; i<5; i++)
		cr_breaker_record(cr, 1, 1, 0, 1, now);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 1);
	unit_assert(cr->br.until >= now + 24 && cr->br.until <= now + 36);
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 1, 1, 1, 0, now);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 2);
	unit_assert(cr->br.until >= now + 48 && cr->br.until <= now + 72);
	/* a failed probe of a name with history: the last pause again */
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 1, 1, 1, 1, now);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 2);
	unit_assert(cr->br.until >= now + 48 && cr->br.until <= now + 72);
	cache_refresh_delete(cr);
}

/** the circuit breaker: what opens it, the pauses, probe, ramp */
static void
breaker_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	time_t now = 70000;
	time_t want[] = {30, 60, 120, 240, 480, 900, 900};
	int i, probe;
	unit_show_feature("cache refresh circuit breaker");
	unit_assert(cr->br.state == CR_BR_CLOSED);
	/* five recorded failures in a row (five names) open it */
	for(i=0; i<4; i++)
		cr_breaker_record(cr, 1, 1, 0, 0, now);
	unit_assert(cr->br.state == CR_BR_CLOSED);
	cr_breaker_record(cr, 1, 1, 0, 0, now);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->st.backoff == 1);
	unit_assert(cr->br.until >= now + 24 && cr->br.until <= now + 36);
	/* outcomes of refreshes sent before it opened do not move it */
	cr_breaker_record(cr, 1, 1, 0, 0, now+1);
	cr_breaker_record(cr, 0, 0, 0, 0, now+1);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->st.backoff == 1);
	unit_assert(!cr_breaker_allows(cr, now+1, &probe));
	/* the pauses double: 30, 60, 120 ... 900 s, x U[0.8,1.2] */
	for(i=1; i<(int)(sizeof(want)/sizeof(want[0])); i++) {
		time_t t = cr->br.until;
		unit_assert(!cr_breaker_allows(cr, t-1, &probe));
		unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
		unit_assert(cr->br.state == CR_BR_HALF_OPEN);
		/* a probe in flight: nothing else */
		cr->br.probe_slot = 3;
		unit_assert(!cr_breaker_allows(cr, t, &probe));
		cr_breaker_record(cr, 1, 1, 1, 0, t);
		unit_assert(cr->br.state == CR_BR_OPEN);
		unit_assert(cr->br.probe_slot == -1);
		unit_assert(cr->br.until >= t + want[i]*8/10);
		unit_assert(cr->br.until <= t + want[i]*12/10);
	}
	/* a probe success after a backoff: the ramp, rate/4 doubling
	 * every 30 s, then closed */
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 0, 0, 1, 0, now);
	unit_assert(cr->br.state == CR_BR_RAMP);
	unit_assert(cr_rate_now(cr, now) == cr->set.rate/4);
	unit_assert(cr_rate_now(cr, now+29) == cr->set.rate/4);
	unit_assert(cr_rate_now(cr, now+30) == cr->set.rate/2);
	unit_assert(cr->br.state == CR_BR_RAMP);
	unit_assert(cr_rate_now(cr, now+60) == cr->set.rate);
	/* the pauses start over later, after CR_BR_CALM */
	unit_assert(cr->br.state == CR_BR_CLOSED && cr->br.k > 0);
	unit_assert(cr_breaker_allows(cr, now+60, &probe) && !probe);

	/* one name failing 20 times does not open it: only its first
	 * failure since a success is recorded */
	cr_breaker_record(cr, 1, 1, 0, 0, now);
	for(i=0; i<19; i++)
		cr_breaker_record(cr, 1, 0, 0, 0, now);
	unit_assert(cr->br.state == CR_BR_CLOSED && cr->br.ring_n == 1);
	/* 10 of the last 20, never 5 in a row */
	for(i=0; i<CR_BR_RING; i++)
		cr_breaker_record(cr, 0, 0, 0, 0, now);
	for(i=0; i<19; i++) {
		unit_assert(cr->br.state == CR_BR_CLOSED);
		cr_breaker_record(cr, (i%2)==0, 1, 0, 0, now);
	}
	unit_assert(cr->br.state == CR_BR_OPEN && cr->st.backoff == 8);
	/* a reload in the outage: half-open, the outage is kept, a probe
	 * success ramps (outage_spread_test has the spread) */
	cache_refresh_timer_started(cr, (long long)(now+1)*1000);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.ramp_after);
	unit_assert(cr->br.from_open);
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 0, 0, 1, 0, now);
	unit_assert(cr->br.state == CR_BR_RAMP);
	/* start or reload with no outage: half-open, a probe success is
	 * the full rate */
	cache_refresh_timer_started(cr, (long long)(now+1)*1000);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && !cr->br.ramp_after);
	unit_assert(!cr->br.from_open);
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_breaker_record(cr, 0, 0, 1, 0, now);
	unit_assert(cr->br.state == CR_BR_CLOSED);
	unit_assert(cr_rate_now(cr, now) == cr->set.rate);
	breaker_wave(cr, now);
	cache_refresh_delete(cr);
	breaker_hist_test();
}

/** the probe outcome through the slots: done, abort, timeout; and the
 * choice of the probe */
static void
probe_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* a, *b, *c;
	time_t now = 80000;
	int slot, probe;
	uint32_t gen;
	unit_show_feature("cache refresh breaker probe");
	a = mkactive(cr, "pa.example.com.", now, now+100);
	b = mkactive(cr, "pb.example.com.", now, now+200);
	c = mkactive(cr, "pc.example.com.", now, now+300);
	clear_pending(cr);
	/* file them as ready, by deadline */
	cr_unfile(cr, a); cr_unfile(cr, b); cr_unfile(cr, c);
	a->tkey = a->deadline; a->node.key = a;
	unit_assert(rbtree_insert(&cr->ready, &a->node)); a->where = CR_READY;
	b->tkey = b->deadline; b->node.key = b;
	unit_assert(rbtree_insert(&cr->ready, &b->node)); b->where = CR_READY;
	c->tkey = c->deadline; c->node.key = c;
	unit_assert(rbtree_insert(&cr->ready, &c->node)); c->where = CR_READY;
	/* the earliest name that never failed is the probe */
	setfails(a, 2);
	setfails(b, 0);
	setfails(c, 1);
	unit_assert(cr_probe_pick(cr, now) == b);
	/* every candidate failed: the one with the fewest fails */
	setfails(b, 3);
	unit_assert(cr_probe_pick(cr, now) == c);
	setfails(b, 0);
	setfails(a, 0);
	setfails(c, 0);

	/* a failed probe opens the breaker again */
	cr_breaker_half_open(cr, 1, now);
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_unfile(cr, a);
	slot = cr_slot_take(cr, a, now);
	gen = cr->slots[slot].gen;
	cr->br.probe_slot = slot;
	cr->br.probe_gen = gen;
	cache_refresh_done(cr, slot, gen, LDNS_RCODE_SERVFAIL, now+1);
	unit_assert(cr->br.state == CR_BR_OPEN && a->fails == 1);
	/* an aborted probe is sent again, the breaker stays half-open */
	unit_assert(cr_breaker_allows(cr, cr->br.until, &probe) && probe);
	cr_unfile(cr, b);
	slot = cr_slot_take(cr, b, now+100);
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	cache_refresh_done(cr, slot, cr->slots[slot].gen, -1, now+100);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN);
	unit_assert(cr->br.probe_slot == -1);
	/* a probe that times out is a failure */
	cr_unfile(cr, b);
	slot = cr_slot_take(cr, b, now+110);
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	cr_slot_timeouts(cr, now+110+CR_SLOT_DEADLINE);
	unit_assert(cr->br.state == CR_BR_OPEN && b->fails == 1);
	/* a successful probe after a backoff ramps */
	now = cr->br.until;
	unit_assert(cr_breaker_allows(cr, now, &probe) && probe);
	cr_unfile(cr, c);
	slot = cr_slot_take(cr, c, now);
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NXDOMAIN, now);
	unit_assert(cr->br.state == CR_BR_RAMP);
	/* a name that failed in the outage and fails again after the
	 * recovery is recorded once (the upstream may still be down);
	 * failing again in the same ring, not */
	cr_unfile(cr, a);
	clear_pending(cr);
	slot = cr_slot_take(cr, a, now);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(a->fails == 2 && cr->br.ring_n == 1);
	cr_unfile(cr, a);
	clear_pending(cr);
	slot = cr_slot_take(cr, a, now);
	cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_SERVFAIL, now);
	unit_assert(a->fails == 3 && cr->br.ring_n == 1);
	cache_refresh_delete(cr);
}

/** a forward jump at tick t0 (timer planned 10 s after t0) */
static int
jump_at(struct cache_refresh* cr, time_t t0, time_t to)
{
	cr->last_tick = t0;
	cr->armed_ms = (long long)(t0+10)*1000;
	return cr_clock_check(cr, to, (long long)to*1000);
}

/** a sleeping laptop: refreshes in flight across a sleep, the probe
 * timing out, k after a wake, the kick of an overdue timer, and the
 * probe choice after a quiet pause */
static void
wake_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* x, *y, *z;
	time_t now = 95000, t;
	int slot, sy, sz, probe;
	long long ms;
	unit_show_feature("cache refresh wake");
	/* a timed-out probe of a name with failure history reopens with
	 * the last pause: k stays, no doubling */
	x = mkactive(cr, "wx.example.com.", now, now+3000);
	clear_pending(cr);
	cache_refresh_timer_started(cr, (long long)now*1000);
	put_ready(cr, x);
	probe_once(cr, x, LDNS_RCODE_SERVFAIL, now);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 1);
	t = cr->br.until;
	put_ready(cr, x);
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	unit_assert(cr_probe_pick(cr, t) == x);
	cr_unfile(cr, x);
	slot = cr_slot_take(cr, x, t);
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	cr_slot_timeouts(cr, t + CR_SLOT_DEADLINE);
	unit_assert(cr->slots[slot].gen == 0 && x->fails == 2);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.k == 1);
	unit_assert(cr->br.until >= t+CR_SLOT_DEADLINE+24 &&
		cr->br.until <= t+CR_SLOT_DEADLINE+36);
	cache_refresh_delete(cr);

	/* refreshes in flight when the machine sleeps are released as
	 * aborted at the wake, not counted as timeouts */
	cr = mkcr(64);
	now = 96000;
	y = mkactive(cr, "wy.example.com.", now, now+3000);
	z = mkactive(cr, "wz.example.com.", now, now+3100);
	clear_pending(cr);
	cache_refresh_timer_started(cr, (long long)now*1000);
	put_ready(cr, y);
	probe_once(cr, y, LDNS_RCODE_NOERROR, now);
	unit_assert(cr->br.state == CR_BR_CLOSED);
	cr_unfile(cr, y);
	cr_unfile(cr, z);
	sy = cr_slot_take(cr, y, now+1);
	sz = cr_slot_take(cr, z, now+1);
	cr->br.k = 3;
	unit_assert(jump_at(cr, now+1, now+900) == 1);
	unit_assert(cr->inflight == 0 && cr->slots[sy].gen == 0 &&
		cr->slots[sz].gen == 0);
	unit_assert(y->fails == 0 && z->fails == 0 && cr->st.fail == 0);
	unit_assert(y->where == CR_DUE && (y->flags & CRF_RECHECK));
	unit_assert(z->where == CR_DUE && (z->flags & CRF_RECHECK));
	/* half-open with the escalation from before the sleep gone */
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.ramp_after);
	unit_assert(cr->br.k == 0 && cr->br.probe_slot == -1);
	/* the probe in flight across a second sleep: sent again at the
	 * wake, the breaker does not open */
	t = now+900;
	put_ready(cr, y);
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	unit_assert(cr_probe_pick(cr, t) == y);
	cr_unfile(cr, y);
	slot = cr_slot_take(cr, y, t);
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	unit_assert(jump_at(cr, t, t+900) == 1);
	cr_slot_timeouts(cr, t+900);
	unit_assert(cr->inflight == 0 && y->fails == 0 && cr->st.fail == 0);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.k == 0);
	unit_assert(cr->br.probe_slot == -1);
	unit_assert(cr_breaker_allows(cr, t+900, &probe) && probe);
	/* a late answer to the aborted probe finds its slot gone */
	unit_assert(cache_refresh_done(cr, slot, 1, LDNS_RCODE_SERVFAIL,
		t+901) == 0 && cr->st.fail == 0);
	/* an open breaker at a forward jump probes at once, k = 0 */
	t += 900;
	cr->br.state = CR_BR_OPEN;
	cr->br.until = t + 600;
	cr->br.k = 3;
	unit_assert(jump_at(cr, t, t+900) == 1);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.k == 0);
	unit_assert(cr->br.ramp_after);
	/* and at the end of a quiet pause */
	t += 900;
	cr->br.state = CR_BR_OPEN;
	cr->br.until = t + 600;
	cr->br.k = 3;
	cr->quiet_on = 1;
	(void)ask(cr, "wz.example.com.", LDNS_RR_TYPE_A, t);
	unit_assert(!cr->quiet_on && cr->br.state == CR_BR_HALF_OPEN);
	unit_assert(cr->br.k == 0 && cr->br.ramp_after);
	clear_pending(cr);

	/* a failure the breaker does not record (it is open) charges no
	 * breaker epoch: only the per-name backoff */
	cr->br.state = CR_BR_OPEN;
	cr->br.until = t + 600;
	cr_unfile(cr, z);
	setfails(z, 0);
	z->fail_epochs = 0;
	sz = cr_slot_take(cr, z, t);
	cache_refresh_done(cr, sz, cr->slots[sz].gen, LDNS_RCODE_SERVFAIL, t);
	unit_assert(z->fails == 1 && z->fail_epochs == 0);
	/* closed again: its next failure counts, once */
	cr->br.state = CR_BR_CLOSED;
	cr_unfile(cr, z);
	sz = cr_slot_take(cr, z, t+40);
	cache_refresh_done(cr, sz, cr->slots[sz].gen, LDNS_RCODE_SERVFAIL,
		t+40);
	unit_assert(z->fails == 2 && z->fail_epochs == 1);
	unit_assert(!cr_entry_dead(z) && cr->br.ring_n == 1);
	clear_pending(cr);
	cr_unfile(cr, y);
	cr_unfile(cr, z);

	/* the kick: an overdue timer (a monotonic timer clock stopped in
	 * a sleep) fires at once and keeps its planned time, so the tick
	 * sees the jump */
	ms = (long long)t*1000;
	cr->armed_ms = ms;
	unit_assert(cache_refresh_kick(cr, ms + 120000) == 0);
	unit_assert(cr->armed_ms == ms);
	unit_assert(cache_refresh_kick(cr, ms + 500) == -1);
	unit_assert(cache_refresh_kick(cr, ms - 500) == -1);
	unit_assert(cr->armed_ms == ms);
	unit_assert(cache_refresh_kick(cr, ms - 5000) == 1000);
	unit_assert(cr->armed_ms == ms - 4000);
	cr->armed_ms = ms;
	cr->last_tick = t - 5;
	unit_assert(cr_clock_check(cr, t+120, ms + 120000) == 1);
	cr->armed_ms = -1;
	unit_assert(cache_refresh_kick(cr, ms) == -1);

	/* after a quiet pause a held entry is not the probe: it is spread
	 * when it gets to the head; the head with a failure is chosen */
	t += 200;
	cr->br.state = CR_BR_HALF_OPEN;
	cr->br.probe_slot = -1;
	cr->quiet_on = 0;
	setfails(y, 1);
	y->fail_epochs = 1;
	y->deadline = t + 1000;
	setfails(z, 0);
	z->deadline = t + 1100;
	put_ready(cr, y);
	put_ready(cr, z);
	z->flags |= CRF_HELD;
	unit_assert(cr_probe_pick(cr, t) == y);
	cache_refresh_delete(cr);
}

/** the adaptive active factor and the causes of late drops */
static void
factor_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	time_t now = 90000;
	int i;
	size_t late;
	unit_show_feature("cache refresh adaptive factor");
	unit_assert(cr->factor_eff == cr->set.factor*100);
	/* budget late drops lower it by a quarter, to the lead share */
	cr->minute_allow = cr->set.rate;
	cr->minute_late = 1;
	cr_factor_minute(cr);
	unit_assert(cr->factor_eff == cr->set.factor*100*3/4);
	for(i=0; i<40; i++)
		cr_factor_minute(cr);
	unit_assert(cr->factor_eff == cr->set.lead);
	/* a minute with room raises it by 0.25, to the configured one.
	 * Room is under 3/4 of what the jittered tick can issue, about 4/5
	 * of the rate: under 3/5 of the rate */
	cr->minute_late = 0;
	cr->minute_allow = cr->set.rate;
	cr->minute_active = (cr->set.rate*3 - 1)/5;
	cr_factor_minute(cr);
	unit_assert(cr->factor_eff == cr->set.lead + 25);
	/* at 3/5 of the rate (the active tier would take nearly all the
	 * tick's capacity, starving the spare tier) it stays */
	cr->minute_active = (cr->set.rate*3 + 4)/5;
	cr_factor_minute(cr);
	unit_assert(cr->factor_eff == cr->set.lead + 25);
	/* a full minute without late drops leaves it */
	cr->minute_active = cr->set.rate;
	cr_factor_minute(cr);
	unit_assert(cr->factor_eff == cr->set.lead + 25);
	/* spare refreshes are free capacity: a minute full of them, with
	 * few active ones, raises it (13.1 item 11) */
	cr->minute_count = cr->set.rate;
	cr->minute_active = cr->set.rate/2;
	cr_factor_minute(cr);
	unit_assert(cr->factor_eff == cr->set.lead + 50);
	cr->factor_eff = cr->set.lead + 25;
	/* a minute blocked by the breaker or the quiet pause has low use
	 * that says nothing about spare budget: no raise */
	cr->minute_count = 0;
	cr->minute_active = 0;
	cr->minute_blocked = 1;
	for(i=0; i<40; i++)
		cr_factor_minute(cr);
	unit_assert(cr->factor_eff == cr->set.lead + 25);
	cr->minute_blocked = 0;
	for(i=0; i<40; i++)
		cr_factor_minute(cr);
	unit_assert(cr->factor_eff == cr->set.factor*100);
	/* the effective factor decides who is active */
	e = mkactive(cr, "af.example.com.", now, now+300);
	clear_pending(cr);
	e->gap = 100;
	e->ttl_full = 60;
	e->last_hit = now;
	unit_assert(cr_is_active(cr, e, now));
	cr->factor_eff = 100;
	unit_assert(!cr_is_active(cr, e, now));
	cr->factor_eff = 200;
	unit_assert(cr_is_active(cr, e, now));
	/* set_option of a lower factor caps it; a higher one does not
	 * raise it at once */
	{
		struct config_file* cfg = config_create();
		cfg->cache_refresh_active_factor = 1;
		cache_refresh_apply_cfg(cr, cfg);
		unit_assert(cr->factor_eff == 100);
		cfg->cache_refresh_active_factor = 8;
		cache_refresh_apply_cfg(cr, cfg);
		unit_assert(cr->factor_eff == 100);
		cfg->cache_refresh_active_factor = 4;
		cache_refresh_apply_cfg(cr, cfg);
		config_delete(cfg);
	}
	cr->factor_eff = 400;
	/* a late drop while the in-flight cap is full, or the breaker is
	 * not closed, does not count against the factor */
	cr_unfile(cr, e);
	e->deadline = now + 1;
	e->tkey = e->deadline;
	e->node.key = e;
	unit_assert(rbtree_insert(&cr->ready, &e->node));
	e->where = CR_READY;
	cr->minute_late = 0;
	cr->inflight = cr->set.max_inflight;
	unit_assert(cr_ready_head(cr, now) == NULL);
	unit_assert(cr->st.late_inflight == 1 && cr->minute_late == 0);
	cr->inflight = 0;
	/* the drop filed it for its warm slot: take it out first */
	cr_unfile(cr, e);
	e->tkey = e->deadline;
	unit_assert(rbtree_insert(&cr->ready, &e->node));
	e->where = CR_READY;
	cr->br.state = CR_BR_OPEN;
	unit_assert(cr_ready_head(cr, now) == NULL);
	unit_assert(cr->st.late_breaker == 1 && cr->minute_late == 0);
	/* the ramp's reduced rate is the breaker's, not the budget's.
	 * The drop filed it for its warm slot: take it out first */
	cr_unfile(cr, e);
	e->tkey = e->deadline;
	unit_assert(rbtree_insert(&cr->ready, &e->node));
	e->where = CR_READY;
	cr->br.state = CR_BR_RAMP;
	cr->br.ramp_start = now;
	unit_assert(cr_ready_head(cr, now) == NULL);
	unit_assert(cr->st.late_breaker == 2 && cr->minute_late == 0);
	cr->br.state = CR_BR_CLOSED;
	/* the drop filed it for its warm slot: take it out first */
	cr_unfile(cr, e);
	e->tkey = e->deadline;
	unit_assert(rbtree_insert(&cr->ready, &e->node));
	e->where = CR_READY;
	late = cr->st.late;
	unit_assert(cr_ready_head(cr, now) == NULL);
	unit_assert(cr->st.late == late+1 && cr->minute_late == 1);
	cache_refresh_delete(cr);
}

/** file an entry, in no tree, with its tkey set */
static void
put(struct cache_refresh* cr, struct cr_entry* e, int where)
{
	e->node.key = e;
	unit_assert(rbtree_insert(where == CR_READY ? &cr->ready :
		&cr->due, &e->node));
	e->where = (uint8_t)where;
}

/** after a forward jump at w: a fresh entry whose window opened in the
 * sleep is spread up to its expiry, an expired one waits for a client
 * ask, and one due after the wake is not touched */
static void
jump_backlog(struct cache_refresh* cr, time_t w)
{
	struct cr_entry* k, *x, *y;
	unit_assert(cr->resume_at == w && !cr->quiet_on);
	k = mkactive(cr, "k.example.com.", w-1000, w+2000);
	x = mkactive(cr, "x.example.com.", w-1000, w+2000);
	y = mkactive(cr, "y.example.com.", w-1000, w+2000);
	clear_pending(cr);
	/* asked before the jump: no gap sample spans it, set by hand */
	k->gap = x->gap = y->gap = 10;
	cr_unfile(cr, k);
	k->ttl_full = 36000; /* lead 3600 s */
	k->tkey = w-1600;
	put(cr, k, CR_DUE);
	cr_unfile(cr, y);
	y->ttl_full = 36000;
	y->tkey = w;
	put(cr, y, CR_DUE);
	/* expired in the sleep, filed for a refetch before it */
	cr_unfile(cr, x);
	x->flags |= CRF_REFILL;
	x->deadline = 0;
	x->tkey = w-100;
	put(cr, x, CR_DUE);
	unit_assert(!cr_may_refetch(cr, x));
	cr_promote(cr, w);
	/* the draw is deterministic: not 0 here */
	unit_assert(k->where == CR_DUE && k->tkey > w && k->tkey < w+1500);
	unit_assert(y->where == CR_READY && y->tkey == y->deadline);
	unit_assert(x->where == CR_NONE && (x->flags & CRF_SEEN_STALE) &&
		!(x->flags & CRF_REFILL));
	/* the spread entry is not spread again when it comes due */
	cr_promote(cr, k->tkey);
	unit_assert(k->where == CR_READY && k->tkey == k->deadline);
	/* a client ask brings the expired one back */
	(void)ask(cr, "x.example.com.", LDNS_RR_TYPE_A, w+5);
	unit_assert(cr_may_refetch(cr, x) && (x->flags & CRF_PENDING));
	clear_pending(cr);
	cr_unfile(cr, k);
	cr_unfile(cr, y);
}

/** after a backward step of a day, at now: the stamps of the entries
 * are clamped where they are read, nothing waits for the day */
static void
clock_back_entries(struct cache_refresh* cr, time_t now)
{
	struct cr_entry* e = find(cr, "j.example.com.", LDNS_RR_TYPE_A);
	struct cr_peek pk;
	uint32_t gap;
	time_t old = now + 86400;
	unit_assert(e);
	clear_pending(cr);
	cr_unfile(cr, e);
	/* stamps of the old clock */
	e->last_hit = old;
	e->score_time = old;
	e->last_refresh = old - 100;
	e->flags |= CRF_EVER;
	e->retry_at = old + 60;
	/* a client ask: a hit is counted from now, the next ask is a gap
	 * sample again */
	gap = e->gap;
	(void)ask(cr, "j.example.com.", LDNS_RR_TYPE_A, now);
	unit_assert(e->last_hit == now && e->score_time == now);
	(void)ask(cr, "j.example.com.", LDNS_RR_TYPE_A, now+20);
	unit_assert(e->last_hit == now+20 && e->gap != gap);
	clear_pending(cr);
	/* the classify: the backoff and the minimum interval are bounded
	 * by now, not by the old clock */
	mkpeek(&pk, now+300, now+270);
	cr_classify(cr, e, &pk, now+20, 0);
	unit_assert(e->last_refresh <= now+20);
	unit_assert(e->retry_at <= now+20 + CR_BACKOFF_MAX +
		CR_BACKOFF_MAX/5);
	unit_assert(e->where == CR_DUE && e->tkey < now+20 +
		CR_BACKOFF_MAX + CR_BACKOFF_MAX/5 + 1);
	cr_unfile(cr, e);
	/* the idle sweep: last_hit of the old clock is clamped, the name
	 * is dropped one idle limit after it */
	e->last_hit = old;
	e->score_time = old;
	cr_idle_drop(cr, now+30, cr->nbins);
	unit_assert(find(cr, "j.example.com.", LDNS_RR_TYPE_A) == e &&
		e->last_hit == now+30);
	cr_idle_drop(cr, now+31+cr->set.idle, cr->nbins);
	unit_assert(find(cr, "j.example.com.", LDNS_RR_TYPE_A) == NULL);
}

/** clock jumps, forward and back */
static void
clock_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	time_t now = 100000;
	uint32_t gap;
	unit_show_feature("cache refresh clock jumps");
	/* the first tick is never a jump */
	cr->armed_ms = (long long)now*1000;
	unit_assert(cr_clock_check(cr, now, (long long)now*1000) == 0);
	/* on time, and up to the margin late: no jump */
	cr->armed_ms = (long long)(now+10)*1000;
	unit_assert(cr_clock_check(cr, now+10+CR_JUMP_MARGIN,
		(long long)(now+10+CR_JUMP_MARGIN)*1000) == 0);
	now += 10+CR_JUMP_MARGIN;
	/* forward: the minute starts at 0 issues, the breaker probes and
	 * then ramps */
	(void)ask(cr, "j.example.com.", LDNS_RR_TYPE_A, now+1);
	(void)ask(cr, "j.example.com.", LDNS_RR_TYPE_A, now+11);
	e = find(cr, "j.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	gap = e->gap;
	unit_assert(gap == 10);
	cr->minute_count = 50;
	cr->armed_ms = (long long)(now+1)*1000;
	unit_assert(cr_clock_check(cr, now+3600, (long long)(now+3600)*1000)
		== 1);
	unit_assert(cr->minute_count == 0 && cr->minute_start == now+3600);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.ramp_after);
	unit_assert(cr->last_jump == now+3600 && cr->resume_at == now+3600);
	/* no gap sample spans the jump */
	(void)ask(cr, "j.example.com.", LDNS_RR_TYPE_A, now+3601);
	unit_assert(e->gap == gap && e->hits == 3);
	(void)ask(cr, "j.example.com.", LDNS_RR_TYPE_A, now+3611);
	unit_assert(e->gap == (gap*3 + 10)/4);
	/* a jump the scheduler has not seen yet (its timer is overdue) */
	cr->armed_s = now+3620;
	gap = e->gap;
	(void)ask(cr, "j.example.com.", LDNS_RR_TYPE_A,
		now+3620+CR_JUMP_MARGIN+1000);
	unit_assert(e->gap == gap);
	cr->armed_s = 0;
	clear_pending(cr);
	jump_backlog(cr, now+3600);
	/* backward: spacing and the minute start from the new time; a
	 * client query on the first thread re-arms the timer */
	now += 3600;
	cr->last_tick = now;
	cr->last_issue_ms = (long long)now*1000;
	cr->last_client = now;
	cr->br.state = CR_BR_OPEN;
	cr->br.until = now + 100;
	unit_assert(cr_clock_check(cr, now-600, (long long)(now-600)*1000)
		== -1);
	/* no stamp is left in the future; the pause keeps its length */
	unit_assert(cr->last_jump == now-600 && cr->resume_at == now-600);
	unit_assert(cr->last_client == now-600);
	unit_assert(cr->br.until == now-600+100);
	cr->br.state = CR_BR_CLOSED;
	unit_assert(cr->last_issue_ms == (long long)(now-600)*1000);
	unit_assert(cr->minute_start == now-600);
	unit_assert(!cr_gate_open(cr, (long long)(now-600)*1000));
	unit_assert(cr_gate_open(cr, (long long)(now-600)*1000 +
		60000/cr_rate_now(cr, now-600)));
	cr->last_tick = now;
	unit_assert(ask(cr, "j.example.com.", LDNS_RR_TYPE_A, now-300) == 1);
	clock_back_entries(cr, now-300);
	/* a small backward step (an NTP correction) right after an ask:
	 * the next ask gives no sample shortened by the step */
	cr->last_tick = now;
	cr->stamp_hi = now;
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now);
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now+40);
	e = find(cr, "s.example.com.", LDNS_RR_TYPE_A);
	unit_assert(e && e->gap == 40);
	cr->last_tick = now+40;
	/* seen by the scheduler */
	unit_assert(cr_clock_check(cr, now+10, (long long)(now+10)*1000)
		== -1);
	unit_assert(cr->stamp_hi == now+10);
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now+50);
	unit_assert(e->gap == 40 && e->last_hit == now+50);
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now+90);
	unit_assert(e->gap == 40);
	/* seen first by a client query; the scheduler does not count
	 * it again */
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now+120);
	unit_assert(e->gap == (40*3+30)/4);
	gap = e->gap;
	cr->last_tick = now+120;
	(void)ask(cr, "u.example.com.", LDNS_RR_TYPE_A, now+100);
	unit_assert(cr->stamp_hi == now+100);
	unit_assert(cr_clock_check(cr, now+101, (long long)(now+101)*1000)
		== -1);
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now+140);
	unit_assert(e->gap == gap && e->last_hit == now+140);
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now+150);
	unit_assert(e->gap == (gap*3+10)/4);
	gap = e->gap;
	/* a skew of a few seconds between threads is no step */
	(void)ask(cr, "u.example.com.", LDNS_RR_TYPE_A, now+150-CR_STEP_MIN);
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now+160);
	unit_assert(e->gap == (gap*3+10)/4);
	gap = e->gap;
	/* no sample spans a quiet pause either */
	cr->resume_at = now+500;
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now+1000);
	unit_assert(e->gap == gap && e->last_hit == now+1000);
	(void)ask(cr, "s.example.com.", LDNS_RR_TYPE_A, now+1040);
	unit_assert(e->gap == (gap*3+40)/4);
	cache_refresh_delete(cr);
}

/** cafe mode holds the refresher: the quiet pause, ended neither by a client
 * query nor by cache-refresh-quiet: 0 while it lasts; the refreshes in
 * flight released as aborted; ended by its time, by a release, and by a
 * start or reload */
static void
hold_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e;
	time_t now = 120000;
	int a, probe;
	unit_show_feature("cache refresh hold for cafe mode");
	cr->set.quiet = 600;
	cr->last_client = now;
	(void)ask(cr, "h.example.com.", LDNS_RR_TYPE_A, now);
	e = find(cr, "h.example.com.", LDNS_RR_TYPE_A);
	clear_pending(cr);
	a = cr_slot_take(cr, e, now);
	unit_assert(cr->inflight == 1 && cr->slots[a].gen != 0);
	/* the first call: the refresh in flight is aborted, not failed */
	cache_refresh_hold(cr, now+60, now);
	unit_assert(cr->quiet_on && cr->hold_until == now+60);
	unit_assert(cr->inflight == 0 && cr->slots[a].gen == 0);
	unit_assert(e->fails == 0 && e->where != CR_INFLIGHT);
	unit_assert(!cr_breaker_allows(cr, now+1, &probe));
	/* a client query does not end the pause while held */
	(void)ask(cr, "h.example.com.", LDNS_RR_TYPE_A, now+10);
	unit_assert(cr->quiet_on);
	/* a renewal moves the end */
	cache_refresh_hold(cr, now+70, now+10);
	unit_assert(cr->hold_until == now+70);
	(void)ask(cr, "h.example.com.", LDNS_RR_TYPE_A, now+69);
	unit_assert(cr->quiet_on);
	/* when it passes, the next client query ends the pause */
	(void)cr_quiet_check(cr, now+70);
	unit_assert(cr->quiet_on);
	(void)ask(cr, "h.example.com.", LDNS_RR_TYPE_A, now+70);
	unit_assert(!cr->quiet_on);

	/* cache-refresh-quiet: 0 does not end a hold either, only its end */
	cr->set.quiet = 0;
	cache_refresh_hold(cr, now+200, now+100);
	unit_assert(cr->quiet_on);
	unit_assert(cr_quiet_check(cr, now+150));
	unit_assert(cr->quiet_on);
	unit_assert(!cr_quiet_check(cr, now+200));
	unit_assert(!cr->quiet_on);

	/* a release ends the hold and the pause at once */
	cache_refresh_hold(cr, now+400, now+300);
	unit_assert(cr->quiet_on);
	cache_refresh_hold(cr, 0, now+310);
	unit_assert(!cr->quiet_on && cr->hold_until == 0);

	/* a start or a reload ends it */
	cache_refresh_hold(cr, now+500, now+400);
	unit_assert(cr->quiet_on && cr->hold_until == now+500);
	cache_refresh_timer_started(cr, (long long)(now+401)*1000);
	unit_assert(!cr->quiet_on && cr->hold_until == 0);

	/* without a hold, a client ends a quiet pause as before */
	cr->set.quiet = 600;
	cr->quiet_on = 1;
	(void)ask(cr, "h.example.com.", LDNS_RR_TYPE_A, now+410);
	unit_assert(!cr->quiet_on);
	cache_refresh_delete(cr);
}

/** the quiet pause, and expired entries after it wait for a client */
static void
quiet_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* e, *f, *h;
	struct cr_peek pk;
	time_t now = 110000;
	int probe;
	unit_show_feature("cache refresh quiet pause");
	cr->set.quiet = 600;
	e = mkactive(cr, "q.example.com.", now, now+300);
	f = mkactive(cr, "r.example.com.", now, now+300);
	h = mkactive(cr, "h.example.com.", now, now+5000);
	clear_pending(cr);
	cr_unfile(cr, h);
	h->ttl_full = 36000; /* lead 3600 s */
	h->tkey = now+650;
	put(cr, h, CR_DUE);
	cr->last_client = now;
	unit_assert(!cr_quiet_check(cr, now+599));
	unit_assert(cr_quiet_check(cr, now+600));
	unit_assert(!cr_breaker_allows(cr, now+600, &probe));
	/* a late drop in the pause does not lower the factor */
	cr_unfile(cr, e);
	e->tkey = e->deadline;
	e->node.key = e;
	unit_assert(rbtree_insert(&cr->ready, &e->node));
	e->where = CR_READY;
	unit_assert(cr_ready_head(cr, now+700) == NULL);
	unit_assert(cr->st.late_breaker == 1 && cr->minute_late == 0);
	unit_assert(e->where == CR_NONE && (e->flags & CRF_SEEN_STALE));
	/* a window that opens in the pause: ready, held back */
	cr_promote(cr, now+700);
	unit_assert(h->where == CR_READY && (h->flags & CRF_HELD));
	unit_assert(cr_ready_head(cr, now+700) == h && h->where == CR_READY);
	/* a client query ends it: probe first, then the ramp */
	unit_assert(ask(cr, "other.example.com.", LDNS_RR_TYPE_A, now+900)
		== 1);
	unit_assert(!cr->quiet_on && cr->resume_at == now+900);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.ramp_after);
	clear_pending(cr);
	/* the held entry is spread up to its expiry, not sent at once */
	unit_assert(cr_ready_head(cr, now+905) == NULL);
	unit_assert(h->where == CR_DUE && !(h->flags & CRF_HELD));
	unit_assert(h->tkey > now+905 && h->tkey < now+905+(5000-905)/4*3);
	cr_unfile(cr, h);
	/* an active name whose entry expired in the pause is not fetched
	 * again until a client asks for it */
	unit_assert(!cr_may_refetch(cr, f));
	cr_unfile(cr, f);
	f->flags |= CRF_TIER_ACTIVE;
	f->last_hit = now+899;
	memset(&pk, 0, sizeof(pk));
	cr_classify(cr, f, &pk, now+905, 0);
	unit_assert(f->where == CR_NONE && !(f->flags & CRF_REFILL));
	/* filed for a refetch before the pause: parked by promote */
	f->flags |= CRF_REFILL|CRF_TIER_ACTIVE;
	f->tkey = now+905;
	f->node.key = f;
	unit_assert(rbtree_insert(&cr->due, &f->node));
	f->where = CR_DUE;
	f->gap = 10;
	cr_promote(cr, now+905);
	unit_assert(f->where == CR_NONE && (f->flags & CRF_SEEN_STALE));
	/* and from the ready tree */
	f->flags |= CRF_REFILL;
	f->tkey = now+905;
	unit_assert(rbtree_insert(&cr->ready, &f->node));
	f->where = CR_READY;
	unit_assert(cr_ready_head(cr, now+905) == NULL);
	unit_assert(f->where == CR_NONE);
	/* once asked, it is fetched again */
	(void)ask(cr, "r.example.com.", LDNS_RR_TYPE_A, now+910);
	unit_assert(cr_may_refetch(cr, f) && (f->flags & CRF_PENDING));
	clear_pending(cr);
	cr_unfile(cr, f);
	f->flags |= CRF_TIER_ACTIVE;
	f->tries = CR_MAX_TRIES;
	cr_classify(cr, f, &pk, now+913, 0);
	unit_assert(f->where == CR_DUE && (f->flags & CRF_REFILL));
	/* quiet 0 never pauses, and turning it off ends a pause */
	cr->quiet_on = 1;
	cr->set.quiet = 0;
	unit_assert(!cr_quiet_check(cr, now+100000));
	unit_assert(!cr->quiet_on);
	cache_refresh_delete(cr);
}

/** a simulated name for the smoothness test */
struct sim_name {
	/** TTL of its answers */
	time_t ttl;
	/** client ask period */
	time_t period;
	/** next client ask */
	time_t next_ask;
	/** expiry of the cached answer, 0 if none */
	time_t expiry;
	/** SIM_SHORT, SIM_LONG, SIM_RARE or SIM_ALWAYS */
	int cls;
	/** a client asked for it since the last wake */
	int asked;
	/** last refresh issued for it, 0 if none */
	time_t last_ref;
	/** refreshes issued for it in the checked days */
	int nref;
	/** shortest time between two of its refreshes, checked days */
	time_t min_gap;
	/** next name in its slot of the ask wheel, -1 at the end */
	int wnext;
	/** an ask of it fell into the sleep that is going on */
	int missed;
	/** its re-query after the wake, 0 if none */
	time_t requery;
};

/** classes of simulated names */
enum { SIM_SHORT = 0, SIM_LONG, SIM_RARE, SIM_ALWAYS };

/** the slots of the ask wheel, more than the longest ask period */
#define SIM_WHEEL 65536

/** the index of a simulated name from its first label, sN */
static int
sim_index(struct cr_entry* e)
{
	int i, v = 0;
	for(i=2; i<=(int)e->qname[0]; i++)
		v = v*10 + (e->qname[i] - '0');
	return v;
}

/** the peek of a simulated name */
static void
sim_peek(struct sim_name* s, time_t now, struct cr_peek* pk)
{
	memset(pk, 0, sizeof(*pk));
	if(!s->expiry)
		return;
	pk->found = 1;
	pk->usable = (s->expiry > now);
	pk->ttl = s->expiry;
	pk->prefetch_ttl = s->expiry - s->ttl/10;
	pk->rcode = LDNS_RCODE_NOERROR;
}

/** the simulation state */
struct sim {
	/** the refresher */
	struct cache_refresh* cr;
	/** names */
	struct sim_name* sn;
	/** number of names */
	int nn;
	/** names */
	char (*nm)[40];
	/** the ask wheel */
	int* wheel;
	/** a linear congruential state for the sim's own draws */
	uint32_t rnd;
	/** refreshes per 10 minutes, per day: all, from the spare tree,
	 * of long-TTL names */
	size_t* bk, *bks, *bkl;
	/** awake seconds per day */
	time_t* awake;
	/** start of the first day that is checked */
	time_t ds;
	/** issues of the active tier for an expired name no client asked
	 * for since the wake: the backlog of a sleep (A1) */
	int early;
	/** refreshes issued, all, and from the spare tree */
	size_t issued, spare;
	/** refill refreshes after the reload, and the last of them */
	size_t refill;
	/** time of the last refill refresh */
	time_t refill_last;
	/** an upstream outage: refreshes in [down0, down1) fail */
	time_t down0, down1;
};

/** the sim's own random number below x */
static uint32_t
sim_rand(struct sim* sm, uint32_t x)
{
	sm->rnd = sm->rnd*1103515245U + 12345U;
	return (sm->rnd >> 8) % x;
}

/** put a name in the ask wheel at its next ask */
static void
sim_wheel_put(struct sim* sm, int i)
{
	int slot = (int)(sm->sn[i].next_ask % SIM_WHEEL);
	sm->sn[i].wnext = sm->wheel[slot];
	sm->wheel[slot] = i;
}

/** a refresh goes out, as cr_fire does it with an answer at once */
static void
sim_fire(struct sim* sm, struct cr_entry* e, int probe, int spare,
	time_t now, long long now_ms)
{
	int down = (now >= sm->down0 && now < sm->down1);
	struct cache_refresh* cr = sm->cr;
	struct sim_name* s = &sm->sn[sim_index(e)];
	struct cr_peek pk;
	enum cr_verdict v;
	int slot;
	cr_unfile(cr, e);
	sim_peek(s, now, &pk);
	v = cr_verdict(cr, e, &pk, 0, 0, now);
	if(v == CR_SKIP_FRESH) {
		cr_classify(cr, e, &pk, now, (int)sim_rand(sm, 6));
		return;
	}
	unit_assert(v == CR_FIRE);
	slot = cr_slot_take(cr, e, now);
	unit_assert(slot >= 0);
	if(probe) {
		cr->br.probe_slot = slot;
		cr->br.probe_gen = cr->slots[slot].gen;
	}
	cr_note_issue(cr, e, slot, spare, now, now_ms, NULL);
	if(spare && e->cls == CR_CLS_REFILL) {
		sm->refill++;
		sm->refill_last = now;
	}
	if(!spare && s->expiry <= now && !s->asked)
		sm->early++;
	if(now >= sm->ds) {
		time_t d = (now - sm->ds) / 86400;
		size_t x = (size_t)(d*144 + ((now - sm->ds) % 86400)/600);
		sm->bk[x]++;
		if(spare)
			sm->bks[x]++;
		if(s->cls == SIM_LONG)
			sm->bkl[x]++;
		sm->issued++;
		if(spare)
			sm->spare++;
		if(s->last_ref >= sm->ds && (s->min_gap == 0 ||
			now - s->last_ref < s->min_gap))
			s->min_gap = now - s->last_ref;
		s->nref++;
	}
	s->last_ref = now;
	if(down) {
		/* the upstream is down: SERVFAIL, nothing stored */
		(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		return;
	}
	s->expiry = now + s->ttl;
	(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NOERROR, now);
}

/** a scheduler tick, as cache_refresh_tick does it, without the event
 * loop; the candidate is chosen by cr_pick.
 * @return 1 if there was a candidate (the next tick is a spacing away) */
static int
sim_tick(struct sim* sm, time_t now, long long now_ms)
{
	struct cache_refresh* cr = sm->cr;
	struct cr_entry* e;
	int probe, spare, cand = 0;
	if(cr_clock_check(cr, now, now_ms) == 0 &&
		(now < cr->minute_start || now - cr->minute_start >= 60)) {
		if(cr->minute_allow > 0)
			cr_factor_minute(cr);
		cr->minute_start = now;
		cr->minute_count = 0;
		cr->minute_active = 0;
		cr->minute_late = 0;
		cr->minute_blocked = 0;
		cr->minute_allow = cr_rate_now(cr, now);
	}
	cr_slot_timeouts(cr, now);
	cr_idle_drop(cr, now, cr_idle_bins(cr, now));
	while((e = cr->pend_head) != NULL) {
		struct cr_peek pk;
		cr_pend_remove(cr, e);
		if(e->where == CR_INFLIGHT)
			continue;
		cr_unfile(cr, e);
		sim_peek(&sm->sn[sim_index(e)], now, &pk);
		cr_always_mark(cr, e);
		cr_classify(cr, e, &pk, now, (int)sim_rand(sm, 6));
	}
	(void)cr_quiet_check(cr, now);
	cr_promote(cr, now);
	if(cr->quiet_on || cr->br.state != CR_BR_CLOSED)
		cr->minute_blocked = 1;
	if(cr_breaker_allows(cr, now, &probe)) {
		if(cr_gate_open(cr, now_ms)) {
			e = cr_pick(cr, now, probe, &spare);
			if(e) {
				sim_fire(sm, e, probe, spare, now, now_ms);
				cand = 1;
			}
		} else if(cr_ready_head(cr, now) ||
			rbtree_first(&cr->spare) != RBTREE_NULL)
			cand = 1;
	} else	(void)cr_ready_head(cr, now);
	return cand || cr->pend_head;
}

/** the recovery from a breaker pause spreads the spare backlog over
 * 1.5 times the outage, from its start (kept by failed probes), at most
 * warm/2; a wake's probe does not, it spread at the wake */
static void
outage_spread_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200);
	time_t t0 = 300000, t;
	int i, probe;
	unit_show_feature("cache refresh spread after an outage");
	for(i=0; i<CR_BR_CONSEC; i++)
		cr_breaker_record(cr, 1, 1, 0, 0, t0);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.since == t0);
	/* two failed probes: the outage goes on, its start is kept */
	t = cr->br.until;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	unit_assert(cr->br.from_open);
	cr_breaker_record(cr, 1, 1, 1, 0, t);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.since == t0);
	t = cr->br.until;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	cr_breaker_record(cr, 1, 1, 1, 0, t);
	t = cr->br.until + 600;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	cr_breaker_record(cr, 0, 1, 1, 0, t);
	unit_assert(cr->br.state == CR_BR_RAMP && !cr->br.from_open);
	unit_assert(cr->spread_at == t);
	unit_assert(cr->spread_span == (t-t0) + (t-t0)/2);
	cache_refresh_delete(cr);

	/* a 3 h outage: at most warm/2 */
	cr = mkcr_warm(64, 7200);
	for(i=0; i<CR_BR_CONSEC; i++)
		cr_breaker_record(cr, 1, 1, 0, 0, t0);
	t = t0 + 3*3600;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	cr_breaker_record(cr, 0, 1, 1, 0, t);
	unit_assert(cr->spread_at == t && cr->spread_span == 3600);
	cache_refresh_delete(cr);

	/* a wake during the pause: the outage goes on (its start is
	 * kept); the probe after it spreads from the outage's start,
	 * merged with the wake's span, the later end wins. Here the
	 * wake's span ends later */
	cr = mkcr_warm(64, 7200);
	for(i=0; i<CR_BR_CONSEC; i++)
		cr_breaker_record(cr, 1, 1, 0, 0, t0);
	t = cr->br.until;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	cr_breaker_record(cr, 1, 1, 1, 0, t);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.from_open);
	t = cr->br.until - 1;
	cr->spread_at = t;
	cr->spread_span = 900;
	cr_breaker_half_open(cr, 1, t);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN);
	unit_assert(cr->br.from_open && cr->br.since == t0);
	unit_assert(cr_breaker_allows(cr, t+1, &probe) && probe);
	cr_breaker_record(cr, 0, 1, 1, 0, t+1);
	unit_assert(cr->br.state == CR_BR_RAMP);
	unit_assert(cr->spread_at == t+1 && cr->spread_span == 899);
	cache_refresh_delete(cr);

	/* a 3 h outage with a 15 min sleep that ends a minute before the
	 * recovery: the wake does not restart the outage, the backlog of
	 * the whole outage is spread over warm/2, not over 1.5 times the
	 * minute since the wake merged with the wake's 22 min */
	cr = mkcr_warm(64, 7200);
	for(i=0; i<CR_BR_CONSEC; i++)
		cr_breaker_record(cr, 1, 1, 0, 0, t0);
	t = t0 + 10800 - 60;
	cr->spread_at = t;
	cr->spread_span = 1350;
	cr_breaker_half_open(cr, 1, t);
	unit_assert(cr->br.from_open && cr->br.since == t0);
	/* the probe fails: the outage goes on, its start is kept */
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	cr_breaker_record(cr, 1, 1, 1, 0, t);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.since == t0);
	t = cr->br.until;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	cr_breaker_record(cr, 0, 1, 1, 0, t);
	unit_assert(cr->br.state == CR_BR_RAMP);
	unit_assert(cr->spread_at == t && cr->spread_span == 3600);

	/* a sleep in the spread after the recovery: the wake spreads its
	 * own backlog, merged, so the rest of the outage's spread keeps
	 * its end (it is not cut down to 1.5 times the sleep) */
	t += 600;
	cr->last_tick = t;
	cr->armed_ms = (long long)t*1000;
	unit_assert(cr_clock_check(cr, t+900, (long long)(t+900)*1000) == 1);
	unit_assert(cr->spread_at == t+900);
	unit_assert(cr->spread_span == 3600 - 600 - 900);
	/* a longer sleep: its own span, the later end */
	t += 900;
	cr->last_tick = t;
	cr->armed_ms = (long long)t*1000;
	unit_assert(cr_clock_check(cr, t+1800, (long long)(t+1800)*1000) == 1);
	unit_assert(cr->spread_at == t+1800 && cr->spread_span == 2700);
	cache_refresh_delete(cr);

	/* a wake with the breaker closed starts nothing from before */
	cr = mkcr_warm(64, 7200);
	cr_breaker_half_open(cr, 1, t0);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN);
	unit_assert(!cr->br.from_open && cr->br.since == t0);
	cache_refresh_delete(cr);

	/* a reload (the refresher is kept) in the pause of an outage keeps
	 * the outage: its start, the ramp and the spread over all of it.
	 * The upstream is still down at the reload: the probe fails */
	cr = mkcr_warm(64, 7200);
	for(i=0; i<CR_BR_CONSEC; i++)
		cr_breaker_record(cr, 1, 1, 0, 0, t0);
	unit_assert(cr->br.state == CR_BR_OPEN);
	cache_refresh_timer_started(cr, (long long)(t0+10200)*1000);
	t = t0 + 10200 - 1;
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.from_open);
	unit_assert(cr->br.since == t0 && cr->br.ramp_after && cr->br.k == 0);
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	cr_breaker_record(cr, 1, 1, 1, 0, t);
	unit_assert(cr->br.state == CR_BR_OPEN && cr->br.since == t0);
	t = t0 + 3*3600;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	cr_breaker_record(cr, 0, 1, 1, 0, t);
	unit_assert(cr->br.state == CR_BR_RAMP);
	unit_assert(cr->spread_at == t && cr->spread_span == 3600);
	cache_refresh_delete(cr);

	/* the same with the upstream back at the reload: the probe's
	 * success ramps and spreads, it does not close at the full rate */
	cr = mkcr_warm(64, 7200);
	for(i=0; i<CR_BR_CONSEC; i++)
		cr_breaker_record(cr, 1, 1, 0, 0, t0);
	cache_refresh_timer_started(cr, (long long)(t0+3*3600)*1000);
	t = t0 + 3*3600 - 1;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	cr_breaker_record(cr, 0, 1, 1, 0, t);
	unit_assert(cr->br.state == CR_BR_RAMP);
	unit_assert(cr_rate_now(cr, t) < cr->set.rate);
	unit_assert(cr->spread_at == t && cr->spread_span == 3600);
	cache_refresh_delete(cr);

	/* a reload in the half-open state after the pause: the same */
	cr = mkcr_warm(64, 7200);
	for(i=0; i<CR_BR_CONSEC; i++)
		cr_breaker_record(cr, 1, 1, 0, 0, t0);
	t = cr->br.until;
	unit_assert(cr_breaker_allows(cr, t, &probe) && probe);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.from_open);
	cache_refresh_timer_started(cr, (long long)(t+600)*1000);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && cr->br.from_open);
	unit_assert(cr->br.since == t0 && cr->br.ramp_after);
	cache_refresh_delete(cr);

	/* a reload with the breaker closed (or a start): one probe, its
	 * success closes at the full rate, nothing from before */
	cr = mkcr_warm(64, 7200);
	cache_refresh_timer_started(cr, (long long)t0*1000);
	unit_assert(cr->br.state == CR_BR_HALF_OPEN && !cr->br.from_open);
	unit_assert(cr->br.since == t0-1 && !cr->br.ramp_after);
	unit_assert(cr_breaker_allows(cr, t0, &probe) && probe);
	cr_breaker_record(cr, 0, 1, 1, 0, t0);
	unit_assert(cr->br.state == CR_BR_CLOSED);
	cache_refresh_delete(cr);
}

/** a name of the outage simulation */
struct osim_name {
	/** TTL of its answers */
	time_t ttl;
	/** client ask period */
	time_t period;
	/** next client ask */
	time_t next_ask;
	/** expiry of the cached answer, 0 if none */
	time_t expiry;
	/** its name, sN.example.com. */
	char nm[40];
};

/** state of the outage simulation */
struct osim {
	/** the refresher */
	struct cache_refresh* cr;
	/** the names */
	struct osim_name* sn;
	/** the upstream fails every refresh */
	int down;
	/** the sim's own random state */
	uint32_t rnd;
	/** start of the measured days */
	time_t ds;
	/** refreshes and spare refreshes by 10 minute bucket, 3 days */
	size_t bk[432], bks[432];
};

/** the outage sim's own random number below x */
static uint32_t
osim_rand(struct osim* o, uint32_t x)
{
	o->rnd = o->rnd*1103515245U + 12345U;
	return (o->rnd >> 8) % x;
}

/** a refresh of the outage sim goes out, answered at once */
static void
osim_fire(struct osim* o, struct cr_entry* e, int probe, int spare,
	time_t now, long long now_ms)
{
	struct cache_refresh* cr = o->cr;
	struct osim_name* s = &o->sn[sim_index(e)];
	struct sim_name x;
	struct cr_peek pk;
	enum cr_verdict v;
	int slot;
	cr_unfile(cr, e);
	memset(&x, 0, sizeof(x));
	x.ttl = s->ttl;
	x.expiry = s->expiry;
	sim_peek(&x, now, &pk);
	v = cr_verdict(cr, e, &pk, 0, 0, now);
	if(v == CR_SKIP_FRESH) {
		cr_classify(cr, e, &pk, now, (int)osim_rand(o, 6));
		return;
	}
	unit_assert(v == CR_FIRE);
	slot = cr_slot_take(cr, e, now);
	unit_assert(slot >= 0);
	if(probe) {
		cr->br.probe_slot = slot;
		cr->br.probe_gen = cr->slots[slot].gen;
	}
	cr_note_issue(cr, e, slot, spare, now, now_ms, NULL);
	if(now >= o->ds && (now - o->ds)/600 < 432) {
		o->bk[(now - o->ds)/600]++;
		if(spare)
			o->bks[(now - o->ds)/600]++;
	}
	if(o->down) {
		(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		return;
	}
	s->expiry = now + s->ttl;
	(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NOERROR, now);
}

/** a scheduler tick of the outage sim, as sim_tick */
static int
osim_tick(struct osim* o, time_t now, long long now_ms)
{
	struct cache_refresh* cr = o->cr;
	struct cr_entry* e;
	int probe, spare, cand = 0;
	if(cr_clock_check(cr, now, now_ms) == 0 &&
		(now < cr->minute_start || now - cr->minute_start >= 60)) {
		if(cr->minute_allow > 0)
			cr_factor_minute(cr);
		cr->minute_start = now;
		cr->minute_count = 0;
		cr->minute_active = 0;
		cr->minute_late = 0;
		cr->minute_blocked = 0;
		cr->minute_allow = cr_rate_now(cr, now);
	}
	cr_slot_timeouts(cr, now);
	cr_idle_drop(cr, now, cr_idle_bins(cr, now));
	while((e = cr->pend_head) != NULL) {
		struct cr_peek pk;
		struct sim_name x;
		cr_pend_remove(cr, e);
		if(e->where == CR_INFLIGHT)
			continue;
		cr_unfile(cr, e);
		memset(&x, 0, sizeof(x));
		x.ttl = o->sn[sim_index(e)].ttl;
		x.expiry = o->sn[sim_index(e)].expiry;
		sim_peek(&x, now, &pk);
		cr_always_mark(cr, e);
		cr_classify(cr, e, &pk, now, (int)osim_rand(o, 6));
	}
	(void)cr_quiet_check(cr, now);
	cr_promote(cr, now);
	if(cr->quiet_on || cr->br.state != CR_BR_CLOSED)
		cr->minute_blocked = 1;
	if(cr_breaker_allows(cr, now, &probe)) {
		if(cr_gate_open(cr, now_ms)) {
			e = cr_pick(cr, now, probe, &spare);
			if(e) {
				osim_fire(o, e, probe, spare, now, now_ms);
				cand = 1;
			}
		} else if(cr_ready_head(cr, now) ||
			rbtree_first(&cr->spare) != RBTREE_NULL)
			cand = 1;
	} else	(void)cr_ready_head(cr, now);
	return cand || cr->pend_head;
}

/** an upstream outage of len seconds while the laptop is awake and its
 * clients keep asking: nrare names asked every 3 to 12 h (TTL 5, 10 or
 * 30 min, the spare tier) and 100 names asked every 1 to 5 min (the
 * active tier), defaults otherwise. Day 1 is the baseline; the outage
 * starts on day 2. After the recovery the spare backlog of the outage
 * is spread like a wake's: no 10 minute bucket of day 2 or 3 goes over
 * 1.7 times the mean of all refreshes of day 1, nor over 2.5 times the
 * mean of the spare ones (the backlog of an outage longer than warm/2
 * is spread over warm/2, about twice the spare rate by design). Before
 * the spread the 20 min outage gave up to 2.15x and 3.85x, the 3 h one
 * up to 2.83x and 8.6x. With slen, the laptop sleeps slen seconds,
 * waking sbefore seconds before the recovery (no asks, no ticks; the
 * wake is a forward clock jump): the wake does not restart the
 * outage, the same bounds hold. Before that fix a 15 min sleep ending
 * 1 or 10 min before the end of a 3 h outage gave up to 2.4x and 6x.
 * The bound on all refreshes was 1.6x until refills sorted after the
 * names that can still be saved (cr_ready_cmp): that moves the time the
 * breaker sees the recovery, and the 3 h outage with 2000 rare names
 * gives 1.61x with this generator seed (1.53x before). Over 12 other
 * seeds the largest is 1.54x with the new order and 1.53x with the old:
 * noise of the recovery time, not a change of the spread */
static void
outage_run(int nrare, time_t len, time_t slen, time_t sbefore)
{
	struct config_file* cfg = config_create();
	struct osim o;
	int i, n = nrare + 100;
	time_t now, t0 = 2000000, out0 = t0 + 2*86400, end = t0 + 4*86400;
	long long nt;
	size_t tot = 0, tots = 0, mx = 0, mxs = 0;
	unit_assert(cfg);
	cfg->cache_refresh = 1;
	cfg->cache_refresh_max_names = 8192;
	memset(&o, 0, sizeof(o));
	o.cr = crt_create(cfg);
	unit_assert(o.cr);
	config_delete(cfg);
	o.rnd = 12345;
	o.sn = (struct osim_name*)calloc((size_t)n, sizeof(*o.sn));
	unit_assert(o.sn);
	for(i=0; i<n; i++) {
		struct osim_name* s = &o.sn[i];
		time_t tt[3] = {300, 600, 1800};
		if(i < nrare) {
			s->ttl = tt[osim_rand(&o, 3)];
			s->period = 10800 + osim_rand(&o, 32401);
		} else {
			s->ttl = 300;
			s->period = 60 + osim_rand(&o, 240);
		}
		snprintf(s->nm, sizeof(s->nm), "s%d.example.com.", i);
		s->next_ask = t0 + osim_rand(&o, (uint32_t)s->period);
	}
	o.ds = t0 + 86400;
	cache_refresh_timer_started(o.cr, (long long)t0*1000);
	nt = (long long)t0*1000;
	for(now=t0; now<end; now++) {
		o.down = (now >= out0 && now < out0 + len);
		if(slen > 0 && now >= out0 + len - sbefore - slen &&
			now < out0 + len - sbefore) {
			/* asleep: no client asks, no ticks */
			for(i=0; i<n; i++)
				if(o.sn[i].next_ask == now)
					o.sn[i].next_ask += o.sn[i].period;
			continue;
		}
		for(i=0; i<n; i++) {
			struct osim_name* s = &o.sn[i];
			if(s->next_ask != now)
				continue;
			(void)ask(o.cr, s->nm, LDNS_RR_TYPE_A, now);
			if(s->expiry <= now && !o.down)
				s->expiry = now + s->ttl;
			s->next_ask += s->period;
		}
		while(nt < (long long)(now+1)*1000) {
			long long sp = 60000/(long long)cr_rate_now(o.cr, now);
			long long ms = nt < (long long)now*1000 ?
				(long long)now*1000 : nt;
			if(osim_tick(&o, now, ms))
				nt = ms + sp + (long long)osim_rand(&o,
					(uint32_t)(sp/2+1));
			else	nt = ms + 1000;
			o.cr->armed_ms = nt;
			o.cr->armed_s = (time_t)(nt/1000);
		}
	}
	/* the breaker opened and recovered */
	unit_assert(o.cr->st.backoff >= 1);
	unit_assert(o.cr->br.state == CR_BR_CLOSED);
	for(i=0; i<144; i++) {
		tot += o.bk[i];
		tots += o.bks[i];
	}
	for(i=144; i<432; i++) {
		if(o.bk[i] > mx)
			mx = o.bk[i];
		if(o.bks[i] > mxs)
			mxs = o.bks[i];
	}
	if(verbosity >= 1 || getenv("UNBOUND_CR_SMOOTH_SEEDS"))
		printf("\toutage %d s, %d rare names, sleep %d s ending %d s "
			"before the recovery: max all %d%% spare %d%% "
			"of the day-1 mean\n", (int)len, nrare, (int)slen,
			(int)sbefore,
			(int)(mx*144*100/(tot?tot:1)),
			(int)(mxs*144*100/(tots?tots:1)));
	unit_assert(tot > 0 && tots > 0);
	unit_assert(mx*144*10 <= tot*17);
	unit_assert(mxs*144*10 <= tots*25);
	free(o.sn);
	cache_refresh_delete(o.cr);
}

/** the spare backlog of an upstream outage is spread after it */
static void
outage_smooth_test(void)
{
	unit_show_feature("cache refresh smooth after an upstream outage");
	outage_run(1000, 1200, 0, 0);
	outage_run(2000, 1200, 0, 0);
	outage_run(400, 1200, 0, 0);
	outage_run(1000, 10800, 0, 0);
	outage_run(2000, 10800, 0, 0);
	outage_run(400, 10800, 0, 0);
	/* the laptop slept through part of the outage */
	outage_run(1000, 10800, 900, 60);
	outage_run(1000, 10800, 900, 600);
	outage_run(2000, 10800, 900, 60);
	outage_run(400, 10800, 900, 60);
	outage_run(1000, 1200, 600, 60);
}

/** the largest ratios to the mean seen by smooth_laptop_run, in
 * hundredths, by run (reload + 2 x burst): all, spare, long TTL at
 * wakes and away from them */
static int smooth_max[4][4];

/** an upstream outage for smooth_laptop_run, seconds from its start
 * (0, 0 for none), and the largest ratio of all refreshes to the awake
 * mean it saw, in hundredths */
static time_t smooth_down0, smooth_down1;
static int smooth_down_max;
/** the breaker openings in the last smooth_laptop_run */
static int smooth_down_opens;

/** A1 and the laptop: days of clients with 39 sleeps a day of 10 to 17
 * minutes; each sleep is a forward clock jump at the wake (no tick
 * runs, no client asks). Rate 120, warm 7200. After a day to warm up,
 * no 10-minute bucket of refreshes gets more than twice the mean of the
 * awake time, on any day: the clusters of a wake (names whose window
 * opened in the sleep, the spare backlog) do not echo and grow in the
 * next refresh cycles. Rarely asked names are refreshed about every
 * warm interval and never twice in a short time; an active name that
 * expired in a sleep is not fetched before a client asks for it.
 * With burst, every name whose ask fell into a sleep asks once more in
 * the first 30 s after the wake (apps re-query after a wake), which
 * puts the names fetched then on the same deadlines. The bounds per
 * class (in tenths of the mean, at wakes and away from them) are the
 * largest ratio over 128 seeds (UNBOUND_CR_SMOOTH_SEEDS=128, the same on
 * the plain, mini-event and ASan builds) plus about 10%, so that a new
 * random sequence does not fail them without a regression; the bound
 * on all refreshes is 2x in every run, the requirement. The run is
 * deterministic for a seed (the refresher's jitter state is fixed, and
 * its trees order equal keys by name): seed 4242 is held to the bounds,
 * other seeds (UNBOUND_CR_SMOOTH_SEEDS) only report. */
static void
smooth_laptop_run(int reload, int burst, uint32_t seed, int strict)
{
	struct config_file* cfg = config_create();
	enum { NSH = 120, NLO = 300, NRA = 400, NAL = 30,
		NN = NSH+NLO+NRA+NAL, DAYS = 3, NSL = 39 };
	time_t ttl_s[] = {120, 300, 600, 900, 1800};
	time_t ttl_l[] = {3600, 7200, 10800, 14400};
	time_t ttl_r[] = {300, 600, 1800};
	time_t sleeps[DAYS*NSL][2];
	time_t t0 = 2000000, now, warm = 7200;
	long long next_tick;
	struct sim sm;
	int i, d, b, k, wasleep = 0, ns = 0, nrare = 0, nal = 0;
	size_t rare_refs = 0, al_refs = 0;
	time_t rare_min = 0, burst_end = 0;
	/* bounds in tenths of the mean: [run][class] at wakes and away;
	 * class all, spare, long TTL */
	static const int lim_wake[4][3] = {
		{20, 21, 27}, {20, 22, 36}, {20, 22, 37}, {20, 25, 43} };
	static const int lim_away[4][3] = {
		{20, 21, 26}, {20, 22, 35}, {20, 21, 30}, {20, 23, 43} };
	int run = reload + 2*burst;
	unit_assert(cfg);
	printf("\t%s%s\n", reload ? "with a reload at the start of day 1" :
		"sleeps only", burst ? ", apps re-query after each wake" :
		"");
	memset(&sm, 0, sizeof(sm));
	cfg->cache_refresh = 1;
	cfg->cache_refresh_max_names = 2048;
	cfg->cache_refresh_warm_interval = (int)warm;
	unit_assert(cfg_strlist_insert(&cfg->cache_refresh_always,
		strdup("al.example.com.")));
	sm.cr = crt_create(cfg);
	unit_assert(sm.cr);
	config_delete(cfg);
	sm.nn = NN;
	sm.sn = (struct sim_name*)calloc(NN, sizeof(*sm.sn));
	sm.nm = calloc(NN, sizeof(*sm.nm));
	sm.wheel = (int*)malloc(SIM_WHEEL*sizeof(int));
	sm.bk = (size_t*)calloc(DAYS*144, sizeof(size_t));
	sm.bks = (size_t*)calloc(DAYS*144, sizeof(size_t));
	sm.bkl = (size_t*)calloc(DAYS*144, sizeof(size_t));
	sm.awake = (time_t*)calloc(DAYS, sizeof(time_t));
	unit_assert(sm.sn && sm.nm && sm.wheel && sm.bk && sm.bks && sm.bkl &&
		sm.awake);
	for(i=0; i<SIM_WHEEL; i++)
		sm.wheel[i] = -1;
	sm.rnd = seed;
	sm.ds = t0 + 86400;
	if(smooth_down1 > smooth_down0) {
		sm.down0 = t0 + smooth_down0;
		sm.down1 = t0 + smooth_down1;
	}
	/* sleeps: 39 a day, 10 to 17 minutes, about 37 minutes apart */
	for(d=0; d<DAYS; d++)
		for(k=0; k<NSL; k++) {
			sleeps[ns][0] = t0 + d*86400 + k*2215 +
				sim_rand(&sm, 600);
			sleeps[ns][1] = sleeps[ns][0] + 600 +
				sim_rand(&sm, 421);
			ns++;
		}
	for(i=0; i<NN; i++) {
		struct sim_name* s = &sm.sn[i];
		if(i < NSH) {
			s->cls = SIM_SHORT;
			s->ttl = ttl_s[sim_rand(&sm, 5)];
			s->period = s->ttl * (time_t)(1 + sim_rand(&sm, 4)) / 2;
		} else if(i < NSH+NLO) {
			s->cls = SIM_LONG;
			s->ttl = ttl_l[sim_rand(&sm, 4)];
			s->period = s->ttl / (time_t)(1 << sim_rand(&sm, 3));
		} else if(i < NSH+NLO+NRA) {
			s->cls = SIM_RARE;
			s->ttl = ttl_r[sim_rand(&sm, 3)];
			s->period = 10800 + (time_t)sim_rand(&sm, 32401);
		} else {
			s->cls = SIM_ALWAYS;
			s->ttl = 300;
			s->period = 50000 + (time_t)sim_rand(&sm, 10000);
		}
		snprintf(sm.nm[i], sizeof(sm.nm[i]), "s%d.%sexample.com.", i,
			s->cls == SIM_ALWAYS ? "al." : "");
		s->next_ask = t0 + (time_t)sim_rand(&sm,
			(uint32_t)s->period);
		s->asked = 1;
		sim_wheel_put(&sm, i);
	}
	cache_refresh_timer_started(sm.cr, (long long)t0*1000);
	next_tick = (long long)t0*1000;
	for(now = t0; now < t0 + DAYS*86400; now++) {
		int asleep = 0, w = (int)(now % SIM_WHEEL);
		int head = sm.wheel[w];
		for(k=0; k<ns; k++)
			if(now >= sleeps[k][0] && now < sleeps[k][1])
				asleep = 1;
		if(asleep)
			wasleep = 1;
		else if(wasleep) {
			wasleep = 0;
			for(i=0; i<NN; i++) {
				sm.sn[i].asked = 0;
				if(burst && sm.sn[i].missed)
					sm.sn[i].requery = now +
						(time_t)sim_rand(&sm, 30);
				sm.sn[i].missed = 0;
			}
			burst_end = now + 30;
		}
		if(now < burst_end) {
			/* the apps' re-queries after the wake */
			for(i=0; i<NN; i++) {
				struct sim_name* s = &sm.sn[i];
				if(s->requery != now)
					continue;
				s->requery = 0;
				(void)ask(sm.cr, sm.nm[i], LDNS_RR_TYPE_A, now);
				s->asked = 1;
				if(s->expiry <= now)
					s->expiry = now + s->ttl;
			}
		}
		if(!asleep)
			sm.awake[(now - t0)/86400]++;
		if(now == sm.ds && reload) {
			/* a reload that clears the cache: the refill fetches
			 * the top names at once (paced), the rest get warm
			 * slots spread over one warm interval. Without the
			 * warm-slot jitter the refill block would come due
			 * again as one block two hours later */
			for(i=0; i<NN; i++)
				sm.sn[i].expiry = 0;
			cache_refresh_timer_started(sm.cr, -1);
			cache_refresh_reload(sm.cr, 1, now);
			cache_refresh_timer_started(sm.cr,
				(long long)(now+1)*1000);
			next_tick = (long long)(now+1)*1000;
		}
		/* the clients of this second; asleep they skip their ask
		 * and keep their phase */
		sm.wheel[w] = -1;
		while(head != -1) {
			struct sim_name* s = &sm.sn[head];
			int nx = s->wnext;
			unit_assert(s->next_ask == now);
			if(!asleep) {
				(void)ask(sm.cr, sm.nm[head], LDNS_RR_TYPE_A,
					now);
				s->asked = 1;
				if(s->expiry <= now)
					s->expiry = now + s->ttl; /* a miss */
			} else	s->missed = 1;
			s->next_ask += s->period;
			sim_wheel_put(&sm, head);
			head = nx;
		}
		if(asleep) {
			/* no tick runs: the next one is late, a jump */
			if(next_tick < (long long)(now+1)*1000)
				next_tick = (long long)(now+1)*1000;
			continue;
		}
		while(next_tick < (long long)(now+1)*1000) {
			long long sp = 60000 / (long long)cr_rate_now(sm.cr,
				now);
			long long ms = next_tick < (long long)now*1000 ?
				(long long)now*1000 : next_tick;
			if(sim_tick(&sm, now, ms))
				next_tick = ms + sp + (long long)sim_rand(&sm,
					(uint32_t)(sp/2 + 1));
			else	next_tick = ms + 1000;
			sm.cr->armed_ms = next_tick;
			sm.cr->armed_s = (time_t)(next_tick/1000);
		}
	}
	unit_assert(sm.early == 0);
	for(d=1; d<DAYS; d++) {
		/* all refreshes, the spare tier, the long-TTL names. A wake
		 * bucket holds a wake or follows one: the backlog of the
		 * sleep goes out there. An echo is a cluster in the other
		 * buckets, a wake's cluster coming due together again in a
		 * later cycle */
		size_t* arr[3];
		const char* what[3] = {"all", "spare", "long TTL"};
		int wk[144];
		memset(wk, 0, sizeof(wk));
		if(d == 1 && reload) {
			/* the refill after the reload: paced at the rate,
			 * fetched at once. These buckets are held to the
			 * wake bound plus the refill refreshes (all class,
			 * below); the spare and long-TTL classes there are
			 * the refill itself, reported only */
			wk[0] = 2;
			wk[1] = 2;
		}
		for(k=0; k<ns; k++) {
			time_t w = sleeps[k][1] - sm.ds - (time_t)(d-1)*86400;
			if(w >= 0 && w < 86400) {
				wk[w/600] = 1;
				if(w/600 + 1 < 144)
					wk[w/600 + 1] = 1;
			}
		}
		arr[0] = sm.bk;
		arr[1] = sm.bks;
		arr[2] = sm.bkl;
		for(k=0; k<3; k++) {
			size_t tot = 0, mx = 0, mxe = 0, mxr = 0, mean;
			int bad;
			for(b=0; b<144; b++) {
				size_t v = arr[k][(d-1)*144 + b];
				tot += v;
				if(wk[b] == 2) {
					if(v > mxr)
						mxr = v;
					continue;
				}
				if(v > mx)
					mx = v;
				if(!wk[b] && v > mxe)
					mxe = v;
			}
			mean = tot * 600 / (size_t)sm.awake[d];
			printf("\tday %d %s: %u refreshes, awake %d s, mean "
				"%u per 10 min of awake time, largest 10 min "
				"%u, away from wakes %u\n", d, what[k],
				(unsigned)tot, (int)sm.awake[d],
				(unsigned)mean, (unsigned)mx, (unsigned)mxe);
			unit_assert(mean > 0);
			if(k == 0 && (int)(mx*100/mean) > smooth_down_max)
				smooth_down_max = (int)(mx*100/mean);
			if((int)(mx*100/mean) > smooth_max[run][k == 2 ? 2 : k])
				smooth_max[run][k == 2 ? 2 : k] =
					(int)(mx*100/mean);
			if(k == 2 && (int)(mxe*100/mean) > smooth_max[run][3])
				smooth_max[run][3] = (int)(mxe*100/mean);
			/* no echo: the clusters away from wakes; and the
			 * backlog of a wake. The long-TTL backlog of a wake is
			 * bounded by the expiry of its names (they are
			 * refreshed before it, spread over the time that is
			 * left). After a reload the long-TTL names of the
			 * refill block come due together again each TTL; the
			 * window jitter spreads them over the cycles */
			bad = (mxe*10 > (size_t)lim_away[run][k]*mean ||
				mx*10 > (size_t)lim_wake[run][k]*mean);
			if(k == 0 && mxr) {
				/* the 10 minutes after the reload: the
				 * background within the wake bound, plus the
				 * refill (at most cache-refresh-refill) */
				printf("	day %d all, after the reload: largest 10 "
					"min %u (%u refill)\n", d, (unsigned)mxr,
					(unsigned)sm.refill);
				if(mxr*10 > (size_t)lim_wake[run][k]*mean +
					10*sm.refill)
					bad = 1;
			}
			if(bad) {
				for(b=0; b<144; b++)
					printf("%s%u ", wk[b]?"w":"",
						(unsigned)arr[k][(d-1)*144 + b]);
				printf("\n");
			}
			if(strict)
				unit_assert(!bad);
			else if(bad)
				printf("\tseed %u: over the bound\n",
					(unsigned)seed);
		}
	}
	/* rarely asked names: about every warm interval, never in bursts */
	for(i=0; i<NN; i++) {
		struct sim_name* s = &sm.sn[i];
		if(s->cls == SIM_RARE) {
			nrare++;
			rare_refs += (size_t)s->nref;
			if(s->min_gap && (rare_min == 0 || s->min_gap <
				rare_min))
				rare_min = s->min_gap;
		} else if(s->cls == SIM_ALWAYS) {
			nal++;
			al_refs += (size_t)s->nref;
		}
	}
	printf("\trare: %u refreshes for %d names in %d days, shortest "
			"gap %d s; always: %u for %d; spare issues %u of %u\n",
			(unsigned)rare_refs, nrare, DAYS-1, (int)rare_min,
			(unsigned)al_refs, nal, (unsigned)sm.spare,
			(unsigned)sm.issued);
	/* nominal 2 days / 2 h = 24 a name; sleeps delay slots, never
	 * drop them */
	if(reload) {
		printf("\trefill: %u refreshes after the reload, the last %d "
			"s after it\n", (unsigned)sm.refill,
			(int)(sm.refill_last - sm.ds));
		unit_assert(sm.refill >= 300 && sm.refill <= 400);
		/* at the paced rate: 400 in under 7 minutes, after the
		 * probe */
		unit_assert(sm.refill_last - sm.ds < 420);
	} else	unit_assert(sm.refill == 0);
	unit_assert(rare_refs >= (size_t)nrare * 18);
	unit_assert(al_refs >= (size_t)nal * 18);
	/* never in bursts: 0.75 x warm apart, after a refill 0.5 x warm
	 * (its next slot is drawn twice as wide) */
	unit_assert(rare_min >= (reload ? warm/2 : warm*3/4) - 60);
	free(sm.sn);
	free(sm.nm);
	free(sm.wheel);
	free(sm.bk);
	free(sm.bks);
	free(sm.bkl);
	free(sm.awake);
	smooth_down_opens = (int)sm.cr->st.backoff;
	cache_refresh_delete(sm.cr);
}

/** A1 smoothness on the laptop's sleep pattern, and after a reload */
static void
smooth_test(void)
{
	const char* ns = getenv("UNBOUND_CR_SMOOTH_SEEDS");
	int i, n = ns ? atoi(ns) : 0;
	unit_show_feature("cache refresh smooth on a laptop");
	smooth_laptop_run(0, 0, 4242, 1);
	smooth_laptop_run(1, 0, 4242, 1);
	smooth_laptop_run(0, 1, 4242, 1);
	smooth_laptop_run(1, 1, 4242, 1);
	/* the spread over other seeds, reported, not held to the bounds */
	for(i=1; i<=n; i++) {
		smooth_laptop_run(0, 0, 4242 + 7919*(uint32_t)i, 0);
		smooth_laptop_run(1, 0, 4242 + 7919*(uint32_t)i, 0);
		smooth_laptop_run(0, 1, 4242 + 7919*(uint32_t)i, 0);
		smooth_laptop_run(1, 1, 4242 + 7919*(uint32_t)i, 0);
	}
	printf("\tSMOOTHMAX (all spare long-at-wakes long-away, %% of the "
		"mean) sleeps %d %d %d %d reload %d %d %d %d burst %d %d %d %d "
		"burst+reload %d %d %d %d\n", smooth_max[0][0],
		smooth_max[0][1], smooth_max[0][2], smooth_max[0][3],
		smooth_max[1][0], smooth_max[1][1], smooth_max[1][2],
		smooth_max[1][3], smooth_max[2][0], smooth_max[2][1],
		smooth_max[2][2], smooth_max[2][3], smooth_max[3][0],
		smooth_max[3][1], smooth_max[3][2], smooth_max[3][3]);
	/* the laptop's sleeps with a 3 h upstream outage on day 2 (the
	 * breaker pauses, wakes come during it, the backlog is spread
	 * after it): all refreshes stay within 2x the awake mean in every
	 * 10 minutes (the requirement). Seed 4242 gives 152 and 141 %; it
	 * is held to 170 and 160 % (about 10% over), since without the
	 * outage spread (or with a wake that restarts the outage) it is
	 * still 199 and 176 %, just under 2x. Not held to the class bounds
	 * of the runs above */
	printf("\twith a 3 h upstream outage on day 2\n");
	smooth_down0 = 2*86400 + 36000;
	smooth_down1 = smooth_down0 + 10800;
	smooth_down_max = 0;
	smooth_laptop_run(0, 0, 4242, 0);
	printf("\toutage: largest 10 min of all refreshes %d %% of the "
		"awake mean, %d breaker openings\n", smooth_down_max,
		smooth_down_opens);
	unit_assert(smooth_down_max <= 200 && smooth_down_opens > 0);
	unit_assert(smooth_down_max <= 170);
	smooth_down_max = 0;
	smooth_laptop_run(0, 1, 4242, 0);
	printf("\toutage, apps re-query: largest 10 min of all refreshes "
		"%d %% of the awake mean, %d breaker openings\n",
		smooth_down_max, smooth_down_opens);
	unit_assert(smooth_down_max <= 200 && smooth_down_opens > 0);
	unit_assert(smooth_down_max <= 160);
	smooth_down0 = smooth_down1 = 0;
}

/** file an entry, in no tree, with tkey set, as the scheduler does */
static void
cr_file_test(struct cache_refresh* cr, struct cr_entry* e, int where)
{
	rbtree_type* t = (where == CR_READY) ? &cr->ready :
		((where == CR_SPARE) ? &cr->spare : &cr->due);
	unit_assert(e->where == CR_NONE);
	e->node.key = e;
	unit_assert(rbtree_insert(t, &e->node));
	e->where = (uint8_t)where;
}

/** put an entry, in no tree, in the spare tree as its turn has come */
static void
cr_spare_enter_test(struct cache_refresh* cr, struct cr_entry* e,
	time_t now)
{
	e->cls = (e->flags & CRF_ALWAYS) ? CR_CLS_ALWAYS : CR_CLS_OTHER;
	e->rank = cr_decay(e->score, now > e->score_time ? now -
		e->score_time : 0, cr->set.half_life);
	e->spare_since = now;
	cr_file_test(cr, e, CR_SPARE);
}

/** park an entry that is in no tree */
static void
cr_park_test(struct cr_entry* e)
{
	e->where = CR_NONE;
	e->flags &= ~(CRF_TIER_ACTIVE|CRF_REFILL|CRF_RECHECK|CRF_REFILL_EV);
}

/** A1(b): after a promotion at t no entry waits in the due tree with a
 * key at or before t (fewer than CR_PROMOTE_PER_TICK were due): nothing
 * is promoted again tick after tick */
static void
due_settled(struct cache_refresh* cr, time_t t)
{
	rbnode_type* n = rbtree_first(&cr->due);
	if(n != RBTREE_NULL)
		unit_assert(((struct cr_entry*)n->key)->tkey > t);
}

/** a burst of new names: the rechecks filed 2 s ahead of a window
 * opening do not hold it back past its deadline. They have their own
 * budget (CR_RECHECK_PER_TICK), not the CR_PROMOTE_PER_TICK of the
 * window openings: 1000 (a tick's worth at a few hundred new names a
 * second) go in one tick, 5000 in five */
static void
recheck_flood_test(void)
{
	struct cache_refresh* cr;
	struct cr_entry* w, *e;
	time_t now = 600000;
	char nm[64];
	int i, k, n, nr;
	static const int sizes[2] = {1000, 5000};
	unit_show_feature("cache refresh recheck flood");
	for(k=0; k<2; k++) {
		cr = mkcr(8192);
		/* an active name, its window opens at now-5 (deadline
		 * now+25) */
		w = mkactive(cr, "w.example.com.", now-100, now+25);
		unit_assert(w->where == CR_DUE && w->tkey <= now);
		nr = sizes[k];
		for(i=0; i<nr; i++) {
			snprintf(nm, sizeof(nm), "r%d.example.com.", i);
			(void)ask(cr, nm, LDNS_RR_TYPE_A, now-3);
			e = find(cr, nm, LDNS_RR_TYPE_A);
			unit_assert(e);
			cr_pend_remove(cr, e);
			if(e->where != CR_NONE)
				cr_unfile(cr, e);
			e->tkey = now-10; /* sorts before w */
			e->flags |= CRF_RECHECK;
			cr_file_test(cr, e, CR_DUE);
		}
		/* ticks (0.5 s apart while the pending list is not empty,
		 * so within the 25 s to the deadline), each moves its
		 * budget of rechecks to the pending list */
		for(i=0; w->where != CR_READY; i++) {
			unit_assert(i < (nr + CR_RECHECK_PER_TICK - 1) /
				CR_RECHECK_PER_TICK);
			cr_promote(cr, now);
			n = 0;
			for(e=cr->pend_head; e; e=e->pend_next)
				n++;
			/* at least the recheck budget a tick (or all that
			 * are left), at most it plus the promote budget */
			unit_assert(n <= CR_RECHECK_PER_TICK +
				CR_PROMOTE_PER_TICK);
			unit_assert(n >= CR_RECHECK_PER_TICK - 1 ||
				w->where == CR_READY);
			clear_pending(cr);
		}
		unit_assert(i >= 1);
		cache_refresh_delete(cr);
	}
}

/** an entry asked twice, far apart (not active), with a fresh peek */
static struct cr_entry*
mkspare(struct cache_refresh* cr, const char* name, time_t now,
	int asks, time_t ttl)
{
	struct cr_entry* e;
	struct cr_peek pk;
	int i;
	time_t hi = cr->stamp_hi;
	cr->stamp_hi = 0;
	for(i=asks-1; i>=0; i--)
		(void)ask(cr, name, LDNS_RR_TYPE_A, now - 5000*(time_t)i);
	if(hi > cr->stamp_hi)
		cr->stamp_hi = hi;
	e = find(cr, name, LDNS_RR_TYPE_A);
	unit_assert(e);
	cr_pend_remove(cr, e);
	cr_unfile(cr, e);
	mkpeek(&pk, now + ttl, now + ttl - ttl/10);
	cr_classify(cr, e, &pk, now, 0);
	return e;
}

/** the warm slots are spread, not only bounded: names that come due
 * together (a burst of new names, a block after a refresh) do not stay
 * a block every warm interval. The first slot is warm x U[0.5,1.0],
 * the next one after a success warm x U[0.75,1.25] */
static void
warm_jitter_test(void)
{
	struct cache_refresh* cr = mkcr_warm(256, 600);
	struct cr_entry* e, *es[200];
	time_t now = 210000, t, lo = 0, hi = 0, d;
	char nm[64];
	int i, slot, spare;
	unit_show_feature("cache refresh warm slot jitter");
	cr->set.idle = 259200;
	for(i=0; i<200; i++) {
		snprintf(nm, sizeof(nm), "j%d.example.com.", i);
		es[i] = mkspare(cr, nm, now, 2, 300);
		d = es[i]->next_spare - now;
		unit_assert(d >= 300 && d <= 600);
		if(i == 0 || d < lo)
			lo = d;
		if(i == 0 || d > hi)
			hi = d;
	}
	/* 200 draws over [300, 600]: both ends are reached */
	unit_assert(lo <= 330 && hi >= 570);
	for(i=0; i<200; i++)
		if(es[i]->where != CR_NONE)
			cr_unfile(cr, es[i]);
	/* the next slot after a success, for one name 200 times */
	e = es[0];
	t = now + 1000;
	for(i=0; i<200; i++) {
		e->cls = CR_CLS_OTHER;
		e->spare_since = t;
		cr_file_test(cr, e, CR_SPARE);
		unit_assert(cr_pick(cr, t, 0, &spare) == e && spare == 1);
		cr_unfile(cr, e);
		slot = cr_slot_take(cr, e, t);
		unit_assert(slot >= 0);
		(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_NOERROR, t);
		clear_pending(cr);
		d = e->next_spare - t;
		unit_assert(d >= 450 && d <= 750);
		if(i == 0 || d < lo)
			lo = d;
		if(i == 0 || d > hi)
			hi = d;
		t += 1000;
	}
	unit_assert(lo <= 480 && hi >= 720);
	cache_refresh_delete(cr);
}

/** the spare tier: warm slots, due-only spare tree, A1(b) */
static void
spare_test(void)
{
	struct cache_refresh* cr = mkcr_warm(256, 600);
	struct cr_entry* e, *u, *l, *x;
	struct cr_peek pk;
	time_t now = 200000, t;
	int slot, spare, i;
	unit_show_feature("cache refresh spare tier");
	unit_assert(fptr_whitelist_rbtree_cmp(&cr_spare_cmp));
	cr->set.idle = 259200;
	/* not active (asked 5000 s apart, TTL 300): its first warm slot
	 * at warm x U[0.5,1.0], not before its window */
	e = mkspare(cr, "s.example.com.", now, 2, 300);
	unit_assert(!(e->flags & CRF_TIER_ACTIVE));
	unit_assert(e->where == CR_DUE);
	unit_assert(e->next_spare >= now+300 && e->next_spare <= now+600);
	unit_assert(e->tkey == e->next_spare);
	t = e->tkey;
	cr_promote(cr, t-1);
	unit_assert(e->where == CR_DUE);
	cr_promote(cr, t);
	unit_assert(e->where == CR_SPARE && e->cls == CR_CLS_OTHER);
	unit_assert(e->spare_since == t);
	unit_assert(e->rank == cr_decay(e->score, t - e->score_time,
		cr->set.half_life));
	due_settled(cr, t);
	/* the spare tier gets the slot when nothing active is ready */
	unit_assert(cr_pick(cr, t, 0, &spare) == e && spare == 1);
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, t);
	cr_note_issue(cr, e, -1, 1, t, (long long)t*1000, NULL);
	unit_assert(cr->minute_count == 1 && cr->minute_active == 0);
	(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NOERROR, t);
	/* the next slot after a success: warm x U[0.75,1.25] */
	unit_assert(e->next_spare >= t+450 && e->next_spare <= t+750);
	clear_pending(cr);
	mkpeek(&pk, t+300, t+270);
	cr_classify(cr, e, &pk, t, 0);
	unit_assert(e->where == CR_DUE && e->tkey == e->next_spare);
	cr_unfile(cr, e);

	/* A1(b): below min-hits (asked once) it is parked, never filed
	 * for a warm slot, fresh or expired */
	u = mkspare(cr, "u.example.com.", now, 1, 300);
	unit_assert(u->where == CR_NONE && u->next_spare == 0);
	memset(&pk, 0, sizeof(pk));
	pk.found = 1;
	pk.ttl = now - 10;
	pk.rcode = LDNS_RCODE_NOERROR;
	u->last_hit = now - 100;
	cr_classify(cr, u, &pk, now, 0);
	unit_assert(u->where == CR_NONE);
	/* a parked name that qualifies while its answer is fresh is
	 * looked at again (its second ask) */
	clear_pending(cr);
	u->deadline = now + 300;
	u->last_hit = now - 5000;
	u->ttl_full = 300;
	unit_assert(ask(cr, "u.example.com.", LDNS_RR_TYPE_A, now+1) == 1);
	unit_assert(u->flags & CRF_PENDING);
	clear_pending(cr);
	mkpeek(&pk, now+300, now+270);
	cr_classify(cr, u, &pk, now+1, 0);
	unit_assert(u->where == CR_DUE && u->next_spare > now);
	cr_unfile(cr, u);
	/* a cached answer fresh for a day: its warm slot has passed,
	 * but it waits for its window, not promoted tick after tick */
	l = mkspare(cr, "l.example.com.", now, 2, 86400);
	unit_assert(l->where == CR_DUE);
	unit_assert(l->tkey == cr_window_open(cr, 86400, now+86400));
	unit_assert(l->tkey > l->next_spare);
	cr_promote(cr, now + 1000);
	unit_assert(l->where == CR_DUE);
	due_settled(cr, now + 1000);
	/* skip-fresh at fire time files it for its window, not now */
	cr_unfile(cr, l);
	mkpeek(&pk, now+86400, now+86400-8640);
	unit_assert(cr_verdict(cr, l, &pk, 0, 0, now+1000) == CR_SKIP_FRESH);
	cr_classify(cr, l, &pk, now+1000, 0);
	unit_assert(l->where == CR_DUE && l->tkey > now+1000);
	cr_unfile(cr, l);
	/* head of line: a high score that is not due stays in due; due
	 * names go out one at a time in rank order */
	x = mkspare(cr, "x.example.com.", now, 9, 300);
	unit_assert(x->where == CR_DUE && x->tkey > now+290);
	for(i=0; i<5; i++) {
		char nm[64];
		struct cr_entry* d;
		snprintf(nm, sizeof(nm), "d%d.example.com.", i);
		d = mkspare(cr, nm, now, 2 + i, 300);
		cr_unfile(cr, d);
		d->tkey = now+10;
		d->next_spare = now+10;
		d->deadline = 0;
		cr_file_test(cr, d, CR_DUE);
	}
	cr_promote(cr, now+10);
	due_settled(cr, now+10);
	unit_assert(cr->spare.count == 5 && x->where == CR_DUE);
	{
		struct cr_entry* p = NULL;
		for(i=0; i<5; i++) {
			struct cr_entry* d = cr_pick(cr, now+10, 0, &spare);
			unit_assert(d && d != x && spare);
			if(p)
				unit_assert(d->rank <= p->rank);
			p = d;
			cr_unfile(cr, d);
			cr_park_test(d);
		}
		unit_assert(cr_pick(cr, now+10, 0, &spare) == NULL);
	}
	/* the hot path never changes a spare key: the tree stays in order */
	unit_assert(tree_check(&cr->spare) == 0);
	e = mkspare(cr, "k.example.com.", now, 3, 300);
	cr_unfile(cr, e);
	cr_spare_enter_test(cr, e, now);
	for(i=0; i<20; i++)
		(void)ask(cr, "k.example.com.", LDNS_RR_TYPE_A, now+20+i);
	unit_assert(tree_check(&cr->spare) == 1 || !(e->where == CR_SPARE));
	clear_pending(cr);
	/* A1, the idle limit, also in the spare tier: a name in the spare
	 * tree and one waiting in due for its warm slot are dropped
	 * idle seconds after their last client ask, whatever their
	 * refreshes; our own refreshes do not count as asks */
	cr->set.idle = 600;
	{
		struct cr_entry* w = mkspare(cr, "w.example.com.", now, 2,
			300);
		time_t lh;
		unit_assert(w->where == CR_DUE);
		unit_assert(e->where == CR_SPARE);
		lh = e->last_hit;
		cr_unfile(cr, e);
		slot = cr_slot_take(cr, e, lh+1);
		(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_NOERROR, lh+1);
		unit_assert(e->last_hit == lh);
		clear_pending(cr);
		mkpeek(&pk, lh+300, lh+270);
		cr_classify(cr, e, &pk, lh+1, 0);
		unit_assert(e->where == CR_DUE);
		cr_unfile(cr, e);
		cr_spare_enter_test(cr, e, lh+1);
		/* w (asked last at now, in due) is past the limit; k (in
		 * the spare tree) is at it, not past */
		unit_assert(w->last_hit + 600 < lh + 600);
		cr_idle_drop(cr, lh + 600, cr->nbins);
		unit_assert(find(cr, "w.example.com.", LDNS_RR_TYPE_A) == NULL);
		unit_assert(find(cr, "k.example.com.", LDNS_RR_TYPE_A) == e);
		cr_idle_drop(cr, lh + 601, cr->nbins);
		unit_assert(find(cr, "k.example.com.", LDNS_RR_TYPE_A) == NULL);
		(void)tree_check(&cr->spare);
		(void)tree_check(&cr->due);
	}
	cr->set.idle = 259200;
	/* warm 0: no spare tier, a name that is not active is parked */
	cr->set.warm = 0;
	e = mkspare(cr, "z.example.com.", now, 2, 300);
	unit_assert(e->where == CR_NONE);
	cache_refresh_delete(cr);
}

/** a wake after a sleep longer than cache-refresh-quiet: nothing goes
 * out before a client asks; the first client query ends the quiet
 * pause, and the spare backlog of the sleep is spread over the span of
 * the sleep, not over the seconds of the pause */
static void
wake_spread_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200);
	struct cr_entry* e;
	time_t t0 = 600000, w = t0 + 1000;
	int probe, spare;
	unit_show_feature("cache refresh spare backlog after a wake");
	cr->set.quiet = 600;
	cr->set.idle = 259200;
	cache_refresh_timer_started(cr, (long long)t0*1000);
	e = mkspare(cr, "b.example.com.", t0, 2, 300);
	unit_assert(e->where == CR_DUE);
	/* its warm slot comes during the sleep */
	cr_unfile(cr, e);
	e->next_spare = t0 + 400;
	e->tkey = t0 + 400;
	cr_file_test(cr, e, CR_DUE);
	cr->last_client = t0;
	cr->stamp_hi = t0;
	(void)cr_clock_check(cr, t0, (long long)t0*1000);
	cr->armed_ms = (long long)(t0+1)*1000;
	/* the sleep: its warm slot passes; the wake is a jump */
	unit_assert(e->next_spare < w);
	unit_assert(cr_clock_check(cr, w, (long long)w*1000) == 1);
	unit_assert(cr->resume_at == w && cr->spread_span == 1500);
	/* no client since before the sleep: a quiet pause at once, and
	 * nothing goes out */
	unit_assert(cr_quiet_check(cr, w));
	cr_promote(cr, w);
	unit_assert(e->where == CR_SPARE);
	unit_assert(!cr_breaker_allows(cr, w, &probe));
	/* a client query ends it seconds later: the backlog keeps the
	 * span of the wake */
	(void)ask(cr, "c.example.com.", LDNS_RR_TYPE_A, w+5);
	clear_pending(cr);
	unit_assert(!cr->quiet_on && cr->resume_at == w+5);
	unit_assert(cr->spread_span == w + 1500 - (w+5));
	unit_assert(cr_pick(cr, w+6, 0, &spare) != e);
	unit_assert(e->where == CR_DUE);
	unit_assert(e->next_spare > w+6 && e->next_spare <= w+1500);
	cache_refresh_delete(cr);
}

/** cache-refresh-always: min-hits 1, warm slots, the floor */
static void
always_test(void)
{
	struct config_file* cfg = config_create();
	struct cache_refresh* cr;
	struct cr_entry* a, *o, *r;
	struct cr_peek pk;
	time_t now = 300000;
	int spare;
	unit_show_feature("cache refresh always");
	unit_assert(cfg);
	cfg->cache_refresh = 1;
	cfg->cache_refresh_warm_interval = 600;
	unit_assert(cfg_strlist_insert(&cfg->cache_refresh_always,
		strdup("corp.test.")));
	cr = crt_create(cfg);
	unit_assert(cr);
	/* asked once, under the domain: warm slots (min-hits waived) */
	(void)ask(cr, "a.b.corp.test.", LDNS_RR_TYPE_A, now);
	(void)ask(cr, "o.example.com.", LDNS_RR_TYPE_A, now);
	clear_pending(cr);
	a = find(cr, "a.b.corp.test.", LDNS_RR_TYPE_A);
	o = find(cr, "o.example.com.", LDNS_RR_TYPE_A);
	unit_assert(cr_always_match(cr, a) && !cr_always_match(cr, o));
	a->flags |= CRF_ALWAYS;
	mkpeek(&pk, now+60, now+54);
	pk.found = 1;
	a->tries = 1; /* stored by the client miss: measured */
	cr_classify(cr, a, &pk, now, 0);
	unit_assert(a->where == CR_DUE && a->ttl_full == 60);
	unit_assert(!(a->flags & CRF_TIER_ACTIVE)); /* gap 0: never active */
	unit_assert(a->next_spare >= now+300 && a->next_spare <= now+600);
	o->tries = 1;
	cr_classify(cr, o, &pk, now, 0);
	unit_assert(o->where == CR_NONE); /* one ask: below min-hits */
	/* in the spare tree as class always, ahead of other names */
	cr_promote(cr, a->tkey);
	unit_assert(a->where == CR_SPARE && a->cls == CR_CLS_ALWAYS);
	/* the floor: waited more than warm/2 in the spare tree, it goes
	 * before a ready active name, at most once a minute */
	r = mkactive(cr, "r.example.com.", a->tkey, a->tkey + 1000);
	cr_unfile(cr, r);
	r->tkey = r->deadline;
	cr_file_test(cr, r, CR_READY);
	unit_assert(cr_pick(cr, a->tkey + 10, 0, &spare) == r && !spare);
	unit_assert(cr_pick(cr, a->tkey + 301, 0, &spare) == a &&
		spare == CR_SPARE_FLOOR);
	cr_note_issue(cr, a, -1, spare, a->tkey + 301,
		(long long)(a->tkey+301)*1000, NULL);
	unit_assert(cr->last_floor == a->tkey + 301);
	unit_assert(cr_pick(cr, a->tkey + 302, 0, &spare) == r && !spare);
	/* min-hits 1 for the active test, the gap rule stays */
	a->hits = 1;
	a->gap = 10;
	a->ttl_full = 60;
	a->last_hit = now;
	unit_assert(cr_is_active(cr, a, now+1));
	a->flags &= ~CRF_ALWAYS;
	unit_assert(!cr_is_active(cr, a, now+1));
	/* the same list again (fast_reload of other options): no re-mark
	 * runs, so a stays as it is (unmarked although listed) */
	clear_pending(cr);
	cr->remark_left = 0;
	cache_refresh_apply_cfg(cr, cfg);
	unit_assert(cr->remark_left == 0);
	cr_remark(cr, cr->nbins);
	unit_assert(!(a->flags & (CRF_PENDING|CRF_ALWAYS)));
	a->flags |= CRF_ALWAYS;
	/* a new list from the config is swapped in: worker 0 re-marks
	 * the entries whose match it changes and files them again (Final
	 * review: an idle name added by fast_reload stayed unmarked until
	 * its next ask) */
	config_delstrlist(cfg->cache_refresh_always);
	cfg->cache_refresh_always = NULL;
	unit_assert(cfg_strlist_insert(&cfg->cache_refresh_always,
		strdup("example.com.")));
	cache_refresh_apply_cfg(cr, cfg);
	unit_assert(!cr_always_match(cr, a) && cr_always_match(cr, o));
	unit_assert(cr->remark_left == cr->nbins);
	unit_assert(!(o->flags & (CRF_PENDING|CRF_ALWAYS)));
	/* in steps of a few bins, until the table is walked */
	for(spare = 0; cr->remark_left > 0; spare++)
		cr_remark(cr, 3);
	unit_assert(spare == (int)((cr->nbins + 2) / 3));
	unit_assert((a->flags & CRF_PENDING) && !(a->flags & CRF_ALWAYS));
	unit_assert((o->flags & CRF_PENDING) && (o->flags & CRF_ALWAYS) &&
		(o->flags & CRF_ALWAYS_LRU));
	unit_assert((r->flags & CRF_PENDING) && (r->flags & CRF_ALWAYS));
	/* o, asked once and parked below min-hits, now gets warm slots:
	 * what the drain does with the same peek as above */
	unit_assert(o->where == CR_NONE);
	cr_pend_remove(cr, o);
	cr_always_mark(cr, o);
	cr_classify(cr, o, &pk, now, 0);
	unit_assert(o->where == CR_DUE);
	unit_assert(o->next_spare >= now+300 && o->next_spare <= now+600);
	clear_pending(cr);
	config_delstrlist(cfg->cache_refresh_always);
	cfg->cache_refresh_always = NULL;
	cache_refresh_apply_cfg(cr, cfg);
	unit_assert(cr->always == NULL && !cr_always_match(cr, o));
	cr_remark(cr, cr->nbins);
	unit_assert(cr->remark_left == 0);
	/* a was unmarked already: only o and r are looked at again */
	unit_assert(!(a->flags & CRF_PENDING) && (o->flags & CRF_PENDING) &&
		!(o->flags & CRF_ALWAYS) && (r->flags & CRF_PENDING));
	config_delete(cfg);
	cache_refresh_delete(cr);
}

/** the refill after a reload that cleared the cache */
static void
refill_test(void)
{
	struct cache_refresh* cr = mkcr_warm(256, 7200);
	struct cr_entry* es[10], *e, *prev = NULL, *b, *one;
	time_t now = 400000;
	int i, spare, n = 0, spread_lo = 0, spread_hi = 0;
	unit_show_feature("cache refresh refill");
	cr->set.idle = 259200;
	cr->set.refill = 3;
	for(i=0; i<10; i++) {
		char nm[64];
		snprintf(nm, sizeof(nm), "f%d.example.com.", i);
		/* more asks, a higher score */
		es[i] = mkspare(cr, nm, now, 2 + i, 300);
	}
	/* refreshed 5 minutes ago: still refilled */
	es[9]->flags |= CRF_EVER;
	es[9]->last_refresh = now - 300;
	b = mkspare(cr, "blocked.example.com.", now, 20, 300);
	b->flags |= CRF_BLOCKED;
	one = mkspare(cr, "one.example.com.", now, 1, 300);
	cache_refresh_reload(cr, 0, now); /* cache kept: nothing */
	unit_assert(es[9]->where == CR_DUE);
	cache_refresh_reload(cr, 1, now);
	/* the top 3 by score, in the spare tree as refill, in order */
	unit_assert(es[9]->where == CR_SPARE && es[8]->where == CR_SPARE &&
		es[7]->where == CR_SPARE);
	unit_assert(es[9]->cls == CR_CLS_REFILL);
	unit_assert(cr->spare.count == 3);
	/* never fetched into an empty cache; below min-hits parked */
	unit_assert(b->where == CR_NONE && (b->flags & CRF_SEEN_STALE));
	unit_assert(!(b->flags & (CRF_REFILL_EV|CRF_REFILL)));
	unit_assert(one->where == CR_NONE);
	/* the others: a warm slot spread over one warm interval */
	for(i=0; i<7; i++) {
		unit_assert(es[i]->where == CR_DUE);
		unit_assert(es[i]->next_spare >= now &&
			es[i]->next_spare <= now + 7200);
		if(es[i]->next_spare < now + 3600)
			spread_lo++;
		else	spread_hi++;
		unit_assert(es[i]->deadline == 0 &&
			(es[i]->flags & CRF_SEEN_STALE));
	}
	unit_assert(spread_lo > 0 && spread_hi > 0);
	/* the probe after the reload is the refill head */
	cr_breaker_half_open(cr, 0, now);
	unit_assert(cr_pick(cr, now, 1, &spare) == es[9] && spare);
	/* issued in score order, ahead of an always name */
	while((e = cr_pick(cr, now+1, 0, &spare)) != NULL) {
		unit_assert(spare && e->cls == CR_CLS_REFILL);
		if(prev)
			unit_assert(e->rank <= prev->rank);
		prev = e;
		cr_unfile(cr, e);
		cr_park_test(e);
		n++;
	}
	unit_assert(n == 3);
	/* a refill refresh: its next warm slot is drawn twice as wide */
	{
		int slot = cr_slot_take(cr, es[9], now+1);
		(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_NOERROR, now+1);
		unit_assert(es[9]->next_spare >= now+1+3600 &&
			es[9]->next_spare <= now+1+10800);
		unit_assert(es[9]->cls == CR_CLS_OTHER);
		clear_pending(cr);
		es[9]->where = CR_NONE;
	}
	/* the wide slot survives the next tick's look and the idle walk:
	 * the clamp after a backward clock step lets every legitimate draw
	 * through (it collapsed draws over 1.25 x warm onto now + warm) */
	{
		int k, wide = 0;
		for(k=0; k<200; k++) {
			struct cr_peek pk;
			time_t t = now + 2 + k, ns;
			int slot;
			e = es[9];
			e->cls = CR_CLS_REFILL;
			slot = cr_slot_take(cr, e, t);
			unit_assert(slot >= 0);
			(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
				LDNS_RCODE_NOERROR, t);
			clear_pending(cr);
			ns = e->next_spare;
			if(ns > t + 7200 + 7200/4 + 60)
				wide++;
			mkpeek(&pk, t + 300, t + 270);
			cr_classify(cr, e, &pk, t, 0);
			unit_assert(e->next_spare == ns);
			cr_unfile(cr, e);
			cr_idle_drop(cr, t + 5, cr->nbins);
			unit_assert(e->next_spare == ns);
		}
		unit_assert(wide > 0);
	}
	/* two reloads in a row: the same top names, once each */
	cache_refresh_reload(cr, 1, now+10);
	cache_refresh_reload(cr, 1, now+11);
	unit_assert(cr->spare.count == 3 && tree_check(&cr->spare) == 3);
	unit_assert(es[9]->where == CR_SPARE && es[8]->where == CR_SPARE &&
		es[7]->where == CR_SPARE);
	(void)tree_check(&cr->due);
	unit_assert(cr->due.count + cr->spare.count + (cr->pend_head?1:0) <=
		cr->count);
	/* an empty table (a start): nothing to do */
	cache_refresh_delete(cr);
	cr = mkcr_warm(16, 7200);
	cache_refresh_reload(cr, 1, now);
	unit_assert(cr->count == 0);
	cache_refresh_delete(cr);
}

/** the ready tree: a name that can still be saved goes before the
 * refetch of an expired one, also one keyed earlier (Final review: off
 * a VPN the expired names collected at the head and went first after
 * the probe, the in-window public names were dropped late) */
static void
refill_order_test(void)
{
	struct cache_refresh* cr = mkcr(64);
	struct cr_entry* f, *f2, *r, *e;
	struct cr_peek pk;
	time_t now = 50000;
	int spare;
	unit_show_feature("cache refresh ready order, refills last");
	unit_assert(fptr_whitelist_rbtree_cmp(&cr_ready_cmp));
	f = mkactive(cr, "fresh.example.com.", now, now+300);
	f2 = mkactive(cr, "fresh2.example.com.", now, now+320);
	r = mkactive(cr, "gone.example.com.", now, now+300);
	unit_assert(f->where == CR_DUE && r->where == CR_DUE);
	/* its cached entry expired (its refresh failed): a refill, due
	 * at once */
	cr_unfile(cr, r);
	memset(&pk, 0, sizeof(pk));
	cr_classify(cr, r, &pk, now+5, 0);
	unit_assert(r->where == CR_DUE && (r->flags & CRF_REFILL));
	cr_promote(cr, now+292);
	unit_assert(f->where == CR_READY && f2->where == CR_READY &&
		r->where == CR_READY);
	/* keyed before the others, sorted after them */
	unit_assert(r->tkey < f->tkey && r->tkey < f2->tkey);
	unit_assert((struct cr_entry*)rbtree_first(&cr->ready)->key == f);
	unit_assert(tree_check(&cr->ready) == 3);
	e = cr_pick(cr, now+292, 0, &spare);
	unit_assert(e == f && !spare);
	cr_unfile(cr, e);
	cr_park_test(e);
	e = cr_pick(cr, now+293, 0, &spare);
	unit_assert(e == f2 && !spare);
	cr_unfile(cr, e);
	cr_park_test(e);
	/* no name left to save: the refill goes */
	e = cr_pick(cr, now+294, 0, &spare);
	unit_assert(e == r && !spare);
	cr_unfile(cr, e);
	cr_park_test(e);
	unit_assert(cr_pick(cr, now+295, 0, &spare) == NULL);
	cache_refresh_delete(cr);
}

/** the late window, the wide jitter of long TTLs, the backoff cap */
static void
window_late_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200);
	struct cr_entry* e;
	struct cr_peek pk;
	time_t now = 500000;
	uint32_t ttls[] = {20, 21, 60, 300, 600, 3600, 86400};
	time_t want[] = {30, 60, 120, 240, 480, 960, 1920, 3840, 7200,
		7200};
	int i, slot;
	unit_show_feature("cache refresh late window and jitter");
	/* the jitter bound: min(5, lead/4), long TTLs up to lead/2 - 25;
	 * the window always opens before the expiry, jitter included */
	for(i=0; i<(int)(sizeof(ttls)/sizeof(ttls[0])); i++) {
		int j = cr_window_jitter_max(cr, ttls[i]);
		time_t lead = now+ttls[i] - cr_window_open(cr, ttls[i],
			now+ttls[i]);
		unit_assert(j >= 0 && j <= lead/2 + 5);
		unit_assert(cr_window_open(cr, ttls[i], now+ttls[i]) - j >
			now);
	}
	unit_assert(cr_window_jitter_max(cr, 60) == 2);
	unit_assert(cr_window_jitter_max(cr, 300) == 5);
	unit_assert(cr_window_jitter_max(cr, 600) == 5);
	unit_assert(cr_window_jitter_max(cr, 3600) == 155);
	/* a long TTL draws a wide jitter within the bound after our own
	 * refresh, the narrow one after a client fetch */
	e = mkactive(cr, "lt.example.com.", now, now+3600);
	cr_unfile(cr, e);
	e->ttl_full = 3600;
	{
		int wide = 0;
		for(i=0; i<20; i++) {
			e->flags |= CRF_MEASURE|CRF_EVER|CRF_TTL_MEASURED;
			e->last_refresh = now;
			mkpeek(&pk, now+3600, now+3240);
			cr_classify(cr, e, &pk, now, 0);
			unit_assert(e->tkey <= now+3600-360 &&
				e->tkey >= now+3600-360-155);
			if(e->tkey < now+3600-360-5)
				wide++;
			cr_unfile(cr, e);
		}
		unit_assert(wide > 0);
		e->flags &= ~CRF_EVER;
		for(i=0; i<20; i++) {
			mkpeek(&pk, now+3600, now+3240);
			cr_classify(cr, e, &pk, now, 5);
			unit_assert(e->tkey == now+3600-360-5);
			cr_unfile(cr, e);
		}
	}
	/* late window: prefetch on and asked more often than a tenth of
	 * the TTL: at the very end, 3 s (two spacings at 120/min, at
	 * least 3) plus up to 1 s before the expiry */
	cr->set.prefetch = 1;
	cr->set.rate = 120;
	e = mkactive(cr, "lw.example.com.", now, now+300);
	cr_unfile(cr, e);
	e->gap = 20;
	e->ttl_full = 300;
	mkpeek(&pk, now+300, now+270);
	cr_classify(cr, e, &pk, now, 3);
	unit_assert((e->flags & CRF_LATE_WINDOW) && e->tkey == now+300-3-1);
	cr_unfile(cr, e);
	cr_classify(cr, e, &pk, now, 2);
	unit_assert(e->tkey == now+300-3);
	cr_unfile(cr, e);
	/* asked less often: the normal window */
	e->gap = 40;
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(!(e->flags & CRF_LATE_WINDOW) && e->tkey == now+270);
	cr_unfile(cr, e);
	/* at 4/min two spacings are 30 s, earlier than the normal window
	 * of a 60 s TTL: the normal window */
	cr->set.rate = 4;
	e->gap = 5;
	e->ttl_full = 60;
	mkpeek(&pk, now+60, now+54);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(!(e->flags & CRF_LATE_WINDOW) && e->tkey == now+50);
	cr_unfile(cr, e);
	/* a late drop of a late-window name is counted, but is not a
	 * budget problem: the factor is not lowered (prefetch covers it) */
	cr->set.rate = 120;
	e->gap = 20;
	e->ttl_full = 300;
	mkpeek(&pk, now+300, now+270);
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->flags & CRF_LATE_WINDOW);
	cr_promote(cr, e->tkey);
	unit_assert(e->where == CR_READY);
	cr->minute_late = 0;
	{
		size_t late = cr->st.late;
		unit_assert(cr_ready_head(cr, now+299) == NULL);
		unit_assert(cr->st.late == late+1 && cr->minute_late == 0);
	}
	/* the backoff is capped at the warm interval (900 s without a
	 * spare tier, outcome_test) */
	e->flags &= ~CRF_PENDING;
	for(i=0; i<(int)(sizeof(want)/sizeof(want[0])); i++) {
		if(e->where != CR_NONE)
			cr_unfile(cr, e);
		slot = cr_slot_take(cr, e, now);
		(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
			LDNS_RCODE_SERVFAIL, now);
		unit_assert(e->retry_at >= now + want[i]*8/10 &&
			e->retry_at <= now + want[i]*12/10);
	}
	cache_refresh_delete(cr);
}

/** an expired cached answer that is blocked now is not refilled */
static void
expired_blocked_test(void)
{
	struct cache_refresh* cr = mkcr(16);
	struct cr_entry* e;
	struct cr_peek pk;
	time_t now = 40000;
	unit_show_feature("cache refresh expired answer blocked");
	(void)ask(cr, "c.example.com.", LDNS_RR_TYPE_A, now);
	e = find(cr, "c.example.com.", LDNS_RR_TYPE_A);
	unit_assert(e);
	memset(&pk, 0, sizeof(pk));
	pk.found = 1;
	pk.ttl = now-5;
	pk.rcode = LDNS_RCODE_NOERROR;
	pk.blocked = 1;
	unit_assert(cr_verdict(cr, e, &pk, 0, 0, now) == CR_SKIP_BLOCKED);
	unit_assert(e->flags & CRF_BLOCKED);
	cache_refresh_delete(cr);
}

/** a name that waits for a warm refresh: asked asks times (100 s apart,
 * the last 100 s ago), its cached answer gone, its warm slot now: it
 * enters the spare tree as the scheduler files it */
static struct cr_entry*
mkwait(struct cache_refresh* cr, const char* name, int asks, time_t now)
{
	struct cr_entry* e;
	struct cr_peek pk;
	int i;
	time_t hi = cr->stamp_hi;
	cr->stamp_hi = 0;
	for(i=asks; i>=1; i--)
		(void)ask(cr, name, LDNS_RR_TYPE_A, now - 100*(time_t)i);
	if(hi > cr->stamp_hi)
		cr->stamp_hi = hi;
	e = find(cr, name, LDNS_RR_TYPE_A);
	unit_assert(e);
	cr_pend_remove(cr, e);
	cr_unfile(cr, e);
	cr_always_mark(cr, e);
	e->ttl_full = 300;
	e->next_spare = now;
	memset(&pk, 0, sizeof(pk));
	cr_classify(cr, e, &pk, now, 0);
	return e;
}

/** a refresher with corp.test. under cache-refresh-always */
static struct cache_refresh*
mkcr_always(int max_names, int warm)
{
	struct config_file* cfg = config_create();
	struct cache_refresh* cr;
	unit_assert(cfg);
	cfg->cache_refresh = 1;
	cfg->cache_refresh_max_names = max_names;
	cfg->cache_refresh_idle = 259200;
	cfg->cache_refresh_warm_interval = warm;
	unit_assert(cfg_strlist_insert(&cfg->cache_refresh_always,
		strdup("corp.test.")));
	cr = crt_create(cfg);
	unit_assert(cr);
	config_delete(cfg);
	return cr;
}

/** the always floor takes the always name that waited longest, also
 * across wakes, whatever the rank of the others */
static void
floor_test(void)
{
	struct cache_refresh* cr = mkcr_always(256, 7200);
	struct cr_entry* a, *h, *r;
	time_t t0 = 600000, t, got = 0;
	int spare;
	unit_show_feature("cache refresh always floor wait");
	/* a, asked once, waits from t0; h, asked 5 times (a higher rank),
	 * from t0+3000. A ready active name holds every other slot */
	a = mkwait(cr, "a.corp.test.", 1, t0);
	unit_assert(a->where == CR_SPARE && a->cls == CR_CLS_ALWAYS &&
		a->wait_since == t0);
	h = mkwait(cr, "h.corp.test.", 5, t0+3000);
	unit_assert(h->where == CR_SPARE && h->rank > a->rank);
	r = mkactive(cr, "r.example.com.", t0, t0 + 100000);
	put_ready(cr, r);
	/* the longest wait heads the always class */
	unit_assert((struct cr_entry*)rbtree_first(&cr->spare)->key == a);
	unit_assert(cr_pick(cr, t0+3600, 0, &spare) == r && !spare);
	unit_assert(cr_pick(cr, t0+3601, 0, &spare) == a && spare);
	cache_refresh_delete(cr);

	/* wakes every 37 minutes (a sleep's backlog is re-spread at each)
	 * do not restart the wait: the floor takes it within warm/2 and a
	 * tick */
	cr = mkcr_always(256, 7200);
	a = mkwait(cr, "a.corp.test.", 1, t0);
	r = mkactive(cr, "r.example.com.", t0, t0 + 100000);
	put_ready(cr, r);
	for(t = t0; t < t0 + 6*3600; t += 30) {
		struct cr_entry* e;
		if(t >= t0 + 3000 && (t - t0 - 3000) % 2220 == 0) {
			/* a wake: the spare entries that waited across it
			 * are spread over the next 18 minutes */
			cr->resume_at = t;
			cr->spread_at = t;
			cr->spread_span = 1080;
		}
		cr_promote(cr, t);
		e = cr_pick(cr, t, 0, &spare);
		if(t == t0+3000) {
			/* re-spread, but back by the time the floor may take
			 * it, with its wait */
			unit_assert(a->where == CR_DUE &&
				a->tkey <= t0 + 3600 + 1);
			unit_assert(a->wait_since == t0);
		}
		if(e == a) {
			got = t;
			break;
		}
		unit_assert(e == r);
	}
	unit_assert(got > t0 + 3600 && got <= t0 + 3600 + 60);
	cache_refresh_delete(cr);

	/* a backward clock step of an hour after a waited 50 minutes: it
	 * keeps the time it waited, the floor takes it 10 minutes later
	 * (not an hour and 10), and the tree keeps its order */
	cr = mkcr_always(256, 7200);
	a = mkwait(cr, "a.corp.test.", 1, t0);
	h = mkwait(cr, "h.corp.test.", 5, t0+600);
	r = mkactive(cr, "r.example.com.", t0, t0 + 100000);
	put_ready(cr, r);
	cr->last_tick = t0+3000;
	unit_assert(cr_clock_check(cr, t0-600, (long long)(t0-600)*1000)
		== -1);
	unit_assert(a->where == CR_SPARE && a->wait_since == t0-3600);
	unit_assert(h->where == CR_SPARE && h->wait_since == t0+600-3600);
	unit_assert((struct cr_entry*)rbtree_first(&cr->spare)->key == a);
	unit_assert(tree_check(&cr->spare) == 2);
	got = 0;
	for(t = t0-600; t < t0 + 2*3600; t += 30) {
		struct cr_entry* e;
		cr_promote(cr, t);
		e = cr_pick(cr, t, 0, &spare);
		if(e == a) {
			got = t;
			break;
		}
		unit_assert(e == r);
	}
	unit_assert(got > t0 && got <= t0 + 60);
	cache_refresh_delete(cr);
}

/** walk one LRU list from both ends: the walks agree and the
 * entries carry the segment's flags. Returns its length */
static size_t
lru_walk(struct cr_entry* head, struct cr_entry* tail, uint32_t want,
	uint32_t mask)
{
	struct cr_entry* e, *prev = NULL;
	size_t n = 0, m = 0;
	for(e = head; e; e = e->lru_next) {
		unit_assert(e->lru_prev == prev);
		unit_assert((e->flags & mask) == want);
		prev = e;
		n++;
	}
	unit_assert(prev == tail);
	for(e = tail; e; e = e->lru_prev)
		m++;
	unit_assert(m == n);
	return n;
}

/** the three LRU lists hold every entry once, reachable from both
 * ends, and the protected count is right */
static void
lru_ok(struct cache_refresh* cr)
{
	size_t prob = lru_walk(cr->prob_head, cr->prob_tail, 0,
		CRF_PROTECTED|CRF_ALWAYS_LRU);
	size_t prot = lru_walk(cr->prot_head, cr->prot_tail, CRF_PROTECTED,
		CRF_PROTECTED|CRF_ALWAYS_LRU);
	size_t al = lru_walk(cr->al_head, cr->al_tail, CRF_ALWAYS_LRU,
		CRF_PROTECTED|CRF_ALWAYS_LRU);
	unit_assert(prot == cr->n_protected);
	unit_assert(prob + prot + al == cr->count);
}

/** an always name asked once is protected from a burst of new names */
static void
always_evict_test(void)
{
	struct cache_refresh* cr = mkcr_always(4096, 7200);
	struct cr_entry* a;
	char nm[64];
	int i;
	time_t now = 100000;
	unit_show_feature("cache refresh always names and eviction");
	(void)ask(cr, "a.corp.test.", LDNS_RR_TYPE_A, now);
	a = find(cr, "a.corp.test.", LDNS_RR_TYPE_A);
	/* worker 0 drains it: always */
	cr_always_mark(cr, a);
	unit_assert((a->flags & CRF_ALWAYS) && (a->flags & CRF_ALWAYS_LRU));
	unit_assert(!(a->flags & CRF_PROTECTED) && cr->n_protected == 0);
	unit_assert(cr->al_head == a && cr->prob_head == NULL);
	cr_always_mark(cr, a); /* once */
	unit_assert(cr->n_protected == 0 && cr->al_head == a);
	{
		/* taken off the list (a reload): an ordinary name again */
		rbtree_type* al = cr->always;
		cr->always = NULL;
		cr_always_mark(cr, a);
		unit_assert(!(a->flags & (CRF_ALWAYS|CRF_ALWAYS_LRU)));
		unit_assert(cr->al_head == NULL && cr->prob_head == a);
		cr->always = al;
		cr_always_mark(cr, a);
		unit_assert(cr->al_head == a && cr->prob_head == NULL);
	}
	unit_assert(cr->count == 1);
	lru_ok(cr);
	clear_pending(cr);
	cache_refresh_delete(cr);

	/* an always name asked twice taken off the list, with names in
	 * both segments: it goes to the protected segment, and probation
	 * stays whole (its entries are still evicted first) */
	cr = mkcr_always(64, 7200);
	{
		struct cr_entry* x;
		rbtree_type* al;
		for(i=0; i<10; i++) {
			snprintf(nm, sizeof(nm), "o%d.example.com.", i);
			(void)ask(cr, nm, LDNS_RR_TYPE_A, now);
		}
		for(i=0; i<10; i++) {
			snprintf(nm, sizeof(nm), "p%d.example.com.", i);
			(void)ask(cr, nm, LDNS_RR_TYPE_A, now);
			(void)ask(cr, nm, LDNS_RR_TYPE_A, now+1);
		}
		(void)ask(cr, "a.corp.test.", LDNS_RR_TYPE_A, now);
		x = find(cr, "a.corp.test.", LDNS_RR_TYPE_A);
		cr_always_mark(cr, x);
		(void)ask(cr, "a.corp.test.", LDNS_RR_TYPE_A, now+1);
		unit_assert(x->hits >= 2 && (x->flags & CRF_ALWAYS_LRU));
		lru_ok(cr);
		al = cr->always;
		cr->always = NULL;
		cr_always_mark(cr, x);
		unit_assert(!(x->flags & (CRF_ALWAYS|CRF_ALWAYS_LRU)));
		unit_assert((x->flags & CRF_PROTECTED) && cr->prot_head == x);
		unit_assert(cr->n_protected == 11 && cr->al_head == NULL);
		lru_ok(cr);
		/* probation keeps all ten, from either end */
		unit_assert(lru_walk(cr->prob_head, cr->prob_tail, 0,
			CRF_PROTECTED|CRF_ALWAYS_LRU) == 10);
		/* a name asked again in another second is protected */
		(void)ask(cr, "o0.example.com.", LDNS_RR_TYPE_A, now+2);
		lru_ok(cr);
		/* fill the table: the new names push out probation's names,
		 * not the protected ones */
		for(i=0; i<200; i++) {
			snprintf(nm, sizeof(nm), "n%d.example.net.", i);
			(void)ask(cr, nm, LDNS_RR_TYPE_A, now+3);
			lru_ok(cr);
		}
		unit_assert(cr->count == 64);
		for(i=0; i<10; i++) {
			snprintf(nm, sizeof(nm), "p%d.example.com.", i);
			unit_assert(find(cr, nm, LDNS_RR_TYPE_A) != NULL);
		}
		unit_assert(find(cr, "a.corp.test.", LDNS_RR_TYPE_A) == x);
		for(i=1; i<10; i++) {
			snprintf(nm, sizeof(nm), "o%d.example.com.", i);
			unit_assert(find(cr, nm, LDNS_RR_TYPE_A) == NULL);
		}
		cr->always = al;
	}
	clear_pending(cr);
	cache_refresh_delete(cr);
	cr = mkcr_always(4096, 7200);
	(void)ask(cr, "a.corp.test.", LDNS_RR_TYPE_A, now);
	a = find(cr, "a.corp.test.", LDNS_RR_TYPE_A);
	cr_always_mark(cr, a);
	{
		/* asked again, in another second: it stays in its segment */
		struct cr_entry* c;
		(void)ask(cr, "c.corp.test.", LDNS_RR_TYPE_A, now);
		c = find(cr, "c.corp.test.", LDNS_RR_TYPE_A);
		cr_always_mark(cr, c);
		(void)ask(cr, "c.corp.test.", LDNS_RR_TYPE_A, now+1);
		unit_assert((c->flags & CRF_ALWAYS_LRU) &&
			!(c->flags & CRF_PROTECTED) && cr->n_protected == 0);
		unit_assert(cr->al_head == c && cr->al_tail == a);
	}
	/* the user's 2-day table: 1338 names asked twice, 412 once */
	for(i=0; i<1338; i++) {
		snprintf(nm, sizeof(nm), "p%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+1);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+2);
	}
	for(i=0; i<412; i++) {
		snprintf(nm, sizeof(nm), "o%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+3);
	}
	/* a browser session's burst of 5000 new names, each asked twice in
	 * distinct seconds (page reloads, the system resolver asking again
	 * after the TTL): they fill the protected segment, whose tail is
	 * demoted, and the always name, asked once, is the least recently
	 * asked there. It is not demoted, nor evicted */
	for(i=0; i<5000; i++) {
		snprintf(nm, sizeof(nm), "b%d.example.net.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+10+i/100);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+11+i/100);
		unit_assert(find(cr, "a.corp.test.", LDNS_RR_TYPE_A) == a);
	}
	unit_assert(cr->count == 4096);
	unit_assert(a->flags & CRF_ALWAYS_LRU);
	unit_assert(cr->n_protected <= 4096*4/5);
	clear_pending(cr);
	cache_refresh_delete(cr);

	/* many always names, asked once: they stay while other names
	 * come and go */
	cr = mkcr_always(64, 7200);
	for(i=0; i<20; i++) {
		struct cr_entry* x;
		snprintf(nm, sizeof(nm), "a%d.corp.test.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now);
		x = find(cr, nm, LDNS_RR_TYPE_A);
		cr_always_mark(cr, x);
	}
	for(i=0; i<600; i++) {
		snprintf(nm, sizeof(nm), "p%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+1+i/50);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now+2+i/50);
		unit_assert(cr->count <= 64);
	}
	for(i=0; i<20; i++) {
		snprintf(nm, sizeof(nm), "a%d.corp.test.", i);
		unit_assert(find(cr, nm, LDNS_RR_TYPE_A) != NULL);
	}
	unit_assert(cr->count == 64);
	clear_pending(cr);
	cache_refresh_delete(cr);

	/* a table of always names only: a new name still gets in (the
	 * always name asked least recently goes), the table keeps its
	 * bound */
	cr = mkcr_always(16, 7200);
	for(i=0; i<16; i++) {
		struct cr_entry* x;
		snprintf(nm, sizeof(nm), "a%d.corp.test.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now);
		x = find(cr, nm, LDNS_RR_TYPE_A);
		cr_always_mark(cr, x);
	}
	unit_assert(cr->count == 16 && cr->n_protected == 0);
	unit_assert(cr->prob_head == NULL && cr->prot_head == NULL);
	(void)ask(cr, "n.example.com.", LDNS_RR_TYPE_A, now+5);
	unit_assert(cr->count == 16);
	unit_assert(find(cr, "n.example.com.", LDNS_RR_TYPE_A) != NULL);
	unit_assert(find(cr, "a0.corp.test.", LDNS_RR_TYPE_A) == NULL);
	unit_assert(find(cr, "a1.corp.test.", LDNS_RR_TYPE_A) != NULL);
	clear_pending(cr);
	cache_refresh_delete(cr);

	/* no name in probation: a new name evicts the protected name
	 * that is not an always name */
	cr = mkcr_always(16, 7200);
	for(i=0; i<15; i++) {
		struct cr_entry* x;
		snprintf(nm, sizeof(nm), "a%d.corp.test.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now);
		x = find(cr, nm, LDNS_RR_TYPE_A);
		cr_always_mark(cr, x);
	}
	(void)ask(cr, "p.example.com.", LDNS_RR_TYPE_A, now+1);
	(void)ask(cr, "p.example.com.", LDNS_RR_TYPE_A, now+2);
	unit_assert(cr->count == 16 && cr->prob_head == NULL);
	(void)ask(cr, "n.example.com.", LDNS_RR_TYPE_A, now+5);
	unit_assert(cr->count == 16);
	unit_assert(find(cr, "p.example.com.", LDNS_RR_TYPE_A) == NULL);
	unit_assert(find(cr, "n.example.com.", LDNS_RR_TYPE_A) != NULL);
	for(i=0; i<15; i++) {
		snprintf(nm, sizeof(nm), "a%d.corp.test.", i);
		unit_assert(find(cr, nm, LDNS_RR_TYPE_A) != NULL);
	}
	clear_pending(cr);
	cache_refresh_delete(cr);
}

/** an entry that left the spare tree for the active tier issues with
 * the plain class: the refill width and the floor are not used */
static void
cls_floor_test(void)
{
	struct cache_refresh* cr = mkcr_always(256, 7200);
	struct cr_entry* e, *a, *f[3];
	char nm[64];
	time_t now = 900000, t;
	int slot, spare, i;
	unit_show_feature("cache refresh class at issue, floor behind refill");
	/* filed as refill in the spare tree, then asked: drained, active,
	 * and issued from the ready tree */
	e = mkactive(cr, "r.example.com.", now, now + 1000);
	cr_unfile(cr, e);
	e->cls = CR_CLS_REFILL;
	e->spare_since = now;
	e->wait_since = now;
	cr_file_test(cr, e, CR_SPARE);
	cr_unfile(cr, e);
	e->tkey = e->deadline;
	cr_file_test(cr, e, CR_READY);
	unit_assert(cr_pick(cr, now + 900, 0, &spare) == e && spare == 0);
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now + 900);
	cr_note_issue(cr, e, slot, spare, now + 900,
		(long long)(now+900)*1000, NULL);
	unit_assert(e->cls == CR_CLS_OTHER);
	(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
		LDNS_RCODE_NOERROR, now + 900);
	/* the plain width, warm x U[0.75,1.25] */
	unit_assert(e->next_spare >= now + 900 + 5400 &&
		e->next_spare <= now + 900 + 9000);
	clear_pending(cr);
	cache_refresh_delete(cr);

	/* an overdue always name behind refill entries: the floor takes
	 * it, ahead of a ready active name and the refill */
	cr = mkcr_always(256, 7200);
	t = now + 4000;
	a = mkwait(cr, "a.corp.test.", 1, now);
	unit_assert(a->where == CR_SPARE && a->cls == CR_CLS_ALWAYS);
	for(i=0; i<3; i++) {
		snprintf(nm, sizeof(nm), "f%d.example.com.", i);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now - 300);
		(void)ask(cr, nm, LDNS_RR_TYPE_A, now - 200);
		f[i] = find(cr, nm, LDNS_RR_TYPE_A);
		cr_pend_remove(cr, f[i]);
		cr_unfile(cr, f[i]);
		f[i]->flags |= CRF_REFILL_EV;
		f[i]->cls = CR_CLS_REFILL;
		f[i]->spare_since = now;
		f[i]->wait_since = now;
		cr_file_test(cr, f[i], CR_SPARE);
	}
	unit_assert((struct cr_entry*)rbtree_first(&cr->spare)->key != a);
	e = mkactive(cr, "r.example.com.", now, t + 1000);
	put_ready(cr, e);
	cr->last_floor = 0;
	unit_assert(cr_pick(cr, t, 0, &spare) == a &&
		spare == CR_SPARE_FLOOR);
	cr_note_issue(cr, a, -1, spare, t, (long long)t*1000, NULL);
	unit_assert(cr->last_floor == t);
	/* the floor is used up: the active name, then the refill */
	cr_unfile(cr, a);
	unit_assert(cr_pick(cr, t + 1, 0, &spare) == e && spare == 0);
	cache_refresh_delete(cr);

	/* an always name issued in a free slot (an ordinary spare issue)
	 * does not use up the floor */
	cr = mkcr_always(256, 7200);
	a = mkwait(cr, "a.corp.test.", 1, now);
	unit_assert(cr_pick(cr, now, 0, &spare) == a && spare == 1);
	cr->last_floor = 5;
	cr_note_issue(cr, a, -1, spare, now, (long long)now*1000, NULL);
	unit_assert(cr->last_floor == 5);
	cache_refresh_delete(cr);
}

/** a refresh whose negative answer was not stored over the positive
 * one: a success for the breaker (a probe ends the backoff), a failure
 * for the name (it backs off, it is not refreshed) */
static void
kept_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200);
	struct cr_entry* e;
	time_t now = 950000, last;
	int slot;
	unit_show_feature("cache refresh negative answer kept out");
	e = mkactive(cr, "k.example.com.", now, now + 300);
	cr_unfile(cr, e);
	last = e->last_refresh;
	/* the half-open probe */
	cr_breaker_half_open(cr, 1, now);
	slot = cr_slot_take(cr, e, now);
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	unit_assert(cache_refresh_done(cr, slot, cr->slots[slot].gen,
		CR_RCODE_KEPT, now + 1) == 0);
	unit_assert(cr->st.kept == 1 && cr->st.ok == 0 && cr->st.fail == 0);
	unit_assert(cr->br.state == CR_BR_RAMP && cr->br.probe_slot == -1);
	unit_assert(e->fails == 1 && e->where == CR_DUE);
	unit_assert(e->retry_at >= now + 1 + 24 && e->retry_at <= now + 1 + 36);
	unit_assert(e->tkey == e->retry_at);
	unit_assert(!(e->flags & CRF_EVER) && e->last_refresh == last);
	unit_assert(cr->inflight == 0);
	/* closed: recorded as a success, the failure streak ends */
	cr->br.state = CR_BR_CLOSED;
	cr->br.consec = 3;
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now + 100);
	(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
		CR_RCODE_KEPT, now + 100);
	unit_assert(cr->br.consec == 0 && cr->br.state == CR_BR_CLOSED);
	unit_assert(e->fails == 2 && e->retry_at >= now + 100 + 48);
	cache_refresh_delete(cr);
}

/** a late-dropped active name gets its warm slot (4.5 step 8.2), and
 * its next client ask, before its slot, looks at it again at once */
static void
late_spare_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200);
	struct cr_entry* x, *y;
	time_t now = 700000;
	unit_show_feature("cache refresh late drop to a warm slot");
	cr->set.idle = 259200;
	/* from the ready tree: dropped late, not parked */
	x = mkactive(cr, "x.example.com.", now, now + 300);
	unit_assert(cr_spare_ok(cr, x));
	put_ready(cr, x);
	unit_assert(cr_ready_head(cr, now + 299) == NULL);
	unit_assert(x->flags & CRF_SEEN_STALE);
	unit_assert(!(x->flags & CRF_TIER_ACTIVE));
	unit_assert(x->where == CR_DUE || x->where == CR_SPARE);
	/* the client ask finds it filed: CRF_SEEN_STALE pushes it */
	(void)ask(cr, "x.example.com.", LDNS_RR_TYPE_A, now + 301);
	unit_assert(x->flags & CRF_PENDING);
	clear_pending(cr);
	/* from the due tree: the window passed before it was looked at */
	y = mkactive(cr, "y.example.com.", now, now + 300);
	unit_assert(y->where == CR_DUE && (y->flags & CRF_TIER_ACTIVE));
	cr_promote(cr, now + 300);
	unit_assert(y->flags & CRF_SEEN_STALE);
	unit_assert(y->where == CR_DUE || y->where == CR_SPARE);
	/* below min-hits or with the tier off it is parked, as before */
	cache_refresh_delete(cr);
	cr = mkcr(64);
	x = mkactive(cr, "x.example.com.", now, now + 300);
	put_ready(cr, x);
	unit_assert(cr_ready_head(cr, now + 299) == NULL);
	unit_assert(x->where == CR_NONE && (x->flags & CRF_SEEN_STALE));
	cache_refresh_delete(cr);
}

/** a refresh the mesh drops is not counted, and keeps its class and
 * its wait */
static void
issue_dropped_test(void)
{
	struct cache_refresh* cr = mkcr_always(64, 7200);
	struct cr_entry* e;
	struct cr_issue_undo is;
	struct cr_peek pk;
	time_t now = 800000;
	int slot;
	unit_show_feature("cache refresh dropped issue");
	(void)ask(cr, "f.example.com.", LDNS_RR_TYPE_A, now - 300);
	(void)ask(cr, "f.example.com.", LDNS_RR_TYPE_A, now - 200);
	e = find(cr, "f.example.com.", LDNS_RR_TYPE_A);
	cr_pend_remove(cr, e);
	e->flags |= CRF_REFILL_EV;
	e->ttl_full = 300;
	memset(&pk, 0, sizeof(pk));
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->where == CR_SPARE && e->cls == CR_CLS_REFILL);
	unit_assert(e->wait_since == now);
	cr->minute_count = 3;
	cr->minute_active = 2;
	cr->last_floor = now - 1000;
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now + 5);
	unit_assert(slot >= 0);
	cr->br.state = CR_BR_HALF_OPEN;
	cr->br.probe_slot = slot;
	cr->br.probe_gen = cr->slots[slot].gen;
	cr_note_issue(cr, e, slot, 1, now + 5, (long long)(now+5)*1000, &is);
	unit_assert(cr->minute_count == 4 && cr->minute_active == 2);
	unit_assert(!(e->flags & CRF_REFILL_EV) && e->wait_since == 0);
	cr_issue_dropped(cr, &is, now + 5);
	unit_assert(cr->minute_count == 3 && cr->minute_active == 2);
	unit_assert(cr->last_floor == now - 1000);
	unit_assert(cr->br.probe_slot == -1 && cr->inflight == 0);
	unit_assert(e->where == CR_DUE && (e->flags & CRF_RECHECK) &&
		e->tkey == now + 7);
	unit_assert((e->flags & CRF_REFILL_EV) && e->wait_since == now);
	/* looked at again: still of the refill class */
	cr_promote(cr, now + 7);
	unit_assert(e->flags & CRF_PENDING);
	clear_pending(cr);
	cr_classify(cr, e, &pk, now + 7, 0);
	unit_assert(e->where == CR_SPARE && e->cls == CR_CLS_REFILL);
	/* an active one is taken off the active count */
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now + 8);
	cr_note_issue(cr, e, slot, 0, now + 8, (long long)(now+8)*1000, &is);
	unit_assert(cr->minute_active == 3);
	cr_issue_dropped(cr, &is, now + 8);
	unit_assert(cr->minute_active == 2 && cr->minute_count == 3);
	/* the slot already released (the outcome came first): only the
	 * count is undone */
	cr_unfile(cr, e);
	slot = cr_slot_take(cr, e, now + 9);
	cr_note_issue(cr, e, slot, 1, now + 9, (long long)(now+9)*1000, &is);
	(void)cache_refresh_done(cr, slot, cr->slots[slot].gen, -1, now + 9);
	cr_issue_dropped(cr, &is, now + 9);
	unit_assert(cr->minute_count == 3 && cr->inflight == 0);
	unit_assert(e->where == CR_DUE);
	cache_refresh_delete(cr);
}

/** the probe from the spare tree: one that has not failed first, even
 * when always names, which sort first, have */
static void
probe_spare_test(void)
{
	struct cache_refresh* cr = mkcr_always(64, 7200);
	struct cr_entry* c, *p, *al[CR_PROBE_LOOK+4];
	time_t now = 900000;
	int i;
	unit_show_feature("cache refresh probe from the spare tree");
	c = mkwait(cr, "c.corp.test.", 1, now);
	p = mkwait(cr, "p.example.com.", 4, now);
	unit_assert(c->where == CR_SPARE && p->where == CR_SPARE);
	unit_assert((struct cr_entry*)rbtree_first(&cr->spare)->key == c);
	cr_breaker_half_open(cr, 0, now);
	/* the corp name failed once off the VPN: not dead, not the probe */
	setfails(c, 1);
	c->fail_epochs = 1;
	unit_assert(cr_probe_pick(cr, now) == p);
	/* every candidate failed: the fewest fails */
	setfails(p, 2);
	p->fail_epochs = 1;
	unit_assert(cr_probe_pick(cr, now) == c);
	/* a dead one is never the probe: set aside */
	c->fail_epochs = CR_DEAD_EPOCHS;
	unit_assert(cr_probe_pick(cr, now) == p);
	unit_assert(c->where == CR_DUE);
	cache_refresh_delete(cr);

	/* off the VPN: more always names that never failed than the
	 * probe looks at sort first; each would fail, and each failed
	 * probe of a name that never failed doubles the pause. A name of
	 * the other class that never failed goes first */
	cr = mkcr_always(64, 7200);
	for(i=0; i<CR_PROBE_LOOK+4; i++) {
		char nm[32];
		snprintf(nm, sizeof(nm), "a%d.corp.test.", i);
		al[i] = mkwait(cr, nm, 1, now);
		unit_assert(al[i]->where == CR_SPARE &&
			al[i]->cls == CR_CLS_ALWAYS);
	}
	p = mkwait(cr, "p.example.com.", 4, now);
	unit_assert(p->where == CR_SPARE && p->cls == CR_CLS_OTHER);
	unit_assert((struct cr_entry*)rbtree_first(&cr->spare)->key ==
		al[0]);
	cr_breaker_half_open(cr, 0, now);
	unit_assert(cr_probe_pick(cr, now) == p);
	/* the other name failed a refresh: the first always name that
	 * never failed, as before */
	setfails(p, 1);
	unit_assert(cr_probe_pick(cr, now) == al[0]);
	setfails(p, 0);
	/* every always name failed a refresh already (none dead): the
	 * other name still goes first, not the always name with the
	 * fewest fails; also when it awaits the spread of a wake */
	for(i=0; i<CR_PROBE_LOOK+4; i++)
		setfails(al[i], 1);
	unit_assert(cr_probe_pick(cr, now) == p);
	p->spare_since = now - 10;
	cr->spread_at = now;
	unit_assert(cr_probe_pick(cr, now) == p);
	/* a dead other name is not the probe: the always name with the
	 * fewest fails */
	setfails(p, 3);
	p->fail_epochs = CR_DEAD_EPOCHS;
	setfails(al[3], 0);
	setfails(al[2], 2);
	unit_assert(cr_probe_pick(cr, now) == al[3]);
	setfails(al[3], 1);
	unit_assert(cr_probe_pick(cr, now) == al[0]);
	unit_assert(p->where == CR_SPARE);
	cache_refresh_delete(cr);
}

/** a name of the refill class in the spare tree, with a score */
static struct cr_entry*
mkrefill(struct cache_refresh* cr, const char* name, uint32_t score,
	time_t now)
{
	struct cr_entry* e = mkwait(cr, name, 4, now);
	struct cr_peek pk;
	cr_unfile(cr, e);
	e->score = score;
	e->score_time = now;
	e->flags |= CRF_REFILL_EV;
	memset(&pk, 0, sizeof(pk));
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->where == CR_SPARE && e->cls == CR_CLS_REFILL);
	return e;
}

/** the probe from the refill class when dead names sort first in it: they
 * are set aside in the due tree, and the look goes on in the spare tree of
 * the group, not in the due tree, which holds names of every group */
static void
probe_refill_dead_test(void)
{
	struct cache_refresh* cr = mkcr_always(64, 7200);
	struct cr_entry* d, *al[CR_PROBE_LOOK+4], *p, *o, *u;
	struct cr_peek pk;
	time_t now = 900000;
	int i, g1;
	unit_show_feature("cache refresh probe, dead refill names");
	memset(&pk, 0, sizeof(pk));
	g1 = cr_group_map(cr, 0x77, NULL, 0, 0, now);
	unit_assert(g1 > 0);
	d = mkrefill(cr, "d.corp.test.", 900*1024, now);
	setfails(d, 3);
	d->fail_epochs = CR_DEAD_EPOCHS;
	for(i=0; i<CR_PROBE_LOOK+4; i++) {
		char nm[32];
		snprintf(nm, sizeof(nm), "a%d.corp.test.", i);
		al[i] = mkrefill(cr, nm, (uint32_t)(800-i)*1024, now);
		unit_assert(al[i]->flags & CRF_ALWAYS);
	}
	p = mkrefill(cr, "p.example.com.", 100*1024, now);
	/* not due: a name of another group, and one of this group. Never
	 * issued, so their class is still 0, which is the refill class */
	o = mkwait(cr, "o.example.net.", 4, now);
	cr_unfile(cr, o);
	cr_group_move(cr, o, g1);
	o->next_spare = now + 3000;
	u = mkwait(cr, "u.example.com.", 4, now);
	cr_unfile(cr, u);
	u->next_spare = now + 3000;
	o->cls = 0;
	u->cls = 0;
	cr_classify(cr, o, &pk, now, 0);
	cr_classify(cr, u, &pk, now, 0);
	unit_assert(o->where == CR_DUE && u->where == CR_DUE);
	unit_assert((struct cr_entry*)rbtree_first(&cr->spare)->key == d);
	cr_breaker_half_open(cr, 0, now);
	/* the name that never failed, behind the always names */
	unit_assert(cr_probe_pick(cr, now) == p);
	unit_assert(d->where == CR_DUE && d->tkey > now);
	unit_assert(o->where == CR_DUE && u->where == CR_DUE);
	/* without it: an always name, not a name that is not due */
	cr_unfile(cr, d);
	d->retry_at = 0;
	cr_classify(cr, d, &pk, now, 0);
	unit_assert((struct cr_entry*)rbtree_first(&cr->spare)->key == d);
	setfails(p, 1);
	unit_assert(cr_probe_pick(cr, now) == al[0]);
	unit_assert(d->where == CR_DUE);
	/* only a dead name in the spare tree: no probe, as none is due */
	for(i=0; i<CR_PROBE_LOOK+4; i++)
		cr_unfile(cr, al[i]);
	setfails(p, 3);
	p->fail_epochs = CR_DEAD_EPOCHS;
	unit_assert(cr_probe_pick(cr, now) == NULL);
	unit_assert(p->where == CR_DUE && cr->spare.count == 0);
	cache_refresh_delete(cr);
}

/** the timer sleeps when nothing can be sent: in a quiet pause that
 * starts while a breaker is open, and when a ramping group waits for the
 * slots that the other groups use */
static void
timer_held_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 3600);
	struct module_env env;
	struct timeval tv;
	struct cr_entry* e;
	struct cr_peek pk;
	int g1, g2, slot;
	time_t now = 100000;
	unit_show_feature("cache refresh timer, nothing to send");
	memset(&env, 0, sizeof(env));
	env.now = &now;
	tv.tv_sec = now; tv.tv_usec = 0;
	env.now_tv = &tv;
	cr->loaded = 1;
	cr->set.threads = 1;
	cr->set.quiet = 600;
	cr->last_tick = now - 1;
	cr->armed_ms = (long long)now*1000;
	cr->minute_start = now;
	cr->minute_allow = cr->set.rate;
	/* the breaker's pause ends in the quiet pause, which keeps it open */
	cr->last_client = now - 700;
	cr->br.state = CR_BR_OPEN;
	cr->br.until = now + 30;
	unit_assert(cache_refresh_tick(cr, &env, NULL) == CR_MAX_SLEEP*1000);
	unit_assert(cr->quiet_on);
	now += CR_MAX_SLEEP;
	tv.tv_sec = now;
	unit_assert(cache_refresh_tick(cr, &env, NULL) == CR_MAX_SLEEP*1000);
	unit_assert(cr->quiet_on && cr->br.state == CR_BR_OPEN);
	/* the first client ask ends both */
	(void)ask(cr, "a.example.com.", LDNS_RR_TYPE_A, now + 1);
	unit_assert(!cr->quiet_on && cr->br.state == CR_BR_HALF_OPEN);
	clear_pending(cr);
	cache_refresh_delete(cr);

	cr = mkcr_warm(64, 3600);
	cr->loaded = 1;
	cr->set.threads = 1;
	cr->set.max_inflight = 2;
	cr->last_tick = now - 1;
	cr->last_client = now;
	cr->armed_ms = (long long)now*1000;
	cr->minute_start = now;
	cr->minute_allow = cr->set.rate;
	/* the default has a name, so the others share one slot */
	(void)ask(cr, "d.example.com.", LDNS_RR_TYPE_A, now - 100);
	clear_pending(cr);
	g1 = cr_group_map(cr, 0x55, NULL, 0, 0, now);
	g2 = cr_group_map(cr, 0x66, NULL, 0, 0, now);
	e = mkwait(cr, "g2.example.net.", 4, now);
	cr_unfile(cr, e);
	cr_group_move(cr, e, g2);
	slot = cr_slot_take(cr, e, now - 5);
	unit_assert(slot >= 0 && cr_keyed_full(cr));
	e = mkwait(cr, "g1.example.net.", 4, now);
	cr_unfile(cr, e);
	cr_group_move(cr, e, g1);
	e->next_spare = now;
	memset(&pk, 0, sizeof(pk));
	cr_classify(cr, e, &pk, now, 0);
	unit_assert(e->grp == g1 && e->where == CR_SPARE);
	cr->grp[g1].br->state = CR_BR_RAMP;
	cr->grp[g1].br->ramp_start = now;
	cr->grp[g1].last_issue_ms = (long long)(now - 30)*1000;
	/* its ramp would let it send, the slots do not: until the deadline
	 * of the one in use */
	unit_assert(cache_refresh_tick(cr, &env, NULL) ==
		(CR_SLOT_DEADLINE - 5)*1000);
	unit_assert(e->where == CR_SPARE);
	cache_refresh_delete(cr);
}

/** test of the cache refresher */
/** the state file: write it, read it into a new table, compare */
static void
state_file_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200), *cr2;
	struct cr_entry* a, *b, *c, *x, *y;
	struct cr_load_info info;
	struct crq q;
	char line[2048];
	FILE* f;
	time_t t0 = 1000000, now = t0 + 100;
	uint32_t last = 0xffffffffU;
	int n, lines = 0;
	unit_show_feature("cache refresh state file round trip");
	/* old: last asked longer than cache-refresh-idle ago: not
	 * written */
	ask(cr, "old.example.", LDNS_RR_TYPE_A, now - cr->set.idle - 5);
	/* a: asked 3 times, refreshed, measured, positive, with failure
	 * history that is kept (A2) */
	ask(cr, "a.example.", LDNS_RR_TYPE_A, t0);
	ask(cr, "a.example.", LDNS_RR_TYPE_A, t0+10);
	ask(cr, "a.example.", LDNS_RR_TYPE_A, t0+20);
	/* b: AAAA with the CD bit, asked twice, blocked */
	mkq(&q, "b.example.", LDNS_RR_TYPE_AAAA);
	cache_refresh_hit(cr, &q.qi, BIT_RD|BIT_CD,
		(uint32_t)query_info_hash(&q.qi, BIT_RD|BIT_CD), t0);
	cache_refresh_hit(cr, &q.qi, BIT_RD|BIT_CD,
		(uint32_t)query_info_hash(&q.qi, BIT_RD|BIT_CD), t0+30);
	/* c: asked once, an escaped name */
	ask(cr, "c\\032d.example.", LDNS_RR_TYPE_HTTPS, t0+40);
	clear_pending(cr);
	a = find(cr, "a.example.", LDNS_RR_TYPE_A);
	c = find(cr, "c\\032d.example.", LDNS_RR_TYPE_HTTPS);
	b = cr_lookup(cr, q.qi.qname, q.qi.qname_len, q.qi.qtype,
		q.qi.qclass, 1, (uint32_t)query_info_hash(&q.qi,
		BIT_RD|BIT_CD));
	unit_assert(a && b && c && b->cd == 1);
	a->ttl_full = 300;
	a->last_refresh = t0+50;
	a->flags |= CRF_EVER|CRF_TTL_MEASURED|CRF_POSITIVE|CRF_RFAIL|
		CRF_TIER_ACTIVE;
	a->fails = 3;
	a->fail_epochs = CR_DEAD_EPOCHS;
	b->ttl_full = 3600;
	b->flags |= CRF_BLOCKED;
	c->ttl_full = 60;

	unit_assert(find(cr, "old.example.", LDNS_RR_TYPE_A) &&
		cr->count == 4);
	f = tmpfile();
	unit_assert(f);
	n = cr_state_write(cr, f, now);
	unit_assert(n == 3);
	rewind(f);
	/* header, then score order */
	unit_assert(fgets(line, sizeof(line), f) &&
		strcmp(line, "; unbound cache-refresh v1\n") == 0);
	unit_assert(fgets(line, sizeof(line), f) &&
		strcmp(line, "; saved 1000100\n") == 0);
	while(fgets(line, sizeof(line), f)) {
		unsigned sc = 0;
		char nm[300];
		unit_assert(sscanf(line, "%299s %*u %*u %*u %*u %u", nm,
			&sc) == 2);
		unit_assert(strcmp(nm, "old.example.") != 0);
		unit_assert(sc <= last);
		last = sc;
		lines++;
		if(strcmp(nm, "a.example.") == 0)
			/* flags: ever, measured, positive, failed; 3
			 * fails, dead */
			unit_assert(strstr(line, " 1000050 300 30 3 2\n") !=
				NULL);
		if(strncmp(nm, "c", 1) == 0)
			unit_assert(strcmp(nm, "c\\032d.example.") == 0 &&
				strstr(line, " - 60 0 0 0\n") != NULL);
	}
	unit_assert(lines == 3);
	rewind(f);
	cr2 = mkcr_warm(64, 7200);
	unit_assert(cr_state_read(cr2, f, now + 10, &info) == 1);
	fclose(f);
	unit_assert(info.loaded == 3 && info.bad == 0 && info.idle == 0 &&
		info.dup == 0 && info.full == 0);
	unit_assert(cr2->count == 3);
	/* every saved field */
	x = find(cr2, "a.example.", LDNS_RR_TYPE_A);
	unit_assert(x);
	unit_assert(x->hash == a->hash && x->qclass == a->qclass);
	unit_assert(x->hits == a->hits && x->gap == a->gap);
	unit_assert(x->last_hit == a->last_hit);
	unit_assert(x->last_refresh == a->last_refresh);
	unit_assert(x->ttl_full == 300);
	unit_assert(x->score == cr_decay(a->score, now - a->score_time,
		cr->set.half_life) && x->score_time == now);
	unit_assert((x->flags & (CRF_EVER|CRF_TTL_MEASURED|CRF_POSITIVE)) ==
		(CRF_EVER|CRF_TTL_MEASURED|CRF_POSITIVE));
	/* the failure state is kept (A2): dead stays dead; the epoch of
	 * its last failure is an earlier one */
	unit_assert((x->flags & CRF_RFAIL) && x->fails == 3 &&
		x->fail_epochs == CR_DEAD_EPOCHS && cr_entry_dead(x));
	unit_assert(x->fail_epoch != cr2->br.epoch);
	/* not kept: the tier, the backoff, the schedule */
	unit_assert(!(x->flags & (CRF_TIER_ACTIVE|CRF_BLOCKED)));
	unit_assert(x->retry_at == 0);
	unit_assert(x->flags & CRF_SEEN_STALE);
	unit_assert(x->flags & CRF_PROTECTED);
	/* a qualifies: the refill class, in the spare tree */
	unit_assert(x->where == CR_SPARE && x->cls == CR_CLS_REFILL &&
		(x->flags & CRF_REFILL_EV));
	y = cr_lookup(cr2, q.qi.qname, q.qi.qname_len, q.qi.qtype,
		q.qi.qclass, 1, (uint32_t)query_info_hash(&q.qi,
		BIT_RD|BIT_CD));
	unit_assert(y && y->cd == 1 && y->hits == 2 &&
		(y->flags & CRF_BLOCKED) && y->ttl_full == 3600);
	/* a blocked name is never refilled into an empty cache */
	unit_assert(y->where == CR_NONE && !(y->flags & CRF_REFILL_EV));
	x = find(cr2, "c\\032d.example.", LDNS_RR_TYPE_HTTPS);
	unit_assert(x && x->hits == 1 && !(x->flags & CRF_EVER) &&
		x->last_refresh == 0 && !(x->flags & CRF_PROTECTED));
	/* below min-hits: parked, waits for a client */
	unit_assert(x->where == CR_NONE);
	unit_assert(info.refill == 1);
	/* the first ask after the load takes no gap sample over the
	 * downtime; the next one does */
	x = find(cr2, "a.example.", LDNS_RR_TYPE_A);
	{
		uint32_t g = x->gap;
		uint16_t h = x->hits;
		ask(cr2, "a.example.", LDNS_RR_TYPE_A, now + 500);
		unit_assert(x->gap == g && x->hits == h + 1);
		ask(cr2, "a.example.", LDNS_RR_TYPE_A, now + 520);
		unit_assert(x->gap != g);
	}
	cache_refresh_delete(cr);
	cache_refresh_delete(cr2);
}

/** write a state file text to a stream */
static FILE*
state_text(const char* text)
{
	FILE* f = tmpfile();
	unit_assert(f);
	unit_assert(fputs(text, f) >= 0);
	rewind(f);
	return f;
}

/** read a state file text into a new table */
static struct cache_refresh*
state_read_text(const char* text, int max, time_t now, int* ok,
	struct cr_load_info* info)
{
	struct cache_refresh* cr = mkcr_warm(max, 7200);
	FILE* f = state_text(text);
	*ok = cr_state_read(cr, f, now, info);
	fclose(f);
	return cr;
}

/** the state file is untrusted input */
static void
state_corrupt_test(void)
{
	struct cache_refresh* cr;
	struct cr_load_info info;
	struct cr_entry* e;
	char* big;
	size_t i, bl = 4096;
	int ok;
	time_t now = 2000000;
	unit_show_feature("cache refresh state file corrupt input");
	/* no header, a wrong version, a bad saved time: nothing read */
	cr = state_read_text("a.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0\n",
		64, now, &ok, &info);
	unit_assert(ok == 0 && cr->count == 0);
	cache_refresh_delete(cr);
	cr = state_read_text("; unbound cache-refresh v2\n; saved 1999999\n"
		"a.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0\n", 64, now, &ok,
		&info);
	unit_assert(ok == 0 && cr->count == 0);
	cache_refresh_delete(cr);
	cr = state_read_text("; unbound cache-refresh v1\n; saved x\n",
		64, now, &ok, &info);
	unit_assert(ok == 0 && cr->count == 0);
	cache_refresh_delete(cr);
	cr = state_read_text("", 64, now, &ok, &info);
	unit_assert(ok == 0 && cr->count == 0);
	cache_refresh_delete(cr);

	/* one good line among bad ones */
	cr = state_read_text("; unbound cache-refresh v1\n; saved 1999999\n"
		"; a comment\n"
		"\n"
		"good.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0\n"
		/* too few and too many fields */
		"f1.example. 1 1 0 2 2048 30 1999990 - 300\n"
		"f2.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0 7\n"
		/* a bad name */
		"a..b.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0\n"
		/* out of range or not a number */
		"r1.example. 70000 1 0 2 2048 30 1999990 - 300 0 0 0\n"
		"r2.example. 0 1 0 2 2048 30 1999990 - 300 0 0 0\n"
		"r3.example. 1 1 2 2 2048 30 1999990 - 300 0 0 0\n"
		"r4.example. 1 1 1 2 2048 30 1999990 - 300 0 0 0\n"
		"r5.example. 1 1 0 0 2048 30 1999990 - 300 0 0 0\n"
		"r6.example. 1 1 0 2 2048 30 1999990 - 300 32 0 0\n"
		"r7.example. 1 1 0 2 12x 30 1999990 - 300 0 0 0\n"
		"r8.example. 1 1 0 2 -5 30 1999990 - 300 0 0 0\n"
		"r9.example. 1 1 0 2 4294967296 30 1999990 - 300 0 0 0\n"
		"r10.example. 1 1 0 2 2048 30 0 - 300 0 0 0\n"
		"r11.example. 1 1 0 2 2048 30 1999990 - 300 2 0 0\n"
		"r12.example. 1 1 0 2 2048 30 99999999999999999999999 - "
		"300 0 0 0\n"
		/* the failure state out of range */
		"r13.example. 1 1 0 2 2048 30 1999990 - 300 0 256 0\n"
		"r14.example. 1 1 0 2 2048 30 1999990 - 300 0 1 3\n"
		/* not trackable: meta type, .arpa, underscore */
		"t1.example. 255 1 0 2 2048 30 1999990 - 300 0 0 0\n"
		"1.0.0.127.in-addr.arpa. 12 1 0 2 2048 30 1999990 - 300 0 0 0\n"
		"_x._tcp.example. 33 1 0 2 2048 30 1999990 - 300 0 0 0\n"
		/* idle: no ask in cache-refresh-idle (600 s here) */
		"idle.example. 1 1 0 2 2048 30 1999300 - 300 0 0 0\n"
		/* in the future: now */
		"fut.example. 1 1 0 2 2048 30 2999990 2999999 300 2 0 0\n"
		/* cut short: no newline at the end; every field is there,
		 * so only the missing newline rejects it */
		"cut.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0",
		64, now, &ok, &info);
	unit_assert(ok == 1);
	unit_assert(info.loaded == 2 && info.idle == 1 && info.bad == 21);
	unit_assert(cr->count == 2);
	e = find(cr, "good.example.", LDNS_RR_TYPE_A);
	unit_assert(e && e->hits == 2 && e->score == 2048 &&
		e->gap == 30 && e->ttl_full == 300 &&
		e->score_time == 1999999);
	e = find(cr, "fut.example.", LDNS_RR_TYPE_A);
	unit_assert(e && e->last_hit == now && e->last_refresh == now &&
		(e->flags & CRF_EVER));
	unit_assert(!find(cr, "cut.example.", LDNS_RR_TYPE_A));
	cache_refresh_delete(cr);

	/* a line over CR_FILE_LINE: skipped with its rest, which would
	 * parse */
	big = (char*)malloc(bl + 200);
	unit_assert(big);
	snprintf(big, bl + 200, "; unbound cache-refresh v1\n; saved 1999999\n");
	i = strlen(big);
	memset(big + i, ' ', 2000);
	snprintf(big + i + 2000, bl + 200 - i - 2000,
		"long.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0\n"
		"next.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0\n");
	cr = state_read_text(big, 64, now, &ok, &info);
	free(big);
	unit_assert(ok == 1 && info.loaded == 1 && info.bad == 1);
	unit_assert(!find(cr, "long.example.", LDNS_RR_TYPE_A));
	unit_assert(find(cr, "next.example.", LDNS_RR_TYPE_A));
	cache_refresh_delete(cr);

	/* a NUL byte in a line: that line is bad, the next one is read */
	{
		const char t[] = "; unbound cache-refresh v1\n; saved 1999999\n"
			"before.example.long.label.here. 1 1 0 2 2048 30 "
			"1999990 - 300 0 0 0\n"
			"nul.example. 1 1 0 2 2048\0 30 1999990 - 300 0 0 0\n"
			"after.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0\n"
			"x\0\n"
			/* parses up to the NUL, but is bad */
			"nul2.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0\0"
			"junk\n"
			"last.example. 1 1 0 2 2048 30 1999990 - 300 0 0 0\n";
		FILE* f = tmpfile();
		unit_assert(f);
		unit_assert(fwrite(t, 1, sizeof(t) - 1, f) == sizeof(t) - 1);
		rewind(f);
		cr = mkcr_warm(64, 7200);
		ok = cr_state_read(cr, f, now, &info);
		fclose(f);
		unit_assert(ok == 1 && info.loaded == 3 && info.bad == 3);
		unit_assert(find(cr, "before.example.long.label.here.",
			LDNS_RR_TYPE_A));
		unit_assert(!find(cr, "nul.example.", LDNS_RR_TYPE_A));
		unit_assert(!find(cr, "nul2.example.", LDNS_RR_TYPE_A));
		unit_assert(find(cr, "after.example.", LDNS_RR_TYPE_A));
		unit_assert(find(cr, "last.example.", LDNS_RR_TYPE_A));
		cache_refresh_delete(cr);
	}

	/* more lines than max-names (16): the first 16, highest scores */
	big = (char*)malloc(bl);
	unit_assert(big);
	snprintf(big, bl, "; unbound cache-refresh v1\n; saved 1999999\n");
	for(i=0; i<20; i++) {
		size_t l = strlen(big);
		snprintf(big + l, bl - l, "n%d.example. 1 1 0 2 %d 30 "
			"1999990 - 300 0 0 0\n", (int)i, (int)(100000 - i));
	}
	cr = state_read_text(big, 16, now, &ok, &info);
	free(big);
	unit_assert(ok == 1 && info.loaded == 16 && info.stopped == 1);
	unit_assert(cr->count == 16);
	unit_assert(find(cr, "n0.example.", LDNS_RR_TYPE_A));
	unit_assert(find(cr, "n15.example.", LDNS_RR_TYPE_A));
	unit_assert(!find(cr, "n16.example.", LDNS_RR_TYPE_A));
	/* the highest score is the most recent in the LRU */
	unit_assert(cr->prot_head == find(cr, "n0.example.",
		LDNS_RR_TYPE_A));
	cache_refresh_delete(cr);

	/* a name asked since the start: one entry, the asks merged */
	cr = mkcr_warm(64, 7200);
	ask(cr, "m.example.", LDNS_RR_TYPE_A, now - 1);
	clear_pending(cr);
	{
		FILE* f = state_text("; unbound cache-refresh v1\n"
			"; saved 1999999\n"
			"m.example. 1 1 0 5 10240 30 1999990 1999000 300 18 3 1\n");
		unit_assert(cr_state_read(cr, f, now, &info) == 1);
		fclose(f);
	}
	unit_assert(info.loaded == 0 && info.dup == 1 && cr->count == 1);
	e = find(cr, "m.example.", LDNS_RR_TYPE_A);
	unit_assert(e && e->hits == 5 && e->last_hit == now - 1 &&
		(e->flags & CRF_EVER) && e->last_refresh == 1999000 &&
		e->score > 10240 && (e->flags & CRF_PROTECTED));
	/* not refreshed since the start: its failure history */
	unit_assert((e->flags & CRF_RFAIL) && e->fails == 3 &&
		e->fail_epochs == 1 && e->fail_epoch != cr->br.epoch);
	cache_refresh_delete(cr);
}

/** the state file with long names: every name is written, whatever
 * their length */
static void
state_long_names_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200);
	char nm[300], line[2048];
	FILE* f;
	time_t now = 2000000;
	int i, n, lines = 0;
	unit_show_feature("cache refresh state file, long names");
	for(i=0; i<12; i++) {
		/* 4 labels of 50 and one short: about 210 octets */
		snprintf(nm, sizeof(nm), "%02d%s.%s.%s.%s.example.", i,
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"cccccccccccccccccccccccccccccccccccccccccccccccccc",
			"dddddddddddddddddddddddddddddddddddddddddddddddddd");
		ask(cr, nm, LDNS_RR_TYPE_A, now - 10);
	}
	clear_pending(cr);
	unit_assert(cr->count == 12);
	f = tmpfile();
	unit_assert(f);
	n = cr_state_write(cr, f, now);
	unit_assert(n == 12);
	rewind(f);
	while(fgets(line, sizeof(line), f))
		if(line[0] != ';')
			lines++;
	unit_assert(lines == 12);
	fclose(f);
	cache_refresh_delete(cr);
}

/** the state file on disk: mode 0600, temp file and rename, loaded once */
static void
state_save_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200), *cr2;
	struct config_file* cfg = config_create();
	char fname[256], tmp[300];
	struct stat st;
	time_t now = 3000000;
	unit_show_feature("cache refresh state file save and load");
	unit_assert(cfg);
	snprintf(fname, sizeof(fname), "/tmp/unbound.unittest.crstate.%u",
		(unsigned)getpid());
	(void)unlink(fname);
	/* none set: nothing written, nothing read, never due */
	unit_assert(cache_refresh_save(cr, now) == 0);
	unit_assert(!cr_save_due(cr, now + 100000));
	free(cfg->cache_refresh_file);
	cfg->cache_refresh_file = strdup(fname);
	unit_assert(cfg->cache_refresh_file);
	cfg->stat_interval = 0;
	cache_refresh_set_file(cr, cfg);
	unit_assert(cr->state_file && strcmp(cr->state_file, fname) == 0);
	unit_assert(cr->summary_every == CR_SUMMARY_EVERY);
	ask(cr, "s.example.", LDNS_RR_TYPE_A, now - 20);
	ask(cr, "s.example.", LDNS_RR_TYPE_A, now - 10);
	clear_pending(cr);
	find(cr, "s.example.", LDNS_RR_TYPE_A)->ttl_full = 300;
	/* not read yet (a stop or reload before the first tick): the
	 * file is left as it is, and none is created */
	unit_assert(!cr->loaded);
	unit_assert(cache_refresh_save(cr, now) == 0);
	unit_assert(stat(fname, &st) != 0);
	{
		const char* keep = "; unbound cache-refresh v1\n; saved 1\n"
			"k.example. 1 1 0 2 2048 10 2999990 - 300 0 0 0\n";
		char got[256];
		size_t r;
		FILE* o = fopen(fname, "w");
		unit_assert(o);
		fputs(keep, o);
		fclose(o);
		unit_assert(cache_refresh_save(cr, now) == 0);
		o = fopen(fname, "r");
		unit_assert(o);
		r = fread(got, 1, sizeof(got)-1, o);
		fclose(o);
		got[r] = 0;
		unit_assert(strcmp(got, keep) == 0);
	}
	/* the first tick reads it; from then on it is written */
	unit_assert(cache_refresh_load(cr, now) == 1 && cr->loaded);
	unit_assert(find(cr, "k.example.", LDNS_RR_TYPE_A));
	(void)unlink(fname);
	/* the periodic write: CR_SAVE_EVERY after the first tick */
	cr->last_save = 0;
	unit_assert(!cr_save_due(cr, now - 2000));
	unit_assert(cr->last_save == now - 2000);
	unit_assert(!cr_save_due(cr, now - 2000 + CR_SAVE_EVERY - 1));
	unit_assert(cr_save_due(cr, now - 2000 + CR_SAVE_EVERY));
	/* the clock stepped back: from there */
	unit_assert(!cr_save_due(cr, now - 3000));
	unit_assert(cr->last_save == now - 3000);
	unit_assert(cache_refresh_save(cr, now) == 1);
	unit_assert(cr->last_save == now);
	unit_assert(!cr_save_due(cr, now + 1));
	unit_assert(stat(fname, &st) == 0);
	unit_assert((st.st_mode & 0777) == 0600);
	snprintf(tmp, sizeof(tmp), "%s.tmp%u", fname, (unsigned)getpid());
	unit_assert(stat(tmp, &st) != 0); /* renamed into place */
	/* a stale temp file of this pid is replaced */
	{
		FILE* o = fopen(tmp, "w");
		unit_assert(o);
		fclose(o);
	}
	unit_assert(cache_refresh_save(cr, now + 1) == 1);
	unit_assert(stat(tmp, &st) != 0);

	/* a statistics-interval below CR_SUMMARY_EVERY makes the summary
	 * more frequent, a longer one does not delay it; it follows
	 * apply_cfg, which fast_reload and set_option call */
	{
		struct config_file* c2 = config_create();
		struct cache_refresh* cr3;
		unit_assert(c2);
		c2->cache_refresh = 1;
		c2->stat_interval = 5;
		cr3 = crt_create(c2);
		unit_assert(cr3 && cr3->summary_every == 5);
		c2->stat_interval = CR_SUMMARY_EVERY;
		cache_refresh_apply_cfg(cr3, c2);
		unit_assert(cr3->summary_every == CR_SUMMARY_EVERY);
		c2->stat_interval = 86400;
		cache_refresh_apply_cfg(cr3, c2);
		unit_assert(cr3->summary_every == CR_SUMMARY_EVERY);
		c2->stat_interval = CR_SUMMARY_EVERY - 1;
		cache_refresh_apply_cfg(cr3, c2);
		unit_assert(cr3->summary_every == CR_SUMMARY_EVERY - 1);
		c2->stat_interval = 0;
		cache_refresh_apply_cfg(cr3, c2);
		unit_assert(cr3->summary_every == CR_SUMMARY_EVERY);
		cache_refresh_delete(cr3);
		config_delete(c2);
	}
	cr2 = mkcr_warm(64, 7200);
	cfg->stat_interval = 5;
	cache_refresh_set_file(cr2, cfg);
	unit_assert(cache_refresh_load(cr2, now + 2) == 2);
	unit_assert(cr2->loaded == 1 && cr2->count == 2);
	unit_assert(find(cr2, "s.example.", LDNS_RR_TYPE_A));
	unit_assert(find(cr2, "k.example.", LDNS_RR_TYPE_A));
	/* once per process and file: a reload with the same file name
	 * does not read it again */
	unit_assert(cache_refresh_load(cr2, now + 3) == 0);
	unit_assert(cr2->count == 2);
	cache_refresh_set_file(cr2, cfg);
	unit_assert(cr2->loaded == 1);
	unit_assert(cache_refresh_load(cr2, now + 3) == 0);
	/* a reload that names another file: the next tick reads it and
	 * merges it into the kept table */
	{
		char f2[300];
		FILE* o;
		uint32_t sc;
		snprintf(f2, sizeof(f2), "%s.second", fname);
		o = fopen(f2, "w");
		unit_assert(o);
		fputs("; unbound cache-refresh v1\n; saved 3000000\n"
			"two.example. 1 1 0 2 2048 10 2999990 - 300 0 0 0\n"
			"k.example. 1 1 0 2 2048 10 2999990 - 300 0 0 0\n", o);
		fclose(o);
		free(cfg->cache_refresh_file);
		cfg->cache_refresh_file = strdup(f2);
		unit_assert(cfg->cache_refresh_file);
		cache_refresh_set_file(cr2, cfg);
		unit_assert(cr2->loaded == 0);
		/* a stop before that tick does not overwrite it */
		unit_assert(cache_refresh_save(cr2, now + 3) == 0);
		unit_assert(cache_refresh_load(cr2, now + 4) == 1);
		unit_assert(cr2->count == 3);
		unit_assert(find(cr2, "two.example.", LDNS_RR_TYPE_A));
		unit_assert(cr2->reread == 0);
		sc = find(cr2, "two.example.", LDNS_RR_TYPE_A)->score;
		unit_assert(sc > 1900 && sc <= 2048);
		/* no file named: nothing to read; naming one again reads
		 * it */
		free(cfg->cache_refresh_file);
		cfg->cache_refresh_file = strdup("");
		unit_assert(cfg->cache_refresh_file);
		cache_refresh_set_file(cr2, cfg);
		unit_assert(cr2->state_file == NULL && cr2->loaded == 0);
		unit_assert(cache_refresh_load(cr2, now + 5) == 0 &&
			cr2->loaded == 1);
		free(cfg->cache_refresh_file);
		cfg->cache_refresh_file = strdup(f2);
		unit_assert(cfg->cache_refresh_file);
		cache_refresh_set_file(cr2, cfg);
		unit_assert(cr2->loaded == 0 && cr2->reread == 1);
		/* the same file again into the kept table: the scores are
		 * not added up */
		unit_assert(cache_refresh_load(cr2, now + 4) == 0);
		unit_assert(cr2->count == 3 && cr2->reread == 0);
		unit_assert(find(cr2, "two.example.", LDNS_RR_TYPE_A)->score
			== sc);
		(void)unlink(f2);
		/* a reload that names another, older file: a block and a
		 * failure history (here: dead, fail_epochs 2) that the kept
		 * entry has cleared since are not brought back; a new table
		 * takes them */
		{
			char f3[300];
			struct cr_entry* d;
			struct cache_refresh* cr4;
			snprintf(f3, sizeof(f3), "%s.third", fname);
			o = fopen(f3, "w");
			unit_assert(o);
			fputs("; unbound cache-refresh v1\n; saved 3000000\n"
				"dead.example. 1 1 0 2 2048 10 2999990 - 300 "
				"17 3 2\n", o);
			fclose(o);
			ask(cr2, "dead.example.", LDNS_RR_TYPE_A, now + 4);
			clear_pending(cr2);
			free(cfg->cache_refresh_file);
			cfg->cache_refresh_file = strdup(f3);
			unit_assert(cfg->cache_refresh_file);
			cache_refresh_set_file(cr2, cfg);
			unit_assert(cr2->loaded == 0 && cr2->reread == 1);
			unit_assert(cache_refresh_load(cr2, now + 5) == 0);
			d = find(cr2, "dead.example.", LDNS_RR_TYPE_A);
			unit_assert(d && d->fails == 0 &&
				d->fail_epochs == 0 &&
				!(d->flags & (CRF_RFAIL|CRF_BLOCKED)));
			cr4 = mkcr_warm(64, 7200);
			cache_refresh_set_file(cr4, cfg);
			ask(cr4, "dead.example.", LDNS_RR_TYPE_A, now + 4);
			clear_pending(cr4);
			unit_assert(cache_refresh_load(cr4, now + 5) == 0);
			d = find(cr4, "dead.example.", LDNS_RR_TYPE_A);
			unit_assert(d && d->fails == 3 &&
				d->fail_epochs == 2 &&
				(d->flags & CRF_RFAIL) &&
				(d->flags & CRF_BLOCKED));
			cache_refresh_delete(cr4);
			(void)unlink(f3);
		}
		free(cfg->cache_refresh_file);
		cfg->cache_refresh_file = strdup(fname);
		unit_assert(cfg->cache_refresh_file);
	}
	cache_refresh_delete(cr2);
	/* a missing file: no names, no error */
	(void)unlink(fname);
	cr2 = mkcr_warm(64, 7200);
	cache_refresh_set_file(cr2, cfg);
	unit_assert(cache_refresh_load(cr2, now) == 0 && cr2->loaded);
	cache_refresh_delete(cr2);
	/* a file that exists but cannot be opened: not loaded, not
	 * written over, tried again CR_LOAD_RETRY later (root opens it
	 * anyway: skipped then) */
	if(geteuid() != 0) {
		const char* keep = "; unbound cache-refresh v1\n; saved 1\n"
			"p.example. 1 1 0 2 2048 10 2999990 - 300 0 0 0\n";
		char got[256];
		size_t r;
		FILE* o = fopen(fname, "w");
		unit_assert(o);
		fputs(keep, o);
		fclose(o);
		unit_assert(chmod(fname, 0) == 0);
		cr2 = mkcr_warm(64, 7200);
		cache_refresh_set_file(cr2, cfg);
		ask(cr2, "q.example.", LDNS_RR_TYPE_A, now);
		clear_pending(cr2);
		unit_assert(cache_refresh_load(cr2, now) == 0);
		unit_assert(!cr2->loaded && cr2->load_retry == now +
			CR_LOAD_RETRY);
		unit_assert(!cr_save_due(cr2, now + CR_SAVE_EVERY + 1));
		unit_assert(cache_refresh_save(cr2, now + 1) == 0);
		unit_assert(chmod(fname, 0600) == 0);
		o = fopen(fname, "r");
		unit_assert(o);
		r = fread(got, 1, sizeof(got)-1, o);
		fclose(o);
		got[r] = 0;
		unit_assert(strcmp(got, keep) == 0);
		/* readable now, but not before the retry time */
		unit_assert(cache_refresh_load(cr2, now + CR_LOAD_RETRY - 1)
			== 0 && !cr2->loaded);
		unit_assert(cache_refresh_load(cr2, now + CR_LOAD_RETRY)
			== 1 && cr2->loaded && cr2->load_retry == 0);
		unit_assert(find(cr2, "p.example.", LDNS_RR_TYPE_A) &&
			find(cr2, "q.example.", LDNS_RR_TYPE_A));
		cache_refresh_delete(cr2);
		(void)unlink(fname);
	}
	/* a directory that does not exist: logged, not fatal */
	free(cfg->cache_refresh_file);
	cfg->cache_refresh_file = strdup("/nonexistent.unbound.dir/x");
	unit_assert(cfg->cache_refresh_file);
	cache_refresh_set_file(cr, cfg);
	unit_assert(cache_refresh_save(cr, now) == 0);
	/* a chroot prefix is stripped, a relative name goes under
	 * directory: */
	free(cfg->cache_refresh_file);
	cfg->cache_refresh_file = strdup("cr.txt");
	free(cfg->chrootdir);
	cfg->chrootdir = strdup("/var/chr");
	free(cfg->directory);
	cfg->directory = strdup("/var/chr/etc/unbound");
	unit_assert(cfg->cache_refresh_file && cfg->chrootdir &&
		cfg->directory);
	cache_refresh_set_file(cr, cfg);
	unit_assert(cr->state_file &&
		strcmp(cr->state_file, "/etc/unbound/cr.txt") == 0);
	free(cfg->cache_refresh_file);
	cfg->cache_refresh_file = strdup("");
	cache_refresh_set_file(cr, cfg);
	unit_assert(cr->state_file == NULL);
	config_delete(cfg);
	cache_refresh_delete(cr);
}

/** the option in the config file and through set_option */
static void
state_option_test(void)
{
	struct config_file* cfg = config_create();
	char fname[256];
	FILE* out;
	unit_show_feature("cache refresh file option");
	unit_assert(cfg);
	unit_assert(cfg->cache_refresh_file &&
		cfg->cache_refresh_file[0] == 0);
	unit_assert(config_set_option(cfg, "cache-refresh-file:", "a.txt"));
	unit_assert(strcmp(cfg->cache_refresh_file, "a.txt") == 0);
	config_delete(cfg);
	snprintf(fname, sizeof(fname), "/tmp/unbound.unittest.crconf.%u",
		(unsigned)getpid());
	out = fopen(fname, "w");
	unit_assert(out);
	fprintf(out, "server:\n\tcache-refresh: yes\n"
		"\tcache-refresh-file: \"state/cr.txt\"\n");
	fclose(out);
	cfg = config_create();
	unit_assert(cfg);
	unit_assert(config_read(cfg, fname, NULL));
	unit_assert(cfg->cache_refresh &&
		strcmp(cfg->cache_refresh_file, "state/cr.txt") == 0);
	config_delete(cfg);
	unlink(fname);
}

/** the counters, the useful asks and the summary line */
static void
summary_test(void)
{
	struct cache_refresh* cr = mkcr_warm(64, 7200);
	struct cr_stats st;
	struct cr_entry* e;
	char buf[1024], wbuf[256];
	size_t tracked;
	int state, factor, inflight, warn, i;
	long long over[3];
	time_t now = 4000000;
	unit_show_feature("cache refresh counters and summary");
	ask(cr, "u.example.", LDNS_RR_TYPE_A, now);
	clear_pending(cr);
	e = find(cr, "u.example.", LDNS_RR_TYPE_A);
	unit_assert(e);
	/* a successful refresh from the active tier, then an ask before
	 * the new expiry: useful once */
	e->deadline = now + 5;
	unit_assert(cr_slot_take(cr, e, now) >= 0);
	cr_note_issue(cr, e, 0, 0, now, (long long)now*1000, NULL);
	unit_assert(cr->slots[0].spare == 0);
	cache_refresh_done(cr, 0, cr->slots[0].gen, LDNS_RCODE_NOERROR,
		now + 1);
	unit_assert(e->flags & CRF_USEFUL);
	clear_pending(cr);
	e->deadline = now + 300;
	ask(cr, "u.example.", LDNS_RR_TYPE_A, now + 2);
	ask(cr, "u.example.", LDNS_RR_TYPE_A, now + 3);
	unit_assert(cr->st.useful_active == 1 && cr->st.useful_spare == 0);
	unit_assert(!(e->flags & CRF_USEFUL));
	clear_pending(cr);
	/* from the spare tier, asked only after the expiry: not useful */
	unit_assert(cr_slot_take(cr, e, now + 10) >= 0);
	cr_note_issue(cr, e, 0, 1, now + 10, (long long)(now+10)*1000, NULL);
	cache_refresh_done(cr, 0, cr->slots[0].gen, LDNS_RCODE_NOERROR,
		now + 11);
	unit_assert((e->flags & CRF_USEFUL) && (e->flags & CRF_USE_SPARE));
	clear_pending(cr);
	e->deadline = now + 20;
	ask(cr, "u.example.", LDNS_RR_TYPE_A, now + 30);
	unit_assert(cr->st.useful_spare == 0 && !(e->flags & CRF_USEFUL));
	unit_assert(cr->st.ok == 2 && cr->st.ok_spare == 1);
	/* an outcome after its slot was released */
	cache_refresh_done(cr, 0, 12345, LDNS_RCODE_NOERROR, now + 31);
	unit_assert(cr->st.late_outcome == 1);
	clear_pending(cr);

	/* reading the counters does not zero them; only a stats reset
	 * (worker_stats_clear) does, and it does not touch the summary
	 * period */
	cache_refresh_get_stats(cr, &st, &tracked, &state, &factor,
		&inflight);
	unit_assert(st.ok == 2 && tracked == 1 && inflight == 0);
	cache_refresh_get_stats(cr, &st, &tracked, &state, &factor,
		&inflight);
	unit_assert(st.ok == 2);
	cache_refresh_stats_reset(cr);
	cache_refresh_get_stats(cr, &st, &tracked, &state, &factor,
		&inflight);
	unit_assert(st.ok == 0 && cr->st.ok == 2);

	cr->sum_start = now - 3600;
	cr->st.sent += 100;
	cr->st.joined += 2;
	cr->st.ok += 90;
	cr->st.fail += 8;
	cr->st.timeout += 1;
	over[0] = 30; over[1] = 12; over[2] = 4;
	cache_refresh_stale_counts(cr, over);
	cr_summary_format(cr, now, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(strstr(buf, "cache-refresh: summary 3600 s: issued 98 "
		"joined 2 ") == buf);
	unit_assert(strstr(buf, " ok 92 (active 91 spare 1) kept 0 fail 8 "
		"(8.0%) timeout 1 "));
	unit_assert(strstr(buf, " useful active 1/91 spare 0/1 "));
	unit_assert(strstr(buf, " stale>10m 30 stale>1h 12 stale>2h 4 "
		"tracked 1/64 state running"));
	unit_assert(warn == 1);
	unit_assert(strcmp(wbuf, "cache-refresh: warning: 8.0% of "
		"refreshes failed in the last 3600 s (8 of 100)") == 0);
	/* the next period starts at zero */
	cache_refresh_summary(cr, now);
	unit_assert(cr->sum_start == now);
	over[0] = 31; over[1] = 12; over[2] = 4;
	cache_refresh_stale_counts(cr, over);
	cr->st.ok += 100;
	cr->st.fail += 5;
	cr_summary_format(cr, now + 60, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(strstr(buf, "summary 60 s: issued 0 "));
	unit_assert(strstr(buf, " fail 5 (4.8%) "));
	unit_assert(strstr(buf, " stale>10m 1 stale>1h 0 stale>2h 0 "));
	unit_assert(warn == 0 && wbuf[0] == 0);
	/* a reset of the worker counts (a stats command, or
	 * statistics-interval): counted from zero, then on */
	for(i=0; i<3; i++)
		over[i] = 2;
	cache_refresh_stale_counts(cr, over);
	cr_summary_format(cr, now + 60, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(strstr(buf, " stale>10m 3 stale>1h 2 stale>2h 2 "));
	for(i=0; i<3; i++)
		over[i] = 0;
	cache_refresh_stale_counts(cr, over);
	over[0] = 40;
	cache_refresh_stale_counts(cr, over);
	cr_summary_format(cr, now + 60, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(strstr(buf, " stale>10m 43 stale>1h 2 stale>2h 2 "));
	/* a reset between two ticks (worker_stats_clear samples just
	 * before it and feeds the zeros after it): nothing is lost, also
	 * when more is counted after the reset than before it */
	cache_refresh_summary(cr, now + 60);
	for(i=0; i<3; i++)
		over[i] = 0;
	over[0] = 40;
	cache_refresh_stale_counts(cr, over); /* a tick */
	over[0] = 90;
	cache_refresh_stale_counts(cr, over); /* before the reset */
	over[0] = 0;
	cache_refresh_stale_counts(cr, over); /* after the reset */
	over[0] = 60;
	cache_refresh_stale_counts(cr, over); /* the next tick */
	cr_summary_format(cr, now + 120, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(strstr(buf, " stale>10m 110 stale>1h 0 stale>2h 0 "));
	/* a reload that keeps the refresher: worker 0 and its mesh start
	 * again at zero, and every stale answer after it is counted, also
	 * when there are more than before it */
	{
		struct config_file* c2 = config_create();
		unit_assert(c2);
		cache_refresh_summary(cr, now + 120);
		over[0] = 3;
		cache_refresh_stale_counts(cr, over);
		cache_refresh_set_file(cr, c2); /* at the reload */
		over[0] = 10;
		cache_refresh_stale_counts(cr, over);
		cr_summary_format(cr, now + 130, buf, sizeof(buf), &warn,
			wbuf, sizeof(wbuf));
		unit_assert(strstr(buf, " stale>10m 13 stale>1h 0 "
			"stale>2h 0 "));
		config_delete(c2);
	}

	/* the warning threshold: more than 5 %, at least 20 finished */
	cache_refresh_summary(cr, now + 120);
	cr->st.ok += 95;
	cr->st.fail += 5;
	cr_summary_format(cr, now + 180, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(strstr(buf, " fail 5 (5.0%) ") && warn == 0);
	cr->st.ok -= 1;
	cr->st.fail += 1;
	cr_summary_format(cr, now + 180, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(strstr(buf, " fail 6 (6.0%) ") && warn == 1);
	unit_assert(strstr(wbuf, "(6 of 100)"));
	cache_refresh_summary(cr, now + 180);
	cr->st.ok += 949;
	cr->st.fail += 51;
	cr_summary_format(cr, now + 240, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(warn == 1 && strstr(wbuf, "(51 of 1000)"));
	/* the log levels (design 9.2): the summary at verbosity 1, the
	 * warning also at verbosity 0. The same period is logged twice */
	{
		FILE* lf = tmpfile();
		struct cr_stats b = cr->sum_base;
		long long sb[3];
		time_t ss = cr->sum_start;
		int v = verbosity;
		char lb[4096];
		char* sep;
		size_t r;
		unit_assert(lf);
		memcpy(sb, cr->stale_base, sizeof(sb));
		log_file(lf);
		verbosity = VERB_OPS;
		cache_refresh_summary(cr, now + 240);
		fflush(lf);
		fputs("--\n", lf);
		cr->sum_base = b;
		memcpy(cr->stale_base, sb, sizeof(sb));
		cr->sum_start = ss;
		verbosity = 0;
		cache_refresh_summary(cr, now + 240);
		verbosity = v;
		log_file(stderr);
		fflush(lf);
		rewind(lf);
		r = fread(lb, 1, sizeof(lb)-1, lf);
		fclose(lf);
		lb[r] = 0;
		sep = strstr(lb, "--\n");
		unit_assert(sep);
		*sep = 0;
		unit_assert(strstr(lb, "cache-refresh: summary "));
		unit_assert(strstr(lb, "warning: cache-refresh: warning: "));
		unit_assert(!strstr(sep + 3, "cache-refresh: summary "));
		unit_assert(strstr(sep + 3, "warning: cache-refresh: warning: "
			"5.1% of refreshes failed"));
	}
	cr->st.ok += 950;
	cr->st.fail += 50;
	cr_summary_format(cr, now + 300, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(warn == 0);
	/* too few to judge: all of 19 failed, no warning; of 20, one */
	cache_refresh_summary(cr, now + 300);
	cr->st.fail += CR_WARN_MIN_DONE - 1;
	cr_summary_format(cr, now + 310, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(warn == 0 && wbuf[0] == 0);
	cr->st.fail += 1;
	cr_summary_format(cr, now + 310, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	unit_assert(warn == 1);
	/* one group: the line ends at the state, no group fields */
	unit_assert(!strstr(buf, " groups "));
	/* a second group, open, whose refreshes fail (a VPN that is down):
	 * no warning, the default is clean; the group fields follow */
	cache_refresh_summary(cr, now + 310);
	{
		int g1 = cr_group_map(cr, 0x4711, NULL, 0, 0, now);
		unit_assert(g1 > 0);
		cr->grp[g1].br->state = CR_BR_OPEN;
		cr->st.ok += 100;
		cr->st.fail += 60;
		cr->st.done_group += 60;
		cr->st.fail_group += 60;
		cr->st.resumed += 1;
		cr_summary_format(cr, now + 370, buf, sizeof(buf), &warn,
			wbuf, sizeof(wbuf));
		unit_assert(warn == 0 && wbuf[0] == 0);
		unit_assert(strstr(buf, " fail 60 (37.5%) "));
		unit_assert(strstr(buf, " state running groups 2 open 1 "
			"group-fail 60 resumed 1"));
		/* the default's own failures still warn, out of its own
		 * outcomes */
		cr->st.fail += 10;
		cr_summary_format(cr, now + 370, buf, sizeof(buf), &warn,
			wbuf, sizeof(wbuf));
		unit_assert(warn == 1 && strstr(wbuf, "(10 of 110)"));
	}
	cache_refresh_delete(cr);
	/* no tick ran: no summary, no crash */
	cr = mkcr(16);
	cache_refresh_summary(cr, now);
	unit_assert(cr->sum_start == -1);
	cache_refresh_delete(cr);
}

/** restart sim: expiry of the answers fetched, by name index; corp
 * names 0..99, public names 100.. */
struct rsim {
	/** the refresher */
	struct cache_refresh* cr;
	/** expiry per name, 0 if not cached */
	time_t exp[200];
	/** first issue of a public name, 0 if none */
	time_t first_public;
	/** probes sent, of them corp names */
	int probes, probes_corp;
	/** corp refreshes sent */
	int corp_sent;
	/** public refreshes sent */
	int pub_sent;
};

/** index of a restart sim name, from its first label cN or pN */
static int
rsim_index(struct cr_entry* e)
{
	int i, v = 0;
	for(i=2; i<=(int)e->qname[0]; i++)
		v = v*10 + (e->qname[i] - '0');
	return (e->qname[1] == 'c') ? v : 100 + v;
}

/** one tick of the restart sim, as sim_tick; corp names SERVFAIL */
static void
rsim_tick(struct rsim* rs, time_t now, long long now_ms)
{
	struct cache_refresh* cr = rs->cr;
	struct cr_entry* e;
	int probe, spare;
	if(cr_clock_check(cr, now, now_ms) == 0 &&
		(now < cr->minute_start || now - cr->minute_start >= 60)) {
		if(cr->minute_allow > 0)
			cr_factor_minute(cr);
		cr->minute_start = now;
		cr->minute_count = 0;
		cr->minute_active = 0;
		cr->minute_late = 0;
		cr->minute_blocked = 0;
		cr->minute_allow = cr_rate_now(cr, now);
	}
	cr_slot_timeouts(cr, now);
	while((e = cr->pend_head) != NULL) {
		struct cr_peek pk;
		int i = rsim_index(e);
		cr_pend_remove(cr, e);
		if(e->where == CR_INFLIGHT)
			continue;
		cr_unfile(cr, e);
		memset(&pk, 0, sizeof(pk));
		if(rs->exp[i]) {
			pk.found = 1;
			pk.usable = rs->exp[i] > now;
			pk.ttl = rs->exp[i];
			pk.prefetch_ttl = rs->exp[i] - 360;
			pk.rcode = LDNS_RCODE_NOERROR;
		}
		cr_always_mark(cr, e);
		cr_classify(cr, e, &pk, now, 0);
	}
	cr_promote(cr, now);
	if(!cr_breaker_allows(cr, now, &probe) || !cr_gate_open(cr, now_ms))
		return;
	e = cr_pick(cr, now, probe, &spare);
	if(e) {
		int i = rsim_index(e), slot, corp = (i < 100);
		cr_unfile(cr, e);
		slot = cr_slot_take(cr, e, now);
		unit_assert(slot >= 0);
		if(probe) {
			cr->br.probe_slot = slot;
			cr->br.probe_gen = cr->slots[slot].gen;
			rs->probes++;
			if(corp)
				rs->probes_corp++;
		}
		cr_note_issue(cr, e, slot, spare, now, now_ms, NULL);
		if(corp)
			rs->corp_sent++;
		else {
			rs->pub_sent++;
			if(!rs->first_public)
				rs->first_public = now;
			rs->exp[i] = now + 3600;
		}
		(void)cache_refresh_done(cr, slot, cr->slots[slot].gen,
			corp ? LDNS_RCODE_SERVFAIL : LDNS_RCODE_NOERROR, now);
	}
}

/** a restart off the VPN: the state file's highest scores are VPN-only
 * names (cache-refresh-always) that now all fail, the public names come
 * below them. hist: give the loaded corp names the failure history
 * they had before the restart (what persisting it would do).
 * Returns the breaker openings; *first is when the first public name
 * went out after the start, *sent the public refreshes in 10 min */
static int
restart_offvpn_run(int ncorp, int hist, time_t* first, int* sent)
{
	struct cache_refresh* cr = mkcr_always(256, 7200);
	struct cr_load_info info;
	struct rsim rs;
	char* text;
	size_t tl = 65536, l;
	time_t t0 = 5000000, now;
	long long ms;
	int i, open;
	FILE* f;
	memset(&rs, 0, sizeof(rs));
	rs.cr = cr;
	text = (char*)malloc(tl);
	unit_assert(text);
	snprintf(text, tl, "; unbound cache-refresh v1\n; saved %lld\n",
		(long long)(t0 - 60));
	for(i=0; i<ncorp; i++) {
		l = strlen(text);
		snprintf(text + l, tl - l, "c%d.corp.test. 1 1 0 50 %u 60 %lld "
			"%lld 3600 %s\n", i, (unsigned)(200000 - i),
			(long long)(t0 - 120), (long long)(t0 - 900),
			hist ? "30 4 2" : "14 0 0");
	}
	for(i=0; i<40; i++) {
		l = strlen(text);
		snprintf(text + l, tl - l, "p%d.example. 1 1 0 20 %u 120 %lld "
			"%lld 3600 14 0 0\n", i, (unsigned)(100000 - i),
			(long long)(t0 - 120), (long long)(t0 - 900));
	}
	/* the start: one probe first, as worker_init arms the timer */
	cache_refresh_timer_started(cr, (long long)t0*1000 + 1000);
	f = state_text(text);
	free(text);
	unit_assert(cr_state_read(cr, f, t0, &info) == 1);
	fclose(f);
	unit_assert(info.loaded == ncorp + 40);
	for(ms = (long long)t0*1000 + 1000; ms < (long long)(t0+600)*1000;
		ms += 100) {
		now = (time_t)(ms/1000);
		rsim_tick(&rs, now, ms);
		/* the timer is armed for the next step: no clock jump */
		cr->armed_ms = ms + 100;
	}
	*first = rs.first_public ? rs.first_public - t0 : -1;
	*sent = rs.pub_sent;
	open = (int)cr->st.backoff;
	printf("\trestart off the VPN, %d corp names%s: %d openings, "
			"%d probes (%d corp), first public name after %d s, "
			"%d public and %d corp refreshes in 10 min\n", ncorp,
			hist ? " (dead in the file)" : "", open, rs.probes,
			rs.probes_corp, (int)*first, rs.pub_sent, rs.corp_sent);
	cache_refresh_delete(cr);
	return open;
}

/** a restart off the VPN: the probe is a public name, and the failure
 * state from the file keeps the VPN-only names from opening the
 * breaker */
static void
restart_offvpn_test(void)
{
	time_t first;
	int sent;
	unit_show_feature("cache refresh restart off the VPN");
	/* no history (on the VPN before the restart): the first probe is
	 * a public name, not the top-scored VPN-only one */
	unit_assert(restart_offvpn_run(12, 0, &first, &sent) <= 2);
	unit_assert(first == 1 && sent == 40);
	/* dead in the file: they never count, one probe, no pause */
	unit_assert(restart_offvpn_run(12, 1, &first, &sent) == 0);
	unit_assert(first == 1 && sent == 40);
	(void)restart_offvpn_run(40, 0, &first, &sent);
	unit_assert(first == 1);
	unit_assert(restart_offvpn_run(40, 1, &first, &sent) == 0);
	unit_assert(first == 1 && sent == 40);
}

/* ---------------- changes of the network (design 36) ---------------- */

/** a refresher with the groups corp.test. and corp2.test. beside the
 * default, and what its tick needs */
struct net_env {
	/** config */
	struct config_file* cfg;
	/** environment */
	struct module_env env;
	/** no modules */
	struct module_stack stack;
	/** the refresher */
	struct cache_refresh* cr;
	/** the two groups */
	struct cr_group* g, *g2;
	/** their numbers */
	int g1, gi2;
	/** the time */
	time_t now;
	/** the time, for the tick */
	struct timeval tv;
};

/** set up; nothing is issued: there are no in-flight slots to use */
static void
net_start(struct net_env* n, time_t now)
{
	struct iter_upstream up;
	memset(n, 0, sizeof(*n));
	n->now = now;
	n->cfg = config_create();
	unit_assert(n->cfg);
	grp_zone(&n->cfg->forwards, ".", "216.0.0.1", NULL, NULL, 0);
	grp_zone(&n->cfg->forwards, "corp.test.", "192.0.2.53", NULL, NULL, 1);
	grp_zone(&n->cfg->forwards, "corp2.test.", "192.0.2.54", NULL, NULL,
		0);
	grp_env(&n->env, n->cfg);
	n->cr = mkcr_warm(64, 3600);
	n->env.cfg = n->cfg;
	n->env.cache_refresh = n->cr;
	n->env.msg_cache = slabhash_create(1, 4, 1024*1024,
		msgreply_sizefunc, query_info_compare, query_entry_delete,
		reply_info_delete, NULL);
	unit_assert(n->env.msg_cache);
	n->env.now = &n->now;
	n->env.now_tv = &n->tv;
	/* every query is dropped by the mesh: it is full */
	n->env.mesh = mesh_create(&n->stack, &n->env);
	unit_assert(n->env.mesh);
	n->env.mesh->max_reply_states = 0;
	n->cr->loaded = 1;
	n->cr->set.max_inflight = 0;
	n->cr->set.idle = 1000000;
	grp_up(&n->env, "v.corp.test.", &up);
	n->g1 = cr_group_map(n->cr, up.key, up.zone, up.zone_len, 0, now);
	grp_up(&n->env, "v.corp2.test.", &up);
	n->gi2 = cr_group_map(n->cr, up.key, up.zone, up.zone_len, 0, now);
	n->g = &n->cr->grp[n->g1];
	n->g2 = &n->cr->grp[n->gi2];
	unit_assert(n->g1 > 0 && n->gi2 > 0 && n->g1 != n->gi2);
}

/** clean up */
static void
net_stop(struct net_env* n)
{
	clear_pending(n->cr);
	mesh_delete(n->env.mesh);
	cache_refresh_delete(n->cr);
	slabhash_delete(n->env.msg_cache);
	adb_regex_scratch_delete(n->env.adblock_scratch);
	grp_env_free(&n->env);
	config_delete(n->cfg);
}

/** a tick at time t, on time: no clock jump */
static void
net_tick(struct net_env* n, time_t t)
{
	n->now = t;
	n->tv.tv_sec = t;
	n->cr->last_tick = t - 1;
	n->cr->last_client = t;
	n->cr->armed_ms = (long long)t*1000;
	n->cr->armed_s = t;
	(void)cache_refresh_tick(n->cr, &n->env, NULL);
}

/** a name that the refresher fetches, parked, with no failure. Its answer
 * expired long ago */
static struct cr_entry*
net_name(struct net_env* n, const char* name, int gi)
{
	struct cr_entry* e = grp_entry(n->cr, name, gi, n->now);
	cr_unfile(n->cr, e);
	e->hits = 10;
	e->ttl_full = 60;
	e->deadline = n->now - 100;
	e->flags |= CRF_SEEN_STALE;
	setfails(e, 0);
	e->fail_epochs = 0;
	return e;
}

/** file e, in no tree, as a warm refresh whose turn has come */
static void
net_spare(struct net_env* n, struct cr_entry* e)
{
	unit_assert(e->where == CR_NONE);
	e->cls = CR_CLS_OTHER;
	e->rank = e->score;
	e->spare_since = n->now;
	e->node.key = e;
	unit_assert(rbtree_insert(CR_GRP_T(n->cr, e)->spare, &e->node));
	e->where = CR_SPARE;
}

/** e is sent; the slot */
static int
net_send(struct net_env* n, struct cr_entry* e, int probe)
{
	struct cr_group* g = CR_GRP_T(n->cr, e);
	int slot;
	cr_unfile(n->cr, e);
	slot = cr_slot_take(n->cr, e, n->now);
	unit_assert(slot >= 0);
	unit_assert(!n->cr->slots[slot].replied && !n->cr->slots[slot].fwd &&
		!n->cr->slots[slot].timed);
	n->cr->slots[slot].asked = 1;
	if(probe) {
		g->br->probe_slot = slot;
		g->br->probe_gen = n->cr->slots[slot].gen;
	}
	return slot;
}

/** the refresh in a slot ends with rcode */
static void
net_done(struct net_env* n, int slot, int rcode)
{
	(void)cache_refresh_done(n->cr, slot, n->cr->slots[slot].gen, rcode,
		n->now);
	clear_pending(n->cr);
}

/** half-open after a pause, the last one was the one of k-1 */
static void
net_paused(struct net_env* n, struct cr_group* g, int k)
{
	g->br->state = CR_BR_HALF_OPEN;
	g->br->from_open = 1;
	g->br->ramp_after = 1;
	g->br->probe_slot = -1;
	g->br->k = k;
	g->br->since = n->now - 1000;
}

/** A9: no reply at all is the fault of the network, not of the name,
 * unless the servers answered someone else meanwhile */
static void
net_silent_test(void)
{
	struct net_env n;
	struct cr_entry* e, *p, *d;
	struct crq q;
	int i, slot;
	uint32_t gen;
	char nm[32];
	unit_show_feature("cache refresh no reply at all, the network's fault");
	net_start(&n, 50000);
	e = net_name(&n, "e.corp.test.", n.g1);
	p = net_name(&n, "p.example.com.", CR_GROUP_DEFAULT);
	/* closed: by its outcome and by the slot deadline. It counts for the
	 * pause, the name has a failure, but comes no closer to being dead */
	for(i=0; i<2; i++) {
		setfails(e, 0);
		n.g->br->epoch++;
		slot = net_send(&n, e, 0);
		if(i == 0)
			net_done(&n, slot, LDNS_RCODE_SERVFAIL);
		else {
			n.now += CR_SLOT_DEADLINE;
			cr_slot_timeouts(n.cr, n.now);
		}
		unit_assert(e->fail_epochs == 0 && e->fails == 1 &&
			(e->flags & CRF_RFAIL) && e->where == CR_DUE);
		unit_assert(n.g->br->consec == i+1 && n.g->fail == (size_t)i+1);
	}
	/* again in the same epoch: the name counts once, as before */
	slot = net_send(&n, e, 0);
	net_done(&n, slot, LDNS_RCODE_SERVFAIL);
	unit_assert(n.g->br->consec == 2 && e->fail_epochs == 0);
	/* five names open the group; not one of them is charged */
	for(i=0; i<3; i++) {
		struct cr_entry* x;
		snprintf(nm, sizeof(nm), "x%d.corp.test.", i);
		x = net_name(&n, nm, n.g1);
		unit_assert(n.g->br->state == CR_BR_CLOSED);
		slot = net_send(&n, x, 0);
		net_done(&n, slot, LDNS_RCODE_SERVFAIL);
		unit_assert(x->fail_epochs == 0);
	}
	unit_assert(n.g->br->state == CR_BR_OPEN && n.g->br->k == 1);
	/* the probe of a name that is not dead, with a failure history:
	 * silent doubles the pause, every time, and the name is not charged */
	for(i=1; i<5; i++) {
		net_paused(&n, n.g, i);
		unit_assert(e->flags & CRF_RFAIL);
		slot = net_send(&n, e, 1);
		net_done(&n, slot, LDNS_RCODE_SERVFAIL);
		unit_assert(n.g->br->state == CR_BR_OPEN && n.g->br->k == i+1);
		unit_assert(n.g->br->until - n.now >= (30 << i) * 8 / 10 &&
			n.g->br->until - n.now <= (30 << i) * 12 / 10);
		unit_assert(e->fail_epochs == 0 && !cr_entry_dead(e));
	}
	/* the same with a reply (an error): the last pause again (A3), and
	 * the name is charged: dead after CR_DEAD_EPOCHS of them (A2) */
	for(i=0; i<CR_DEAD_EPOCHS; i++) {
		unit_assert(!cr_entry_dead(e));
		net_paused(&n, n.g, 3);
		slot = net_send(&n, e, 1);
		gen = n.cr->slots[slot].gen;
		cache_refresh_replied(n.cr, slot, gen+1, n.now);
		unit_assert(!n.cr->slots[slot].replied);
		cache_refresh_replied(n.cr, slot, gen, n.now);
		unit_assert(n.cr->slots[slot].replied &&
			n.g->heard == n.now);
		net_done(&n, slot, LDNS_RCODE_SERVFAIL);
		unit_assert(n.g->br->state == CR_BR_OPEN && n.g->br->k == 3);
		unit_assert(e->fail_epochs == i+1);
	}
	unit_assert(cr_entry_dead(e));
	/* a silent probe of a dead name: no pause, as with a reply */
	d = mkdead(n.cr, "d.corp.test.", n.g1, n.now-500, n.now);
	net_paused(&n, n.g, 3);
	i = (int)n.g->opens;
	n.now += 100;
	slot = dead_slot(n.cr, d, n.now);
	net_done(&n, slot, LDNS_RCODE_SERVFAIL);
	unit_assert(n.g->br->state == CR_BR_HALF_OPEN && n.g->br->k == 3 &&
		(int)n.g->opens == i && n.g->br->probe_slot == -1);
	/* the servers answered someone else: in the second it was sent does
	 * not count (it may have been before), later does */
	for(i=0; i<3; i++) {
		setfails(e, 0);
		e->fail_epochs = 0;
		n.g->br->state = CR_BR_CLOSED;
		n.g->br->consec = 0;
		slot = net_send(&n, e, 0);
		n.g->heard = n.now + i - 1;
		net_done(&n, slot, LDNS_RCODE_SERVFAIL);
		unit_assert(e->fail_epochs == (i == 2 ? 1 : 0));
	}
	/* who writes that: a client's lookup of a name of the group, whatever
	 * the state; for the default group only its own refreshes */
	n.g->heard = 0;
	n.g->br->state = CR_BR_CLOSED;
	mkq(&q, "e.corp.test.", LDNS_RR_TYPE_A);
	unit_assert(!cache_refresh_answered(n.cr, &q.qi, BIT_RD, n.now));
	unit_assert(n.g->heard == n.now && n.g2->heard == 0);
	mkq(&q, "p.example.com.", LDNS_RR_TYPE_A);
	(void)cache_refresh_answered(n.cr, &q.qi, BIT_RD, n.now);
	unit_assert(n.cr->grp[0].heard == 0);
	/* the default group: silence is the network's fault only when "." is
	 * forwarded; iterating, every name has servers of its own */
	for(i=0; i<3; i++) {
		setfails(p, 0);
		p->fail_epochs = 0;
		n.cr->br.consec = 0;
		slot = net_send(&n, p, 0);
		n.cr->slots[slot].fwd = (i > 0);
		n.cr->grp[0].heard = (i == 2 ? n.now + 1 : 0);
		net_done(&n, slot, LDNS_RCODE_SERVFAIL);
		unit_assert(p->fail_epochs == (i == 1 ? 0 : 1));
		unit_assert(n.cr->br.consec == 1);
	}
	net_stop(&n);
}

/** a backward step of the clock: what the rules for the network compare with
 * the time moves with it, whatever the state */
static void
net_clock_back_test(void)
{
	struct net_env n;
	struct cr_entry* e;
	int s, slot;
	unit_show_feature("cache refresh network stamps and a clock step back");
	net_start(&n, 50000);
	e = net_name(&n, "e.corp.test.", n.g1);
	(void)net_name(&n, "p.example.com.", CR_GROUP_DEFAULT);
	for(s=0; s<4; s++) {
		static const int st[4] = { CR_BR_CLOSED, CR_BR_OPEN,
			CR_BR_HALF_OPEN, CR_BR_RAMP };
		n.g->br->state = st[s];
		n.cr->br.state = st[s];
		n.g->br->ramp_start = n.now - 10;
		n.cr->br.ramp_start = n.now - 20;
		n.g->heard = n.now - 5;
		n.cr->grp[0].heard = n.now - 6;
		n.cr->last_tick = n.now;
		n.now -= 5000;
		unit_assert(cr_clock_check(n.cr, n.now, (long long)n.now*1000)
			== -1);
		unit_assert(n.g->br->ramp_start == n.now - 10 &&
			n.cr->br.ramp_start == n.now - 20);
		unit_assert(n.g->heard == n.now - 5 &&
			n.cr->grp[0].heard == n.now - 6);
	}
	/* so a silent failure after the step is still silent, and the pauses
	 * of a closed group start over 15 minutes after its recovery */
	n.g->br->state = CR_BR_CLOSED;
	n.cr->br.state = CR_BR_CLOSED;
	slot = net_send(&n, e, 0);
	net_done(&n, slot, LDNS_RCODE_SERVFAIL);
	unit_assert(e->fail_epochs == 0);
	n.g->br->k = 4;
	n.g->br->ramp_start = n.now - 100;
	n.cr->last_tick = n.now;
	n.now -= 5000;
	unit_assert(cr_clock_check(n.cr, n.now, (long long)n.now*1000) == -1);
	net_tick(&n, n.now + 799);
	unit_assert(n.g->br->k == 4);
	net_tick(&n, n.now + 1);
	unit_assert(n.g->br->k == 0);
	net_stop(&n);
}

/** an outage of group g, or an event without one, ends: how it began */
enum net_begin {
	net_outage = 0, net_outage_reload, net_wake, net_quiet, net_start_up,
	net_reload
};

/** group g is half-open for the reason given */
static void
net_begin(struct net_env* n, enum net_begin how)
{
	struct cr_breaker* b = n->g->br;
	b->state = CR_BR_CLOSED;
	b->from_open = 0;
	b->ramp_after = 0;
	b->probe_slot = -1;
	b->k = 0;
	n->cr->br.state = CR_BR_CLOSED;
	n->g->sweep = 0;
	if(how == net_outage || how == net_outage_reload) {
		b->state = CR_BR_OPEN;
		b->since = n->now - 100;
		b->until = n->now;
	}
	if(how == net_wake) {
		n->cr->last_tick = n->now - 1000;
		n->cr->armed_ms = (long long)(n->now - 999)*1000;
		unit_assert(cr_clock_check(n->cr, n->now,
			(long long)n->now*1000) == 1);
	} else if(how == net_quiet) {
		n->cr->quiet_on = 1;
		n->cr->quiet_since = n->now - 1000;
		(void)ask(n->cr, "p.example.com.", LDNS_RR_TYPE_A, n->now);
		clear_pending(n->cr);
	} else if(how != net_outage) {
		if(how != net_start_up)
			cache_refresh_reload(n->cr, 0, n->now);
		cache_refresh_timer_started(n->cr, (long long)n->now*1000);
	} else {
		int probe;
		unit_assert(cr_group_allows(n->cr, n->g, n->now,
			(long long)n->now*1000, &probe) && probe);
	}
	unit_assert(b->state == CR_BR_HALF_OPEN);
}

/** one run: how the probe came about, and the settings. var 1 is
 * cache-refresh-refill 0, var 2 also no warm tier */
static void
net_sweep_run(enum net_begin how, int var)
{
	struct net_env n;
	struct cr_entry* lo, *mid, *hi, *fresh, *fb, *dead, *fly, *blk, *once,
		*pub, *warm, *pr, *other, *e, *back;
	rbnode_type* node;
	int slot, i, want = (how <= net_quiet);
	net_start(&n, 50000);
	if(var >= 1)
		n.cr->set.refill = 0;
	if(var == 2)
		n.cr->set.warm = 0;
	pr = net_name(&n, "probe.corp.test.", n.g1);
	pub = net_name(&n, "p.example.com.", CR_GROUP_DEFAULT);
	lo = net_name(&n, "lo.corp.test.", n.g1);
	mid = net_name(&n, "mid.corp.test.", n.g1);
	hi = net_name(&n, "hi.corp.test.", n.g1);
	warm = net_name(&n, "warm.corp.test.", n.g1);
	fresh = net_name(&n, "fresh.corp.test.", n.g1);
	fb = net_name(&n, "fb.corp.test.", n.g1);
	fly = net_name(&n, "fly.corp.test.", n.g1);
	blk = net_name(&n, "blk.corp.test.", n.g1);
	once = net_name(&n, "once.corp.test.", n.g1);
	back = net_name(&n, "back.corp.test.", n.g1);
	other = net_name(&n, "o.corp2.test.", n.gi2);
	dead = mkdead(n.cr, "dead.corp.test.", n.g1, n.now-500, n.now);
	net_begin(&n, how);
	lo->score = 2000; mid->score = 5000; hi->score = 9000;
	warm->score = 7000; fb->score = 1000; back->score = 3000;
	fresh->deadline = fb->deadline = n.now + 500;
	/* one answer of the fallback, asked for once */
	fb->flags |= CRF_FALLBACK;
	fb->hits = 1;
	once->hits = 1;
	blk->flags |= CRF_BLOCKED;
	dead->retry_at = fresh->retry_at = n.now + 600;
	slot = net_send(&n, fly, 0);
	/* one waits in the spare tree already, one for its backoff */
	net_spare(&n, warm);
	unit_assert(warm->cls == CR_CLS_OTHER);
	setfails(back, 3);
	back->retry_at = back->tkey = n.now + 800;
	cr_file_t(n.cr, back, CR_DUE);
	grp_refresh(n.cr, pr, LDNS_RCODE_NOERROR, 1, n.now);
	pr->deadline = n.now + 60;
	unit_assert(n.g->br->state == (want ? CR_BR_RAMP :
		CR_BR_CLOSED));
	unit_assert(n.g->sweep == want && n.g2->sweep == 0);
	net_tick(&n, n.now);
	unit_assert(n.g->sweep == 0);
	if(!want) {
		/* a start, a reload with no outage: as before */
		unit_assert(lo->where == CR_NONE &&
			hi->where == CR_NONE &&
			back->retry_at == n.now + 800 &&
			!(back->flags & CRF_REFILL_EV));
		net_done(&n, slot, -1);
		net_stop(&n);
		return;
	}
	/* the highest score first, the one with an answer of the
	 * fallback too, though fresh and asked once */
	i = 0;
	RBTREE_FOR(node, rbnode_type*, n.g->spare) {
		struct cr_entry* w[6];
		w[0] = hi; w[1] = warm; w[2] = mid; w[3] = back;
		w[4] = lo; w[5] = fb;
		e = (struct cr_entry*)node->key;
		unit_assert(i < 6 && e == w[i]);
		unit_assert(e->cls == CR_CLS_REFILL &&
			e->where == CR_SPARE && e->retry_at == 0 &&
			(e->flags & CRF_REFILL_EV));
		i++;
	}
	unit_assert(i == 6 && n.cr->pend_head == NULL);
	/* left as they are; the backoff of a fresh one is over */
	unit_assert(fresh->where == CR_NONE && fresh->retry_at == 0);
	unit_assert(dead->where == CR_NONE &&
		dead->retry_at == n.now + 600);
	unit_assert(fly->where == CR_INFLIGHT &&
		!(fly->flags & CRF_REFILL_EV));
	unit_assert(blk->where == CR_NONE && once->where == CR_NONE);
	unit_assert(pub->where == CR_NONE && other->where == CR_NONE);
	net_done(&n, slot, -1);
	net_stop(&n);
}

/** the names of a group whose answer expired in an outage are fetched again
 * after it */
static void
net_sweep_test(void)
{
	struct net_env n;
	struct cr_entry* pub, *pr;
	struct crq q;
	int how, var, i;
	unit_show_feature("cache refresh fetches a group after an outage");
	for(how=net_outage; how<=net_reload; how++)
		for(var=0; var<3; var++)
			net_sweep_run((enum net_begin)how, var);
	/* the default group is never swept */
	net_start(&n, 50000);
	pr = net_name(&n, "probe.example.com.", CR_GROUP_DEFAULT);
	pub = net_name(&n, "p.example.com.", CR_GROUP_DEFAULT);
	net_paused(&n, &n.cr->grp[0], 2);
	grp_refresh(n.cr, pr, LDNS_RCODE_NOERROR, 1, n.now);
	unit_assert(n.cr->br.state == CR_BR_RAMP && !n.cr->grp[0].sweep);
	net_tick(&n, n.now);
	unit_assert(pub->where == CR_NONE);
	net_stop(&n);
	/* a name that still waits behind a full round of the drain, and was
	 * to be looked at again: the sweep takes it off that list */
	net_start(&n, 50000);
	n.cr->max_names = 2*CR_DRAIN_PER_TICK;
	pr = net_name(&n, "late.corp.test.", n.g1);
	(void)ask(n.cr, "late.corp.test.", LDNS_RR_TYPE_A, n.now);
	mkq(&q, "late.corp.test.", LDNS_RR_TYPE_A);
	cache_refresh_fell_back(n.cr, &q.qi, BIT_RD);
	pr->flags |= CRF_RECHECK;
	for(i=0; i<CR_DRAIN_PER_TICK; i++) {
		char nm[32];
		snprintf(nm, sizeof(nm), "n%d.example.com.", i);
		(void)ask(n.cr, nm, LDNS_RR_TYPE_A, n.now);
	}
	unit_assert(pr->flags & CRF_PENDING);
	n.g->sweep = 1;
	net_tick(&n, n.now);
	unit_assert(pr->where == CR_SPARE && !n.cr->pend_head &&
		!(pr->flags & (CRF_PENDING|CRF_RECHECK)));
	net_stop(&n);
}

/** a group slot that is used for another upstream starts clean */
static void
net_group_reuse_test(void)
{
	struct net_env n;
	int gi;
	unit_show_feature("cache refresh reused group, network state");
	net_start(&n, 50000);
	n.g->heard = n.now + 100;
	n.g->sweep = 1;
	cr_groups_reclaim(n.cr);
	unit_assert(!n.g->used && !n.g2->used);
	gi = cr_group_map(n.cr, 0x4321, NULL, 0, 0, n.now);
	unit_assert(gi == n.g1 || gi == n.gi2);
	gi = cr_group_map(n.cr, 0x4322, NULL, 0, 0, n.now);
	unit_assert(gi == n.g1 || gi == n.gi2);
	unit_assert(n.g->used && n.g->heard == 0 && n.g->sweep == 0);
	net_stop(&n);
}

/** unbound-control flush_infra all: which groups are probed at once */
static void
net_flushed_test(void)
{
	struct net_env n;
	struct cr_entry* e;
	struct cr_breaker* b, *b0;
	int i, slot, probe;
	uint32_t gen;
	unit_show_feature("cache refresh after the server state is flushed");
	net_start(&n, 50000);
	e = net_name(&n, "e.corp.test.", n.g1);
	(void)net_name(&n, "p.example.com.", CR_GROUP_DEFAULT);
	b = n.g->br;
	b0 = &n.cr->br;
	/* paused: a probe now, and the pauses start over. The default too, but
	 * it has no probe of a name that is not due */
	b->state = b0->state = CR_BR_OPEN;
	b->until = b0->until = n.now + 700;
	b->since = b0->since = n.now - 900;
	b->k = b0->k = 6;
	n.g->dead_look = n.now + CR_DEAD_WAIT;
	unit_assert(cache_refresh_servers_flushed(n.cr, n.now) == 2);
	unit_assert(b->state == CR_BR_HALF_OPEN && b->k == 0 && b->from_open &&
		b->ramp_after && b->since == n.now - 900);
	unit_assert(b0->state == CR_BR_HALF_OPEN && b0->k == 0 &&
		b0->from_open && b0->ramp_after);
	unit_assert(n.g->dead_wake == 1 && n.g->dead_look == 0 &&
		!n.cr->grp[0].dead_wake);
	unit_assert(cr_group_allows(n.cr, n.g, n.now, (long long)n.now*1000,
		&probe) && probe);
	/* the other group was not paused, and no refresh of it failed */
	unit_assert(n.g2->br->state == CR_BR_CLOSED && !n.g2->dead_wake);
	/* a probe in flight goes on, and it is the only one, however often the
	 * command comes. Its failure opens the shortest pause */
	slot = net_send(&n, e, 1);
	gen = n.cr->slots[slot].gen;
	for(i=0; i<3; i++) {
		b->k = 5;
		cache_refresh_servers_flushed(n.cr, n.now);
		unit_assert(b->state == CR_BR_HALF_OPEN && b->k == 0 &&
			b->probe_slot == slot && b->probe_gen == gen &&
			n.cr->slots[slot].gen == gen && n.cr->inflight == 1);
		unit_assert(!cr_group_allows(n.cr, n.g, n.now,
			(long long)n.now*1000, &probe));
	}
	net_done(&n, slot, LDNS_RCODE_SERVFAIL);
	unit_assert(b->state == CR_BR_OPEN && b->k == 1 &&
		b->until <= n.now + 36);
	/* closed or ramping, not paused: only when its last refresh failed,
	 * also when that is recorded as behind a CNAME only (i 4 and 5), and
	 * not the default. Otherwise nothing changes */
	for(i=0; i<6; i++) {
		int fail = (i/2 == 1), hop = (i/2 == 2);
		b->state = b0->state = (i%2) ? CR_BR_RAMP : CR_BR_CLOSED;
		b->from_open = 0;
		b->k = b0->k = 3;
		b->ring = b0->ring = 2 | fail;
		b->ring_new = 2;
		b->ring_n = b0->ring_n = 4;
		b->consec = b0->consec = fail;
		b->hop_fail = b0->hop_fail = hop;
		n.g->dead_wake = 0;
		n.g->dead_look = n.now + 7;
		cache_refresh_servers_flushed(n.cr, n.now);
		unit_assert(b0->state == ((i%2) ? CR_BR_RAMP : CR_BR_CLOSED) &&
			b0->k == 3 && b0->consec == fail && b0->ring_n == 4);
		if(fail || hop) {
			unit_assert(b->state == CR_BR_HALF_OPEN && b->k == 0 &&
				!b->from_open && b->ramp_after &&
				!b->consec && !b->hop_fail &&
				n.g->dead_wake == 1 && n.g->dead_look == 0);
			continue;
		}
		unit_assert(b->state == b0->state && b->k == 3 &&
			b->ring == 2 && b->ring_new == 2 && b->ring_n == 4);
		unit_assert(!n.g->dead_wake && n.g->dead_look == n.now + 7);
	}
	b0->hop_fail = 0;
	/* a failure behind the CNAME of a name sets that, the next success of
	 * the group ends it: then the group is passed by */
	b->state = CR_BR_CLOSED;
	slot = net_send(&n, e, 0);
	n.cr->slots[slot].ochain = 1;
	n.cr->slots[slot].okey = 0x99;
	n.cr->slots[slot].hop = 1;
	net_done(&n, slot, LDNS_RCODE_SERVFAIL);
	unit_assert(b->state == CR_BR_CLOSED && !b->consec && b->hop_fail);
	slot = net_send(&n, e, 0);
	net_done(&n, slot, LDNS_RCODE_NOERROR);
	unit_assert(b->state == CR_BR_CLOSED && !b->consec && !b->hop_fail);
	cache_refresh_servers_flushed(n.cr, n.now);
	unit_assert(b->state == CR_BR_CLOSED);
	/* nothing is sent in a quiet pause, also after the command */
	n.cr->quiet_on = 1;
	b->state = CR_BR_OPEN;
	cache_refresh_servers_flushed(n.cr, n.now);
	unit_assert(n.cr->quiet_on && b->state == CR_BR_HALF_OPEN);
	unit_assert(!cr_group_allows(n.cr, n.g, n.now, (long long)n.now*1000,
		&probe));
	n.cr->quiet_on = 0;
	/* one that only waits for its first refresh since a start was not
	 * paused: not counted for the log */
	b0->state = CR_BR_CLOSED;
	b0->consec = 0;
	cr_breaker_half_open_t(n.cr, CR_GROUP_DEFAULT, n.now);
	b->state = CR_BR_CLOSED;
	b->consec = 0;
	unit_assert(cache_refresh_servers_flushed(n.cr, n.now) == 0);
	unit_assert(b0->state == CR_BR_HALF_OPEN);
	net_stop(&n);
}

/** the timed probe (A8): which name, how it is sent, what its failure does */
static void
net_timed_probe_test(void)
{
	struct net_env n;
	struct cr_entry* a, *b, *d, *r, *e;
	struct local_zones* zones = local_zones_create();
	int i, j, slot, spare, isprobe;
	int allowed[CR_GROUPS], probe[CR_GROUPS];
	unit_show_feature("cache refresh timed probe, a name not due");
	unit_assert(zones);
	net_start(&n, 50000);
	memset(allowed, 0, sizeof(allowed));
	memset(probe, 0, sizeof(probe));
	allowed[n.g1] = probe[n.g1] = 1;
	a = net_name(&n, "a.corp.test.", n.g1);
	b = net_name(&n, "b.corp.test.", n.g1);
	d = mkdead(n.cr, "d.corp.test.", n.g1, n.now-9000, n.now);
	a->fail_time = n.now - 300;
	b->fail_time = n.now - 400;
	/* after a pause: one that is not dead, the oldest failure first, also
	 * when the interval of the dead ones is over, and at once */
	net_paused(&n, n.g, 2);
	for(i=0; i<3; i++) {
		n.g->dead_next = (i == 1 ? n.now + 800 : 0);
		n.g->dead_wake = (i == 2);
		unit_assert(cr_dead_due(n.g) <= n.now);
		e = cr_pick_groups(n.cr, n.now, allowed, probe, &spare,
			&isprobe);
		unit_assert(e == b && isprobe == CR_PROBE_DEAD);
	}
	n.g->dead_wake = 0;
	b->fail_time = n.now;
	unit_assert(cr_dead_pick(n.cr, n.g, n.now) == a);
	/* one that is due comes before it, as an ordinary probe */
	r = net_name(&n, "r.corp.test.", n.g1);
	r->fail_time = n.now;
	net_spare(&n, r);
	e = cr_pick_groups(n.cr, n.now, allowed, probe, &spare, &isprobe);
	unit_assert(e == r && isprobe == 1);
	cr_unfile(n.cr, r);
	/* after a start: a parked one is left alone */
	cr_breaker_half_open_t(n.cr, n.g1, n.now);
	n.g->dead_next = 0;
	unit_assert(cr_pick_groups(n.cr, n.now, allowed, probe, &spare,
		&isprobe) == NULL);
	unit_assert(n.g->dead_look == n.now + CR_DEAD_WAIT);
	/* the only ones that are not dead are being looked at, or in flight:
	 * they count, though they cannot be fetched now. No dead one, at a
	 * wake, after a pause or at the interval. The same with an answer of
	 * the fallback, which alone would make it a candidate (j 2, 3) */
	setfails(r, 2); r->fail_epochs = CR_DEAD_EPOCHS;
	setfails(a, 2); a->fail_epochs = CR_DEAD_EPOCHS;
	for(j=0; j<4; j++) {
		slot = -1;
		if(j >= 2)
			b->flags |= CRF_FALLBACK;
		if((j&1) == 0)
			b->flags |= CRF_BUSY;
		else	slot = net_send(&n, b, 0);
		for(i=0; i<3; i++) {
			net_paused(&n, n.g, 2);
			n.g->br->from_open = (i == 1);
			n.g->dead_wake = (i == 2);
			n.g->dead_next = n.g->dead_look = 0;
			unit_assert(cr_dead_pick(n.cr, n.g, n.now) == NULL);
			unit_assert(n.g->dead_look == n.now + CR_DEAD_WAIT);
		}
		b->flags &= ~CRF_BUSY;
		if(slot >= 0)
			net_done(&n, slot, -1);
		b->flags &= ~CRF_FALLBACK;
	}
	/* one that is dead too does not count while it is looked at */
	setfails(b, 2); b->fail_epochs = CR_DEAD_EPOCHS;
	b->flags |= CRF_BUSY;
	n.g->dead_look = 0;
	unit_assert(cr_dead_pick(n.cr, n.g, n.now) == d);
	b->flags &= ~CRF_BUSY;
	/* how it is sent: one that is not dead as an ordinary lookup, the
	 * interval of the dead ones does not start, and a fresh answer is no
	 * reason to leave it. The mesh drops both here, the wake is put back */
	setfails(a, 1); a->fail_epochs = 1;
	a->fail_time = 0;
	for(i=0; i<2; i++) {
		size_t dropped = n.cr->st.dropped;
		net_paused(&n, n.g, 2);
		n.g->dead_wake = 1;
		n.g->dead_next = n.now + 300;
		n.g->dead_look = 0;
		e = dead_try(n.cr, &n.env, zones, n.g, n.now);
		unit_assert(e == (i ? d : a));
		unit_assert(n.cr->st.dropped == dropped+1 &&
			n.cr->slots[0].gen == 0);
		unit_assert(n.cr->slots[0].dead == i &&
			n.cr->slots[0].timed == !i);
		unit_assert(n.g->dead_wake == 1 &&
			n.g->dead_next == n.now + 300 &&
			n.g->br->probe_slot == -1);
		cr_pend_remove(n.cr, a);
		a->fail_time = n.now;
		setfails(a, 2); a->fail_epochs = CR_DEAD_EPOCHS;
	}
	/* a live name whose CNAME leads into a paused group is not held */
	{
		struct ub_packed_rrset_key key;
		struct packed_rrset_data dd;
		uint64_t rd[64];
		size_t dropped = n.cr->st.dropped;
		setfails(a, 1); a->fail_epochs = 1;
		net_paused(&n, n.g, 2);
		n.g->dead_look = 0;
		n.cr->br.state = CR_BR_OPEN;
		n.cr->br.until = n.now + 500;
		dead_msg(&n.env, "a.corp.test.", LDNS_RCODE_NOERROR,
			n.now+5000, "t.example.com.", &key, &dd, (uint8_t*)rd,
			n.now);
		e = dead_try(n.cr, &n.env, zones, n.g, n.now);
		unit_assert(e == a && n.cr->slots[0].timed &&
			n.cr->slots[0].ochain &&
			n.cr->st.dropped == dropped+1);
		n.cr->br.state = CR_BR_CLOSED;
		clear_pending(n.cr);
		slabhash_clear(n.env.msg_cache);
		lock_rw_destroy(&key.entry.lock);
	}
	/* one that is sent uses up the wake. Here it joins a lookup */
	{
		struct alloc_cache super, alloc;
		struct mesh_state* ms;
		struct crq q;
		alloc_init(&super, NULL, 0);
		alloc_init(&alloc, &super, 1);
		n.env.alloc = &alloc;
		mkq(&q, "a.corp.test.", LDNS_RR_TYPE_A);
		ms = mesh_state_create(&n.env, &q.qi, NULL, BIT_RD, 0, 0);
		unit_assert(ms);
		(void)rbtree_insert(&n.env.mesh->all, &ms->node);
		n.env.mesh->num_detached_states++;
		n.g->dead_look = 0;
		n.g->dead_wake = 1;
		n.g->dead_next = n.now + 300;
		e = dead_try(n.cr, &n.env, zones, n.g, n.now);
		unit_assert(e == a && a->where == CR_INFLIGHT &&
			n.cr->slots[0].timed && n.cr->slots[0].joined);
		unit_assert(n.g->dead_wake == 0 &&
			n.g->dead_next == n.now + 300);
		unit_assert(ms->s.refresh_until == 0);
		/* an older refresh gets the time of the new one */
		net_done(&n, 0, -1);
		ms->refresh_slot = 0;
		ms->s.refresh_until = n.now - 20;
		n.g->dead_wake = 1;
		n.g->dead_look = 0;
		unit_assert(dead_try(n.cr, &n.env, zones, n.g, n.now) == a);
		unit_assert(ms->s.refresh_until == n.now + CR_SLOT_DEADLINE);
		net_done(&n, 0, -1);
		ms->refresh_slot = 0;
		mesh_delete(n.env.mesh);
		n.env.mesh = mesh_create(&n.stack, &n.env);
		unit_assert(n.env.mesh);
		n.env.mesh->max_reply_states = 0;
		alloc_clear(&alloc);
		alloc_clear(&super);
		n.env.alloc = NULL;
	}
	/* its failure is the one of any probe: the next pause, also when it
	 * could not be sent (0), or joined a lookup that failed (1), or when
	 * its CNAME leads into an upstream that fails too (2) */
	setfails(a, 1); a->fail_epochs = 0;
	for(i=0; i<4; i++) {
		unsigned o = (unsigned)n.g->opens;
		net_paused(&n, n.g, 2);
		slot = net_send(&n, a, 1);
		n.cr->slots[slot].timed = 1;
		n.cr->slots[slot].asked = (i > 0);
		n.cr->slots[slot].joined = (i == 1);
		n.cr->slots[slot].ochain = (i == 2);
		n.cr->br.consec = (i == 2);
		net_done(&n, slot, LDNS_RCODE_SERVFAIL);
		unit_assert(n.g->br->state == CR_BR_OPEN && n.g->br->k == 3 &&
			n.g->opens == o+1 && n.g->br->probe_slot == -1);
		unit_assert(a->where == CR_DUE && a->fail_epochs == 0);
	}
	local_zones_delete(zones);
	net_stop(&n);
}

/** the pauses start over after 15 minutes without one, not with the end of
 * the ramp, in each group for itself */
static void
net_calm_test(void)
{
	struct net_env n;
	struct cr_entry* e, *e2, *p;
	time_t t, t2;
	int i;
	unit_show_feature("cache refresh pauses start over when it is calm");
	net_start(&n, 50000);
	e = net_name(&n, "e.corp.test.", n.g1);
	e2 = net_name(&n, "e.corp2.test.", n.gi2);
	p = net_name(&n, "p.example.com.", CR_GROUP_DEFAULT);
	net_paused(&n, n.g, 5);
	net_paused(&n, &n.cr->grp[0], 4);
	net_paused(&n, n.g2, 6);
	t = n.now;
	grp_refresh(n.cr, e, LDNS_RCODE_NOERROR, 1, n.now);
	grp_refresh(n.cr, p, LDNS_RCODE_NOERROR, 1, n.now);
	unit_assert(n.g->br->state == CR_BR_RAMP && n.g->br->k == 5);
	/* the ramp is over, the length of the next pause is kept */
	net_tick(&n, t + 70);
	unit_assert(n.g->br->state == CR_BR_CLOSED && n.g->br->k == 5 &&
		n.cr->br.state == CR_BR_CLOSED && n.cr->br.k == 4);
	t2 = n.now;
	grp_refresh(n.cr, e2, LDNS_RCODE_NOERROR, 1, n.now);
	net_tick(&n, t2 + 70);
	unit_assert(n.g2->br->state == CR_BR_CLOSED && n.g2->br->k == 6);
	net_tick(&n, t + CR_BR_CALM - 1);
	unit_assert(n.g->br->k == 5 && n.cr->br.k == 4 && n.g2->br->k == 6);
	net_tick(&n, t + CR_BR_CALM);
	unit_assert(n.g->br->k == 0 && n.cr->br.k == 0 && n.g2->br->k == 6);
	net_tick(&n, t2 + CR_BR_CALM - 1);
	unit_assert(n.g2->br->k == 6);
	net_tick(&n, t2 + CR_BR_CALM);
	unit_assert(n.g2->br->k == 0);
	/* not while it is paused or waits for its probe, however long */
	for(i=0; i<2; i++) {
		net_paused(&n, n.g2, 6);
		if(i == 0) {
			n.g2->br->state = CR_BR_OPEN;
			n.g2->br->until = n.now + 100000;
		}
		net_tick(&n, n.now + 1);
		unit_assert(n.g2->br->k == 6);
	}
	/* an opening within the 15 minutes goes on with the next longer one */
	net_paused(&n, n.g, 3);
	grp_refresh(n.cr, e, LDNS_RCODE_NOERROR, 1, n.now);
	net_tick(&n, n.now + 300);
	for(i=0; i<CR_BR_CONSEC; i++) {
		char nm[32];
		snprintf(nm, sizeof(nm), "x%d.corp.test.", i);
		grp_refresh(n.cr, net_name(&n, nm, n.g1),
			LDNS_RCODE_SERVFAIL, 0, n.now);
	}
	unit_assert(n.g->br->state == CR_BR_OPEN && n.g->br->k == 4 &&
		n.g->br->until - n.now >= 192);
	/* a wake: at once, for both */
	n.g->br->state = n.g2->br->state = CR_BR_CLOSED;
	n.g->br->k = n.g2->br->k = 4;
	n.cr->last_tick = n.now;
	n.cr->armed_ms = (long long)n.now*1000;
	n.now += 1000;
	n.g->br->ramp_start = n.g2->br->ramp_start = n.now;
	unit_assert(cr_clock_check(n.cr, n.now, (long long)n.now*1000) == 1);
	unit_assert(n.g->br->k == 0 && n.g2->br->k == 0);
	net_stop(&n);
}

/** an answer of the fallback: the mark of a name that is first asked in the
 * outage, and what it keeps from happening */
static void
net_fallback_new_test(void)
{
	struct net_env n;
	struct cr_entry* e, *p;
	struct cr_peek pk;
	struct crq q;
	int i;
	unit_show_feature("cache refresh answer of the fallback, marked");
	net_start(&n, 50000);
	(void)net_name(&n, "v.corp.test.", n.g1);
	(void)net_name(&n, "v.corp2.test.", n.gi2);
	n.g->br->state = CR_BR_OPEN;
	n.g->br->since = n.now - 100;
	n.g->br->until = n.now + 100000;
	/* two new names, in the default group until the drain sees them. Both
	 * lookups fell back; the one of p did not for p's own name */
	(void)ask(n.cr, "new.corp.test.", LDNS_RR_TYPE_A, n.now);
	(void)ask(n.cr, "new.example.com.", LDNS_RR_TYPE_A, n.now);
	e = find(n.cr, "new.corp.test.", LDNS_RR_TYPE_A);
	p = find(n.cr, "new.example.com.", LDNS_RR_TYPE_A);
	unit_assert(e && p && e->grp == CR_GROUP_DEFAULT);
	e->flags |= CRF_NETOK;
	mkq(&q, "new.corp.test.", LDNS_RR_TYPE_A);
	cache_refresh_fell_back(n.cr, &q.qi, BIT_RD);
	mkq(&q, "new.example.com.", LDNS_RR_TYPE_A);
	cache_refresh_fell_back(n.cr, &q.qi, BIT_RD);
	unit_assert((e->flags & (CRF_FALLBACK|CRF_NETOK)) == CRF_FALLBACK &&
		(p->flags & CRF_FALLBACK) && (e->flags & CRF_PENDING));
	dead_msg(&n.env, "new.corp.test.", LDNS_RCODE_NXDOMAIN, n.now+300,
		NULL, NULL, NULL, NULL, n.now);
	net_tick(&n, n.now);
	unit_assert(e->grp == n.g1 && (e->flags & CRF_FALLBACK) &&
		(e->flags & CRF_REFILL_EV) && e->where == CR_SPARE);
	unit_assert(p->grp == CR_GROUP_DEFAULT && !(p->flags & CRF_FALLBACK));
	unit_assert(n.g->br->state == CR_BR_OPEN);
	/* the fire check takes it, fresh and negative as the answer is; a
	 * name without the mark not */
	mkpeek(&pk, n.now + 300, n.now + 270);
	pk.rcode = LDNS_RCODE_NXDOMAIN;
	e->ttl_full = 300;
	unit_assert(cr_verdict(n.cr, e, &pk, 0, 0, n.now) == CR_FIRE);
	e->flags &= ~CRF_FALLBACK;
	unit_assert(cr_verdict(n.cr, e, &pk, 0, 0, n.now) != CR_FIRE);
	e->flags |= CRF_FALLBACK;
	pk.blocked = 1;
	unit_assert(cr_verdict(n.cr, e, &pk, 0, 0, n.now) == CR_SKIP_BLOCKED);
	e->flags &= ~CRF_BLOCKED;
	/* but a lookup that failed in the last seconds is not repeated at
	 * once, with the mark or without */
	pk.blocked = 0;
	pk.rcode = LDNS_RCODE_SERVFAIL;
	pk.ttl = n.now + NORR_TTL;
	unit_assert(cr_verdict(n.cr, e, &pk, 0, 0, n.now) == CR_SKIP_FAILED);
	/* a positive answer stored in the pause ends it, not one with the
	 * mark */
	for(i=0; i<2; i++) {
		mkpeek(&pk, n.now + 60, n.now + 54);
		pk.positive = 1;
		pk.own_found = 0;
		e->deadline = 0;
		e->flags &= ~(CRF_MEASURE|CRF_FALLBACK);
		if(i == 0)
			e->flags |= CRF_FALLBACK;
		unit_assert(cr_group_seen(n.cr, e, &pk, n.now) == i);
		unit_assert(n.g->br->state == (i ? CR_BR_RAMP : CR_BR_OPEN));
	}
	/* a client's answer from the zone's servers replaced that of the
	 * fallback: the mark goes, and the answer ends the pause */
	n.g->br->state = CR_BR_OPEN;
	n.g->br->since = n.now - 100;
	e->flags |= CRF_FALLBACK;
	setfails(e, 2);
	e->fail_epochs = CR_DEAD_EPOCHS;
	e->retry_at = n.now + 3000;
	mkq(&q, "new.corp.test.", LDNS_RR_TYPE_A);
	unit_assert(cache_refresh_answered(n.cr, &q.qi, BIT_RD, n.now));
	unit_assert((e->flags & (CRF_FALLBACK|CRF_NETOK)) == CRF_NETOK);
	/* it is not dead any more (A2), also in a group that is closed, and
	 * its next failure is the first one */
	unit_assert(!cr_entry_dead(e) && e->retry_at == 0 &&
		!(e->flags & CRF_RFAIL) && (e->flags & CRF_PENDING));
	clear_pending(n.cr);
	n.g->br->state = CR_BR_CLOSED;
	e->flags |= CRF_FALLBACK;
	setfails(e, 2);
	e->fail_epochs = CR_DEAD_EPOCHS;
	unit_assert(cache_refresh_answered(n.cr, &q.qi, BIT_RD, n.now));
	unit_assert(!cr_entry_dead(e) && (e->flags & CRF_PENDING) &&
		!(e->flags & CRF_FALLBACK));
	clear_pending(n.cr);
	n.g->br->state = CR_BR_OPEN;
	e->flags &= ~CRF_NETOK;
	mkpeek(&pk, n.now + 60, n.now + 54);
	pk.positive = 1;
	pk.net_ok = 1;
	e->deadline = 0;
	unit_assert(cr_group_seen(n.cr, e, &pk, n.now) == 1);
	unit_assert(n.g->br->state == CR_BR_RAMP);
	e->flags |= CRF_FALLBACK;
	/* in a group that is not paused the servers just failed a client: the
	 * first try is after CR_BACKOFF_FIRST, counted from the first look.
	 * Client queries do not put it off */
	n.g->br->state = CR_BR_CLOSED;
	n.g->sweep = 0;
	cr_unfile(n.cr, e);
	e->flags &= ~CRF_REFILL_EV;
	setfails(e, 0);
	e->retry_at = 0;
	for(i=0; i<3; i++) {
		cr_unfile(n.cr, e);
		e->flags |= CRF_MEASURE;
		mkpeek(&pk, n.now + 3600, n.now + 3240);
		cr_classify(n.cr, e, &pk, n.now + 10*i, 0);
		unit_assert(e->retry_at == n.now + CR_BACKOFF_FIRST &&
			e->tkey == e->retry_at && e->where == CR_DUE &&
			(e->flags & CRF_REFILL_EV));
		/* this answer is no TTL sample, nor is the next one */
		unit_assert(!(e->flags & CRF_MEASURE));
	}
	/* not again on top of the backoff of a refresh that failed */
	cr_unfile(n.cr, e);
	e->flags &= ~CRF_REFILL_EV;
	setfails(e, 1);
	e->retry_at = n.now - 1;
	cr_classify(n.cr, e, &pk, n.now, 0);
	unit_assert(e->retry_at <= n.now && e->tkey == n.now &&
		e->where == CR_DUE && (e->flags & CRF_REFILL_EV));
	setfails(e, 0);
	e->retry_at = n.now + CR_BACKOFF_FIRST;
	i = net_send(&n, e, 0);
	net_done(&n, i, LDNS_RCODE_SERVFAIL);
	unit_assert((e->flags & CRF_FALLBACK) && e->where == CR_DUE);
	/* the refresh failed and used up the class: after its backoff the name,
	 * asked once, is fetched again all the same */
	e->flags &= ~CRF_REFILL_EV;
	e->hits = 1;
	net_tick(&n, e->tkey - 1);
	unit_assert(e->where == CR_DUE);
	net_tick(&n, e->tkey);
	unit_assert(e->where == CR_SPARE && e->cls == CR_CLS_REFILL);
	/* a refresh that succeeds clears the mark, also one that joined a
	 * lookup */
	for(i=0; i<2; i++) {
		int slot = net_send(&n, e, 0);
		n.cr->slots[slot].joined = (i == 0);
		e->flags |= CRF_FALLBACK;
		net_done(&n, slot, LDNS_RCODE_NOERROR);
		unit_assert(!(e->flags & CRF_FALLBACK));
	}
	/* a name whose lookup used the fallback while it was not in the table:
	 * the drain sees it in the cached answer, and the pause goes on. The
	 * same answer from the zone's servers ends it (i 1). Right after a
	 * refresh of our own the mark is not set again (i 2) */
	for(i=0; i<3; i++) {
		struct ub_packed_rrset_key key;
		struct packed_rrset_data d;
		uint8_t* rd = (uint8_t*)calloc(1, 512);
		char nm[32];
		unit_assert(rd);
		n.g->br->state = CR_BR_OPEN;
		n.g->br->since = n.now - 100;
		n.g->br->until = n.now + 100000;
		snprintf(nm, sizeof(nm), "late%d.corp.test.", i);
		(void)ask(n.cr, nm, LDNS_RR_TYPE_A, n.now);
		p = find(n.cr, nm, LDNS_RR_TYPE_A);
		unit_assert(p && !(p->flags & CRF_FALLBACK));
		if(i == 2)
			p->flags |= CRF_MEASURE|CRF_EVER;
		dead_msg(&n.env, nm, LDNS_RCODE_NOERROR, n.now+300,
			"in.corp.test.", &key, &d, rd, n.now);
		if(i != 1)
			key.rk.flags |= PACKED_RRSET_FALLBACK;
		net_tick(&n, n.now);
		unit_assert(p->grp == n.g1);
		unit_assert(((p->flags & CRF_FALLBACK) != 0) == (i == 0));
		unit_assert((n.g->br->state == CR_BR_OPEN) == (i != 1));
		slabhash_clear(n.env.msg_cache);
		lock_rw_destroy(&key.entry.lock);
		free(rd);
	}
	/* a reload that clears the cache clears that answer too */
	e->flags |= CRF_FALLBACK;
	cache_refresh_reload(n.cr, 0, n.now);
	unit_assert(e->flags & CRF_FALLBACK);
	cache_refresh_reload(n.cr, 1, n.now);
	unit_assert(!(e->flags & CRF_FALLBACK));
	net_stop(&n);
}

void
cache_refresh_test(void)
{
	unit_show_func("services/cache_refresh.c", "cache_refresh");
	score_test();
	hold_test();
	hit_test();
	trackable_test();
	active_window_test();
	ttl_full_test();
	parked_test();
	slow_first_test();
	spare_jitter_test();
	tree_test();
	noself_test();
	bound_test();
	idle_test();
	outcome_test();
	slot_test();
	verdict_test();
	adblock_fire_test();
	localzone_covers_test();
	authzone_covers_test();
	nocache_covers_test();
	rcode_test();
	settings_test();
	name_local_test();
	gate_test();
	empty_refresh_test();
	expired_blocked_test();
	breaker_test();
	probe_test();
	dead_test();
	hist_test();
	wake_test();
	factor_test();
	clock_test();
	quiet_test();
	spare_test();
	warm_jitter_test();
	recheck_flood_test();
	wake_spread_test();
	always_test();
	refill_test();
	refill_order_test();
	floor_test();
	always_evict_test();
	cls_floor_test();
	kept_test();
	late_spare_test();
	issue_dropped_test();
	probe_spare_test();
	probe_refill_dead_test();
	timer_held_test();
	window_late_test();
	smooth_test();
	outage_spread_test();
	outage_smooth_test();
	state_file_test();
	state_long_names_test();
	state_corrupt_test();
	state_save_test();
	state_option_test();
	summary_test();
	restart_offvpn_test();
	group_key_test();
	group_table_test();
	group_breaker_test();
	group_pick_test();
	group_ramp_test();
	group_answer_test();
	group_chain_hop_test();
	group_net_answer_test();
	peek_own_test();
	group_gmiss_test();
	group_miss_test();
	group_overflow_test();
	regroup_reload_test();
	group_cname_test();
	group_keyed_cap_test();
	group_chain_test();
	group_chain_untracked_test();
	minute_blocked_empty_default_test();
	tick_factor_group_test();
	fire_mismatch_test();
	drain_netok_test();
	netok_move_test();
	group_of_key_test();
	dead_pick_test();
	dead_turn_test();
	dead_outcome_test();
	dead_fire_test();
	dead_join_test();
	join_probe_cycle_test();
	dead_due_test();
	net_silent_test();
	net_clock_back_test();
	net_sweep_test();
	net_group_reuse_test();
	net_flushed_test();
	net_timed_probe_test();
	net_calm_test();
	net_fallback_new_test();
	group_events_test();
	regroup_test();
	group_load_test();
}
