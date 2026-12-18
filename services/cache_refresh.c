/*
 * services/cache_refresh.c - refresh popular cache entries before expiry.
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
 * Background refresh of popular message cache entries, see the header.
 */
#include "config.h"
#include <fcntl.h>
#include <errno.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include "services/cache_refresh.h"
#include "services/cache/dns.h"
#include "services/cache/rrset.h"
#include "services/mesh.h"
#include "services/localzone.h"
#include "services/authzone.h"
#include "iterator/iter_utils.h"
#include "iterator/iter_fwd.h"
#include "iterator/iter_hints.h"
#include "adblock/adblock.h"
#include "util/config_file.h"
#include "util/module.h"
#include "util/log.h"
#include "util/net_help.h"
#include "util/random.h"
#include "util/data/dname.h"
#include "util/data/msgreply.h"
#include "util/data/msgparse.h"
#include "util/storage/dnstree.h"
#include "sldns/rrdef.h"
#include "sldns/str2wire.h"
#include "sldns/pkthdr.h"
#include "sldns/wire2str.h"

/** 65536 x 2^(-i/64), for the decay of the score without libm */
static const uint32_t cr_decay_tbl[64] = {
	65536, 64830, 64132, 63441, 62757, 62081, 61413, 60751,
	60097, 59449, 58809, 58176, 57549, 56929, 56316, 55709,
	55109, 54515, 53928, 53347, 52773, 52204, 51642, 51085,
	50535, 49991, 49452, 48920, 48393, 47871, 47356, 46846,
	46341, 45842, 45348, 44859, 44376, 43898, 43425, 42958,
	42495, 42037, 41584, 41136, 40693, 40255, 39821, 39392,
	38968, 38548, 38133, 37722, 37316, 36914, 36516, 36123,
	35734, 35349, 34968, 34591, 34219, 33850, 33486, 33125
};

uint32_t
cr_decay(uint32_t score, time_t dt, time_t h)
{
	time_t n;
	uint64_t v;
	if(dt <= 0)
		return score;
	if(h < 1)
		h = 1;
	n = dt / h;
	if(n >= 32)
		return 0;
	v = (uint64_t)(score >> n);
	v = (v * cr_decay_tbl[(size_t)(((uint64_t)(dt % h) * 64) /
		(uint64_t)h)]) >> 16;
	return (uint32_t)v;
}

/** saturating add of one ask to the score */
static uint32_t
cr_score_add(uint32_t score)
{
	if(score > 0xffffffffU - CR_SCORE_ONE)
		return 0xffffffffU;
	return score + CR_SCORE_ONE;
}

/** order of entries with equal tree keys: by name, type, class and CD,
 * so the order does not depend on where the entries were allocated and
 * a replay or a simulation repeats; the pointer makes every key unique */
static int
cr_name_cmp(const struct cr_entry* x, const struct cr_entry* y)
{
	if(x == y)
		return 0;
	if(x->qname_len != y->qname_len)
		return x->qname_len < y->qname_len ? -1 : 1;
	{
		int c = memcmp(x->qname, y->qname, x->qname_len);
		if(c != 0)
			return c < 0 ? -1 : 1;
	}
	if(x->qtype != y->qtype)
		return x->qtype < y->qtype ? -1 : 1;
	if(x->qclass != y->qclass)
		return x->qclass < y->qclass ? -1 : 1;
	if(x->cd != y->cd)
		return x->cd < y->cd ? -1 : 1;
	return x < y ? -1 : 1;
}

int
cr_time_cmp(const void* a, const void* b)
{
	const struct cr_entry* x = (const struct cr_entry*)a;
	const struct cr_entry* y = (const struct cr_entry*)b;
	if(x->tkey < y->tkey)
		return -1;
	if(x->tkey > y->tkey)
		return 1;
	return cr_name_cmp(x, y);
}

int
cr_ready_cmp(const void* a, const void* b)
{
	const struct cr_entry* x = (const struct cr_entry*)a;
	const struct cr_entry* y = (const struct cr_entry*)b;
	int xr = (x->flags & CRF_REFILL) ? 1 : 0;
	int yr = (y->flags & CRF_REFILL) ? 1 : 0;
	if(xr != yr)
		return xr - yr;
	return cr_time_cmp(a, b);
}

int
cr_spare_cmp(const void* a, const void* b)
{
	const struct cr_entry* x = (const struct cr_entry*)a;
	const struct cr_entry* y = (const struct cr_entry*)b;
	if(x->cls < y->cls)
		return -1;
	if(x->cls > y->cls)
		return 1;
	if(x->cls == CR_CLS_ALWAYS) {
		/* always names: the longest wait first, so the floor looks
		 * at the most overdue one */
		if(x->wait_since < y->wait_since)
			return -1;
		if(x->wait_since > y->wait_since)
			return 1;
	}
	/* the highest rank first */
	if(x->rank > y->rank)
		return -1;
	if(x->rank < y->rank)
		return 1;
	/* equal ranks (asks close in time decay alike) */
	return cr_name_cmp(x, y);
}

/** free a node of the always tree */
static void
cr_always_delnode(rbnode_type* n, void* ATTR_UNUSED(arg))
{
	free(n);
}

/** free the always tree */
static void
cr_always_free(rbtree_type* t)
{
	if(!t)
		return;
	traverse_postorder(t, &cr_always_delnode, NULL);
	free(t);
}

/** build the always tree from the config: NULL if the list is empty
 * (or on malloc failure, logged). Names that do not parse are skipped
 * with a warning (unbound-checkconf reports them) */
static rbtree_type*
cr_always_build(struct config_file* cfg)
{
	struct config_strlist* p;
	rbtree_type* t;
	if(!cfg->cache_refresh_always)
		return NULL;
	t = (rbtree_type*)calloc(1, sizeof(*t));
	if(!t) {
		log_err("cache-refresh: out of memory for cache-refresh-always");
		return NULL;
	}
	name_tree_init(t);
	for(p = cfg->cache_refresh_always; p; p = p->next) {
		uint8_t nm[LDNS_MAX_DOMAINLEN+1];
		size_t len = sizeof(nm);
		struct name_tree_node* n;
		if(sldns_str2wire_dname_buf(p->str, nm, &len) != 0) {
			log_warn("cache-refresh-always: cannot parse %s, "
				"ignored", p->str);
			continue;
		}
		n = (struct name_tree_node*)calloc(1, sizeof(*n) + len);
		if(!n) {
			log_err("cache-refresh: out of memory for "
				"cache-refresh-always");
			break;
		}
		n->name = (uint8_t*)(n+1);
		memcpy(n->name, nm, len);
		if(!name_tree_insert(t, n, n->name, len,
			dname_count_labels(n->name), LDNS_RR_CLASS_IN))
			free(n); /* given twice */
	}
	name_tree_init_parents(t);
	return t;
}

/** whether two always trees hold the same names; either can be NULL */
static int
cr_always_same(rbtree_type* a, rbtree_type* b)
{
	rbnode_type* x, *y;
	if(!a || !b)
		return a == b;
	if(a->count != b->count)
		return 0;
	for(x = rbtree_first(a), y = rbtree_first(b);
		x != RBTREE_NULL && y != RBTREE_NULL;
		x = rbtree_next(x), y = rbtree_next(y)) {
		if(query_dname_compare(((struct name_tree_node*)x)->name,
			((struct name_tree_node*)y)->name) != 0)
			return 0;
	}
	return 1;
}

int
cr_always_match(struct cache_refresh* cr, struct cr_entry* e)
{
	if(!cr->always || e->qclass != LDNS_RR_CLASS_IN)
		return 0;
	return name_tree_lookup(cr->always, e->qname, e->qname_len,
		dname_count_labels(e->qname), e->qclass) != NULL;
}

static void cr_protect(struct cache_refresh* cr, struct cr_entry* e);
static void cr_lru_remove(struct cache_refresh* cr, struct cr_entry* e);
static void cr_lru_front(struct cache_refresh* cr, struct cr_entry* e);

void
cr_always_mark(struct cache_refresh* cr, struct cr_entry* e)
{
	if(!cr_always_match(cr, e)) {
		e->flags &= ~CRF_ALWAYS;
		if(e->flags & CRF_ALWAYS_LRU) {
			/* no longer listed (a reload): an ordinary name, in
			 * the segment its asks earn */
			cr_lru_remove(cr, e);
			e->flags &= ~CRF_ALWAYS_LRU;
			/* linked in probation first: cr_protect unlinks it
			 * from the segment it is on */
			cr_lru_front(cr, e);
			if(e->hits >= 2)
				cr_protect(cr, e);
		}
		return;
	}
	e->flags |= CRF_ALWAYS;
	if(!(e->flags & CRF_ALWAYS_LRU)) {
		/* its own segment: names asked more often or a burst of
		 * new names do not push it out before its idle limit */
		cr_lru_remove(cr, e);
		if(e->flags & CRF_PROTECTED) {
			e->flags &= ~CRF_PROTECTED;
			cr->n_protected--;
		}
		e->flags |= CRF_ALWAYS_LRU;
		cr_lru_front(cr, e);
	}
}

/** the group of an entry */
#define CR_GRP(cr, e) (&(cr)->grp[(e)->grp])

/** set up the group table: the default group uses the refresher's own
 * breaker, trees and spread; the others their own storage */
static void
cr_groups_init(struct cache_refresh* cr)
{
	int i;
	for(i=0; i<CR_GROUPS; i++) {
		struct cr_group* g = &cr->grp[i];
		memset(g, 0, sizeof(*g));
		g->last_issue_ms = -1;
		if(i == CR_GROUP_DEFAULT) {
			g->br = &cr->br;
			g->ready = &cr->ready;
			g->spare = &cr->spare;
			g->spread_at = &cr->spread_at;
			g->spread_span = &cr->spread_span;
			g->used = 1;
			continue;
		}
		g->br = &g->br_own;
		g->ready = &g->ready_own;
		g->spare = &g->spare_own;
		g->spread_at = &g->spread_at_own;
		g->spread_span = &g->spread_span_own;
		rbtree_init(g->ready, &cr_ready_cmp);
		rbtree_init(g->spare, &cr_spare_cmp);
	}
	cr->ngroups_used = 1;
}

/** a cache-refresh setting in its documented range: set_option can
 * deliver anything (the config parser checks the range); clamped, with a
 * warning */
static int
cr_cfg_range(const char* name, int v, int lo, int hi)
{
	int r = v < lo ? lo : (v > hi ? hi : v);
	if(r != v)
		log_warn("cache-refresh: %s: %d is out of range (%d to %d), "
			"%d is used", name, v, lo, hi, r);
	return r;
}

void
cache_refresh_apply_cfg(struct cache_refresh* cr, struct config_file* cfg)
{
	struct cr_settings s;
	rbtree_type* always, *old;
	/* set_option can deliver anything: clamp, rate and half-life
	 * divide */
	s.rate = cr_cfg_range("cache-refresh-rate",
		cfg->cache_refresh_rate, 1, CR_RATE_MAX);
	s.max_inflight = cr_cfg_range("cache-refresh-max-inflight",
		cfg->cache_refresh_max_inflight, 1, CR_MAX_SLOTS);
	s.min_hits = cr_cfg_range("cache-refresh-min-hits",
		cfg->cache_refresh_min_hits, 1, CR_HITS_MAX);
	s.lead = cr_cfg_range("cache-refresh-lead",
		cfg->cache_refresh_lead, 1, CR_LEAD_MAX);
	s.idle = (time_t)cr_cfg_range("cache-refresh-idle",
		cfg->cache_refresh_idle, CR_TIME_MIN, CR_TIME_MAX);
	s.half_life = (time_t)cr_cfg_range(
		"cache-refresh-half-life", cfg->cache_refresh_half_life,
		CR_TIME_MIN, CR_TIME_MAX);
	s.factor = cr_cfg_range("cache-refresh-active-factor",
		cfg->cache_refresh_active_factor, 1, CR_FACTOR_MAX);
	s.prefetch = cfg->prefetch;
	s.threads = cfg->num_threads;
	s.min_ttl = cfg->min_ttl > 0 ? cfg->min_ttl : 0;
	s.max_ttl = cfg->max_ttl > 0 ? cfg->max_ttl : 86400;
	s.quiet = (time_t)cr_cfg_range("cache-refresh-quiet",
		cfg->cache_refresh_quiet, 0, CR_TIME_MAX);
	s.warm = (time_t)cr_cfg_range(
		"cache-refresh-warm-interval",
		cfg->cache_refresh_warm_interval, 0, CR_TIME_MAX);
	s.refill = cr_cfg_range("cache-refresh-refill",
		cfg->cache_refresh_refill, 0, CR_REFILL_MAX);
	/* built before the lock is taken, the old one freed after */
	always = cr_always_build(cfg);
	lock_basic_lock(&cr->lock);
	cr->set = s;
	old = cr->always;
	cr->always = always;
	/* a shorter statistics-interval makes the summary lines more
	 * frequent (the tests); a longer one does not delay them: the
	 * report expects one at least every CR_SUMMARY_EVERY. Here, so
	 * that fast_reload and set_option change it too */
	cr->summary_every = cfg->stat_interval > 0 &&
		cfg->stat_interval < CR_SUMMARY_EVERY ?
		(time_t)cfg->stat_interval : (time_t)CR_SUMMARY_EVERY;
	/* the configured factor is the ceiling of the effective one; a
	 * lowered effective factor stays lowered, it rises by itself */
	if(cr->factor_eff <= 0 || cr->factor_eff > s.factor*100)
		cr->factor_eff = s.factor*100;
	if(cr->factor_eff < s.lead)
		cr->factor_eff = s.lead;
	if(!cr_always_same(old, always)) {
		/* cache-refresh-always changed (fast_reload, set_option):
		 * worker 0 walks the table, CR_REMARK_BINS_PER_TICK bins per
		 * tick, for the entries it adds or removes (a walk here
		 * would hold the lock for the whole table). A change during
		 * a walk starts it again */
		cr->remark_left = cr->nbins;
		cr->remark_cursor = 0;
	}
	lock_basic_unlock(&cr->lock);
	cr_always_free(old);
}

struct cache_refresh*
cache_refresh_create(struct config_file* cfg)
{
	struct cache_refresh* cr = (struct cache_refresh*)calloc(1,
		sizeof(*cr));
	size_t want;
	if(!cr)
		return NULL;
	cr->max_names = (size_t)cr_cfg_range(
		"cache-refresh-max-names", cfg->cache_refresh_max_names,
		CR_NAMES_MIN, CR_NAMES_MAX);
	want = cr->max_names;
	cr->nbins = 16;
	while(cr->nbins < want)
		cr->nbins <<= 1;
	cr->bins = (struct cr_entry**)calloc(cr->nbins, sizeof(*cr->bins));
	if(!cr->bins) {
		free(cr);
		return NULL;
	}
	lock_basic_init(&cr->lock);
	/* the worker-0-only fields at the end are not protected */
	lock_protect(&cr->lock, &cr->st, sizeof(cr->st));
	rbtree_init(&cr->due, &cr_time_cmp);
	rbtree_init(&cr->ready, &cr_ready_cmp);
	rbtree_init(&cr->spare, &cr_spare_cmp);
	cr->armed_ms = -1;
	cr->last_issue_ms = -1;
	cr->last_tick = -1;
	cr->br.state = CR_BR_CLOSED;
	cr->br.probe_slot = -1;
	cr->br.seed = 2463534242U;
	cr_groups_init(cr);
	cr->jseed = 88675123U;
	cr->wseed = 521288629U;
	cr->last_floor = -CR_FLOOR_EVERY;
	cr->sum_start = -1;
	cache_refresh_apply_cfg(cr, cfg);
	return cr;
}

void
cache_refresh_delete(struct cache_refresh* cr)
{
	size_t i;
	if(!cr)
		return;
	for(i=0; i<cr->nbins; i++) {
		struct cr_entry* e = cr->bins[i], *n;
		while(e) {
			n = e->hnext;
			free(e);
			e = n;
		}
	}
	free(cr->bins);
	cr_always_free(cr->always);
	free(cr->state_file);
	lock_basic_destroy(&cr->lock);
	free(cr);
}

int
cache_refresh_trackable(struct query_info* qinfo)
{
	uint8_t* p = qinfo->qname;
	uint8_t* last = NULL;
	uint8_t lablen;
	size_t i;
	/* meta types (OPT, and 128-255: TKEY, TSIG, IXFR, AXFR, ANY) */
	if(qinfo->qtype == LDNS_RR_TYPE_OPT ||
		(qinfo->qtype >= 128 && qinfo->qtype <= 255))
		return 0;
	if(!p)
		return 0;
	/* no underscore anywhere (SRV, TXT service names); note the last
	 * label for the .arpa check */
	while((lablen = *p) != 0) {
		if(lablen & 0xc0)
			return 0; /* compressed, not expected here */
		for(i=1; i<=lablen; i++)
			if(p[i] == '_')
				return 0;
		last = p;
		p += lablen + 1;
	}
	if(last && last[0] == 4 &&
		(last[1]|0x20) == 'a' && (last[2]|0x20) == 'r' &&
		(last[3]|0x20) == 'p' && (last[4]|0x20) == 'a')
		return 0;
	return 1;
}

/** unlink from the LRU list it is on */
static void
cr_lru_remove(struct cache_refresh* cr, struct cr_entry* e)
{
	struct cr_entry** head, **tail;
	if(e->flags & CRF_ALWAYS_LRU) {
		head = &cr->al_head;
		tail = &cr->al_tail;
	} else if(e->flags & CRF_PROTECTED) {
		head = &cr->prot_head;
		tail = &cr->prot_tail;
	} else {
		head = &cr->prob_head;
		tail = &cr->prob_tail;
	}
	if(e->lru_prev)
		e->lru_prev->lru_next = e->lru_next;
	else	*head = e->lru_next;
	if(e->lru_next)
		e->lru_next->lru_prev = e->lru_prev;
	else	*tail = e->lru_prev;
	e->lru_prev = NULL;
	e->lru_next = NULL;
}

/** link at the front of the LRU list of its segment */
static void
cr_lru_front(struct cache_refresh* cr, struct cr_entry* e)
{
	struct cr_entry** head, **tail;
	if(e->flags & CRF_ALWAYS_LRU) {
		head = &cr->al_head;
		tail = &cr->al_tail;
	} else if(e->flags & CRF_PROTECTED) {
		head = &cr->prot_head;
		tail = &cr->prot_tail;
	} else {
		head = &cr->prob_head;
		tail = &cr->prob_tail;
	}
	e->lru_prev = NULL;
	e->lru_next = *head;
	if(*head)
		(*head)->lru_prev = e;
	else	*tail = e;
	*head = e;
}

/** move an entry to the protected segment; demote its tail if full.
 * An always name stays in its own segment */
static void
cr_protect(struct cache_refresh* cr, struct cr_entry* e)
{
	if(e->flags & CRF_ALWAYS_LRU)
		return;
	cr_lru_remove(cr, e);
	e->flags |= CRF_PROTECTED;
	cr->n_protected++;
	cr_lru_front(cr, e);
	if(cr->n_protected > cr->max_names*4/5 && cr->prot_tail &&
		cr->prot_tail != e) {
		struct cr_entry* d = cr->prot_tail;
		cr_lru_remove(cr, d);
		d->flags &= ~CRF_PROTECTED;
		cr->n_protected--;
		cr_lru_front(cr, d);
	}
}

void
cr_pend_remove(struct cache_refresh* cr, struct cr_entry* e)
{
	if(!(e->flags & CRF_PENDING))
		return;
	if(e->pend_prev)
		e->pend_prev->pend_next = e->pend_next;
	else	cr->pend_head = e->pend_next;
	if(e->pend_next)
		e->pend_next->pend_prev = e->pend_prev;
	e->pend_prev = NULL;
	e->pend_next = NULL;
	e->flags &= ~CRF_PENDING;
}

/** push on the pending list, if not on it */
static void
cr_pend_push(struct cache_refresh* cr, struct cr_entry* e)
{
	if(e->flags & CRF_PENDING)
		return;
	e->pend_prev = NULL;
	e->pend_next = cr->pend_head;
	if(cr->pend_head)
		cr->pend_head->pend_prev = e;
	cr->pend_head = e;
	e->flags |= CRF_PENDING;
}

void
cr_unfile(struct cache_refresh* cr, struct cr_entry* e)
{
	if(e->where == CR_DUE)
		(void)rbtree_delete(&cr->due, e);
	else if(e->where == CR_READY)
		(void)rbtree_delete(CR_GRP(cr, e)->ready, e);
	else if(e->where == CR_SPARE)
		(void)rbtree_delete(CR_GRP(cr, e)->spare, e);
	e->flags &= ~CRF_HELD;
	if(e->where != CR_INFLIGHT)
		e->where = CR_NONE;
}

/** file an entry, in no tree, into a tree with tkey set */
static void
cr_file(struct cache_refresh* cr, struct cr_entry* e, int where)
{
	rbtree_type* t = (where == CR_READY) ? CR_GRP(cr, e)->ready :
		((where == CR_SPARE) ? CR_GRP(cr, e)->spare : &cr->due);
	log_assert(e->where == CR_NONE);
	e->node.key = e;
	if(!rbtree_insert(t, &e->node)) {
		/* cannot happen, keys are unique; let worker 0 file it
		 * again */
		log_err("cache-refresh: duplicate tree key");
		cr->dup_keys++;
		e->where = CR_NONE;
		cr_pend_push(cr, e);
		return;
	}
	e->where = (uint8_t)where;
}

/** park an entry: in no tree, it waits for a client ask. The first ask
 * after its cached entry expires (deadline) looks at it again */
static void
cr_park(struct cr_entry* e)
{
	e->where = CR_NONE;
	e->flags &= ~(CRF_TIER_ACTIVE|CRF_REFILL|CRF_RECHECK|CRF_REFILL_EV|
		CRF_LATE_WINDOW);
	e->wait_since = 0;
}

/** free an entry, lock held, not busy */
static void
cr_free_entry(struct cache_refresh* cr, struct cr_entry* e)
{
	struct cr_entry** pp = &cr->bins[e->hash & (cr->nbins-1)];
	log_assert(!(e->flags & CRF_BUSY));
	while(*pp && *pp != e)
		pp = &(*pp)->hnext;
	if(*pp)
		*pp = e->hnext;
	cr_lru_remove(cr, e);
	if(e->flags & CRF_PROTECTED)
		cr->n_protected--;
	cr_pend_remove(cr, e);
	cr_unfile(cr, e);
	if(CR_GRP(cr, e)->members > 0)
		CR_GRP(cr, e)->members--;
	cr->count--;
	free(e);
}

/** the least recently asked entry of an LRU list that is not busy */
static struct cr_entry*
cr_lru_victim(struct cr_entry* tail)
{
	struct cr_entry* v = tail;
	while(v && (v->flags & CRF_BUSY))
		v = v->lru_prev;
	return v;
}

/** evict one entry to make room: from probation, else from the
 * protected segment, else (a table of always names only) from the
 * always segment. Lock held */
static int
cr_evict_one(struct cache_refresh* cr)
{
	struct cr_entry* v = cr_lru_victim(cr->prob_tail);
	if(!v)
		v = cr_lru_victim(cr->prot_tail);
	if(!v)
		v = cr_lru_victim(cr->al_tail);
	if(!v)
		return 0;
	cr_free_entry(cr, v);
	cr->st.evicted++;
	return 1;
}

struct cr_entry*
cr_lookup(struct cache_refresh* cr, uint8_t* qname, size_t qname_len,
	uint16_t qtype, uint16_t qclass, int cd, uint32_t hash)
{
	struct cr_entry* e = cr->bins[hash & (cr->nbins-1)];
	for(; e; e = e->hnext) {
		if(e->hash == hash && e->qtype == qtype &&
			e->qclass == qclass && e->cd == (uint8_t)cd &&
			e->qname_len == qname_len &&
			query_dname_compare(e->qname, qname) == 0)
			return e;
	}
	return NULL;
}

int
cr_is_active(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	time_t lim, since, g;
	if(e->hits < (uint16_t)cr->set.min_hits &&
		!((e->flags & CRF_ALWAYS) && e->hits >= 1))
		return 0;
	if(e->gap == 0)
		return 0; /* never two asks in distinct seconds */
	if(e->ttl_full < CR_MIN_TTL)
		return 0;
	lim = ((time_t)cr->factor_eff * (time_t)e->ttl_full) / 100;
	since = now > e->last_hit ? now - e->last_hit : 0;
	g = (time_t)e->gap;
	if(since > g)
		g = since;
	return g < lim;
}

/** the cap of one gap sample: 2 x factor x TTL, or the idle limit */
static time_t
cr_gap_cap(struct cache_refresh* cr, struct cr_entry* e)
{
	if(e->ttl_full)
		return 2 * (time_t)cr->set.factor * (time_t)e->ttl_full;
	return cr->set.idle;
}

/** the longest per-name backoff: the warm interval, or CR_BACKOFF_MAX
 * when the spare tier is off */
static time_t
cr_backoff_cap(struct cache_refresh* cr)
{
	if(cr->set.warm <= 0)
		return CR_BACKOFF_MAX;
	if(cr->set.warm < CR_BACKOFF_FIRST)
		return CR_BACKOFF_FIRST;
	return cr->set.warm;
}

/** after a backward clock step no stamp of an entry stays in the
 * future: the step is seen once by the scheduler, the entries are
 * clamped lazily where they are read. O(1), lock held */
static void
cr_entry_clamp(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	time_t cap = cr_backoff_cap(cr);
	time_t rmax = now + cap + cap/5;
	if(e->last_hit > now + CR_SKEW)
		e->last_hit = now;
	if(e->score_time > now + CR_SKEW)
		e->score_time = now;
	if(e->last_refresh > now + CR_SKEW)
		e->last_refresh = now;
	/* the widest slot drawn is 1.5 x warm, after a refill refresh */
	if(e->next_spare > now + cr->set.warm + cr->set.warm/2 + CR_SKEW)
		e->next_spare = now + cr->set.warm;
	if(e->wait_since > now + CR_SKEW && e->where != CR_SPARE)
		e->wait_since = now;
	/* the longest backoff with its jitter. A failed entry already in
	 * the due tree keeps its old key there: it is retried late by up
	 * to the step (a backward step under mini-event; it is served
	 * stale or by prefetch meanwhile) */
	if(e->retry_at > rmax)
		e->retry_at = rmax;
	if(e->fail_time > now + CR_SKEW)
		e->fail_time = now;
}

/** a backward clock step, seen by whichever comes first, a client
 * query or the scheduler: the epoch flips, and an entry stamped in
 * the old epoch gives no gap sample at its next ask, however large
 * the step. Steps below CR_STEP_MIN are thread clock skew. O(1), lock
 * held */
static void
cr_step_back(struct cache_refresh* cr, time_t now)
{
	if(cr->stamp_hi > now + CR_STEP_MIN) {
		cr->epoch ^= CRF_EPOCH;
		cr->stamp_hi = now;
		if(cr->last_jump > now)
			cr->last_jump = now;
	} else if(now > cr->stamp_hi)
		cr->stamp_hi = now;
}

/** spread the spare backlog of a pause, a sleep or an outage of length
 * len that ended now: the entries that waited since before now get new
 * slots over 1.5 times its length, at least a minute, at most half a
 * warm interval. With merge, a spread still running keeps its end if
 * that is later. Lock held */
static void
cr_spread_start(struct cache_refresh* cr, struct cr_group* g, time_t now,
	time_t len, int merge)
{
	time_t span = len + len/2, hi = cr->set.warm/2;
	time_t left = *g->spread_at + *g->spread_span > now ?
		*g->spread_at + *g->spread_span - now : 0;
	if(span > hi)
		span = hi;
	if(span < 60)
		span = 60;
	*g->spread_at = now;
	*g->spread_span = span;
	if(merge && left > span)
		*g->spread_span = left;
}

/** a global event (the end of a quiet pause, a clock jump) spreads the
 * spare backlog of every group. Lock held */
static void
cr_spread_all(struct cache_refresh* cr, time_t now, time_t len, int merge)
{
	int i;
	for(i=0; i<CR_GROUPS; i++)
		if(cr->grp[i].used)
			cr_spread_start(cr, &cr->grp[i], now, len, merge);
}

static void cr_groups_half_open(struct cache_refresh* cr, int ramp,
	time_t now);
static void cr_groups_wake(struct cache_refresh* cr);
static int cr_refill_ok(struct cache_refresh* cr, struct cr_entry* e);

/** may a name whose cached answer came from the fallback of its zone be
 * fetched again (CRF_FALLBACK): also one that was asked only once, as the
 * answer may be wrong. A default name has no such answer (the drain drops
 * the mark). Lock held */
static int
cr_fallback_ok(struct cr_entry* e)
{
	return (e->flags & CRF_FALLBACK) && e->grp != CR_GROUP_DEFAULT &&
		!(e->flags & (CRF_BLOCKED|CRF_BUSY)) &&
		e->where != CR_INFLIGHT;
}

/** the end of a quiet pause: lock held. The breaker probes first, then
 * ramps up; expired entries of the default group wait for a client ask, those
 * of the other groups are fetched again after the probe (cr_sweep) */
static void
cr_resume(struct cache_refresh* cr, time_t now)
{
	/* a wake after a sleep longer than cache-refresh-quiet starts a
	 * quiet pause at once (no client since before the sleep), and the
	 * first client query ends it seconds later: the spread of the
	 * sleep's backlog keeps the span of the wake */
	cr->quiet_on = 0;
	cr->resume_at = now;
	cr_spread_all(cr, now, now > cr->quiet_since ?
		now - cr->quiet_since : 0, 1);
	cr_groups_half_open(cr, 1, now);
	cr_groups_wake(cr);
}

int
cache_refresh_hit(struct cache_refresh* cr, struct query_info* qinfo,
	uint16_t flags, uint32_t hash, time_t now)
{
	int cd = (qinfo->qtype == LDNS_RR_TYPE_AAAA && (flags&BIT_CD))?1:0;
	struct cr_entry* e;
	time_t t, g;
	int pushed = 0, qualified = 0;
	if(qinfo->qname_len > 255 || qinfo->qname_len == 0)
		return 0;
	lock_basic_lock(&cr->lock);
	cr_step_back(cr, now);
	if(now > cr->last_client)
		cr->last_client = now;
	if(cr->quiet_on && now >= cr->hold_until) {
		/* a client query ends the quiet pause; O(1), the entries
		 * are looked at by worker 0. Not while cafe mode holds it */
		cr_resume(cr, now);
		cr->resume_note = 1;
		pushed = 1;
	}
	if(cr->last_tick >= 0 && now < cr->last_tick)
		/* the clock stepped back: on worker 0 the caller re-arms
		 * the timer, armed on the old clock under mini-event */
		pushed = 1;
	e = cr_lookup(cr, qinfo->qname, qinfo->qname_len, qinfo->qtype,
		qinfo->qclass, cd, hash);
	if(!e) {
		/* a new name: allocate outside the lock, then look again,
		 * another thread may have added it meanwhile */
		struct cr_entry* ne;
		lock_basic_unlock(&cr->lock);
		ne = (struct cr_entry*)calloc(1, sizeof(*ne) +
			qinfo->qname_len);
		if(!ne)
			return 0;
		lock_basic_lock(&cr->lock);
		e = cr_lookup(cr, qinfo->qname, qinfo->qname_len,
			qinfo->qtype, qinfo->qclass, cd, hash);
		if(e) {
			free(ne);
			goto existing;
		}
		if(cr->count >= cr->max_names && !cr_evict_one(cr)) {
			lock_basic_unlock(&cr->lock);
			free(ne);
			return 0;
		}
		e = ne;
		memcpy(e->qname, qinfo->qname, qinfo->qname_len);
		e->qname_len = (uint8_t)qinfo->qname_len;
		e->qtype = qinfo->qtype;
		e->qclass = qinfo->qclass;
		e->cd = (uint8_t)cd;
		e->hash = hash;
		e->score = CR_SCORE_ONE;
		e->score_time = now;
		e->last_hit = now;
		e->hits = 1;
		e->flags = cr->epoch;
		e->where = CR_NONE;
		/* the default group until worker 0 looks it up */
		e->grp = CR_GROUP_DEFAULT;
		cr->grp[CR_GROUP_DEFAULT].members++;
		e->hnext = cr->bins[hash & (cr->nbins-1)];
		cr->bins[hash & (cr->nbins-1)] = e;
		cr->count++;
		cr_lru_front(cr, e);
		cr_pend_push(cr, e);
		lock_basic_unlock(&cr->lock);
		return 1;
	}
existing:
	e->flags &= ~CRF_NOFETCH; /* the lists and zones let it through */
	cr_entry_clamp(cr, e, now);
	/* clocks are per thread: never a negative delta */
	t = now;
	if(e->last_hit > t)
		t = e->last_hit;
	if(e->score_time > t)
		t = e->score_time;
	g = t - e->last_hit;
	if(g >= 1) {
		/* a new second. No gap sample spans a clock jump (one seen
		 * by the scheduler, one it has not seen yet because its
		 * timer is long overdue, or a backward step) or a quiet
		 * pause, which a monotonic timer may not see as a jump */
		time_t cap = cr_gap_cap(cr, e);
		if(g > cap)
			g = cap;
		if(g > 0x7fffffff)
			g = 0x7fffffff;
		if((e->flags & CRF_EPOCH) == cr->epoch &&
			e->last_hit >= cr->last_jump &&
			e->last_hit >= cr->resume_at && !(cr->armed_s > 0 &&
			t > cr->armed_s + CR_JUMP_MARGIN)) {
			if(e->gap)
				e->gap = (uint32_t)(((uint64_t)e->gap*3 +
					(uint64_t)g) / 4);
			else	e->gap = (uint32_t)g;
			if(e->gap == 0)
				e->gap = 1;
		}
		if(e->hits < 0xffff)
			e->hits++;
		/* it just qualified for the spare tier */
		if(e->hits == (uint16_t)cr->set.min_hits)
			qualified = 1;
		if(!(e->flags & CRF_PROTECTED))
			cr_protect(cr, e);
	}
	if(e->flags & CRF_USEFUL) {
		/* the first ask since a successful refresh: useful if it
		 * comes before the refreshed entry expires (the deadline is
		 * the old one until worker 0 looked at the new answer) */
		if(e->deadline <= e->last_refresh || t < e->deadline) {
			if(e->flags & CRF_USE_SPARE)
				cr->st.useful_spare++;
			else	cr->st.useful_active++;
		}
		e->flags &= ~(CRF_USEFUL|CRF_USE_SPARE);
	}
	e->score = cr_score_add(cr_decay(e->score, t - e->score_time,
		cr->set.half_life));
	e->score_time = t;
	e->last_hit = t;
	e->flags = (e->flags & ~CRF_EPOCH) | cr->epoch;
	cr_lru_remove(cr, e);
	cr_lru_front(cr, e);
	/* look again at a name: last seen stale, newly active, parked and
	 * its cached entry has expired since (a new store may have a
	 * different TTL), or parked and it just qualified for warm
	 * refreshes */
	if(!(e->flags & CRF_PENDING) && e->where != CR_INFLIGHT &&
		((e->flags & CRF_SEEN_STALE) ||
		(e->where == CR_NONE && t >= e->deadline) ||
		(e->where == CR_NONE && qualified && cr_spare_ok(cr, e)) ||
		(!(e->flags & CRF_TIER_ACTIVE) && cr_is_active(cr, e, t)) ||
		/* a name of a paused upstream group whose cached answer
		 * expired: its client's answer may end the pause (35.5) */
		(e->grp != CR_GROUP_DEFAULT && CR_GRP(cr, e)->br->state !=
		CR_BR_CLOSED && t >= e->deadline))) {
		cr_pend_push(cr, e);
		pushed = 1;
	}
	lock_basic_unlock(&cr->lock);
	return pushed;
}

int
cache_refresh_answered(struct cache_refresh* cr, struct query_info* qinfo,
	uint16_t flags, time_t now)
{
	int cd = (qinfo->qtype == LDNS_RR_TYPE_AAAA && (flags&BIT_CD))?1:0;
	struct cr_entry* e;
	struct cr_breaker* b;
	uint32_t h;
	int pushed = 0;
	if(!qinfo->qname || qinfo->qname_len > 255 || qinfo->qname_len == 0)
		return 0;
	h = (uint32_t)query_info_hash(qinfo, flags);
	lock_basic_lock(&cr->lock);
	e = cr_lookup(cr, qinfo->qname, qinfo->qname_len, qinfo->qtype,
		qinfo->qclass, cd, h);
	if(e && e->grp != CR_GROUP_DEFAULT) {
		CR_GRP(cr, e)->heard = now;
		/* this answer replaced the one of the fallback, whose rrsets
		 * do not stand in its way (PACKED_RRSET_FALLBACK). The name
		 * resolves: its backoff and its dead state end (A2) */
		if(e->flags & CRF_FALLBACK) {
			e->flags &= ~CRF_FALLBACK;
			e->fails = 0;
			e->fail_epochs = 0;
			e->retry_at = 0;
			e->flags &= ~CRF_RFAIL;
			if(!(e->flags & CRF_PENDING) &&
				e->where != CR_INFLIGHT) {
				cr_pend_push(cr, e);
				pushed = 1;
			}
		}
		b = CR_GRP(cr, e)->br;
		/* only in an outage of its group (since is its start) */
		if((b->state == CR_BR_OPEN || b->state == CR_BR_HALF_OPEN) &&
			now > b->since) {
			e->flags |= CRF_NETOK;
			if(!(e->flags & CRF_PENDING) &&
				e->where != CR_INFLIGHT) {
				cr_pend_push(cr, e);
				pushed = 1;
			}
		}
	}
	lock_basic_unlock(&cr->lock);
	return pushed;
}

void
cache_refresh_fell_back(struct cache_refresh* cr, struct query_info* qinfo,
	uint16_t flags)
{
	int cd = (qinfo->qtype == LDNS_RR_TYPE_AAAA && (flags&BIT_CD))?1:0;
	struct cr_entry* e;
	uint32_t h;
	if(!qinfo->qname || qinfo->qname_len > 255 || qinfo->qname_len == 0)
		return;
	h = (uint32_t)query_info_hash(qinfo, flags);
	lock_basic_lock(&cr->lock);
	e = cr_lookup(cr, qinfo->qname, qinfo->qname_len, qinfo->qtype,
		qinfo->qclass, cd, h);
	if(e) {
		/* whatever its group: a new name is in the default group
		 * until the drain looks at it, which drops a wrong mark */
		e->flags |= CRF_FALLBACK;
		e->flags &= ~CRF_NETOK;
		if(e->where != CR_INFLIGHT)
			cr_pend_push(cr, e);
	}
	lock_basic_unlock(&cr->lock);
}

void
cache_refresh_blocked(struct cache_refresh* cr, struct query_info* qinfo,
	uint16_t flags)
{
	int cd = (qinfo->qtype == LDNS_RR_TYPE_AAAA && (flags&BIT_CD))?1:0;
	struct cr_entry* e;
	uint32_t h;
	if(!qinfo->qname || qinfo->qname_len > 255)
		return;
	h = (uint32_t)query_info_hash(qinfo, flags);
	lock_basic_lock(&cr->lock);
	e = cr_lookup(cr, qinfo->qname, qinfo->qname_len, qinfo->qtype,
		qinfo->qclass, cd, h);
	if(e)
		e->flags |= CRF_BLOCKED;
	lock_basic_unlock(&cr->lock);
}

/** clamp a TTL sample to [max(min_ttl,1), max_ttl] */
static uint32_t
cr_ttl_clamp(struct cache_refresh* cr, long long v)
{
	long long lo = cr->set.min_ttl > 1 ? cr->set.min_ttl : 1;
	long long hi = cr->set.max_ttl > lo ? cr->set.max_ttl : lo;
	if(v < lo)
		v = lo;
	if(v > hi)
		v = hi;
	return (uint32_t)v;
}

/** the lead of the window: min(max(ttl x lead%, 10), ttl/2) */
static time_t
cr_lead(struct cache_refresh* cr, uint32_t ttl_full)
{
	time_t lead = (time_t)ttl_full * cr->set.lead / 100;
	if(lead < CR_MIN_LEAD)
		lead = CR_MIN_LEAD;
	if(lead > (time_t)ttl_full / 2)
		lead = (time_t)ttl_full / 2;
	return lead;
}

time_t
cr_window_open(struct cache_refresh* cr, uint32_t ttl_full, time_t deadline)
{
	return deadline - cr_lead(cr, ttl_full);
}

int
cr_window_jitter_max(struct cache_refresh* cr, uint32_t ttl_full)
{
	time_t lead = cr_lead(cr, ttl_full);
	time_t j = lead / 4;
	if(j > 5)
		j = 5;
	/* long TTLs (a lead over 60 s): up to half the lead, so that names
	 * refreshed together, after a wake or a refill, come due apart in
	 * the next cycles instead of together every TTL */
	if(lead/2 - 25 > j)
		j = lead/2 - 25;
	return (int)j;
}

/** a pseudo random number, xorshift32; no random state of the worker
 * is needed where an outcome is recorded, and replays repeat */
static uint32_t
cr_rand_b(struct cr_breaker* b)
{
	uint32_t x = b->seed;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	if(x == 0)
		x = 1;
	b->seed = x;
	return x;
}

/** cr_rand_b on the default breaker's state */
static uint32_t
cr_rand(struct cache_refresh* cr)
{
	return cr_rand_b(&cr->br);
}

/** a pseudo random number below x (x > 0) for the timer and window
 * jitter, xorshift32 on its own state: the breaker's sequence stays as
 * it is, and a replay repeats (the worker's random state does not) */
static long int
cr_jrand(struct cache_refresh* cr, long int x)
{
	uint32_t v = cr->jseed;
	v ^= v << 13;
	v ^= v >> 17;
	v ^= v << 5;
	if(v == 0)
		v = 1;
	cr->jseed = v;
	return (long int)(v % (uint32_t)x);
}

/** a pseudo random number below x (x > 0) for the warm slots, the
 * refill spread and the wide window jitter, xorshift32 on its own
 * state, so the other sequences stay as they were */
static long int
cr_wrand(struct cache_refresh* cr, long int x)
{
	uint32_t v = cr->wseed;
	v ^= v << 13;
	v ^= v >> 17;
	v ^= v << 5;
	if(v == 0)
		v = 1;
	cr->wseed = v;
	return (long int)(v % (uint32_t)x);
}

/** a warm slot from now: warm x U[lo,hi] permille */
static time_t
cr_warm_slot(struct cache_refresh* cr, time_t now, int lo, int hi)
{
	long long w = (long long)cr->set.warm;
	long long r = (long long)(lo + cr_wrand(cr, (long int)(hi - lo + 1)));
	return now + (time_t)(w * r / 1000);
}

/** a pseudo random percentage 80..120, for the pause jitter of a
 * group's breaker, from its own state */
static int
cr_jitter_pct(struct cr_breaker* b)
{
	return 80 + (int)(cr_rand_b(b) % 41);
}

/** the due time of a fresh entry whose window opened during a quiet
 * pause or a sleep: uniform over the first three quarters of the time
 * left to its expiry, so the backlog of a wake goes out spread and is
 * not refreshed again together one TTL later. Bounded by the expiry,
 * not by a warm interval (there is no spare tier) */
static time_t
cr_spread_key(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	time_t span = (e->deadline - now) / 4 * 3;
	if(span < 2)
		return now;
	return now + (time_t)(cr_rand(cr) % (uint32_t)(span > 0x7fffffff ?
		0x7fffffff : span));
}

/** file a fresh entry of the backlog of a wake: due at its spread
 * time, or ready now. Lock held, in no tree */
static void
cr_file_spread(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	time_t t = cr_spread_key(cr, e, now);
	if(t > now) {
		e->tkey = t;
		cr_file(cr, e, CR_DUE);
	} else {
		e->tkey = e->deadline;
		cr_file(cr, e, CR_READY);
	}
}

/** number of recorded failures in the breaker ring */
static int
cr_ring_fails(struct cr_breaker* b)
{
	uint32_t r = b->ring;
	int n = 0;
	while(r) {
		n += (int)(r & 1);
		r >>= 1;
	}
	return n;
}

/** forget the recorded outcomes */
static void
cr_ring_clear(struct cr_breaker* b)
{
	b->ring = 0;
	b->ring_new = 0;
	b->ring_n = 0;
	b->consec = 0;
	b->hop_fail = 0;
	b->epoch++;
}

/** the failure of e counts for group g's breaker (A2, per group). With
 * silent it is the network's (A9): it counts, but the name comes no closer to
 * being dead */
static int
cr_fail_first_g(struct cr_group* g, struct cr_entry* e, int silent)
{
	int first;
	if(!e)
		return 1;
	if(!(e->flags & CRF_RFAIL))
		e->fail_epochs = 0; /* its first failure since a success */
	first = (!(e->flags & CRF_RFAIL) || e->fail_epoch != g->br->epoch);
	e->fail_epoch = g->br->epoch;
	if(!first)
		return 0;
	if(e->fail_epochs >= CR_DEAD_EPOCHS)
		return 0; /* dead: it fails whatever the upstream does */
	if(!silent)
		e->fail_epochs++;
	return 1;
}

/* one bad name alone counts once per breaker epoch, in at most
 * CR_DEAD_EPOCHS epochs in a row */
int
cr_fail_first(struct cache_refresh* cr, struct cr_entry* e)
{
	return cr_fail_first_g(&cr->grp[CR_GROUP_DEFAULT], e, 0);
}

int
cr_entry_dead(struct cr_entry* e)
{
	return e->fails > 0 && e->fail_epochs >= CR_DEAD_EPOCHS;
}

/** the zone of a group, for a log line */
static void
cr_group_zone(struct cr_group* g, char* buf)
{
	if(g->zone_len > 0)
		dname_str(g->zone, buf);
	else	snprintf(buf, LDNS_MAX_DOMAINLEN, "the other zones");
}

/** open the breaker of a group: pause 30 s x 2^k (at most 15 min) x
 * U[0.8,1.2]. Without escalate the last pause again: k stays, so names
 * that keep failing do not double the pause. Escalate when a name with
 * no failure history (none since its last success), or a failure without
 * any reply (A9), took part: a failed
 * probe of such a name, or an opening from the ring with at least one
 * such failure in it. An opening whose counted failures all come from
 * names that failed in an earlier epoch reopens with the last pause
 * (X2); with no pause taken yet (k is 0) that is the first one, and it
 * counts */
static void
cr_breaker_open(struct cache_refresh* cr, struct cr_group* g, time_t now,
	int escalate)
{
	struct cr_breaker* b = g->br;
	time_t pause = CR_BR_PAUSE_FIRST;
	int i, k = b->k;
	char zn[LDNS_MAX_DOMAINLEN];
	if(!escalate && k > 0)
		k--;
	for(i=0; i<k && pause < CR_BR_PAUSE_MAX; i++)
		pause *= 2;
	if(pause > CR_BR_PAUSE_MAX)
		pause = CR_BR_PAUSE_MAX;
	pause = pause * (time_t)cr_jitter_pct(b) / 100;
	if(pause < 1)
		pause = 1;
	if(escalate && b->k < 30)
		b->k++;
	else if(!escalate && b->k == 0)
		/* the 30 s just taken is the last pause now: a later
		 * escalation doubles it */
		b->k = 1;
	if(g != &cr->grp[CR_GROUP_DEFAULT])
		cr_group_zone(g, zn);
	if(b->state == CR_BR_CLOSED || b->state == CR_BR_RAMP) {
		if(g == &cr->grp[CR_GROUP_DEFAULT])
			log_warn("cache-refresh: upstream failing (%d of the "
				"last %d refreshes failed, each for a different "
				"name), pausing %d s", cr_ring_fails(b),
				b->ring_n, (int)pause);
		else	log_warn("cache-refresh: upstream for %s failing (%d "
				"of the last %d refreshes failed, each for a "
				"different name), pausing %d s%s", zn,
				cr_ring_fails(b), b->ring_n, (int)pause,
				g->multi?" and other zones with the same servers":
				"");
		b->since = now;
	} else if(g == &cr->grp[CR_GROUP_DEFAULT]) {
		verbose(VERB_OPS, "cache-refresh: probe failed, pausing %d s",
			(int)pause);
	} else {
		verbose(VERB_OPS, "cache-refresh: probe for %s failed, "
			"pausing %d s", zn, (int)pause);
	}
	b->state = CR_BR_OPEN;
	b->until = now + pause;
	b->probe_slot = -1;
	cr_ring_clear(b);
	g->opens++;
	if(g == &cr->grp[CR_GROUP_DEFAULT])
		cr->st.backoff++;
	else	cr->st.backoff_group++;
}

/** cr_breaker_half_open for one group */
static void
cr_breaker_half_open_g(struct cr_group* g, int ramp, time_t now)
{
	struct cr_breaker* b = g->br;
	if(ramp) {
		/* a forward jump, the end of a quiet pause or flush_infra
		 * all: the network may be another one now, the escalation from
		 * before starts again, and an open pause ends with a probe at
		 * once */
		b->k = 0;
	}
	if(b->state == CR_BR_HALF_OPEN) {
		if(ramp)
			b->ramp_after = 1;
		return;
	}
	if(b->state == CR_BR_OPEN) {
		/* a wake (or the end of a quiet pause) in an outage: the
		 * outage goes on, its start is kept. The probe's success
		 * spreads the spare backlog over the whole outage, merged
		 * with the wake's own span (the later end wins) */
		b->from_open = 1;
	} else {
		b->from_open = 0;
		b->since = now;
	}
	b->state = CR_BR_HALF_OPEN;
	b->ramp_after = ramp;
	b->probe_slot = -1;
	cr_ring_clear(b);
}

void
cr_breaker_half_open(struct cache_refresh* cr, int ramp, time_t now)
{
	cr_breaker_half_open_g(&cr->grp[CR_GROUP_DEFAULT], ramp, now);
}

/** a global event (a forward clock jump, the end of a quiet pause): the
 * state of every upstream is unknown, every group in use probes. Lock
 * held */
static void
cr_groups_half_open(struct cache_refresh* cr, int ramp, time_t now)
{
	int i;
	for(i=0; i<CR_GROUPS; i++)
		if(cr->grp[i].used)
			cr_breaker_half_open_g(&cr->grp[i], ramp, now);
}

/** a wake (a forward clock jump, the end of a quiet pause): the network
 * may be another one now, so a group with no name that is due probes one
 * at once (cr_dead_pick; A5, A8). One credit, however many wakes come
 * before it is used. The default has no such probe. Lock held */
static void
cr_groups_wake(struct cache_refresh* cr)
{
	int i;
	for(i=1; i<CR_GROUPS; i++) {
		if(!cr->grp[i].used)
			continue;
		cr->grp[i].dead_wake = 1;
		cr->grp[i].dead_look = 0;
	}
}

/** a probe succeeded, or a client answer ended the pause (35.5): the
 * ramp after a pause, else closed. Lock held */
static void
cr_breaker_recovered(struct cache_refresh* cr, struct cr_group* g,
	int ramp, int from_open, time_t now)
{
	struct cr_breaker* b = g->br;
	if((ramp || from_open) && g != &cr->grp[CR_GROUP_DEFAULT])
		/* after an outage, a wake or a quiet pause, not after a
		 * start: the next tick fetches its expired names again */
		g->sweep = 1;
	if(ramp) {
		b->state = CR_BR_RAMP;
		b->ramp_start = now;
		if(from_open)
			/* the spare names that came due in the outage are
			 * spread, as after a wake: the ramp paces only the
			 * rate, and the spare tier would send its whole
			 * backlog at that rate */
			cr_spread_start(cr, g, now, now > b->since ?
				now - b->since : 0, 1);
		b->from_open = 0;
		if(g == &cr->grp[CR_GROUP_DEFAULT])
			verbose(VERB_OPS, "cache-refresh: upstream answers "
				"again after %d s, ramping up to %d/min",
				(int)(now > b->since ? now - b->since : 0),
				cr->set.rate);
		else if(verbosity >= VERB_OPS) {
			char zn[LDNS_MAX_DOMAINLEN];
			cr_group_zone(g, zn);
			verbose(VERB_OPS, "cache-refresh: upstream for %s "
				"answers again after %d s, ramping up to %d/min",
				zn, (int)(now > b->since ? now - b->since : 0),
				cr->set.rate);
		}
	} else {
		b->state = CR_BR_CLOSED;
		b->k = 0;
	}
	b->probe_slot = -1;
	cr_ring_clear(b);
	/* a wake before this needs no probe of a dead name any more */
	g->dead_wake = 0;
	g->dead_unsent = 0;
}

/** cr_breaker_record for one group */
static void
cr_breaker_record_g(struct cache_refresh* cr, struct cr_group* g, int fail,
	int first, int probe, int hist, time_t now)
{
	struct cr_breaker* b = g->br;
	if(probe && b->state == CR_BR_HALF_OPEN) {
		b->probe_slot = -1;
		if(fail) {
			/* the pause doubles only when a name that had not
			 * failed since its last success fails, or when there
			 * was no reply (A9): hist is 0 for both */
			cr_breaker_open(cr, g, now, !hist);
			return;
		}
		cr_breaker_recovered(cr, g, b->ramp_after, b->from_open, now);
		return;
	}
	/* the outcomes of refreshes sent before it opened do not move it */
	if(b->state != CR_BR_CLOSED && b->state != CR_BR_RAMP)
		return;
	/* a name's later failures only lengthen its own backoff */
	if(fail && !first)
		return;
	b->ring = ((b->ring << 1) | (fail?1U:0U)) &
		((1U << CR_BR_RING) - 1);
	b->ring_new = ((b->ring_new << 1) | ((fail && !hist)?1U:0U)) &
		((1U << CR_BR_RING) - 1);
	if(b->ring_n < CR_BR_RING)
		b->ring_n++;
	if(fail)
		b->consec++;
	else	b->consec = b->hop_fail = 0;
	if(b->consec >= CR_BR_CONSEC || cr_ring_fails(b) >= CR_BR_OF_RING)
		cr_breaker_open(cr, g, now, (b->ring_new & b->ring) != 0);
}

void
cr_breaker_record(struct cache_refresh* cr, int fail, int first,
	int probe, int hist, time_t now)
{
	cr_breaker_record_g(cr, &cr->grp[CR_GROUP_DEFAULT], fail, first,
		probe, hist, now);
}

/** the rate of one group now: the configured rate, or its ramp */
static int
cr_rate_g(struct cache_refresh* cr, struct cr_group* g, time_t now)
{
	struct cr_breaker* b = g->br;
	int r = cr->set.rate, q;
	time_t steps;
	if(b->state != CR_BR_RAMP)
		return r;
	q = r / 4;
	if(q < 1)
		q = 1;
	steps = now > b->ramp_start ? (now - b->ramp_start) / CR_RAMP_STEP :
		0;
	while(steps-- > 0 && q < r)
		q *= 2;
	if(q >= r) {
		/* the ramp is over; the pauses stay long for CR_BR_CALM
		 * (cr_calm) */
		b->state = CR_BR_CLOSED;
		return r;
	}
	return q;
}

int
cr_rate_now(struct cache_refresh* cr, time_t now)
{
	return cr_rate_g(cr, &cr->grp[CR_GROUP_DEFAULT], now);
}

/** the rate of the global gate: the default's (its ramp included) while
 * it is the only group in use, exactly as with one breaker; otherwise
 * the configured rate, and each group's ramp is its own sub-cap */
static int
cr_gate_rate(struct cache_refresh* cr, time_t now)
{
	if(cr->ngroups_used > 1)
		return cr->set.rate;
	return cr_rate_now(cr, now);
}

/** cr_breaker_allows for one group, without the quiet pause */
static int
cr_group_allows_br(struct cr_group* g, time_t now, int* probe)
{
	struct cr_breaker* b = g->br;
	*probe = 0;
	if(b->state == CR_BR_OPEN) {
		if(now < b->until)
			return 0;
		/* the pause is over: one probe, then the ramp */
		b->state = CR_BR_HALF_OPEN;
		b->ramp_after = 1;
		b->from_open = 1;
		b->probe_slot = -1;
	}
	if(b->state == CR_BR_HALF_OPEN) {
		if(b->probe_slot >= 0)
			return 0; /* the probe is in flight */
		*probe = 1;
	}
	return 1;
}

int
cr_breaker_allows(struct cache_refresh* cr, time_t now, int* probe)
{
	*probe = 0;
	if(cr->quiet_on)
		return 0;
	return cr_group_allows_br(&cr->grp[CR_GROUP_DEFAULT], now, probe);
}

int
cr_group_allows(struct cache_refresh* cr, struct cr_group* g, time_t now,
	long long now_ms, int* probe)
{
	int q;
	*probe = 0;
	if(cr->quiet_on || !g->used)
		return 0;
	if(!cr_group_allows_br(g, now, probe))
		return 0;
	if(cr->ngroups_used <= 1 || g->br->state != CR_BR_RAMP)
		return 1;
	/* with more than one group, a group's ramp is its own sub-cap:
	 * rate/4 doubling, and its spacing */
	q = cr_rate_g(cr, g, now);
	if(g->br->state != CR_BR_RAMP)
		return 1; /* the ramp just ended */
	return g->minute_count < q && (g->last_issue_ms < 0 ||
		now_ms >= g->last_issue_ms + 60000 / (long long)q);
}

/** the most in-flight slots the groups other than the default, and the
 * default names whose answer is a CNAME into another upstream, may hold
 * together: one fewer than the cap when the default has names, so
 * upstreams that do not answer (a VPN that is gone) never hold every
 * slot and hold back the default (35.13). Also with one group: its
 * CNAME names into an upstream with no group of its own count (35.14);
 * without such names the count is 0 */
static int
cr_keyed_cap(struct cache_refresh* cr)
{
	if(cr->set.max_inflight <= 1 ||
		cr->grp[CR_GROUP_DEFAULT].members == 0)
		return cr->set.max_inflight;
	return cr->set.max_inflight - 1;
}

int
cr_keyed_full(struct cache_refresh* cr)
{
	return cr->inflight_keyed >= cr_keyed_cap(cr);
}

/** the group of the CNAME target of entry e (e->ogrp), NULL if none */
static struct cr_group*
cr_target_group(struct cache_refresh* cr, struct cr_entry* e)
{
	if(e->ogrp == CR_OGRP_DEFAULT)
		return (e->grp != CR_GROUP_DEFAULT) ?
			&cr->grp[CR_GROUP_DEFAULT] : NULL;
	if(e->ogrp != 0 && e->ogrp < CR_GROUPS && e->ogrp != e->grp &&
		cr->grp[e->ogrp].used)
		return &cr->grp[e->ogrp];
	return NULL;
}

/** the group a late drop of entry e (filed in group g) is charged to: a
 * default name whose answer is a CNAME into another group is that
 * group's (35.13). A name of another group stays its own: its late
 * drops never lower the factor through the default (35.14) */
static struct cr_group*
cr_late_group(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_group* g)
{
	struct cr_group* tg;
	if(e->grp == CR_GROUP_DEFAULT && (tg = cr_target_group(cr, e)))
		return tg;
	return g;
}

/** why a ready entry of group g that is too late now was not sent in
 * time */
static enum cr_late_cause
cr_late_cause(struct cache_refresh* cr, struct cr_group* g)
{
	/* the ramp's reduced rate after a pause is the breaker's doing,
	 * not a budget too small for the active names */
	if(cr->quiet_on || g->br->state != CR_BR_CLOSED)
		return CR_LATE_BREAKER;
	if(cr->inflight >= cr->set.max_inflight ||
		(g != &cr->grp[CR_GROUP_DEFAULT] && cr_keyed_full(cr)))
		return CR_LATE_INFLIGHT;
	return CR_LATE_BUDGET;
}

/** the cause of a late drop of entry e, filed in group g and charged to
 * group lg (cr_late_group): its own group's pause first, then the pause
 * of its CNAME target's group, which holds it (35.14); a default name
 * whose target has no group while the share of the other upstreams is
 * in use was held for that, not for the budget */
static enum cr_late_cause
cr_late_cause_e(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_group* g, struct cr_group* lg)
{
	enum cr_late_cause c = cr_late_cause(cr, g);
	struct cr_group* tg;
	if(c == CR_LATE_BREAKER)
		return c;
	if((tg = cr_target_group(cr, e)) && tg != lg &&
		tg->br->state != CR_BR_CLOSED)
		return CR_LATE_BREAKER;
	if(e->ogrp == CR_OGRP_KEYED && e->grp == CR_GROUP_DEFAULT &&
		cr_keyed_full(cr))
		return CR_LATE_INFLIGHT;
	if(lg == g)
		return c;
	return cr_late_cause(cr, lg);
}

/** count a late drop of a name charged to group g by its cause; only
 * the budget lowers the factor, and with more than one group only the
 * default's: a group whose upstream hangs holds slots, and its names
 * come late for that, not for the budget (A4, 35.13) */
static void
cr_count_late(struct cache_refresh* cr, enum cr_late_cause c,
	struct cr_group* g)
{
	switch(c) {
	case CR_LATE_INFLIGHT:
		cr->st.late_inflight++;
		break;
	case CR_LATE_BREAKER:
		cr->st.late_breaker++;
		break;
	case CR_LATE_MISSED:
		cr->st.late++;
		break;
	case CR_LATE_BUDGET:
	default:
		cr->st.late++;
		if(cr->ngroups_used <= 1 || g == &cr->grp[CR_GROUP_DEFAULT])
			cr->minute_late++;
		break;
	}
}

void
cr_factor_minute(struct cache_refresh* cr)
{
	int hi = cr->set.factor * 100, lo = cr->set.lead;
	int f = cr->factor_eff;
	if(cr->minute_late > 0) {
		/* the rate could not keep up: fewer names are active */
		f = f * 3 / 4;
		if(f < lo)
			f = lo;
	} else if(cr->minute_allow > 0 && !cr->minute_blocked &&
		(long long)cr->minute_active * 5 <
		(long long)cr->minute_allow * 3) {
		/* spare refreshes are free capacity: only the active tier's
		 * use counts, or a busy spare tier would keep it down. The
		 * tick waits a spacing plus up to half of one, so at most
		 * about 4/5 of the rate goes out: the active tier may grow
		 * while it uses under 3/4 of that, the rest is the spare
		 * tier's */
		f += 25;
		if(f > hi)
			f = hi;
	}
	if(f != cr->factor_eff)
		verbose(VERB_ALGO, "cache-refresh: active factor %d.%2.2d",
			f/100, f%100);
	cr->factor_eff = f;
}

static void cr_slots_abort(struct cache_refresh* cr, time_t now);

/** a new rate minute for the ramp sub-caps of the groups */
static void
cr_groups_minute(struct cache_refresh* cr)
{
	int i;
	for(i=0; i<CR_GROUPS; i++)
		cr->grp[i].minute_count = 0;
}

/** a backward clock step seen by the scheduler: the entries waiting in
 * the spare tree keep the time they waited (their wait_since moves back
 * by the step), so the always floor still takes an overdue name about
 * warm/2 after it started to wait. The tree is filed again, as the
 * order of the always class is by wait_since. spare_since is left: one
 * in the future only means the entry is not re-spread. O(n log n), only
 * at a backward step. Lock held */
static void
cr_spare_shift(struct cache_refresh* cr, struct cr_group* g, time_t step,
	time_t now)
{
	rbtree_type t;
	rbnode_type* n;
	rbtree_init(&t, &cr_spare_cmp);
	while((n = rbtree_first(g->spare)) != RBTREE_NULL) {
		struct cr_entry* e = (struct cr_entry*)n->key;
		(void)rbtree_delete(g->spare, e);
		e->wait_since = e->wait_since > step ? e->wait_since - step : 1;
		if(e->wait_since > now)
			e->wait_since = now;
		e->node.key = e;
		if(!rbtree_insert(&t, &e->node)) {
			/* cannot happen: the keys stay unique */
			e->where = CR_NONE;
			cr->dup_keys++;
			cr_pend_push(cr, e);
		}
	}
	*g->spare = t;
}

int
cr_clock_check(struct cache_refresh* cr, time_t now, long long now_ms)
{
	int r = 0;
	cr_step_back(cr, now);
	if(cr->last_tick >= 0 && now < cr->last_tick) {
		/* backward: spacing and the rate minute start again from
		 * now; due times and TTLs are absolute and shift together */
		time_t step = cr->last_tick - now;
		int i;
		for(i=0; i<CR_GROUPS; i++) {
			struct cr_group* g = &cr->grp[i];
			struct cr_breaker* b = g->br;
			if(!g->used)
				continue;
			cr_spare_shift(cr, g, step, now);
			if(*g->spread_at > now)
				*g->spread_at = now;
			if(g->last_issue_ms > now_ms)
				g->last_issue_ms = now_ms;
			if(b->state == CR_BR_OPEN)
				b->until -= step;
			/* in every state: cr_calm reads it when closed */
			b->ramp_start -= step;
			g->heard -= step;
			if(b->since > now)
				b->since = now;
			g->dead_next -= step;
			g->dead_look -= step;
		}
		/* what a probe of a dead name that was not sent puts back */
		for(i=0; i<CR_MAX_SLOTS; i++)
			cr->slots[i].dead_next -= step;
		if(cr->last_issue_ms > now_ms)
			cr->last_issue_ms = now_ms;
		cr->minute_start = now;
		/* no stamp stays in the future: gap samples, refetches and
		 * the quiet pause work at once; a pause or a ramp keeps its
		 * length */
		if(cr->last_jump > now)
			cr->last_jump = now;
		if(cr->resume_at > now)
			cr->resume_at = now;
		if(cr->last_client > now)
			cr->last_client = now;
		r = -1;
	} else if(cr->armed_ms >= 0 && cr->last_tick >= 0 &&
		now_ms > cr->armed_ms + (long long)CR_JUMP_MARGIN*1000) {
		/* forward: a sleep or a clock step. The rate minute starts
		 * at 0 issues, not at the full allowance */
		verbose(VERB_DETAIL, "cache-refresh: clock jumped forward "
			"%lld s, restarting with a probe",
			(now_ms - cr->armed_ms)/1000);
		cr->last_jump = now;
		cr->resume_at = now;
		/* merged: a spread still running (the recovery from an
		 * outage, an earlier wake) keeps its end if that is later */
		cr_spread_all(cr, now, now > cr->last_tick ?
			now - cr->last_tick : 0, 1);
		cr_slots_abort(cr, now);
		cr_groups_half_open(cr, 1, now);
		cr_groups_wake(cr);
		cr_groups_minute(cr);
		cr->minute_start = now;
		cr->minute_count = 0;
		cr->minute_active = 0;
		cr->minute_late = 0;
		cr->minute_allow = cr->set.rate;
		cr->minute_blocked = 1;
		r = 1;
	}
	cr->last_tick = now;
	return r;
}

int
cr_quiet_check(struct cache_refresh* cr, time_t now)
{
	if(cr->set.quiet <= 0) {
		/* turned off while paused; not while cafe mode holds it */
		if(cr->quiet_on && now >= cr->hold_until)
			cr_resume(cr, now);
		return cr->quiet_on;
	}
	if(!cr->quiet_on && now >= cr->last_client &&
		now - cr->last_client >= cr->set.quiet) {
		verbose(VERB_DETAIL, "cache-refresh: no client queries for "
			"%d s, pausing", (int)(now - cr->last_client));
		cr->quiet_on = 1;
		cr->quiet_since = now;
	}
	return cr->quiet_on;
}

int
cr_may_refetch(struct cache_refresh* cr, struct cr_entry* e)
{
	return e->last_hit >= cr->resume_at;
}

static void cr_log(const char* what, struct cr_entry* e, struct cr_peek* pk,
	time_t now);
static void cr_entry_retry(struct cache_refresh* cr, struct cr_entry* e,
	time_t now);
static struct cr_entry* cr_slot_release(struct cache_refresh* cr, int slot);
static struct cr_entry* cr_slot_release_failed(struct cache_refresh* cr,
	int slot);

/** does an entry take warm refreshes, its TTL apart: min-hits asks, or
 * one under cache-refresh-always */
static int
cr_spare_qual(struct cache_refresh* cr, struct cr_entry* e)
{
	if(cr->set.warm <= 0)
		return 0;
	if(e->hits >= (uint16_t)cr->set.min_hits)
		return 1;
	return (e->flags & CRF_ALWAYS) && e->hits >= 1;
}

int
cr_spare_ok(struct cache_refresh* cr, struct cr_entry* e)
{
	/* a TTL under CR_MIN_TTL is never refreshed; an unknown one (never
	 * seen cached, or a refresh that stored nothing) waits for a
	 * client ask */
	if(e->ttl_full < CR_MIN_TTL)
		return 0;
	return cr_spare_qual(cr, e);
}

/** file an entry, in no tree, in the spare tree: its turn has come. The
 * rank is its score now, and it does not change while it is there */
static void
cr_spare_enter(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	if(e->flags & CRF_REFILL_EV)
		e->cls = CR_CLS_REFILL;
	else if(e->flags & CRF_ALWAYS)
		e->cls = CR_CLS_ALWAYS;
	else	e->cls = CR_CLS_OTHER;
	e->rank = cr_decay(e->score, now > e->score_time ?
		now - e->score_time : 0, cr->set.half_life);
	e->spare_since = now;
	if(e->wait_since == 0 || e->wait_since > now)
		e->wait_since = now;
	cr_file(cr, e, CR_SPARE);
}

/** a spare entry, in no tree, that came due (at due) in a quiet pause or
 * a sleep that is over: a new slot spread over the resume span, so the
 * backlog of a wake does not go out at once. The refill class is not
 * spread. Lock held.
 * @return 1 if it was filed for the new slot */
static int
cr_spare_respread(struct cache_refresh* cr, struct cr_entry* e, time_t due,
	time_t now)
{
	struct cr_group* g = CR_GRP(cr, e);
	time_t end = *g->spread_at + *g->spread_span;
	if(*g->spread_span <= 0 || cr->quiet_on || due >= *g->spread_at ||
		now >= end || (e->flags & CRF_REFILL_EV))
		return 0;
	e->next_spare = now + (time_t)cr_wrand(cr, (long int)(end - now) +
		1);
	if((e->flags & CRF_ALWAYS) && e->wait_since && cr->set.warm > 0 &&
		e->next_spare > e->wait_since + cr->set.warm/2 + 1)
		/* an always name that waited already: back in the spare
		 * tree by the time the floor may take it */
		e->next_spare = e->wait_since + cr->set.warm/2 + 1;
	if(e->next_spare <= now)
		return 0;
	e->tkey = e->next_spare;
	cr_file(cr, e, CR_DUE);
	return 1;
}

/** the head of the spare tree; entries that waited there across a
 * quiet pause or a sleep that is over are spread first (at most
 * CR_PROMOTE_PER_TICK a call). Lock held */
static struct cr_entry*
cr_spare_head(struct cache_refresh* cr, struct cr_group* g, time_t now)
{
	int i;
	for(i=0; i<CR_PROMOTE_PER_TICK; i++) {
		rbnode_type* n = rbtree_first(g->spare);
		struct cr_entry* e;
		if(n == RBTREE_NULL)
			return NULL;
		e = (struct cr_entry*)n->key;
		if(e->spare_since >= *g->spread_at ||
			e->cls == CR_CLS_REFILL)
			return e;
		cr_unfile(cr, e);
		if(!cr_spare_respread(cr, e, e->spare_since, now)) {
			cr_spare_enter(cr, e, now);
			return e;
		}
	}
	return rbtree_first(g->spare) == RBTREE_NULL ? NULL :
		(struct cr_entry*)rbtree_first(g->spare)->key;
}

/** file an entry that is not active, in no tree, for its next warm slot:
 * due at the slot, but not before the window of a cached answer that is
 * still fresh, nor before its retry time. A new name gets its first slot
 * now. Only an entry whose slot has come enters the spare tree, so
 * nothing that is not due waits at its head */
static void
cr_spare_wait(struct cache_refresh* cr, struct cr_entry* e, time_t now,
	int jitter)
{
	time_t t;
	if(e->next_spare == 0)
		e->next_spare = cr_warm_slot(cr, now, 500, 1000);
	t = e->next_spare;
	if(e->deadline > now && e->ttl_full >= CR_MIN_TTL) {
		time_t o = cr_window_open(cr, e->ttl_full, e->deadline) -
			jitter;
		if(t < o)
			t = o;
	}
	if(e->retry_at && t < e->retry_at)
		t = e->retry_at;
	if(t <= now) {
		if(cr_spare_respread(cr, e, t, now))
			return;
		cr_spare_enter(cr, e, now);
		return;
	}
	e->tkey = t;
	cr_file(cr, e, CR_DUE);
}

/** an entry that is not active (any more): warm slots, or parked */
static void
cr_not_active(struct cache_refresh* cr, struct cr_entry* e, time_t now,
	int jitter)
{
	e->flags &= ~(CRF_TIER_ACTIVE|CRF_REFILL|CRF_LATE_WINDOW);
	if(cr_spare_ok(cr, e))
		cr_spare_wait(cr, e, now, jitter);
	else	cr_park(e);
}

void
cr_classify(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_peek* pk, time_t now, int jitter)
{
	time_t tkey;
	log_assert(e->where == CR_NONE);
	cr_entry_clamp(cr, e, now);
	e->flags &= ~CRF_RECHECK;
	if(pk->usable && cr_rcode_failed(pk->rcode)) {
		/* a lookup failed in the last seconds, its error is cached
		 * for NORR_TTL s: not an answer, no TTL sample and no
		 * window, a refill is not done. Looked at again when it
		 * has expired, not on every ask meanwhile */
		e->tries = 0;
		e->tkey = pk->ttl > now ? pk->ttl : now + 1;
		e->flags |= CRF_RECHECK;
		cr_file(cr, e, CR_DUE);
		return;
	}
	if(pk->found && cr_fallback_ok(e)) {
		/* an answer that may not be from the zone's servers, fresh
		 * or not: the refill class, until a refresh replaces it. No
		 * TTL sample and no proof that the name resolves. While the
		 * group is not paused the servers have just failed a
		 * client's lookup: not at once then, counted from the first
		 * look */
		if(!(e->flags & CRF_REFILL_EV) && e->fails == 0 &&
			e->retry_at <= now &&
			CR_GRP(cr, e)->br->state == CR_BR_CLOSED)
			e->retry_at = now + CR_BACKOFF_FIRST;
		e->flags |= CRF_REFILL_EV;
		e->flags &= ~CRF_MEASURE;
		e->tries = 0;
		e->deadline = pk->ttl;
		e->tkey = e->retry_at > now ? e->retry_at : now;
		cr_file(cr, e, CR_DUE);
		return;
	}
	if(pk->usable) {
		long long s = (long long)pk->ttl - (long long)now;
		int just_stored = (e->flags & CRF_MEASURE) || e->tries > 0;
		/* stored by our own refresh: names the refresher fetched
		 * together (a wake, a refill) get a wide jitter on their
		 * next window, so they come due apart */
		int ours = (e->flags & CRF_MEASURE) && (e->flags & CRF_EVER);
		int jmax;
		/* a fresh answer ends a wait for a warm refresh */
		e->wait_since = 0;
		if((e->flags & CRF_MEASURE) && (e->flags & CRF_EVER) &&
			e->last_refresh <= now)
			/* stored when our refresh finished */
			s = (long long)pk->ttl - (long long)e->last_refresh;
		/* a TTL sample from NOERROR answers only (an error is cached
		 * for seconds), and only from a new store: just stored, or
		 * an expiry that differs from the last peek */
		if(pk->rcode == LDNS_RCODE_NOERROR && (just_stored ||
			pk->ttl != e->deadline)) {
			long long v = s;
			uint32_t m;
			if(!just_stored) {
				/* estimate from the prefetch time, which does
				 * not depend on when it is looked at; never
				 * under the time that is left */
				v = 10 * ((long long)pk->ttl -
					(long long)pk->prefetch_ttl);
				if(v < s)
					v = s;
			}
			/* one short sample (an upstream cache answering with
			 * its remaining TTL) lowers a measured TTL by at most
			 * a quarter */
			m = cr_ttl_clamp(cr, v);
			if((e->flags & CRF_TTL_MEASURED) &&
				m < e->ttl_full - e->ttl_full/4)
				m = e->ttl_full - e->ttl_full/4;
			e->ttl_full = m;
			if(just_stored)
				e->flags |= CRF_TTL_MEASURED;
			if(e->fails && !(pk->ochain &&
				e->grp != CR_GROUP_DEFAULT &&
				CR_GRP(cr, e)->br->state != CR_BR_CLOSED)) {
				/* a new answer that a client query or a
				 * prefetch stored: the name resolves again,
				 * a success that ends its backoff and its
				 * dead state (A2). Not a CNAME into another
				 * upstream while the name's own group is
				 * not closed: built from the cached CNAME
				 * and the other upstream, it does not show
				 * that the paused upstream answers (35.15),
				 * unless that CNAME was stored after the
				 * pause began (cr_chain_own_hop, 35.16) */
				e->fails = 0;
				e->fail_epochs = 0;
				e->retry_at = 0;
				e->flags &= ~CRF_RFAIL;
			}
		}
		/* fresh in the cache: a refill is done (by someone else) */
		e->flags &= ~(CRF_MEASURE|CRF_SEEN_STALE|CRF_REFILL|
			CRF_REFILL_EV);
		e->tries = 0;
		e->deadline = pk->ttl;
		jmax = cr_window_jitter_max(cr, e->ttl_full);
		if(jmax > 5 && ours)
			/* a long TTL after our refresh: a wide jitter, drawn
			 * from the warm state, so the other sequence is as
			 * before */
			jitter = (int)cr_wrand(cr, (long int)jmax + 1);
		else if(jmax > 5)
			jmax = 5; /* client timing spreads client-fetched names */
		if(jitter > jmax)
			jitter = jmax;
		if(jitter < 0)
			jitter = 0;
		if(!cr_is_active(cr, e, now)) {
			cr_not_active(cr, e, now, jitter);
			return;
		}
		e->flags |= CRF_TIER_ACTIVE;
		tkey = cr_window_open(cr, e->ttl_full, e->deadline) - jitter;
		e->flags &= ~CRF_LATE_WINDOW;
		if(cr->set.prefetch && (time_t)e->gap < (time_t)e->ttl_full/10 &&
			now - e->last_hit < (time_t)e->ttl_full/10) {
			/* clients ask so often that a hit almost surely lands
			 * in stock prefetch's own window (the last tenth of
			 * the TTL), and they still do (prefetch needs a client
			 * hit): open at the very end, two tick spacings
			 * and at least CR_LATE_LEAD s before the expiry, so
			 * prefetch goes first and the fire check finds it
			 * fresh. Never earlier than the normal window */
			time_t ll = (time_t)((120 + cr->set.rate - 1) /
				cr->set.rate);
			time_t lw;
			if(ll < CR_LATE_LEAD)
				ll = CR_LATE_LEAD;
			lw = e->deadline - ll - (time_t)(jitter & 1);
			if(lw > tkey) {
				tkey = lw;
				e->flags |= CRF_LATE_WINDOW;
			}
		}
		if(e->flags & CRF_EVER) {
			/* a refresh that brought back a short remaining TTL
			 * cannot trigger back-to-back refreshes */
			time_t mi = (time_t)e->ttl_full / 2;
			if(mi < CR_MIN_LEAD)
				mi = CR_MIN_LEAD;
			if(tkey < e->last_refresh + mi)
				tkey = e->last_refresh + mi;
		}
	} else {
		int after_refresh = (e->flags & CRF_MEASURE);
		e->flags |= CRF_SEEN_STALE;
		e->flags &= ~CRF_MEASURE;
		if(after_refresh) {
			/* a refresh succeeded and stored nothing usable (TTL
			 * 0, or not cacheable): refreshing it is useless.
			 * Forget the TTL, so it is not active until a client
			 * ask finds a cached answer with a TTL again */
			cr_log("not refreshed again, nothing stored:", e, pk,
				now);
			e->tries = 0;
			e->ttl_full = 0;
			e->flags &= ~CRF_TTL_MEASURED;
			cr_park(e);
			return;
		}
		if((now - e->last_hit <= 2 && e->tries < CR_MAX_TRIES) ||
			(e->ttl_full < CR_MIN_TTL && now - e->last_hit <=
			CR_FIRST_WAIT && cr_spare_qual(cr, e))) {
			/* a client miss is probably in flight: look again
			 * when it is stored. For a name that takes warm
			 * refreshes with no TTL known yet, as long as a
			 * slow lookup may run: parked, nothing would look
			 * at it before its next client ask */
			if(e->tries < 0xff)
				e->tries++;
			e->tkey = now + 2;
			e->flags |= CRF_RECHECK;
			cr_file(cr, e, CR_DUE);
			return;
		}
		e->tries = 0;
		if(e->flags & CRF_REFILL_EV) {
			/* the refill class after a reload: fetched once, in
			 * score order, after its retry time */
			if(e->retry_at > now) {
				e->tkey = e->retry_at;
				cr_file(cr, e, CR_DUE);
			} else	cr_spare_enter(cr, e, now);
			return;
		}
		if(!(e->flags & CRF_TIER_ACTIVE) || !cr_is_active(cr, e, now) ||
			!cr_may_refetch(cr, e)) {
			/* not active: its warm slot (the spare tier paces
			 * it, also after a wake), or it waits for its next
			 * client ask. After a quiet pause or a clock jump an
			 * expired active name waits for its next client
			 * ask */
			cr_not_active(cr, e, now, 0);
			return;
		}
		/* an active name whose entry vanished: refetch it, not
		 * sooner than the refresh interval after the last refresh */
		e->flags |= CRF_REFILL;
		e->wait_since = 0;
		e->deadline = 0;
		tkey = now;
		if(e->flags & CRF_EVER) {
			time_t mi = (time_t)e->ttl_full / 2;
			if(mi < CR_MIN_LEAD)
				mi = CR_MIN_LEAD;
			if(tkey < e->last_refresh + mi)
				tkey = e->last_refresh + mi;
		}
	}
	if(e->retry_at && tkey < e->retry_at)
		tkey = e->retry_at;
	if(tkey < now)
		tkey = now;
	e->tkey = tkey;
	cr_file(cr, e, CR_DUE);
}

/** the window jitter a non-active entry that comes due now was filed
 * with: its key under the window open of its cached answer (cr_classify
 * drew it, cr_spare_wait filed it there). Kept for its slot, so the
 * wide jitter of a long TTL is not undone by the window floor. Not for
 * an entry filed for its retry */
static int
cr_filed_jitter(struct cache_refresh* cr, struct cr_entry* e)
{
	time_t o;
	int jmax;
	if(e->ttl_full < CR_MIN_TTL || e->deadline == 0 ||
		(e->retry_at && e->tkey <= e->retry_at))
		return 0;
	o = cr_window_open(cr, e->ttl_full, e->deadline);
	if(e->tkey >= o)
		return 0;
	jmax = cr_window_jitter_max(cr, e->ttl_full);
	if(o - e->tkey > (time_t)jmax)
		return jmax;
	return (int)(o - e->tkey);
}

void
cr_promote(struct cache_refresh* cr, time_t now)
{
	int i, rechecks = 0;
	for(i=0; i<CR_PROMOTE_PER_TICK; i++) {
		rbnode_type* n = rbtree_first(&cr->due);
		struct cr_entry* e;
		if(n == RBTREE_NULL)
			return;
		e = (struct cr_entry*)n->key;
		if(e->tkey > now)
			return;
		cr_unfile(cr, e);
		if(e->flags & CRF_RECHECK) {
			/* a recheck: peek it again. Only moved to the pending
			 * list, so it has its own budget: a burst of new
			 * names, filed 2 s ahead, would otherwise use up the
			 * promotions and hold back the window openings
			 * behind it past their deadlines */
			e->flags &= ~CRF_RECHECK;
			cr_pend_push(cr, e);
			if(++rechecks < CR_RECHECK_PER_TICK)
				i--;
			continue;
		}
		if(cr_fallback_ok(e))
			/* a refresh of it failed: the class was used up, but
			 * the answer of the fallback is still there */
			e->flags |= CRF_REFILL_EV;
		if(e->flags & CRF_REFILL_EV) {
			/* the refill class, after its retry time */
			cr_spare_enter(cr, e, now);
			continue;
		}
		if(!(e->flags & CRF_TIER_ACTIVE) && e->next_spare != 0 &&
			e->next_spare <= now && cr_spare_ok(cr, e)) {
			/* filed for its warm slot, which has come; an active
			 * name became so without a client ask (its counts
			 * survived a reload): fetched as a spare refresh, its
			 * next client ask makes it active again */
			cr_not_active(cr, e, now, cr_filed_jitter(cr, e));
			continue;
		}
		if(!cr_is_active(cr, e, now)) {
			/* no client asks lately: its warm slot, if it has
			 * come, else due at it (always in the future, so the
			 * entry is not promoted again before then), or it
			 * waits for its next client ask */
			cr_not_active(cr, e, now, cr_filed_jitter(cr, e));
			continue;
		}
		if(e->flags & CRF_REFILL) {
			if(!cr_may_refetch(cr, e)) {
				/* a pause or jump came between: wait for a
				 * client ask */
				e->flags |= CRF_SEEN_STALE;
				cr_park(e);
				continue;
			}
			/* sorts after every name that can still be saved
			 * (cr_ready_cmp), among the refills in the order
			 * they came due */
			e->tkey = now;
			cr_file(cr, e, CR_READY);
		} else if(e->deadline > now + 1) {
			if(e->tkey < cr->resume_at && !cr->quiet_on) {
				/* due before a wake: spread the backlog */
				cr_file_spread(cr, e, now);
				continue;
			}
			e->tkey = e->deadline;
			cr_file(cr, e, CR_READY);
			if(cr->quiet_on)
				e->flags |= CRF_HELD;
		} else if(e->fails) {
			/* a retry after a failure, past the expiry: peek it
			 * again, an active name is fetched again */
			cr_pend_push(cr, e);
		} else {
			/* the window passed before it was looked at: not a
			 * budget problem (the timer sleeps until due) */
			struct cr_group* lg = cr_late_group(cr, e,
				CR_GRP(cr, e));
			enum cr_late_cause c = cr_late_cause_e(cr, e,
				CR_GRP(cr, e), lg);
			cr_count_late(cr, c == CR_LATE_BREAKER ? c :
				CR_LATE_MISSED, lg);
			e->flags |= CRF_SEEN_STALE;
			cr_not_active(cr, e, now, 0);
		}
	}
}

/** cr_ready_head for one group */
static struct cr_entry*
cr_ready_head_g(struct cache_refresh* cr, struct cr_group* g, time_t now)
{
	int i, moved = 0;
	for(i=0; i<CR_LATE_PER_TICK; i++) {
		rbnode_type* n = rbtree_first(g->ready);
		struct cr_entry* e;
		if(n == RBTREE_NULL)
			return NULL;
		e = (struct cr_entry*)n->key;
		if((e->flags & CRF_HELD) && !cr->quiet_on &&
			e->deadline > now + 1 && moved < CR_PROMOTE_PER_TICK) {
			/* ready during a quiet pause, which is over: spread,
			 * not sent with the rest of the backlog. Does not
			 * count as a late head */
			cr_unfile(cr, e);
			cr_file_spread(cr, e, now);
			moved++;
			i--;
			continue;
		}
		if(!(e->flags & CRF_REFILL) && e->deadline <= now + 1) {
			/* too late: drop, never queue. Its next client
			 * ask brings it back. A late-window name is covered
			 * by stock prefetch: not a budget problem */
			struct cr_group* lg = cr_late_group(cr, e, g);
			enum cr_late_cause c = cr_late_cause_e(cr, e, g, lg);
			if(c == CR_LATE_BUDGET && (e->flags & CRF_LATE_WINDOW))
				c = CR_LATE_MISSED;
			cr_unfile(cr, e);
			cr_count_late(cr, c, lg);
			lg->late++;
			e->flags |= CRF_SEEN_STALE;
			/* its warm slot if it qualifies (4.5 step 8.2), else
			 * parked */
			cr_not_active(cr, e, now, 0);
			continue;
		}
		if((e->flags & CRF_REFILL) && !cr_may_refetch(cr, e)) {
			/* expired, and a pause or jump came since it was
			 * filed: the backlog of a sleep is not sent, it
			 * waits for client asks */
			cr_unfile(cr, e);
			cr->st.late_breaker++;
			cr_late_group(cr, e, g)->late++;
			e->flags |= CRF_SEEN_STALE;
			cr_park(e);
			continue;
		}
		return e;
	}
	return NULL;
}

struct cr_entry*
cr_ready_head(struct cache_refresh* cr, time_t now)
{
	return cr_ready_head_g(cr, &cr->grp[CR_GROUP_DEFAULT], now);
}

/** a dead entry that the probe choice looked at: not picked there, and
 * it must not hold the head of its tree while the breaker is half-open.
 * Filed to be looked at again in about CR_BACKOFF_FIRST s (jittered).
 * No query went out: its backoff does not grow, nor start again (it
 * waited that out already). Lock held */
static void
cr_dead_aside(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	time_t b = (CR_BACKOFF_FIRST * (time_t)(80 + cr_jrand(cr, 41))) /
		100;
	cr_unfile(cr, e);
	if(e->retry_at < now + b)
		e->retry_at = now + b;
	e->where = CR_NONE;
	e->tkey = e->retry_at;
	cr_file(cr, e, CR_DUE);
}

/** the first entry of the spare tree's other class (behind the refill
 * and always classes), or NULL. O(log n). Lock held */
static struct cr_entry*
cr_spare_first_other(struct cr_group* g)
{
	struct cr_entry key;
	rbnode_type* n = NULL;
	memset(&key, 0, sizeof(key));
	/* sorts before every entry of the class: the highest rank, and
	 * no name (a tracked name is never empty) */
	key.cls = CR_CLS_OTHER;
	key.rank = (uint32_t)0xffffffff;
	if(rbtree_find_less_equal(g->spare, &key, &n))
		return NULL; /* cannot be: no entry equals the key */
	n = (n && n != RBTREE_NULL) ? rbtree_next(n) :
		rbtree_first(g->spare);
	if(n == RBTREE_NULL ||
		((struct cr_entry*)n->key)->cls != CR_CLS_OTHER)
		return NULL;
	return (struct cr_entry*)n->key;
}

/** cr_probe_pick within one group */
static struct cr_entry*
cr_probe_pick_g(struct cache_refresh* cr, struct cr_group* g, time_t now)
{
	struct cr_entry* head, *best = NULL, *alw = NULL;
	rbnode_type* n;
	int i;
	/* drop the late heads first */
	if(!(head = cr_ready_head_g(cr, g, now))) {
		/* nothing active is ready: the spare tree (the refill after
		 * a reload, the always names, the others), by the same rule,
		 * in tree order */
		if(!(head = cr_spare_head(cr, g, now)))
			return NULL;
		n = &head->node;
		for(i=0; i<CR_PROBE_LOOK && n != RBTREE_NULL; i++) {
			struct cr_entry* e = (struct cr_entry*)n->key;
			n = rbtree_next(n);
			/* one behind the head that waited across a pause or
			 * a sleep is spread first, when it gets to the head */
			if(e != head && e->spare_since < *g->spread_at &&
				e->cls != CR_CLS_REFILL)
				continue;
			if(cr_entry_dead(e)) {
				cr_dead_aside(cr, e, now);
				continue;
			}
			if(!(e->flags & CRF_RFAIL)) {
				/* an always name of the refill class counts as
				 * an always name */
				if(e->cls != CR_CLS_ALWAYS &&
					!(e->flags & CRF_ALWAYS))
					return e;
				if(!alw)
					alw = e;
				continue;
			}
			if(!best || e->fails < best->fails)
				best = e;
		}
		/* the head now: the one above may be dead and set aside, in
		 * the due tree, which holds names of every group that are not
		 * due */
		n = rbtree_first(g->spare);
		if(n != RBTREE_NULL &&
			((struct cr_entry*)n->key)->cls == CR_CLS_REFILL) {
			/* a refill after a start or a reload sorts the always
			 * names among the others by score; off a VPN they
			 * fail one after the other, each failed probe of one
			 * doubling the pause. Look further into the refill
			 * class for a name that is not under
			 * cache-refresh-always and never failed */
			for(i=0; i<CR_PROBE_LOOK_REFILL && n != RBTREE_NULL;
				i++) {
				struct cr_entry* e = (struct cr_entry*)n->key;
				n = rbtree_next(n);
				if(e->cls != CR_CLS_REFILL)
					break;
				if(!(e->flags & (CRF_RFAIL|CRF_ALWAYS)) &&
					!cr_entry_dead(e))
					return e;
			}
		}
		/* always names sort first, and off a VPN they are the ones
		 * that fail: names that never failed (each failed probe of
		 * one doubles the pause) or that failed already. A name of
		 * the other class that never failed goes first, also one
		 * that awaits the spread of a wake (one query). A dead name
		 * failed a refresh: passed over too */
		head = cr_spare_first_other(g);
		n = head ? &head->node : RBTREE_NULL;
		for(i=0; i<CR_PROBE_LOOK && n != RBTREE_NULL; i++) {
			struct cr_entry* e = (struct cr_entry*)n->key;
			n = rbtree_next(n);
			if(!(e->flags & CRF_RFAIL))
				return e;
		}
		return alw ? alw : best;
	}
	n = &head->node;
	for(i=0; i<CR_PROBE_LOOK && n != RBTREE_NULL; i++) {
		struct cr_entry* e = (struct cr_entry*)n->key;
		n = rbtree_next(n);
		/* the head passed these checks; the others are left for
		 * the next ticks, never probed late or as a backlog (a
		 * held one is spread when it gets to the head) */
		if(e != head && ((!(e->flags & CRF_REFILL) &&
			e->deadline <= now + 1) || ((e->flags & CRF_REFILL) &&
			!cr_may_refetch(cr, e)) || ((e->flags & CRF_HELD) &&
			!cr->quiet_on)))
			continue;
		if(cr_entry_dead(e)) {
			/* it fails whatever the upstream does: never the
			 * probe. Set aside, so it does not hold the ready
			 * tree meanwhile */
			cr_dead_aside(cr, e, now);
			continue;
		}
		if(!(e->flags & CRF_RFAIL))
			return e;
		if(!best || e->fails < best->fails)
			best = e;
	}
	/* every candidate failed a refresh before: the one with the
	 * fewest fails. NULL if all were dead: the breaker stays
	 * half-open and waits for a candidate that is not; a group other
	 * than the default probes a name that is not due, or a dead one, now
	 * and then (cr_dead_pick) */
	return best;
}

struct cr_entry*
cr_probe_pick(struct cache_refresh* cr, time_t now)
{
	return cr_probe_pick_g(cr, &cr->grp[CR_GROUP_DEFAULT], now);
}

time_t
cr_dead_due(struct cr_group* g)
{
	/* the interval is for dead names: a wake does not wait for it, and
	 * after a pause a name that is not dead does not (cr_dead_pick
	 * checks it once the table was walked) */
	if(g->dead_wake || g->br->from_open || g->dead_next < g->dead_look)
		return g->dead_look;
	return g->dead_next;
}

/** for cr_dead_pick: the better one of the best so far and e, the one that
 * failed longest ago. The choice does not depend on the order of the bins
 * (the hash seed is random per start). Lock held */
static struct cr_entry*
cr_dead_older(struct cr_entry* best, struct cr_entry* e, time_t now)
{
	if(e->fail_time > now)
		e->fail_time = now; /* the clock stepped back */
	if(!best || e->fail_time < best->fail_time ||
		(e->fail_time == best->fail_time && cr_name_cmp(e, best) < 0))
		return e;
	return best;
}

struct cr_entry*
cr_dead_pick(struct cache_refresh* cr, struct cr_group* g, time_t now)
{
	struct cr_entry* e, *live = NULL, *dead = NULL;
	size_t b;
	int gi = (int)(g - cr->grp), busy = 0;
	if(gi == CR_GROUP_DEFAULT || cr_dead_due(g) > now)
		return NULL;
	/* the names are in any tree or parked: one walk, as rare as the
	 * probe. Only names the refresher would fetch: enough asks or an
	 * always name, a known TTL, not blocked; or one, dead or not, with an
	 * answer of the fallback, which has no known TTL if the group's
	 * servers were away since it was first asked. Any other does not
	 * count, nor one found to be local or blocked (CRF_NOFETCH), or a
	 * name asked once would leave a group whose other names are dead
	 * without a probe (A8) */
	for(b=0; b<cr->nbins; b++) {
		for(e = cr->bins[b]; e; e = e->hnext) {
			if(e->grp != gi || (e->flags & CRF_NOFETCH))
				continue;
			if(cr_entry_dead(e)) {
				if(cr_refill_ok(cr, e) || cr_fallback_ok(e))
					dead = cr_dead_older(dead, e, now);
			} else if(cr_refill_ok(cr, e) || cr_fallback_ok(e))
				live = cr_dead_older(live, e, now);
			else if((e->flags & CRF_BUSY) ||
				e->where == CR_INFLIGHT)
				busy = 1; /* its outcome tells */
		}
	}
	if(live && (g->dead_wake || g->br->from_open))
		return live;
	if(live || busy || !dead) {
		/* after a start a name that is not dead waits for its turn */
		g->dead_look = now + CR_DEAD_WAIT;
		return NULL;
	}
	if(!g->dead_wake && g->dead_next > now) {
		g->dead_look = g->dead_next;
		return NULL;
	}
	return dead;
}

/** the always name that waited longest in the spare tree, behind the
 * refill class, or NULL. O(log n). Lock held */
static struct cr_entry*
cr_spare_first_always(struct cr_group* g)
{
	struct cr_entry key;
	rbnode_type* n = NULL;
	memset(&key, 0, sizeof(key));
	/* sorts after every refill entry and before every always entry:
	 * a wait_since is never negative */
	key.cls = CR_CLS_ALWAYS;
	key.wait_since = (time_t)-1;
	if(rbtree_find_less_equal(g->spare, &key, &n))
		return NULL; /* cannot be: no entry equals the key */
	n = (n && n != RBTREE_NULL) ? rbtree_next(n) :
		rbtree_first(g->spare);
	if(n == RBTREE_NULL ||
		((struct cr_entry*)n->key)->cls != CR_CLS_ALWAYS)
		return NULL;
	return (struct cr_entry*)n->key;
}

/** cr_pick within one group */
static struct cr_entry*
cr_pick_g(struct cache_refresh* cr, struct cr_group* g, time_t now,
	int probe, int* spare)
{
	struct cr_entry* e;
	*spare = 0;
	if(probe) {
		e = cr_probe_pick_g(cr, g, now);
		if(e && e->where == CR_SPARE)
			*spare = 1;
		return e;
	}
	/* the always floor: an always name that waited more than half a
	 * warm interval pre-empts the active tier, at most once a minute.
	 * Refill entries sort before it, but do not hold it back */
	if((e = cr_spare_head(cr, g, now)) != NULL) {
		if(e->cls == CR_CLS_REFILL)
			e = cr_spare_first_always(g);
		if(e && e->cls == CR_CLS_ALWAYS && now - e->wait_since >
			cr->set.warm/2 && (now < cr->last_floor ||
			now - cr->last_floor >= CR_FLOOR_EVERY)) {
			*spare = CR_SPARE_FLOOR;
			return e;
		}
	}
	if((e = cr_ready_head_g(cr, g, now)) != NULL)
		return e;
	/* the spare tier gets the slots the active tier leaves free */
	if((e = cr_spare_head(cr, g, now)) == NULL)
		return NULL;
	*spare = 1;
	return e;
}

int
cr_group_order(struct cache_refresh* cr, int* ord)
{
	int i, j, n = 0;
	/* the default first, the keyed groups by key, the overflow group
	 * last: the order does not depend on the slots (which depend on the
	 * order the names were seen in), so a replay repeats */
	for(i=0; i<CR_GROUPS; i++) {
		uint32_t k;
		if(!cr->grp[i].used)
			continue;
		k = cr->grp[i].key;
		j = n;
		if(i != CR_GROUP_DEFAULT && i != CR_GROUP_OTHER) {
			while(j > 1 && ord[j-1] != CR_GROUP_OTHER &&
				cr->grp[ord[j-1]].key > k) {
				ord[j] = ord[j-1];
				j--;
			}
			if(j > 0 && ord[j-1] == CR_GROUP_OTHER) {
				ord[j] = ord[j-1];
				j--;
			}
		}
		ord[j] = i;
		n++;
	}
	return n;
}

struct cr_entry*
cr_pick(struct cache_refresh* cr, time_t now, int probe, int* spare)
{
	return cr_pick_g(cr, &cr->grp[CR_GROUP_DEFAULT], now, probe, spare);
}

struct cr_entry*
cr_pick_groups(struct cache_refresh* cr, time_t now, const int* allowed,
	const int* probe, int* spare, int* isprobe)
{
	struct cr_entry* e, *best;
	int i, j, n, start, ord[CR_GROUPS];
	*spare = 0;
	*isprobe = 0;
	if(cr->ngroups_used <= 1) {
		/* one group: exactly the pick of one breaker */
		if(!allowed[CR_GROUP_DEFAULT])
			return NULL;
		*isprobe = probe[CR_GROUP_DEFAULT];
		return cr_pick_g(cr, &cr->grp[CR_GROUP_DEFAULT], now,
			probe[CR_GROUP_DEFAULT], spare);
	}
	n = cr_group_order(cr, ord);
	/* 1. the probes: the default first, then round-robin by key from
	 * the one after the last group that probed */
	if(allowed[CR_GROUP_DEFAULT] && probe[CR_GROUP_DEFAULT] &&
		(e = cr_probe_pick_g(cr, &cr->grp[CR_GROUP_DEFAULT], now))) {
		*isprobe = 1;
		*spare = (e->where == CR_SPARE);
		return e;
	}
	for(start=1; start<n; start++)
		if(cr->grp[ord[start]].key > cr->probe_rr_key ||
			ord[start] == CR_GROUP_OTHER)
			break;
	for(j=0; j<n-1; j++) {
		i = ord[1 + ((start-1) + j) % (n-1)];
		if(!allowed[i] || !probe[i])
			continue;
		if((e = cr_probe_pick_g(cr, &cr->grp[i], now)) != NULL) {
			cr->probe_rr_key = (i == CR_GROUP_OTHER) ? 0 :
				cr->grp[i].key;
			*isprobe = 1;
			*spare = (e->where == CR_SPARE);
			return e;
		}
		/* no candidate: the timed probe, a name that is not due or a
		 * dead one, or the group would wait for a client for ever
		 * (A5, A8). Counted as a spare refresh */
		if((e = cr_dead_pick(cr, &cr->grp[i], now)) != NULL) {
			cr->probe_rr_key = (i == CR_GROUP_OTHER) ? 0 :
				cr->grp[i].key;
			*isprobe = CR_PROBE_DEAD;
			*spare = 1;
			return e;
		}
	}
	/* 2. the always floor, over the groups that may issue: the always
	 * name that waited longest */
	best = NULL;
	for(j=0; j<n; j++) {
		i = ord[j];
		if(!allowed[i] || probe[i])
			continue;
		if((e = cr_spare_head(cr, &cr->grp[i], now)) == NULL)
			continue;
		if(e->cls == CR_CLS_REFILL)
			e = cr_spare_first_always(&cr->grp[i]);
		if(e && e->cls == CR_CLS_ALWAYS && now - e->wait_since >
			cr->set.warm/2 && (!best || e->wait_since <
			best->wait_since))
			best = e;
	}
	if(best && (now < cr->last_floor || now - cr->last_floor >=
		CR_FLOOR_EVERY)) {
		*spare = CR_SPARE_FLOOR;
		return best;
	}
	/* 3. ready: earliest deadline first across the groups */
	best = NULL;
	for(j=0; j<n; j++) {
		i = ord[j];
		if(!allowed[i] || probe[i])
			continue;
		if((e = cr_ready_head_g(cr, &cr->grp[i], now)) != NULL &&
			(!best || cr_ready_cmp(e, best) < 0))
			best = e;
	}
	if(best)
		return best;
	/* 4. spare */
	for(j=0; j<n; j++) {
		i = ord[j];
		if(!allowed[i] || probe[i])
			continue;
		if((e = cr_spare_head(cr, &cr->grp[i], now)) != NULL &&
			(!best || cr_spare_cmp(e, best) < 0))
			best = e;
	}
	if(best)
		*spare = 1;
	return best;
}

void
cr_note_issue(struct cache_refresh* cr, struct cr_entry* e, int slot,
	int spare, time_t now, long long now_ms, struct cr_issue_undo* is)
{
	if(is) {
		is->slot = slot;
		is->gen = (slot >= 0 && slot < CR_MAX_SLOTS) ?
			cr->slots[slot].gen : 0;
		is->spare = spare;
		is->refill = (e->flags & CRF_REFILL_EV) ? 1 : 0;
		is->wait_since = e->wait_since;
		is->last_floor = cr->last_floor;
		is->grp = e->grp;
		is->dead = 0;
	}
	cr->last_issue_ms = now_ms;
	cr->minute_count++;
	CR_GRP(cr, e)->last_issue_ms = now_ms;
	CR_GRP(cr, e)->minute_count++;
	CR_GRP(cr, e)->sent++;
	if(slot >= 0 && slot < CR_MAX_SLOTS)
		cr->slots[slot].spare = (uint8_t)(spare ? 1 : 0);
	if(!spare) {
		cr->minute_active++;
		/* from the ready tree: a spare class it had (asked while it
		 * waited in the spare tree) is over, its next warm slot is
		 * the plain one */
		e->cls = CR_CLS_OTHER;
	} else if(spare == CR_SPARE_FLOOR)
		cr->last_floor = now;
	/* the refill class is done once it is issued, and so is the wait
	 * for a warm refresh */
	e->flags &= ~CRF_REFILL_EV;
	e->wait_since = 0;
}

void
cr_issue_dropped(struct cache_refresh* cr, struct cr_issue_undo* is,
	time_t now)
{
	struct cr_entry* x;
	struct cr_group* g = &cr->grp[is->grp];
	if(cr->minute_count > 0)
		cr->minute_count--;
	if(g->minute_count > 0)
		g->minute_count--;
	if(g->sent > 0)
		g->sent--;
	if(!is->spare && cr->minute_active > 0)
		cr->minute_active--;
	cr->last_floor = is->last_floor;
	if(g->br->probe_slot == is->slot && g->br->probe_gen == is->gen)
		g->br->probe_slot = -1; /* probe again */
	if(is->dead) {
		/* nothing was sent: the interval does not start */
		g->dead_next = is->dead_next;
		g->dead_wake = is->dead_wake;
		g->dead_look = now + 2;
	}
	if(cr->slots[is->slot].gen != is->gen)
		return; /* released meanwhile */
	if((x = cr_slot_release_failed(cr, is->slot)) == NULL)
		return; /* not ours any more: evicted, or asked and fired */
	x->where = CR_NONE;
	if(is->refill)
		x->flags |= CRF_REFILL_EV;
	x->wait_since = is->wait_since;
	x->tkey = now + 2;
	x->flags |= CRF_RECHECK;
	cr_file(cr, x, CR_DUE);
}

void
cr_idle_drop(struct cache_refresh* cr, time_t now, size_t bins)
{
	size_t i;
	if(bins > cr->nbins)
		bins = cr->nbins;
	for(i=0; i<bins; i++) {
		struct cr_entry* e, *n;
		size_t b = cr->idle_cursor;
		cr->idle_cursor = (cr->idle_cursor + 1) & (cr->nbins-1);
		for(e = cr->bins[b]; e; e = n) {
			n = e->hnext;
			if(!(e->flags & CRF_BUSY))
				cr_entry_clamp(cr, e, now);
			if(now > e->last_hit && now - e->last_hit >
				cr->set.idle && !(e->flags & CRF_BUSY))
				cr_free_entry(cr, e);
		}
	}
}

void
cr_remark(struct cache_refresh* cr, size_t bins)
{
	while(bins-- > 0 && cr->remark_left > 0) {
		struct cr_entry* e;
		size_t b = cr->remark_cursor;
		cr->remark_cursor = (cr->remark_cursor + 1) & (cr->nbins-1);
		cr->remark_left--;
		for(e = cr->bins[b]; e; e = e->hnext) {
			if(!cr_always_match(cr, e) == !(e->flags & CRF_ALWAYS))
				continue;
			/* marked now (its LRU segment too); filed again by
			 * the drain, as after a client ask (no ask is
			 * counted). One in flight is skipped by the drain:
			 * its outcome files it */
			cr_always_mark(cr, e);
			cr_pend_push(cr, e);
		}
	}
}

size_t
cr_idle_bins(struct cache_refresh* cr, time_t now)
{
	time_t dt = (cr->idle_last && now > cr->idle_last) ?
		now - cr->idle_last : 1;
	time_t sweep = cr->set.idle / 10; /* idle is at least 60 */
	uint64_t b;
	cr->idle_last = now;
	if(dt > cr->set.idle)
		dt = cr->set.idle;
	b = ((uint64_t)cr->nbins * (uint64_t)dt + (uint64_t)sweep - 1) /
		(uint64_t)sweep;
	if(b < CR_IDLE_BINS_PER_TICK)
		b = CR_IDLE_BINS_PER_TICK;
	if(b > (uint64_t)cr->nbins)
		b = (uint64_t)cr->nbins;
	return (size_t)b;
}

int
cr_slot_take(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	int i;
	for(i=0; i<CR_MAX_SLOTS; i++) {
		struct cr_slot* s = &cr->slots[i];
		if(s->gen != 0)
			continue;
		cr->gen_next++;
		if(cr->gen_next == 0)
			cr->gen_next = 1;
		s->gen = cr->gen_next;
		s->started = now;
		s->hash = e->hash;
		s->qtype = e->qtype;
		s->qclass = e->qclass;
		s->cd = e->cd;
		s->qname_len = e->qname_len;
		memcpy(s->qname, e->qname, e->qname_len);
		s->grp = e->grp;
		s->ggen = CR_GRP(cr, e)->ggen;
		s->okey = 0;
		s->ochain = 0;
		s->dead = 0;
		s->dead_next = 0;
		s->dead_wake = 0;
		s->empty = 0;
		s->addrlen = 0;
		s->refill = 0;
		s->ichain = 0;
		s->hop = 0;
		s->asked = 0;
		s->joined = 0;
		s->timed = 0;
		s->fwd = 0;
		s->replied = 0;
		s->wait_since = 0;
		CR_GRP(cr, e)->inflight++;
		cr->inflight++;
		if(e->grp != CR_GROUP_DEFAULT)
			cr->inflight_keyed++;
		e->where = CR_INFLIGHT;
		e->slot_gen = s->gen;
		return i;
	}
	return -1;
}

/** file an entry, in no tree, for its next attempt on its own backoff,
 * from its failure count */
static void
cr_entry_retry(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	time_t b = CR_BACKOFF_FIRST, cap = cr_backoff_cap(cr);
	int i;
	for(i=1; i<e->fails && b < cap; i++)
		b *= 2;
	if(b > cap)
		b = cap;
	/* times U[0.8,1.2], so that names that failed together (an
	 * upstream outage) do not retry together. From the refresher's
	 * own jitter state (the lock is held), not the name hash, whose
	 * seed is random per start: a replay repeats */
	b = (b * (time_t)(80 + cr_jrand(cr, 41))) / 100;
	e->retry_at = now + b;
	e->where = CR_NONE;
	e->tkey = e->retry_at;
	cr_file(cr, e, CR_DUE);
}

/** the next attempt after a failed refresh */
static void
cr_entry_failed(struct cache_refresh* cr, struct cr_entry* e, time_t now)
{
	if(e->fails < 0xff)
		e->fails++;
	e->fail_time = now;
	cr_entry_retry(cr, e, now);
}

/** release a slot; return the entry it was for, if in flight */
static struct cr_entry*
cr_slot_release(struct cache_refresh* cr, int slot)
{
	struct cr_slot* s = &cr->slots[slot];
	struct cr_entry* e = cr_lookup(cr, s->qname, s->qname_len,
		s->qtype, s->qclass, s->cd, s->hash);
	uint32_t gen = s->gen;
	s->gen = 0;
	cr->inflight--;
	if(cr->grp[s->grp].inflight > 0)
		cr->grp[s->grp].inflight--;
	if((s->grp != CR_GROUP_DEFAULT || s->okey != 0) &&
		cr->inflight_keyed > 0)
		cr->inflight_keyed--;
	if(e && (e->where != CR_INFLIGHT || e->slot_gen != gen))
		e = NULL; /* not ours: evicted, asked and fired again */
	return e;
}

/** release a slot whose refresh did not succeed (failed, timed out,
 * aborted, undone); return the entry it was for, if in flight. A network
 * answer mark (CRF_NETOK) set while it was in flight is dropped: the
 * entry is filed to wait, not pushed, so no drain would use the mark in
 * this outage, and a later drain, maybe in another outage, must not
 * (35.17). A dead name that was probed (A5) gets its refill class and its
 * wait back: once the group recovers it is fetched as the group's other
 * dead names are, not a warm interval later. Lock held */
static struct cr_entry*
cr_slot_release_failed(struct cache_refresh* cr, int slot)
{
	struct cr_entry* e = cr_slot_release(cr, slot);
	if(e) {
		e->flags &= ~CRF_NETOK;
		if(cr->slots[slot].dead) {
			if(cr->slots[slot].refill)
				e->flags |= CRF_REFILL_EV;
			e->wait_since = cr->slots[slot].wait_since;
		}
	}
	return e;
}

/** the group a slot in flight was issued for, NULL if that group was
 * reused since; probe is set if it is that group's probe. Lock held */
static struct cr_group*
cr_slot_group(struct cache_refresh* cr, int slot, int* probe)
{
	struct cr_slot* s = &cr->slots[slot];
	struct cr_group* g = &cr->grp[s->grp];
	*probe = 0;
	if(!g->used || g->ggen != s->ggen)
		return NULL;
	*probe = (g->br->probe_slot == slot && g->br->probe_gen == s->gen);
	return g;
}

/** an aborted refresh: look again soon. Not an outcome for the breaker;
 * an aborted probe is sent again. Lock held */
static void
cr_slot_aborted(struct cache_refresh* cr, struct cr_group* g,
	struct cr_entry* e, int probe, time_t now)
{
	cr->st.dropped++;
	if(probe && g)
		g->br->probe_slot = -1;
	if(e) {
		e->where = CR_NONE;
		e->tkey = now + 2;
		e->flags |= CRF_RECHECK;
		cr_file(cr, e, CR_DUE);
	}
}

/** a forward clock jump: the refreshes in flight were not answered
 * while the machine slept, which says nothing about the upstream.
 * Release them as aborted, so they are not counted as timeouts. The
 * mesh states stay; a late answer finds its slot gone. Lock held */
static void
cr_slots_abort(struct cache_refresh* cr, time_t now)
{
	int i, probe;
	for(i=0; i<CR_MAX_SLOTS && cr->inflight > 0; i++) {
		struct cr_group* g;
		if(cr->slots[i].gen == 0)
			continue;
		g = cr_slot_group(cr, i, &probe);
		cr_slot_aborted(cr, g, cr_slot_release_failed(cr, i), probe,
			now);
	}
	for(i=0; i<CR_GROUPS; i++)
		cr->grp[i].br->probe_slot = -1;
}

/** whether an outcome is recorded by the breaker: the probe's while it
 * is half-open, any other while it is closed or ramping */
static int
cr_outcome_counts(struct cr_group* g, int probe)
{
	if(probe && g->br->state == CR_BR_HALF_OPEN)
		return 1;
	return g->br->state == CR_BR_CLOSED || g->br->state == CR_BR_RAMP;
}

/** the outcome counters of a group */
static void
cr_group_outcome(struct cache_refresh* cr, int gi, int fail)
{
	struct cr_group* g = &cr->grp[gi];
	if(fail)
		g->fail++;
	else	g->ok++;
	if(gi == CR_GROUP_DEFAULT)
		return;
	cr->st.done_group++;
	if(fail)
		cr->st.fail_group++;
}

/** a failed refresh, issued for group gi (g is NULL if that group was
 * reused since: recorded nowhere). The name is charged a breaker epoch
 * (A2) only when the breaker records the outcome; an entry that moved to
 * another group since is charged as a name with no history. With silent (no
 * reply, and none to anyone else: A9) the network is blamed: the name is not
 * charged, and the failure counts as one of a name with no history, so that a
 * failed probe doubles the pause. Lock held */
static void
cr_slot_failed(struct cache_refresh* cr, struct cr_group* g, int gi,
	struct cr_entry* e, int probe, int silent, time_t now)
{
	struct cr_entry* ge = (e && e->grp == gi) ? e : NULL;
	int hist = (!silent && ge && (ge->flags & CRF_RFAIL)), first = 0;
	cr->st.fail++;
	cr_group_outcome(cr, gi, 1);
	if(g) {
		if(cr_outcome_counts(g, probe))
			first = cr_fail_first_g(g, ge, silent);
		cr_breaker_record_g(cr, g, 1, first, probe, hist, now);
	}
	if(e) {
		e->flags |= CRF_RFAIL;
		cr_entry_failed(cr, e, now);
	}
}

/** whether a group's upstream fails itself: paused, or its last
 * counted outcome a failure */
static int
cr_group_failing(struct cr_group* g)
{
	return g->br->state == CR_BR_OPEN || g->br->state == CR_BR_HALF_OPEN ||
		g->br->consec > 0;
}

/** a failed refresh of a name whose cached answer is a CNAME into a name
 * of another upstream group (the slot's ochain, okey the target's key,
 * 0 for the default; 35.12, 35.14). Which hop of the chain failed is not
 * known here (cr_slot_outcome_failed takes out the refreshes whose first hop
 * was answered, for a target that is not the default's). The group other
 * than the default is charged: the target's for a default name (by its key:
 * recorded in no breaker if no group has it), the name's own otherwise;
 * never the default, so the hops through a VPN that is gone do not open
 * it. Unless the other side of the chain
 * fails itself (cr_group_failing: a DoH outage, or the other corporate
 * group down): then the failure is recorded in no breaker, so a DoH
 * outage does not open a corporate group through such names (35.13
 * #5). A name charged to the target counts there once since its last
 * success (its epoch is the default's). A probe of the name's own group
 * that is not recorded there is released as aborted: the group picks
 * another. g is the name's own group, NULL if it was reused since (then
 * recorded nowhere). Lock held */
static void
cr_slot_failed_chain(struct cache_refresh* cr, struct cr_group* g, int gi,
	uint32_t okey, struct cr_entry* e, int probe, int silent, time_t now)
{
	int ti = okey ? cr_group_find(cr, okey) : CR_GROUP_DEFAULT;
	struct cr_group* og; /* the other side of the chain */
	cr->st.fail_cname++;
	if(!g) {
		cr_slot_failed(cr, g, gi, e, probe, silent, now);
		return;
	}
	og = (gi == CR_GROUP_DEFAULT) ? g :
		(ti >= 0 ? &cr->grp[ti] : NULL);
	if(gi != CR_GROUP_DEFAULT && !(og && cr_group_failing(og))) {
		/* the name's own group, as a plain failure */
		cr_slot_failed(cr, g, gi, e, probe, silent, now);
		return;
	}
	cr->st.fail++;
	if(probe)
		g->br->probe_slot = -1;
	if(og && cr_group_failing(og)) {
		/* ambiguous: the other side fails too. In no breaker; a
		 * name of a group other than the default counts as that
		 * group's outcome, out of the default's failure share of
		 * the summary warning (35.16) */
		if(gi != CR_GROUP_DEFAULT) {
			cr->st.done_group++;
			cr->st.fail_group++;
		}
	} else if(ti >= 0) {
		/* a default name: its target's group */
		int first = !(e && (e->flags & CRF_RFAIL));
		cr_group_outcome(cr, ti, 1);
		cr_breaker_record_g(cr, &cr->grp[ti], 1, first, 0, 0, now);
	} else {
		cr->st.done_group++;
		cr->st.fail_group++;
	}
	if(e) {
		e->flags |= CRF_RFAIL;
		cr_entry_failed(cr, e, now);
	}
}

/** a probe of a group other than the default failed, but the group's own
 * servers answered its first hop with a CNAME: a later hop failed. They
 * answer, so it is a success for the group (A5); the name itself failed,
 * and backs off. The failure is in no breaker, and out of the default's
 * failure share of the summary warning, as an ambiguous one. Lock held */
static void
cr_slot_hop_answered(struct cache_refresh* cr, struct cr_group* g,
	int ochain, struct cr_entry* e, int dead, time_t now)
{
	cr->st.fail++;
	cr->st.done_group++;
	cr->st.fail_group++;
	if(ochain)
		cr->st.fail_cname++;
	g->ok++;
	cr_breaker_record_g(cr, g, 0, 0, 1, 0, now);
	if(!e)
		return;
	e->flags |= CRF_RFAIL;
	if(dead) {
		e->fail_time = now;
		cr_entry_retry(cr, e, now);
	} else	cr_entry_failed(cr, e, now);
}

/** whether the probe in a slot sent a query of its own. A lookup it joined
 * was sent before, maybe while the servers were gone, and waits for its
 * timeout (up to 120 s): its failure says nothing about them now */
static int
cr_slot_sent(struct cr_slot* s)
{
	return s->asked && !s->joined;
}

/** the probe of a dead name ended, but it sent no query (no server address
 * is known, the network refused it, it joined a lookup, or the mesh gave it
 * up first): the interval and the wake it used are put back, and the next
 * look is at time look. It is repeated every minute while there is no
 * network, so it is not counted as sent. The slot's fields still hold. Lock
 * held */
static void
cr_dead_unsent(struct cache_refresh* cr, struct cr_group* g,
	struct cr_slot* s, time_t look)
{
	if(cr->st.sent > 0)
		cr->st.sent--;
	if(g->sent > 0)
		g->sent--;
	if(s->empty && cr->st.refill > 0)
		cr->st.refill--;
	if(s->joined && cr->st.joined > 0)
		cr->st.joined--;
	g->dead_next = s->dead_next;
	if(s->dead_wake)
		g->dead_wake = 1;
	g->dead_look = look;
}

/** the probe of a dead name failed (A5): as was to be expected, so
 * nothing is counted for the breaker (A2) and it does not open again: the
 * group stays half-open, a name that is not dead can be its probe at any
 * time, and the next dead name is tried CR_DEAD_PROBE_EVERY after this
 * one (a pause of up to 18 min would be longer). The name's backoff does
 * not grow. An outage now, if it was not: the half-open of a start or a
 * wake; unless the other side of its CNAME chain fails too (amb). The next
 * one asks another server address (A10). If it sent no query (asked is 0),
 * then this says nothing: counted as dropped, not as failed. Lock held */
static void
cr_slot_dead_failed(struct cache_refresh* cr, struct cr_group* g, int gi,
	struct cr_slot* s, int amb, int asked, struct cr_entry* e, time_t now)
{
	enum verbosity_value level = VERB_OPS;
	g->br->probe_slot = -1;
	if(asked) {
		cr->st.fail++;
		if(s->ochain)
			cr->st.fail_cname++;
		cr_group_outcome(cr, gi, 1);
		if(!amb) {
			g->br->from_open = 1;
			g->br->ramp_after = 1;
		}
		if(s->addrlen > 0) {
			memcpy(&g->dead_addr, &s->addr, s->addrlen);
			g->dead_addrlen = s->addrlen;
		}
	} else {
		cr->st.dropped++;
		if(g->dead_unsent)
			level = VERB_DETAIL; /* every minute */
	}
	g->dead_unsent = !asked;
	if(verbosity >= level) {
		char zn[LDNS_MAX_DOMAINLEN];
		cr_group_zone(g, zn);
		if(asked)
			verbose(VERB_OPS, "cache-refresh: probe for %s "
				"failed, every name failed before or cannot "
				"be refreshed, next probe in %d s", zn,
				(int)(g->dead_next > now ?
				g->dead_next - now : 0));
		else	verbose(level, "cache-refresh: probe for %s not "
				"sent, next try in %d s", zn,
				(int)(g->dead_look > now ?
				g->dead_look - now : 0));
	}
	if(e) {
		e->flags |= CRF_RFAIL;
		e->fail_time = now;
		cr_entry_retry(cr, e, now);
	}
}

/** a refresh failed or timed out: the slot is released, its other fields
 * still hold (the lock was not released since). Lock held */
static void
cr_slot_outcome_failed(struct cache_refresh* cr, int slot,
	struct cr_group* g, struct cr_entry* e, int probe, time_t now)
{
	struct cr_slot* s = &cr->slots[slot];
	int gi = s->grp, ochain = s->ochain;
	/* A9: no reply at all, from servers that the name shares with others,
	 * and none to anyone else since it was sent: the network's fault, not
	 * the name's */
	int silent = !s->replied && (gi != CR_GROUP_DEFAULT || s->fwd) &&
		!(g && g->heard > s->started);
	if(g && probe && gi != CR_GROUP_DEFAULT &&
		g->br->state == CR_BR_HALF_OPEN) {
		if(s->hop && !s->ichain) {
			cr_slot_hop_answered(cr, g, ochain, e, s->dead, now);
			return;
		}
		if(s->dead) {
			int ti = s->okey ? cr_group_find(cr, s->okey) :
				CR_GROUP_DEFAULT;
			if(!cr_slot_sent(s))
				cr_dead_unsent(cr, g, s, now + CR_DEAD_WAIT);
			cr_slot_dead_failed(cr, g, gi, s, ochain &&
				ti >= 0 && cr_group_failing(&cr->grp[ti]),
				cr_slot_sent(s), e, now);
			return;
		}
		if(s->timed) {
			/* the next pause, whatever its CNAME's upstream does:
			 * one that is not recorded would be followed by the
			 * timed probe of another name at once (A8) */
			if(ochain)
				cr->st.fail_cname++;
			cr_slot_failed(cr, g, gi, e, probe, silent, now);
			return;
		}
	}
	if(ochain && s->okey && s->hop && gi != CR_GROUP_DEFAULT) {
		/* not the probe, that was above. The group's own servers
		 * answered the first hop, with a CNAME into another forward
		 * or stub zone: that one failed. It may look healthy: a
		 * refresh does not use its fallback, while clients get their
		 * answers through it. In no breaker, but a flush of the infra
		 * cache has the group probed, as after any failure */
		cr->st.fail_cname++;
		if(g)
			g->br->hop_fail = 1;
		cr_slot_failed(cr, NULL, gi, e, probe, silent, now);
		return;
	}
	if(ochain)
		cr_slot_failed_chain(cr, g, gi, s->okey, e, probe, silent,
			now);
	else	cr_slot_failed(cr, g, gi, e, probe, silent, now);
}

void
cache_refresh_first_hop(struct cache_refresh* cr, int slot, uint32_t gen,
	int asked, int cname, struct sockaddr_storage* addr,
	socklen_t addrlen)
{
	if(slot < 0 || slot >= CR_MAX_SLOTS)
		return;
	lock_basic_lock(&cr->lock);
	if(gen != 0 && cr->slots[slot].gen == gen) {
		cr->slots[slot].asked = (uint8_t)(asked != 0);
		if(!asked)
			cr->slots[slot].addrlen = 0;
		else if(addr && addrlen <= sizeof(cr->slots[slot].addr)) {
			memcpy(&cr->slots[slot].addr, addr, addrlen);
			cr->slots[slot].addrlen = addrlen;
		}
		if(cname)
			cr->slots[slot].hop = 1;
	}
	lock_basic_unlock(&cr->lock);
}

void
cache_refresh_replied(struct cache_refresh* cr, int slot, uint32_t gen,
	time_t now)
{
	struct cr_group* g;
	int probe;
	if(slot < 0 || slot >= CR_MAX_SLOTS)
		return;
	lock_basic_lock(&cr->lock);
	if(gen != 0 && cr->slots[slot].gen == gen) {
		cr->slots[slot].replied = 1;
		if((g = cr_slot_group(cr, slot, &probe)) != NULL)
			g->heard = now;
	}
	lock_basic_unlock(&cr->lock);
}

void
cache_refresh_hold(struct cache_refresh* cr, time_t until, time_t now)
{
	lock_basic_lock(&cr->lock);
	if(until > now) {
		if(cr->hold_until <= now) {
			/* the refreshes in flight say nothing about the
			 * upstream; a cafe answer must not count for them */
			cr_slots_abort(cr, now);
			verbose(VERB_DETAIL, "cache-refresh: held for cafe "
				"mode");
		}
		if(!cr->quiet_on) {
			cr->quiet_on = 1;
			cr->quiet_since = now;
		}
		cr->hold_until = until;
	} else {
		cr->hold_until = 0;
		if(cr->quiet_on) {
			verbose(VERB_DETAIL, "cache-refresh: cafe mode left, "
				"resuming with a probe");
			cr_resume(cr, now);
		}
	}
	lock_basic_unlock(&cr->lock);
}

int
cache_refresh_servers_flushed(struct cache_refresh* cr, time_t now)
{
	int i, n = 0;
	lock_basic_lock(&cr->lock);
	for(i=0; i<CR_GROUPS; i++) {
		struct cr_group* g = &cr->grp[i];
		struct cr_breaker* b = g->br;
		/* a paused one, or one that waits for a probe. One other than
		 * the default also when its last outcome was a failure, its
		 * own or that of a CNAME's target: its names in backoff get
		 * their turn with its recovery. The ring of any other is
		 * kept */
		if(!g->used || !(b->state == CR_BR_OPEN ||
			b->state == CR_BR_HALF_OPEN ||
			(i != CR_GROUP_DEFAULT && (b->consec > 0 ||
			b->hop_fail))))
			continue;
		/* not logged: one that only has not sent a refresh since the
		 * start or a reload */
		if(b->state != CR_BR_HALF_OPEN || b->from_open ||
			b->ramp_after)
			n++;
		/* a probe in flight goes on: one at a time */
		cr_breaker_half_open_g(g, 1, now);
		if(i != CR_GROUP_DEFAULT) {
			g->dead_wake = 1;
			g->dead_look = 0;
		}
	}
	lock_basic_unlock(&cr->lock);
	if(n > 0)
		verbose(VERB_OPS, "cache-refresh: server state flushed, "
			"%d upstreams wait for a probe", n);
	return n;
}

void
cr_slot_timeouts(struct cache_refresh* cr, time_t now)
{
	int i, probe;
	if(cr->inflight == 0)
		return;
	for(i=0; i<CR_MAX_SLOTS; i++) {
		struct cr_entry* e;
		struct cr_group* g;
		if(cr->slots[i].gen == 0)
			continue;
		if(cr->slots[i].started > now)
			cr->slots[i].started = now; /* the clock stepped back */
		if(now - cr->slots[i].started < CR_SLOT_DEADLINE)
			continue;
		/* the mesh state is not cancelled, a client may have
		 * joined it; only the slot is released */
		g = cr_slot_group(cr, i, &probe);
		e = cr_slot_release_failed(cr, i);
		/* a probe of a dead name that was not sent is counted as
		 * dropped, below */
		if(!(g && probe && cr->slots[i].dead &&
			g->br->state == CR_BR_HALF_OPEN &&
			!cr_slot_sent(&cr->slots[i])))
			cr->st.timeout++;
		cr_slot_outcome_failed(cr, i, g, e, probe, now);
	}
}

int
cache_refresh_done(struct cache_refresh* cr, int slot, uint32_t gen,
	int rcode, time_t now)
{
	struct cr_entry* e;
	struct cr_group* g;
	int pushed = 0, probe, spare, gi;
	if(!cr || slot < 0 || slot >= CR_MAX_SLOTS)
		return 0;
	lock_basic_lock(&cr->lock);
	if(cr->slots[slot].gen != gen) {
		/* timed out already, counted as a failure then, or
		 * released as aborted at a clock jump */
		cr->st.late_outcome++;
		lock_basic_unlock(&cr->lock);
		return 0;
	}
	gi = cr->slots[slot].grp;
	g = cr_slot_group(cr, slot, &probe);
	if(!g)
		/* issued for a group that was reused since: the outcome is
		 * recorded nowhere, the entry is looked at as usual */
		cr->st.late_outcome++;
	spare = cr->slots[slot].spare;
	if(g && probe && gi != CR_GROUP_DEFAULT && cr->slots[slot].joined &&
		!cr->slots[slot].ichain && !cr->slots[slot].asked &&
		!cr_rcode_failed(rcode))
		/* the probe joined a lookup of a client that took the CNAME
		 * from the cache and asked only the target's upstream: the
		 * group's servers were not asked. Also when the chain is not
		 * known here (the message is gone, the CNAME is not): not
		 * asked is not asked. Probe again */
		rcode = -1;
	/* a success pushes the entry: the drain uses its mark */
	if(rcode == LDNS_RCODE_NOERROR || rcode == LDNS_RCODE_NXDOMAIN ||
		rcode == LDNS_RCODE_YXDOMAIN)
		e = cr_slot_release(cr, slot);
	else	e = cr_slot_release_failed(cr, slot);
	if(rcode == -1) {
		/* aborted (jostled, mesh deleted) */
		if(g && probe && cr->slots[slot].dead &&
			!cr_slot_sent(&cr->slots[slot]))
			cr_dead_unsent(cr, g, &cr->slots[slot], now + 2);
		cr_slot_aborted(cr, g, e, probe, now);
	} else if(rcode == CR_RCODE_KEPT) {
		/* the upstream answered, negatively, for a name whose cached
		 * answer is positive; the answer was not stored. Often the
		 * network decides (a VPN that is down, a split horizon): a
		 * success for the breaker, but the name backs off as after
		 * a failure, so it is not fetched again and again; a client
		 * ask fetches and stores it as usual */
		cr->st.kept++;
		cr_group_outcome(cr, gi, 0);
		if(g)
			cr_breaker_record_g(cr, g, 0, 0, probe, 0, now);
		if(e)
			cr_entry_failed(cr, e, now);
	} else if(rcode == LDNS_RCODE_NOERROR ||
		rcode == LDNS_RCODE_NXDOMAIN ||
		rcode == LDNS_RCODE_YXDOMAIN) {
		cr->st.ok++;
		if(spare)
			cr->st.ok_spare++;
		cr_group_outcome(cr, gi, 0);
		if(g)
			cr_breaker_record_g(cr, g, 0, 0, probe, 0, now);
		if(e) {
			/* the next client ask tells whether it was useful */
			e->flags |= CRF_USEFUL;
			if(spare)
				e->flags |= CRF_USE_SPARE;
			else	e->flags &= ~CRF_USE_SPARE;
			e->fails = 0;
			e->fail_epochs = 0;
			e->retry_at = 0;
			e->flags &= ~CRF_RFAIL;
			/* also if it joined a client's lookup: one that used
			 * the fallback is no success */
			e->flags &= ~CRF_FALLBACK;
			e->last_refresh = now;
			e->flags |= CRF_EVER|CRF_MEASURE;
			e->flags &= ~(CRF_REFILL|CRF_REFILL_EV);
			/* the next warm slot, jittered so that names
			 * refreshed together come due apart */
			if(cr->set.warm > 0 && e->cls == CR_CLS_REFILL)
				/* the refill block: twice as wide, so the
				 * names fetched together after a reload do
				 * not come due as a block a warm interval
				 * later */
				e->next_spare = cr_warm_slot(cr, now, 500,
					1500);
			else if(cr->set.warm > 0)
				e->next_spare = cr_warm_slot(cr, now, 750,
					1250);
			/* in no tree: the class is used up */
			e->cls = CR_CLS_OTHER;
			e->where = CR_NONE;
			/* the next tick reads the new expiry */
			cr_pend_push(cr, e);
			pushed = 1;
		}
	} else {
		/* only a name's first failure in a breaker epoch counts,
		 * and not after CR_DEAD_EPOCHS epochs in a row */
		cr_slot_outcome_failed(cr, slot, g, e, probe, now);
	}
	lock_basic_unlock(&cr->lock);
	return pushed;
}

int
cr_rcode_failed(int rcode)
{
	return rcode != LDNS_RCODE_NOERROR && rcode != LDNS_RCODE_NXDOMAIN &&
		rcode != LDNS_RCODE_YXDOMAIN;
}

enum cr_verdict
cr_verdict(struct cache_refresh* cr, struct cr_entry* e, struct cr_peek* pk,
	int qblocked, int local, time_t now)
{
	/* a name whose answer was blocked is never fetched into an empty
	 * cache */
	if((e->flags & CRF_BLOCKED) && !pk->usable)
		return CR_SKIP_BLOCKED;
	if(qblocked)
		return CR_SKIP_BLOCKED;
	if(!pk->usable && pk->blocked) {
		/* the expired entry's answer is blocked now (the lists
		 * were reloaded since it was stored) */
		e->flags |= CRF_BLOCKED;
		return CR_SKIP_BLOCKED;
	}
	if(local)
		return CR_SKIP_LOCAL;
	if(pk->found && !cr_rcode_failed(pk->rcode) && cr_fallback_ok(e)) {
		/* an answer that may not be from the zone's servers is
		 * replaced, fresh or negative as it is. A blocked one is
		 * not */
		if(!pk->blocked)
			return CR_FIRE;
		e->flags |= CRF_BLOCKED;
		return CR_SKIP_BLOCKED;
	}
	if(pk->usable && e->ttl_full >= CR_MIN_TTL &&
		pk->ttl - now > cr_lead(cr, e->ttl_full) +
		cr_window_jitter_max(cr, e->ttl_full) + 2)
		return CR_SKIP_FRESH; /* renewed by a client or prefetch */
	/* a lookup failed in the last seconds: a failed attempt, retried
	 * on the name's own backoff. Never parked: an always or spare
	 * name has no client ask to bring it back */
	if(pk->found && (now < pk->norec_ttl || (pk->usable &&
		cr_rcode_failed(pk->rcode))))
		return CR_SKIP_FAILED;
	/* an expired failure (the SERVFAIL error_response_cache stored for
	 * NORR_TTL s, an outcome counted when it happened) is as good as
	 * nothing cached: fetch it */
	if(pk->found && !pk->usable && cr_rcode_failed(pk->rcode))
		return CR_FIRE;
	if(pk->found && pk->rcode != LDNS_RCODE_NOERROR)
		return CR_SKIP_OTHER; /* a negative answer, NXDOMAIN */
	if(pk->usable && e->ttl_full < CR_MIN_TTL)
		return CR_SKIP_OTHER;
	if(pk->usable) {
		if(pk->blocked) {
			e->flags |= CRF_BLOCKED;
			return CR_SKIP_BLOCKED;
		}
		e->flags &= ~CRF_BLOCKED;
	}
	return CR_FIRE;
}

void
cr_note_positive(struct cr_entry* e, struct cr_peek* pk)
{
	if(!pk->found || pk->unsure)
		return;
	if(pk->positive)
		e->flags |= CRF_POSITIVE;
	else if(pk->rcode == LDNS_RCODE_NOERROR ||
		pk->rcode == LDNS_RCODE_NXDOMAIN)
		e->flags &= ~CRF_POSITIVE;
}

/** the final target of the CNAME chain of a cached answer, copied into
 * the peek. The rrsets are locked */
static void
cr_peek_cname(struct cr_entry* e, struct reply_info* rep,
	struct cr_peek* pk)
{
	uint8_t* sname = e->qname;
	size_t snamelen = e->qname_len, i;
	for(i=0; i<rep->an_numrrsets; i++) {
		struct ub_packed_rrset_key* s = rep->rrsets[i];
		if(ntohs(s->rk.type) == LDNS_RR_TYPE_CNAME &&
			ntohs(s->rk.rrset_class) == e->qclass &&
			snamelen == s->rk.dname_len &&
			query_dname_compare(sname, s->rk.dname) == 0)
			get_cname_target(s, &sname, &snamelen);
	}
	if(sname == e->qname || snamelen == 0 ||
		snamelen > sizeof(pk->cname))
		return;
	memmove(pk->cname, sname, snamelen);
	pk->cname_len = snamelen;
}

/** when the name's own answer rrset (of its type, or the CNAME that
 * starts its chain) was stored in the rrset cache, read under its lock
 * (35.16); not found if there is none or a DNAME above the name is in
 * the answer. The rrsets are locked */
void
cr_peek_own(struct cr_entry* e, struct reply_info* rep,
	struct cr_peek* pk)
{
	size_t i;
	for(i=0; i<rep->an_numrrsets; i++) {
		struct ub_packed_rrset_key* s = rep->rrsets[i];
		uint16_t t = ntohs(s->rk.type);
		if(t == LDNS_RR_TYPE_DNAME) {
			/* a CNAME synthesized from a cached DNAME for the
			 * name is stored anew without asking anyone. A
			 * DNAME further down the chain (in the target's
			 * zone) says nothing about the first hop */
			if(dname_strict_subdomain_c(e->qname, s->rk.dname)) {
				pk->own_found = 0;
				pk->own_added = 0;
				return;
			}
			continue;
		}
		if((t == e->qtype || t == LDNS_RR_TYPE_CNAME) &&
			ntohs(s->rk.rrset_class) == e->qclass &&
			e->qname_len == s->rk.dname_len &&
			query_dname_compare(e->qname, s->rk.dname) == 0) {
			pk->own_found = 1;
			pk->own_added = ((struct packed_rrset_data*)
				s->entry.data)->ttl_add;
		}
		if(pk->cname_len > 0 && t == e->qtype &&
			ntohs(s->rk.rrset_class) == e->qclass &&
			pk->cname_len == s->rk.dname_len &&
			query_dname_compare(pk->cname, s->rk.dname) == 0) {
			pk->tgt_found = 1;
			pk->tgt_added = ((struct packed_rrset_data*)
				s->entry.data)->ttl_add;
		}
	}
}

/**
 * Peek at the message cache without side effects (except the LRU touch
 * of the lookup); check the answer against the adblock lists while the
 * rrsets are locked.
 */
static void
cr_peek_cache(struct module_env* env, struct cr_entry* e, time_t now,
	struct adblock* ab, struct cr_peek* pk)
{
	struct msgreply_entry* m;
	struct reply_info* rep;
	memset(pk, 0, sizeof(*pk));
	m = msg_cache_lookup(env, e->qname, e->qname_len, e->qtype,
		e->qclass, (uint16_t)(e->cd?BIT_CD:0), 0, 0);
	if(!m)
		return;
	rep = (struct reply_info*)m->entry.data;
	pk->found = 1;
	pk->ttl = rep->ttl;
	pk->prefetch_ttl = rep->prefetch_ttl;
	pk->norec_ttl = rep->serve_expired_norec_ttl;
	pk->rcode = FLAGS_GET_RCODE(rep->flags);
	if(rep->security == sec_status_bogus ||
		rep->security == sec_status_secure_sentinel_fail)
		pk->rcode = LDNS_RCODE_SERVFAIL;
	/* until the rrsets are looked at: the records may be only a CNAME to
	 * a name without the type (an AAAA name with an IPv4 only target) */
	pk->unsure = (pk->rcode == LDNS_RCODE_NOERROR &&
		rep->an_numrrsets > 0);
	/* an expired entry is still checked against the adblock lists: a
	 * refill must not fetch an answer that is blocked now. A time of
	 * 0 makes the lock ignore the rrset TTLs */
	if(rrset_array_lock(rep->ref, rep->rrset_count,
		TTL_IS_EXPIRED(rep->ttl, now) ? 0 : now)) {
		struct query_info qi;
		size_t i;
		memset(&qi, 0, sizeof(qi));
		qi.qname = e->qname;
		qi.qname_len = e->qname_len;
		qi.qtype = e->qtype;
		qi.qclass = e->qclass;
		pk->usable = !TTL_IS_EXPIRED(rep->ttl, now);
		pk->positive = (pk->unsure &&
			!dns_reply_is_negative(&qi, rep));
		pk->unsure = 0;
		for(i=0; i<rep->rrset_count; i++)
			if(rep->rrsets[i]->rk.flags & PACKED_RRSET_FALLBACK)
				pk->fallback = 1;
		if(e->qtype != LDNS_RR_TYPE_CNAME)
			cr_peek_cname(e, rep, pk);
		cr_peek_own(e, rep, pk);
		if(ab && pk->rcode == LDNS_RCODE_NOERROR &&
			rep->an_numrrsets > 0) {
			struct adblock_match am;
			pk->blocked = adblock_check_reply(ab, &qi, rep, NULL, 0,
				&env->adblock_scratch, &am);
		}
		rrset_array_unlock(rep->ref, rep->rrset_count);
	}
	lock_rw_unlock(&m->entry.lock);
}

int
cr_query_blocked(struct adblock* ab, struct query_info* qinfo,
	struct adb_regex_scratch** sc)
{
	struct adblock_match am;
	/* adblock_log_block is never called: the report counts its lines
	 * as client blocks */
	return ab && adblock_check_query(ab, qinfo, NULL, 0, sc, &am) ==
		adblock_block;
}

/** the adblock engine, fetched fresh: fast_reload swaps it */
static struct adblock*
cr_adblock(struct module_env* env)
{
	if(!env->auth_zones || !adblock_active(env->auth_zones->adblock))
		return NULL;
	return env->auth_zones->adblock;
}

/** log a refresh or a skip at VERB_ALGO */
static void
cr_log(const char* what, struct cr_entry* e, struct cr_peek* pk,
	time_t now)
{
	char nm[LDNS_MAX_DOMAINLEN], t[16], c[16];
	if(verbosity < VERB_ALGO)
		return;
	dname_str(e->qname, nm);
	sldns_wire2str_type_buf(e->qtype, t, sizeof(t));
	sldns_wire2str_class_buf(e->qclass, c, sizeof(c));
	if(pk->found && !pk->usable)
		verbose(VERB_ALGO, "cache-refresh: %s %s %s %s (cached entry "
			"expired %lld s ago, hits %d, gap %d, ttl %d)", what,
			nm, t, c, (long long)(now - pk->ttl), (int)e->hits,
			(int)e->gap, (int)e->ttl_full);
	else if(pk->found)
		verbose(VERB_ALGO, "cache-refresh: %s %s %s %s (ttl left "
			"%lld, hits %d, gap %d, ttl %d)", what, nm, t, c,
			(long long)(pk->ttl - now), (int)e->hits, (int)e->gap,
			(int)e->ttl_full);
	else	verbose(VERB_ALGO, "cache-refresh: %s %s %s %s (not cached, "
			"hits %d, gap %d, ttl %d)", what, nm, t, c,
			(int)e->hits, (int)e->gap, (int)e->ttl_full);
}

/* ---------------- upstream groups (design 35) ---------------- */

/** set up a free group slot for a new key: a fresh breaker, closed
 * (a zone seen at run time gives no sign of trouble) or half-open (the
 * state file load: the start half-opens every group). Lock held */
static void
cr_group_new(struct cache_refresh* cr, int gi, uint32_t key,
	uint8_t* zone, size_t zone_len, int half_open, time_t now)
{
	struct cr_group* g = &cr->grp[gi];
	struct cr_breaker* b = g->br;
	uint32_t ggen = g->ggen + 1;
	memset(b, 0, sizeof(*b));
	b->state = CR_BR_CLOSED;
	b->probe_slot = -1;
	b->epoch = 1;
	/* from the key only, not from when the group is created (the
	 * drain or a regroup walk may come first): a replay repeats */
	b->seed = key ^ 2463534242U;
	if(b->seed == 0)
		b->seed = 1;
	rbtree_init(g->ready, &cr_ready_cmp);
	rbtree_init(g->spare, &cr_spare_cmp);
	*g->spread_at = 0;
	*g->spread_span = 0;
	g->key = key;
	g->ggen = ggen ? ggen : 1;
	g->used = 1;
	g->members = 0;
	g->inflight = 0;
	g->last_issue_ms = -1;
	g->minute_count = 0;
	g->sent = g->ok = g->fail = g->opens = g->resumed = g->late = 0;
	g->multi = 0;
	/* with the state file load every name of the group may be dead, and
	 * when one was probed last is not known: a start that repeats sends
	 * at most one such probe in CR_DEAD_WAIT (A5) */
	g->dead_next = half_open ? now + CR_DEAD_WAIT : 0;
	g->dead_wake = 0;
	g->dead_look = 0;
	g->dead_skips = 0;
	g->dead_lately = 0;
	g->dead_addrlen = 0;
	g->dead_unsent = 0;
	g->heard = 0;
	g->sweep = 0;
	g->zone_len = 0;
	if(zone && zone_len > 0 && zone_len <= sizeof(g->zone)) {
		memmove(g->zone, zone, zone_len);
		g->zone_len = (uint8_t)zone_len;
	}
	cr->ngroups_used++;
	if(half_open) {
		b->state = CR_BR_HALF_OPEN;
		b->since = now;
		b->ramp_after = 0;
		b->from_open = 0;
	}
}

int
cr_group_map(struct cache_refresh* cr, uint32_t key, uint8_t* zone,
	size_t zone_len, int at_load, time_t now)
{
	int i, free_i = -1;
	if(key == 0)
		return CR_GROUP_DEFAULT;
	for(i=1; i<CR_GROUP_OTHER; i++) {
		struct cr_group* g = &cr->grp[i];
		if(!g->used) {
			if(free_i < 0)
				free_i = i;
			continue;
		}
		if(g->key != key)
			continue;
		if(!g->multi && zone && zone_len > 0 && (g->zone_len !=
			zone_len || query_dname_compare(g->zone, zone) != 0))
			g->multi = 1;
		return i;
	}
	if(free_i >= 0) {
		cr_group_new(cr, free_i, key, zone, zone_len, at_load, now);
		return free_i;
	}
	/* the table is full: the overflow group, never the default */
	if(!cr->grp[CR_GROUP_OTHER].used)
		cr_group_new(cr, CR_GROUP_OTHER, 0, NULL, 0, at_load, now);
	if(!cr->regroup_logged) {
		cr->regroup_logged = 1;
		verbose(VERB_OPS, "cache-refresh: more than %d upstream "
			"groups, the rest share one breaker", CR_GROUP_OTHER-1);
	}
	return CR_GROUP_OTHER;
}

int
cr_group_find(struct cache_refresh* cr, uint32_t key)
{
	int i;
	if(key == 0)
		return -1;
	for(i=1; i<CR_GROUP_OTHER; i++)
		if(cr->grp[i].used && cr->grp[i].key == key)
			return i;
	return -1;
}

int
cr_group_of_key(struct cache_refresh* cr, uint32_t key)
{
	int i, gi;
	if(key == 0)
		return CR_GROUP_DEFAULT;
	if((gi = cr_group_find(cr, key)) >= 0)
		return gi;
	for(i=1; i<CR_GROUP_OTHER; i++)
		if(!cr->grp[i].used)
			return -1;
	return cr->grp[CR_GROUP_OTHER].used ? CR_GROUP_OTHER : -1;
}

void
cr_group_move(struct cache_refresh* cr, struct cr_entry* e, int gi)
{
	if(e->grp == gi)
		return;
	/* a network answer seen in the old group says nothing about the
	 * servers of the new one */
	e->flags &= ~CRF_NETOK;
	if(CR_GRP(cr, e)->members > 0)
		CR_GRP(cr, e)->members--;
	e->grp = (uint8_t)gi;
	CR_GRP(cr, e)->members++;
	/* its next failure counts as a first in the new group; the dead
	 * count is kept, a success resets it */
	e->fail_epoch = (uint8_t)(CR_GRP(cr, e)->br->epoch - 1);
}

void
cr_groups_reclaim(struct cache_refresh* cr)
{
	int i;
	for(i=1; i<CR_GROUPS; i++) {
		struct cr_group* g = &cr->grp[i];
		if(!g->used || g->members > 0 || g->inflight > 0)
			continue;
		/* no entry and no refresh refers to it: kept for reuse,
		 * its breaker forgotten (its trees are empty) */
		if(i != CR_GROUP_OTHER && cr->grp[CR_GROUP_OTHER].used)
			/* a keyed slot is free while keys share the overflow
			 * group: the next tick walks the table, and the first
			 * overflowed key seen gets the slot */
			cr->gens_valid = 0;
		g->used = 0;
		g->key = 0;
		g->zone_len = 0;
		g->multi = 0;
		g->br->probe_slot = -1;
		cr->ngroups_used--;
	}
	if(cr->ngroups_used > 1 && cr->grp[CR_GROUP_DEFAULT].members == 0 &&
		cr->grp[CR_GROUP_DEFAULT].inflight == 0 &&
		cr->br.state == CR_BR_HALF_OPEN && !cr->br.from_open &&
		cr->br.probe_slot < 0) {
		/* every name resolves through another group: an empty
		 * default has nothing to probe, and would show a probe
		 * forever. Closed, as a group created at run time */
		cr->br.state = CR_BR_CLOSED;
		cr->br.k = 0;
		cr_ring_clear(&cr->br);
	}
}

/** the upstream of a name, with the root key cache of the refresher.
 * Worker 0. With nolock the caller holds the forwards and hints read
 * locks */
static void
cr_upstream(struct cache_refresh* cr, struct module_env* env,
	struct query_info* qi, int nolock, struct iter_upstream* up)
{
	struct iter_upstream_root root;
	root.valid = cr->root_valid;
	root.qclass = cr->root_qclass;
	root.fwd_gen = cr->root_fwd_gen;
	root.hints_gen = cr->root_hints_gen;
	root.skey = cr->root_skey;
	iter_stub_fwd_upstream_env(env, qi, nolock, &root, up);
	cr->root_valid = root.valid;
	cr->root_qclass = root.qclass;
	cr->root_fwd_gen = root.fwd_gen;
	cr->root_hints_gen = root.hints_gen;
	cr->root_skey = root.skey;
	if(up->no_cache) {
		/* a forward-no-cache or stub-no-cache zone: its names are
		 * never refreshed (CR_SKIP_LOCAL), they get no group of
		 * their own (35.16) */
		up->key = 0;
		up->zone_len = 0;
	}
}

/** the query of an entry, pointing at its name */
static void
cr_entry_qinfo(struct cr_entry* e, struct query_info* qi)
{
	memset(qi, 0, sizeof(*qi));
	qi->qname = e->qname;
	qi->qname_len = e->qname_len;
	qi->qtype = e->qtype;
	qi->qclass = e->qclass;
}

int
cr_own_fresh(struct cr_peek* pk, time_t since, time_t now)
{
	/* a network answer for the name itself (35.17): a refetch whose
	 * equal answer kept the cached rrsets, with their store time */
	if(pk->net_ok)
		return 1;
	/* a store time in the future is from before a backward clock
	 * step (since is clamped to now then): no proof */
	if(pk->own_found && pk->own_added > since && pk->own_added <= now)
		return 1;
	/* a chain inside the group's upstream: its old first hop kept,
	 * its target fetched again through the same servers */
	return !pk->ochain && pk->tgt_found && pk->tgt_added > since &&
		pk->tgt_added <= now;
}

void
cr_chain_own_hop(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_peek* pk, time_t now)
{
	struct cr_breaker* b;
	if(!pk->ochain || e->grp == CR_GROUP_DEFAULT)
		return;
	b = CR_GRP(cr, e)->br;
	/* the store of the name's own CNAME after the pause began came
	 * from the group's servers (a CNAME kept from before it, with
	 * only its target fetched again through the other upstream, does
	 * not). A CNAME is stored anew only when the cached one has
	 * expired; a refetch from the network (serve-expired, prefetch)
	 * whose equal CNAME kept the cached one is seen by net_ok. ochain
	 * is looked at only while the group is not closed (since is the
	 * start of its outage then) (35.16, 35.17) */
	if(cr_own_fresh(pk, b->since, now))
		pk->ochain = 0;
}

int
cr_group_answered(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_peek* pk, time_t now)
{
	struct cr_group* g = CR_GRP(cr, e);
	struct cr_breaker* b = g->br;
	time_t store_est;
	int open, outage;
	/* 1. not the default: a DoH outage behaves as before */
	if(e->grp == CR_GROUP_DEFAULT)
		return 0;
	/* 2. paused, or half-open (a probe in flight, or every candidate
	 * dead) */
	if(b->state != CR_BR_OPEN && b->state != CR_BR_HALF_OPEN)
		return 0;
	/* the answer is that of another server (forward-first) */
	if(e->flags & CRF_FALLBACK)
		return 0;
	/* 3. a usable NOERROR answer with records (a CNAME to a name with
	 * no data is one too: the servers answered), and not a CNAME into a
	 * name with another upstream: its CNAME may come from the rrset
	 * cache and its target through that other upstream, with the
	 * group's own servers never asked (35.5). Unless that CNAME was
	 * stored after the pause began (cr_chain_own_hop cleared ochain,
	 * 35.16) */
	if(!pk->usable || pk->rcode != LDNS_RCODE_NOERROR ||
		(!pk->positive && pk->cname_len == 0) || pk->ochain)
		return 0;
	/* 4. not stored by our own refresh */
	if((e->flags & CRF_MEASURE) && (e->flags & CRF_EVER))
		return 0;
	/* 5. newly observed: rechecked after a client miss (tries, or a
	 * miss seen while the group was not closed: tries is reset after
	 * CR_MAX_TRIES rechecks), or a strictly later expiry than at the
	 * last peek (35.13). The first look at it (a new name, or one
	 * whose deadline a refetch cleared) is such an expiry: deadline
	 * is 0 and pk->ttl absolute; an old cached answer fails 6 */
	if(!(e->tries > 0 || (e->flags & CRF_GMISS) ||
		pk->ttl > e->deadline))
		return 0;
	/* 6. stored after the pause began: the store time from the
	 * prefetch time (ttl - ttl/10 at the store), at most 9 s late.
	 * And the name's own rrset too: a message built anew from an
	 * rrset the group's servers sent before the pause (with another
	 * name's answer) gets a new prefetch time (35.16) */
	store_est = pk->ttl - 10 * (pk->ttl - pk->prefetch_ttl);
	if(store_est - 10 < b->since ||
		(pk->own_found && !cr_own_fresh(pk, b->since, now)))
		return 0;
	open = (b->state == CR_BR_OPEN);
	/* an outage: open, or half-open after a pause it opened for. The
	 * half-open of a wake, a start or a reload with no outage before
	 * is ended as well, as a successful probe, but it ended no pause:
	 * not counted, not logged */
	outage = open || b->from_open;
	if(outage && verbosity >= VERB_OPS) {
		char nm[LDNS_MAX_DOMAINLEN], zn[LDNS_MAX_DOMAINLEN];
		dname_str(e->qname, nm);
		cr_group_zone(g, zn);
		verbose(VERB_OPS, "cache-refresh: a client answer for %s ends "
			"the pause for %s, ramping up", nm, zn);
	}
	/* as a successful probe: a probe still in flight reports later
	 * as an ordinary outcome */
	cr_breaker_recovered(cr, g, open || b->ramp_after, outage, now);
	e->flags &= ~CRF_GMISS;
	if(!outage)
		return 0;
	g->resumed++;
	cr->st.resumed++;
	return 1;
}

int
cr_group_seen(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_peek* pk, time_t now)
{
	int r = cr_group_answered(cr, e, pk, now);
	if(pk->usable)
		e->flags &= ~CRF_GMISS;
	else if(e->grp != CR_GROUP_DEFAULT &&
		CR_GRP(cr, e)->br->state != CR_BR_CLOSED)
		/* a client miss of a paused group's name: its answer, when
		 * stored, may end the pause (guard 5) */
		e->flags |= CRF_GMISS;
	return r;
}

/* look at the forwards and hints generations, and walk part of the
 * table to move entries whose upstream group changed. Worker 0, before
 * the refresher lock: the lock order is forwards, hints, refresher */
void
cache_refresh_regroup(struct cache_refresh* cr, struct module_env* env,
	time_t now)
{
	uint32_t fg, hg;
	size_t bins = CR_REGROUP_BINS_PER_TICK;
	if(!env || !env->fwds || !env->hints)
		return;
	lock_rw_rdlock(&env->fwds->lock);
	lock_rw_rdlock(&env->hints->lock);
	fg = env->fwds->gen;
	hg = env->hints->gen;
	if(cr->gens_valid && fg == cr->fwd_gen && hg == cr->hints_gen &&
		cr->regroup_left == 0) {
		lock_rw_unlock(&env->hints->lock);
		lock_rw_unlock(&env->fwds->lock);
		return;
	}
	lock_basic_lock(&cr->lock);
	if(!cr->gens_valid || fg != cr->fwd_gen || hg != cr->hints_gen) {
		/* a change during a walk starts it again */
		cr->regroup_hurry = cr->gens_valid;
		cr->fwd_gen = fg;
		cr->hints_gen = hg;
		cr->gens_valid = 1;
		cr->root_valid = 0;
		cr->regroup_left = cr->count > 0 ? cr->nbins : 0;
		cr->regroup_cursor = 0;
	}
	while(bins-- > 0 && cr->regroup_left > 0) {
		struct cr_entry* e;
		size_t b = cr->regroup_cursor;
		cr->regroup_cursor = (cr->regroup_cursor + 1) & (cr->nbins-1);
		cr->regroup_left--;
		for(e = cr->bins[b]; e; e = e->hnext) {
			struct query_info qi;
			struct iter_upstream up;
			int gi, where;
			uint32_t held;
			if((e->flags & CRF_BUSY) || e->where == CR_INFLIGHT)
				continue;
			cr_entry_qinfo(e, &qi);
			cr_upstream(cr, env, &qi, 1, &up);
			gi = cr_group_map(cr, up.key, up.zone, up.zone_len, 0,
				now);
			if(gi == e->grp)
				continue;
			/* filed back into the same kind of tree with the
			 * same key: no re-jitter of the whole table */
			where = e->where;
			held = e->flags & CRF_HELD;
			cr_unfile(cr, e);
			cr_group_move(cr, e, gi);
			if(where == CR_DUE || where == CR_READY ||
				where == CR_SPARE) {
				cr_file(cr, e, where);
				e->flags |= held;
			}
		}
	}
	lock_basic_unlock(&cr->lock);
	lock_rw_unlock(&env->hints->lock);
	lock_rw_unlock(&env->fwds->lock);
}

/** drain the pending list: peek and classify each entry */
static void
cr_drain(struct cache_refresh* cr, struct module_env* env, time_t now)
{
	int i;
	for(i=0; i<CR_DRAIN_PER_TICK && cr->pend_head; i++) {
		struct cr_entry* e = cr->pend_head;
		struct cr_peek pk;
		struct query_info qi;
		struct iter_upstream up;
		int jitter, netok, was;
		cr_pend_remove(cr, e);
		if(e->where == CR_INFLIGHT)
			continue; /* its outcome pushes it */
		cr_unfile(cr, e);
		/* a network answer seen since the last look, used once;
		 * taken before the unlocked window, so one that comes in
		 * it pushes the entry again for a new peek */
		netok = (e->flags & CRF_NETOK) != 0;
		e->flags &= ~CRF_NETOK;
		e->flags |= CRF_BUSY;
		lock_basic_unlock(&cr->lock);
		cr_peek_cache(env, e, now, NULL, &pk);
		pk.net_ok = netok;
		/* its upstream group, in the window without the lock */
		cr_entry_qinfo(e, &qi);
		cr_upstream(cr, env, &qi, 0, &up);
		if(pk.cname_len > 0 && env->fwds && env->hints) {
			/* the upstream of its CNAME target: one more lookup,
			 * only for a chain (guard 3 of cr_group_answered) */
			struct iter_upstream tup;
			qi.qname = pk.cname;
			qi.qname_len = pk.cname_len;
			cr_upstream(cr, env, &qi, 0, &tup);
			if(!tup.no_cache && tup.key != up.key)
				pk.ochain = 1;
		}
		lock_basic_lock(&cr->lock);
		jitter = (int)cr_jrand(cr, 6);
		e->flags &= ~CRF_BUSY;
		was = e->grp;
		cr_group_move(cr, e, cr_group_map(cr, up.key, up.zone,
			up.zone_len, 0, now));
		if(e->grp != was)
			pk.net_ok = 0; /* from the servers it had before */
		if(pk.fallback && !(e->flags & CRF_MEASURE))
			/* also for a name that was not in the table when its
			 * lookup used the fallback. Not right after our own
			 * refresh: its answer may not be cacheable */
			e->flags |= CRF_FALLBACK;
		if(e->grp == CR_GROUP_DEFAULT)
			/* set before its group was known, or for the target
			 * of its CNAME */
			e->flags &= ~CRF_FALLBACK;
		cr_chain_own_hop(cr, e, &pk, now);
		cr_note_positive(e, &pk);
		cr_always_mark(cr, e);
		if(pk.found && !pk.usable)
			cr_log("look:", e, &pk, now);
		/* before cr_classify, which overwrites what it compares */
		(void)cr_group_seen(cr, e, &pk, now);
		cr_classify(cr, e, &pk, now, jitter);
	}
}

/** cr_name_local, and the upstream of the name (fire time, 35.2): the
 * no-cache lookup it does anyway gives the group. up->key is 0 when
 * the name is local */
static int
cr_name_local_up(struct cache_refresh* cr, struct module_env* env,
	struct local_zones* zones, struct query_info* qi,
	struct iter_upstream* up)
{
	memset(up, 0, sizeof(*up));
	if(zones && local_zones_covers(zones, qi))
		return 1;
	if(env->auth_zones && auth_zones_downstream_covers(env->auth_zones,
		qi))
		return 1;
	if(env->fwds && env->hints) {
		cr_upstream(cr, env, qi, 0, up);
		if(up->no_cache)
			return 1;
	}
	return 0;
}

int
cr_name_local(struct module_env* env, struct local_zones* zones,
	struct query_info* qi)
{
	if(zones && local_zones_covers(zones, qi))
		return 1;
	if(env->auth_zones && auth_zones_downstream_covers(env->auth_zones,
		qi))
		return 1;
	if(env->fwds && env->hints && iter_stub_fwd_no_cache_env(env, qi))
		return 1;
	return 0;
}

/** spacing between issues in milliseconds, at the rate of now (the
 * ramp included) */
static long long
cr_spacing_ms(struct cache_refresh* cr, time_t now)
{
	return 60000 / (long long)cr_gate_rate(cr, now);
}

/**
 * Run the fire checks on a ready head and issue it. Lock held on entry
 * and on return. The entry is unfiled. A probe is recorded as the
 * breaker's probe only when it is issued; a skip does not use it.
 * @return 1 if the tick is used up (issued or skipped), 0 if the entry
 * only moved to its new upstream group.
 */
int
cr_fire(struct cache_refresh* cr, struct module_env* env,
	struct local_zones* zones, struct cr_entry* e, time_t now,
	long long now_ms, int probe, int spare)
{
	struct query_info qi;
	struct adblock* ab;
	struct cr_peek pk;
	int qblocked = 0, local = 0, slot, res, keep;
	uint32_t gen;
	uint16_t qflags;
	struct cr_issue_undo is;
	struct iter_upstream up;
	struct sockaddr_storage after;
	socklen_t afterlen = 0;
	time_t leeway;
	enum cr_verdict v;
	int was = e->where, gi, ti = -1, ochain = 0;
	uint32_t held = e->flags & CRF_HELD, okey = 0;
	/* not cleared: the drain's next look uses it, or, once it is in
	 * flight, its outcome (dropped unless it succeeds) */
	int netok = (e->flags & CRF_NETOK) != 0;
	struct cr_group* tg = NULL;
	/* the timed probe (cr_dead_pick); dead: and its name is dead */
	int timed = (probe == CR_PROBE_DEAD), dead, own;
	/* its cached answer is one of the fallback */
	int marked;
	cr_unfile(cr, e);
	e->flags |= CRF_BUSY;
	lock_basic_unlock(&cr->lock);
	memset(&up, 0, sizeof(up));
	memset(&after, 0, sizeof(after));

	memset(&qi, 0, sizeof(qi));
	qi.qname = e->qname;
	qi.qname_len = e->qname_len;
	qi.qtype = e->qtype;
	qi.qclass = e->qclass;
	ab = cr_adblock(env);
	qblocked = cr_query_blocked(ab, &qi, &env->adblock_scratch);
	if(!qblocked)
		local = cr_name_local_up(cr, env, zones, &qi, &up);
	cr_peek_cache(env, e, now, ab, &pk);
	if(!qblocked && !local && pk.cname_len > 0 && env->fwds &&
		env->hints) {
		/* a name whose answer is a CNAME into a name with another
		 * upstream: a public name into a corporate zone, or a
		 * corporate name into a public one (35.12, 35.14). Only when
		 * the cached answer has a chain: one more lookup at fire
		 * time */
		struct query_info tq;
		struct iter_upstream tup;
		memset(&tq, 0, sizeof(tq));
		tq.qname = pk.cname;
		tq.qname_len = pk.cname_len;
		tq.qtype = e->qtype;
		tq.qclass = e->qclass;
		cr_upstream(cr, env, &tq, 0, &tup);
		if(!tup.no_cache && tup.key != up.key) {
			ochain = 1;
			okey = tup.key;
		}
	}
	pk.ochain = ochain;

	lock_basic_lock(&cr->lock);
	e->flags &= ~CRF_BUSY;
	dead = timed && cr_entry_dead(e);
	marked = (e->flags & CRF_FALLBACK) && e->grp != CR_GROUP_DEFAULT;
	/* the group of its CNAME target, for the hold below and its late
	 * drops (35.13, 35.14) */
	if(!ochain)
		e->ogrp = 0;
	else if(okey == 0)
		e->ogrp = CR_OGRP_DEFAULT;
	else if((ti = cr_group_find(cr, okey)) > 0)
		e->ogrp = (uint8_t)ti;
	else	e->ogrp = (uint8_t)(up.key == 0 ? CR_OGRP_KEYED : 0);
	/* for the skip-fresh classify below; the local ochain keeps
	 * the hold. Only in the group the entry is in: one whose
	 * upstream changed is moved below, unclassified, and the drain
	 * looks at it in its new group */
	pk.net_ok = netok;
	if(cr_group_of_key(cr, up.key) == (int)e->grp)
		cr_chain_own_hop(cr, e, &pk, now);
	cr_note_positive(e, &pk);
	v = cr_verdict(cr, e, &pk, qblocked, local, now);
	if(timed) {
		struct cr_group* g = CR_GRP(cr, e);
		if(v == CR_SKIP_FRESH || v == CR_SKIP_OTHER) {
			/* it asks whether the group's servers answer, whatever
			 * is cached: the answer of a CNAME into another
			 * upstream stays fresh through that upstream while
			 * the group's servers are gone */
			v = CR_FIRE;
			if(pk.blocked) {
				e->flags |= CRF_BLOCKED;
				v = CR_SKIP_BLOCKED;
			}
		}
		if(v != CR_FIRE) {
			/* not sent, the interval does not start: the next one
			 * soon, and this one last. After a round of them a
			 * minute, if a lookup failed lately (a client asks),
			 * or one was not dead: another one may be sent, and
			 * the next pause waits for it (A8). A dead name that
			 * is local or blocked now stays so until a reload: the
			 * interval, as if one was sent */
			e->fail_time = now;
			if(v == CR_SKIP_FAILED || !dead)
				g->dead_lately = 1;
			if(++g->dead_skips >= CR_DEAD_SKIPS) {
				g->dead_look = now + (g->dead_lately ?
					CR_DEAD_WAIT : CR_DEAD_PROBE_EVERY);
				g->dead_skips = 0;
				g->dead_lately = 0;
			} else	g->dead_look = now + 2;
		}
	}
	switch(v) {
	case CR_SKIP_BLOCKED:
		if(qblocked)
			e->flags |= CRF_NOFETCH;
		cr->st.skip_blocked++;
		cr_log("skip, blocked:", e, &pk, now);
		cr_park(e);
		return 1;
	case CR_SKIP_LOCAL:
		e->flags |= CRF_NOFETCH;
		cr->st.skip_local++;
		cr_log("skip, local:", e, &pk, now);
		cr_park(e);
		return 1;
	case CR_SKIP_FRESH:
		cr->st.skip_fresh++;
		cr_log("skip, fresh:", e, &pk, now);
		cr_classify(cr, e, &pk, now, (int)cr_jrand(cr, 6));
		return 1;
	case CR_SKIP_OTHER:
		cr->st.skip_other++;
		cr_log("skip:", e, &pk, now);
		cr_park(e);
		return 1;
	case CR_SKIP_FAILED:
		cr->st.skip_other++;
		/* not a refresh outcome: the breaker does not see it */
		cr_log("skip, failed lately:", e, &pk, now);
		cr_entry_failed(cr, e, now);
		return 1;
	case CR_FIRE:
	default:
		break;
	}
	gi = cr_group_map(cr, up.key, up.zone, up.zone_len, 0, now);
	if(gi != e->grp) {
		/* its upstream changed since it was filed (the regroup walk
		 * has not come to it yet): into the right group's tree with
		 * its key unchanged; nothing is sent, nothing counted */
		cr_group_move(cr, e, gi);
		if(was == CR_DUE || was == CR_READY || was == CR_SPARE) {
			cr_file(cr, e, was);
			e->flags |= held;
		} else	cr_pend_push(cr, e);
		/* the tick is not used: a stale group's probe pick would
		 * otherwise take every tick until the walk ends */
		return 0;
	}
	if(ochain)
		tg = cr_target_group(cr, e);
	if(ochain && !timed && !marked && ((e->grp == CR_GROUP_DEFAULT &&
		cr_keyed_full(cr)) ||
		(tg && (tg->br->state == CR_BR_OPEN ||
		(tg->br->state == CR_BR_HALF_OPEN &&
		tg->br->probe_slot >= 0))))) {
		/* a CNAME into a group that is paused or has its probe in
		 * flight, or, for a default name, into the other upstreams
		 * while their share of the slots is in use: held as that
		 * group's own names are, not sent (35.13, 35.14). A group
		 * that waits half-open with no probe (no name that it can
		 * fetch, or all dead) holds nothing: it may wait for a client
		 * answer of its own names for long. Looked at again in 2 s, or
		 * at the end of the pause; not counted, the tick is not used.
		 * Not the timed probe: its first hop tells (A5). Nor a name
		 * with an answer of the fallback: a CNAME in that says nothing
		 * about the answer of the zone's own servers */
		time_t t = now + 2;
		struct cr_breaker* tb = tg ? tg->br : NULL;
		if(tb && tb->state == CR_BR_OPEN && tb->until > t)
			t = tb->until;
		cr_log("held, its CNAME's upstream is paused or busy:", e,
			&pk, now);
		if(was == CR_SPARE)
			e->next_spare = t;
		e->tkey = t;
		cr_file(cr, e, CR_DUE);
		e->flags |= held;
		return CR_FIRE_HELD;
	}
	if(marked && probe) {
		/* its chain is not known: the first hop tells, and without
		 * an answer to it the probe failed as any other. Not for an
		 * ordinary refresh: while the upstream of that CNAME fails,
		 * often the one of the zone's own CNAME too, a failure is
		 * not charged (cr_slot_failed_chain) */
		ochain = 0;
		okey = 0;
		pk.cname_len = 0;
	}
	slot = cr_slot_take(cr, e, now);
	if(slot < 0) {
		/* the gate checked inflight; cannot happen */
		e->tkey = now + 1;
		cr_file(cr, e, CR_DUE);
		return 1;
	}
	if(timed)
		cr_log(dead?"refresh (probe, dead name)":
			"refresh (probe, spare)", e, &pk, now);
	else cr_log(probe?(spare?(e->cls == CR_CLS_REFILL?
		"refresh (probe, refill)":
		"refresh (probe, spare)"):"refresh (probe)"):
		(spare?(e->cls == CR_CLS_REFILL?"refresh (refill)":
		"refresh (spare)"):"refresh"), e, &pk, now);
	gen = cr->slots[slot].gen;
	cr->slots[slot].okey = okey;
	cr->slots[slot].ochain = (uint8_t)ochain;
	cr->slots[slot].ichain = (uint8_t)(!ochain && pk.cname_len > 0);
	cr->slots[slot].fwd = (uint8_t)(up.fwd != 0);
	/* one that is not dead is an ordinary lookup and an ordinary probe
	 * from here on (A8) */
	cr->slots[slot].timed = (uint8_t)(timed && !dead);
	if(dead) {
		cr->slots[slot].dead = 1;
		cr->slots[slot].dead_next = CR_GRP(cr, e)->dead_next;
		cr->slots[slot].dead_wake =
			(uint8_t)(CR_GRP(cr, e)->dead_wake != 0);
		cr->slots[slot].refill = (e->flags & CRF_REFILL_EV) ? 1 : 0;
		cr->slots[slot].wait_since = e->wait_since;
		cr->slots[slot].empty = (uint8_t)!pk.found;
		memcpy(&after, &CR_GRP(cr, e)->dead_addr, sizeof(after));
		afterlen = CR_GRP(cr, e)->dead_addrlen;
	}
	if(ochain && e->grp == CR_GROUP_DEFAULT)
		cr->inflight_keyed++; /* released by cr_slot_release */
	if(probe) {
		/* before the unlock: the outcome may come before the mesh
		 * call returns */
		CR_GRP(cr, e)->br->probe_slot = slot;
		CR_GRP(cr, e)->br->probe_gen = gen;
	}
	cr_note_issue(cr, e, slot, spare, now, now_ms, &is);
	if(timed) {
		struct cr_group* g = CR_GRP(cr, e);
		is.dead = 1;
		is.dead_next = g->dead_next;
		is.dead_wake = g->dead_wake;
		if(dead)
			g->dead_next = now + CR_DEAD_PROBE_EVERY;
		g->dead_wake = 0;
		g->dead_skips = 0;
		g->dead_lately = 0;
	}
	qflags = (uint16_t)(BIT_RD | (e->cd?BIT_CD:0));
	leeway = (pk.usable ? pk.ttl - now : 0) + PREFETCH_EXPIRY_ADD;
	/* the mesh call uses the slot's copy of the name: the entry may
	 * be freed by another thread once the lock is released, and the
	 * refresh may finish (and release the slot) before the call
	 * returns */
	qi.qname = cr->slots[slot].qname;
	/* keep a positive answer: the one cached, or, with none cached (a
	 * reload cleared the cache, or it was evicted) or its rrsets gone or
	 * replaced, the last one seen. Read under the lock */
	keep = pk.positive || ((!pk.found || pk.unsure ||
		cr_rcode_failed(pk.rcode)) && (e->flags & CRF_POSITIVE));
	if((e->flags & CRF_FALLBACK) && e->grp != CR_GROUP_DEFAULT) {
		/* it may be wrong: any answer replaces it. Its rrsets are
		 * apart from those of the zone's own servers */
		keep = 0;
	}
	own = (e->grp != CR_GROUP_DEFAULT);
	/* before the call: the outcome of a probe that did not leave takes it
	 * back (cr_dead_unsent) */
	cr->st.sent++;
	if(!pk.found)
		cr->st.refill++;
	lock_basic_unlock(&cr->lock);
	res = mesh_new_refresh(env->mesh, &qi, qflags, leeway, keep,
		dead ? &after : NULL, afterlen, own, slot, gen);
	lock_basic_lock(&cr->lock);
	if(res == CR_ISSUE_DROPPED) {
		/* not counted as sent; the entry keeps its class and its
		 * wait */
		cr->st.sent--;
		if(!pk.found)
			cr->st.refill--;
		cr->st.dropped++;
		cr_issue_dropped(cr, &is, now);
	} else if(res == CR_ISSUE_JOINED) {
		cr->st.joined++;
		if(cr->slots[slot].gen == gen)
			cr->slots[slot].joined = 1;
	}
	return 1;
}

int
cr_gate_open(struct cache_refresh* cr, long long now_ms)
{
	time_t now = (time_t)(now_ms/1000);
	return cr->inflight < cr->set.max_inflight &&
		cr->minute_count < cr_gate_rate(cr, now) &&
		(cr->last_issue_ms < 0 ||
		 now_ms >= cr->last_issue_ms + cr_spacing_ms(cr, now));
}

void
cr_minute_blocked_check(struct cache_refresh* cr)
{
	/* only the default group's state says the budget was not used
	 * (an empty default in a configuration of several groups says
	 * nothing); a paused corporate group never holds the factor */
	if(cr->quiet_on || (cr->br.state != CR_BR_CLOSED &&
		(cr->ngroups_used <= 1 ||
		cr->grp[CR_GROUP_DEFAULT].members > 0 ||
		cr->grp[CR_GROUP_DEFAULT].inflight > 0)))
		cr->minute_blocked = 1;
}

/** the outages of groups with servers of their own ended, or the probe after
 * a wake or a quiet pause was answered: their expired names, and those with an
 * answer of the fallback, are fetched again as the refill class, highest score
 * first, at the rate of the ramp. Their backoff is over. One walk for all,
 * after the drain, which sees the probe's own answer. Lock held */
static void
cr_sweep(struct cache_refresh* cr, time_t now)
{
	struct cr_entry* e;
	size_t b;
	int i, any = 0;
	for(i=0; i<CR_GROUPS; i++)
		any |= (cr->grp[i].used && cr->grp[i].sweep);
	if(!any)
		return;
	for(b=0; b<cr->nbins; b++) {
		for(e = cr->bins[b]; e; e = e->hnext) {
			if(!CR_GRP(cr, e)->sweep || e->where == CR_INFLIGHT ||
				(e->flags & CRF_BUSY) || cr_entry_dead(e))
				continue;
			e->retry_at = 0;
			if(!cr_fallback_ok(e) && (e->deadline > now ||
				!cr_refill_ok(cr, e)))
				continue;
			/* out of its tree first: cr_spare_enter sets keys of
			 * the spare tree */
			cr_pend_remove(cr, e);
			cr_unfile(cr, e);
			e->flags &= ~CRF_RECHECK;
			e->flags |= CRF_REFILL_EV;
			cr_spare_enter(cr, e, now);
		}
	}
	for(i=0; i<CR_GROUPS; i++)
		cr->grp[i].sweep = 0;
}

/** the pauses of a group start over with the shortest one after CR_BR_CALM
 * without one, not at the end of the ramp. Lock held */
static void
cr_calm(struct cache_refresh* cr, time_t now)
{
	int i;
	for(i=0; i<CR_GROUPS; i++) {
		struct cr_breaker* b = cr->grp[i].br;
		if(cr->grp[i].used && b->state == CR_BR_CLOSED &&
			now - b->ramp_start >= CR_BR_CALM)
			b->k = 0;
	}
}

long long
cache_refresh_tick(struct cache_refresh* cr, struct module_env* env,
	struct local_zones* zones)
{
	time_t now = *env->now;
	long long now_ms = (long long)env->now_tv->tv_sec*1000 +
		(long long)env->now_tv->tv_usec/1000;
	long long spacing, delay;
	int gate_open, rate, spare, summ, isprobe, i, j, any, cand, nord, r,
		holds, keyed_full;
	int allowed[CR_GROUPS], probe[CR_GROUPS], ord[CR_GROUPS];
	time_t dead_due = now + CR_MAX_SLEEP;
	struct cr_entry* e;
	rbnode_type* n;

	if(!cr->loaded) {
		/* once per process, on the first tick: the process runs as
		 * its user, in its chroot and directory, as when it writes
		 * the file. The file is read without the lock */
		(void)cache_refresh_load_env(cr, now, env);
	}
	/* a change of the forwards or the hints moves names between the
	 * upstream groups; before the lock (forwards, hints, refresher) */
	cache_refresh_regroup(cr, env, now);
	lock_basic_lock(&cr->lock);
	if(cr->sum_start < 0 || now < cr->sum_start)
		cr->sum_start = now; /* the first tick, or a clock step */
	if(cr_clock_check(cr, now, now_ms) == 0 &&
		(now < cr->minute_start || now - cr->minute_start >= 60)) {
		/* a new rate minute; the factor follows the last one */
		if(cr->minute_allow > 0)
			cr_factor_minute(cr);
		cr->minute_start = now;
		cr->minute_count = 0;
		cr->minute_active = 0;
		cr->minute_late = 0;
		cr->minute_blocked = 0;
		cr_groups_minute(cr);
		cr->minute_allow = cr_gate_rate(cr, now);
	}
	if(cr->resume_note) {
		verbose(VERB_DETAIL, "cache-refresh: client queries again, "
			"resuming with a probe");
		cr->resume_note = 0;
	}
	cr_slot_timeouts(cr, now);
	cr_idle_drop(cr, now, cr_idle_bins(cr, now));
	cr_remark(cr, CR_REMARK_BINS_PER_TICK);
	cr_drain(cr, env, now);
	cr_sweep(cr, now);
	cr_calm(cr, now);
	/* before the promotion: an entry due in the tick that starts a
	 * pause is held and spread at resume like the others */
	(void)cr_quiet_check(cr, now);
	cr_promote(cr, now);
	cr_groups_reclaim(cr);
	cr_minute_blocked_check(cr);

	nord = cr_group_order(cr, ord);
	for(j=1; j<nord; j++)
		(void)cr_rate_g(cr, &cr->grp[ord[j]], now); /* a ramp ends */
	rate = cr_gate_rate(cr, now);
	spacing = cr_spacing_ms(cr, now);
	any = 0;
	for(i=0; i<CR_GROUPS; i++) {
		allowed[i] = 0;
		probe[i] = 0;
	}
	/* the other groups' share of the slots is in use: only the
	 * default issues (35.13) */
	keyed_full = cr_keyed_full(cr);
	for(j=0; j<nord; j++) {
		i = ord[j];
		allowed[i] = cr_group_allows(cr, &cr->grp[i], now, now_ms,
			&probe[i]);
		if(keyed_full && i != CR_GROUP_DEFAULT)
			allowed[i] = 0;
		any |= allowed[i];
	}
	gate_open = cr_gate_open(cr, now_ms);
	/* a pick that only moved to its new group (its upstream changed)
	 * does not use the tick: pick again, a bounded number of times.
	 * Names held for their CNAME's group leave the trees and do not
	 * count as a try, up to CR_PROMOTE_PER_TICK of them */
	holds = 0;
	for(j=0; any && gate_open && j<CR_PICK_TRIES; j++) {
		e = cr_pick_groups(cr, now, allowed, probe, &spare, &isprobe);
		if(!e)
			break;
		r = cr_fire(cr, env, zones, e, now, now_ms, isprobe, spare);
		if(r == CR_FIRE_HELD && ++holds < CR_PROMOTE_PER_TICK) {
			j--;
			continue;
		}
		if(r)
			break;
	}
	/* nothing goes out of a group that cannot issue: drop its heads
	 * that are too late now, by their cause */
	nord = cr_group_order(cr, ord);
	for(j=0; j<nord; j++)
		if(!(allowed[ord[j]] && gate_open))
			(void)cr_ready_head_g(cr, &cr->grp[ord[j]], now);

	/* when to look again */
	cand = (cr->pend_head != NULL);
	nord = cr_group_order(cr, ord);
	for(j=0; j<nord; j++) {
		struct cr_group* g = &cr->grp[ord[j]];
		i = ord[j];
		allowed[i] = cr_group_allows(cr, g, now, now_ms, &probe[i]);
		if(i != CR_GROUP_DEFAULT && cr_keyed_full(cr))
			allowed[i] = 0;
		if(cand || !allowed[i])
			continue;
		if(probe[i] ? cr_probe_pick_g(cr, g, now) != NULL :
			(cr_ready_head_g(cr, g, now) != NULL ||
			rbtree_first(g->spare) != RBTREE_NULL))
			cand = 1;
		else if(probe[i] && i != CR_GROUP_DEFAULT) {
			/* no candidate: the timed probe, when it is due (a
			 * look that finds none moves that time) */
			time_t t = cr_dead_due(g);
			if(t <= now)
				cand = 1;
			else if(t < dead_due)
				dead_due = t;
		}
	}
	if(cand) {
		/* a candidate: one spacing from now, plus up to half */
		delay = spacing + (long long)cr_jrand(cr,
			(long int)(spacing/2 + 1));
		if(cr->minute_count >= rate &&
			(cr->minute_start + 60 - now)*1000 > delay)
			delay = (cr->minute_start + 60 - now)*1000;
	} else {
		time_t until = dead_due;
		n = rbtree_first(&cr->due);
		if(n != RBTREE_NULL &&
			((struct cr_entry*)n->key)->tkey < until)
			until = ((struct cr_entry*)n->key)->tkey;
		for(i=0; i<CR_MAX_SLOTS && cr->inflight; i++)
			if(cr->slots[i].gen && cr->slots[i].started +
				CR_SLOT_DEADLINE < until)
				until = cr->slots[i].started +
					CR_SLOT_DEADLINE;
		for(i=0; i<CR_GROUPS; i++) {
			struct cr_group* g = &cr->grp[i];
			struct cr_breaker* b = g->br;
			if(!g->used)
				continue;
			/* the end of the pause. Not in a quiet pause: it stays
			 * open, and the end of that probes every group */
			if(b->state == CR_BR_OPEN && !cr->quiet_on &&
				b->until < until)
				until = b->until;
			if(rbtree_first(g->ready) != RBTREE_NULL &&
				!cr->quiet_on && b->state != CR_BR_OPEN) {
				/* the probe, the in-flight cap or a ramp holds
				 * the ready entries back: drop the late ones in
				 * time */
				struct cr_entry* r = (struct cr_entry*)
					rbtree_first(g->ready)->key;
				if(!(r->flags & CRF_REFILL) && r->deadline - 1 <
					until)
					until = r->deadline - 1;
			}
			if(cr->ngroups_used > 1 && b->state == CR_BR_RAMP &&
				!cr->quiet_on && (i == CR_GROUP_DEFAULT ||
				!cr_keyed_full(cr)) &&
				(rbtree_first(g->ready) != RBTREE_NULL ||
				rbtree_first(g->spare) != RBTREE_NULL)) {
				/* a ramp's sub-cap: its next turn, which may be
				 * past while the other groups' share of the
				 * in-flight slots is in use: that waits for a
				 * slot */
				int q = cr_rate_g(cr, g, now);
				time_t t = g->minute_count >= q ?
					cr->minute_start + 60 :
					(time_t)((g->last_issue_ms +
					60000/(long long)q + 999)/1000);
				if(t < until)
					until = t;
			}
		}
		/* the spacing holds for issues only, a promotion is due at
		 * its time */
		delay = ((long long)until)*1000 - now_ms;
		if(delay < 100)
			delay = 100;
	}
	if(delay > CR_MAX_SLEEP*1000)
		delay = CR_MAX_SLEEP*1000;
	/* other threads cannot bring the timer forward when they push an
	 * entry: look at the pending list every few seconds */
	if(cr->set.threads > 1 && delay > CR_MT_SLEEP*1000)
		delay = CR_MT_SLEEP*1000;
	/* a regroup walk goes on at the next tick: names left in a stale
	 * group that is paused are moved within seconds (35.16) */
	if(cr->regroup_left > 0 && cr->regroup_hurry &&
		delay > CR_REGROUP_SLEEP*1000)
		delay = CR_REGROUP_SLEEP*1000;
	cr->armed_ms = now_ms + delay;
	cr->armed_s = (time_t)(cr->armed_ms / 1000);
	summ = (now - cr->sum_start >= cr->summary_every);
	lock_basic_unlock(&cr->lock);
	/* the summary and the state file: the tick runs at least once a
	 * minute, the delay is not changed for them */
	if(summ)
		cache_refresh_summary(cr, now);
	if(cr_save_due(cr, now))
		(void)cache_refresh_save(cr, now);
	return delay;
}

/** does an entry take part in a refill: it qualifies for warm refreshes
 * (but the tier may be off), and its answer was never blocked (such a
 * name is never fetched into an empty cache) */
static int
cr_refill_ok(struct cache_refresh* cr, struct cr_entry* e)
{
	if(e->flags & (CRF_BLOCKED|CRF_BUSY))
		return 0;
	if(e->where == CR_INFLIGHT)
		return 0;
	if(e->ttl_full < CR_MIN_TTL)
		return 0;
	return e->hits >= (uint16_t)cr->set.min_hits ||
		((e->flags & CRF_ALWAYS) && e->hits >= 1);
}

/** the refill order: the highest score first (it is in the rank field
 * while the entry is in no tree), then by name, type and class, so that
 * the order and the spread do not depend on the hash seed */
static int
cr_refill_sort(const void* a, const void* b)
{
	const struct cr_entry* x = *(struct cr_entry* const*)a;
	const struct cr_entry* y = *(struct cr_entry* const*)b;
	int c;
	if(x->rank > y->rank)
		return -1;
	if(x->rank < y->rank)
		return 1;
	if((c = query_dname_compare((uint8_t*)x->qname,
		(uint8_t*)y->qname)) != 0)
		return c;
	if(x->qtype != y->qtype)
		return x->qtype < y->qtype ? -1 : 1;
	if(x->qclass != y->qclass)
		return x->qclass < y->qclass ? -1 : 1;
	if(x->cd != y->cd)
		return x->cd < y->cd ? -1 : 1;
	return 0;
}

/** file an entry, in no tree, after a refill: the top names into the
 * spare tree as the refill class, the others a warm slot spread over
 * one warm interval. Lock held */
static void
cr_refill_file(struct cache_refresh* cr, struct cr_entry* e, int top,
	time_t now)
{
	if(top) {
		/* fetched once, highest score first, after the probe, at
		 * the paced rate */
		e->flags |= CRF_REFILL_EV;
		if(e->retry_at > now) {
			e->tkey = e->retry_at;
			cr_file(cr, e, CR_DUE);
		} else	cr_spare_enter(cr, e, now);
	} else if(cr->set.warm > 0) {
		/* a warm slot spread over one warm interval, not a block
		 * at the cap */
		e->next_spare = cr_warm_slot(cr, now, 0, 1000);
		cr_spare_wait(cr, e, now, 0);
	}
}

/** a refill of a list of entries, each in no tree with its rank set to
 * its score now: sorted (unless it is already), the top cache-refresh-refill into the refill
 * class, the others a warm slot spread over one warm interval. Lock
 * held. Adds to *marked and *spread */
static void
cr_refill_list(struct cache_refresh* cr, struct cr_entry** list, size_t n,
	time_t now, int sorted, size_t* marked, size_t* spread)
{
	size_t k;
	if(!sorted)
		qsort(list, n, sizeof(*list), &cr_refill_sort);
	for(k=0; k<n; k++) {
		int top = (*marked < (size_t)cr->set.refill);
		if(top)
			(*marked)++;
		else if(cr->set.warm > 0)
			(*spread)++;
		cr_refill_file(cr, list[k], top, now);
	}
}

void
cache_refresh_reload(struct cache_refresh* cr, int cleared, time_t now)
{
	struct cr_entry** list;
	size_t i, n = 0, k, marked = 0, spread = 0;
	if(!cr)
		return;
	/* a full reload creates the forwards and hints anew, their
	 * generations may start at the old values: the next tick reads
	 * them again, recomputes the root key and regroups every name */
	cr->gens_valid = 0;
	cr->root_valid = 0;
	lock_basic_lock(&cr->lock);
	/* the local zones and the lists may be other ones */
	for(i=0; i<cr->nbins; i++) {
		struct cr_entry* e;
		for(e = cr->bins[i]; e; e = e->hnext)
			e->flags &= ~CRF_NOFETCH;
	}
	if(!cleared) {
		lock_basic_unlock(&cr->lock);
		return;
	}
	if(cr->count == 0) {
		/* a start: nothing tracked yet */
		lock_basic_unlock(&cr->lock);
		return;
	}
	/* every entry is looked at again; those that take part are put in
	 * score order. O(n log n), once per reload, with no worker running */
	list = (struct cr_entry**)malloc(cr->count * sizeof(*list));
	if(!list)
		log_err("cache-refresh: out of memory for the refill order, "
			"refilling in table order");
	for(i=0; i<cr->nbins; i++) {
		struct cr_entry* e;
		for(e = cr->bins[i]; e; e = e->hnext) {
			cr_always_mark(cr, e);
			if(e->where == CR_INFLIGHT || (e->flags & CRF_BUSY))
				continue; /* its outcome looks at it again */
			cr_pend_remove(cr, e);
			cr_unfile(cr, e);
			cr_park(e);
			/* the cache is gone: the next client ask looks at
			 * it again */
			e->deadline = 0;
			e->tries = 0;
			e->flags |= CRF_SEEN_STALE;
			e->flags &= ~(CRF_MEASURE|CRF_HELD|CRF_FALLBACK);
			if(!cr_refill_ok(cr, e))
				continue;
			e->rank = cr_decay(e->score, now > e->score_time ?
				now - e->score_time : 0, cr->set.half_life);
			if(list) {
				list[n++] = e;
				continue;
			}
			/* no memory for the order: the first ones found */
			k = (marked < (size_t)cr->set.refill);
			if(k)
				marked++;
			else if(cr->set.warm > 0)
				spread++;
			cr_refill_file(cr, e, (int)k, now);
		}
	}
	if(list) {
		cr_refill_list(cr, list, n, now, 0, &marked, &spread);
		free(list);
	}
	verbose(VERB_OPS, "cache-refresh: reload with the cache cleared, "
		"%d names tracked: refilling %d, %d spread over %d s",
		(int)cr->count, (int)marked, (int)spread, (int)cr->set.warm);
	lock_basic_unlock(&cr->lock);
}

void
cache_refresh_timer_started(struct cache_refresh* cr, long long armed_ms)
{
	time_t now;
	int outage, gi;
	cr->armed_ms = armed_ms;
	if(armed_ms < 0) {
		lock_basic_lock(&cr->lock);
		cr->armed_s = 0;
		lock_basic_unlock(&cr->lock);
		return;
	}
	now = (time_t)(armed_ms/1000) - 1;
	lock_basic_lock(&cr->lock);
	cr->armed_s = (time_t)(armed_ms/1000);
	/* start or reload: one probe before anything else, then the full
	 * rate; no quiet pause until cache-refresh-quiet has passed. A
	 * reload that keeps the refresher during an outage (open, or half
	 * open after a pause) keeps the outage's start: the probe's
	 * success then ramps and spreads the backlog of the whole outage,
	 * as after a wake */
	for(gi=0; gi<CR_GROUPS; gi++) {
		/* every group in use, with its own outage */
		struct cr_breaker* b = cr->grp[gi].br;
		if(!cr->grp[gi].used)
			continue;
		outage = (b->state == CR_BR_OPEN ||
			(b->state == CR_BR_HALF_OPEN && b->from_open));
		b->state = outage ? CR_BR_OPEN : CR_BR_CLOSED;
		b->k = 0;
		b->seed ^= (uint32_t)armed_ms;
		if(b->seed == 0)
			b->seed = 1;
		if(gi == CR_GROUP_DEFAULT) {
			cr->jseed ^= (uint32_t)armed_ms;
			if(cr->jseed == 0)
				cr->jseed = 1;
		}
		cr_breaker_half_open_g(&cr->grp[gi], outage, now);
	}
	cr->quiet_on = 0;
	cr->hold_until = 0;
	if(cr->last_client < now)
		cr->last_client = now;
	if(cr->inflight != 0) {
		/* the old mesh reported its states as aborted; this is a
		 * second safety net */
		int i;
		for(i=0; i<CR_MAX_SLOTS; i++) {
			struct cr_entry* e;
			if(!cr->slots[i].gen)
				continue;
			/* its outcome is lost: look at it again */
			if((e = cr_slot_release(cr, i)) != NULL) {
				e->where = CR_NONE;
				cr_pend_push(cr, e);
			}
		}
		cr->inflight = 0;
		cr->inflight_keyed = 0;
	}
	lock_basic_unlock(&cr->lock);
}

long long
cache_refresh_kick(struct cache_refresh* cr, long long now_ms)
{
	/* worker 0 only fields, no lock */
	if(cr->armed_ms < 0)
		return -1;
	if(cr->armed_ms < now_ms - 1000) {
		/* overdue: a monotonic timer clock stopped during a sleep.
		 * Fire now; armed_ms stays, so the tick sees the jump */
		return 0;
	}
	if(cr->armed_ms <= now_ms + 1000)
		return -1;
	cr->armed_ms = now_ms + 1000;
	lock_basic_lock(&cr->lock);
	cr->armed_s = (time_t)(cr->armed_ms / 1000);
	lock_basic_unlock(&cr->lock);
	return 1000;
}

/** the counters since a base: d = a - b. The struct holds only size_t
 * counters */
static void
cr_stats_since(struct cr_stats* d, const struct cr_stats* a,
	const struct cr_stats* b)
{
	const size_t* pa = (const size_t*)a;
	const size_t* pb = (const size_t*)b;
	size_t* pd = (size_t*)d;
	size_t i, n = sizeof(*d)/sizeof(size_t);
	log_assert(sizeof(*d) % sizeof(size_t) == 0);
	for(i=0; i<n; i++)
		/* a count taken back after a reset (cr_dead_unsent) can be
		 * below the base */
		pd[i] = pa[i] > pb[i] ? pa[i] - pb[i] : 0;
}

/** the state gauge: 1 running, 2 ramp, 3 probe, 4 backoff, 5 quiet.
 * Lock held */
static int
cr_state_gauge(struct cache_refresh* cr)
{
	if(cr->quiet_on)
		return 5;
	if(cr->br.state == CR_BR_OPEN)
		return 4;
	if(cr->br.state == CR_BR_HALF_OPEN)
		return 3;
	if(cr->br.state == CR_BR_RAMP)
		return 2;
	return 1;
}

void
cache_refresh_get_stats(struct cache_refresh* cr, struct cr_stats* st,
	size_t* tracked, int* state, int* factor, int* inflight)
{
	lock_basic_lock(&cr->lock);
	/* a reset moves the base, so the summary line keeps its own
	 * period */
	cr_stats_since(st, &cr->st, &cr->st_base);
	*tracked = cr->count;
	*state = cr_state_gauge(cr);
	*factor = cr->factor_eff;
	*inflight = cr->inflight;
	lock_basic_unlock(&cr->lock);
}

/** the groups gauges: groups in use (the default included), and groups
 * other than the default that are open or half-open. Lock held */
static void
cr_groups_gauge(struct cache_refresh* cr, int* groups, int* open)
{
	int i;
	*groups = 0;
	*open = 0;
	for(i=0; i<CR_GROUPS; i++) {
		struct cr_group* g = &cr->grp[i];
		if(!g->used)
			continue;
		(*groups)++;
		if(i != CR_GROUP_DEFAULT && (g->br->state == CR_BR_OPEN ||
			g->br->state == CR_BR_HALF_OPEN))
			(*open)++;
	}
}

void
cache_refresh_get_groups(struct cache_refresh* cr, int* groups, int* open)
{
	lock_basic_lock(&cr->lock);
	cr_groups_gauge(cr, groups, open);
	lock_basic_unlock(&cr->lock);
}

void
cache_refresh_stats_reset(struct cache_refresh* cr)
{
	lock_basic_lock(&cr->lock);
	cr->st_base = cr->st;
	lock_basic_unlock(&cr->lock);
}

size_t
cache_refresh_get_mem(struct cache_refresh* cr)
{
	size_t m;
	if(!cr)
		return 0;
	lock_basic_lock(&cr->lock);
	m = sizeof(*cr) + cr->nbins*sizeof(*cr->bins) +
		cr->count*(sizeof(struct cr_entry) + 32);
	lock_basic_unlock(&cr->lock);
	return m;
}

/* ---------------- state file (design 10) ---------------- */

int
cr_save_due(struct cache_refresh* cr, time_t now)
{
	/* worker 0 only; a file not read yet (its read failed and is
	 * tried again) is not written */
	if(!cr->state_file || !cr->loaded)
		return 0;
	if(cr->last_save == 0 || now < cr->last_save) {
		/* the first tick, or the clock stepped back */
		cr->last_save = now;
		return 0;
	}
	return now - cr->last_save >= CR_SAVE_EVERY;
}

void
cache_refresh_set_file(struct cache_refresh* cr, struct config_file* cfg)
{
	char* f = NULL;
	if(cfg->cache_refresh_file && cfg->cache_refresh_file[0]) {
		char* full = fname_after_chroot(cfg->cache_refresh_file, cfg,
			1);
		if(!full) {
			log_err("cache-refresh: out of memory for the file "
				"name, no state file");
		} else {
			/* the process runs inside the chroot already */
			char* p = full;
			if(cfg->chrootdir && cfg->chrootdir[0] &&
				strncmp(p, cfg->chrootdir,
				strlen(cfg->chrootdir)) == 0)
				p += strlen(cfg->chrootdir);
			f = strdup(p);
			free(full);
			if(!f)
				log_err("cache-refresh: out of memory for the "
					"file name, no state file");
		}
	}
	/* no worker runs: only the main thread touches these now. A
	 * reload that names another file (or the first one) has the
	 * first tick read it and merge it into the kept table; the old
	 * file was written before this, at the reload. The same file is
	 * not read again */
	if((f == NULL) != (cr->state_file == NULL) ||
		(f && strcmp(f, cr->state_file) != 0)) {
		if(cr->loaded)
			cr->reread = 1;
		cr->loaded = 0;
		cr->load_retry = 0;
	}
	free(cr->state_file);
	cr->state_file = f;
	/* worker 0 and its mesh start again with zeroed counters; the
	 * first tick counts all of their served-expired answers */
	memset(cr->stale_last, 0, sizeof(cr->stale_last));
}

/** state file flags of an entry */
static unsigned
cr_file_flags(uint32_t f)
{
	unsigned r = 0;
	if(f & CRF_BLOCKED)
		r |= CR_FILE_BLOCKED;
	if(f & CRF_EVER)
		r |= CR_FILE_EVER;
	if(f & CRF_TTL_MEASURED)
		r |= CR_FILE_MEASURED;
	if(f & CRF_POSITIVE)
		r |= CR_FILE_POSITIVE;
	if(f & CRF_RFAIL)
		r |= CR_FILE_RFAIL;
	return r;
}

/** entry flags of state file flags */
static uint32_t
cr_flags_of_file(unsigned r)
{
	uint32_t f = 0;
	if(r & CR_FILE_BLOCKED)
		f |= CRF_BLOCKED;
	if(r & CR_FILE_EVER)
		f |= CRF_EVER;
	if(r & CR_FILE_MEASURED)
		f |= CRF_TTL_MEASURED;
	if(r & CR_FILE_POSITIVE)
		f |= CRF_POSITIVE;
	if(r & CR_FILE_RFAIL)
		f |= CRF_RFAIL;
	return f;
}

/** one name of the state file, copied from the table under the lock */
struct cr_rec {
	/** formatted line, set after the copy */
	char* line;
	/** length of the line, the newline included */
	size_t len;
	/** decayed score */
	uint32_t score;
	/** fields of the entry */
	uint32_t gap, ttl_full, flags;
	/** fields of the entry */
	time_t last_hit, last_refresh;
	/** fields of the entry */
	uint16_t qtype, qclass, hits;
	/** fields of the entry */
	uint8_t cd, fails, fail_epochs, qname_len;
	/** query name, wire format, in the names buffer of the copy */
	uint8_t* qname;
};

/** order of the state file: highest score first, then by text, so the
 * file does not depend on the hash seed */
static int
cr_rec_cmp(const void* a, const void* b)
{
	const struct cr_rec* x = *(struct cr_rec* const*)a;
	const struct cr_rec* y = *(struct cr_rec* const*)b;
	size_t n;
	int c;
	if(x->score != y->score)
		return x->score > y->score ? -1 : 1;
	n = x->len < y->len ? x->len : y->len;
	if((c = memcmp(x->line, y->line, n)) != 0)
		return c;
	if(x->len != y->len)
		return x->len < y->len ? -1 : 1;
	return 0;
}

/** format a state file line; returns its length, 0 if it is too long */
static size_t
cr_rec_format(struct cr_rec* r, char* ln, size_t len)
{
	char nm[LDNS_MAX_DOMAINLEN*4 + 8];
	char lr[32];
	int w;
	if(sldns_wire2str_dname_buf(r->qname, r->qname_len, nm, sizeof(nm))
		>= (int)sizeof(nm))
		return 0;
	if(r->flags & CRF_EVER)
		snprintf(lr, sizeof(lr), "%lld", (long long)r->last_refresh);
	else	snprintf(lr, sizeof(lr), "-");
	w = snprintf(ln, len, "%s %u %u %u %u %u %u %lld %s %u %u %u %u\n",
		nm, (unsigned)r->qtype, (unsigned)r->qclass, (unsigned)r->cd,
		(unsigned)r->hits, (unsigned)r->score, (unsigned)r->gap,
		(long long)r->last_hit, lr, (unsigned)r->ttl_full,
		cr_file_flags(r->flags), (unsigned)r->fails,
		(unsigned)r->fail_epochs);
	if(w <= 0 || w >= (int)len)
		return 0; /* would be skipped when read */
	return (size_t)w;
}

int
cr_state_write(struct cache_refresh* cr, FILE* out, time_t now)
{
	struct cr_rec* recs;
	struct cr_rec** order;
	uint8_t* names;
	size_t max, nmax = 0, n = 0, k = 0, i, used = 0, skipped = 0;
	int err = 0;
	/* sized before the lock, from the names tracked now; names asked
	 * meanwhile (or longer ones in their place) wait for the next
	 * write */
	lock_basic_lock(&cr->lock);
	/* some slack for the names the other threads add before the copy */
	max = cr->count + CR_WRITE_SLACK;
	for(i=0; i<cr->nbins; i++) {
		struct cr_entry* e;
		for(e = cr->bins[i]; e; e = e->hnext)
			nmax += e->qname_len;
	}
	lock_basic_unlock(&cr->lock);
	/* the names packed, with room for the slack records */
	nmax += (CR_WRITE_SLACK + 1) * (LDNS_MAX_DOMAINLEN + 1);
	recs = (struct cr_rec*)calloc(max + 1, sizeof(*recs));
	order = (struct cr_rec**)calloc(max + 1, sizeof(*order));
	names = (uint8_t*)malloc(nmax);
	if(!recs || !order || !names) {
		free(recs);
		free(order);
		free(names);
		log_err("cache-refresh: out of memory writing the state file");
		return -1;
	}
	/* under the lock only a copy of the fields, O(n); formatting,
	 * sorting and the file I/O without it */
	lock_basic_lock(&cr->lock);
	for(i=0; i<cr->nbins; i++) {
		struct cr_entry* e;
		for(e = cr->bins[i]; e; e = e->hnext) {
			struct cr_rec* r = &recs[n];
			if(now > e->last_hit && now - e->last_hit > cr->set.idle)
				continue; /* idle: dropped at load anyway */
			if(n >= max || used + e->qname_len > nmax) {
				skipped++; /* changed meanwhile: next write */
				continue;
			}
			r->score = cr_decay(e->score, now > e->score_time ?
				now - e->score_time : 0, cr->set.half_life);
			r->gap = e->gap;
			r->ttl_full = e->ttl_full;
			r->flags = e->flags;
			r->last_hit = e->last_hit;
			r->last_refresh = e->last_refresh;
			r->qtype = e->qtype;
			r->qclass = e->qclass;
			r->hits = e->hits;
			r->cd = e->cd;
			r->fails = e->fails;
			r->fail_epochs = e->fail_epochs;
			r->qname_len = e->qname_len;
			r->qname = names + used;
			memcpy(r->qname, e->qname, e->qname_len);
			used += e->qname_len;
			n++;
		}
	}
	lock_basic_unlock(&cr->lock);
	if(skipped > 0)
		verbose(VERB_OPS, "cache-refresh: %u names changed while the "
			"state file was written, left for the next write",
			(unsigned)skipped);
	for(i=0; i<n && !err; i++) {
		char ln[CR_FILE_LINE];
		size_t l = cr_rec_format(&recs[i], ln, sizeof(ln));
		if(l == 0)
			continue;
		if(!(recs[i].line = (char*)malloc(l))) {
			err = 1;
			break;
		}
		memcpy(recs[i].line, ln, l);
		recs[i].len = l;
		order[k++] = &recs[i];
	}
	if(!err) {
		qsort(order, k, sizeof(*order), &cr_rec_cmp);
		if(fprintf(out, "; unbound cache-refresh v1\n; saved %lld\n",
			(long long)now) < 0)
			err = 1;
		for(i=0; i<k && !err; i++)
			if(fwrite(order[i]->line, 1, order[i]->len, out) !=
				order[i]->len)
				err = 1;
	} else	log_err("cache-refresh: out of memory writing the state file");
	for(i=0; i<n; i++)
		free(recs[i].line);
	free(recs);
	free(order);
	free(names);
	if(err || ferror(out))
		return -1;
	return (int)k;
}

int
cache_refresh_save(struct cache_refresh* cr, time_t now)
{
	char tmp[1100];
	FILE* out;
	int fd, n, err = 0;
	if(!cr || !cr->state_file)
		return 0;
	if(!cr->loaded) {
		/* a stop or reload before the first tick read the file:
		 * the file is newer than this table, leave it as it is */
		verbose(VERB_OPS, "cache-refresh: the state file %s was not "
			"read yet, not written", cr->state_file);
		return 0;
	}
	/* also after an error: the next try is CR_SAVE_EVERY later */
	cr->last_save = now;
	if(strlen(cr->state_file) + 24 > sizeof(tmp)) {
		log_warn("cache-refresh: state file name too long: %s",
			cr->state_file);
		return 0;
	}
	snprintf(tmp, sizeof(tmp), "%s.tmp%u", cr->state_file,
		(unsigned)getpid());
	/* mode 0600: the file says which names were looked up */
	fd = open(tmp, O_WRONLY|O_CREAT|O_EXCL, 0600);
	if(fd == -1 && errno == EEXIST) {
		/* left over by an earlier process with this pid */
		(void)unlink(tmp);
		fd = open(tmp, O_WRONLY|O_CREAT|O_EXCL, 0600);
	}
	if(fd == -1) {
		log_warn("cache-refresh: cannot write the state file %s: %s",
			tmp, strerror(errno));
		return 0;
	}
	if(!(out = fdopen(fd, "w"))) {
		log_warn("cache-refresh: cannot write the state file %s: %s",
			tmp, strerror(errno));
		close(fd);
		(void)unlink(tmp);
		return 0;
	}
	n = cr_state_write(cr, out, now);
	if(n >= 0 && fflush(out) != 0) {
		err = errno;
		n = -2;
	}
#ifdef HAVE_FSYNC
	/* on disk before the rename: a power loss soon after it leaves
	 * the old file or the new one, not an empty one */
	if(n >= 0 && fsync(fileno(out)) != 0)
		log_warn("cache-refresh: could not fsync %s: %s", tmp,
			strerror(errno));
#endif
	if(fclose(out) != 0 && n >= 0) {
		err = errno;
		n = -2;
	}
	if(n < 0) {
		log_warn("cache-refresh: could not write the state file %s: "
			"%s", tmp, n == -1 ? "write error" : strerror(err));
		(void)unlink(tmp);
		return 0;
	}
#ifdef UB_ON_WINDOWS
	(void)unlink(cr->state_file); /* rename() does not replace */
#endif
	if(rename(tmp, cr->state_file) != 0) {
		log_warn("cache-refresh: could not rename %s to %s: %s", tmp,
			cr->state_file, strerror(errno));
		(void)unlink(tmp);
		return 0;
	}
	verbose(VERB_DETAIL, "cache-refresh: wrote %d names to %s", n,
		cr->state_file);
	return 1;
}

/** parse an unsigned decimal number with a range; 0 on error */
static int
cr_parse_num(const char* s, unsigned long long lo, unsigned long long hi,
	unsigned long long* v)
{
	unsigned long long x = 0;
	if(!*s)
		return 0;
	if(strlen(s) > 20)
		return 0;
	for(; *s; s++) {
		if(*s < '0' || *s > '9')
			return 0;
		if(x > (0xffffffffffffffffULL - 9) / 10)
			return 0;
		x = x*10 + (unsigned long long)(*s - '0');
	}
	if(x < lo || x > hi)
		return 0;
	*v = x;
	return 1;
}

/** the number of fields of a state file line */
#define CR_FILE_FIELDS 13

/** split a line in place into fields separated by blanks; returns the
 * number found, at most max+1 (too many) */
static int
cr_split(char* s, char** f, int max)
{
	int n = 0;
	while(*s) {
		while(*s == ' ' || *s == '\t')
			*s++ = 0;
		if(!*s)
			break;
		if(n > max)
			return n;
		f[n++] = s;
		while(*s && *s != ' ' && *s != '\t')
			s++;
	}
	return n;
}

/** a number for a loaded name that depends on the name and the time of
 * the start only (FNV-1a; hashlittle has a random seed per process) */
static uint32_t
cr_load_order(struct cr_entry* e, time_t now)
{
	uint32_t h = 2166136261U;
	size_t i;
	for(i=0; i<4; i++)
		h = (h ^ (uint32_t)(((uint64_t)now >> (8*i)) & 0xff)) *
			16777619U;
	for(i=0; i<e->qname_len; i++)
		h = (h ^ e->qname[i]) * 16777619U;
	h = (h ^ e->qtype) * 16777619U;
	return h ^ (h >> 15);
}

/**
 * Parse a state file line into a new entry (not in the table).
 * @return the entry, or NULL if the line is bad; *idle is set if it is
 *	well formed but idle.
 */
static struct cr_entry*
cr_parse_line(struct cr_settings* set, char* line, time_t now,
	time_t saved, int* idle)
{
	char* f[CR_FILE_FIELDS + 2];
	uint8_t nm[LDNS_MAX_DOMAINLEN + 1];
	size_t nmlen = sizeof(nm);
	unsigned long long qtype, qclass, cd, hits, score, gap, last_hit,
		last_refresh = 0, ttl_full, flags, fails, fail_epochs;
	struct query_info qi;
	struct cr_entry* e;
	*idle = 0;
	if(cr_split(line, f, CR_FILE_FIELDS) != CR_FILE_FIELDS)
		return NULL;
	if(sldns_str2wire_dname_buf(f[0], nm, &nmlen) != 0)
		return NULL;
	if(nmlen == 0 || nmlen > LDNS_MAX_DOMAINLEN)
		return NULL;
	if(!cr_parse_num(f[1], 1, 65535, &qtype) ||
		!cr_parse_num(f[2], 1, 65535, &qclass) ||
		!cr_parse_num(f[3], 0, 1, &cd) ||
		!cr_parse_num(f[4], 1, 65535, &hits) ||
		!cr_parse_num(f[5], 0, 0xffffffffULL, &score) ||
		!cr_parse_num(f[6], 0, 0xffffffffULL, &gap) ||
		!cr_parse_num(f[7], 1, 0x7fffffffffffULL, &last_hit) ||
		(strcmp(f[8], "-") != 0 &&
		 !cr_parse_num(f[8], 1, 0x7fffffffffffULL, &last_refresh)) ||
		!cr_parse_num(f[9], 0, 0x7fffffff, &ttl_full) ||
		!cr_parse_num(f[10], 0, CR_FILE_FLAGS, &flags) ||
		!cr_parse_num(f[11], 0, 255, &fails) ||
		!cr_parse_num(f[12], 0, CR_DEAD_EPOCHS, &fail_epochs))
		return NULL;
	if(cd && qtype != LDNS_RR_TYPE_AAAA)
		return NULL; /* the CD bit is kept only for AAAA */
	if((flags & CR_FILE_EVER) && last_refresh == 0)
		return NULL;
	memset(&qi, 0, sizeof(qi));
	qi.qname = nm;
	qi.qname_len = nmlen;
	qi.qtype = (uint16_t)qtype;
	qi.qclass = (uint16_t)qclass;
	if(!cache_refresh_trackable(&qi))
		return NULL;
	/* a time in the future (the clock went back since): now */
	if((time_t)last_hit > now)
		last_hit = (unsigned long long)now;
	if((time_t)last_refresh > now)
		last_refresh = (unsigned long long)now;
	if(now - (time_t)last_hit > set->idle) {
		*idle = 1;
		return NULL;
	}
	e = (struct cr_entry*)calloc(1, sizeof(*e) + nmlen);
	if(!e)
		return NULL;
	memcpy(e->qname, nm, nmlen);
	e->qname_len = (uint8_t)nmlen;
	e->qtype = (uint16_t)qtype;
	e->qclass = (uint16_t)qclass;
	e->cd = (uint8_t)cd;
	e->hash = (uint32_t)query_info_hash(&qi, (uint16_t)(cd?BIT_CD:0));
	e->hits = (uint16_t)hits;
	e->score = (uint32_t)score;
	e->score_time = saved < now ? saved : now;
	if(e->score_time < (time_t)last_hit)
		e->score_time = (time_t)last_hit;
	e->gap = (uint32_t)gap;
	e->last_hit = (time_t)last_hit;
	e->last_refresh = (time_t)last_refresh;
	e->ttl_full = (uint32_t)ttl_full;
	if(e->ttl_full > 0) {
		/* as cr_ttl_clamp, with the settings copied for the read */
		uint32_t lo = set->min_ttl > 1 ? (uint32_t)set->min_ttl : 1;
		uint32_t hi = set->max_ttl > (int)lo ? (uint32_t)set->max_ttl :
			lo;
		if(e->ttl_full < lo)
			e->ttl_full = lo;
		if(e->ttl_full > hi)
			e->ttl_full = hi;
	}
	/* the failure state (decision A2) is kept: a name that failed
	 * before the restart, or is dead, does not count toward the
	 * breaker as a new one (off a VPN every VPN-only name would
	 * otherwise open it again, and be the probe). Its backoff is not
	 * kept. A name that failed is tried in the refill once its group
	 * closes; a dead one is the probe only of a group other than the
	 * default whose names that can be fetched are all dead (A5, A6,
	 * cr_dead_pick). The epoch of its last failure is set when it is
	 * linked. When it failed is not in the file: before any failure of this process, in an order that
	 * differs per start, so restarts do not probe the same name each
	 * time; not from the hash seed, a replay repeats */
	e->fails = (uint8_t)fails;
	e->fail_epochs = (uint8_t)fail_epochs;
	if(e->fails > 0)
		e->fail_time = -1 - (time_t)(cr_load_order(e, now) >> 2);
	e->flags = cr_flags_of_file((unsigned)flags) | CRF_SEEN_STALE;
	e->where = CR_NONE;
	return e;
}

/** read one line, of at most len-2 characters; returns 0 at the end of
 * the file, -1 for a line that is too long, has a NUL byte in it or has
 * no newline at the end (cut short), which is consumed up to and with
 * its newline only, and 1 for a line */
static int
cr_read_line(FILE* in, char* buf, size_t len)
{
	size_t l;
	char* nl;
	int c;
	if(!fgets(buf, (int)len, in))
		return 0;
	/* a NUL byte in the line hides how far fgets read: the newline is
	 * looked for in the whole buffer. One left there by a longer line
	 * before lies past the end of this read, which fgets ended at the
	 * end of the file: that line is cut short, bad either way */
	nl = (char*)memchr(buf, '\n', len - 1);
	if(nl) {
		*nl = 0;
		l = strlen(buf);
		if(buf + l != nl)
			return -1; /* a NUL byte in it, or cut short */
		if(l > 0 && buf[l-1] == '\r')
			buf[l-1] = 0;
		return 1;
	}
	/* too long or the last line is cut: skip the rest of it */
	while((c = fgetc(in)) != EOF && c != '\n')
		;
	return -1;
}

/** add a loaded entry to an entry of the same name the clients created
 * since the start. Lock held */
static void
cr_merge_loaded(struct cache_refresh* cr, struct cr_entry* e,
	struct cr_entry* l, time_t now)
{
	uint32_t s = cr_decay(l->score, now > l->score_time ?
		now - l->score_time : 0, cr->set.half_life);
	e->score = cr_decay(e->score, now > e->score_time ?
		now - e->score_time : 0, cr->set.half_life);
	if(cr->reread) {
		/* the kept table already holds the asks the file counted
		 * (a reload named another file, or the same one again): the
		 * larger, not the sum */
		if(s > e->score)
			e->score = s;
	} else	e->score = (e->score > 0xffffffffU - s) ? 0xffffffffU :
			e->score + s;
	e->score_time = now > e->score_time ? now : e->score_time;
	if(l->hits > e->hits)
		e->hits = l->hits;
	if(!e->gap)
		e->gap = l->gap;
	if(!e->ttl_full) {
		e->ttl_full = l->ttl_full;
		e->flags |= (l->flags & CRF_TTL_MEASURED);
	}
	if(!(e->flags & CRF_EVER) && (l->flags & CRF_EVER)) {
		e->last_refresh = l->last_refresh;
		e->flags |= CRF_EVER;
	}
	e->flags |= (l->flags & CRF_POSITIVE);
	/* a reload that names another file: the kept entry is newer than
	 * that file, so a block or a failure history it has cleared since
	 * (a success, an unblock) is not brought back */
	if(!cr->reread)
		e->flags |= (l->flags & CRF_BLOCKED);
	if(!cr->reread && !(e->flags & CRF_RFAIL) && e->fails == 0 &&
		(l->flags & CRF_RFAIL)) {
		/* not refreshed since the start: its failure history */
		e->fails = l->fails;
		e->fail_epochs = l->fail_epochs;
		e->fail_time = l->fail_time;
		e->fail_epoch = (uint8_t)(CR_GRP(cr, e)->br->epoch - 1);
		e->flags |= CRF_RFAIL;
	}
	if(e->hits >= 2 && !(e->flags & CRF_PROTECTED))
		cr_protect(cr, e);
}

int
cr_state_read(struct cache_refresh* cr, FILE* in, time_t now,
	struct cr_load_info* info)
{
	return cr_state_read_env(cr, in, now, NULL, info);
}

int
cr_state_read_env(struct cache_refresh* cr, FILE* in, time_t now,
	struct module_env* env, struct cr_load_info* info)
{
	int grouped;
	char line[CR_FILE_LINE + 2];
	struct cr_entry** list = NULL;
	struct cr_settings set;
	size_t n = 0, cap = 0, i, k, marked = 0, spread = 0, max;
	long long saved = 0;
	int r;
	memset(info, 0, sizeof(*info));
	/* cr_read_line looks at the whole buffer */
	memset(line, 0, sizeof(line));
	/* the settings for the parse, read without the lock */
	lock_basic_lock(&cr->lock);
	set = cr->set;
	max = cr->max_names;
	lock_basic_unlock(&cr->lock);
	if(cr_read_line(in, line, sizeof(line)) != 1 ||
		strcmp(line, "; unbound cache-refresh v1") != 0)
		return 0;
	if(cr_read_line(in, line, sizeof(line)) != 1 ||
		strncmp(line, "; saved ", 8) != 0)
		return 0;
	{
		unsigned long long v;
		if(!cr_parse_num(line+8, 0, 0x7fffffffffffULL, &v))
			return 0;
		saved = (long long)v;
	}
	/* parse without the lock, at most max-names entries */
	while((r = cr_read_line(in, line, sizeof(line))) != 0) {
		struct cr_entry* e;
		int idle;
		if(r < 0) {
			info->bad++;
			continue;
		}
		if(line[0] == ';' || line[0] == 0)
			continue;
		if(n >= max) {
			/* the table is full: the rest has lower scores */
			info->stopped = 1;
			break;
		}
		if(!(e = cr_parse_line(&set, line, now, (time_t)saved, &idle))) {
			if(idle)
				info->idle++;
			else	info->bad++;
			continue;
		}
		if(n >= cap) {
			struct cr_entry** nl;
			size_t ncap = cap ? cap*2 : 64;
			if(!(nl = (struct cr_entry**)realloc(list,
				ncap*sizeof(*list)))) {
				free(e);
				log_err("cache-refresh: out of memory reading "
					"the state file");
				break;
			}
			list = nl;
			cap = ncap;
		}
		e->rank = cr_decay(e->score, now > e->score_time ?
			now - e->score_time : 0, set.half_life);
		list[n++] = e;
	}
	/* in refill order, highest score first: sorted without the lock */
	if(n > 0)
		qsort(list, n, sizeof(*list), &cr_refill_sort);
	/* the upstream groups, from the configuration of this process
	 * (not saved): the forwards and hints read locks once for the
	 * file, before the refresher lock */
	grouped = (env && env->fwds && env->hints && n > 0);
	if(grouped) {
		lock_rw_rdlock(&env->fwds->lock);
		lock_rw_rdlock(&env->hints->lock);
	}
	lock_basic_lock(&cr->lock);
	/* link from the lowest score, so the highest scores are the most
	 * recent in the LRU lists */
	k = 0;
	for(i=n; i>0; i--) {
		struct cr_entry* e = list[i-1], *x;
		x = cr_lookup(cr, e->qname, e->qname_len, e->qtype,
			e->qclass, e->cd, e->hash);
		if(x) {
			/* asked since the start: one entry */
			cr_merge_loaded(cr, x, e, now);
			free(e);
			list[i-1] = NULL;
			info->dup++;
			continue;
		}
		if(cr->count >= cr->max_names) {
			free(e);
			list[i-1] = NULL;
			info->full++;
			continue;
		}
		/* stamped in the other clock epoch: its first ask gives no
		 * gap sample, as none spans a pause; the downtime is one */
		e->flags |= (cr->epoch ^ CRF_EPOCH);
		e->grp = CR_GROUP_DEFAULT;
		if(grouped) {
			struct query_info qi;
			struct iter_upstream up;
			cr_entry_qinfo(e, &qi);
			cr_upstream(cr, env, &qi, 1, &up);
			/* a group created by the load starts half-open */
			e->grp = (uint8_t)cr_group_map(cr, up.key, up.zone,
				up.zone_len, 1, now);
		}
		CR_GRP(cr, e)->members++;
		/* its last failure was in an earlier breaker epoch */
		e->fail_epoch = (uint8_t)(CR_GRP(cr, e)->br->epoch - 1);
		e->hnext = cr->bins[e->hash & (cr->nbins-1)];
		cr->bins[e->hash & (cr->nbins-1)] = e;
		cr->count++;
		cr_lru_front(cr, e);
		if(e->hits >= 2)
			cr_protect(cr, e);
		cr_always_mark(cr, e);
		info->loaded++;
	}
	/* the refill: the eligible ones in score order, the rest wait,
	 * parked, for a client ask */
	for(i=0; i<n; i++) {
		struct cr_entry* e = list[i];
		if(!e || !cr_refill_ok(cr, e))
			continue;
		list[k++] = e;
	}
	cr_refill_list(cr, list, k, now, 1, &marked, &spread);
	info->refill = (int)marked;
	lock_basic_unlock(&cr->lock);
	if(grouped) {
		lock_rw_unlock(&env->hints->lock);
		lock_rw_unlock(&env->fwds->lock);
	}
	free(list);
	return 1;
}

int
cache_refresh_load(struct cache_refresh* cr, time_t now)
{
	return cache_refresh_load_env(cr, now, NULL);
}

int
cache_refresh_load_env(struct cache_refresh* cr, time_t now,
	struct module_env* env)
{
	struct cr_load_info info;
	FILE* in;
	int ok;
	if(!cr || cr->loaded)
		return 0;
	if(cr->load_retry > 0 && now >= cr->load_retry - CR_LOAD_RETRY &&
		now < cr->load_retry)
		return 0; /* the last read failed: try again later */
	if(!cr->state_file) {
		cr->loaded = 1;
		cr->reread = 0;
		return 0;
	}
	if(!(in = fopen(cr->state_file, "r"))) {
		if(errno == ENOENT) {
			cr->loaded = 1;
			cr->reread = 0;
			verbose(VERB_OPS, "cache-refresh: no state file %s "
				"yet", cr->state_file);
			return 0;
		}
		/* not read: not written over either (cache_refresh_save
		 * waits for loaded); the next try is a while later */
		if(cr->load_retry == 0)
			log_warn("cache-refresh: cannot read the state file "
				"%s: %s; not written until it is read, trying "
				"again every %d s", cr->state_file,
				strerror(errno), (int)CR_LOAD_RETRY);
		else	verbose(VERB_ALGO, "cache-refresh: cannot read the "
				"state file %s: %s", cr->state_file,
				strerror(errno));
		cr->load_retry = now + CR_LOAD_RETRY;
		return 0;
	}
	cr->loaded = 1;
	cr->load_retry = 0;
	/* cr_merge_loaded looks at reread */
	ok = cr_state_read_env(cr, in, now, env, &info);
	cr->reread = 0;
	if(!ok) {
		log_warn("cache-refresh: the state file %s has no valid "
			"header, not read; it is replaced at the next write",
			cr->state_file);
		fclose(in);
		return 0;
	}
	fclose(in);
	verbose(VERB_OPS, "cache-refresh: loaded %d names from %s (%d "
		"dropped: idle > %d s; %d bad lines, %d already tracked, %d "
		"over max-names%s); refilling %d", info.loaded,
		cr->state_file, info.idle, (int)cr->set.idle, info.bad,
		info.dup, info.full, info.stopped ? ", the rest not read" : "",
		info.refill);
	return info.loaded;
}

/* ---------------- summary line (design 9.2) ---------------- */

void
cache_refresh_stale_counts(struct cache_refresh* cr, const long long* over)
{
	int i;
	/* worker 0 only, like the summary in its tick; the raw counts
	 * restart at 0 when the statistics are reset: count the increase
	 * from there */
	for(i=0; i<3; i++) {
		cr->stale_cur[i] += over[i] >= cr->stale_last[i] ?
			over[i] - cr->stale_last[i] : over[i];
		cr->stale_last[i] = over[i];
	}
}

/** a share in tenths of a percent, as "x.y" */
static void
cr_pct(char* buf, size_t len, size_t part, size_t whole)
{
	size_t t = whole ? (part*1000 + whole/2) / whole : 0;
	snprintf(buf, len, "%u.%u", (unsigned)(t/10), (unsigned)(t%10));
}

/** always names that waited for a warm refresh longer than one warm
 * interval: one walk of the spare tree. Lock held */
static size_t
cr_always_overdue(struct cache_refresh* cr, time_t now)
{
	rbnode_type* n;
	size_t c = 0;
	int i;
	if(cr->set.warm <= 0)
		return 0;
	for(i=0; i<CR_GROUPS; i++) {
		if(!cr->grp[i].used)
			continue;
		RBTREE_FOR(n, rbnode_type*, cr->grp[i].spare) {
			struct cr_entry* e = (struct cr_entry*)n->key;
			if(e->cls == CR_CLS_ALWAYS && e->wait_since > 0 &&
				now - e->wait_since > cr->set.warm)
				c++;
		}
	}
	return c;
}

void
cr_summary_format(struct cache_refresh* cr, time_t now, char* buf,
	size_t len, int* warn, char* wbuf, size_t wlen)
{
	static const char* states[] = { "off", "running", "ramp", "probe",
		"backoff", "quiet" };
	struct cr_stats d;
	char fp[16], wp[16];
	long long st[3];
	size_t done;
	time_t span = cr->sum_start >= 0 && now > cr->sum_start ?
		now - cr->sum_start : 0;
	int i;
	int ngroups, nopen;
	size_t ddone, dfail;
	cr_stats_since(&d, &cr->st, &cr->sum_base);
	for(i=0; i<3; i++)
		st[i] = cr->stale_cur[i] - cr->stale_base[i];
	/* fail includes the timeouts; kept answers are answers */
	done = d.ok + d.kept + d.fail;
	cr_groups_gauge(cr, &ngroups, &nopen);
	cr_pct(fp, sizeof(fp), d.fail, done);
	snprintf(buf, len, "cache-refresh: summary %lld s: issued %u "
		"joined %u refill %u ok %u (active %u spare %u) kept %u "
		"fail %u (%s%%) timeout %u dropped %u late %u (inflight %u "
		"breaker %u) skipped %u (blocked %u local %u fresh %u other "
		"%u) useful active %u/%u spare %u/%u always-overdue %u "
		"evicted %u stale>10m %lld stale>1h %lld stale>2h %lld "
		"tracked %u/%u state %s", (long long)span,
		(unsigned)(d.sent - d.joined), (unsigned)d.joined,
		(unsigned)d.refill, (unsigned)d.ok,
		(unsigned)(d.ok - d.ok_spare), (unsigned)d.ok_spare,
		(unsigned)d.kept, (unsigned)d.fail, fp, (unsigned)d.timeout,
		(unsigned)d.dropped,
		(unsigned)(d.late + d.late_inflight + d.late_breaker),
		(unsigned)d.late_inflight, (unsigned)d.late_breaker,
		(unsigned)(d.skip_blocked + d.skip_local + d.skip_fresh +
		d.skip_other), (unsigned)d.skip_blocked,
		(unsigned)d.skip_local, (unsigned)d.skip_fresh,
		(unsigned)d.skip_other, (unsigned)d.useful_active,
		(unsigned)(d.ok - d.ok_spare), (unsigned)d.useful_spare,
		(unsigned)d.ok_spare, (unsigned)cr_always_overdue(cr, now),
		(unsigned)d.evicted, st[0], st[1], st[2],
		(unsigned)cr->count, (unsigned)cr->max_names,
		states[cr_state_gauge(cr)]);
	if(ngroups > 1 || d.done_group > 0) {
		/* more than one upstream group: their fields, after the
		 * state (single-group lines stay as they were) */
		size_t l = strlen(buf);
		if(l < len)
			snprintf(buf+l, len-l, " groups %u open %u group-fail %u "
				"resumed %u", (unsigned)ngroups, (unsigned)nopen,
				(unsigned)d.fail_group, (unsigned)d.resumed);
	}
	/* the warning is about the default group: failures of the other
	 * groups (a VPN that is down) are expected */
	ddone = done >= d.done_group ? done - d.done_group : 0;
	dfail = d.fail >= d.fail_group ? d.fail - d.fail_group : 0;
	*warn = 0;
	if(ddone >= CR_WARN_MIN_DONE && dfail*100 > ddone*CR_WARN_FAIL_PCT) {
		*warn = 1;
		cr_pct(wp, sizeof(wp), dfail, ddone);
		snprintf(wbuf, wlen, "cache-refresh: warning: %s%% of "
			"refreshes failed in the last %lld s (%u of %u)", wp,
			(long long)span, (unsigned)dfail, (unsigned)ddone);
	} else if(wlen > 0)
		wbuf[0] = 0;
}

void
cache_refresh_summary(struct cache_refresh* cr, time_t now)
{
	char buf[1024], wbuf[256];
	int warn = 0, i;
	if(!cr)
		return;
	lock_basic_lock(&cr->lock);
	if(cr->sum_start < 0) {
		/* no tick ran: nothing to report */
		lock_basic_unlock(&cr->lock);
		return;
	}
	cr_summary_format(cr, now, buf, sizeof(buf), &warn, wbuf,
		sizeof(wbuf));
	cr->sum_base = cr->st;
	for(i=0; i<3; i++)
		cr->stale_base[i] = cr->stale_cur[i];
	cr->sum_start = now;
	lock_basic_unlock(&cr->lock);
	verbose(VERB_OPS, "%s", buf);
	if(warn)
		log_warn("%s", wbuf);
}
