/*
 * services/captive_trigger.c - cafe mode: the join trigger.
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
 * The join trigger of cafe mode, logging only; see services/captive_trigger.h
 * for what it does and what it does not.
 */
#include "config.h"
#include "services/captive_trigger.h"
#include "util/config_file.h"
#include "util/net_help.h"
#include "util/log.h"
#ifdef HAVE_NET_IF_H
#include <limits.h>
#include <net/if.h>
#endif
#ifdef USE_CAPTIVE_ROUTE
#include <net/if_dl.h>
#include <net/route.h>
#endif
#ifdef HAVE_SYS_TIME_H
#include <sys/time.h>
#endif
#include <time.h>

/** the retry delays of a store read, ms after the event. Measured on macOS
 * Wi-Fi (22 Dec 2026, 5 joins on en0): the routing message of the IPv4
 * address (RTM_NEWADDR) comes first, and the three keys of the store,
 * State:DHCP, State:DNS and State:IPv4 of the service, all appear together
 * 9.5 to 74 ms after it. So the read at +0 is expected to miss, a hit at +20
 * or +50 ms is the usual case, the slowest join seen (74 ms, the same-network
 * rejoin) is caught by the +100 retry, and +200 is for a slow network
 * configuration daemon. (The RTM_NEWADDR of the IPv6 link-local address
 * comes before the IPv4 one: 20 to 127 ms before it in the 4 joins of the
 * switches, 66 ms in the rejoin.) The first 4 joins were a run as a normal
 * user, the rejoin a run as user nobody; the routing socket and the store
 * read worked and showed the same events in both. */
static const int captive_retry_ms[CAPTIVE_JOIN_RETRIES] = { 20, 50, 100, 200 };

/** the interface names that are not a way out (the name is the prefix and
 * then digits) */
static const char* const captive_virtual_prefix[] = {
	"lo", "awdl", "llw", "bridge", "ap", "feth", "zt", "vmnet",
	"vboxnet", "vnic", "vmenet", "anpi", NULL
};

/** the interface names that are tunnels */
static const char* const captive_tunnel_prefix[] = {
	"utun", "gif", "stf", "ipsec", "ppp", "tun", "wg", NULL
};

/** the name is the prefix and then digits only (or nothing) */
static int
captive_name_is(const char* name, const char* prefix)
{
	size_t n = strlen(prefix);
	if(strncmp(name, prefix, n) != 0)
		return 0;
	for(name += n; *name; name++) {
		if(*name < '0' || *name > '9')
			return 0;
	}
	return 1;
}

enum captive_if_kind
captive_if_kind(const char* name, unsigned int flags, int have_flags)
{
	int i;
	if(!name || !*name)
		return cif_virtual;
	for(i=0; captive_tunnel_prefix[i]; i++) {
		if(captive_name_is(name, captive_tunnel_prefix[i]))
			return cif_tunnel;
	}
	for(i=0; captive_virtual_prefix[i]; i++) {
		if(captive_name_is(name, captive_virtual_prefix[i]))
			return cif_virtual;
	}
#ifdef IFF_LOOPBACK
	if(have_flags && (flags & IFF_LOOPBACK))
		return cif_virtual;
#endif
#ifdef IFF_POINTOPOINT
	if(have_flags && (flags & IFF_POINTOPOINT))
		return cif_tunnel;
#endif
	(void)flags; (void)have_flags;
	return cif_physical;
}

enum captive_opt114
captive_opt114_parse(const unsigned char* data, int len, char* out,
	size_t outlen)
{
	static const char urn[] = "urn:ietf:params:capport:unrestricted";
	int i;
	if(outlen > 0)
		out[0] = 0;
	if(!data || len <= 0)
		return cjo_none;
	for(i=0; i<len; i++) {
		if(data[i] < 0x21 || data[i] > 0x7e)
			return cjo_invalid;
	}
	if((size_t)len == sizeof(urn)-1 &&
		strncasecmp((const char*)data, urn, sizeof(urn)-1) == 0)
		return cjo_unrestricted;
	if(outlen == 0 || (size_t)len >= outlen)
		return cjo_invalid;
	memmove(out, data, (size_t)len);
	out[len] = 0;
	return cjo_uri;
}

int
captive_lease_same(const struct captive_lease* a, const struct captive_lease* b)
{
	return strcmp(a->ifname, b->ifname) == 0 &&
		strcmp(a->addr, b->addr) == 0 &&
		strcmp(a->router, b->router) == 0 &&
		strcmp(a->server_id, b->server_id) == 0;
}

/** where the default route leaves, seen from an interface: a tunnel, another
 * physical interface, or cjv_open: none of these. A virtual interface is no
 * other way out: there are hosts whose default route is on a bridge */
static enum captive_join_verdict
captive_path_decide(const char* default_if, const char* ifname)
{
	if(default_if[0] && strcmp(default_if, ifname) != 0) {
		switch(captive_if_kind(default_if, 0, 0)) {
		case cif_tunnel: return cjv_tunnel;
		case cif_physical: return cjv_secondary;
		case cif_virtual:
		default: break;
		}
	}
	return cjv_open;
}

enum captive_join_verdict
captive_join_decide(const struct captive_join_info* info)
{
	enum captive_join_verdict v = captive_path_decide(info->default_if,
		info->lease.ifname);
	if(v != cjv_open)
		return v;
	return info->lease.num_servers > 0 ? cjv_open : cjv_open_no_servers;
}

void
captive_join_format(const struct captive_join_info* info,
	enum captive_join_verdict v, int hold_secs, char* buf, size_t len)
{
	static const char* const src[] = { "route", "poll", "command",
		"resync" };
	const struct captive_lease* l = &info->lease;
	char servers[CAPTIVE_JOIN_MAX_SERVERS*CAPTIVE_JOIN_ADDR_MAX] = "";
	char o114[CAPTIVE_JOIN_OPT114_MAX+1];
	const char* o;
	char dflt[CAPTIVE_IFNAME_MAX+32] = "";
	size_t n = 0;
	int i;
	for(i=0; i<l->num_servers; i++)
		n += (size_t)snprintf(servers+n, sizeof(servers)-n, "%s%s",
			i?",":"", l->servers[i]);
	switch(captive_opt114_parse(l->opt114, l->opt114_len, o114,
		sizeof(o114))) {
	case cjo_unrestricted: o = "unrestricted"; break;
	case cjo_uri: o = o114; break;
	case cjo_invalid: o = "invalid"; break;
	case cjo_none:
	default: o = "none"; break;
	}
	if(info->default_if[0])
		snprintf(dflt, sizeof(dflt), "default-interface %s%s ",
			info->default_if, info->default_changed ?
			" (changed between reads)" : "");
	snprintf(buf, len, "interface %s index %u address %s router %s "
		"serverid %s servers %s option114 %s source %s read %d tries "
		"%d ms%s %stunnel-default %s; ",
		l->ifname[0]?l->ifname:"unknown", l->ifindex,
		l->addr[0]?l->addr:"unknown", l->router[0]?l->router:"unknown",
		l->server_id[0]?l->server_id:"unknown",
		servers[0]?servers:"none", o, src[info->source],
		info->tries, info->read_ms, info->incomplete?" incomplete":"",
		dflt, v == cjv_tunnel?"yes":"no");
	n = strlen(buf);
	if(n >= len)
		return;
	switch(v) {
	case cjv_tunnel:
		snprintf(buf+n, len-n, "tunnel default: would not open the "
			"join window");
		break;
	case cjv_secondary:
		snprintf(buf+n, len-n, "secondary interface: would not open "
			"the join window");
		break;
	case cjv_open_no_servers:
		snprintf(buf+n, len-n, "no servers: would open the join window "
			"and hold everything but the probe names for %d s, "
			"probe names from the cache only", hold_secs);
		break;
	case cjv_open:
	default:
		snprintf(buf+n, len-n, "would open the join window and hold "
			"everything but the probe names for %d s",
			hold_secs);
		break;
	}
}

int
captive_poll_interval(int poll_ms, long long now_ms, long long fast_until_ms)
{
	return now_ms < fast_until_ms ? poll_ms : CAPTIVE_POLL_STEADY_MS;
}

int
captive_debounce_event(struct captive_debounce* db, unsigned int ifindex,
	long long now_ms)
{
	int i, free_slot = -1, oldest = 0;
	for(i=0; i<CAPTIVE_DEBOUNCE_SLOTS; i++) {
		if(db->slot[i].ifindex == ifindex) {
			long long d = now_ms - db->slot[i].last_ms;
			db->slot[i].last_ms = now_ms;
			return d < 0 || d >= CAPTIVE_DEBOUNCE_MS;
		}
		if(db->slot[i].ifindex == 0 && free_slot == -1)
			free_slot = i;
		if(db->slot[i].last_ms < db->slot[oldest].last_ms)
			oldest = i;
	}
	i = free_slot != -1 ? free_slot : oldest;
	db->slot[i].ifindex = ifindex;
	db->slot[i].last_ms = now_ms;
	return 1;
}

void
captive_debounce_reset(struct captive_debounce* db, unsigned int ifindex)
{
	int i;
	for(i=0; i<CAPTIVE_DEBOUNCE_SLOTS; i++) {
		if(db->slot[i].ifindex == ifindex) {
			db->slot[i].ifindex = 0;
			db->slot[i].last_ms = 0;
		}
	}
}

int
captive_trigger_has_route(void)
{
#ifdef USE_CAPTIVE_ROUTE
	return 1;
#else
	return 0;
#endif
}

int
captive_trigger_has_store(void)
{
#ifdef USE_CAPTIVE_STORE
	return 1;
#else
	return 0;
#endif
}

int
captive_trigger_resolve(int cfg_mode, int have_route, int have_store,
	int* degraded)
{
	int want = cfg_mode;
	*degraded = 0;
	if(want == CFG_CAPTIVE_TRIG_AUTO) {
		if(have_route) return CFG_CAPTIVE_TRIG_ROUTE;
		if(have_store) return CFG_CAPTIVE_TRIG_POLL;
		return CFG_CAPTIVE_TRIG_COMMAND;
	}
	if(want == CFG_CAPTIVE_TRIG_ROUTE && have_route)
		return CFG_CAPTIVE_TRIG_ROUTE;
	if(want == CFG_CAPTIVE_TRIG_POLL && have_store)
		return CFG_CAPTIVE_TRIG_POLL;
	if(want == CFG_CAPTIVE_TRIG_COMMAND)
		return CFG_CAPTIVE_TRIG_COMMAND;
	/* asked for what the system does not have */
	*degraded = 1;
	if(have_store && want == CFG_CAPTIVE_TRIG_ROUTE)
		return CFG_CAPTIVE_TRIG_POLL;
	return CFG_CAPTIVE_TRIG_COMMAND;
}

#ifdef USE_CAPTIVE_ROUTE
/** the alignment of a socket address in a routing message: macOS rounds to
 * 4 bytes, the BSDs to a long (not verified on the BSDs) */
static size_t
captive_sa_roundup(size_t l)
{
#ifdef __APPLE__
	size_t al = sizeof(uint32_t);
#else
	size_t al = sizeof(long);
#endif
	if(l == 0)
		return al;
	return (l + al - 1) & ~(al - 1);
}

/** read the socket addresses that follow the header, take the address
 * (RTAX_IFA) and the interface name (RTAX_IFP). 0 if the message is too
 * short for them */
static int
captive_rtm_addrs(const unsigned char* buf, size_t msglen, size_t off,
	int addrs, struct captive_rtm_event* ev)
{
	int i;
	for(i=0; i<RTAX_MAX; i++) {
		size_t salen, adv;
		int family;
		if(!(addrs & (1<<i)))
			continue;
		if(off + 2 > msglen)
			return 0;
		salen = buf[off];
		family = buf[off+1];
		adv = captive_sa_roundup(salen);
		if(off + adv > msglen)
			return 0;
		if(i == RTAX_IFA && family == AF_INET &&
			salen >= offsetof(struct sockaddr_in, sin_addr)+4) {
			if(inet_ntop(AF_INET, buf + off +
				offsetof(struct sockaddr_in, sin_addr),
				ev->addr, (socklen_t)sizeof(ev->addr)))
				ev->family = AF_INET;
		} else if(i == RTAX_IFA && family == AF_INET6 &&
			salen >= offsetof(struct sockaddr_in6, sin6_addr)+16) {
			unsigned char a6[16];
			memcpy(a6, buf + off + offsetof(struct sockaddr_in6,
				sin6_addr), sizeof(a6));
			/* macOS keeps the interface number in bytes 2 and 3 of
			 * a link-local address (fe80:e::1 for fe80::1 on
			 * interface 14): the address as text is the one
			 * without it, the same on every system */
			if(a6[0] == 0xfe && (a6[1] & 0xc0) == 0x80)
				a6[2] = a6[3] = 0;
			if(inet_ntop(AF_INET6, a6, ev->addr,
				(socklen_t)sizeof(ev->addr)))
				ev->family = AF_INET6;
		} else if(i == RTAX_IFP && family == AF_LINK &&
			salen >= offsetof(struct sockaddr_dl, sdl_data)) {
			size_t nlen = buf[off + offsetof(struct sockaddr_dl,
				sdl_nlen)];
			if(nlen > 0 && nlen < sizeof(ev->ifname) &&
				offsetof(struct sockaddr_dl, sdl_data)+nlen
				<= salen) {
				memmove(ev->ifname, buf + off +
					offsetof(struct sockaddr_dl, sdl_data),
					nlen);
				ev->ifname[nlen] = 0;
			}
		}
		off += adv;
	}
	return 1;
}
#endif /* USE_CAPTIVE_ROUTE */

enum captive_rtm_kind
captive_rtm_decode(const unsigned char* buf, size_t len,
	struct captive_rtm_event* ev)
{
	memset(ev, 0, sizeof(*ev));
	ev->kind = rtm_ignore;
#ifdef USE_CAPTIVE_ROUTE
	{
	uint16_t msglen;
	unsigned int type;
	if(len < 4 || !buf)
		return ev->kind = rtm_bad;
	memcpy(&msglen, buf, sizeof(msglen));
	if(msglen < 4 || msglen > len)
		return ev->kind = rtm_bad;
	if(buf[2] != RTM_VERSION)
		return ev->kind = rtm_bad;
	type = buf[3];
	switch(type) {
	case RTM_NEWADDR:
	case RTM_DELADDR: {
		struct ifa_msghdr h;
		if(msglen < sizeof(h))
			return ev->kind = rtm_bad;
		memcpy(&h, buf, sizeof(h));
		ev->ifindex = h.ifam_index;
		if(!captive_rtm_addrs(buf, msglen, sizeof(h), h.ifam_addrs,
			ev))
			return ev->kind = rtm_bad;
		ev->kind = type == RTM_NEWADDR ? rtm_addr_new : rtm_addr_del;
		break; }
	case RTM_IFINFO: {
		struct if_msghdr h;
		if(msglen < sizeof(h))
			return ev->kind = rtm_bad;
		memcpy(&h, buf, sizeof(h));
		ev->ifindex = h.ifm_index;
		ev->flags = (unsigned int)h.ifm_flags;
		ev->have_flags = 1;
		ev->kind = rtm_link;
		break; }
#ifdef RTM_IFANNOUNCE
	case RTM_IFANNOUNCE: {
		struct if_announcemsghdr h;
		if(msglen < sizeof(h))
			return ev->kind = rtm_bad;
		memcpy(&h, buf, sizeof(h));
		ev->ifindex = h.ifan_index;
		h.ifan_name[sizeof(h.ifan_name)-1] = 0;
		snprintf(ev->ifname, sizeof(ev->ifname), "%s", h.ifan_name);
		ev->departed = (h.ifan_what == IFAN_DEPARTURE);
		ev->kind = rtm_announce;
		break; }
#endif
	default:
		break;
	}
	}
#else
	(void)buf; (void)len;
#endif
	return ev->kind;
}

long long
captive_now_ms(void)
{
#if defined(CLOCK_MONOTONIC) && !defined(UB_ON_WINDOWS)
	struct timespec ts;
	if(clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (long long)ts.tv_sec*1000 + (long long)ts.tv_nsec/1000000;
#endif
	{
		struct timeval tv;
		if(gettimeofday(&tv, NULL) == 0)
			return (long long)tv.tv_sec*1000 +
				(long long)tv.tv_usec/1000;
	}
	return 0;
}

/** the clock of the trigger: the one of its ops, else the monotonic one */
static long long
captive_clock_ms(struct captive_trigger* t)
{
	return t->ops.now_ms ? t->ops.now_ms(t->ops.arg) : captive_now_ms();
}

/** the lease of the interface in a snapshot, NULL if none */
static struct captive_lease*
captive_snap_find(struct captive_snapshot* s, const char* ifname)
{
	int i;
	for(i=0; i<s->num; i++) {
		if(strcmp(s->lease[i].ifname, ifname) == 0)
			return &s->lease[i];
	}
	return NULL;
}

/** the lease we last saw on the interface, NULL if none */
static struct captive_lease*
captive_known_find(struct captive_trigger* t, const char* ifname)
{
	int i;
	for(i=0; i<t->num_known; i++) {
		if(strcmp(t->known[i].ifname, ifname) == 0)
			return &t->known[i];
	}
	return NULL;
}

/** remember a lease, replacing the one of its interface */
static void
captive_known_set(struct captive_trigger* t, const struct captive_lease* l)
{
	struct captive_lease* k = captive_known_find(t, l->ifname);
	if(!k) {
		if(t->num_known == CAPTIVE_JOIN_MAX_LEASES) {
			/* the oldest goes */
			memmove(&t->known[0], &t->known[1],
				sizeof(t->known[0])*(size_t)(t->num_known-1));
			t->num_known--;
		}
		k = &t->known[t->num_known++];
	}
	memmove(k, l, sizeof(*k));
}

/** forget the lease of an interface (the next one is a new network) */
static void
captive_known_forget(struct captive_trigger* t, const char* ifname)
{
	int i;
	for(i=0; i<t->num_known; i++) {
		if(strcmp(t->known[i].ifname, ifname) == 0) {
			char name[CAPTIVE_IFNAME_MAX];
			snprintf(name, sizeof(name), "%s", ifname);
			memmove(&t->known[i], &t->known[i+1],
				sizeof(t->known[0])*(size_t)(t->num_known-i-1));
			t->num_known--;
			/* the lease of the interface is gone: the join window
			 * of that network, if one is open, ends */
			if(t->leave_cb)
				t->leave_cb(t->hook_arg, name);
			return;
		}
	}
}

/** count one thing of the trigger, if there is a shared state */
static void
captive_tcount(struct captive_trigger* t, enum captive_join_count what,
	size_t n)
{
	if(t->captive && n)
		captive_count_join(t->captive, what, n);
}

/** the store read of the trigger, filling the snapshot s. The call waits for
 * the system's network configuration daemon with no time limit and the
 * event loop waits with it, so a slow one is timed, logged and counted. */
static int
captive_read(struct captive_trigger* t, struct captive_snapshot* s)
{
	long long t0, ms;
	int r;
	memset(s, 0, sizeof(*s));
	if(!t->ops.snapshot)
		return -1;
	t0 = captive_now_ms();
	r = t->ops.snapshot(t->ops.arg, s);
	ms = captive_now_ms() - t0;
	if(ms >= CAPTIVE_JOIN_SLOW_MS) {
		captive_tcount(t, CAPTIVE_JC_SLOW_READS, 1);
		verbose(VERB_OPS, "captive-join: the network store read took "
			"%lld ms; the event loop waited for it", ms);
	}
	return r;
}

struct captive_trigger*
captive_trigger_create(struct captive* c, int mode, int poll_ms,
	const struct captive_trigger_ops* ops)
{
	struct captive_trigger* t = (struct captive_trigger*)calloc(1,
		sizeof(*t));
	if(!t)
		return NULL;
	t->captive = c;
	t->mode = mode;
	t->poll_ms = poll_ms;
	if(ops)
		t->ops = *ops;
	t->next_poll_ms = -1;
	t->resync_ms = -1;
	return t;
}

void
captive_trigger_delete(struct captive_trigger* t)
{
	free(t);
}

/** an address the kernel announced that can be a lease: not loopback, not
 * unspecified, not the self-assigned 169.254.0.0/16 */
static int
captive_addr_candidate(const char* a)
{
	return strncmp(a, "127.", 4) != 0 && strncmp(a, "0.", 2) != 0 &&
		strncmp(a, "169.254.", 8) != 0 && *a != 0;
}

/** a read failed: counted; the error is logged the first time, until a read
 * works again, and at the verbose level for each edge (per_edge) after it,
 * so that a store that fails for good is seen at each join */
static void
captive_read_failed(struct captive_trigger* t, const char* what, int per_edge)
{
	captive_tcount(t, CAPTIVE_JC_READ_ERRORS, 1);
	if(!t->read_failing)
		log_err("captive-join: reading the network store failed (%s); "
			"edges are logged with what the kernel gave", what);
	else if(per_edge)
		verbose(VERB_OPS, "captive-join: reading the network store "
			"failed again (%s); the edge is logged with what the "
			"kernel gave", what);
	t->read_failing = 1;
}

/** the leases of a snapshot that can be joined: physical, with an address
 * that can be a lease (the same filter as the routing messages have) */
static int
captive_joinable(const struct captive_lease* l)
{
	return l->ifname[0] && l->addr[0] && captive_addr_candidate(l->addr) &&
		captive_if_kind(l->ifname, 0, 0) == cif_physical;
}

void
captive_trigger_seed(struct captive_trigger* t, long long now_ms)
{
	struct captive_snapshot* s = (struct captive_snapshot*)malloc(
		sizeof(*s));
	int r, i;
	if(!s)
		return;
	r = captive_read(t, s);
	if(r == 1) {
		t->read_failing = 0;
		for(i=0; i<s->num; i++) {
			if(captive_joinable(&s->lease[i]))
				captive_known_set(t, &s->lease[i]);
		}
		memmove(&t->prev, s, sizeof(t->prev));
		t->have_prev = 1;
	} else if(r == 0)
		captive_read_failed(t, "at start", 0);
	if(t->mode == CFG_CAPTIVE_TRIG_POLL)
		t->next_poll_ms = now_ms + CAPTIVE_POLL_STEADY_MS;
	free(s);
}

/** the verb of a verdict, for the status line */
static const char*
captive_verdict_word(enum captive_join_verdict v)
{
	switch(v) {
	case cjv_tunnel: return "tunnel-default";
	case cjv_secondary: return "secondary-interface";
	case cjv_open_no_servers: return "would-open-no-servers";
	case cjv_open:
	default: break;
	}
	return "would-open";
}

enum captive_join_verdict
captive_join_edge(struct captive_trigger* t, struct captive_join_info* info)
{
	char buf[1024];
	enum captive_join_verdict v = captive_join_decide(info);
	captive_tcount(t, CAPTIVE_JC_EDGES, 1);
	if(v == cjv_tunnel || v == cjv_secondary)
		captive_tcount(t, CAPTIVE_JC_TUNNEL_SKIPPED, 1);
	/* the seconds of captive-join-hold, as the window will hold */
	captive_join_format(info, v, t->captive ?
		(int)((t->captive->join_hold_ms + 999) / 1000) :
		CAPTIVE_JOIN_HOLD_SECS, buf, sizeof(buf));
	verbose(VERB_OPS, "captive-join: join edge (log-only): %s", buf);
	t->edges++;
	t->last_read_ms = info->read_ms;
	snprintf(t->last, sizeof(t->last), "%s %s %s",
		info->lease.ifname[0]?info->lease.ifname:"unknown",
		info->lease.addr[0]?info->lease.addr:"unknown",
		captive_verdict_word(v));
	if(t->edge_cb)
		t->edge_cb(t->hook_arg, info, v);
	return v;
}

void
captive_trigger_set_hooks(struct captive_trigger* t,
	void (*edge_cb)(void*, const struct captive_join_info*,
	enum captive_join_verdict),
	void (*leave_cb)(void*, const char*), void* arg)
{
	t->edge_cb = edge_cb;
	t->leave_cb = leave_cb;
	t->hook_arg = arg;
}

/** a read job: start one for the interface (restart it if there is one) */
static void
captive_job_start(struct captive_trigger* t, const struct captive_rtm_event* ev,
	long long now_ms)
{
	int i, use = -1;
	for(i=0; i<CAPTIVE_JOIN_MAX_JOBS; i++) {
		if(t->job[i].used && t->job[i].ifindex == ev->ifindex) {
			use = i;
			break;
		}
		if(!t->job[i].used && use == -1)
			use = i;
	}
	if(use == -1) {
		/* all busy with other interfaces: the oldest is replaced */
		use = 0;
		for(i=1; i<CAPTIVE_JOIN_MAX_JOBS; i++)
			if(t->job[i].start_ms < t->job[use].start_ms)
				use = i;
	}
	memset(&t->job[use], 0, sizeof(t->job[use]));
	t->job[use].used = 1;
	snprintf(t->job[use].ifname, sizeof(t->job[use].ifname), "%s",
		ev->ifname);
	t->job[use].ifindex = ev->ifindex;
	snprintf(t->job[use].kaddr, sizeof(t->job[use].kaddr), "%s", ev->addr);
	t->job[use].start_ms = now_ms;
	t->job[use].due_ms = now_ms;
}

/** drop the read job of an interface */
static void
captive_job_drop(struct captive_trigger* t, unsigned int ifindex)
{
	int i;
	for(i=0; i<CAPTIVE_JOIN_MAX_JOBS; i++) {
		if(t->job[i].used && t->job[i].ifindex == ifindex)
			t->job[i].used = 0;
	}
}

#ifndef IFF_UP
#define IFF_UP 0x1
#endif
#ifndef IFF_RUNNING
#define IFF_RUNNING 0x40
#endif

/** drop the read job of an interface for one address */
static void
captive_job_drop_addr(struct captive_trigger* t, unsigned int ifindex,
	const char* addr)
{
	int i;
	for(i=0; i<CAPTIVE_JOIN_MAX_JOBS; i++) {
		if(t->job[i].used && t->job[i].ifindex == ifindex &&
			strcmp(t->job[i].kaddr, addr) == 0)
			t->job[i].used = 0;
	}
}

/** the lease we last saw on an interface, found by number or by name (an
 * interface that is gone has a number and no name any more) */
static struct captive_lease*
captive_known_find_ev(struct captive_trigger* t,
	const struct captive_rtm_event* ev)
{
	int i;
	for(i=0; i<t->num_known; i++) {
		if(ev->ifname[0] &&
			strcmp(t->known[i].ifname, ev->ifname) == 0)
			return &t->known[i];
		if(ev->ifindex != 0 && t->known[i].ifindex == ev->ifindex)
			return &t->known[i];
	}
	return NULL;
}

/** the address is an IPv6 link-local one (fe80::/10), as text */
static int
captive_addr_linklocal6(const char* a)
{
	unsigned char b[16];
	return strchr(a, ':') != NULL && inet_pton(AF_INET6, a, b) == 1 &&
		b[0] == 0xfe && (b[1] & 0xc0) == 0x80;
}

/** the link-local address an interface has now, NULL if none is known */
static struct captive_ll*
captive_ll_find(struct captive_trigger* t, unsigned int ifindex)
{
	int i;
	for(i=0; i<t->num_ll; i++) {
		if(t->ll[i].ifindex == ifindex)
			return &t->ll[i];
	}
	return NULL;
}

/** remember the link-local address an interface has now, replacing the one
 * it had */
static void
captive_ll_set(struct captive_trigger* t, unsigned int ifindex,
	const char* addr)
{
	struct captive_ll* l = captive_ll_find(t, ifindex);
	if(!l) {
		if(t->num_ll == CAPTIVE_JOIN_MAX_LEASES) {
			/* the oldest goes */
			memmove(&t->ll[0], &t->ll[1],
				sizeof(t->ll[0])*(size_t)(t->num_ll-1));
			t->num_ll--;
		}
		l = &t->ll[t->num_ll++];
	}
	l->ifindex = ifindex;
	snprintf(l->addr, sizeof(l->addr), "%s", addr);
}

/** forget the link-local address of an interface */
static void
captive_ll_forget(struct captive_trigger* t, unsigned int ifindex)
{
	int i;
	for(i=0; i<t->num_ll; i++) {
		if(t->ll[i].ifindex == ifindex) {
			memmove(&t->ll[i], &t->ll[i+1],
				sizeof(t->ll[0])*(size_t)(t->num_ll-i-1));
			t->num_ll--;
			return;
		}
	}
}

/** an interface lost its address, its link or itself: the next lease on it
 * is a new network. Found by name, or by number if the name is gone. The
 * leave hook is called also when no lease is known: after a leave with no new
 * edge the lease stays forgotten, and cafe mode can be on again. */
static void
captive_if_lost(struct captive_trigger* t, const struct captive_rtm_event* ev)
{
	struct captive_lease* k;
	char name[CAPTIVE_IFNAME_MAX];
	int told = 0;
	while((k = captive_known_find_ev(t, ev)) != NULL) {
		snprintf(name, sizeof(name), "%s", k->ifname);
		captive_known_forget(t, name);
		told = 1;
	}
	if(!told && ev->ifname[0] && t->leave_cb)
		t->leave_cb(t->hook_arg, ev->ifname);
	captive_debounce_reset(&t->deb, ev->ifindex);
	captive_job_drop(t, ev->ifindex);
	captive_ll_forget(t, ev->ifindex);
}

/** an IPv6 address of an interface came: the link-local one is remembered,
 * as the address of the network the interface is on now. It is the first
 * thing that comes on a join (20 to 127 ms before the IPv4 address on macOS
 * Wi-Fi, 4 joins; 66 ms in the same-network rejoin). A link-local address
 * that is not the one remembered is another network: if the delete of the
 * old one is still to come (or has been lost) the old lease is forgotten
 * now, so that a network that gives the same lease is still an edge. The
 * first one seen (a join before the start) is no change. The address is not
 * logged: it is derived from the hardware. */
static void
captive_ll_added(struct captive_trigger* t, const struct captive_rtm_event* ev)
{
	struct captive_ll* cur;
	if(!captive_addr_linklocal6(ev->addr))
		return;
	cur = captive_ll_find(t, ev->ifindex);
	if(cur && strcmp(cur->addr, ev->addr) != 0) {
		verbose(VERB_ALGO, "captive-join: %s has another IPv6 "
			"link-local address: it is on another network",
			ev->ifname[0]?ev->ifname:"an interface");
		captive_if_lost(t, ev);
	}
	captive_ll_set(t, ev->ifindex, ev->addr);
}

/** an IPv6 address of an interface went away. On macOS Wi-Fi the delete of
 * the link-local address is the only message that says the interface left its
 * network (no delete of the IPv4 address, no RTM_IFINFO): the lease is
 * forgotten, the read jobs and the debounce of the interface are dropped, and
 * the next lease is new even if it is the same. Any other IPv6 address is not
 * looked at (a privacy address rotates while the network stays). In a switch
 * from network A to B the delete of A's link-local address came 290 to 390 ms
 * before the add of B's (measured on 4 switches between two networks). A
 * Wi-Fi switch off and on again on the same network (same IPv4 lease) was
 * captured too: the delete of the link-local address, the same address back
 * 4.8 s later, and the same signal in a second leave of that run. A
 * delete that comes after the add of B's address, or after the job of B
 * started, must not undo B: the delete is a loss only if it is of the
 * address the interface has now (the last link-local add), or if none is
 * known (a join before the start). This guard relies on the two networks
 * having different link-local addresses (they do in the log: the address is
 * derived per network, MAC randomisation per network); with the same
 * link-local address on both, a late delete of A's is taken as the leave of
 * B. */
static void
captive_ll_deleted(struct captive_trigger* t,
	const struct captive_rtm_event* ev)
{
	struct captive_ll* cur;
	if(!captive_addr_linklocal6(ev->addr))
		return;
	cur = captive_ll_find(t, ev->ifindex);
	if(cur && strcmp(cur->addr, ev->addr) != 0) {
		verbose(VERB_ALGO, "captive-join: %s lost a link-local address "
			"that is not its current one: not a leave",
			ev->ifname[0]?ev->ifname:"an interface");
		return;
	}
	verbose(VERB_ALGO, "captive-join: %s lost its IPv6 link-local "
		"address: it left its network",
		ev->ifname[0]?ev->ifname:"an interface");
	captive_if_lost(t, ev);
}

/** an address of an interface went away: the lease known on the interface
 * is forgotten (the address is its, or none is known), the read job of this
 * address is dropped. A job of another address stays, with the debounce. */
static void
captive_addr_lost(struct captive_trigger* t, const struct captive_rtm_event* ev)
{
	struct captive_lease* k;
	char name[CAPTIVE_IFNAME_MAX];
	int i, other = 0;
	while((k = captive_known_find_ev(t, ev)) != NULL) {
		snprintf(name, sizeof(name), "%s", k->ifname);
		captive_known_forget(t, name);
	}
	captive_job_drop_addr(t, ev->ifindex, ev->addr);
	for(i=0; i<CAPTIVE_JOIN_MAX_JOBS; i++)
		if(t->job[i].used && t->job[i].ifindex == ev->ifindex)
			other = 1;
	if(!other)
		captive_debounce_reset(&t->deb, ev->ifindex);
}

void
captive_trigger_event(struct captive_trigger* t,
	const struct captive_rtm_event* ev, long long now_ms)
{
	/* the name says what kind of interface it is; an interface that is
	 * already gone has none (if_indextoname fails), and its departure is
	 * still taken, by number: forgetting what was never known is free */
	int named = ev->ifname[0] != 0;
	int phys = named && captive_if_kind(ev->ifname, ev->flags,
		ev->have_flags) == cif_physical;
	if(t->mode != CFG_CAPTIVE_TRIG_ROUTE)
		return;
	switch(ev->kind) {
	case rtm_addr_new:
		/* IPv4 leases only in this version (named, not built); the
		 * IPv6 link-local address is followed for the leave */
		if(phys && ev->family == AF_INET6) {
			captive_ll_added(t, ev);
			return;
		}
		if(!phys || ev->family != AF_INET ||
			!captive_addr_candidate(ev->addr))
			return;
		if(!captive_debounce_event(&t->deb, ev->ifindex, now_ms))
			return;
		captive_job_start(t, ev, now_ms);
		break;
	case rtm_addr_del: {
		struct captive_lease* k;
		if(named && !phys)
			return;
		if(ev->family == AF_INET6) {
			captive_ll_deleted(t, ev);
			return;
		}
		if(ev->family != AF_INET)
			return;
		/* the delete of a self-assigned, loopback or unspecified address
		 * is no lease going: as for the adds, it is not looked at */
		if(ev->addr[0] && !captive_addr_candidate(ev->addr))
			return;
		/* the delete of an address that is not the lease's (an alias,
		 * or an address that never became a lease) leaves the lease as
		 * it is */
		k = captive_known_find_ev(t, ev);
		if(k && ev->addr[0] && strcmp(k->addr, ev->addr) != 0) {
			verbose(VERB_ALGO, "captive-join: %s lost %s, not the "
				"address of its lease (%s)", k->ifname,
				ev->addr, k->addr);
			captive_job_drop_addr(t, ev->ifindex, ev->addr);
			return;
		}
		if(!ev->addr[0]) {
			/* no address told: the whole interface */
			captive_if_lost(t, ev);
			break;
		}
		/* the lease's address, or an address with no lease known (the
		 * first join after a start): the lease is forgotten, and the
		 * read job of this address is dropped; a job of another address
		 * (the new network, announced before the old address went) stays,
		 * and the debounce is kept while it is there */
		captive_addr_lost(t, ev);
		break; }
	case rtm_link:
		/* the link went down (or the interface is not running): the
		 * next lease is a new network even if it is the same */
		if((named && !phys) || !ev->have_flags)
			return;
		if(!(ev->flags & IFF_UP) || !(ev->flags & IFF_RUNNING))
			captive_if_lost(t, ev);
		break;
	case rtm_announce:
		if((named && !phys) || !ev->departed)
			return;
		captive_if_lost(t, ev);
		break;
	case rtm_overflow:
		/* an address event can be among the dropped messages: compare
		 * the store with the leases known, once the burst is over */
		captive_tcount(t, CAPTIVE_JC_READ_ERRORS, 1);
		verbose(VERB_OPS, "captive-join: the kernel dropped routing "
			"messages; the network store is compared with the "
			"leases known in %d ms", CAPTIVE_RESYNC_MS);
		if(t->resync_ms == -1)
			t->resync_ms = now_ms + CAPTIVE_RESYNC_MS;
		break;
	case rtm_ignore:
	case rtm_bad:
	default:
		break;
	}
}

long long
captive_trigger_next(struct captive_trigger* t, long long now_ms)
{
	long long due = -1;
	int i;
	for(i=0; i<CAPTIVE_JOIN_MAX_JOBS; i++) {
		if(t->job[i].used && (due == -1 || t->job[i].due_ms < due))
			due = t->job[i].due_ms;
	}
	if(t->mode == CFG_CAPTIVE_TRIG_POLL && t->next_poll_ms >= 0 &&
		(due == -1 || t->next_poll_ms < due))
		due = t->next_poll_ms;
	if(t->resync_ms >= 0 && (due == -1 || t->resync_ms < due))
		due = t->resync_ms;
	if(due == -1)
		return -1;
	return due > now_ms ? due - now_ms : 0;
}

/** the lease is all there: IPv4, DNS and DHCP */
static int
captive_lease_complete(const struct captive_lease* l)
{
	return l->have_ipv4 && l->have_dns && l->have_dhcp;
}

/** the lease is all there, for the address the kernel announced */
static int
captive_job_complete(struct captive_job* j, struct captive_lease* l)
{
	return l && captive_lease_complete(l) && strcmp(l->addr, j->kaddr) == 0;
}

/** two reads of a lease are the same in everything that is read */
static int
captive_lease_identical(const struct captive_lease* a,
	const struct captive_lease* b)
{
	return captive_lease_same(a, b) && a->have_ipv4 == b->have_ipv4 &&
		a->have_dns == b->have_dns && a->have_dhcp == b->have_dhcp &&
		a->num_servers == b->num_servers;
}

/** one step of a read job: read the store; done with it, or wait for the
 * next try. The job is done when the lease is all there and the default
 * route is the one of the lease's interface; the global key that has the
 * default route is written by another part of the system than the service
 * keys and can lag behind. If the default route stays elsewhere (a tunnel,
 * another physical interface) all the retries are used (200 ms), and the
 * verdict is the store's after the last read. */
static void
captive_job_step(struct captive_trigger* t, struct captive_job* j,
	struct captive_snapshot* s)
{
	struct captive_lease* l = NULL;
	struct captive_join_info info;
	int r = captive_read(t, s), complete = 0, settled = 0;
	/* the clock after the read returned: the time logged runs from the
	 * event to the end of the last read, the measure of the routing
	 * message against the store being published */
	long long end_ms = captive_clock_ms(t);
	if(r == 1) {
		j->tries++;
		l = captive_snap_find(s, j->ifname);
		complete = captive_job_complete(j, l);
		if(j->have_dflt && strcmp(j->dflt, s->default_if) != 0)
			j->dflt_changed = 1;
		snprintf(j->dflt, sizeof(j->dflt), "%s", s->default_if);
		j->have_dflt = 1;
		/* settled: the default route is the one of this lease */
		settled = s->default_if[0] &&
			strcmp(s->default_if, j->ifname) == 0;
		verbose(VERB_ALGO, "captive-join: %s read %d: lease %s, "
			"default interface %s", j->ifname, j->tries,
			complete ? "complete" : "not complete",
			s->default_if[0] ? s->default_if : "none");
	} else if(r == 0) {
		j->tries++;
		j->failed = 1;
	}
	if(r != -1 && !(complete && settled) &&
		j->tries <= CAPTIVE_JOIN_RETRIES) {
		j->due_ms = j->start_ms + captive_retry_ms[j->tries-1];
		return;
	}
	/* done: the lease, or what the kernel gave */
	memset(&info, 0, sizeof(info));
	info.source = cjs_route;
	if(l && l->have_ipv4 && strcmp(l->addr, j->kaddr) == 0)
		memmove(&info.lease, l, sizeof(info.lease));
	snprintf(info.lease.ifname, sizeof(info.lease.ifname), "%s", j->ifname);
	info.lease.ifindex = j->ifindex;
	snprintf(info.lease.addr, sizeof(info.lease.addr), "%s", j->kaddr);
	if(r == 1) {
		snprintf(info.default_if, sizeof(info.default_if), "%s",
			s->default_if);
		info.default_changed = j->dflt_changed;
	}
	info.tries = j->tries;
	info.read_ms = end_ms <= j->start_ms ? 0 :
		end_ms - j->start_ms > INT_MAX ? INT_MAX :
		(int)(end_ms - j->start_ms);
	if(r != -1) {
		info.incomplete = !complete;
		captive_tcount(t, CAPTIVE_JC_RETRIES,
			j->tries > 0 ? (size_t)(j->tries-1) : 0);
		/* a lease that is not all there after the last read is no
		 * error of the read (a manual address has no DHCP entity):
		 * only a read that failed is */
		if(r == 0)
			captive_read_failed(t, "the read failed", 1);
		else	t->read_failing = 0;
	}
	j->used = 0;
	{
		struct captive_lease* k = captive_known_find(t, j->ifname);
		if(l && l->have_ipv4 && strcmp(l->addr, j->kaddr) != 0 &&
			k && captive_lease_same(k, l)) {
			/* the store still has the lease we know: the address
			 * of the event was an alias of it */
			verbose(VERB_ALGO, "captive-join: %s: %s is an alias "
				"of the lease known (%s): not a new network",
				j->ifname, j->kaddr, k->addr);
			return;
		}
		if(k && captive_lease_same(k, &info.lease)) {
			verbose(VERB_ALGO, "captive-join: %s has the same lease "
				"as before (%s): not a new network", j->ifname,
				j->kaddr);
			return;
		}
		captive_known_set(t, &info.lease);
	}
	(void)captive_join_edge(t, &info);
}

/** two snapshots differ in what the poll watches: the default interface and
 * the leases */
static int
captive_snap_differs(struct captive_snapshot* a, struct captive_snapshot* b)
{
	int i;
	if(strcmp(a->default_if, b->default_if) != 0 || a->num != b->num)
		return 1;
	for(i=0; i<b->num; i++) {
		struct captive_lease* o = captive_snap_find(a, b->lease[i].ifname);
		if(!o || !captive_lease_identical(o, &b->lease[i]))
			return 1;
	}
	return 0;
}

/** compare the leases of a snapshot with the ones known: an edge for each
 * lease that is new, and an interface that has no lease any more is
 * forgotten (the next one is new). A lease that is not all there is waited
 * for: with a previous snapshot (poll) it is an edge, as it is, when it has
 * not changed since that one, without one (the lost routing messages) it
 * becomes a read job. Returns 1 if the picture of the network changed.
 * prev may be NULL. */
static int
captive_reconcile(struct captive_trigger* t, struct captive_snapshot* s,
	struct captive_snapshot* prev, enum captive_join_source source,
	long long now_ms)
{
	int i, changed = 0;
	for(i=0; i<s->num; i++) {
		struct captive_lease* l = &s->lease[i], *k, *p;
		struct captive_join_info info;
		int incomplete = 0;
		if(!captive_joinable(l))
			continue;
		k = captive_known_find(t, l->ifname);
		if(k && captive_lease_same(k, l))
			continue;
		changed = 1;
		if(!captive_lease_complete(l)) {
			p = prev ? captive_snap_find(prev, l->ifname) : NULL;
			if(prev && p && captive_lease_identical(p, l)) {
				/* it has been like this for two reads */
				incomplete = 1;
			} else if(!prev) {
				struct captive_rtm_event ev;
				memset(&ev, 0, sizeof(ev));
				ev.kind = rtm_addr_new;
				ev.family = AF_INET;
				ev.ifindex = l->ifindex;
				snprintf(ev.ifname, sizeof(ev.ifname), "%s",
					l->ifname);
				snprintf(ev.addr, sizeof(ev.addr), "%s",
					l->addr);
				captive_job_start(t, &ev, now_ms);
				continue;
			} else	continue;
		}
		memset(&info, 0, sizeof(info));
		info.source = source;
		memmove(&info.lease, l, sizeof(info.lease));
		snprintf(info.default_if, sizeof(info.default_if), "%s",
			s->default_if);
		info.tries = 1;
		info.incomplete = incomplete;
		captive_known_set(t, l);
		(void)captive_join_edge(t, &info);
	}
	/* an interface that has no lease any more: the next one is new */
	for(i=0; i<t->num_known; ) {
		struct captive_lease* l = captive_snap_find(s,
			t->known[i].ifname);
		if(!l || !captive_joinable(l)) {
			captive_known_forget(t, t->known[i].ifname);
			changed = 1;
		} else	i++;
	}
	return changed;
}

/** one poll: read, compare each joinable lease with the one we know, raise
 * an edge for a lease that is new and all there, forget an interface that
 * lost its lease, set the next poll */
static void
captive_poll_tick(struct captive_trigger* t, struct captive_snapshot* s,
	long long now_ms)
{
	int r = captive_read(t, s), i, changed;
	if(r == -1) {
		t->next_poll_ms = -1;
		return;
	}
	if(r == 0) {
		captive_read_failed(t, "poll", 0);
		t->next_poll_ms = now_ms + captive_poll_interval(t->poll_ms,
			now_ms, t->fast_until_ms);
		return;
	}
	t->read_failing = 0;
	changed = !t->have_prev || captive_snap_differs(&t->prev, s);
	if(t->have_prev) {
		if(captive_reconcile(t, s, &t->prev, cjs_poll, now_ms))
			changed = 1;
	} else {
		/* the first good read since the start: not a join */
		for(i=0; i<s->num; i++) {
			if(captive_joinable(&s->lease[i]))
				captive_known_set(t, &s->lease[i]);
		}
	}
	if(changed)
		t->fast_until_ms = now_ms + CAPTIVE_POLL_FAST_MS;
	memmove(&t->prev, s, sizeof(t->prev));
	t->have_prev = 1;
	t->next_poll_ms = now_ms + captive_poll_interval(t->poll_ms, now_ms,
		t->fast_until_ms);
}

/** the store after lost routing messages: what is new in it, the same as
 * in a poll, and the jobs of the leases that are not all there */
static void
captive_resync(struct captive_trigger* t, struct captive_snapshot* s,
	long long now_ms)
{
	int r = captive_read(t, s), i;
	t->resync_ms = -1;
	if(r == -1)
		return;
	if(r == 0) {
		captive_read_failed(t, "after lost routing messages", 1);
		return;
	}
	t->read_failing = 0;
	if(t->have_prev) {
		(void)captive_reconcile(t, s, NULL, cjs_resync, now_ms);
	} else {
		/* no picture from before: this is the first one */
		for(i=0; i<s->num; i++) {
			if(captive_joinable(&s->lease[i]))
				captive_known_set(t, &s->lease[i]);
		}
	}
	memmove(&t->prev, s, sizeof(t->prev));
	t->have_prev = 1;
}

void
captive_trigger_run(struct captive_trigger* t, long long now_ms)
{
	struct captive_snapshot* s;
	int i;
	int work = (t->mode == CFG_CAPTIVE_TRIG_POLL && t->next_poll_ms >= 0 &&
		t->next_poll_ms <= now_ms) ||
		(t->resync_ms >= 0 && t->resync_ms <= now_ms);
	for(i=0; i<CAPTIVE_JOIN_MAX_JOBS && !work; i++)
		if(t->job[i].used && t->job[i].due_ms <= now_ms)
			work = 1;
	if(!work)
		return;
	s = (struct captive_snapshot*)malloc(sizeof(*s));
	if(!s)
		return;
	for(i=0; i<CAPTIVE_JOIN_MAX_JOBS; i++) {
		if(t->job[i].used && t->job[i].due_ms <= now_ms)
			captive_job_step(t, &t->job[i], s);
	}
	if(t->resync_ms >= 0 && t->resync_ms <= now_ms)
		captive_resync(t, s, now_ms);
	if(t->mode == CFG_CAPTIVE_TRIG_POLL && t->next_poll_ms >= 0 &&
		t->next_poll_ms <= now_ms)
		captive_poll_tick(t, s, now_ms);
	free(s);
}

void
captive_trigger_join(struct captive_trigger* t, struct captive_args* a,
	long long now_ms)
{
	struct captive_join_info info;
	struct captive_snapshot* s;
	int i;
	(void)now_ms;
	memset(&info, 0, sizeof(info));
	info.source = cjs_command;
	snprintf(info.lease.ifname, sizeof(info.lease.ifname), "%s", a->ifname);
	info.lease.ifindex = a->ifindex;
	for(i=0; i<a->num && i<CAPTIVE_JOIN_MAX_SERVERS; i++) {
		addr_to_str(&a->addr[i], a->addrlen[i],
			info.lease.servers[i], sizeof(info.lease.servers[i]));
		info.lease.server_port[i] = (int)ntohs(((struct sockaddr_in*)
			&a->addr[i])->sin_port);
		info.lease.num_servers++;
	}
	/* one read, for our address, the router and the default route */
	s = (struct captive_snapshot*)malloc(sizeof(*s));
	if(s) {
		int r = captive_read(t, s);
		if(r == 1) {
			struct captive_lease* l = captive_snap_find(s,
				a->ifname);
			if(l && l->have_ipv4) {
				snprintf(info.lease.addr, sizeof(info.lease.addr),
					"%s", l->addr);
				snprintf(info.lease.router,
					sizeof(info.lease.router), "%s",
					l->router);
				snprintf(info.lease.server_id,
					sizeof(info.lease.server_id), "%s",
					l->server_id);
				memmove(info.lease.opt114, l->opt114,
					sizeof(info.lease.opt114));
				info.lease.opt114_len = l->opt114_len;
			}
			snprintf(info.default_if, sizeof(info.default_if), "%s",
				s->default_if);
			info.tries = 1;
		} else if(r == 0) {
			info.tries = 1;
			info.incomplete = 1;
			captive_read_failed(t, "captive join", 1);
		}
		free(s);
	}
	(void)captive_join_edge(t, &info);
}

enum captive_join_verdict
captive_trigger_path(struct captive_trigger* t, const char* ifname)
{
	struct captive_snapshot* s;
	enum captive_join_verdict v = cjv_open;
	if(!ifname[0])
		return v;
	s = (struct captive_snapshot*)malloc(sizeof(*s));
	if(!s)
		return v;
	if(captive_read(t, s) == 1)
		v = captive_path_decide(s->default_if, ifname);
	free(s);
	return v;
}

int
captive_trigger_same_lease(struct captive_trigger* t,
	const struct captive_lease* lease, enum captive_join_verdict* v)
{
	struct captive_snapshot* s;
	struct captive_lease* l;
	int same = 0;
	*v = cjv_open;
	if(!lease->ifname[0] || !lease->addr[0])
		return 0;
	s = (struct captive_snapshot*)malloc(sizeof(*s));
	if(!s)
		return 0;
	if(captive_read(t, s) == 1 &&
		(l = captive_snap_find(s, lease->ifname)) != NULL &&
		captive_lease_complete(l) && captive_lease_same(l, lease)) {
		*v = captive_path_decide(s->default_if, lease->ifname);
		same = 1;
	}
	free(s);
	return same;
}

void
captive_trigger_status(struct captive_trigger* t, int route_open,
	int timer_set, char* buf, size_t len)
{
	size_t n;
	if(!t) {
		snprintf(buf, len, "captive-join: no, route socket 0, timer 0");
		return;
	}
	n = (size_t)snprintf(buf, len, "captive-join: log-only, trigger %s, "
		"route socket %d, timer %d, %u edges",
		cfg_captive_join_trigger_str(t->mode), route_open?1:0,
		timer_set?1:0, (unsigned)t->edges);
	if(t->last[0] && n < len)
		snprintf(buf+n, len-n, ", last %s", t->last);
}
