/*
 * services/captive.c - cafe mode: resolve through the resolver of a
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
 * The cafe mode state and the parsing of its command. See captive.h.
 */
#include "config.h"
#include "services/captive.h"
#include "services/captive_trigger.h"
#include "services/modstack.h"
#include "iterator/iter_delegpt.h"
#include "iterator/iter_utils.h"
#include "util/module.h"
#include "util/net_help.h"
#include "util/regional.h"
#include "util/log.h"
#include "util/config_file.h"
#include "util/data/dname.h"
#include "sldns/str2wire.h"
#include "util/data/packed_rrset.h"
#include "sldns/sbuffer.h"
#include "sldns/rrdef.h"
#ifdef HAVE_NET_IF_H
#include <net/if.h>
#endif
#ifdef HAVE_NETIOAPI_H
#include <netioapi.h>
#endif
#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif

/** Refresh the lock-free hint; the lock is held. */
static void
captive_hint_locked(struct captive* c)
{
	CAPTIVE_HINT_STORE(&c->scope_hint, (c->on && c->ifindex != 0 &&
		c->scope) ? 1 : 0);
}

static void captive_window_close_locked(struct captive* c, int why,
	int login, int replace, struct captive_window_end* out);

struct captive*
captive_create(void)
{
	struct captive* c = (struct captive*)calloc(1, sizeof(*c));
	if(!c)
		return NULL;
	lock_basic_init(&c->lock);
	c->scope = 1;
	return c;
}

void
captive_delete(struct captive* c)
{
	if(!c)
		return;
	lock_basic_destroy(&c->lock);
	free(c);
}

/** unspecified, multicast or broadcast, nothing a query can be sent to:
 * 0.0.0.0, 224.0.0.0/4, 255.255.255.255, ff00::/8 (:: itself is left to
 * addr_is_any) */
static int
captive_addr_unusable(struct sockaddr_storage* addr, socklen_t len)
{
	uint8_t* a;
	if(addr->ss_family == AF_INET6 &&
		len >= (socklen_t)sizeof(struct sockaddr_in6)) {
		a = (uint8_t*)&((struct sockaddr_in6*)addr)->sin6_addr;
		return a[0] == 0xff;
	}
	if(addr->ss_family != AF_INET ||
		len < (socklen_t)sizeof(struct sockaddr_in))
		return 0;
	a = (uint8_t*)&((struct sockaddr_in*)addr)->sin_addr;
	return (a[0]&0xf0) == 0xe0 ||
		(a[0] == 0xff && a[1] == 0xff && a[2] == 0xff &&
		a[3] == 0xff) ||
		(a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0);
}

/** an IPv4-mapped IPv6 address, ::ffff:0:0/96. The outgoing IPv6 sockets
 * are IPv6-only, so no reply from such an address comes back */
static int
captive_addr_mapped(struct sockaddr_storage* addr, socklen_t len)
{
	static const uint8_t mapped[12] = {0,0,0,0, 0,0,0,0, 0,0,0xff,0xff};
	if(addr->ss_family == AF_INET6 &&
		len >= (socklen_t)sizeof(struct sockaddr_in6))
		return memcmp(&((struct sockaddr_in6*)addr)->sin6_addr,
			mapped, sizeof(mapped)) == 0;
	return 0;
}

/** an IPv6 link-local address, fe80::/10 */
static int
captive_addr_linklocal(struct sockaddr_storage* addr, socklen_t len)
{
	if(addr->ss_family == AF_INET6 &&
		len >= (socklen_t)sizeof(struct sockaddr_in6)) {
		struct sockaddr_in6* in6 = (struct sockaddr_in6*)addr;
		uint8_t* a = (uint8_t*)&in6->sin6_addr;
		return a[0] == 0xfe && (a[1]&0xc0) == 0x80;
	}
	return 0;
}

/** the scope of a link-local IPv6 address: the text tok has after '%'
 * (up to '@') must be the name or the number of an interface the host
 * has. The address parser takes an unknown name as its leading number or
 * as 0 (none), and any number as is. Without if_nametoindex the parser
 * has no names, and any number but 0 goes */
static int
captive_scope_ok(const char* tok, struct sockaddr_storage* addr)
{
	struct sockaddr_in6* in6 = (struct sockaddr_in6*)addr;
#ifdef HAVE_IF_NAMETOINDEX
	const char* p = strchr(tok, '%');
	char name[IF_NAMESIZE+1], num[16];
	size_t n;
	if(!p || in6->sin6_scope_id == 0)
		return 0;
	p++;
	n = strcspn(p, "@");
	if(n < sizeof(name)) {
		memmove(name, p, n);
		name[n] = 0;
		if(if_nametoindex(name) == in6->sin6_scope_id)
			return 1;
	}
	snprintf(num, sizeof(num), "%u", (unsigned)in6->sin6_scope_id);
	return strlen(num) == n && strncmp(p, num, n) == 0 &&
		if_indextoname(in6->sin6_scope_id, name) != NULL;
#else
	(void)tok;
	return in6->sin6_scope_id != 0;
#endif
}

/** a port after '@': a number from 1 to 65535. The address parser
 * would take any text there, and cut a number above 65535 to 16 bits */
static int
captive_port_ok(const char* p)
{
	long port = 0;
	const char* d;
	if(*p == 0)
		return 0;
	for(d = p; *d; d++) {
		if(*d < '0' || *d > '9' || d-p >= 5)
			return 0;
		port = port*10 + (*d - '0');
	}
	return port >= 1 && port <= 65535;
}

/** the address is in the list, also with the scope of a link-local IPv6
 * address */
static int
captive_has_addr(struct sockaddr_storage* list, socklen_t* lens, int num,
	struct sockaddr_storage* addr, socklen_t len)
{
	int i;
	for(i=0; i<num; i++) {
		if(sockaddr_cmp_scopeid(&list[i], lens[i], addr, len) == 0)
			return 1;
	}
	return 0;
}

/** the name of an interface of the host: its number and name go in a */
static int
captive_ifname_ok(const char* name, struct captive_args* a)
{
#ifdef HAVE_IF_NAMETOINDEX
	unsigned int idx;
	if(*name == 0 || strlen(name) >= CAPTIVE_IFNAME_MAX ||
		strlen(name) >= IF_NAMESIZE)
		return 0;
	idx = if_nametoindex(name);
	if(idx == 0)
		return 0;
	a->ifindex = idx;
	snprintf(a->ifname, sizeof(a->ifname), "%s", name);
	return 1;
#else
	(void)name; (void)a;
	return 0;
#endif
}

/** captive join IFACE ADDR [ADDR ...]: p is after "join". The addresses
 * are those of the lease's DNS servers, checked as the ones of the captive
 * command are: they go through captive_parse, as "1 ADDR ...". An if= is not
 * taken here (the interface is the first word), and nothing is bound to it:
 * the trigger only reads and logs in this version */
static enum captive_cmd
captive_parse_join(char* p, struct captive_args* a, char* err, size_t errlen)
{
	struct captive_args tmp;
	char buf[1024], *tok, *q;
	size_t n;
	while(*p == ' ' || *p == '\t')
		p++;
	tok = p;
	while(*p && *p != ' ' && *p != '\t')
		p++;
	if(*p)
		*p++ = 0;
	while(*p == ' ' || *p == '\t')
		p++;
	if(*tok == 0) {
		snprintf(err, errlen, "error: expected captive join IFACE "
			"ADDR [ADDR ...]");
		return captive_cmd_error;
	}
	if(!captive_ifname_ok(tok, a)) {
		snprintf(err, errlen, "error: unknown interface: %s", tok);
		return captive_cmd_error;
	}
	if(*p == 0) {
		snprintf(err, errlen, "error: captive join needs an address");
		return captive_cmd_error;
	}
	for(q = p; *q; q++) {
		if((q == p || q[-1] == ' ' || q[-1] == '\t') &&
			strncmp(q, "if=", 3) == 0) {
			snprintf(err, errlen, "error: captive join takes the "
				"interface as its first word, not if=");
			return captive_cmd_error;
		}
	}
	n = strlen(p);
	if(n + 3 > sizeof(buf)) {
		snprintf(err, errlen, "error: too many arguments");
		return captive_cmd_error;
	}
	snprintf(buf, sizeof(buf), "1 %s", p);
	if(captive_parse(buf, &tmp, err, errlen) != captive_cmd_set)
		return captive_cmd_error;
	tmp.secs = 0;
	tmp.ifindex = a->ifindex;
	memmove(tmp.ifname, a->ifname, sizeof(tmp.ifname));
	memmove(a, &tmp, sizeof(*a));
	return captive_cmd_join;
}

enum captive_cmd
captive_parse(char* str, struct captive_args* a, char* err, size_t errlen)
{
	char* p = str, *tok, *end, *at;
	long secs;
	struct sockaddr_storage addr;
	socklen_t addrlen;
	memset(a, 0, sizeof(*a));
	if(err && errlen > 0)
		err[0] = 0;
	while(*p == ' ' || *p == '\t')
		p++;
	if(*p == 0)
		return captive_cmd_show;
	tok = p;
	while(*p && *p != ' ' && *p != '\t')
		p++;
	if(*p)
		*p++ = 0;
	while(*p == ' ' || *p == '\t')
		p++;
	if(strcmp(tok, "off") == 0) {
		if(*p) {
			snprintf(err, errlen, "error: captive off takes no "
				"arguments");
			return captive_cmd_error;
		}
		return captive_cmd_off;
	}
	if(strcmp(tok, "join") == 0)
		return captive_parse_join(p, a, err, errlen);
	if(*tok < '0' || *tok > '9') {
		snprintf(err, errlen, "error: expected captive SECS [if=NAME] "
			"ADDR [ADDR ...], captive off, captive join IFACE ADDR "
			"[ADDR ...], or captive");
		return captive_cmd_error;
	}
	secs = strtol(tok, &end, 10);
	if(*end != 0 || secs < 1 || secs > CAPTIVE_MAX_SECS) {
		snprintf(err, errlen, "error: SECS must be a number from 1 "
			"to %d", CAPTIVE_MAX_SECS);
		return captive_cmd_error;
	}
	a->secs = (int)secs;
	while(*p) {
		tok = p;
		while(*p && *p != ' ' && *p != '\t')
			p++;
		if(*p)
			*p++ = 0;
		while(*p == ' ' || *p == '\t')
			p++;
		if(strncmp(tok, "if=", 3) == 0) {
			/* the interface to send through: once, anywhere
			 * after SECS */
			if(a->ifindex != 0) {
				snprintf(err, errlen, "error: if= given "
					"twice: %s", tok);
				return captive_cmd_error;
			}
			if(!captive_scope_supported()) {
				snprintf(err, errlen, "error: this system "
					"cannot bind a socket to an interface; "
					"leave out %s", tok);
				return captive_cmd_error;
			}
			if(!captive_ifname_ok(tok+3, a)) {
				snprintf(err, errlen, "error: unknown "
					"interface in %s", tok);
				return captive_cmd_error;
			}
			if(captive_scope_probe(a->ifindex) != 0) {
				/* e.g. SO_BINDTODEVICE without CAP_NET_RAW on
				 * Linux before 5.7: every scoped send would
				 * fail, so do not enter cafe mode */
				snprintf(err, errlen, "error: cannot bind a "
					"socket to interface %s: %s; leave "
					"out %s", a->ifname, strerror(errno),
					tok);
				a->ifindex = 0;
				a->ifname[0] = 0;
				return captive_cmd_error;
			}
			continue;
		}
		if((at = strchr(tok, '@')) != NULL && !captive_port_ok(at+1)) {
			snprintf(err, errlen, "error: bad port, not from 1 to "
				"65535: %s", tok);
			return captive_cmd_error;
		}
		/* addresses only: no host name, no #tls-auth-name. The
		 * resolver of a login network cannot be authenticated */
		if(strchr(tok, '#') || !extstrtoaddr(tok, &addr, &addrlen,
			UNBOUND_DNS_PORT)) {
			snprintf(err, errlen, "error: not an IP address: %s",
				tok);
			return captive_cmd_error;
		}
		if(addr_is_any(&addr, addrlen) ||
			captive_addr_unusable(&addr, addrlen)) {
			snprintf(err, errlen, "error: address not allowed: "
				"%s", tok);
			return captive_cmd_error;
		}
		if(captive_addr_mapped(&addr, addrlen)) {
			snprintf(err, errlen, "error: IPv4-mapped IPv6 address "
				"not allowed, use the IPv4 address: %s", tok);
			return captive_cmd_error;
		}
		if(!captive_addr_linklocal(&addr, addrlen)) {
			if(strchr(tok, '%')) {
				snprintf(err, errlen, "error: %%interface is "
					"only for a link-local address: %s",
					tok);
				return captive_cmd_error;
			}
		} else if(!captive_scope_ok(tok, &addr)) {
			/* a link-local address without an interface of the
			 * host cannot be sent to */
			snprintf(err, errlen, "error: a link-local address "
				"needs a known %%interface: %s", tok);
			return captive_cmd_error;
		}
		/* an address given twice is kept once: the list of a network
		 * may repeat one, and a renewal without the repeat is the
		 * same set */
		if(captive_has_addr(a->addr, a->addrlen, a->num, &addr,
			addrlen))
			continue;
		if(a->num >= CAPTIVE_MAX_ADDRS) {
			snprintf(err, errlen, "error: at most %d addresses",
				CAPTIVE_MAX_ADDRS);
			return captive_cmd_error;
		}
		memmove(&a->addr[a->num], &addr, addrlen);
		a->addrlen[a->num] = addrlen;
		a->num++;
	}
	if(a->num == 0) {
		snprintf(err, errlen, "error: captive SECS needs an address");
		return captive_cmd_error;
	}
	return captive_cmd_set;
}

int
captive_args_add_server(struct captive_args* a, const char* text)
{
	struct sockaddr_storage addr;
	socklen_t addrlen = 0;
	if(a->num >= CAPTIVE_MAX_ADDRS)
		return 0;
	/* a server of a lease is an address, with the port 53 */
	if(strchr(text, '#') || !extstrtoaddr(text, &addr, &addrlen,
		UNBOUND_DNS_PORT))
		return 0;
	if(addr_is_any(&addr, addrlen) || captive_addr_unusable(&addr, addrlen)
		|| captive_addr_mapped(&addr, addrlen))
		return 0;
	if(captive_addr_linklocal(&addr, addrlen)) {
		struct sockaddr_in6* in6 = (struct sockaddr_in6*)&addr;
		/* the interface of the lease is the scope of its link-local
		 * server */
		if(in6->sin6_scope_id == 0)
			in6->sin6_scope_id = a->ifindex;
		if(in6->sin6_scope_id == 0)
			return 0;
	}
	if(captive_has_addr(a->addr, a->addrlen, a->num, &addr, addrlen))
		return 0;
	memmove(&a->addr[a->num], &addr, addrlen);
	a->addrlen[a->num] = addrlen;
	a->num++;
	return 1;
}

int
captive_join_probe_name(struct captive* c, uint8_t* buf, size_t* len)
{
	int r = 0;
	lock_basic_lock(&c->lock);
	if(c->join_num_names > 0 && *len >= c->join_namelen[0]) {
		memmove(buf, c->join_name[0], c->join_namelen[0]);
		*len = c->join_namelen[0];
		r = 1;
	}
	lock_basic_unlock(&c->lock);
	return r;
}

const char*
captive_unsupported_module(struct module_stack* mods)
{
	static const char* names[] = {"dns64", "subnetcache", "cachedb",
		"ipsecmod", "ipset", NULL};
	int i;
	for(i=0; names[i]; i++) {
		if(modstack_find(mods, names[i]) != -1)
			return names[i];
	}
	return NULL;
}

/** the clock of the join window, NULL: the system's */
static long long (*captive_clock_fn)(void) = NULL;

void
captive_set_clock(long long (*fn)(void))
{
	captive_clock_fn = fn;
}

long long
captive_join_now_ms(void)
{
	return captive_clock_fn ? (*captive_clock_fn)() : captive_now_ms();
}

/** the state is in effect. Lock held. A real join window is also over when
 * its deadline on the monotonic clock has passed: a step of the wall clock
 * cannot lengthen it, and it ends even if worker 0 never runs its timer */
static int
captive_on_locked(struct captive* c, time_t now)
{
	if(!c->on || now >= c->until)
		return 0;
	if(c->mode == captive_mode_join && c->window.open &&
		!c->window.shadow && c->window.deadline_ms != 0 &&
		captive_join_now_ms() >= c->window.deadline_ms)
		return 0;
	return 1;
}

/** the addresses are those of the state, in any order: the list of the
 * operating system may come in another order at the next renewal. Both
 * lists hold each address once (captive_parse), so the same number and
 * each of a in c is the same set. Lock held */
static int
captive_same_addrs(struct captive* c, struct captive_args* a)
{
	int i;
	if(c->num != a->num)
		return 0;
	for(i=0; i<a->num; i++) {
		if(!captive_has_addr(c->addr, c->addrlen, c->num,
			&a->addr[i], a->addrlen[i]))
			return 0;
	}
	return 1;
}

/** the servers and the interface of the arguments become those of the
 * state. Lock held */
static void
captive_take_args_locked(struct captive* c, struct captive_args* a)
{
	int i;
	c->num = a->num;
	for(i=0; i<a->num; i++) {
		memmove(&c->addr[i], &a->addr[i], a->addrlen[i]);
		c->addrlen[i] = a->addrlen[i];
	}
	c->ifindex = a->ifindex;
	memmove(c->ifname, a->ifname, sizeof(c->ifname));
}

enum captive_change
captive_set(struct captive* c, struct captive_args* a, time_t now)
{
	enum captive_change r;
	lock_basic_lock(&c->lock);
	if(!captive_on_locked(c, now)) {
		/* also after a lease that ran out: a new session */
		r = captive_entered;
		c->gen++;
		c->on = 1;
		c->asked = 0;
		c->held = 0;
	} else if(captive_same_addrs(c, a) && c->ifindex == a->ifindex) {
		r = captive_renewed;
	} else {
		/* a lookup sent to the old addresses (or through the old
		 * interface) starts over at its next send, and asks the new
		 * ones */
		r = captive_replaced;
		c->gen++;
	}
	captive_take_args_locked(c, a);
	c->until = now + a->secs;
	/* a command during a join window makes it cafe mode: the window
	 * ends. The one of log-only ends too: its join probe asks the normal
	 * upstreams, which cafe mode does not allow, so it can get no verdict
	 * any more (left open it would count as one that timed out) */
	c->mode = captive_mode_cafe;
	if(c->window.open)
		captive_window_close_locked(c, (int)cje_off, 0, 0, NULL);
	c->join_unknown = 0;
	c->join_cafe = 0;
	captive_hint_locked(c);
	lock_basic_unlock(&c->lock);
	return r;
}

int
captive_leave(struct captive* c, time_t now)
{
	int r;
	lock_basic_lock(&c->lock);
	r = captive_on_locked(c, now);
	c->on = 0;
	c->mode = captive_mode_normal;
	/* a window of either kind ends, and the network is not unknown */
	if(c->window.open)
		captive_window_close_locked(c, (int)cje_off, 0, 0, NULL);
	c->join_unknown = 0;
	c->join_cafe = 0;
	captive_hint_locked(c);
	lock_basic_unlock(&c->lock);
	return r;
}

int
captive_active(struct captive* c, time_t now, unsigned int* gen)
{
	int r;
	lock_basic_lock(&c->lock);
	r = captive_on_locked(c, now);
	if(gen)
		*gen = c->gen;
	lock_basic_unlock(&c->lock);
	return r;
}

unsigned int
captive_epoch(struct captive* c, time_t now)
{
	unsigned int gen = 0;
	int on = captive_active(c, now, &gen);
	return CAPTIVE_EPOCH(on, gen);
}

struct delegpt*
captive_delegpt(struct captive* c, time_t now, struct regional* region,
	unsigned int* gen)
{
	struct sockaddr_storage addr[CAPTIVE_MAX_ADDRS];
	socklen_t addrlen[CAPTIVE_MAX_ADDRS];
	struct delegpt* dp;
	int i, num;
	lock_basic_lock(&c->lock);
	if(!captive_on_locked(c, now)) {
		lock_basic_unlock(&c->lock);
		return NULL;
	}
	*gen = c->gen;
	num = c->num;
	for(i=0; i<num; i++) {
		memmove(&addr[i], &c->addr[i], c->addrlen[i]);
		addrlen[i] = c->addrlen[i];
	}
	lock_basic_unlock(&c->lock);
	/* a forward of the root zone, in plain DNS */
	if(!(dp = delegpt_create(region)))
		return NULL;
	if(!delegpt_set_name(dp, region, (uint8_t*)"\000"))
		return NULL;
	for(i=0; i<num; i++) {
		if(!delegpt_add_addr(dp, region, &addr[i], addrlen[i], 0, 0,
			NULL, -1, NULL))
			return NULL;
	}
	dp->has_parent_side_NS = 1;
	return dp;
}

void
captive_count(struct captive* c, int held)
{
	lock_basic_lock(&c->lock);
	if(held)
		c->held++;
	else	c->asked++;
	lock_basic_unlock(&c->lock);
}

void
captive_status(struct captive* c, time_t now, char* buf, size_t len)
{
	size_t n;
	int i;
	lock_basic_lock(&c->lock);
	if(!captive_on_locked(c, now)) {
		lock_basic_unlock(&c->lock);
		snprintf(buf, len, "captive: off");
		return;
	}
	n = (size_t)snprintf(buf, len, "captive: on");
	for(i=0; i<c->num && n < len; i++) {
		char a[128];
		int port = ntohs(((struct sockaddr_in*)&c->addr[i])->sin_port);
		struct sockaddr_in6* in6 = (struct sockaddr_in6*)&c->addr[i];
		addr_to_str(&c->addr[i], c->addrlen[i], a, sizeof(a));
		if(addr_is_ip6(&c->addr[i], c->addrlen[i]) &&
			in6->sin6_scope_id != 0) {
			/* the scope as a number, which the command takes */
			size_t l = strlen(a);
			snprintf(a+l, sizeof(a)-l, "%%%u",
				(unsigned)in6->sin6_scope_id);
		}
		if(port != UNBOUND_DNS_PORT)
			n += (size_t)snprintf(buf+n, len-n, " %s@%d", a, port);
		else	n += (size_t)snprintf(buf+n, len-n, " %s", a);
	}
	if(n < len)
		n += (size_t)snprintf(buf+n, len-n,
			", %d s left, %u asked, %u held",
			(int)(c->until - now), (unsigned)c->asked,
			(unsigned)c->held);
	/* the interface after the v1 words, so that a reader of the first
	 * part of the line is not disturbed */
	if(c->ifindex != 0 && n < len)
		snprintf(buf+n, len-n, ", interface %s%s", c->ifname,
			c->scope?"":" (captive-scope: no, not used)");
	lock_basic_unlock(&c->lock);
}

int
captive_default_upstream(struct module_env* env, struct query_info* qinfo)
{
	struct iter_upstream up;
	/* root hints and forward and stub zones are class IN only: another
	 * class has no upstream, though no zone is found for it */
	if(qinfo->qclass != LDNS_RR_CLASS_IN)
		return 0;
	iter_stub_fwd_upstream_env(env, qinfo, 0, NULL, &up);
	return up.key == 0;
}

int
captive_scope_supported(void)
{
#if (defined(IP_BOUND_IF) && defined(IPV6_BOUND_IF)) || \
	defined(SO_BINDTODEVICE)
	return 1;
#else
	return 0;
#endif
}

int
captive_scope_probe(unsigned int ifindex)
{
	/* a throwaway datagram socket, never connected or sent on */
	struct sockaddr_storage addr;
	socklen_t len = 0;
	int fd, r, e;
	memset(&addr, 0, sizeof(addr));
	if((fd = socket(AF_INET, SOCK_DGRAM, 0)) != -1) {
		struct sockaddr_in* in = (struct sockaddr_in*)&addr;
		in->sin_family = AF_INET;
		len = (socklen_t)sizeof(*in);
	} else if((fd = socket(AF_INET6, SOCK_DGRAM, 0)) != -1) {
		struct sockaddr_in6* in6 = (struct sockaddr_in6*)&addr;
		in6->sin6_family = AF_INET6;
		len = (socklen_t)sizeof(*in6);
	} else
		return -1;
	r = captive_bind_socket(fd, &addr, len, ifindex);
	e = errno;
	sock_close(fd);
	errno = e;
	return r;
}

void
captive_set_scope(struct captive* c, int scope)
{
	lock_basic_lock(&c->lock);
	c->scope = scope;
	captive_hint_locked(c);
	lock_basic_unlock(&c->lock);
}

/** loopback: 127.0.0.0/8, ::1, ::ffff:127.0.0.0/104 */
static int
captive_addr_loopback(struct sockaddr_storage* addr, socklen_t len)
{
	if(addr->ss_family == AF_INET &&
		len >= (socklen_t)sizeof(struct sockaddr_in))
		return ((uint8_t*)&((struct sockaddr_in*)addr)->sin_addr)[0]
			== 127;
	if(addr->ss_family == AF_INET6 &&
		len >= (socklen_t)sizeof(struct sockaddr_in6)) {
		uint8_t* a = (uint8_t*)&((struct sockaddr_in6*)addr)->sin6_addr;
		static const uint8_t zeros[16] = {0,0,0,0, 0,0,0,0, 0,0,0,0,
			0,0,0,0};
		if(memcmp(a, zeros, 10) != 0)
			return 0;
		if(a[10] == 0xff && a[11] == 0xff)
			return a[12] == 127;
		return memcmp(a+10, zeros, 5) == 0 && a[15] == 1;
	}
	return 0;
}

unsigned int
captive_scope_decide(unsigned int ifindex, int scope,
	struct sockaddr_storage* addr, socklen_t addrlen)
{
	if(ifindex == 0 || !scope)
		return 0;
	if(captive_addr_loopback(addr, addrlen))
		return 0;
	return ifindex;
}

unsigned int
captive_scope_for(struct captive* c, time_t now,
	struct sockaddr_storage* addr, socklen_t addrlen)
{
	unsigned int ifindex = 0;
	int scope = 0;
	/* the usual state (no cafe mode, or no scoping) takes no lock: this
	 * runs for every socket and every upstream dispatch */
	if(!CAPTIVE_HINT_LOAD(&c->scope_hint))
		return 0;
	lock_basic_lock(&c->lock);
	if(captive_on_locked(c, now)) {
		ifindex = c->ifindex;
		scope = c->scope;
	}
	lock_basic_unlock(&c->lock);
	return captive_scope_decide(ifindex, scope, addr, addrlen);
}

int
captive_bind_socket(int fd, struct sockaddr_storage* addr, socklen_t addrlen,
	unsigned int ifindex)
{
#if defined(IP_BOUND_IF) && defined(IPV6_BOUND_IF)
	int idx = (int)ifindex;
	if(addr_is_ip6(addr, addrlen))
		return setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx,
			(socklen_t)sizeof(idx));
	return setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx,
		(socklen_t)sizeof(idx));
#elif defined(SO_BINDTODEVICE)
	char name[IF_NAMESIZE+1];
	(void)addr; (void)addrlen;
	if(!if_indextoname(ifindex, name)) {
		errno = ENODEV;
		return -1;
	}
	return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name,
		(socklen_t)strlen(name)+1);
#else
	(void)fd; (void)addr; (void)addrlen; (void)ifindex;
	errno = ENOSYS;
	return -1;
#endif
}

void
captive_count_scoped(struct captive* c, int error)
{
	lock_basic_lock(&c->lock);
	if(error)
		c->scoped_errors++;
	else	c->scoped_sends++;
	lock_basic_unlock(&c->lock);
}

void
captive_get_scoped(struct captive* c, size_t* sends, size_t* errors)
{
	lock_basic_lock(&c->lock);
	*sends = c->scoped_sends;
	*errors = c->scoped_errors;
	lock_basic_unlock(&c->lock);
}

void
captive_count_join(struct captive* c, enum captive_join_count what, size_t n)
{
	if(what < 0 || what >= CAPTIVE_JC_NUM)
		return;
	lock_basic_lock(&c->lock);
	c->join_count[what] += n;
	lock_basic_unlock(&c->lock);
}

void
captive_get_join(struct captive* c, size_t* out)
{
	lock_basic_lock(&c->lock);
	memmove(out, c->join_count, sizeof(c->join_count));
	lock_basic_unlock(&c->lock);
}

/* ---- the join window ---- */

/** the connectivity check hosts that operating systems and browsers publish
 * (public protocol constants, not private data): Apple's captive portal
 * check, the Ubuntu and NetworkManager hosts, Android and Chrome OS, Mozilla
 * Firefox, GNOME's NetworkManager and Windows' network connectivity status
 * indicator. The first is the one the join probe asks */
static const char* const captive_builtin_names[] = {
	"captive.apple.com",
	"connectivity-check.ubuntu.com",
	"connectivitycheck.gstatic.com",
	"clients3.google.com",
	"detectportal.firefox.com",
	"nmcheck.gnome.org",
	"www.msftconnecttest.com"
};

const char* const*
captive_join_builtin_names(int* num)
{
	*num = (int)(sizeof(captive_builtin_names)/
		sizeof(captive_builtin_names[0]));
	return captive_builtin_names;
}

void
captive_join_configure(struct captive* c, struct config_file* cfg)
{
	struct config_strlist* p;
	int i, n;
	const char* const* b;
	lock_basic_lock(&c->lock);
	c->join_real = (cfg->captive_join == CFG_CAPTIVE_JOIN_YES);
	c->join_serve = (cfg->captive_join_cached == CFG_CAPTIVE_CACHED_SERVE);
	c->join_hold_ms = (long long)cfg->captive_join_hold * 1000;
	c->join_follow_cname = cfg->captive_join_follow_cname;
	c->join_num_names = 0;
	c->join_num_derived = 0;
	for(p = cfg->captive_join_names; p &&
		c->join_num_names < CAPTIVE_JOIN_NAMES_MAX; p = p->next) {
		size_t len = CAPTIVE_NAME_MAX;
		/* the parser refuses the root; it would let in every
		 * question for it */
		if(sldns_str2wire_dname_buf(p->str,
			c->join_name[c->join_num_names], &len) != 0 ||
			len <= 1)
			continue;
		c->join_namelen[c->join_num_names++] = len;
	}
	if(c->join_num_names == 0) {
		b = captive_join_builtin_names(&n);
		for(i=0; i<n && c->join_num_names < CAPTIVE_JOIN_NAMES_MAX;
			i++) {
			size_t len = CAPTIVE_NAME_MAX;
			if(sldns_str2wire_dname_buf(b[i],
				c->join_name[c->join_num_names], &len) != 0)
				continue;
			c->join_namelen[c->join_num_names++] = len;
		}
	}
	lock_basic_unlock(&c->lock);
}

int
captive_join_is_real(struct captive* c)
{
	int r;
	lock_basic_lock(&c->lock);
	r = c->join_real;
	lock_basic_unlock(&c->lock);
	return r;
}

int
captive_current(struct captive* c, time_t now, unsigned int* gen, int* mode)
{
	int r;
	lock_basic_lock(&c->lock);
	r = captive_on_locked(c, now);
	if(gen)
		*gen = c->gen;
	if(mode)
		*mode = r ? c->mode : (int)captive_mode_normal;
	lock_basic_unlock(&c->lock);
	return r;
}

/** the name is a probe name or one added in this window. Lock held */
static int
captive_join_allows_locked(struct captive* c, uint8_t* qname, size_t qlen)
{
	int i;
	for(i=0; i<c->join_num_names; i++) {
		if(c->join_namelen[i] == qlen &&
			query_dname_compare(c->join_name[i], qname) == 0)
			return 1;
	}
	for(i=0; i<c->join_num_derived; i++) {
		if(c->join_derivedlen[i] == qlen &&
			query_dname_compare(c->join_derived[i], qname) == 0)
			return 1;
	}
	return 0;
}

int
captive_join_allows(struct captive* c, uint8_t* qname, size_t qlen)
{
	int r;
	lock_basic_lock(&c->lock);
	r = captive_join_allows_locked(c, qname, qlen);
	lock_basic_unlock(&c->lock);
	return r;
}

void
captive_join_derive(struct captive* c, uint8_t* name, size_t len)
{
	lock_basic_lock(&c->lock);
	if(c->join_follow_cname && c->window.open && len > 0 &&
		len <= CAPTIVE_NAME_MAX &&
		c->join_num_derived < CAPTIVE_JOIN_DERIVED_MAX &&
		!captive_join_allows_locked(c, name, len)) {
		memmove(c->join_derived[c->join_num_derived], name, len);
		c->join_derivedlen[c->join_num_derived++] = len;
	}
	lock_basic_unlock(&c->lock);
}

/** the servers of the lease as text, for the status */
static void
captive_servers_text(struct captive_args* a, char* buf, size_t len)
{
	int i;
	size_t n = 0;
	buf[0] = 0;
	for(i=0; i<a->num && n < len; i++) {
		char t[128];
		addr_to_str(&a->addr[i], a->addrlen[i], t, sizeof(t));
		n += (size_t)snprintf(buf+n, len-n, "%s%s", i?" ":"", t);
	}
}

/** a window ends: how, for the status; the window is closed. Lock held.
 * @param why: enum captive_join_end.
 * @param login: 1 for a login verdict (why is not used for the words).
 * @param replace: 1 if the caller opens the next window before it lets go
 *	of the lock: the window hint then stays set. It is read without the
 *	lock, so clearing it here and setting it again a few lines later
 *	would let another thread's gate see no window in between and let a
 *	question of the new network through. */
static void
captive_window_close_locked(struct captive* c, int why, int login,
	int replace, struct captive_window_end* out)
{
	struct captive_window* w = &c->window;
	struct captive_window_end e;
	memset(&e, 0, sizeof(e));
	e.valid = 1;
	e.shadow = w->shadow;
	e.why = why;
	e.by = why;
	e.login = login;
	e.ms = captive_join_now_ms() - w->start_ms;
	e.answered = w->answered;
	e.held = w->held;
	e.served = w->served;
	memmove(&c->last_end, &e, sizeof(e));
	if(out)
		memmove(out, &e, sizeof(e));
	w->open = 0;
	if(!replace)
		CAPTIVE_HINT_STORE(&c->window_hint, 0);
}

unsigned int
captive_join_enter(struct captive* c, struct captive_args* a, time_t now,
	int page_required)
{
	unsigned int seq;
	lock_basic_lock(&c->lock);
	/* an open window of any kind is replaced: a new network */
	if(c->window.open)
		captive_window_close_locked(c, (int)cje_replaced, 0, 1, NULL);
	/* a new generation: the lookups under the old state start over */
	c->gen++;
	c->on = 1;
	c->mode = captive_mode_join;
	c->join_cafe = 0;
	/* the wall clock end: the hold time and a second; the monotonic
	 * deadline (hold + CAPTIVE_JOIN_SLACK_MS) is the one that counts */
	c->until = now + (time_t)((c->join_hold_ms + 999) / 1000) + 1;
	c->asked = 0;
	c->held = 0;
	captive_take_args_locked(c, a);
	c->join_unknown = 0;
	c->join_num_derived = 0;
	CAPTIVE_HINT_STORE(&c->net_gen, c->net_gen + 1);
	seq = ++c->join_seq;
	memset(&c->window, 0, sizeof(c->window));
	c->window.open = 1;
	c->window.seq = seq;
	c->window.start_ms = captive_join_now_ms();
	c->window.end_ms = c->window.start_ms + c->join_hold_ms;
	c->window.deadline_ms = c->window.end_ms + CAPTIVE_JOIN_SLACK_MS;
	c->window.page_required = page_required;
	memmove(c->window.ifname, a->ifname, sizeof(c->window.ifname));
	captive_servers_text(a, c->window.servers, sizeof(c->window.servers));
	CAPTIVE_HINT_STORE(&c->window_hint, 1);
	c->join_count[CAPTIVE_JC_JOINS]++;
	captive_hint_locked(c);
	lock_basic_unlock(&c->lock);
	return seq;
}

unsigned int
captive_join_shadow_open(struct captive* c, const char* ifname,
	const char* servers, int page_required)
{
	unsigned int seq;
	lock_basic_lock(&c->lock);
	if(c->window.open && !c->window.shadow) {
		lock_basic_unlock(&c->lock);
		return 0;
	}
	if(c->window.open)
		captive_window_close_locked(c, (int)cje_replaced, 0, 1, NULL);
	seq = ++c->join_seq;
	memset(&c->window, 0, sizeof(c->window));
	c->window.open = 1;
	c->window.shadow = 1;
	c->window.seq = seq;
	c->window.start_ms = captive_join_now_ms();
	c->window.end_ms = c->window.start_ms + c->join_hold_ms;
	c->window.page_required = page_required;
	snprintf(c->window.ifname, sizeof(c->window.ifname), "%s",
		ifname?ifname:"");
	snprintf(c->window.servers, sizeof(c->window.servers), "%s",
		servers?servers:"");
	c->join_num_derived = 0;
	CAPTIVE_HINT_STORE(&c->window_hint, 1);
	c->join_count[CAPTIVE_JC_JOINS]++;
	lock_basic_unlock(&c->lock);
	return seq;
}

/** a real window ends: back to normal. Lock held */
static void
captive_real_end_locked(struct captive* c, int unknown)
{
	c->on = 0;
	c->mode = captive_mode_normal;
	c->join_unknown = unknown;
	c->join_cafe = 0;
	captive_hint_locked(c);
}

int
captive_join_end(struct captive* c, time_t ATTR_UNUSED(now), unsigned int seq,
	enum captive_join_end why, struct captive_window_end* out)
{
	struct captive_window* w;
	enum captive_join_end by = why;
	lock_basic_lock(&c->lock);
	w = &c->window;
	if(!w->open || (seq != 0 && w->seq != seq)) {
		lock_basic_unlock(&c->lock);
		return 0;
	}
	if(why == cje_doh) {
		w->doh_answered = 1;
		if(w->page_required) {
			/* a page verdict is needed: the window goes on */
			lock_basic_unlock(&c->lock);
			return 0;
		}
		why = cje_open;
	} else if(why == cje_page)
		why = cje_open;
	if(why == cje_open)
		c->join_count[CAPTIVE_JC_OPEN]++;
	else if(why == cje_timeout)
		c->join_count[CAPTIVE_JC_TIMEOUT]++;
	captive_window_close_locked(c, (int)why, 0, 0, out);
	if(out)
		out->by = (int)by;
	if(!w->shadow)
		captive_real_end_locked(c, why == cje_timeout);
	lock_basic_unlock(&c->lock);
	return 1;
}

int
captive_join_to_cafe(struct captive* c, time_t now, unsigned int seq,
	struct captive_window_end* out)
{
	struct captive_window* w;
	lock_basic_lock(&c->lock);
	w = &c->window;
	if(!w->open || (seq != 0 && w->seq != seq) ||
		(!w->shadow && !captive_on_locked(c, now))) {
		lock_basic_unlock(&c->lock);
		return 0;
	}
	c->join_count[CAPTIVE_JC_LOGIN]++;
	captive_window_close_locked(c, -1, 1, 0, out);
	if(!w->shadow) {
		/* the same generation: a lookup of a probe name that is under
		 * way is not restarted; nothing is dropped */
		c->mode = captive_mode_cafe;
		c->until = now + CAPTIVE_LOGIN_SECS;
		c->join_unknown = 0;
		c->join_cafe = 1;
		captive_hint_locked(c);
	}
	lock_basic_unlock(&c->lock);
	return 1;
}

enum captive_login_change
captive_detect_login(struct captive* c, struct captive_args* a, time_t now,
	struct captive_window_end* out)
{
	enum captive_login_change r = clc_none;
	int on;
	memset(out, 0, sizeof(*out));
	lock_basic_lock(&c->lock);
	on = captive_on_locked(c, now);
	if((on && !c->join_cafe) || (c->window.open && !c->window.shadow)) {
		/* of a command, or a real window: not ours to change */
		lock_basic_unlock(&c->lock);
		return clc_none;
	}
	if(c->window.open) {
		c->join_count[CAPTIVE_JC_LOGIN]++;
		captive_window_close_locked(c, -1, 1, 0, out);
		out->did = c->last_end.did = a ? cld_entered : cld_could_not;
	}
	if(a && on) {
		r = clc_renewed;
		c->until = now + CAPTIVE_LOGIN_SECS;
	} else if(a) {
		/* also after a lease that ran out: a new session */
		r = clc_entered;
		c->gen++;
		c->on = 1;
		c->asked = 0;
		c->held = 0;
		captive_take_args_locked(c, a);
		c->mode = captive_mode_cafe;
		c->until = now + CAPTIVE_LOGIN_SECS;
		c->join_unknown = 0;
		c->join_cafe = 1;
		captive_hint_locked(c);
	}
	lock_basic_unlock(&c->lock);
	return r;
}

int
captive_join_ours(struct captive* c, const char* ifname)
{
	int r;
	lock_basic_lock(&c->lock);
	r = c->on && c->join_cafe && c->mode == captive_mode_cafe &&
		(!ifname || strcmp(c->ifname, ifname) == 0);
	lock_basic_unlock(&c->lock);
	return r;
}

int
captive_join_expire(struct captive* c, time_t now,
	struct captive_window_end* out, int* shadow)
{
	int sh = 0, r = 0;
	(void)now;
	lock_basic_lock(&c->lock);
	if(c->window.open && captive_join_now_ms() >= c->window.end_ms) {
		sh = c->window.shadow;
		c->join_count[CAPTIVE_JC_TIMEOUT]++;
		captive_window_close_locked(c, (int)cje_timeout, 0, 0, out);
		if(!sh)
			captive_real_end_locked(c, 1);
		r = 1;
	}
	lock_basic_unlock(&c->lock);
	if(shadow)
		*shadow = sh;
	return r;
}

long long
captive_join_next_ms(struct captive* c)
{
	long long r = -1;
	lock_basic_lock(&c->lock);
	if(c->window.open) {
		r = c->window.end_ms - captive_join_now_ms();
		if(r < 0)
			r = 0;
	}
	lock_basic_unlock(&c->lock);
	return r;
}

long long
captive_join_seq_left_ms(struct captive* c, unsigned int seq)
{
	long long r = -1;
	lock_basic_lock(&c->lock);
	if(c->window.open && c->window.seq == seq) {
		r = c->window.end_ms - captive_join_now_ms();
		if(r < 0)
			r = 0;
	}
	lock_basic_unlock(&c->lock);
	return r;
}

void
captive_join_gate(struct captive* c, time_t now, uint8_t* qname, size_t qlen,
	struct captive_gate_result* res)
{
	struct captive_window* w;
	res->kind = cgk_none;
	res->shadow = 0;
	/* the usual case: no window was opened, or it is over */
	if(!CAPTIVE_HINT_LOAD(&c->window_hint))
		return;
	lock_basic_lock(&c->lock);
	w = &c->window;
	if(!w->open || (w->shadow ? captive_join_now_ms() >= w->end_ms :
		!captive_on_locked(c, now))) {
		lock_basic_unlock(&c->lock);
		return;
	}
	res->shadow = w->shadow;
	if(captive_join_allows_locked(c, qname, qlen))
		res->kind = cgk_probe;
	else	res->kind = c->join_serve ? cgk_serve : cgk_hold;
	lock_basic_unlock(&c->lock);
}

int
captive_join_window_on(struct captive* c, const char* ifname)
{
	int r;
	lock_basic_lock(&c->lock);
	r = c->window.open && strcmp(c->window.ifname, ifname) == 0;
	lock_basic_unlock(&c->lock);
	return r;
}

int
captive_join_serve(struct captive* c)
{
	int r;
	lock_basic_lock(&c->lock);
	r = c->join_serve;
	lock_basic_unlock(&c->lock);
	return r;
}

void
captive_join_note(struct captive* c, enum captive_join_note what)
{
	lock_basic_lock(&c->lock);
	switch(what) {
	case cjn_probe:
		c->join_count[CAPTIVE_JC_PROBE_ANSWERED]++;
		c->window.answered++;
		break;
	case cjn_held:
		c->join_count[CAPTIVE_JC_HELD]++;
		c->window.held++;
		break;
	case cjn_served:
		c->window.served++;
		break;
	default: break;
	}
	lock_basic_unlock(&c->lock);
}

int
captive_join_unknown(struct captive* c)
{
	int r;
	lock_basic_lock(&c->lock);
	r = c->join_unknown;
	lock_basic_unlock(&c->lock);
	return r;
}

unsigned int
captive_net_gen(struct captive* c)
{
	return CAPTIVE_HINT_LOAD(&c->net_gen);
}

int
captive_join_forget(struct captive* c, time_t now, const char* ifname)
{
	int match, r;
	lock_basic_lock(&c->lock);
	match = !ifname || strcmp(c->ifname, ifname) == 0;
	if(match)
		c->join_unknown = 0;
	/* only cafe mode that a login verdict of a window entered: one set
	 * by hand (or by a guard) is not ours to end */
	r = match && c->join_cafe && c->mode == captive_mode_cafe &&
		captive_on_locked(c, now);
	lock_basic_unlock(&c->lock);
	return r;
}

/** the words of an ended window */
static const char*
captive_end_word(const struct captive_window_end* e)
{
	if(e->login)
		return e->did == cld_entered ? "login page, cafe mode" :
			e->did == cld_could_not ? "login page, cafe mode was "
			"not entered" : "login page, would enter cafe mode";
	switch(e->why) {
	case cje_open: return "open";
	case cje_timeout: return "timeout, unknown";
	case cje_link_lost: return "link lost";
	case cje_tunnel: return "tunnel default";
	case cje_off: return "off";
	case cje_replaced: return "replaced by a new network";
	default: break;
	}
	return "open";
}

void
captive_join_status(struct captive* c, time_t now, char* buf, size_t len)
{
	struct captive_window* w;
	size_t n = 0;
	buf[0] = 0;
	lock_basic_lock(&c->lock);
	w = &c->window;
	if(w->open) {
		long long left = w->end_ms - captive_join_now_ms();
		if(left < 0)
			left = 0;
		n += (size_t)snprintf(buf+n, len-n, "detect: join, %s\n"
			"interface %s, join %lld.%lld s left%s, servers %s, "
			"%u held, %u probe names, %u cached",
			w->doh_answered ? "doh" : "waiting",
			w->ifname[0]?w->ifname:"unknown", left/1000,
			(left%1000)/100, w->shadow?" (log-only, nothing is "
			"held)":"", w->servers[0]?w->servers:"none",
			(unsigned)w->held, (unsigned)w->answered,
			(unsigned)w->served);
	} else if(c->join_unknown && captive_on_locked(c, now) == 0)
		n += (size_t)snprintf(buf+n, len-n, "detect: on, unknown");
	else	n += (size_t)snprintf(buf+n, len-n, "detect: off");
	if(!w->open && c->last_end.valid && n < len)
		n += (size_t)snprintf(buf+n, len-n, "\njoin: last window%s "
			"ended: %s after "
			"%lld ms, %u held, %u probe names, %u cached",
			c->last_end.shadow && c->last_end.did == cld_would?
			" (log-only)":"",
			captive_end_word(&c->last_end), c->last_end.ms,
			(unsigned)c->last_end.held,
			(unsigned)c->last_end.answered,
			(unsigned)c->last_end.served);
	if(c->page && n < len)
		snprintf(buf+n, len-n, "\npage: %s", c->page);
	lock_basic_unlock(&c->lock);
}

void
captive_join_page(struct captive* c, const char* word)
{
	lock_basic_lock(&c->lock);
	c->page = word;
	lock_basic_unlock(&c->lock);
}

int
captive_join_consistent(struct captive* c)
{
	int r;
	lock_basic_lock(&c->lock);
	r = 1;
	if(c->mode == captive_mode_normal && c->on)
		r = 0;
	if(c->mode != captive_mode_normal && !c->on)
		r = 0;
	if(c->window.open && !c->window.shadow &&
		c->mode != captive_mode_join)
		r = 0;
	if(CAPTIVE_HINT_LOAD(&c->window_hint) != c->window.open)
		r = 0;
	lock_basic_unlock(&c->lock);
	return r;
}
