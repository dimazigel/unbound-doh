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
#include "services/modstack.h"
#include "iterator/iter_delegpt.h"
#include "iterator/iter_utils.h"
#include "util/module.h"
#include "util/net_help.h"
#include "util/regional.h"
#include "util/log.h"
#include "util/data/packed_rrset.h"
#include "sldns/sbuffer.h"
#include "sldns/rrdef.h"
#ifdef HAVE_NET_IF_H
#include <net/if.h>
#endif
#ifdef HAVE_NETIOAPI_H
#include <netioapi.h>
#endif

struct captive*
captive_create(void)
{
	struct captive* c = (struct captive*)calloc(1, sizeof(*c));
	if(!c)
		return NULL;
	lock_basic_init(&c->lock);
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
	if(*tok < '0' || *tok > '9') {
		snprintf(err, errlen, "error: expected captive SECS ADDR "
			"[ADDR ...], captive off, or captive");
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

/** the state is in effect. Lock held */
static int
captive_on_locked(struct captive* c, time_t now)
{
	return c->on && now < c->until;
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

enum captive_change
captive_set(struct captive* c, struct captive_args* a, time_t now)
{
	enum captive_change r;
	int i;
	lock_basic_lock(&c->lock);
	if(!captive_on_locked(c, now)) {
		/* also after a lease that ran out: a new session */
		r = captive_entered;
		c->gen++;
		c->on = 1;
		c->asked = 0;
		c->held = 0;
	} else if(captive_same_addrs(c, a)) {
		r = captive_renewed;
	} else {
		/* a lookup sent to the old addresses starts over at its next
		 * send, and asks the new ones */
		r = captive_replaced;
		c->gen++;
	}
	c->num = a->num;
	for(i=0; i<a->num; i++) {
		memmove(&c->addr[i], &a->addr[i], a->addrlen[i]);
		c->addrlen[i] = a->addrlen[i];
	}
	c->until = now + a->secs;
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
		snprintf(buf+n, len-n, ", %d s left, %u asked, %u held",
			(int)(c->until - now), (unsigned)c->asked,
			(unsigned)c->held);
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
