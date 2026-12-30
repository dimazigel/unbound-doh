/*
 * testcode/unitcaptive.c - unit test for the cafe mode state.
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
 * Calls the cafe mode tests (services/captive.c): the parser of the
 * captive command, enter, renew, replace, leave, the lease, the status
 * line and the modules it refuses.
 */
#include "config.h"
#include "testcode/unitmain.h"
#include "services/captive.h"
#include "services/captive_trigger.h"
#include "services/captive_detect.h"
#include "services/cache/rrset.h"
#include "services/modstack.h"
#include "util/module.h"
#include "iterator/iter_delegpt.h"
#include "util/log.h"
#include "util/net_help.h"
#include "util/config_file.h"
#include "util/regional.h"
#include "sldns/str2wire.h"
#include "sldns/sbuffer.h"
#include "util/alloc.h"
#include "util/netevent.h"
#include "util/data/packed_rrset.h"
#include <time.h>
#ifdef HAVE_NET_IF_H
#include <net/if.h>
#endif
#ifdef USE_CAPTIVE_ROUTE
#include <net/if_dl.h>
#include <net/route.h>
#endif
#ifdef HAVE_NETIOAPI_H
#include <netioapi.h>
#endif

/** the index of the n-th interface of the host (n from 1), 0 if there is
 * none. Without if_nametoindex the parser does not check the index, and
 * any number goes */
static unsigned int
ll_index(int n)
{
#ifdef HAVE_IF_NAMETOINDEX
	char name[IF_NAMESIZE+1];
	unsigned int i;
	for(i=1; i<10000; i++) {
		if(if_indextoname(i, name) && --n == 0)
			return i;
	}
	return 0;
#else
	return (unsigned int)n;
#endif
}

/** parse a copy of the arguments */
static enum captive_cmd
parse(const char* str, struct captive_args* a)
{
	char buf[512], err[256];
	enum captive_cmd r;
	(void)strlcpy(buf, str, sizeof(buf));
	r = captive_parse(buf, a, err, sizeof(err));
	if(r == captive_cmd_error)
		unit_assert(strncmp(err, "error", 5) == 0);
	else	unit_assert(err[0] == 0);
	return r;
}

/** the parser of the command */
static void
parse_test(void)
{
	struct captive_args a;
	char s[64], err[256];
#ifdef HAVE_IF_NAMETOINDEX
	char name[IF_NAMESIZE+1];
#endif
	unsigned int i1 = ll_index(1);
	unit_show_feature("captive command arguments");
	unit_assert(parse("", &a) == captive_cmd_show);
	unit_assert(parse("  ", &a) == captive_cmd_show);
	unit_assert(parse("off", &a) == captive_cmd_off);
	unit_assert(parse(" off ", &a) == captive_cmd_off);
	unit_assert(parse("off 192.0.2.1", &a) == captive_cmd_error);
	unit_assert(parse("on", &a) == captive_cmd_error);
	/* SECS from 1 to 600 */
	unit_assert(parse("60 192.0.2.1", &a) == captive_cmd_set);
	unit_assert(a.secs == 60 && a.num == 1);
	unit_assert(parse("1 192.0.2.1", &a) == captive_cmd_set &&
		a.secs == 1);
	unit_assert(parse("600 192.0.2.1", &a) == captive_cmd_set &&
		a.secs == 600);
	unit_assert(parse("0 192.0.2.1", &a) == captive_cmd_error);
	unit_assert(parse("601 192.0.2.1", &a) == captive_cmd_error);
	unit_assert(parse("-5 192.0.2.1", &a) == captive_cmd_error);
	unit_assert(parse("60s 192.0.2.1", &a) == captive_cmd_error);
	unit_assert(parse("99999999999999999999 192.0.2.1", &a) ==
		captive_cmd_error);
	unit_assert(parse("60", &a) == captive_cmd_error);
	/* addresses only, at most four */
	unit_assert(parse("60 192.0.2.1 198.51.100.1 2001:db8::1 "
		"192.0.2.2", &a) == captive_cmd_set && a.num == 4);
	unit_assert(parse("60 192.0.2.1 198.51.100.1 2001:db8::1 "
		"192.0.2.2 192.0.2.3", &a) == captive_cmd_error);
	/* an address given twice is kept once, and does not count
	 * against the four: the list of a network may repeat one */
	unit_assert(parse("60 192.0.2.1 192.0.2.1", &a) == captive_cmd_set &&
		a.num == 1);
	unit_assert(parse("60 192.0.2.1 192.0.2.1@53", &a) ==
		captive_cmd_set && a.num == 1);
	unit_assert(parse("60 192.0.2.1 192.0.2.1@5353", &a) ==
		captive_cmd_set && a.num == 2);
	unit_assert(parse("60 192.0.2.1 198.51.100.1 2001:db8::1 "
		"192.0.2.1 192.0.2.2", &a) == captive_cmd_set && a.num == 4);
	unit_assert(parse("60 192.0.2.1 198.51.100.1 2001:db8::1 "
		"192.0.2.2 192.0.2.2 192.0.2.3", &a) == captive_cmd_error);
	if(i1) {
		snprintf(s, sizeof(s), "60 fe80::1%%%u FE80::1%%%u", i1, i1);
		unit_assert(parse(s, &a) == captive_cmd_set && a.num == 1);
	}
	unit_assert(parse("60 resolver.example.com", &a) ==
		captive_cmd_error);
	unit_assert(parse("60 192.0.2.1#dns.example.com", &a) ==
		captive_cmd_error);
	unit_assert(parse("60 192.0.2.1@5353", &a) == captive_cmd_set);
	unit_assert(ntohs(((struct sockaddr_in*)&a.addr[0])->sin_port) ==
		5353);
	unit_assert(parse("60 192.0.2.1@65535", &a) == captive_cmd_set);
	unit_assert(ntohs(((struct sockaddr_in*)&a.addr[0])->sin_port) ==
		65535);
	unit_assert(parse("60 192.0.2.1@1", &a) == captive_cmd_set);
	/* a port out of range or not a number is refused, not cut */
	unit_assert(parse("60 192.0.2.1@0", &a) == captive_cmd_error);
	unit_assert(parse("60 192.0.2.1@65536", &a) == captive_cmd_error);
	unit_assert(parse("60 192.0.2.1@70000", &a) == captive_cmd_error);
	unit_assert(parse("60 192.0.2.1@000053", &a) == captive_cmd_error);
	unit_assert(parse("60 192.0.2.1@", &a) == captive_cmd_error);
	unit_assert(parse("60 192.0.2.1@x", &a) == captive_cmd_error);
	unit_assert(parse("60 192.0.2.1@53x", &a) == captive_cmd_error);
	unit_assert(parse("60 192.0.2.1@-53", &a) == captive_cmd_error);
	unit_assert(parse("60 2001:db8::1@5353", &a) == captive_cmd_set);
	unit_assert(ntohs(((struct sockaddr_in6*)&a.addr[0])->sin6_port) ==
		5353);
	if(i1) {
		snprintf(s, sizeof(s), "60 fe80::1%%%u@5353", i1);
		unit_assert(parse(s, &a) == captive_cmd_set);
		unit_assert(ntohs(((struct sockaddr_in6*)&a.addr[0])->
			sin6_port) == 5353);
		unit_assert(((struct sockaddr_in6*)&a.addr[0])->sin6_scope_id
			== i1);
		snprintf(s, sizeof(s), "60 fe80::1%%%u@0", i1);
		unit_assert(parse(s, &a) == captive_cmd_error);
#ifdef HAVE_IF_NAMETOINDEX
		/* the interface by its name */
		if(if_indextoname(i1, name)) {
			snprintf(s, sizeof(s), "60 fe80::1%%%s", name);
			unit_assert(parse(s, &a) == captive_cmd_set);
			unit_assert(((struct sockaddr_in6*)&a.addr[0])->
				sin6_scope_id == i1);
		}
		/* the number, with text after it or a leading zero, is
		 * neither the name nor the number of the interface */
		snprintf(s, sizeof(s), "60 fe80::1%%%uabc", i1);
		unit_assert(parse(s, &a) == captive_cmd_error);
		snprintf(s, sizeof(s), "60 fe80::1%%0%u", i1);
		unit_assert(parse(s, &a) == captive_cmd_error);
#endif
	}
	unit_assert(parse("60 192.0.2.1", &a) == captive_cmd_set);
	unit_assert(ntohs(((struct sockaddr_in*)&a.addr[0])->sin_port) ==
		UNBOUND_DNS_PORT);
	/* the unspecified address and multicast are never allowed */
	unit_assert(parse("60 0.0.0.0", &a) == captive_cmd_error);
	unit_assert(parse("60 ::", &a) == captive_cmd_error);
	unit_assert(parse("60 224.0.0.251", &a) == captive_cmd_error);
	unit_assert(parse("60 ff02::fb", &a) == captive_cmd_error);
	/* nor the broadcast address */
	unit_assert(parse("60 255.255.255.255", &a) == captive_cmd_error);
	/* nor any IPv4-mapped IPv6 address: the outgoing IPv6 sockets are
	 * IPv6-only, no reply from one comes back */
	unit_assert(parse("60 ::ffff:224.0.0.1", &a) == captive_cmd_error);
	unit_assert(parse("60 ::ffff:0.0.0.0", &a) == captive_cmd_error);
	unit_assert(parse("60 ::ffff:0.0.0.0@53", &a) == captive_cmd_error);
	unit_assert(parse("60 ::ffff:255.255.255.255", &a) ==
		captive_cmd_error);
	unit_assert(parse("60 ::ffff:192.0.2.1", &a) == captive_cmd_error);
	unit_assert(parse("60 ::ffff:127.0.0.1@5353", &a) ==
		captive_cmd_error);
	unit_assert(parse("60 192.0.2.1 ::ffff:198.51.100.1", &a) ==
		captive_cmd_error);
	(void)strlcpy(s, "60 ::ffff:192.0.2.1", sizeof(s));
	unit_assert(captive_parse(s, &a, err, sizeof(err)) ==
		captive_cmd_error);
	unit_assert(strstr(err, "use the IPv4 address") != NULL);
	/* a NAT64 address is an IPv6 address like any other */
	unit_assert(parse("60 64:ff9b::192.0.2.1", &a) == captive_cmd_set);
	unit_assert(parse("60 239.255.255.255", &a) == captive_cmd_error);
	unit_assert(parse("60 223.255.255.255", &a) == captive_cmd_set);
	/* an %interface is only for a link-local address: on another
	 * address it is refused, whether the host has it or not */
	snprintf(s, sizeof(s), "60 2001:db8::1%%%u", i1);
	unit_assert(parse(s, &a) == captive_cmd_error);
	unit_assert(parse("60 2001:db8::1%nosuchif9", &a) ==
		captive_cmd_error);
	unit_assert(parse("60 fec0::1%nosuchif9@5353", &a) ==
		captive_cmd_error);
	(void)strlcpy(s, "60 2001:db8::1%nosuchif9", sizeof(s));
	unit_assert(captive_parse(s, &a, err, sizeof(err)) ==
		captive_cmd_error);
	unit_assert(strstr(err, "only for a link-local address") != NULL);
	(void)strlcpy(s, "60 255.255.255.255", sizeof(s));
	unit_assert(captive_parse(s, &a, err, sizeof(err)) ==
		captive_cmd_error);
	unit_assert(strstr(err, "address not allowed") != NULL);
	unit_assert(parse("60 2001:db8::1", &a) == captive_cmd_set);
	unit_assert(((struct sockaddr_in6*)&a.addr[0])->sin6_scope_id == 0);
	/* a link-local address needs a known interface: an unknown name
	 * would be scope 0, and such an address cannot be sent to */
	unit_assert(parse("60 fe80::1", &a) == captive_cmd_error);
	unit_assert(parse("60 fe80::1%nosuchif9", &a) == captive_cmd_error);
	unit_assert(parse("60 fe80::1%0", &a) == captive_cmd_error);
#ifdef HAVE_IF_NAMETOINDEX
	/* an interface number the host does not have */
	if(!if_indextoname(99999, name)) {
		unit_assert(parse("60 fe80::1%99999", &a) == captive_cmd_error);
		unit_assert(parse("60 fe80::1%99999@5353", &a) ==
			captive_cmd_error);
	}
	unit_assert(parse("60 fe80::1%-1", &a) == captive_cmd_error);
#endif
	unit_assert(parse("60 febf::1", &a) == captive_cmd_error);
	unit_assert(parse("60 fec0::1", &a) == captive_cmd_set);
	/* loopback is left to the do-not-query list of the iterator
	 * (worker_captive_set) */
	unit_assert(parse("60 127.0.0.1@38953", &a) == captive_cmd_set);
	unit_assert(parse("60 ::1", &a) == captive_cmd_set);
	/* private addresses are allowed: a cafe's resolver has one */
	unit_assert(parse("60 10.0.0.1", &a) == captive_cmd_set);
	/* show with no error buffer; the argument text is not changed */
	(void)strlcpy(s, "  ", sizeof(s));
	unit_assert(captive_parse(s, &a, NULL, 0) == captive_cmd_show);
	unit_assert(strcmp(s, "  ") == 0);
}

/** set from a string */
static enum captive_change
set(struct captive* c, const char* str, time_t now)
{
	struct captive_args a;
	unit_assert(parse(str, &a) == captive_cmd_set);
	return captive_set(c, &a, now);
}

/** set from a string with %u for the interface index */
static enum captive_change
set_ll(struct captive* c, const char* fmt, unsigned int idx, time_t now)
{
	char buf[128];
	snprintf(buf, sizeof(buf), fmt, idx);
	return set(c, buf, now);
}

/** enter, renew, replace, leave, and the lease */
static void
state_test(void)
{
	struct captive* c = captive_create();
	time_t now = 100000;
	unsigned int g0, g1, g2, g;
	unsigned int i1 = ll_index(1), i2 = ll_index(2);
	char buf[512], want[128];
	unit_show_feature("captive enter, renew, replace, leave");
	unit_assert(c);
	unit_assert(!captive_active(c, now, &g0));
	captive_status(c, now, buf, sizeof(buf));
	unit_assert(strcmp(buf, "captive: off") == 0);
	/* leaving while off does nothing */
	unit_assert(captive_leave(c, now) == 0);

	/* enter */
	unit_assert(set(c, "60 192.0.2.1", now) == captive_entered);
	unit_assert(captive_active(c, now, &g1) && g1 != g0);
	captive_status(c, now+13, buf, sizeof(buf));
	unit_assert(strcmp(buf, "captive: on 192.0.2.1, 47 s left, "
		"0 asked, 0 held") == 0);
	captive_count(c, 0);
	captive_count(c, 0);
	captive_count(c, 1);
	captive_status(c, now+13, buf, sizeof(buf));
	unit_assert(strcmp(buf, "captive: on 192.0.2.1, 47 s left, "
		"2 asked, 1 held") == 0);

	/* the lease ends at exactly until */
	unit_assert(captive_active(c, now+59, NULL));
	unit_assert(!captive_active(c, now+60, NULL));
	captive_status(c, now+60, buf, sizeof(buf));
	unit_assert(strcmp(buf, "captive: off") == 0);

	/* renew before the end: same generation, counters kept */
	unit_assert(set(c, "60 192.0.2.1", now+50) == captive_renewed);
	unit_assert(captive_active(c, now+109, &g) && g == g1);
	unit_assert(!captive_active(c, now+110, NULL));
	captive_status(c, now+100, buf, sizeof(buf));
	unit_assert(strcmp(buf, "captive: on 192.0.2.1, 10 s left, "
		"2 asked, 1 held") == 0);
	/* a shorter lease is taken as given */
	unit_assert(set(c, "5 192.0.2.1", now+100) == captive_renewed);
	unit_assert(!captive_active(c, now+105, NULL));

	/* after the lease ran out, the same command enters again: a new
	 * generation, counters from zero */
	unit_assert(set(c, "60 192.0.2.1", now+200) == captive_entered);
	unit_assert(captive_active(c, now+200, &g2) && g2 != g1);
	captive_status(c, now+200, buf, sizeof(buf));
	unit_assert(strcmp(buf, "captive: on 192.0.2.1, 60 s left, "
		"0 asked, 0 held") == 0);

	/* other addresses replace the old: a new generation */
	unit_assert(set(c, "60 192.0.2.1 198.51.100.1@5353", now+210) ==
		captive_replaced);
	unit_assert(captive_active(c, now+210, &g) && g != g2);
	g2 = g;
	captive_status(c, now+210, buf, sizeof(buf));
	unit_assert(strcmp(buf, "captive: on 192.0.2.1 198.51.100.1@5353, "
		"60 s left, 0 asked, 0 held") == 0);
	/* the same set in another order renews: the same generation, the
	 * new order is shown */
	unit_assert(set(c, "60 198.51.100.1@5353 192.0.2.1", now+211) ==
		captive_renewed);
	unit_assert(captive_active(c, now+211, &g) && g == g2);
	captive_status(c, now+211, buf, sizeof(buf));
	unit_assert(strcmp(buf, "captive: on 198.51.100.1@5353 192.0.2.1, "
		"60 s left, 0 asked, 0 held") == 0);
	/* an address given twice is one address: not the set of two */
	unit_assert(set(c, "60 192.0.2.1 192.0.2.1", now+212) ==
		captive_replaced);
	unit_assert(captive_active(c, now+212, &g) && g != g2);
	/* it is kept once: the same address without the repeat renews */
	g2 = g;
	unit_assert(set(c, "60 192.0.2.1", now+212) == captive_renewed);
	unit_assert(captive_active(c, now+212, &g) && g == g2);
	captive_status(c, now+212, buf, sizeof(buf));
	unit_assert(strcmp(buf, "captive: on 192.0.2.1, 60 s left, "
		"0 asked, 0 held") == 0);
	unit_assert(set(c, "60 192.0.2.1 198.51.100.1@5353", now+212) ==
		captive_replaced);
	unit_assert(set(c, "60 198.51.100.1@5353 192.0.2.1", now+212) ==
		captive_renewed);
	/* the same link-local address on another interface replaces it; the
	 * scope is printed as a number, in a form the command takes */
	if(i1 && i2) {
		unit_assert(set_ll(c, "60 fe80::1%%%u@5353", i1, now+213) ==
			captive_replaced);
		unit_assert(captive_active(c, now+213, &g2));
		captive_status(c, now+213, buf, sizeof(buf));
		snprintf(want, sizeof(want), "captive: on fe80::1%%%u@5353, "
			"60 s left, 0 asked, 0 held", i1);
		unit_assert(strcmp(buf, want) == 0);
		unit_assert(set_ll(c, "60 fe80::1%%%u@5353", i2, now+214) ==
			captive_replaced);
		unit_assert(captive_active(c, now+214, &g) && g != g2);
		g2 = g;
		unit_assert(set_ll(c, "60 fe80::1%%%u@5353", i2, now+215) ==
			captive_renewed);
		unit_assert(captive_active(c, now+215, &g) && g == g2);
		captive_status(c, now+215, buf, sizeof(buf));
		snprintf(want, sizeof(want), "captive: on fe80::1%%%u@5353, "
			"60 s left, 0 asked, 0 held", i2);
		unit_assert(strcmp(buf, want) == 0);
	}

	/* leave */
	unit_assert(captive_leave(c, now+220) == 1);
	unit_assert(!captive_active(c, now+220, NULL));
	unit_assert(captive_leave(c, now+220) == 0);
	/* a lease that ran out is not in effect: leaving does nothing */
	unit_assert(set(c, "10 192.0.2.1", now+300) == captive_entered);
	unit_assert(captive_leave(c, now+310) == 0);
	captive_delete(c);
	captive_delete(NULL);
}

/** the delegation point of the captive resolver */
static void
delegpt_test(void)
{
	struct captive* c = captive_create();
	struct regional* region = regional_create();
	struct delegpt* dp;
	struct delegpt_addr* a;
	unsigned int gen = 0, g;
	time_t now = 5000;
	int n = 0;
	unit_show_feature("captive delegation point");
	unit_assert(c && region);
	unit_assert(captive_delegpt(c, now, region, &gen) == NULL);
	unit_assert(set(c, "30 192.0.2.53 2001:db8::53", now) ==
		captive_entered);
	unit_assert(captive_active(c, now, &g));
	dp = captive_delegpt(c, now, region, &gen);
	unit_assert(dp && gen == g);
	unit_assert(dp->namelen == 1 && dp->name[0] == 0);
	unit_assert(!dp->ssl_upstream && !dp->tcp_upstream &&
		!dp->https_upstream && dp->nslist == NULL);
	for(a = dp->target_list; a; a = a->next_target)
		n++;
	unit_assert(n == 2 && dp->usable_list != NULL);
	unit_assert(captive_delegpt(c, now+30, region, &gen) == NULL);
	regional_destroy(region);
	captive_delete(c);
}

/** whether cafe mode refuses a module stack of the given names; the
 * name it refuses is copied to name */
static int
modules_unsupported(const char* list, char* name, size_t len)
{
	struct module_func_block blocks[8];
	struct module_func_block* ptrs[8];
	struct module_stack mods;
	char buf[256], *p, *tok;
	const char* r;
	memset(blocks, 0, sizeof(blocks));
	mods.num = 0;
	mods.mod = ptrs;
	(void)strlcpy(buf, list, sizeof(buf));
	for(p = buf; mods.num < 8 && (tok = strtok(p, " ")) != NULL;
		p = NULL) {
		blocks[mods.num].name = tok;
		ptrs[mods.num] = &blocks[mods.num];
		mods.num++;
	}
	r = captive_unsupported_module(&mods);
	if(r)
		(void)strlcpy(name, r, len);
	return r != NULL;
}

/** the modules cafe mode refuses */
static void
modules_test(void)
{
	char n[32];
	unit_show_feature("captive modules");
	unit_assert(!modules_unsupported("iterator", n, sizeof(n)));
	unit_assert(!modules_unsupported("validator iterator", n, sizeof(n)));
	unit_assert(!modules_unsupported("respip validator iterator", n,
		sizeof(n)));
	unit_assert(modules_unsupported("dns64 validator iterator", n,
		sizeof(n)) && strcmp(n, "dns64") == 0);
	unit_assert(modules_unsupported("subnetcache validator iterator", n,
		sizeof(n)) && strcmp(n, "subnetcache") == 0);
	unit_assert(modules_unsupported("validator cachedb iterator", n,
		sizeof(n)) && strcmp(n, "cachedb") == 0);
	unit_assert(modules_unsupported("cachedb iterator", n,
		sizeof(n)) && strcmp(n, "cachedb") == 0);
	unit_assert(modules_unsupported("ipsecmod validator iterator", n,
		sizeof(n)) && strcmp(n, "ipsecmod") == 0);
	unit_assert(modules_unsupported("ipset validator iterator", n,
		sizeof(n)) && strcmp(n, "ipset") == 0);
}

/** the address as a socket address */
static void
sa(const char* str, struct sockaddr_storage* addr, socklen_t* len)
{
	unit_assert(ipstrtoaddr(str, UNBOUND_DNS_PORT, addr, len));
}

/** the interface option of the command, and the decision to bind a socket */
static void
scope_test(void)
{
	struct captive_args a;
	struct captive* c = captive_create();
	struct sockaddr_storage addr;
	socklen_t len;
	time_t now = 100000;
	unsigned int i1 = ll_index(1);
	char buf[512], cmd[128], name[CAPTIVE_IFNAME_MAX];
	unit_show_feature("captive interface scope");
	unit_assert(c);
	/* the option: default yes, yes or no, nothing else; the state is
	 * yes until the config says otherwise */
	{
		struct config_file* cfg = config_create();
		char* val;
		unit_assert(cfg);
		unit_assert(cfg->captive_scope == 1);
		unit_assert(config_set_option(cfg, "captive-scope:", "no"));
		unit_assert(cfg->captive_scope == 0);
		unit_assert(config_get_option_collate(cfg, "captive-scope",
			&val) == 0);
		unit_assert(val && strncmp(val, "no", 2) == 0);
		free(val);
		unit_assert(config_set_option(cfg, "captive-scope:", "yes"));
		unit_assert(cfg->captive_scope == 1);
		unit_assert(!config_set_option(cfg, "captive-scope:", "maybe"));
		config_delete(cfg);
	}
	/* the decision, pure: loopback never, no interface never, captive
	 * scope no never, any other address through the interface */
	sa("192.0.2.53", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 7);
	unit_assert(captive_scope_decide(0, 1, &addr, len) == 0);
	unit_assert(captive_scope_decide(7, 0, &addr, len) == 0);
	sa("2001:db8::53", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 7);
	sa("fe80::1", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 7);
	sa("127.0.0.1", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 0);
	sa("127.53.53.53", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 0);
	sa("128.0.0.1", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 7);
	sa("::1", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 0);
	sa("::ffff:127.0.0.1", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 0);
	sa("::ffff:192.0.2.1", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 7);
	sa("::2", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 7);
	sa("::", &addr, &len);
	unit_assert(captive_scope_decide(7, 1, &addr, len) == 7);
	/* the command: no interface by default, as before */
	unit_assert(parse("60 192.0.2.53", &a) == captive_cmd_set);
	unit_assert(a.ifindex == 0 && a.ifname[0] == 0);
#ifdef HAVE_IF_NAMETOINDEX
	if(captive_scope_supported() && i1 != 0 &&
		captive_scope_probe(i1) == 0 &&
		if_indextoname(i1, name) != NULL) {
		/* if=NAME anywhere after SECS, once; the number is looked up */
		snprintf(cmd, sizeof(cmd), "60 if=%s 192.0.2.53 198.51.100.53",
			name);
		unit_assert(parse(cmd, &a) == captive_cmd_set);
		unit_assert(a.ifindex == i1 && strcmp(a.ifname, name) == 0);
		unit_assert(a.num == 2);
		snprintf(cmd, sizeof(cmd), "60 192.0.2.53 if=%s 198.51.100.53",
			name);
		unit_assert(parse(cmd, &a) == captive_cmd_set);
		unit_assert(a.ifindex == i1 && a.num == 2);
		snprintf(cmd, sizeof(cmd), "60 192.0.2.53 if=%s", name);
		unit_assert(parse(cmd, &a) == captive_cmd_set);
		unit_assert(a.ifindex == i1);
		/* twice is an error, also the same one */
		snprintf(cmd, sizeof(cmd), "60 if=%s if=%s 192.0.2.53", name,
			name);
		unit_assert(parse(cmd, &a) == captive_cmd_error);
		/* the interface alone is not an address */
		snprintf(cmd, sizeof(cmd), "60 if=%s", name);
		unit_assert(parse(cmd, &a) == captive_cmd_error);
		/* the state keeps it, shows it, and a change of it replaces */
		snprintf(cmd, sizeof(cmd), "60 if=%s 192.0.2.53", name);
		unit_assert(set(c, cmd, now) == captive_entered);
		sa("192.0.2.53", &addr, &len);
		unit_assert(captive_scope_for(c, now, &addr, len) == i1);
		sa("127.0.0.1", &addr, &len);
		unit_assert(captive_scope_for(c, now, &addr, len) == 0);
		captive_status(c, now, buf, sizeof(buf));
		snprintf(cmd, sizeof(cmd), "captive: on 192.0.2.53, 60 s left, "
			"0 asked, 0 held, interface %s", name);
		unit_assert(strcmp(buf, cmd) == 0);
		snprintf(cmd, sizeof(cmd), "30 if=%s 192.0.2.53", name);
		unit_assert(set(c, cmd, now) == captive_renewed);
		/* the same addresses without the interface: replaced, and
		 * nothing is scoped any more */
		unit_assert(set(c, "30 192.0.2.53", now) == captive_replaced);
		sa("192.0.2.53", &addr, &len);
		unit_assert(captive_scope_for(c, now, &addr, len) == 0);
		captive_status(c, now, buf, sizeof(buf));
		unit_assert(strcmp(buf, "captive: on 192.0.2.53, 30 s left, "
			"0 asked, 0 held") == 0);
		/* captive-scope: no: shown, not used */
		snprintf(cmd, sizeof(cmd), "30 if=%s 192.0.2.53", name);
		unit_assert(set(c, cmd, now) == captive_replaced);
		captive_set_scope(c, 0);
		unit_assert(captive_scope_for(c, now, &addr, len) == 0);
		captive_status(c, now, buf, sizeof(buf));
		snprintf(cmd, sizeof(cmd), "captive: on 192.0.2.53, 30 s left, "
			"0 asked, 0 held, interface %s (captive-scope: no, "
			"not used)", name);
		unit_assert(strcmp(buf, cmd) == 0);
		captive_set_scope(c, 1);
		unit_assert(captive_scope_for(c, now, &addr, len) == i1);
		/* after the lease: nothing is scoped */
		unit_assert(captive_scope_for(c, now+31, &addr, len) == 0);
		unit_assert(captive_leave(c, now) == 1);
		unit_assert(captive_scope_for(c, now, &addr, len) == 0);
	}
#else
	(void)i1; (void)buf; (void)name; (void)cmd;
#endif
	/* a stale interface number cannot be bound: the probe says so */
	unit_assert(!captive_scope_supported() ||
		captive_scope_probe(65000) == -1);
	/* an unknown interface is an error, the state is not entered */
	unit_assert(parse("60 if=nosuchif0 192.0.2.53", &a) ==
		captive_cmd_error);
	unit_assert(parse("60 if= 192.0.2.53", &a) == captive_cmd_error);
	unit_assert(parse("60 if=0123456789012345678901234567890123456789 "
		"192.0.2.53", &a) == captive_cmd_error);
	unit_assert(!captive_active(c, now, NULL));
	/* the counters */
	{
		size_t sends = 1, errors = 1;
		captive_get_scoped(c, &sends, &errors);
		unit_assert(sends == 0 && errors == 0);
		captive_count_scoped(c, 0);
		captive_count_scoped(c, 0);
		captive_count_scoped(c, 1);
		captive_get_scoped(c, &sends, &errors);
		unit_assert(sends == 2 && errors == 1);
	}
	captive_delete(c);
}

/** binding a socket to an interface: the unprivileged call itself */
static void
bind_test(void)
{
	struct sockaddr_storage addr;
	socklen_t len;
	unsigned int i1 = ll_index(1);
	int fd;
	unit_show_feature("captive bind a socket to an interface");
	if(!captive_scope_supported() || i1 == 0)
		return;
	sa("192.0.2.1", &addr, &len);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	unit_assert(fd != -1);
	/* the first interface (a loopback one) is there to bind to; an
	 * interface number that does not exist is refused */
	if(captive_bind_socket(fd, &addr, len, i1) != 0) {
		/* SO_BINDTODEVICE is for a privileged process on an old
		 * Linux; everything else must work unprivileged */
		unit_assert(errno == EPERM || errno == EACCES);
		sock_close(fd);
		return;
	}
	unit_assert(captive_bind_socket(fd, &addr, len, 65000) == -1);
	sock_close(fd);
}

/* ---- the join trigger (services/captive_trigger.c): logging only ---- */

/** the name filter: physical, virtual, tunnel */
static void
trigger_kind_test(void)
{
	unit_show_feature("captive join interface kinds");
	unit_assert(captive_if_kind("en0", 0, 0) == cif_physical);
	unit_assert(captive_if_kind("en12", 0, 0) == cif_physical);
	unit_assert(captive_if_kind("em0", 0, 0) == cif_physical);
	unit_assert(captive_if_kind("wlan0", 0, 0) == cif_physical);
	/* the names to skip: a prefix and digits */
	unit_assert(captive_if_kind("lo0", 0, 0) == cif_virtual);
	unit_assert(captive_if_kind("awdl0", 0, 0) == cif_virtual);
	unit_assert(captive_if_kind("llw0", 0, 0) == cif_virtual);
	unit_assert(captive_if_kind("bridge100", 0, 0) == cif_virtual);
	unit_assert(captive_if_kind("ap1", 0, 0) == cif_virtual);
	unit_assert(captive_if_kind("feth3966", 0, 0) == cif_virtual);
	unit_assert(captive_if_kind("zt0", 0, 0) == cif_virtual);
	unit_assert(captive_if_kind("utun4", 0, 0) == cif_tunnel);
	unit_assert(captive_if_kind("gif0", 0, 0) == cif_tunnel);
	unit_assert(captive_if_kind("stf0", 0, 0) == cif_tunnel);
	unit_assert(captive_if_kind("ipsec0", 0, 0) == cif_tunnel);
	unit_assert(captive_if_kind("ppp0", 0, 0) == cif_tunnel);
	unit_assert(captive_if_kind("wg0", 0, 0) == cif_tunnel);
	/* a name that only starts like one is not it */
	unit_assert(captive_if_kind("apple0", 0, 0) == cif_physical);
	unit_assert(captive_if_kind("lo", 0, 0) == cif_virtual);
	unit_assert(captive_if_kind("loop1x", 0, 0) == cif_physical);
	unit_assert(captive_if_kind("", 0, 0) == cif_virtual);
	unit_assert(captive_if_kind(NULL, 0, 0) == cif_virtual);
#if defined(IFF_LOOPBACK) && defined(IFF_POINTOPOINT)
	/* the flags, if known, decide what the name does not */
	unit_assert(captive_if_kind("xx0", IFF_LOOPBACK, 1) == cif_virtual);
	unit_assert(captive_if_kind("xx0", IFF_POINTOPOINT, 1) == cif_tunnel);
	unit_assert(captive_if_kind("xx0", IFF_LOOPBACK, 0) == cif_physical);
	unit_assert(captive_if_kind("en0", 0, 1) == cif_physical);
#endif
}

/** DHCP option 114 */
static void
trigger_opt114_test(void)
{
	char out[300];
	const char* uri = "https://portal.example.com/api";
	const char* urn = "urn:ietf:params:capport:unrestricted";
	const unsigned char bad[] = { 'h', 't', ' ', 'p' };
	const unsigned char ctl[] = { 'h', 0x01, 'p' };
	const unsigned char hi[] = { 'h', 0xc3, 0xa9 };
	unsigned char big[300];
	unit_show_feature("captive join option 114");
	unit_assert(captive_opt114_parse(NULL, 0, out, sizeof(out)) == cjo_none);
	unit_assert(out[0] == 0);
	unit_assert(captive_opt114_parse((const unsigned char*)uri,
		(int)strlen(uri), out, sizeof(out)) == cjo_uri);
	unit_assert(strcmp(out, uri) == 0);
	unit_assert(captive_opt114_parse((const unsigned char*)urn,
		(int)strlen(urn), out, sizeof(out)) == cjo_unrestricted);
	unit_assert(captive_opt114_parse((const unsigned char*)"URN:IETF:Params:"
		"CAPPORT:Unrestricted", 36, out, sizeof(out)) ==
		cjo_unrestricted);
	unit_assert(captive_opt114_parse(bad, sizeof(bad), out, sizeof(out))
		== cjo_invalid);
	unit_assert(captive_opt114_parse(ctl, sizeof(ctl), out, sizeof(out))
		== cjo_invalid);
	unit_assert(captive_opt114_parse(hi, sizeof(hi), out, sizeof(out))
		== cjo_invalid);
	memset(big, 'a', sizeof(big));
	unit_assert(captive_opt114_parse(big, 255, out, 100) == cjo_invalid);
	unit_assert(captive_opt114_parse(big, 255, out, sizeof(out)) == cjo_uri);
}

/** a lease for the tests */
static void
mk_lease(struct captive_lease* l, const char* ifn, const char* addr,
	const char* router, const char* sid, const char* s1, const char* s2)
{
	memset(l, 0, sizeof(*l));
	snprintf(l->ifname, sizeof(l->ifname), "%s", ifn);
	l->ifindex = 6;
	snprintf(l->addr, sizeof(l->addr), "%s", addr);
	snprintf(l->router, sizeof(l->router), "%s", router);
	snprintf(l->server_id, sizeof(l->server_id), "%s", sid);
	l->have_ipv4 = l->have_dns = l->have_dhcp = 1;
	if(s1) snprintf(l->servers[l->num_servers++], CAPTIVE_JOIN_ADDR_MAX,
		"%s", s1);
	if(s2) snprintf(l->servers[l->num_servers++], CAPTIVE_JOIN_ADDR_MAX,
		"%s", s2);
}

/** the same network, the decision and the log line */
static void
trigger_lease_test(void)
{
	struct captive_lease a, b;
	struct captive_join_info info;
	char buf[1024];
	unit_show_feature("captive join lease, decision and log line");
	mk_lease(&a, "en0", "192.0.2.10", "192.0.2.1", "192.0.2.1",
		"192.0.2.53", NULL);
	mk_lease(&b, "en0", "192.0.2.10", "192.0.2.1", "192.0.2.1",
		"198.51.100.53", NULL);
	/* the servers are not part of the identity: the four things are */
	unit_assert(captive_lease_same(&a, &b));
	snprintf(b.addr, sizeof(b.addr), "192.0.2.11");
	unit_assert(!captive_lease_same(&a, &b));
	mk_lease(&b, "en0", "192.0.2.10", "192.0.2.2", "192.0.2.1", NULL, NULL);
	unit_assert(!captive_lease_same(&a, &b));
	mk_lease(&b, "en0", "192.0.2.10", "192.0.2.1", "192.0.2.9", NULL, NULL);
	unit_assert(!captive_lease_same(&a, &b));
	mk_lease(&b, "en1", "192.0.2.10", "192.0.2.1", "192.0.2.1", NULL, NULL);
	unit_assert(!captive_lease_same(&a, &b));

	/* the sample line of the design, word for word */
	memset(&info, 0, sizeof(info));
	mk_lease(&info.lease, "en0", "192.0.2.10", "192.0.2.1", "192.0.2.1",
		"192.0.2.53", "198.51.100.53");
	info.source = cjs_route;
	info.tries = 2;
	info.read_ms = 45;
	unit_assert(captive_join_decide(&info) == cjv_open);
	captive_join_format(&info, cjv_open, 3, buf, sizeof(buf));
	unit_assert(strcmp(buf, "interface en0 index 6 address 192.0.2.10 "
		"router 192.0.2.1 serverid 192.0.2.1 servers "
		"192.0.2.53,198.51.100.53 option114 none source route read 2 "
		"tries 45 ms tunnel-default no; would open the join window "
		"and hold everything but the probe names for 3 s") == 0);
	/* the seconds are the option's, not a constant */
	captive_join_format(&info, cjv_open, 10, buf, sizeof(buf));
	unit_assert(strstr(buf, "hold everything but the probe names for "
		"10 s") != NULL);
	/* the default route: the lease's interface, a virtual one (a
	 * ZeroTier-like), none: the window opens. A tunnel, another
	 * physical interface: it does not */
	snprintf(info.default_if, sizeof(info.default_if), "en0");
	unit_assert(captive_join_decide(&info) == cjv_open);
	snprintf(info.default_if, sizeof(info.default_if), "feth3966");
	unit_assert(captive_join_decide(&info) == cjv_open);
	snprintf(info.default_if, sizeof(info.default_if), "utun4");
	unit_assert(captive_join_decide(&info) == cjv_tunnel);
	captive_join_format(&info, cjv_tunnel, 3, buf, sizeof(buf));
	unit_assert(strstr(buf, "default-interface utun4 tunnel-default yes; "
		"tunnel default: would not open the join window") != NULL);
	snprintf(info.default_if, sizeof(info.default_if), "en5");
	unit_assert(captive_join_decide(&info) == cjv_secondary);
	captive_join_format(&info, cjv_secondary, 3, buf, sizeof(buf));
	unit_assert(strstr(buf, "secondary interface: would not open the "
		"join window") != NULL);
	/* no servers */
	info.default_if[0] = 0;
	info.lease.num_servers = 0;
	unit_assert(captive_join_decide(&info) == cjv_open_no_servers);
	captive_join_format(&info, cjv_open_no_servers, 3, buf, sizeof(buf));
	unit_assert(strstr(buf, "servers none ") != NULL);
	unit_assert(strstr(buf, "no servers: would open the join window") !=
		NULL);
	/* unknown parts, an option 114, a partial read */
	memset(&info, 0, sizeof(info));
	snprintf(info.lease.ifname, sizeof(info.lease.ifname), "en0");
	memcpy(info.lease.opt114, "https://portal.example.com/api", 30);
	info.lease.opt114_len = 30;
	info.source = cjs_command;
	info.incomplete = 1;
	captive_join_format(&info, cjv_open_no_servers, 3, buf, sizeof(buf));
	unit_assert(strstr(buf, "address unknown router unknown serverid "
		"unknown servers none option114 https://portal.example.com/api "
		"source command read 0 tries 0 ms incomplete tunnel-default "
		"no;") != NULL);
	/* a buffer that is too small is cut, not overrun */
	captive_join_format(&info, cjv_open, 3, buf, 20);
	unit_assert(strlen(buf) < 20);
}

/** the poll interval, the debounce, the choice of trigger */
static void
trigger_misc_test(void)
{
	struct captive_debounce db;
	int degraded, i;
	unit_show_feature("captive join poll interval, debounce, trigger choice");
	unit_assert(captive_poll_interval(250, 100, 5100) == 250);
	unit_assert(captive_poll_interval(250, 5100, 5100) ==
		CAPTIVE_POLL_STEADY_MS);
	unit_assert(captive_poll_interval(250, 9000, 0) ==
		CAPTIVE_POLL_STEADY_MS);

	memset(&db, 0, sizeof(db));
	unit_assert(captive_debounce_event(&db, 6, 1000) == 1);
	/* a burst: absorbed, and it extends the burst */
	unit_assert(captive_debounce_event(&db, 6, 1100) == 0);
	unit_assert(captive_debounce_event(&db, 6, 1350) == 0);
	unit_assert(captive_debounce_event(&db, 6, 1640) == 0);
	/* another interface has its own burst */
	unit_assert(captive_debounce_event(&db, 7, 1650) == 1);
	/* quiet for long enough: a new edge */
	unit_assert(captive_debounce_event(&db, 6, 1640+CAPTIVE_DEBOUNCE_MS)
		== 1);
	/* a reset: the next one is new at once */
	unit_assert(captive_debounce_event(&db, 6, 2000) == 0);
	captive_debounce_reset(&db, 6);
	unit_assert(captive_debounce_event(&db, 6, 2001) == 1);
	/* more interfaces than slots: the oldest is forgotten, no crash */
	for(i=100; i<100+3*CAPTIVE_DEBOUNCE_SLOTS; i++)
		unit_assert(captive_debounce_event(&db, (unsigned)i, 3000+i)
			== 1);
	/* a clock that went back is a new burst */
	unit_assert(captive_debounce_event(&db, 100+3*CAPTIVE_DEBOUNCE_SLOTS-1,
		10) == 1);

	unit_assert(captive_trigger_resolve(CFG_CAPTIVE_TRIG_AUTO, 1, 1,
		&degraded) == CFG_CAPTIVE_TRIG_ROUTE && !degraded);
	unit_assert(captive_trigger_resolve(CFG_CAPTIVE_TRIG_AUTO, 0, 1,
		&degraded) == CFG_CAPTIVE_TRIG_POLL && !degraded);
	unit_assert(captive_trigger_resolve(CFG_CAPTIVE_TRIG_AUTO, 0, 0,
		&degraded) == CFG_CAPTIVE_TRIG_COMMAND && !degraded);
	unit_assert(captive_trigger_resolve(CFG_CAPTIVE_TRIG_ROUTE, 1, 0,
		&degraded) == CFG_CAPTIVE_TRIG_ROUTE && !degraded);
	unit_assert(captive_trigger_resolve(CFG_CAPTIVE_TRIG_ROUTE, 0, 0,
		&degraded) == CFG_CAPTIVE_TRIG_COMMAND && degraded);
	unit_assert(captive_trigger_resolve(CFG_CAPTIVE_TRIG_ROUTE, 0, 1,
		&degraded) == CFG_CAPTIVE_TRIG_POLL && degraded);
	unit_assert(captive_trigger_resolve(CFG_CAPTIVE_TRIG_POLL, 1, 0,
		&degraded) == CFG_CAPTIVE_TRIG_COMMAND && degraded);
	unit_assert(captive_trigger_resolve(CFG_CAPTIVE_TRIG_POLL, 0, 1,
		&degraded) == CFG_CAPTIVE_TRIG_POLL && !degraded);
	unit_assert(captive_trigger_resolve(CFG_CAPTIVE_TRIG_COMMAND, 1, 1,
		&degraded) == CFG_CAPTIVE_TRIG_COMMAND && !degraded);
}

/** the options: parse, print, range */
static void
trigger_config_test(void)
{
	int v = -1;
	struct config_file* cfg = config_create();
	char* out;
	unit_show_feature("captive join options");
	unit_assert(cfg);
	/* the defaults: the daemon is as before */
	unit_assert(cfg->captive_join == CFG_CAPTIVE_JOIN_NO);
	unit_assert(cfg->captive_join_trigger == CFG_CAPTIVE_TRIG_AUTO);
	unit_assert(cfg->captive_join_poll == 250);
	unit_assert(cfg_parse_captive_join("no", &v) == 1 && v == 0);
	unit_assert(cfg_parse_captive_join("log-only", &v) == 1 && v == 1);
	/* yes is not switched on in this version: told apart from a typo */
	unit_assert(cfg_parse_captive_join("yes", &v) == -1);
	unit_assert(cfg_parse_captive_join("maybe", &v) == 0);
	unit_assert(cfg_parse_captive_join_trigger("auto", &v) == 1 && v == 0);
	unit_assert(cfg_parse_captive_join_trigger("route", &v) == 1 && v == 1);
	unit_assert(cfg_parse_captive_join_trigger("poll", &v) == 1 && v == 2);
	unit_assert(cfg_parse_captive_join_trigger("command", &v) == 1 &&
		v == 3);
	unit_assert(cfg_parse_captive_join_trigger("netlink", &v) == 0);
	/* set_option and get_option agree */
	unit_assert(config_set_option(cfg, "captive-join:", "log-only"));
	unit_assert(cfg->captive_join == CFG_CAPTIVE_JOIN_LOGONLY);
	unit_assert(!config_set_option(cfg, "captive-join:", "yes"));
	unit_assert(cfg->captive_join == CFG_CAPTIVE_JOIN_LOGONLY);
	unit_assert(!config_set_option(cfg, "captive-join:", "log"));
	unit_assert(config_set_option(cfg, "captive-join-trigger:", "poll"));
	unit_assert(cfg->captive_join_trigger == CFG_CAPTIVE_TRIG_POLL);
	unit_assert(!config_set_option(cfg, "captive-join-trigger:", "x"));
	unit_assert(config_set_option(cfg, "captive-join-poll:", "100"));
	unit_assert(config_set_option(cfg, "captive-join-poll:", "5000"));
	unit_assert(cfg->captive_join_poll == 5000);
	unit_assert(!config_set_option(cfg, "captive-join-poll:", "99"));
	unit_assert(!config_set_option(cfg, "captive-join-poll:", "5001"));
	unit_assert(!config_set_option(cfg, "captive-join-poll:", "0"));
	unit_assert(!config_set_option(cfg, "captive-join-poll:", "fast"));
	unit_assert(cfg->captive_join_poll == 5000);
	out = NULL;
	{
		/* printed as a file reads them */
		char* ve[3];
		int i;
		const char* names[3] = { "captive-join", "captive-join-trigger",
			"captive-join-poll" };
		for(i=0; i<3; i++) {
			ve[i] = NULL;
			unit_assert(config_get_option_collate(cfg, names[i],
				&ve[i]) == 0);
			unit_assert(ve[i]);
		}
		unit_assert(strcmp(ve[0], "log-only") == 0);
		unit_assert(strcmp(ve[1], "poll") == 0);
		unit_assert(strcmp(ve[2], "5000") == 0);
		for(i=0; i<3; i++) free(ve[i]);
	}
	(void)out;
	config_delete(cfg);
}

#ifdef USE_CAPTIVE_ROUTE
/** the alignment of a socket address in a routing message, as the
 * decoder's: macOS 4 bytes, the BSDs a long */
static size_t
rtm_round(size_t l)
{
#ifdef __APPLE__
	size_t al = sizeof(uint32_t);
#else
	size_t al = sizeof(long);
#endif
	return l == 0 ? al : (l + al - 1) & ~(al - 1);
}

/** append a sockaddr_in to a message under construction */
static size_t
rtm_put_in(unsigned char* buf, size_t off, const char* ip)
{
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
#ifdef HAVE_STRUCT_SOCKADDR_IN_SIN_LEN
	sin.sin_len = sizeof(sin);
#endif
	unit_assert(inet_pton(AF_INET, ip, &sin.sin_addr) == 1);
	/* sin_len is always there on the systems that have a routing socket */
	buf[off] = (unsigned char)sizeof(sin);
	memcpy(buf+off+1, ((unsigned char*)&sin)+1, sizeof(sin)-1);
	memset(buf+off+sizeof(sin), 0, rtm_round(sizeof(sin))-sizeof(sin));
	return off + rtm_round(sizeof(sin));
}

/** append a sockaddr_in6 */
static size_t
rtm_put_in6(unsigned char* buf, size_t off, const char* ip)
{
	struct sockaddr_in6 sin6;
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	unit_assert(inet_pton(AF_INET6, ip, &sin6.sin6_addr) == 1);
	memcpy(buf+off, &sin6, sizeof(sin6));
	buf[off] = (unsigned char)sizeof(sin6);
	buf[off+1] = AF_INET6;
	return off + rtm_round(sizeof(sin6));
}

/** append a sockaddr_dl with the interface name */
static size_t
rtm_put_dl(unsigned char* buf, size_t off, unsigned int idx, const char* name)
{
	struct sockaddr_dl dl;
	size_t n = strlen(name), len;
	memset(&dl, 0, sizeof(dl));
	dl.sdl_family = AF_LINK;
	dl.sdl_index = (unsigned short)idx;
	dl.sdl_nlen = (unsigned char)n;
	memcpy(dl.sdl_data, name, n);
	len = offsetof(struct sockaddr_dl, sdl_data) + n;
	if(len < sizeof(dl))
		len = sizeof(dl);
	dl.sdl_len = (unsigned char)len;
	memcpy(buf+off, &dl, sizeof(dl));
	return off + rtm_round(len);
}

/** an RTM_NEWADDR or RTM_DELADDR message: netmask, the interface (with its
 * name if given) and the address; the message length is filled in */
static size_t
rtm_addr_msg(unsigned char* buf, int type, unsigned int idx, const char* ip,
	const char* ifname)
{
	struct ifa_msghdr h;
	size_t off = sizeof(h);
	int addrs = RTA_NETMASK | RTA_IFA;
	memset(buf, 0, 512);
	memset(&h, 0, sizeof(h));
	h.ifam_version = RTM_VERSION;
	h.ifam_type = (unsigned char)type;
	h.ifam_index = (unsigned short)idx;
	if(ifname)
		addrs |= RTA_IFP;
	h.ifam_addrs = addrs;
	off = sizeof(h);
	off = rtm_put_in(buf, off, "255.255.255.0");
	if(ifname)
		off = rtm_put_dl(buf, off, idx, ifname);
	if(strchr(ip, ':'))
		off = rtm_put_in6(buf, off, ip);
	else	off = rtm_put_in(buf, off, ip);
	h.ifam_msglen = (unsigned short)off;
	memcpy(buf, &h, sizeof(h));
	return off;
}

/** an RTM_IFINFO message */
static size_t
rtm_link_msg(unsigned char* buf, unsigned int idx, unsigned int flags)
{
	struct if_msghdr h;
	memset(buf, 0, 512);
	memset(&h, 0, sizeof(h));
	h.ifm_msglen = (unsigned short)sizeof(h);
	h.ifm_version = RTM_VERSION;
	h.ifm_type = RTM_IFINFO;
	h.ifm_index = (unsigned short)idx;
	h.ifm_flags = (int)flags;
	memcpy(buf, &h, sizeof(h));
	return sizeof(h);
}

/** decode routing messages from crafted buffers: good, truncated, garbage */
static void
trigger_rtm_test(void)
{
	unsigned char buf[512], g[512];
	struct captive_rtm_event ev;
	size_t n, i;
	unsigned int seed = 12345;
	unit_show_feature("captive join routing message decoder");
	n = rtm_addr_msg(buf, RTM_NEWADDR, 6, "192.0.2.10", NULL);
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_addr_new);
	unit_assert(ev.ifindex == 6 && ev.family == AF_INET &&
		strcmp(ev.addr, "192.0.2.10") == 0 && ev.ifname[0] == 0);
	/* with the interface name in the message */
	n = rtm_addr_msg(buf, RTM_NEWADDR, 6, "192.0.2.10", "en0");
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_addr_new);
	unit_assert(strcmp(ev.ifname, "en0") == 0);
	unit_assert(strcmp(ev.addr, "192.0.2.10") == 0);
	/* removed */
	n = rtm_addr_msg(buf, RTM_DELADDR, 6, "192.0.2.10", "en0");
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_addr_del);
	unit_assert(ev.family == AF_INET);
	/* an IPv6 address: decoded, the trigger leaves it */
	n = rtm_addr_msg(buf, RTM_NEWADDR, 6, "2001:db8::10", NULL);
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_addr_new);
	unit_assert(ev.family == AF_INET6 &&
		strcmp(ev.addr, "2001:db8::10") == 0);
	/* the link: flags */
	n = rtm_link_msg(buf, 6, IFF_UP|IFF_RUNNING);
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_link);
	unit_assert(ev.ifindex == 6 && ev.have_flags &&
		(ev.flags & IFF_UP) && (ev.flags & IFF_RUNNING));
	n = rtm_link_msg(buf, 6, IFF_UP);
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_link);
	unit_assert(!(ev.flags & IFF_RUNNING));
	/* a message type that does not matter */
	n = rtm_addr_msg(buf, RTM_NEWADDR, 6, "192.0.2.10", NULL);
	buf[3] = RTM_ADD;
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_ignore);
	unit_assert(ev.family == 0 && ev.addr[0] == 0);
	/* the wrong version, a length that is longer than the read, shorter
	 * than the header, zero */
	n = rtm_addr_msg(buf, RTM_NEWADDR, 6, "192.0.2.10", "en0");
	buf[2] = RTM_VERSION + 1;
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_bad);
	buf[2] = RTM_VERSION;
	unit_assert(captive_rtm_decode(buf, n-1, &ev) == rtm_bad);
	buf[0] = buf[1] = 0;
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_bad);
	buf[0] = 2; buf[1] = 0;
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_bad);
	/* every truncation of a good message (with the length field cut
	 * with it, and without) is bad or ignored, never a read past the
	 * end: the sanitizers watch */
	n = rtm_addr_msg(buf, RTM_NEWADDR, 6, "192.0.2.10", "en0");
	for(i=0; i<n; i++) {
		unsigned char* copy = (unsigned char*)malloc(i?i:1);
		unit_assert(copy);
		memcpy(copy, buf, i);
		unit_assert(captive_rtm_decode(copy, i, &ev) == rtm_bad);
		/* the length field claims what is there, the sockaddrs do not
		 * fit */
		if(i >= 4) {
			unsigned short l = (unsigned short)i;
			memcpy(copy, &l, sizeof(l));
			captive_rtm_decode(copy, i, &ev);
		}
		free(copy);
	}
	unit_assert(captive_rtm_decode(NULL, 0, &ev) == rtm_bad);
	/* a sockaddr that claims to be longer than the message */
	n = rtm_addr_msg(buf, RTM_NEWADDR, 6, "192.0.2.10", NULL);
	buf[sizeof(struct ifa_msghdr)] = 250;
	unit_assert(captive_rtm_decode(buf, n, &ev) == rtm_bad);
	/* garbage: random bytes, and good ones with a byte flipped; the
	 * answer does not matter, the run does */
	for(i=0; i<20000; i++) {
		size_t k, len;
		unsigned short l;
		for(k=0; k<sizeof(g); k++) {
			seed = seed*1103515245u + 12345u;
			g[k] = (unsigned char)(seed >> 16);
		}
		len = 1 + (g[0] % (sizeof(g)-1));
		if(i % 2) {
			/* a believable header */
			l = (unsigned short)len;
			memcpy(g, &l, sizeof(l));
			g[2] = RTM_VERSION;
			g[3] = (unsigned char)(i % 4 == 1 ? RTM_NEWADDR :
				RTM_IFINFO);
		}
		(void)captive_rtm_decode(g, len, &ev);
	}
	n = rtm_addr_msg(buf, RTM_NEWADDR, 6, "192.0.2.10", "en0");
	for(i=0; i<n*8; i++) {
		memcpy(g, buf, n);
		g[i/8] ^= (unsigned char)(1u << (i%8));
		(void)captive_rtm_decode(g, n, &ev);
	}
}
#endif /* USE_CAPTIVE_ROUTE */

/** the join command: IFACE and the lease's servers */
static void
trigger_command_test(void)
{
	struct captive_args a;
	char big[1200];
	unsigned int i1 = ll_index(1);
#ifdef HAVE_IF_NAMETOINDEX
	char name[IF_NAMESIZE+1], s[128];
#endif
	unit_show_feature("captive join command arguments");
	unit_assert(parse("join", &a) == captive_cmd_error);
	unit_assert(parse("join  ", &a) == captive_cmd_error);
	unit_assert(parse("join no-such-if0 192.0.2.53", &a) ==
		captive_cmd_error);
#ifdef HAVE_IF_NAMETOINDEX
	if(i1 != 0 && if_indextoname(i1, name)) {
		snprintf(s, sizeof(s), "join %s 192.0.2.53", name);
		unit_assert(parse(s, &a) == captive_cmd_join);
		unit_assert(a.num == 1 && a.ifindex == i1 && a.secs == 0 &&
			strcmp(a.ifname, name) == 0);
		/* all of them, in order, a repeat once */
		snprintf(s, sizeof(s), "join %s 192.0.2.53 198.51.100.53 "
			"192.0.2.53 203.0.113.53", name);
		unit_assert(parse(s, &a) == captive_cmd_join);
		unit_assert(a.num == 3);
		snprintf(s, sizeof(s), "join %s 192.0.2.53 2001:db8::53", name);
		unit_assert(parse(s, &a) == captive_cmd_join);
		unit_assert(a.num == 2);
		/* at most CAPTIVE_MAX_ADDRS */
		snprintf(s, sizeof(s), "join %s 192.0.2.1 192.0.2.2 192.0.2.3 "
			"192.0.2.4", name);
		unit_assert(parse(s, &a) == captive_cmd_join && a.num == 4);
		snprintf(s, sizeof(s), "join %s 192.0.2.1 192.0.2.2 192.0.2.3 "
			"192.0.2.4 192.0.2.5", name);
		unit_assert(parse(s, &a) == captive_cmd_error);
		/* no address; a bad one; the unspecified one; a name; if= */
		snprintf(s, sizeof(s), "join %s", name);
		unit_assert(parse(s, &a) == captive_cmd_error);
		snprintf(s, sizeof(s), "join %s 192.0.2.999", name);
		unit_assert(parse(s, &a) == captive_cmd_error);
		snprintf(s, sizeof(s), "join %s 0.0.0.0", name);
		unit_assert(parse(s, &a) == captive_cmd_error);
		snprintf(s, sizeof(s), "join %s example.com", name);
		unit_assert(parse(s, &a) == captive_cmd_error);
		snprintf(s, sizeof(s), "join %s if=%s 192.0.2.53", name, name);
		unit_assert(parse(s, &a) == captive_cmd_error);
		snprintf(s, sizeof(s), "join %s 192.0.2.53 if=%s", name, name);
		unit_assert(parse(s, &a) == captive_cmd_error);
		/* too long for the parser's copy */
		memset(big, 'a', sizeof(big));
		memcpy(big, "join ", 5);
		memcpy(big+5, name, strlen(name));
		big[5+strlen(name)] = ' ';
		big[sizeof(big)-1] = 0;
		unit_assert(parse(big, &a) == captive_cmd_error);
	}
#endif
	(void)i1; (void)big;
	/* the other forms are as they were */
	unit_assert(parse("off", &a) == captive_cmd_off);
	unit_assert(parse("", &a) == captive_cmd_show);
	unit_assert(parse("30 192.0.2.53", &a) == captive_cmd_set);
}

/** a store that gives what the test says: one snapshot per read, the last
 * one for ever */
struct fake_store {
	/** the snapshots, one per read */
	struct captive_snapshot snap[8];
	/** the result of each read: 1, 0 (failed) or -1 (no store) */
	int rc[8];
	/** how many */
	int num;
	/** reads made */
	int reads;
	/** each read takes this long, ms (a stalled configd) */
	int delay_ms;
	/** the fake clock of the trigger, ms: set by run_at to the time of
	 * the run, moved on by each read */
	long long clock;
	/** each read takes this long on the fake clock, ms */
	int clock_ms;
};

/** the reader of the fake store */
static int
fake_store_read(void* arg, struct captive_snapshot* s)
{
	struct fake_store* f = (struct fake_store*)arg;
	int i = f->reads < f->num ? f->reads : f->num-1;
	f->reads++;
	f->clock += f->clock_ms;
	if(f->delay_ms) {
		struct timespec ts;
		ts.tv_sec = f->delay_ms/1000;
		ts.tv_nsec = (long)(f->delay_ms%1000)*1000000L;
		(void)nanosleep(&ts, NULL);
	}
	memset(s, 0, sizeof(*s));
	if(f->rc[i] == 1)
		memcpy(s, &f->snap[i], sizeof(*s));
	return f->rc[i];
}

/** the fake clock of the trigger */
static long long
fake_store_clock(void* arg)
{
	return ((struct fake_store*)arg)->clock;
}

/** run the trigger at a time of the fake clock */
static void
run_at(struct fake_store* f, struct captive_trigger* t, long long now)
{
	f->clock = now;
	captive_trigger_run(t, now);
}

/** put the lease in a snapshot, with the default interface */
static void
snap_put(struct captive_snapshot* s, const struct captive_lease* l,
	const char* default_if)
{
	memset(s, 0, sizeof(*s));
	if(l) {
		memcpy(&s->lease[0], l, sizeof(*l));
		s->num = 1;
	}
	snprintf(s->default_if, sizeof(s->default_if), "%s", default_if);
}

/** a routing message of an address event on an interface that has a name
 * already (the daemon resolves it) */
static void
ev_addr(struct captive_rtm_event* ev, enum captive_rtm_kind kind,
	const char* ifn, unsigned int idx, const char* ip)
{
	memset(ev, 0, sizeof(*ev));
	ev->kind = kind;
	ev->ifindex = idx;
	snprintf(ev->ifname, sizeof(ev->ifname), "%s", ifn);
	ev->family = strchr(ip, ':') ? AF_INET6 : AF_INET;
	snprintf(ev->addr, sizeof(ev->addr), "%s", ip);
}

/** the leave hook: count the calls */
static void
count_leave(void* arg, const char* ifname)
{
	unit_assert(strcmp(ifname, "en0") == 0);
	(*(int*)arg)++;
}

/** each delete of the current IPv6 link-local address, and a link that goes
 * down, is reported, also when the lease was forgotten before and no edge
 * came since
 * @param c: the shared state.
 * @param l: a lease on en0, all there. */
static void
trigger_leave_again_test(struct captive* c, const struct captive_lease* l)
{
	struct fake_store f;
	struct captive_trigger_ops ops;
	struct captive_trigger* t;
	struct captive_rtm_event ev;
	int i, left = 0;
	memset(&f, 0, sizeof(f));
	memset(&ops, 0, sizeof(ops));
	ops.snapshot = fake_store_read;
	ops.arg = &f;
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], l, "en0");
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	captive_trigger_set_hooks(t, NULL, count_leave, &left);
	captive_trigger_seed(t, 1000);
	unit_assert(t->num_known == 1);
	/* the IPv6 address goes and is back, the IPv4 lease stays */
	for(i=1; i<=3; i++) {
		ev_addr(&ev, rtm_addr_del, "en0", 6, "fe80::1");
		captive_trigger_event(t, &ev, i*1000);
		unit_assert(left == i && t->num_known == 0);
		ev_addr(&ev, rtm_addr_new, "en0", 6, "fe80::1");
		captive_trigger_event(t, &ev, i*1000+500);
		captive_trigger_run(t, i*1000+900);
		unit_assert(left == i && t->edges == 0);
	}
	/* no leave: another IPv6 address, a link-local one that is not the
	 * current one, a tunnel */
	ev_addr(&ev, rtm_addr_del, "en0", 6, "2001:db8::1");
	captive_trigger_event(t, &ev, 5000);
	ev_addr(&ev, rtm_addr_del, "en0", 6, "fe80::2");
	captive_trigger_event(t, &ev, 5000);
	ev_addr(&ev, rtm_addr_del, "utun4", 6, "fe80::1");
	captive_trigger_event(t, &ev, 5000);
	unit_assert(left == 3);
	/* the link goes down */
	memset(&ev, 0, sizeof(ev));
	ev.kind = rtm_link;
	ev.ifindex = 6;
	snprintf(ev.ifname, sizeof(ev.ifname), "en0");
	ev.have_flags = 1;
	captive_trigger_event(t, &ev, 6000);
	unit_assert(left == 4);
	captive_trigger_delete(t);
}

/** after a leave: the lease of the join is still there, and the way of the
 * default route, from one read
 * @param c: the shared state.
 * @param l: a lease on en0, all there. */
static void
trigger_same_lease_test(struct captive* c, const struct captive_lease* l)
{
	struct fake_store f;
	struct captive_trigger_ops ops;
	struct captive_trigger* t;
	struct captive_lease o, j;
	enum captive_join_verdict v;
	int i;
	memset(&f, 0, sizeof(f));
	memset(&ops, 0, sizeof(ops));
	ops.snapshot = fake_store_read;
	ops.arg = &f;
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	f.num = 1; f.rc[0] = 1;
	/* the same: one read, and the way as captive_trigger_path has it */
	snap_put(&f.snap[0], l, "en0");
	unit_assert(captive_trigger_same_lease(t, l, &v) && v == cjv_open);
	unit_assert(f.reads == 1);
	snap_put(&f.snap[0], l, "utun4");
	unit_assert(captive_trigger_same_lease(t, l, &v) && v == cjv_tunnel);
	snap_put(&f.snap[0], l, "en5");
	unit_assert(captive_trigger_same_lease(t, l, &v) &&
		v == cjv_secondary);
	snap_put(&f.snap[0], l, "bridge100");
	unit_assert(captive_trigger_same_lease(t, l, &v) && v == cjv_open);
	snap_put(&f.snap[0], l, "");
	unit_assert(captive_trigger_same_lease(t, l, &v) && v == cjv_open);
	/* the lease of a command has no have_ flags: the store's count. Its
	 * servers and option 114 are not compared */
	j = *l;
	j.have_ipv4 = j.have_dns = j.have_dhcp = 0;
	j.num_servers = 0;
	j.opt114_len = 0;
	unit_assert(captive_trigger_same_lease(t, &j, &v));
	/* another lease: v is not the way then, also with a tunnel */
	for(i=0; i<7; i++) {
		o = *l;
		switch(i) {
		case 0: snprintf(o.ifname, sizeof(o.ifname), "en5"); break;
		case 1: snprintf(o.addr, sizeof(o.addr), "192.0.2.99"); break;
		case 2: snprintf(o.router, sizeof(o.router), "192.0.2.98");
			break;
		case 3: snprintf(o.server_id, sizeof(o.server_id),
				"192.0.2.97"); break;
		case 4: o.have_ipv4 = 0; break;
		case 5: o.have_dns = 0; break;
		default: o.have_dhcp = 0; break;
		}
		snap_put(&f.snap[0], &o, "utun4");
		unit_assert(!captive_trigger_same_lease(t, l, &v) &&
			v == cjv_open);
	}
	/* gone */
	snap_put(&f.snap[0], NULL, "en0");
	unit_assert(!captive_trigger_same_lease(t, l, &v));
	/* the second lease of the store */
	o = *l;
	snprintf(o.ifname, sizeof(o.ifname), "en5");
	snap_put(&f.snap[0], &o, "en0");
	f.snap[0].lease[1] = *l;
	f.snap[0].num = 2;
	unit_assert(captive_trigger_same_lease(t, l, &v));
	/* the join had no address, or no name: not read, not the same */
	i = f.reads;
	memset(&o, 0, sizeof(o));
	snprintf(o.ifname, sizeof(o.ifname), "en0");
	o.have_ipv4 = o.have_dns = o.have_dhcp = 1;
	snap_put(&f.snap[0], &o, "en0");
	unit_assert(!captive_trigger_same_lease(t, &o, &v));
	o = *l;
	o.ifname[0] = 0;
	unit_assert(!captive_trigger_same_lease(t, &o, &v));
	unit_assert(f.reads == i);
	/* a failed read, no store: not known is not the same */
	snap_put(&f.snap[0], l, "en0");
	f.rc[0] = 0;
	unit_assert(!captive_trigger_same_lease(t, l, &v) && v == cjv_open);
	f.rc[0] = -1;
	unit_assert(!captive_trigger_same_lease(t, l, &v));
	/* nothing is remembered: the next join is an edge */
	unit_assert(t->edges == 0 && t->num_known == 0);
	captive_trigger_delete(t);
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, NULL);
	unit_assert(t);
	unit_assert(!captive_trigger_same_lease(t, l, &v) && v == cjv_open);
	captive_trigger_delete(t);
}

/** the engine, with a fake store and a fake clock */
static void
trigger_engine_test(void)
{
	struct captive* c = captive_create();
	struct fake_store f;
	struct captive_trigger_ops ops;
	struct captive_trigger* t;
	struct captive_lease l, l2;
	struct captive_rtm_event ev;
	struct captive_args a;
	size_t jc[CAPTIVE_JC_NUM];
	long long now = 100000;
	int i;
	unit_show_feature("captive join trigger engine");
	unit_assert(c);
	memset(&f, 0, sizeof(f));
	memset(&ops, 0, sizeof(ops));
	ops.snapshot = fake_store_read;
	ops.now_ms = fake_store_clock;
	ops.arg = &f;
	mk_lease(&l, "en0", "192.0.2.10", "192.0.2.1", "192.0.2.1",
		"192.0.2.53", "198.51.100.53");
	mk_lease(&l2, "en0", "192.0.2.20", "192.0.2.1", "192.0.2.1",
		"192.0.2.53", NULL);

	/* ---- route mode: the lease is in the store at the first read ---- */
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], NULL, "en0");
	captive_trigger_seed(t, now);	/* nothing yet: no lease, no edge */
	unit_assert(captive_trigger_next(t, now) == -1);
	snap_put(&f.snap[0], &l, "en0");
	f.reads = 0;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	unit_assert(captive_trigger_next(t, now) == 0);
	run_at(&f, t, now);
	unit_assert(f.reads == 1 && t->edges == 1);
	captive_get_join(c, jc);
	unit_assert(jc[CAPTIVE_JC_EDGES] == 1 && jc[CAPTIVE_JC_RETRIES] == 0 &&
		jc[CAPTIVE_JC_READ_ERRORS] == 0 &&
		jc[CAPTIVE_JC_TUNNEL_SKIPPED] == 0);
	unit_assert(captive_trigger_next(t, now) == -1);
	/* the same lease again (a renewal that the kernel announced) is not
	 * a new network: no edge */
	now += 5000;
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	unit_assert(t->edges == 1);
	/* ... unless the address went away or the link was down meanwhile */
	now += 5000;
	ev_addr(&ev, rtm_addr_del, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now+10);
	run_at(&f, t, now+10);
	unit_assert(t->edges == 2);
	now += 5000;
	memset(&ev, 0, sizeof(ev));
	ev.kind = rtm_link; ev.ifindex = 6; ev.have_flags = 1;
	ev.flags = IFF_UP;	/* not running: the link is down */
	snprintf(ev.ifname, sizeof(ev.ifname), "en0");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now+10);
	run_at(&f, t, now+10);
	unit_assert(t->edges == 3);
	/* a burst: three events in 200 ms are one read job and one edge */
	now += 5000;
	ev_addr(&ev, rtm_addr_del, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now+1);
	captive_trigger_event(t, &ev, now+100);
	captive_trigger_event(t, &ev, now+200);
	f.reads = 0;
	run_at(&f, t, now+201);
	unit_assert(t->edges == 4 && f.reads == 1);
	/* events that are not a join: IPv6, a tunnel, a virtual interface,
	 * a self-assigned address, loopback, an interface with no name */
	now += 5000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "2001:db8::10");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_new, "utun4", 17, "192.0.2.77");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_new, "awdl0", 18, "192.0.2.78");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_new, "lo0", 1, "127.0.0.1");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_new, "en0", 6, "169.254.3.4");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_new, "", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	unit_assert(captive_trigger_next(t, now) == -1 && t->edges == 4);
	/* bad and ignored messages */
	memset(&ev, 0, sizeof(ev));
	ev.kind = rtm_bad;
	captive_trigger_event(t, &ev, now);
	ev.kind = rtm_ignore;
	captive_trigger_event(t, &ev, now);
	unit_assert(captive_trigger_next(t, now) == -1);
	/* the status line says what it did */
	{
		char buf[256];
		captive_trigger_status(t, 1, 1, buf, sizeof(buf));
		unit_assert(strcmp(buf, "captive-join: log-only, trigger route, "
			"route socket 1, timer 1, 4 edges, last en0 192.0.2.10 "
			"would-open") == 0);
	}
	captive_trigger_delete(t);

	/* ---- the lease is not in the store at first: the retries ---- */
	captive_count_join(c, CAPTIVE_JC_EDGES, 0);
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	f.num = 3; f.rc[0] = f.rc[1] = f.rc[2] = 1;
	snap_put(&f.snap[0], NULL, "");		/* nothing */
	snap_put(&f.snap[1], &l2, "en0");	/* the old lease */
	snap_put(&f.snap[2], &l, "en0");	/* the new one */
	now = 200000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_get_join(c, jc);
	{
		size_t edges0 = jc[CAPTIVE_JC_EDGES], retr0 = jc[CAPTIVE_JC_RETRIES];
		captive_trigger_event(t, &ev, now);
		run_at(&f, t, now);
		unit_assert(f.reads == 1 && t->edges == 0);
		/* the next read is at +20 ms, then +50 */
		unit_assert(captive_trigger_next(t, now) == 20);
		run_at(&f, t, now+19);
		unit_assert(f.reads == 1);
		run_at(&f, t, now+20);
		unit_assert(f.reads == 2 && t->edges == 0);
		unit_assert(captive_trigger_next(t, now+20) == 30);
		run_at(&f, t, now+52);
		unit_assert(f.reads == 3 && t->edges == 1);
		/* the time logged: from the event to the end of the third
		 * read, 52 ms on this clock where the reads take no time */
		unit_assert(t->last_read_ms == 52);
		unit_assert(captive_trigger_next(t, now+52) == -1);
		captive_get_join(c, jc);
		unit_assert(jc[CAPTIVE_JC_EDGES] == edges0+1 &&
			jc[CAPTIVE_JC_RETRIES] == retr0+2 &&
			jc[CAPTIVE_JC_READ_ERRORS] == 0);
	}
	captive_trigger_delete(t);

	/* ---- the time logged ends when the last read returned, not when
	 * it began: each read takes 7 ms, the lease is in the third (it
	 * starts at +52, so the read ends at +59) ---- */
	memset(&f, 0, sizeof(f));
	f.clock_ms = 7;
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	f.num = 3; f.rc[0] = f.rc[1] = f.rc[2] = 1;
	snap_put(&f.snap[0], NULL, "");
	snap_put(&f.snap[1], &l2, "en0");
	snap_put(&f.snap[2], &l, "en0");
	now = 300000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	run_at(&f, t, now+20);
	unit_assert(t->edges == 0);
	run_at(&f, t, now+52);
	unit_assert(f.reads == 3 && t->edges == 1);
	unit_assert(t->last_read_ms == 59);
	captive_trigger_delete(t);

	/* ---- it never comes: four retries, an edge with what the kernel
	 * said; the reads worked, so it is no read error ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l2, "en0");	/* only the old lease */
	captive_get_join(c, jc);
	{
		size_t errs0 = jc[CAPTIVE_JC_READ_ERRORS], retr0 = jc[CAPTIVE_JC_RETRIES];
		int expect[4] = { 20, 30, 50, 100 };
		captive_trigger_event(t, &ev, now);
		run_at(&f, t, now);
		for(i=0; i<4; i++) {
			unit_assert(captive_trigger_next(t, now) >= 0);
			now += expect[i];
			run_at(&f, t, now);
		}
		unit_assert(f.reads == 5 && t->edges == 1);
		unit_assert(captive_trigger_next(t, now) == -1);
		captive_get_join(c, jc);
		unit_assert(jc[CAPTIVE_JC_READ_ERRORS] == errs0 &&
			jc[CAPTIVE_JC_RETRIES] == retr0+4);
	}
	captive_trigger_delete(t);

	/* ---- the store fails, and there is no store ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = 0;
	now = 300000;
	captive_trigger_event(t, &ev, now);
	for(i=0; i<6; i++) {
		long long n = captive_trigger_next(t, now);
		if(n < 0) break;
		now += n;
		run_at(&f, t, now);
	}
	unit_assert(t->edges == 1 && f.reads == 5);
	captive_trigger_delete(t);
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = -1;
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	unit_assert(t->edges == 1 && f.reads == 1);
	captive_trigger_delete(t);
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, NULL);
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	unit_assert(t->edges == 1);
	captive_trigger_delete(t);

	/* ---- a tunnel holds the default route: counted, not opened ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l, "utun4");
	captive_get_join(c, jc);
	{
		size_t skip0 = jc[CAPTIVE_JC_TUNNEL_SKIPPED];
		captive_trigger_event(t, &ev, now);
		/* the default route is not the lease's: the reads go on until
		 * the retries are used (the global key may lag), then the
		 * verdict is the store's */
		for(i=0; i<6; i++) {
			long long n = captive_trigger_next(t, now);
			if(n < 0) break;
			now += n;
			run_at(&f, t, now);
		}
		captive_get_join(c, jc);
		unit_assert(t->edges == 1 && f.reads == 5 &&
			jc[CAPTIVE_JC_TUNNEL_SKIPPED] == skip0+1);
		unit_assert(strcmp(t->last, "en0 192.0.2.10 tunnel-default") == 0);
	}
	/* asked by itself, for the interface of a join: a tunnel, another
	 * physical interface */
	unit_assert(captive_trigger_path(t, "en0") == cjv_tunnel);
	snap_put(&f.snap[0], &l, "en5");
	unit_assert(captive_trigger_path(t, "en0") == cjv_secondary);
	/* fine: its own interface, a virtual one, no default route, the name
	 * of the join is not known */
	snap_put(&f.snap[0], &l, "en0");
	unit_assert(captive_trigger_path(t, "en0") == cjv_open);
	snap_put(&f.snap[0], &l, "feth1");
	unit_assert(captive_trigger_path(t, "en0") == cjv_open);
	snap_put(&f.snap[0], &l, "bridge100");
	unit_assert(captive_trigger_path(t, "en0") == cjv_open);
	snap_put(&f.snap[0], &l, "");
	unit_assert(captive_trigger_path(t, "en0") == cjv_open);
	snap_put(&f.snap[0], &l, "utun4");
	unit_assert(captive_trigger_path(t, "") == cjv_open);
	snap_put(&f.snap[0], &l, "en5");
	unit_assert(captive_trigger_path(t, "") == cjv_open);
	/* also a lease without servers: the way is judged, not the lease */
	snap_put(&f.snap[0], NULL, "en0");
	unit_assert(captive_trigger_path(t, "en0") == cjv_open);
	/* a failed read, no store in the ops, no edge from any of these */
	snap_put(&f.snap[0], &l, "utun4");
	f.rc[0] = 0;
	unit_assert(captive_trigger_path(t, "en0") == cjv_open);
	f.rc[0] = -1;
	unit_assert(captive_trigger_path(t, "en0") == cjv_open);
	unit_assert(t->edges == 1);
	captive_trigger_delete(t);
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, NULL);
	unit_assert(captive_trigger_path(t, "en0") == cjv_open);
	captive_trigger_delete(t);
	trigger_same_lease_test(c, &l);
	trigger_leave_again_test(c, &l);

	/* ---- the command: the same function, one read ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_COMMAND, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l, "en0");
	memset(&a, 0, sizeof(a));
	snprintf(a.ifname, sizeof(a.ifname), "en0");
	a.ifindex = 6;
	a.num = 2;
	sa("192.0.2.53", &a.addr[0], &a.addrlen[0]);
	sa("198.51.100.53", &a.addr[1], &a.addrlen[1]);
	captive_trigger_join(t, &a, now);
	unit_assert(t->edges == 1 && f.reads == 1);
	unit_assert(strcmp(t->last, "en0 192.0.2.10 would-open") == 0);
	/* the command raises the edge in every mode, and a command trigger
	 * has no timer work and does not react to the routing socket */
	unit_assert(captive_trigger_next(t, now) == -1);
	captive_trigger_event(t, &ev, now);
	unit_assert(captive_trigger_next(t, now) == -1);
	captive_trigger_delete(t);

	/* ---- poll: seed, compare, adapt ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_POLL, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l, "en0");
	now = 400000;
	captive_trigger_seed(t, now);	/* the network we start on: no edge */
	unit_assert(t->edges == 0 && f.reads == 1);
	unit_assert(captive_trigger_next(t, now) == CAPTIVE_POLL_STEADY_MS);
	now += CAPTIVE_POLL_STEADY_MS;
	run_at(&f, t, now);	/* nothing changed: no edge, 1 s */
	unit_assert(t->edges == 0 && f.reads == 2);
	unit_assert(captive_trigger_next(t, now) == CAPTIVE_POLL_STEADY_MS);
	/* the lease changes (the same interface, another network) */
	f.reads = 0;
	snap_put(&f.snap[0], &l2, "en0");
	now += CAPTIVE_POLL_STEADY_MS;
	run_at(&f, t, now);
	unit_assert(t->edges == 1);
	/* fast for CAPTIVE_POLL_FAST_MS after a change */
	unit_assert(captive_trigger_next(t, now) == 250);
	{
		long long changed_at = now;
		now += 250;
		run_at(&f, t, now);
		unit_assert(t->edges == 1 && captive_trigger_next(t, now) == 250);
		while(now < changed_at + CAPTIVE_POLL_FAST_MS) {
			unit_assert(captive_trigger_next(t, now) == 250);
			now += 250;
			run_at(&f, t, now);
		}
		/* 5 s of quiet: the poll that ends the fast phase schedules the
		 * next one a second later */
		unit_assert(now == changed_at + CAPTIVE_POLL_FAST_MS);
		unit_assert(captive_trigger_next(t, now) ==
			CAPTIVE_POLL_STEADY_MS);
	}
	/* the lease goes away (link down) and the same one comes back: new */
	snap_put(&f.snap[0], NULL, "");
	now += CAPTIVE_POLL_STEADY_MS;
	run_at(&f, t, now);
	unit_assert(t->edges == 1 && captive_trigger_next(t, now) == 250);
	snap_put(&f.snap[0], &l2, "en0");
	now += 250;
	run_at(&f, t, now);
	unit_assert(t->edges == 2);
	/* a tunnel interface's lease is not a join */
	{
		struct captive_lease u;
		mk_lease(&u, "utun4", "192.0.2.99", "192.0.2.98", "", NULL,
			NULL);
		snap_put(&f.snap[0], &u, "utun4");
		now += 250;
		run_at(&f, t, now);
		unit_assert(t->edges == 2);
	}
	/* a failed read is counted and the poll goes on */
	f.rc[0] = 0;
	captive_get_join(c, jc);
	{
		size_t errs0 = jc[CAPTIVE_JC_READ_ERRORS];
		now += 1000;
		run_at(&f, t, now);
		captive_get_join(c, jc);
		unit_assert(jc[CAPTIVE_JC_READ_ERRORS] == errs0+1);
		unit_assert(captive_trigger_next(t, now) >= 0);
	}
	/* no store at all: the poll stops */
	f.rc[0] = -1;
	now += 1000;
	run_at(&f, t, now);
	unit_assert(captive_trigger_next(t, now) == -1);
	captive_trigger_delete(t);

	/* ---- poll: a lease that is not all there is waited for ---- */
	{
		struct captive_lease inc;
		memcpy(&inc, &l, sizeof(inc));
		inc.have_dns = inc.have_dhcp = 0;
		inc.server_id[0] = 0;
		inc.num_servers = 0;
		memset(&f, 0, sizeof(f));
		t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_POLL, 250, &ops);
		f.num = 1; f.rc[0] = 1;
		snap_put(&f.snap[0], NULL, "en0");
		now = 700000;
		captive_trigger_seed(t, now);
		/* IPv4 first, the rest of the lease a read later: one edge,
		 * with the whole lease */
		snap_put(&f.snap[0], &inc, "en0");
		now += CAPTIVE_POLL_STEADY_MS;
		run_at(&f, t, now);
		unit_assert(t->edges == 0 && captive_trigger_next(t, now) == 250);
		snap_put(&f.snap[0], &l, "en0");
		now += 250;
		run_at(&f, t, now);
		unit_assert(t->edges == 1);
		unit_assert(strcmp(t->last, "en0 192.0.2.10 would-open") == 0);
		now += 250;
		run_at(&f, t, now);
		now += 250;
		run_at(&f, t, now);
		unit_assert(t->edges == 1);
		captive_trigger_delete(t);
		/* a lease that stays IPv4 only (no DHCP entity, a manual
		 * address) is an edge when it has not changed for two reads,
		 * and no read error */
		memset(&f, 0, sizeof(f));
		t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_POLL, 250, &ops);
		f.num = 1; f.rc[0] = 1;
		snap_put(&f.snap[0], NULL, "en0");
		captive_trigger_seed(t, now);
		snap_put(&f.snap[0], &inc, "en0");
		captive_get_join(c, jc);
		{
			size_t errs0 = jc[CAPTIVE_JC_READ_ERRORS];
			now += CAPTIVE_POLL_STEADY_MS;
			run_at(&f, t, now);
			unit_assert(t->edges == 0);
			now += 250;
			run_at(&f, t, now);
			unit_assert(t->edges == 1);
			now += 250;
			run_at(&f, t, now);
			unit_assert(t->edges == 1);
			captive_get_join(c, jc);
			unit_assert(jc[CAPTIVE_JC_READ_ERRORS] == errs0);
		}
		captive_trigger_delete(t);
	}

	/* ---- the default route lags behind the lease: the reads go on
	 * until it names an interface (and the one of the lease) ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 3; f.rc[0] = f.rc[1] = f.rc[2] = 1;
	snap_put(&f.snap[0], &l, "");		/* no default route yet */
	snap_put(&f.snap[1], &l, "utun4");	/* the one that was */
	snap_put(&f.snap[2], &l, "en0");	/* the new one */
	now = 800000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_get_join(c, jc);
	{
		size_t skip0 = jc[CAPTIVE_JC_TUNNEL_SKIPPED];
		captive_trigger_event(t, &ev, now);
		run_at(&f, t, now);
		unit_assert(f.reads == 1 && t->edges == 0);
		run_at(&f, t, now+20);
		unit_assert(f.reads == 2 && t->edges == 0);
		run_at(&f, t, now+52);
		unit_assert(f.reads == 3 && t->edges == 1);
		unit_assert(strcmp(t->last, "en0 192.0.2.10 would-open") == 0);
		captive_get_join(c, jc);
		unit_assert(jc[CAPTIVE_JC_TUNNEL_SKIPPED] == skip0);
	}
	captive_trigger_delete(t);
	/* the default route stays on another interface: the verdict is the
	 * store's after the last read, and it is no read error */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l, "en1");
	now += 10000;
	captive_get_join(c, jc);
	{
		size_t skip0 = jc[CAPTIVE_JC_TUNNEL_SKIPPED];
		size_t errs0 = jc[CAPTIVE_JC_READ_ERRORS];
		captive_trigger_event(t, &ev, now);
		for(i=0; i<6; i++) {
			long long n = captive_trigger_next(t, now);
			if(n < 0) break;
			now += n;
			run_at(&f, t, now);
		}
		unit_assert(f.reads == 5 && t->edges == 1);
		unit_assert(strcmp(t->last,
			"en0 192.0.2.10 secondary-interface") == 0);
		captive_get_join(c, jc);
		unit_assert(jc[CAPTIVE_JC_TUNNEL_SKIPPED] == skip0+1 &&
			jc[CAPTIVE_JC_READ_ERRORS] == errs0);
	}
	captive_trigger_delete(t);
	/* the log line says that the default interface changed */
	{
		struct captive_join_info info;
		char buf[1024];
		memset(&info, 0, sizeof(info));
		memcpy(&info.lease, &l, sizeof(l));
		snprintf(info.default_if, sizeof(info.default_if), "en0");
		info.default_changed = 1;
		captive_join_format(&info, cjv_open, 3, buf, sizeof(buf));
		unit_assert(strstr(buf, "default-interface en0 (changed "
			"between reads) tunnel-default no;"));
		info.default_changed = 0;
		captive_join_format(&info, cjv_open, 3, buf, sizeof(buf));
		unit_assert(strstr(buf, "default-interface en0 tunnel-default "
			"no;"));
	}

	/* ---- an interface that is gone has no name: by number; an alias
	 * is not the lease ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l, "en0");
	now = 900000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	unit_assert(t->edges == 1 && t->num_known == 1);
	/* the delete of an alias does not forget the lease */
	now += 2000;
	ev_addr(&ev, rtm_addr_del, "en0", 6, "192.0.2.99");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 1);
	now += 2000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	unit_assert(t->edges == 1);
	/* the new address of an alias is not an edge, and the lease is
	 * still the one known */
	now += 2000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.99");
	captive_trigger_event(t, &ev, now);
	for(i=0; i<6; i++) {
		long long n = captive_trigger_next(t, now);
		if(n < 0) break;
		now += n;
		run_at(&f, t, now);
	}
	unit_assert(t->edges == 1 && t->num_known == 1);
	unit_assert(strcmp(t->known[0].addr, "192.0.2.10") == 0 &&
		strcmp(t->known[0].router, "192.0.2.1") == 0);
	/* the adapter is unplugged: its name is gone, its number is not */
	now += 2000;
	ev_addr(&ev, rtm_addr_del, "", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 0);
	now += 2000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	unit_assert(t->edges == 2 && t->num_known == 1);
	/* the same for a link that went down and an interface that left */
	now += 2000;
	memset(&ev, 0, sizeof(ev));
	ev.kind = rtm_link; ev.ifindex = 6; ev.have_flags = 1;
	ev.flags = IFF_UP;
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 0);
	now += 2000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	unit_assert(t->edges == 3 && t->num_known == 1);
	now += 2000;
	memset(&ev, 0, sizeof(ev));
	ev.kind = rtm_announce; ev.ifindex = 6; ev.departed = 1;
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 0);
	captive_trigger_delete(t);

	/* ---- the delete of another address does not cancel the join: the
	 * new network's address is announced, then the old one goes ---- */
	/* no lease known (the first join after a start) */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l, "en0");
	now = 950000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_del, "en0", 6, "192.0.2.99");
	captive_trigger_event(t, &ev, now+50);
	for(i=0; i<8; i++) {
		long long n = captive_trigger_next(t, now+50);
		if(n < 0) break;
		now += n;
		run_at(&f, t, now+50);
	}
	unit_assert(t->edges == 1 && t->num_known == 1);
	captive_trigger_delete(t);
	/* the delete of a self-assigned or loopback address is not looked at */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l, "en0");
	now = 960000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_del, "en0", 6, "169.254.7.7");
	captive_trigger_event(t, &ev, now+30);
	ev_addr(&ev, rtm_addr_del, "en0", 6, "127.0.0.1");
	captive_trigger_event(t, &ev, now+40);
	run_at(&f, t, now+50);
	for(i=0; i<8; i++) {
		long long n = captive_trigger_next(t, now+50);
		if(n < 0) break;
		now += n;
		run_at(&f, t, now+50);
	}
	unit_assert(t->edges == 1);
	captive_trigger_delete(t);
	/* the old lease is known: its address goes after the new one came */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 2; f.rc[0] = f.rc[1] = 1;
	snap_put(&f.snap[0], &l2, "en0");	/* the lease at the start */
	snap_put(&f.snap[1], &l, "en0");	/* the new one */
	now = 970000;
	captive_trigger_seed(t, now);
	unit_assert(t->edges == 0 && t->num_known == 1);
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.10");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_del, "en0", 6, "192.0.2.20");
	captive_trigger_event(t, &ev, now+50);
	unit_assert(t->num_known == 0);
	for(i=0; i<8; i++) {
		long long n = captive_trigger_next(t, now+50);
		if(n < 0) break;
		now += n;
		run_at(&f, t, now+50);
	}
	unit_assert(t->edges == 1 && t->num_known == 1);
	unit_assert(strcmp(t->known[0].addr, "192.0.2.10") == 0);
	/* the delete of the address that has the job does drop the job */
	now += 2000;
	ev_addr(&ev, rtm_addr_new, "en0", 6, "192.0.2.77");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_del, "en0", 6, "192.0.2.77");
	captive_trigger_event(t, &ev, now+10);
	unit_assert(captive_trigger_next(t, now+10) == -1);
	captive_trigger_delete(t);

	/* ---- poll and the resync do not take a self-assigned address for a
	 * lease (the route mode does not either) ---- */
	{
		struct captive_lease ll;
		memcpy(&ll, &l, sizeof(ll));
		snprintf(ll.addr, sizeof(ll.addr), "169.254.5.5");
		memset(&f, 0, sizeof(f));
		t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_POLL, 250, &ops);
		f.num = 1; f.rc[0] = 1;
		snap_put(&f.snap[0], NULL, "en0");
		now = 980000;
		captive_trigger_seed(t, now);
		snap_put(&f.snap[0], &ll, "en0");
		for(i=0; i<6; i++) {
			now += CAPTIVE_POLL_STEADY_MS;
			run_at(&f, t, now);
		}
		unit_assert(t->edges == 0 && t->num_known == 0);
		/* the real lease then is the only edge */
		snap_put(&f.snap[0], &l, "en0");
		for(i=0; i<6; i++) {
			now += CAPTIVE_POLL_STEADY_MS;
			run_at(&f, t, now);
		}
		unit_assert(t->edges == 1 && t->num_known == 1);
		captive_trigger_delete(t);
	}

	/* ---- the kernel dropped routing messages: the store is compared
	 * with what is known ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l, "en0");
	now = 1000000;
	captive_trigger_seed(t, now);
	unit_assert(t->edges == 0 && t->num_known == 1);
	memset(&ev, 0, sizeof(ev));
	ev.kind = rtm_overflow;
	captive_get_join(c, jc);
	{
		size_t errs0 = jc[CAPTIVE_JC_READ_ERRORS];
		captive_trigger_event(t, &ev, now);
		captive_get_join(c, jc);
		unit_assert(jc[CAPTIVE_JC_READ_ERRORS] == errs0+1);
	}
	unit_assert(captive_trigger_next(t, now) == CAPTIVE_RESYNC_MS);
	/* a second drop in the same burst does not move it */
	captive_trigger_event(t, &ev, now+50);
	unit_assert(captive_trigger_next(t, now+50) == CAPTIVE_RESYNC_MS-50);
	/* nothing changed: one read, no edge */
	f.reads = 0;
	now += CAPTIVE_RESYNC_MS;
	run_at(&f, t, now);
	unit_assert(f.reads == 1 && t->edges == 0);
	unit_assert(captive_trigger_next(t, now) == -1);
	/* the lost event was a new network */
	snap_put(&f.snap[0], &l2, "en0");
	now += 5000;
	captive_trigger_event(t, &ev, now);
	now += CAPTIVE_RESYNC_MS;
	run_at(&f, t, now);
	unit_assert(t->edges == 1);
	unit_assert(strcmp(t->last, "en0 192.0.2.20 would-open") == 0);
	/* the interface lost its lease: the next one is new again */
	snap_put(&f.snap[0], NULL, "");
	now += 5000;
	captive_trigger_event(t, &ev, now);
	now += CAPTIVE_RESYNC_MS;
	run_at(&f, t, now);
	unit_assert(t->edges == 1 && t->num_known == 0);
	/* a lease that is not all there yet becomes a read job */
	{
		struct captive_lease inc;
		memcpy(&inc, &l, sizeof(inc));
		inc.have_dns = inc.have_dhcp = 0;
		snap_put(&f.snap[0], &inc, "en0");
		now += 5000;
		captive_trigger_event(t, &ev, now);
		now += CAPTIVE_RESYNC_MS;
		run_at(&f, t, now);
		unit_assert(t->edges == 1 && captive_trigger_next(t, now) == 0);
		snap_put(&f.snap[0], &l, "en0");
		run_at(&f, t, now);
		unit_assert(t->edges == 2);
	}
	/* a route-mode trigger that never read the store has nothing to
	 * compare with: the first read is the picture, not a join */
	captive_trigger_delete(t);
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	f.num = 1; f.rc[0] = 0;
	snap_put(&f.snap[0], &l, "en0");
	captive_trigger_seed(t, now);	/* the read failed */
	f.rc[0] = 1;
	captive_trigger_event(t, &ev, now);
	now += CAPTIVE_RESYNC_MS;
	run_at(&f, t, now);
	unit_assert(t->edges == 0 && t->num_known == 1);
	captive_trigger_delete(t);

	/* ---- a slow store read is counted ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_COMMAND, 250, &ops);
	f.num = 1; f.rc[0] = 1;
	snap_put(&f.snap[0], &l, "en0");
	captive_get_join(c, jc);
	{
		size_t slow0 = jc[CAPTIVE_JC_SLOW_READS];
		memset(&a, 0, sizeof(a));
		snprintf(a.ifname, sizeof(a.ifname), "en0");
		a.ifindex = 6;
		a.num = 1;
		sa("192.0.2.53", &a.addr[0], &a.addrlen[0]);
		captive_trigger_join(t, &a, now);
		captive_get_join(c, jc);
		unit_assert(jc[CAPTIVE_JC_SLOW_READS] == slow0);
		f.delay_ms = CAPTIVE_JOIN_SLOW_MS + 20;
		captive_trigger_join(t, &a, now);
		captive_get_join(c, jc);
		unit_assert(jc[CAPTIVE_JC_SLOW_READS] == slow0+1);
	}
	captive_trigger_delete(t);

	captive_delete(c);
}

#if defined(USE_CAPTIVE_ROUTE) && defined(__APPLE__)
/* Routing messages as macOS sent them for a Wi-Fi interface (en0, number
 * 14), captured on 22 Dec 2026 with the trigger probe, and rewritten: the
 * IPv4 address is 192.0.2.88 (mask 255.255.255.0, broadcast 192.0.2.255),
 * the link-local interface identifiers are ::1 and ::2, the hardware address
 * is the documentation one 00:00:5e:00:53:01. What is as it was captured: the
 * layout, the lengths, the flags (IFF_PROMISC in the header) and the scope
 * number 14 that macOS embeds in bytes 2 and 3 of a link-local address
 * (fe80:e::1). A leave sends no message about the IPv4 address. */

/** the RTM_NEWADDR of the link-local address fe80::1 of en0 (96 bytes) */
static const unsigned char rtm_fix_ll_new[] = {
	0x60,0x00,0x05,0x0c, 0x34,0x00,0x00,0x00, 0x00,0x01,0x00,0x00,
	0x0e,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
	/* netmask */
	0x1c,0x1e,0x00,0x00, 0x00,0x00,0x00,0x00,
	0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,
	0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
	/* the interface: en0, link-layer address */
	0x14,0x12,0x0e,0x00, 0x06,0x03,0x06,0x00,
	0x65,0x6e,0x30,0x00, 0x00,0x5e,0x00,0x53, 0x01,0x00,0x00,0x00,
	/* the address fe80:e::1 */
	0x1c,0x1e,0x00,0x00, 0x00,0x00,0x00,0x00,
	0xfe,0x80,0x00,0x0e, 0x00,0x00,0x00,0x00,
	0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x01,
	0x00,0x00,0x00,0x00
};

/** the RTM_DELADDR of the same address (96 bytes): the only message that
 * macOS sends when the interface leaves its network */
static const unsigned char rtm_fix_ll_del[] = {
	0x60,0x00,0x05,0x0d, 0x34,0x00,0x00,0x00, 0x00,0x01,0x00,0x00,
	0x0e,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
	0x1c,0x1e,0x00,0x00, 0x00,0x00,0x00,0x00,
	0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,
	0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
	0x14,0x12,0x0e,0x00, 0x06,0x03,0x06,0x00,
	0x65,0x6e,0x30,0x00, 0x00,0x5e,0x00,0x53, 0x01,0x00,0x00,0x00,
	0x1c,0x1e,0x00,0x00, 0x00,0x00,0x00,0x00,
	0xfe,0x80,0x00,0x0e, 0x00,0x00,0x00,0x00,
	0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x01,
	0x00,0x00,0x00,0x00
};

/** the RTM_NEWADDR of the link-local address fe80::2 of en0: the one of
 * another network */
static const unsigned char rtm_fix_ll2_new[] = {
	0x60,0x00,0x05,0x0c, 0x34,0x00,0x00,0x00, 0x00,0x01,0x00,0x00,
	0x0e,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
	0x1c,0x1e,0x00,0x00, 0x00,0x00,0x00,0x00,
	0xff,0xff,0xff,0xff, 0xff,0xff,0xff,0xff,
	0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
	0x14,0x12,0x0e,0x00, 0x06,0x03,0x06,0x00,
	0x65,0x6e,0x30,0x00, 0x00,0x5e,0x00,0x53, 0x01,0x00,0x00,0x00,
	0x1c,0x1e,0x00,0x00, 0x00,0x00,0x00,0x00,
	0xfe,0x80,0x00,0x0e, 0x00,0x00,0x00,0x00,
	0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x02,
	0x00,0x00,0x00,0x00
};

/** the RTM_NEWADDR of the IPv4 lease 192.0.2.88 of en0 (80 bytes), 20 to
 * 127 ms after the one of the link-local address (4 joins) */
static const unsigned char rtm_fix_v4_new[] = {
	0x50,0x00,0x05,0x0c, 0xb4,0x00,0x00,0x00, 0x00,0x01,0x00,0x00,
	0x0e,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
	/* netmask (7 bytes long, rounded to 8) */
	0x07,0x02,0x00,0x00, 0xff,0xff,0xff,0x00,
	0x14,0x12,0x0e,0x00, 0x06,0x03,0x06,0x00,
	0x65,0x6e,0x30,0x00, 0x00,0x5e,0x00,0x53, 0x01,0x00,0x00,0x00,
	/* the address */
	0x10,0x02,0x00,0x00, 0xc0,0x00,0x02,0x58,
	0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
	/* the broadcast address */
	0x10,0x02,0x00,0x00, 0xc0,0x00,0x02,0xff,
	0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00
};

/** decode a message from a writable copy of it, and check that the decoder
 * left the bytes of the caller as they were */
static enum captive_rtm_kind
decode_checked(const unsigned char* msg, size_t len,
	struct captive_rtm_event* ev)
{
	unsigned char w[256];
	enum captive_rtm_kind kind;
	unit_assert(len <= sizeof(w));
	memcpy(w, msg, len);
	kind = captive_rtm_decode(w, len, ev);
	unit_assert(memcmp(w, msg, len) == 0);
	return kind;
}

/** decode a fixture and give it to the trigger, as the daemon does (the
 * interface name is in the message) */
static void
fix_feed(struct captive_trigger* t, const unsigned char* msg, size_t len,
	long long now)
{
	struct captive_rtm_event ev;
	unit_assert(decode_checked(msg, len, &ev) != rtm_bad);
	captive_trigger_event(t, &ev, now);
}

/** the messages macOS sent, decoded: the fields of the event */
static void
trigger_rtm_real_test(void)
{
	struct captive_rtm_event ev;
	unit_show_feature("captive join decode of macOS routing messages");
	unit_assert(sizeof(struct ifa_msghdr) == 20);
	unit_assert(sizeof(rtm_fix_ll_new) == 96 &&
		sizeof(rtm_fix_ll_del) == 96 &&
		sizeof(rtm_fix_ll2_new) == 96 && sizeof(rtm_fix_v4_new) == 80);
	/* the IPv4 lease */
	unit_assert(decode_checked(rtm_fix_v4_new, sizeof(rtm_fix_v4_new),
		&ev) == rtm_addr_new);
	unit_assert(ev.ifindex == 14 && strcmp(ev.ifname, "en0") == 0 &&
		ev.family == AF_INET && strcmp(ev.addr, "192.0.2.88") == 0);
	/* the link-local address: the scope that macOS embeds is not in the
	 * text, for the add and for the delete */
	unit_assert(decode_checked(rtm_fix_ll_new, sizeof(rtm_fix_ll_new),
		&ev) == rtm_addr_new);
	unit_assert(ev.ifindex == 14 && strcmp(ev.ifname, "en0") == 0 &&
		ev.family == AF_INET6 && strcmp(ev.addr, "fe80::1") == 0);
	unit_assert(decode_checked(rtm_fix_ll_del, sizeof(rtm_fix_ll_del),
		&ev) == rtm_addr_del);
	unit_assert(ev.ifindex == 14 && strcmp(ev.ifname, "en0") == 0 &&
		ev.family == AF_INET6 && strcmp(ev.addr, "fe80::1") == 0);
	unit_assert(decode_checked(rtm_fix_ll2_new,
		sizeof(rtm_fix_ll2_new), &ev) == rtm_addr_new);
	unit_assert(ev.family == AF_INET6 && strcmp(ev.addr, "fe80::2") == 0);
	/* a global IPv6 address is not changed by it */
	{
		unsigned char m[96];
		memcpy(m, rtm_fix_ll_new, sizeof(m));
		/* the address of the sockaddr_in6 is at 68 + 8 */
		memset(m+76, 0, 16);
		m[76] = 0x20; m[77] = 0x01; m[78] = 0x0d; m[79] = 0xb8;
		m[91] = 0x05;
		unit_assert(decode_checked(m, sizeof(m), &ev) ==
			rtm_addr_new);
		unit_assert(ev.family == AF_INET6 &&
			strcmp(ev.addr, "2001:db8::5") == 0);
		/* nor is a link-local one that has no scope in it */
		memset(m+76, 0, 16);
		m[76] = 0xfe; m[77] = 0x80; m[91] = 0x09;
		unit_assert(decode_checked(m, sizeof(m), &ev) ==
			rtm_addr_new);
		unit_assert(strcmp(ev.addr, "fe80::9") == 0);
		/* fec0::/10 (site-local, not link-local) is not touched: the
		 * bytes 2 and 3 stay, with and without a scope in them */
		memset(m+76, 0, 16);
		m[76] = 0xfe; m[77] = 0xc0; m[78] = 0x00; m[79] = 0x0e;
		m[91] = 0x05;
		unit_assert(decode_checked(m, sizeof(m), &ev) == rtm_addr_new);
		unit_assert(ev.family == AF_INET6 &&
			strcmp(ev.addr, "fec0:e::5") == 0);
		m[78] = 0x00; m[79] = 0x00;
		unit_assert(decode_checked(m, sizeof(m), &ev) == rtm_addr_new);
		unit_assert(strcmp(ev.addr, "fec0::5") == 0);
		/* nor is fe7f::/16, just below the range */
		memset(m+76, 0, 16);
		m[76] = 0xfe; m[77] = 0x7f; m[79] = 0x0e; m[91] = 0x01;
		unit_assert(decode_checked(m, sizeof(m), &ev) == rtm_addr_new);
		unit_assert(strcmp(ev.addr, "fe7f:e::1") == 0);
		/* the end of the link-local range, febf:e::1 for febf::1, is
		 * taken out like fe80:e::1 */
		memset(m+76, 0, 16);
		m[76] = 0xfe; m[77] = 0xbf; m[79] = 0x0e; m[91] = 0x01;
		unit_assert(decode_checked(m, sizeof(m), &ev) == rtm_addr_new);
		unit_assert(ev.family == AF_INET6 &&
			strcmp(ev.addr, "febf::1") == 0);
	}
	/* every cut of them is bad, not a read past the end */
	{
		size_t i;
		for(i=0; i<sizeof(rtm_fix_ll_new); i++) {
			unsigned char copy[96];
			memcpy(copy, rtm_fix_ll_new, i);
			/* the length in the header says more than is there */
			unit_assert(decode_checked(copy, i, &ev) ==
				rtm_bad);
		}
	}
}
#endif /* USE_CAPTIVE_ROUTE && __APPLE__ */

/** a trigger in route mode that has joined the network of the lease: the
 * link-local address, the IPv4 address and the read, one edge. Gives the
 * time of the end of it */
static long long
leave_join(struct captive_trigger* t, struct fake_store* f,
	const struct captive_lease* l, const char* ll, long long now)
{
	struct captive_rtm_event ev;
	size_t edges = t->edges;
	snap_put(&f->snap[0], l, "en0");
	f->num = 1; f->rc[0] = 1; f->reads = 0;
	ev_addr(&ev, rtm_addr_new, "en0", 14, ll);
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_new, "en0", 14, l->addr);
	captive_trigger_event(t, &ev, now+30);
	run_at(f, t, now+30);
	unit_assert(t->edges == edges+1);
	unit_assert(captive_trigger_next(t, now+30) == -1);
	return now+30;
}

/** the leave of a network on macOS Wi-Fi: only the IPv6 link-local address
 * goes, the IPv4 one is not deleted and there is no link message */
static void
trigger_leave_test(void)
{
	struct captive* c = captive_create();
	struct fake_store f;
	struct captive_trigger_ops ops;
	struct captive_trigger* t;
	struct captive_lease la, lb;
	struct captive_rtm_event ev;
	long long now = 500000;
	unit_show_feature("captive join leave by the IPv6 link-local delete");
	unit_assert(c);
	memset(&f, 0, sizeof(f));
	memset(&ops, 0, sizeof(ops));
	ops.snapshot = fake_store_read;
	ops.now_ms = fake_store_clock;
	ops.arg = &f;
	mk_lease(&la, "en0", "192.0.2.88", "192.0.2.1", "192.0.2.1",
		"192.0.2.53", NULL);
	mk_lease(&lb, "en0", "198.51.100.77", "198.51.100.1", "198.51.100.1",
		"198.51.100.53", NULL);
	la.ifindex = lb.ifindex = 14;

	/* ---- leave a network and join the same one again: an edge each
	 * time, though the lease is the same ---- */
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	now = leave_join(t, &f, &la, "fe80::1", now);
	unit_assert(t->edges == 1 && t->num_ll == 1 &&
		strcmp(t->ll[0].addr, "fe80::1") == 0);
	/* a renewal is still not a join */
	now += 5000;
	ev_addr(&ev, rtm_addr_new, "en0", 14, "192.0.2.88");
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	unit_assert(t->edges == 1);
	/* the leave: the delete of the link-local address, nothing else */
	now += 5000;
	ev_addr(&ev, rtm_addr_del, "en0", 14, "fe80::1");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 0 && t->num_ll == 0);
	unit_assert(captive_trigger_next(t, now) == -1);
	/* the join of the same network, 400 ms later (the way it came) */
	now = leave_join(t, &f, &la, "fe80::1", now+400);
	unit_assert(t->edges == 2);
	/* and again, with the interface gone from the system by then (no
	 * name in the message: found by its number) */
	now += 5000;
	ev_addr(&ev, rtm_addr_del, "", 14, "fe80::1");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 0 && t->num_ll == 0);
	now = leave_join(t, &f, &la, "fe80::1", now+400);
	unit_assert(t->edges == 3);
	captive_trigger_delete(t);

	/* ---- a join that was before the start: nothing is known of the
	 * link-local address, and its delete is the leave ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	snap_put(&f.snap[0], &la, "en0");
	f.num = 1; f.rc[0] = 1;
	captive_trigger_seed(t, now);
	unit_assert(t->num_known == 1 && t->num_ll == 0);
	now += 1000;
	ev_addr(&ev, rtm_addr_del, "en0", 14, "fe80::7");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 0);
	now = leave_join(t, &f, &la, "fe80::1", now+400);
	unit_assert(t->edges == 1);
	captive_trigger_delete(t);

	/* ---- the other IPv6 addresses and other interfaces are not a
	 * leave: a privacy address rotates, a global one comes and goes,
	 * and a tunnel or a virtual interface is not looked at ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	now = leave_join(t, &f, &la, "fe80::1", now);
	now += 5000;
	ev_addr(&ev, rtm_addr_new, "en0", 14, "2001:db8::10");
	captive_trigger_event(t, &ev, now);
	ev_addr(&ev, rtm_addr_del, "en0", 14, "2001:db8::10");
	captive_trigger_event(t, &ev, now+1);
	ev_addr(&ev, rtm_addr_del, "en0", 14, "fd00::10");
	captive_trigger_event(t, &ev, now+2);
	ev_addr(&ev, rtm_addr_del, "en0", 14, "::");
	captive_trigger_event(t, &ev, now+3);
	ev_addr(&ev, rtm_addr_del, "utun4", 17, "fe80::1");
	captive_trigger_event(t, &ev, now+4);
	ev_addr(&ev, rtm_addr_del, "awdl0", 18, "fe80::1");
	captive_trigger_event(t, &ev, now+5);
	ev_addr(&ev, rtm_addr_del, "en0", 14, "fe80::1");
	ev.family = 0;	/* no address in the message */
	ev.addr[0] = 0;
	captive_trigger_event(t, &ev, now+6);
	unit_assert(t->num_known == 1 && t->num_ll == 1 &&
		strcmp(t->ll[0].addr, "fe80::1") == 0);
	/* a link-local delete of another interface is not this one's */
	ev_addr(&ev, rtm_addr_del, "en1", 15, "fe80::1");
	captive_trigger_event(t, &ev, now+7);
	unit_assert(t->num_known == 1 && t->num_ll == 1);
	/* the same network again, as a renewal: no edge */
	now += 5000;
	ev_addr(&ev, rtm_addr_new, "en0", 14, "192.0.2.88");
	captive_trigger_event(t, &ev, now);
	run_at(&f, t, now);
	unit_assert(t->edges == 1);
	/* the delete of the IPv4 address still is a leave, as before, with
	 * no change to the link-local address that is followed */
	now += 5000;
	ev_addr(&ev, rtm_addr_del, "en0", 14, "192.0.2.88");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 0 && t->num_ll == 1);
	ev_addr(&ev, rtm_addr_new, "en0", 14, "192.0.2.88");
	captive_trigger_event(t, &ev, now+10);
	run_at(&f, t, now+10);
	unit_assert(t->edges == 2);
	/* the IPv4 delete of an alias is as before: not a leave */
	now += 5000;
	ev_addr(&ev, rtm_addr_del, "en0", 14, "192.0.2.99");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 1);
	/* a link-local add of a virtual or tunnel interface is not kept */
	ev_addr(&ev, rtm_addr_new, "utun4", 17, "fe80::5");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_ll == 1);
	/* the link going down is a leave too, and forgets the link-local
	 * address */
	memset(&ev, 0, sizeof(ev));
	ev.kind = rtm_link; ev.ifindex = 14; ev.have_flags = 1;
	ev.flags = IFF_UP;
	snprintf(ev.ifname, sizeof(ev.ifname), "en0");
	captive_trigger_event(t, &ev, now+20);
	unit_assert(t->num_known == 0 && t->num_ll == 0);
	captive_trigger_delete(t);

	/* ---- network A to network B, the delete of the link-local address
	 * of A against the adds of B: in the order measured (the delete 390
	 * ms before the adds), and after them. B is one edge, its read job is
	 * not lost to the delete of A ---- */
	{
		int order, same;
		/* B gives a lease of its own, or the very same lease as A
		 * (two networks that hand out the same address, router and
		 * server) */
		for(same=0; same<2; same++)
		for(order=0; order<3; order++) {
			struct captive_lease lbb = same ? la : lb;
			size_t jobs = 0;
			int i;
			memset(&f, 0, sizeof(f));
			t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE,
				250, &ops);
			unit_assert(t);
			now = leave_join(t, &f, &la, "fe80::1", now+10000);
			unit_assert(t->edges == 1);
			snap_put(&f.snap[0], &lbb, "en0");
			f.reads = 0;
			now += 10000;
			if(order == 0) {
				/* delete of A, add of B, IPv4 of B */
				ev_addr(&ev, rtm_addr_del, "en0", 14,
					"fe80::1");
				captive_trigger_event(t, &ev, now);
				ev_addr(&ev, rtm_addr_new, "en0", 14,
					"fe80::2");
				captive_trigger_event(t, &ev, now+390);
				ev_addr(&ev, rtm_addr_new, "en0", 14, lbb.addr);
				captive_trigger_event(t, &ev, now+420);
			} else if(order == 1) {
				/* add of B, delete of A, IPv4 of B */
				ev_addr(&ev, rtm_addr_new, "en0", 14,
					"fe80::2");
				captive_trigger_event(t, &ev, now);
				ev_addr(&ev, rtm_addr_del, "en0", 14,
					"fe80::1");
				captive_trigger_event(t, &ev, now+5);
				ev_addr(&ev, rtm_addr_new, "en0", 14, lbb.addr);
				captive_trigger_event(t, &ev, now+30);
			} else {
				/* add of B, IPv4 of B (the job is there),
				 * then the delete of A */
				ev_addr(&ev, rtm_addr_new, "en0", 14,
					"fe80::2");
				captive_trigger_event(t, &ev, now);
				ev_addr(&ev, rtm_addr_new, "en0", 14, lbb.addr);
				captive_trigger_event(t, &ev, now+30);
				ev_addr(&ev, rtm_addr_del, "en0", 14,
					"fe80::1");
				captive_trigger_event(t, &ev, now+35);
			}
			for(i=0; i<CAPTIVE_JOIN_MAX_JOBS; i++)
				jobs += t->job[i].used ? 1 : 0;
			unit_assert(jobs == 1);
			/* the job of B runs, and B is one edge */
			run_at(&f, t, now+500);
			unit_assert(t->edges == 2);
			unit_assert(captive_trigger_next(t, now+500) == -1);
			unit_assert(t->num_known == 1 &&
				strcmp(t->known[0].addr, lbb.addr) == 0);
			unit_assert(t->num_ll == 1 &&
				strcmp(t->ll[0].addr, "fe80::2") == 0);
			/* and the leave of B is a leave: B again is an edge */
			now += 5000;
			ev_addr(&ev, rtm_addr_del, "en0", 14, "fe80::2");
			captive_trigger_event(t, &ev, now);
			unit_assert(t->num_known == 0 && t->num_ll == 0);
			now = leave_join(t, &f, &lbb, "fe80::2", now+400);
			unit_assert(t->edges == 3);
			captive_trigger_delete(t);
		}
	}

	/* ---- the range of the link-local addresses: fec0::/10 is not
	 * one (its delete is no leave and its add is no other network),
	 * and febf::1, the end of fe80::/10, is one ---- */
	memset(&f, 0, sizeof(f));
	/* nothing known of the link-local address (a join before the start):
	 * the delete of fec0::1 does not forget the lease, as that of fe80::7
	 * does */
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	snap_put(&f.snap[0], &la, "en0");
	f.num = 1; f.rc[0] = 1;
	captive_trigger_seed(t, now);
	unit_assert(t->num_known == 1 && t->num_ll == 0);
	now += 1000;
	ev_addr(&ev, rtm_addr_del, "en0", 14, "fec0::1");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 1 && t->num_ll == 0);
	ev_addr(&ev, rtm_addr_del, "en0", 14, "febf::1");
	captive_trigger_event(t, &ev, now+1);
	unit_assert(t->num_known == 0);
	captive_trigger_delete(t);
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	now = leave_join(t, &f, &la, "fe80::1", now+10000);
	now += 5000;
	ev_addr(&ev, rtm_addr_del, "en0", 14, "fec0::1");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 1 && t->num_ll == 1 &&
		strcmp(t->ll[0].addr, "fe80::1") == 0);
	ev_addr(&ev, rtm_addr_new, "en0", 14, "fec0::2");
	captive_trigger_event(t, &ev, now+1);
	unit_assert(t->num_known == 1 && t->num_ll == 1 &&
		strcmp(t->ll[0].addr, "fe80::1") == 0);
	/* the add of febf::1 is another network (the address known is
	 * another one), and its delete is the leave */
	ev_addr(&ev, rtm_addr_new, "en0", 14, "febf::1");
	captive_trigger_event(t, &ev, now+2);
	unit_assert(t->num_known == 0 && t->num_ll == 1 &&
		strcmp(t->ll[0].addr, "febf::1") == 0);
	now = leave_join(t, &f, &la, "febf::1", now+400);
	unit_assert(t->edges == 2);
	now += 5000;
	ev_addr(&ev, rtm_addr_del, "en0", 14, "febf::1");
	captive_trigger_event(t, &ev, now);
	unit_assert(t->num_known == 0 && t->num_ll == 0);
	captive_trigger_delete(t);

#if defined(USE_CAPTIVE_ROUTE) && defined(__APPLE__)
	/* ---- the same, with the bytes macOS sent ---- */
	memset(&f, 0, sizeof(f));
	t = captive_trigger_create(c, CFG_CAPTIVE_TRIG_ROUTE, 250, &ops);
	unit_assert(t);
	snap_put(&f.snap[0], &la, "en0");
	f.num = 1; f.rc[0] = 1;
	now += 100000;
	/* the join of network A */
	fix_feed(t, rtm_fix_ll_new, sizeof(rtm_fix_ll_new), now);
	fix_feed(t, rtm_fix_v4_new, sizeof(rtm_fix_v4_new), now+30);
	run_at(&f, t, now+30);
	unit_assert(t->edges == 1);
	/* the leave: only the delete of the link-local address */
	now += 10000;
	fix_feed(t, rtm_fix_ll_del, sizeof(rtm_fix_ll_del), now);
	unit_assert(t->num_known == 0);
	/* the join of the same network: the second edge */
	fix_feed(t, rtm_fix_ll_new, sizeof(rtm_fix_ll_new), now+400);
	fix_feed(t, rtm_fix_v4_new, sizeof(rtm_fix_v4_new), now+430);
	f.reads = 0;
	run_at(&f, t, now+430);
	unit_assert(t->edges == 2);
	/* the switch to a network with another link-local address and the
	 * same lease from the store: no leave sent for the IPv4 address, the
	 * delete of the old link-local address came first */
	now += 10000;
	fix_feed(t, rtm_fix_ll_del, sizeof(rtm_fix_ll_del), now);
	fix_feed(t, rtm_fix_ll2_new, sizeof(rtm_fix_ll2_new), now+390);
	fix_feed(t, rtm_fix_v4_new, sizeof(rtm_fix_v4_new), now+420);
	f.reads = 0;
	run_at(&f, t, now+420);
	unit_assert(t->edges == 3);
	captive_trigger_delete(t);
#endif

	captive_delete(c);
}


/** the clock of the join tests, ms */
static long long join_test_ms;
/** the injected clock */
static long long
join_test_clock(void)
{
	return join_test_ms;
}

/** a wire name from text */
static size_t
join_wire(const char* name, uint8_t* buf)
{
	size_t len = 256;
	unit_assert(sldns_str2wire_dname_buf(name, buf, &len) == 0);
	return len;
}

/** the gate on a name */
static int
join_gate_kind(struct captive* c, const char* name, time_t now, int* shadow)
{
	uint8_t w[256];
	size_t l = join_wire(name, w);
	struct captive_gate_result r;
	captive_join_gate(c, now, w, l, &r);
	if(shadow)
		*shadow = r.shadow;
	return r.kind;
}

/** the options of the join window and the pure parts of the gate */
static void
join_options_test(void)
{
	struct config_file* cfg = config_create();
	struct captive* c = captive_create();
	uint8_t w[256];
	size_t l;
	int num = 0, i;
	char* ve = NULL;
	unit_show_feature("captive join options and names");
	unit_assert(cfg && c);
	/* the defaults */
	unit_assert(cfg->captive_join_hold == 3);
	unit_assert(cfg->captive_join_cached == CFG_CAPTIVE_CACHED_SERVE);
	unit_assert(cfg->captive_join_names == NULL);
	unit_assert(cfg->captive_join_follow_cname == 0);
	/* the range of the hold time */
	unit_assert(config_set_option(cfg, "captive-join-hold:", "1"));
	unit_assert(config_set_option(cfg, "captive-join-hold:", "10"));
	unit_assert(cfg->captive_join_hold == 10);
	unit_assert(!config_set_option(cfg, "captive-join-hold:", "0"));
	unit_assert(!config_set_option(cfg, "captive-join-hold:", "11"));
	unit_assert(!config_set_option(cfg, "captive-join-hold:", "x"));
	unit_assert(cfg->captive_join_hold == 10);
	unit_assert(config_set_option(cfg, "captive-join-hold:", "3"));
	/* cached */
	unit_assert(config_set_option(cfg, "captive-join-cached:", "hold"));
	unit_assert(cfg->captive_join_cached == CFG_CAPTIVE_CACHED_HOLD);
	unit_assert(!config_set_option(cfg, "captive-join-cached:", "yes"));
	unit_assert(config_set_option(cfg, "captive-join-cached:", "serve"));
	unit_assert(cfg->captive_join_cached == CFG_CAPTIVE_CACHED_SERVE);
	/* fanout (not built) and yes (not switched on) stay refused */
	unit_assert(!config_set_option(cfg, "captive-join-fanout:", "yes"));
	unit_assert(config_set_option(cfg, "captive-join-fanout:", "no"));
	unit_assert(!config_set_option(cfg, "captive-join:", "yes"));
	unit_assert(cfg->captive_join == CFG_CAPTIVE_JOIN_NO);
	/* names: a host name, no wildcard, no repeat, at most 32 */
	unit_assert(!config_set_option(cfg, "captive-join-names:", "*.example.com"));
	unit_assert(!config_set_option(cfg, "captive-join-names:", ""));
	/* the root is no probe name: it would let every question for it in
	 * (the root NS and DNSKEY lookups of a resolver) */
	unit_assert(!config_set_option(cfg, "captive-join-names:", "."));
	unit_assert(cfg->captive_join_names == NULL);
	unit_assert(config_set_option(cfg, "captive-join-names:", "Probe.Example.com"));
	unit_assert(config_set_option(cfg, "captive-join-names:", "probe.example.com."));
	unit_assert(config_set_option(cfg, "captive-join-names:", "other.example.com"));
	unit_assert(config_get_option_collate(cfg, "captive-join-names", &ve) == 0);
	unit_assert(ve && strstr(ve, "Probe.Example.com") != NULL &&
		strstr(ve, "other.example.com") != NULL &&
		strstr(ve, "probe.example.com.") == NULL);
	free(ve);
	for(i=0; i<40; i++) {
		char nm[64];
		snprintf(nm, sizeof(nm), "n%d.example.com", i);
		if(i < 30)
			unit_assert(config_set_option(cfg, "captive-join-names:", nm));
		else	unit_assert(!config_set_option(cfg, "captive-join-names:", nm));
	}
	config_delete(cfg);

	/* the built-in names: given none, the seven connectivity check hosts */
	cfg = config_create();
	captive_join_builtin_names(&num);
	unit_assert(num == 7);
	captive_join_configure(c, cfg);
	unit_assert(c->join_num_names == 7);
	unit_assert(!captive_join_is_real(c));
	unit_assert(c->join_hold_ms == 3000 && c->join_serve);
	for(i=0; i<num; i++) {
		l = join_wire(captive_join_builtin_names(&num)[i], w);
		unit_assert(captive_join_allows(c, w, l));
	}
	/* exact, case-insensitive, trailing dot is the same name */
	l = join_wire("CAPTIVE.Apple.COM", w);
	unit_assert(captive_join_allows(c, w, l));
	l = join_wire("captive.apple.com.", w);
	unit_assert(captive_join_allows(c, w, l));
	/* no suffix, no prefix, no parent */
	l = join_wire("x.captive.apple.com", w);
	unit_assert(!captive_join_allows(c, w, l));
	l = join_wire("apple.com", w);
	unit_assert(!captive_join_allows(c, w, l));
	l = join_wire("com", w);
	unit_assert(!captive_join_allows(c, w, l));
	l = join_wire(".", w);
	unit_assert(!captive_join_allows(c, w, l));
	l = join_wire("captive.apple.com.example.org", w);
	unit_assert(!captive_join_allows(c, w, l));
	l = join_wire("xcaptive.apple.com", w);
	unit_assert(!captive_join_allows(c, w, l));
	config_delete(cfg);

	/* configured names replace the built-in ones */
	cfg = config_create();
	unit_assert(config_set_option(cfg, "captive-join-names:", "Probe.example.com"));
	unit_assert(config_set_option(cfg, "captive-join-cached:", "hold"));
	unit_assert(config_set_option(cfg, "captive-join-hold:", "7"));
	cfg->captive_join = CFG_CAPTIVE_JOIN_YES;
	captive_join_configure(c, cfg);
	unit_assert(c->join_num_names == 1 && captive_join_is_real(c));
	unit_assert(c->join_hold_ms == 7000 && !c->join_serve);
	l = join_wire("probe.example.com", w);
	unit_assert(captive_join_allows(c, w, l));
	l = join_wire("captive.apple.com", w);
	unit_assert(!captive_join_allows(c, w, l));
	/* a CNAME target is not allowed unless follow-cname is on */
	l = join_wire("cdn.example.net", w);
	captive_join_derive(c, w, l);
	unit_assert(!captive_join_allows(c, w, l));
	cfg->captive_join_follow_cname = 1;
	captive_join_configure(c, cfg);
	{
		struct captive_args a;
		memset(&a, 0, sizeof(a));
		a.num = 1;
		a.addrlen[0] = (socklen_t)sizeof(struct sockaddr_in);
		((struct sockaddr_in*)&a.addr[0])->sin_family = AF_INET;
		captive_join_derive(c, w, l);
		/* no window: no derived name */
		unit_assert(!captive_join_allows(c, w, l));
		captive_join_enter(c, &a, 1000, 0);
		captive_join_derive(c, w, l);
		unit_assert(captive_join_allows(c, w, l));
		/* at most 8, each once */
		for(i=0; i<12; i++) {
			char nm[64];
			uint8_t w2[256];
			size_t l2;
			snprintf(nm, sizeof(nm), "d%d.example.net", i);
			l2 = join_wire(nm, w2);
			captive_join_derive(c, w2, l2);
			captive_join_derive(c, w2, l2);
		}
		unit_assert(c->join_num_derived == CAPTIVE_JOIN_DERIVED_MAX);
		/* the next window starts clean */
		captive_join_enter(c, &a, 1001, 0);
		unit_assert(c->join_num_derived == 0);
		unit_assert(!captive_join_allows(c, w, l));
	}
	config_delete(cfg);
	captive_delete(c);
}

/** the state machine of the join window, with an injected clock */
static void
join_machine_test(void)
{
	struct captive* c = captive_create();
	struct config_file* cfg = config_create();
	struct captive_args a;
	struct captive_window_end e;
	time_t now = 100000;
	unsigned int g0, g1, g2, gg, seq, seq2;
	int sh = -1, mode = -1;
	char buf[1024];
	unit_show_feature("captive join window state machine");
	unit_assert(c && cfg);
	captive_set_clock(&join_test_clock);
	join_test_ms = 5000;
	cfg->captive_join = CFG_CAPTIVE_JOIN_YES;
	captive_join_configure(c, cfg);
	memset(&a, 0, sizeof(a));
	unit_assert(parse("60 192.0.2.1 if=lo0", &a) == captive_cmd_set ||
		parse("60 192.0.2.1", &a) == captive_cmd_set);
	a.secs = 0;

	/* nothing is open: the gate does nothing, no lock needed */
	unit_assert(c->window_hint == 0);
	unit_assert(join_gate_kind(c, "captive.apple.com", now, &sh) == cgk_none);
	unit_assert(join_gate_kind(c, "example.com", now, &sh) == cgk_none);
	unit_assert(captive_join_consistent(c));
	unit_assert(!captive_join_unknown(c));
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strcmp(buf, "detect: off") == 0);
	unit_assert(!captive_active(c, now, &g0));
	unit_assert(captive_join_next_ms(c) == -1);
	/* events with no window do nothing */
	unit_assert(!captive_join_end(c, now, 0, cje_open, NULL));
	unit_assert(!captive_join_to_cafe(c, now, 0, NULL));
	unit_assert(!captive_join_expire(c, now, NULL, NULL));

	/* a real window: on, a new generation, mode join */
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(seq == 1);
	unit_assert(captive_active(c, now, &g1) && g1 != g0);
	unit_assert(captive_current(c, now, &gg, &mode) && mode == captive_mode_join);
	unit_assert(gg == g1);
	unit_assert(captive_join_consistent(c));
	unit_assert(c->window_hint == 1);
	unit_assert(captive_join_next_ms(c) == 3000);
	unit_assert(join_gate_kind(c, "captive.apple.com", now, &sh) == cgk_probe);
	unit_assert(sh == 0);
	/* serve: another name is checked against the cache by the worker */
	unit_assert(join_gate_kind(c, "example.com", now, &sh) == cgk_serve);
	captive_join_note(c, cjn_held);
	captive_join_note(c, cjn_probe);
	captive_join_note(c, cjn_served);
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "detect: join, waiting\n") == buf);
	unit_assert(strstr(buf, "join 3.0 s left") != NULL);
	unit_assert(strstr(buf, "1 held, 1 probe names, 1 cached") != NULL);
	/* the hold time is not over at 2999 ms, over at 3000 */
	join_test_ms = 5000 + 2999;
	unit_assert(!captive_join_expire(c, now, NULL, NULL));
	unit_assert(captive_join_next_ms(c) == 1);
	join_test_ms = 5000 + 3000;
	unit_assert(captive_join_expire(c, now, &e, &sh));
	unit_assert(sh == 0 && e.valid && e.why == cje_timeout && e.ms == 3000);
	unit_assert(e.held == 1 && e.answered == 1 && e.served == 1);
	/* fail closed: normal again, unknown, the generation is a new one */
	unit_assert(!captive_active(c, now, NULL));
	unit_assert(captive_join_unknown(c));
	unit_assert(captive_join_consistent(c));
	unit_assert(join_gate_kind(c, "example.com", now, NULL) == cgk_none);
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "detect: on, unknown") == buf);
	unit_assert(strstr(buf, "timeout, unknown") != NULL);
	unit_assert(c->join_count[CAPTIVE_JC_TIMEOUT] == 1);
	unit_assert(c->join_count[CAPTIVE_JC_JOINS] == 1);
	unit_assert(c->join_count[CAPTIVE_JC_HELD] == 1);
	unit_assert(c->join_count[CAPTIVE_JC_PROBE_ANSWERED] == 1);
	/* a second end of the same window does nothing */
	unit_assert(!captive_join_end(c, now, seq, cje_open, NULL));
	unit_assert(!captive_join_expire(c, now, NULL, NULL));

	/* the monotonic deadline: a wall clock step back does not lengthen it.
	 * The hold time (3 s) and the slack (1 s) on the monotonic clock */
	join_test_ms = 20000;
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(seq == 2 && !captive_join_unknown(c));
	unit_assert(captive_active(c, now, &g2) && g2 != g1);
	/* the wall clock stepped back an hour: still the deadline of the
	 * monotonic clock ends the gate */
	join_test_ms = 20000 + 3000 + CAPTIVE_JOIN_SLACK_MS - 1;
	unit_assert(captive_active(c, now - 3600, NULL));
	join_test_ms = 20000 + 3000 + CAPTIVE_JOIN_SLACK_MS;
	unit_assert(!captive_active(c, now - 3600, NULL));
	unit_assert(join_gate_kind(c, "example.com", now - 3600, NULL) == cgk_none);
	/* and the wall clock stepped forward ends it too */
	join_test_ms = 30000;
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(captive_active(c, now, NULL));
	unit_assert(!captive_active(c, now + 3600, NULL));
	unit_assert(join_gate_kind(c, "example.com", now + 3600, NULL) == cgk_none);
	/* the window is over by the clock; the timer of worker 0 closes it */
	unit_assert(captive_join_expire(c, now, NULL, NULL) == 0);
	join_test_ms = 30000 + 3000;
	unit_assert(captive_join_expire(c, now, NULL, NULL) == 1);

	/* the open verdict: the window closes, normal, not unknown */
	join_test_ms = 40000;
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(!captive_join_end(c, now, seq + 7, cje_open, NULL));
	unit_assert(captive_join_end(c, now, seq, cje_doh, &e));
	unit_assert(e.why == cje_open);
	unit_assert(!captive_active(c, now, NULL) && !captive_join_unknown(c));
	unit_assert(c->join_count[CAPTIVE_JC_OPEN] == 1);
	unit_assert(captive_join_consistent(c));

	/* a DoH answer while a page is required does not close it */
	seq = captive_join_enter(c, &a, now, 1);
	unit_assert(!captive_join_end(c, now, seq, cje_doh, NULL));
	unit_assert(captive_active(c, now, NULL));
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "detect: join, doh\n") == buf);
	/* a page verdict of open does close it */
	unit_assert(captive_join_end(c, now, seq, cje_open, NULL));
	unit_assert(!captive_active(c, now, NULL));

	/* login: cafe mode with the same generation, 60 s */
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(captive_active(c, now, &g1));
	unit_assert(captive_join_to_cafe(c, now, seq, &e) && e.login);
	unit_assert(captive_current(c, now, &gg, &mode));
	unit_assert(mode == captive_mode_cafe && gg == g1);
	unit_assert(captive_active(c, now + CAPTIVE_LOGIN_SECS - 1, NULL));
	unit_assert(!captive_active(c, now + CAPTIVE_LOGIN_SECS, NULL));
	unit_assert(captive_join_consistent(c));
	unit_assert(c->join_count[CAPTIVE_JC_LOGIN] == 1);
	unit_assert(join_gate_kind(c, "example.com", now, NULL) == cgk_none);
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "login page, would enter cafe mode") != NULL);
	/* the timer finds no window */
	unit_assert(!captive_join_expire(c, now, NULL, NULL));
	(void)captive_leave(c, now);

	/* a hop: a new window replaces the open one, new generation, and the
	 * window of the old one cannot be ended by its number */
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(captive_active(c, now, &g1));
	seq2 = captive_join_enter(c, &a, now, 0);
	unit_assert(seq2 == seq + 1);
	unit_assert(captive_active(c, now, &g2) && g2 != g1);
	unit_assert(!captive_join_end(c, now, seq, cje_open, NULL));
	unit_assert(captive_active(c, now, NULL));
	unit_assert(captive_join_end(c, now, seq2, cje_link_lost, &e));
	unit_assert(e.why == cje_link_lost);
	unit_assert(!captive_join_unknown(c));
	/* a command during a window makes it cafe mode */
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(parse("60 192.0.2.9", &a) == captive_cmd_set);
	(void)captive_set(c, &a, now);
	unit_assert(captive_current(c, now, NULL, &mode) &&
		mode == captive_mode_cafe);
	unit_assert(!captive_join_end(c, now, seq, cje_open, NULL));
	unit_assert(captive_join_consistent(c));
	/* off ends it all */
	unit_assert(captive_leave(c, now) == 1);
	unit_assert(!captive_active(c, now, NULL));
	unit_assert(captive_join_consistent(c));
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(captive_leave(c, now) == 1);
	unit_assert(!captive_active(c, now, NULL) && c->window.open == 0);
	unit_assert(captive_join_consistent(c));

	captive_set_clock(NULL);
	config_delete(cfg);
	captive_delete(c);
}

/** a hold time that is not the default: the deadline, the timer, the words,
 * the time left for a retry of the join probe, and the hint that a window
 * is open (which the reply path of a client reads instead of taking the
 * lock) */
static void
join_hold_test(void)
{
	struct captive* c = captive_create();
	struct config_file* cfg = config_create();
	struct captive_args a;
	struct captive_window_end e;
	time_t now = 100000;
	unsigned int seq;
	char buf[1024];
	unit_show_feature("captive join window hold time");
	unit_assert(c && cfg);
	captive_set_clock(&join_test_clock);
	join_test_ms = 5000;
	unit_assert(config_set_option(cfg, "captive-join-hold:", "7"));
	cfg->captive_join = CFG_CAPTIVE_JOIN_YES;
	captive_join_configure(c, cfg);
	unit_assert(c->join_hold_ms == 7000);
	memset(&a, 0, sizeof(a));
	unit_assert(parse("60 192.0.2.1", &a) == captive_cmd_set);
	a.secs = 0;
	/* no window, no hint: the reply path of a client takes no lock */
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	unit_assert(captive_join_seq_left_ms(c, 1) == -1);

	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 1);
	unit_assert(captive_join_next_ms(c) == 7000);
	unit_assert(captive_join_seq_left_ms(c, seq) == 7000);
	unit_assert(captive_join_seq_left_ms(c, seq + 1) == -1);
	/* the wall clock end is the hold time and a second, rounded up */
	unit_assert(captive_active(c, now + 7, NULL));
	unit_assert(!captive_active(c, now + 8, NULL));
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "join 7.0 s left") != NULL);
	join_test_ms = 5000 + 6000;
	unit_assert(!captive_join_expire(c, now, NULL, NULL));
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "join 1.0 s left") != NULL);
	unit_assert(captive_join_seq_left_ms(c, seq) == 1000);
	/* the gate holds until the hold time is over, not for 3 s */
	unit_assert(join_gate_kind(c, "example.com", now, NULL) == cgk_serve);
	join_test_ms = 5000 + 6999;
	unit_assert(!captive_join_expire(c, now, NULL, NULL));
	unit_assert(captive_active(c, now, NULL));
	join_test_ms = 5000 + 7000;
	unit_assert(captive_join_expire(c, now, &e, NULL));
	unit_assert(e.why == cje_timeout && e.ms == 7000);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	unit_assert(captive_join_seq_left_ms(c, seq) == -1);
	/* the monotonic deadline is the hold time and a second */
	join_test_ms = 20000;
	seq = captive_join_enter(c, &a, now, 0);
	join_test_ms = 20000 + 7000 + CAPTIVE_JOIN_SLACK_MS - 1;
	unit_assert(captive_active(c, now, NULL));
	join_test_ms = 20000 + 7000 + CAPTIVE_JOIN_SLACK_MS;
	unit_assert(!captive_active(c, now, NULL));
	/* the hint stays set until the window is closed, and then clears */
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 1);
	unit_assert(captive_join_expire(c, now, NULL, NULL));
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	unit_assert(captive_join_consistent(c));

	/* a shadow window has the hold time too */
	join_test_ms = 40000;
	cfg->captive_join = CFG_CAPTIVE_JOIN_LOGONLY;
	captive_join_configure(c, cfg);
	seq = captive_join_shadow_open(c, "en0", "192.0.2.1", 0);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 1);
	unit_assert(captive_join_seq_left_ms(c, seq) == 7000);
	join_test_ms = 40000 + 6999;
	unit_assert(join_gate_kind(c, "example.com", now, NULL) == cgk_serve);
	join_test_ms = 40000 + 7000;
	unit_assert(join_gate_kind(c, "example.com", now, NULL) == cgk_none);
	unit_assert(captive_join_expire(c, now, &e, NULL) && e.shadow);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	unit_assert(!captive_active(c, now, NULL));
	captive_set_clock(NULL);
	config_delete(cfg);
	captive_delete(c);
}

/** the state whose window hint the clock below reads, or NULL */
static struct captive* join_hint_state;
/** how often that clock read the hint as clear */
static int join_hint_clear;

/** a clock that reads the window hint as another thread's gate does, with
 * no lock (it runs under the lock of the state, so it may read the hint and
 * nothing else). The state asks the clock when it closes a window and again
 * when it starts the next one: the second read falls between the close of a
 * replaced window and the opening of its successor */
static long long
join_hint_clock(void)
{
	if(join_hint_state && !CAPTIVE_JOIN_WINDOW_HINT(join_hint_state))
		join_hint_clear++;
	return join_test_ms;
}

/** the window hint stays set while a window is replaced by the next: a
 * gate on another thread that reads it in that moment must not take the
 * new network for one with no window */
static void
join_hint_test(void)
{
	struct captive* c = captive_create();
	struct config_file* cfg = config_create();
	struct captive_args a;
	time_t now = 100000;
	unsigned int seq;
	unit_show_feature("captive join window hint over a replaced window");
	unit_assert(c && cfg);
	captive_set_clock(&join_hint_clock);
	join_test_ms = 5000;
	join_hint_state = c;
	cfg->captive_join = CFG_CAPTIVE_JOIN_YES;
	captive_join_configure(c, cfg);
	memset(&a, 0, sizeof(a));
	unit_assert(parse("60 192.0.2.1", &a) == captive_cmd_set);
	a.secs = 0;

	/* the clock does read in that moment: the first window opens from
	 * none, and the hint is clear when its start time is taken */
	join_hint_clear = 0;
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(seq != 0 && join_hint_clear == 1);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 1);
	/* a real window replaces a real one: never clear */
	join_hint_clear = 0;
	unit_assert(captive_join_enter(c, &a, now, 0) == seq + 1);
	unit_assert(join_hint_clear == 0);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 1);
	unit_assert(c->last_end.why == cje_replaced && !c->last_end.shadow);
	unit_assert(captive_join_consistent(c));
	/* an end that is no replace clears it */
	join_hint_state = NULL;
	unit_assert(captive_join_end(c, now, 0, cje_open, NULL));
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	unit_assert(captive_join_consistent(c));

	/* a shadow window replaces a shadow one */
	cfg->captive_join = CFG_CAPTIVE_JOIN_LOGONLY;
	captive_join_configure(c, cfg);
	seq = captive_join_shadow_open(c, "en0", "192.0.2.1", 0);
	unit_assert(seq != 0 && CAPTIVE_JOIN_WINDOW_HINT(c) == 1);
	join_hint_state = c;
	join_hint_clear = 0;
	unit_assert(captive_join_shadow_open(c, "en1", "192.0.2.2", 0) ==
		seq + 1);
	unit_assert(join_hint_clear == 0);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 1);
	unit_assert(c->last_end.why == cje_replaced && c->last_end.shadow);
	unit_assert(captive_join_consistent(c));
	/* a real window replaces a shadow one */
	cfg->captive_join = CFG_CAPTIVE_JOIN_YES;
	captive_join_configure(c, cfg);
	join_hint_clear = 0;
	unit_assert(captive_join_enter(c, &a, now, 0) == seq + 2);
	unit_assert(join_hint_clear == 0);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 1);
	unit_assert(!c->window.shadow && captive_join_consistent(c));
	/* the ends that are no replace clear it: the hold time, a login
	 * verdict, a command that sets cafe mode, captive off */
	join_hint_state = NULL;
	join_test_ms += 3000;
	unit_assert(captive_join_expire(c, now, NULL, NULL));
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(captive_join_to_cafe(c, now, seq, NULL));
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	(void)captive_leave(c, now);
	(void)captive_join_enter(c, &a, now, 0);
	a.secs = 60;
	(void)captive_set(c, &a, now);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	a.secs = 0;
	(void)captive_join_enter(c, &a, now, 0);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 1);
	(void)captive_leave(c, now);
	unit_assert(CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	unit_assert(captive_join_consistent(c));
	captive_set_clock(NULL);
	config_delete(cfg);
	captive_delete(c);
}

/** the network number (J7) and rule J8: what the worker
 * reads to close the idle connections, and what a link that goes away
 * forgets */
static void
join_leave_test(void)
{
	struct captive* c = captive_create();
	struct config_file* cfg = config_create();
	struct captive_args a;
	time_t now = 100000;
	unsigned int n0, seq;
	char buf[1024];
	unit_show_feature("captive join window network number and link loss");
	unit_assert(c && cfg);
	captive_set_clock(&join_test_clock);
	join_test_ms = 5000;
	cfg->captive_join = CFG_CAPTIVE_JOIN_YES;
	captive_join_configure(c, cfg);
	memset(&a, 0, sizeof(a));
	unit_assert(parse("60 192.0.2.1 if=lo0", &a) == captive_cmd_set ||
		parse("60 192.0.2.1", &a) == captive_cmd_set);
	snprintf(a.ifname, sizeof(a.ifname), "lo0");
	a.secs = 0;
	n0 = captive_net_gen(c);
	/* a real window is a new network; a shadow one is not */
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(seq != 0 && captive_net_gen(c) == n0 + 1);
	unit_assert(captive_join_end(c, now, seq, cje_open, NULL));
	unit_assert(captive_net_gen(c) == n0 + 1);
	cfg->captive_join = CFG_CAPTIVE_JOIN_LOGONLY;
	captive_join_configure(c, cfg);
	seq = captive_join_shadow_open(c, "lo0", "192.0.2.1", 0);
	unit_assert(seq != 0 && captive_net_gen(c) == n0 + 1);
	unit_assert(captive_join_end(c, now, seq, cje_open, NULL));
	cfg->captive_join = CFG_CAPTIVE_JOIN_YES;
	captive_join_configure(c, cfg);

	/* no verdict: unknown. A link of another interface does not forget
	 * it, the one of its own interface does, a tunnel (NULL) does */
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(captive_net_gen(c) == n0 + 2);
	unit_assert(captive_join_end(c, now, seq, cje_timeout, NULL));
	unit_assert(captive_join_unknown(c));
	unit_assert(!captive_join_forget(c, now, "en7"));
	unit_assert(captive_join_unknown(c));
	unit_assert(!captive_join_forget(c, now, "lo0"));
	unit_assert(!captive_join_unknown(c));
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "detect: off") == buf);
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(captive_join_end(c, now, seq, cje_timeout, NULL));
	unit_assert(captive_join_unknown(c));
	unit_assert(!captive_join_forget(c, now, NULL));
	unit_assert(!captive_join_unknown(c));

	/* a login verdict is cafe mode with no window: the link of its
	 * interface, or a tunnel, says to end it; another interface does not */
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(captive_join_to_cafe(c, now, seq, NULL));
	unit_assert(captive_active(c, now, NULL));
	unit_assert(!captive_join_forget(c, now, "en7"));
	unit_assert(captive_join_forget(c, now, "lo0"));
	unit_assert(captive_join_forget(c, now, NULL));
	/* an open window is the caller's to end first; the join mode itself
	 * is not cafe mode */
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(!captive_join_forget(c, now, "lo0"));
	unit_assert(captive_join_consistent(c));
	/* after the lease ran out cafe mode is no longer on */
	unit_assert(captive_join_to_cafe(c, now, seq, NULL));
	unit_assert(!captive_join_forget(c, now + CAPTIVE_LOGIN_SECS + 1,
		"lo0"));
	/* cafe mode set by a command (by hand, or by a guard) is not ended
	 * by an edge, nor is one that a shadow window left; a login verdict
	 * that came after it is ended, and a command after that is not */
	{
		struct captive_args b;
		memset(&b, 0, sizeof(b));
		b.secs = 600;
		b.ifindex = a.ifindex;
		snprintf(b.ifname, sizeof(b.ifname), "lo0");
		unit_assert(captive_args_add_server(&b, "192.0.2.53"));
		(void)captive_set(c, &b, now);
		unit_assert(captive_active(c, now, NULL));
		unit_assert(!captive_join_forget(c, now, "lo0"));
		unit_assert(!captive_join_forget(c, now, NULL));
		unit_assert(captive_active(c, now, NULL));
		seq = captive_join_enter(c, &a, now, 0);
		unit_assert(captive_join_to_cafe(c, now, seq, NULL));
		unit_assert(captive_join_forget(c, now, "lo0"));
		(void)captive_set(c, &b, now);
		unit_assert(!captive_join_forget(c, now, "lo0"));
		unit_assert(captive_active(c, now, NULL));
		(void)captive_leave(c, now);
		cfg->captive_join = CFG_CAPTIVE_JOIN_LOGONLY;
		captive_join_configure(c, cfg);
		(void)captive_set(c, &b, now);
		seq = captive_join_shadow_open(c, "lo0", "192.0.2.53", 0);
		unit_assert(seq != 0);
		unit_assert(captive_join_to_cafe(c, now, seq, NULL));
		unit_assert(!captive_join_forget(c, now, "lo0"));
		unit_assert(captive_active(c, now, NULL));
		(void)captive_leave(c, now);
	}
	captive_set_clock(NULL);
	config_delete(cfg);
	captive_delete(c);
}

/** the shadow window: the same words, and nothing of the real state */
static void
join_shadow_test(void)
{
	struct captive* c = captive_create();
	struct config_file* cfg = config_create();
	struct captive_window_end e;
	struct captive_args a;
	time_t now = 100000;
	unsigned int g0, g, seq;
	int sh = 0;
	char buf[1024];
	unit_show_feature("captive join shadow window");
	unit_assert(c && cfg);
	captive_set_clock(&join_test_clock);
	join_test_ms = 9000;
	cfg->captive_join = CFG_CAPTIVE_JOIN_LOGONLY;
	captive_join_configure(c, cfg);
	unit_assert(!captive_join_is_real(c));
	unit_assert(!captive_active(c, now, &g0));

	seq = captive_join_shadow_open(c, "en0", "192.0.2.1", 0);
	unit_assert(seq == 1);
	/* the real state is as before: off, same generation, no scope */
	unit_assert(!captive_active(c, now, &g));
	unit_assert(g == g0);
	unit_assert(c->on == 0 && c->mode == captive_mode_normal);
	unit_assert(c->ifindex == 0 && c->num == 0 && c->until == 0);
	unit_assert(captive_join_consistent(c));
	/* the gate judges, and says it is a shadow */
	unit_assert(join_gate_kind(c, "captive.apple.com", now, &sh) == cgk_probe);
	unit_assert(sh == 1);
	unit_assert(join_gate_kind(c, "example.com", now, &sh) == cgk_serve);
	unit_assert(sh == 1);
	captive_join_note(c, cjn_held);
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "detect: join, waiting\n") == buf);
	unit_assert(strstr(buf, "(log-only, nothing is held)") != NULL);
	unit_assert(strstr(buf, "interface en0") != NULL);
	unit_assert(strstr(buf, "servers 192.0.2.1") != NULL);
	/* a shadow window has no monotonic gate deadline: it is judged by its
	 * hold time and never shuts anything */
	join_test_ms = 9000 + 3000;
	unit_assert(join_gate_kind(c, "example.com", now, NULL) == cgk_none);
	unit_assert(captive_join_expire(c, now, &e, &sh) && sh == 1);
	unit_assert(e.shadow && e.why == cje_timeout);
	unit_assert(!captive_active(c, now, &g) && g == g0);
	/* fail closed is a word of the real window: a shadow is not unknown */
	unit_assert(!captive_join_unknown(c));
	unit_assert(c->join_count[CAPTIVE_JC_TIMEOUT] == 1);
	unit_assert(captive_join_consistent(c));
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "detect: off") == buf);
	unit_assert(strstr(buf, "join: last window (log-only) ended: timeout") != NULL);

	/* login in a shadow: only the words */
	seq = captive_join_shadow_open(c, "en0", "192.0.2.1", 0);
	unit_assert(captive_join_to_cafe(c, now, seq, &e) && e.login && e.shadow);
	unit_assert(!captive_active(c, now, &g) && g == g0);
	unit_assert(c->mode == captive_mode_normal);
	/* open */
	seq = captive_join_shadow_open(c, "en0", "192.0.2.1", 0);
	unit_assert(captive_join_end(c, now, seq, cje_doh, &e) && e.shadow);
	unit_assert(!captive_active(c, now, &g) && g == g0);
	/* a shadow replaces a shadow, and a real window is not replaced */
	seq = captive_join_shadow_open(c, "en0", "192.0.2.1", 0);
	unit_assert(captive_join_shadow_open(c, "en1", "192.0.2.2", 0) == seq+1);
	unit_assert(captive_join_end(c, now, 0, cje_off, NULL));
	memset(&a, 0, sizeof(a));
	unit_assert(parse("60 192.0.2.1", &a) == captive_cmd_set);
	/* cafe mode by a command ends a shadow window, as it ends a real one:
	 * the join probe of the shadow asks the normal upstreams, and in cafe
	 * mode nothing is sent to them */
	seq = captive_join_shadow_open(c, "en0", "192.0.2.1", 0);
	unit_assert(seq != 0 && captive_join_seq_left_ms(c, seq) >= 0);
	unit_assert(captive_set(c, &a, now) == captive_entered);
	unit_assert(!c->window.open && CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	unit_assert(captive_join_seq_left_ms(c, seq) == -1);
	unit_assert(captive_join_next_ms(c) == -1);
	unit_assert(c->last_end.shadow && c->last_end.why == cje_off);
	unit_assert(captive_active(c, now, NULL));
	unit_assert(c->mode == captive_mode_cafe);
	unit_assert(captive_join_consistent(c));
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "join: last window (log-only) ended: off")
		!= NULL);
	unit_assert(captive_leave(c, now));
	a.secs = 0;
	seq = captive_join_enter(c, &a, now, 0);
	unit_assert(captive_join_shadow_open(c, "en1", "192.0.2.2", 0) == 0);
	unit_assert(c->window.seq == seq && !c->window.shadow);
	unit_assert(captive_join_consistent(c));
	/* the number is a separate count of both kinds */
	unit_assert(c->join_seq >= 5);
	captive_set_clock(NULL);
	config_delete(cfg);
	captive_delete(c);
}

/** a login verdict with captive-detect: yes, for a shadow window or after it:
 * entered with a new generation, renewed with the same one; a command's cafe
 * mode and a real window are left alone */
static void
join_detect_login_test(void)
{
	struct captive* c = captive_create();
	struct config_file* cfg = config_create();
	struct captive_window_end e;
	struct captive_args a, b;
	time_t now = 100000;
	unsigned int g0, g1, g;
	char buf[1024];
	unit_show_feature("captive detect login enters cafe mode");
	unit_assert(c && cfg);
	captive_set_clock(&join_test_clock);
	join_test_ms = 9000;
	cfg->captive_join = CFG_CAPTIVE_JOIN_LOGONLY;
	captive_join_configure(c, cfg);
	unit_assert(parse("600 192.0.2.1", &a) == captive_cmd_set);
	unit_assert(parse("600 192.0.2.2 192.0.2.3", &b) == captive_cmd_set);
	a.ifindex = 5;
	snprintf(a.ifname, sizeof(a.ifname), "en0");
	b.ifindex = 6;
	snprintf(b.ifname, sizeof(b.ifname), "en1");
	unit_assert(!captive_active(c, now, &g0) && !captive_join_ours(c, NULL));
	captive_set_scope(c, 1);

	/* in its window: the window ends as login, and says what happened */
	unit_assert(captive_join_shadow_open(c, "en0", "192.0.2.1", 0) != 0);
	unit_assert(captive_detect_login(c, &a, now, &e) == clc_entered);
	unit_assert(e.valid && e.shadow && e.login && e.did == cld_entered);
	unit_assert(captive_active(c, now, &g1) && g1 != g0);
	unit_assert(c->mode == captive_mode_cafe && c->join_cafe);
	unit_assert(c->num == 1 && c->ifindex == 5);
	/* its sockets are bound to the interface of the lease */
	unit_assert(captive_scope_for(c, now, &a.addr[0], a.addrlen[0]) == 5);
	unit_assert(c->until == now + CAPTIVE_LOGIN_SECS);
	unit_assert(!c->window.open && CAPTIVE_JOIN_WINDOW_HINT(c) == 0);
	unit_assert(c->join_count[CAPTIVE_JC_LOGIN] == 1);
	unit_assert(captive_join_consistent(c));
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "join: last window ended: login page, cafe "
		"mode after") != NULL);
	unit_assert(captive_join_ours(c, NULL) && captive_join_ours(c, "en0")
		&& !captive_join_ours(c, "en1"));

	/* renewed: the same generation and the same servers, no window */
	unit_assert(captive_detect_login(c, &b, now+10, &e) == clc_renewed);
	unit_assert(!e.valid);
	unit_assert(captive_active(c, now+69, &g) && g == g1);
	unit_assert(!captive_active(c, now+70, NULL));
	unit_assert(c->num == 1 && c->ifindex == 5);
	/* its lease ran out: still to be cleaned up after, and a login verdict
	 * enters again, with a new generation */
	unit_assert(captive_join_ours(c, "en0"));
	unit_assert(captive_detect_login(c, &b, now+70, &e) == clc_entered);
	unit_assert(captive_active(c, now+70, &g) && g != g1);
	unit_assert(c->num == 2 && c->ifindex == 6);
	unit_assert(captive_leave(c, now+70) && !captive_join_ours(c, NULL));
	unit_assert(captive_join_consistent(c));

	/* it cannot be entered: only the window ends */
	unit_assert(captive_join_shadow_open(c, "en0", "none", 0) != 0);
	unit_assert(captive_detect_login(c, NULL, now, &e) == clc_none);
	unit_assert(e.valid && e.login && e.did == cld_could_not);
	unit_assert(!captive_active(c, now, NULL) && !captive_join_ours(c, NULL));
	captive_join_status(c, now, buf, sizeof(buf));
	unit_assert(strstr(buf, "login page, cafe mode was not entered") !=
		NULL);
	unit_assert(captive_detect_login(c, NULL, now, &e) == clc_none);
	unit_assert(!e.valid);

	/* a command took it over: no verdict changes it */
	unit_assert(captive_detect_login(c, &a, now, &e) == clc_entered);
	unit_assert(captive_set(c, &a, now) == captive_renewed);
	unit_assert(!captive_join_ours(c, NULL));
	unit_assert(captive_detect_login(c, &b, now, &e) == clc_none);
	unit_assert(c->num == 1 && c->until == now + 600);
	unit_assert(captive_leave(c, now));
	/* a real window has its own way */
	(void)captive_join_enter(c, &a, now, 0);
	unit_assert(!captive_join_ours(c, NULL));
	unit_assert(captive_detect_login(c, &b, now, &e) == clc_none);
	unit_assert(!e.valid && c->window.open && c->mode == captive_mode_join);
	captive_set_clock(NULL);
	config_delete(cfg);
	captive_delete(c);
}

/** the pieces of the join window */
static void
join_test(void)
{
	join_options_test();
	join_machine_test();
	join_hold_test();
	join_hint_test();
	join_leave_test();
	join_shadow_test();
	join_detect_login_test();
}

/** the join trigger */
static void
trigger_test(void)
{
	trigger_kind_test();
	trigger_opt114_test();
	trigger_lease_test();
	trigger_misc_test();
	trigger_config_test();
#ifdef USE_CAPTIVE_ROUTE
	trigger_rtm_test();
#ifdef __APPLE__
	trigger_rtm_real_test();
#endif
#endif
	trigger_command_test();
	trigger_engine_test();
	trigger_leave_test();
}

/* ---- the login page detector (services/captive_detect.c) ---- */

/** judge a copy of the bytes that is exactly as long as they are, so that
 * a read past the end is seen by an address sanitizer */
static enum captive_page_verdict
page_judge(const char* s, size_t len, enum captive_page_end end,
	const char* expect, int* status)
{
	struct captive_page_expect ex;
	enum captive_page_verdict v;
	uint8_t* b = (uint8_t*)malloc(len?len:1);
	unit_assert(b);
	unit_assert(captive_detect_parse_expect(expect, &ex) == NULL);
	if(len) memmove(b, s, len);
	v = captive_page_judge(b, len, end, &ex, status);
	unit_assert(end == cpe_more || v != cpv_undecided);
	free(b);
	return v;
}

/** a whole answer (a string): the verdict and the status */
static void
page_is(const char* s, enum captive_page_end end, const char* expect,
	enum captive_page_verdict want, int want_status)
{
	int status = -1;
	enum captive_page_verdict v = page_judge(s, strlen(s), end, expect,
		&status);
	if(v != want || status != want_status)
		printf("page '%s' end %d expect '%s': got %s %d, want %s %d\n",
			s, (int)end, expect, captive_page_verdict_str(v),
			status, captive_page_verdict_str(want), want_status);
	unit_assert(v == want);
	unit_assert(status == want_status);
}

/** feed an answer byte by byte: undecided until decided_at bytes are there,
 * then the verdict, which more bytes do not change */
static void
page_split(const char* s, size_t len, const char* expect, size_t decided_at,
	enum captive_page_verdict want, int want_status)
{
	size_t i;
	int status;
	for(i=0; i<=len; i++) {
		enum captive_page_verdict v = page_judge(s, i, cpe_more,
			expect, &status);
		if(v != (i < decided_at ? cpv_undecided : want))
			printf("split at %d of %d: got %s\n", (int)i, (int)len,
				captive_page_verdict_str(v));
		unit_assert(v == (i < decided_at ? cpv_undecided : want));
		if(i >= decided_at)
			unit_assert(status == want_status);
	}
}

/** the rows of the verdict */
static void
detect_verdict_test(void)
{
	const char* ok = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
		"Content-Length: 20\r\n\r\n<TITLE>Success</TITL";
	const char* chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
		"\r\n6\r\nxxxSuc\r\n4;ext=1\r\ncess\r\n0\r\nT: v\r\n\r\n";
	const char* portal = "HTTP/1.1 302 Found\r\nLocation: "
		"http://198.51.100.1/login?mac=0\r\nContent-Length: 0\r\n\r\n";
	const enum captive_page_end ends[] = {cpe_closed, cpe_reset,
		cpe_deadline, cpe_full};
	size_t i;
	unit_show_feature("captive detect verdict");
	/* the expected answer */
	page_is(ok, cpe_more, "200 Success", cpv_open, 200);
	page_is(ok, cpe_closed, "200 Success", cpv_open, 200);
	page_is(ok, cpe_more, "200", cpv_open, 200);
	page_split(ok, strlen(ok), "200 Success", strlen(ok), cpv_open, 200);
	page_is(chunked, cpe_more, "200 Success", cpv_open, 200);
	page_split(chunked, strlen(chunked), "200 Success", strlen(chunked),
		cpv_open, 200);
	/* no length: complete when the server closes, not before */
	page_is("HTTP/1.0 200 OK\r\n\r\nSuccess", cpe_more, "200 Success",
		cpv_undecided, 200);
	page_is("HTTP/1.0 200 OK\r\n\r\nSuccess", cpe_closed, "200 Success",
		cpv_open, 200);
	page_is("HTTP/1.0 200 OK\r\n\r\nSuccess", cpe_reset, "200 Success",
		cpv_none, 200);
	page_is("HTTP/1.0 200 OK\r\n\r\nSuccess", cpe_deadline, "200 Success",
		cpv_none, 200);
	/* another 200: a login page */
	page_is("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", cpe_more,
		"200 Success", cpv_login, 200);
	page_is("HTTP/1.1 200 OK\r\n\r\nhello", cpe_closed, "200 Success",
		cpv_login, 200);
	page_is("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", cpe_more,
		"200 Success", cpv_login, 200);
	page_is("HTTP/1.1 200 OK\r\n\r\n", cpe_closed, "200 Success",
		cpv_login, 200);
	page_is("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
		"0\r\n\r\n", cpe_more, "200 Success", cpv_login, 200);
	page_is(ok, cpe_more, "204", cpv_login, 200);
	/* the text counts in the body only, and its case counts */
	page_is("HTTP/1.1 200 Success\r\nX: Success\r\nContent-Length: 2\r\n"
		"\r\nno", cpe_more, "200 Success", cpv_login, 200);
	page_is("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nsuccess",
		cpe_more, "200 Success", cpv_login, 200);
	/* bytes after the answer are no part of it */
	page_is("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nnoSuccess",
		cpe_more, "200 Success", cpv_login, 200);
	/* a redirect and 511: at the status line, whatever follows */
	page_split(portal, strlen(portal), "200 Success",
		strlen("HTTP/1.1 302 Found\r\n"), cpv_login, 302);
	for(i=300; i<=308; i++) {
		char line[32];
		snprintf(line, sizeof(line), "HTTP/1.1 %d x\r\n", (int)i);
		page_is(line, cpe_more, "200", cpv_login, (int)i);
	}
	for(i=0; i<sizeof(ends)/sizeof(ends[0]); i++) {
		page_is("HTTP/1.1 302 Found\r\n", ends[i], "200 Success",
			cpv_login, 302);
		page_is("HTTP/1.1 302\n", ends[i], "200", cpv_login, 302);
		page_is("HTTP/1.1 511 Network Authentication Required\r\nX",
			ends[i], "200 Success", cpv_login, 511);
		page_is("HTTP/1.1 302 Found\r\nContent-Length: -1\r\n\r\n",
			ends[i], "200 Success", cpv_login, 302);
		/* the status line is not all there */
		page_is("HTTP/1.1 302 Found", ends[i], "200", cpv_none, 0);
		/* a 200 that is cut off */
		page_is("HTTP/1.1 200 OK\r\nContent-Le", ends[i],
			"200 Success", ends[i] == cpe_full ? cpv_login :
			cpv_none, 200);
		page_is("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhello",
			ends[i], "200 Success", ends[i] == cpe_full ?
			cpv_login : cpv_none, 200);
		page_is("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
			"5\r\nhello\r\n", ends[i], "200 Success", ends[i] ==
			cpe_full ? cpv_login : cpv_none, 200);
		/* the text is there, but not the end: not known */
		page_is("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nSuccess",
			ends[i], "200 Success", cpv_none, 200);
		page_is("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhello",
			ends[i], "200", cpv_none, 200);
		/* nothing, no HTTP, another status */
		page_is("", ends[i], "200 Success", cpv_none, 0);
		page_is("<html>login</html>\n", ends[i], "200", cpv_none, 0);
		page_is("SSH-2.0-x\r\n", ends[i], "200", cpv_none, 0);
		page_is("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
			ends[i], "200 Success", cpv_none, 404);
		page_is("HTTP/1.1 503 x\r\n\r\n", ends[i], "200", cpv_none, 503);
		page_is("HTTP/1.1 407 x\r\n\r\n", ends[i], "200", cpv_none, 407);
		page_is("HTTP/1.1 204 x\r\n\r\n", ends[i], "200", cpv_none, 204);
		page_is("HTTP/1.1 206 x\r\n\r\n", ends[i], "200", cpv_none, 206);
	}
	page_is("", cpe_more, "200", cpv_undecided, 0);
	page_is("HTTP/1.1 404 Not Found\r\n", cpe_more, "200", cpv_none, 404);
	/* an expected status that is no 200 comes first */
	page_is("HTTP/1.1 204 No Content\r\n\r\n", cpe_more, "204", cpv_open,
		204);
	page_is("HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n",
		cpe_more, "204", cpv_open, 204);
	page_is("HTTP/1.1 304 x\r\nContent-Length: 9\r\n\r\n", cpe_more,
		"304", cpv_open, 304);
	page_is("HTTP/1.1 204 No Content\r\n", cpe_more, "204", cpv_undecided,
		204);
	page_is("HTTP/1.1 204 No Content\r\n", cpe_reset, "204", cpv_none,
		204);
	page_split(portal, strlen(portal), "302", strlen(portal), cpv_open,
		302);
	page_is(portal, cpe_more, "302 text", cpv_login, 302);
	page_is(portal, cpe_more, "301", cpv_login, 302);
	page_is("HTTP/1.1 302 Found\r\n", cpe_reset, "302", cpv_none, 302);
	page_is("HTTP/1.1 511 x\r\nContent-Length: 0\r\n\r\n", cpe_more, "511",
		cpv_open, 511);
	page_is("HTTP/1.1 404 x\r\nContent-Length: 2\r\n\r\nno", cpe_more,
		"404 yes", cpv_none, 404);
	page_is("HTTP/1.1 404 x\r\nContent-Length: 3\r\n\r\nyes", cpe_more,
		"404 yes", cpv_open, 404);
	/* 1xx answers are skipped */
	page_is("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 302 x\r\n", cpe_more,
		"200", cpv_login, 302);
	page_is("HTTP/1.1 103 Early\r\nLink: x\r\n\r\nHTTP/1.1 100 C\r\n\r\n"
		"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nSuccess", cpe_more,
		"200 Success", cpv_open, 200);
	page_is("HTTP/1.1 100 Continue\r\n\r\n", cpe_more, "200",
		cpv_undecided, 0);
	page_is("HTTP/1.1 100 Continue\r\n\r\n", cpe_closed, "200", cpv_none,
		0);
}

/** what a hostile network can send */
static void
detect_hostile_test(void)
{
	/* a Content-Length that is none, or two that differ */
	const char* const bad[] = {"-1", "-0", "+5", "5x", "", " ", "5, 5",
		"0x5", "5\r\nContent-Length: 6", "6\r\nX: y\r\ncontent-length: 5",
		"5\r\nContent-Length: ", NULL};
	const char* const huge[] = {"18446744073709551616",
		"18446744073709551621", "4294967301", "9223372036854775807",
		"99999999999999999999999999999999999999999999999999", NULL};
	const char* const badchunk[] = {"\r\n", "-5\r\nhello\r\n",
		"x\r\n", "5\r\nhelloX\r\n0\r\n\r\n", " 5\r\nhello\r\n",
		"0x5\r\nhello\r\n", ";5\r\n", NULL};
	const char* const hugechunk[] = {"FFFFFFFFFFFFFFFF\r\nhello",
		"10000000000000005\r\nhello\r\n0\r\n\r\n",
		"ffffffffffffffffffffffffffffffffffff\r\nhello", NULL};
	const char nul[] = "HTTP/1.1 200 OK\r\nX: a\0b\r\nContent-Length: 11"
		"\r\n\r\na\0b\0Success";
	char s[CAPTIVE_DETECT_BUF+1];
	size_t n, i;
	int status, r;
	unit_show_feature("captive detect hostile answers");
	for(i=0; bad[i]; i++) {
		snprintf(s, sizeof(s), "HTTP/1.1 200 OK\r\nContent-Length: %s"
			"\r\n\r\nhello", bad[i]);
		page_is(s, cpe_more, "200 Success", cpv_none, 200);
		page_is(s, cpe_closed, "200", cpv_none, 200);
	}
	/* twice the same is one */
	page_is("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length:  2 "
		"\r\n\r\nno", cpe_more, "200 Success", cpv_login, 200);
	for(i=0; huge[i]; i++) {
		snprintf(s, sizeof(s), "HTTP/1.1 200 OK\r\nContent-Length: %s"
			"\r\n\r\nhello", huge[i]);
		page_is(s, cpe_more, "200 Success", cpv_undecided, 200);
		page_is(s, cpe_closed, "200 Success", cpv_none, 200);
		page_is(s, cpe_full, "200 Success", cpv_login, 200);
	}
	for(i=0; badchunk[i]; i++) {
		snprintf(s, sizeof(s), "HTTP/1.1 200 OK\r\nTransfer-Encoding: "
			"chunked\r\n\r\n%s", badchunk[i]);
		page_is(s, cpe_more, "200 Success", cpv_none, 200);
	}
	for(i=0; hugechunk[i]; i++) {
		snprintf(s, sizeof(s), "HTTP/1.1 200 OK\r\nTransfer-Encoding: "
			"chunked\r\n\r\n%s", hugechunk[i]);
		page_is(s, cpe_more, "200 hello", cpv_undecided, 200);
		page_is(s, cpe_closed, "200 hello", cpv_none, 200);
	}
	/* the chunks win over a length, the case of the word is any */
	page_is("HTTP/1.1 200 OK\r\nContent-Length: 1\r\ntransfer-encoding: "
		"gzip, Chunked\r\n\r\n7\r\nSuccess\r\n0\r\n\r\n", cpe_more,
		"200 Success", cpv_open, 200);
	/* NUL bytes are bytes */
	page_split(nul, sizeof(nul)-1, "200 Success", sizeof(nul)-1, cpv_open,
		200);
	r = (int)page_judge("HTTP/1.1 200\0OK\r\n\r\n", 18, cpe_closed, "200",
		&status);
	unit_assert(r == (int)cpv_none && status == 0);
	/* bare LF ends a line, a folded line is no header of its own */
	page_is("HTTP/1.1 200 OK\nContent-Length: 7\n\nSuccess", cpe_more,
		"200 Success", cpv_open, 200);
	page_is("HTTP/1.1 200 OK\r\nX: y\r\n Content-Length: 1\r\n"
		"Content-Length: 7\r\n\r\nSuccess", cpe_more, "200 Success",
		cpv_open, 200);
	/* status lines that are none */
	page_is("HTTP/1.1 20\r\n", cpe_more, "200", cpv_none, 0);
	page_is("HTTP/1.1 2000 OK\r\n", cpe_more, "200", cpv_none, 0);
	page_is("HTTP/1.1 999 OK\r\n", cpe_more, "200", cpv_none, 0);
	page_is("HTTP/1.1 000 OK\r\n", cpe_more, "200", cpv_none, 0);
	page_is("HTTP/1.1  302 OK\r\n", cpe_more, "200", cpv_none, 0);
	page_is("HTTP/11 302 OK\r\n", cpe_more, "200", cpv_none, 0);
	page_is("HTTP/1.1 -02 OK\r\n", cpe_more, "200", cpv_none, 0);
	page_is("\r\n\r\n", cpe_more, "200", cpv_none, 0);
	page_is("\n", cpe_more, "200", cpv_none, 0);
	/* one line that fills the buffer */
	memset(s, 'A', sizeof(s));
	s[CAPTIVE_DETECT_BUF] = 0;
	r = (int)page_judge(s, CAPTIVE_DETECT_BUF, cpe_full, "200", &status);
	unit_assert(r == (int)cpv_none && status == 0);
	memmove(s, "HTTP/1.1 302 ", 13);
	r = (int)page_judge(s, CAPTIVE_DETECT_BUF, cpe_full, "200", &status);
	unit_assert(r == (int)cpv_none && status == 0);
	/* a header line that does, and a page that does */
	memmove(s, "HTTP/1.1 200 OK\r\nX: ", 20);
	r = (int)page_judge(s, CAPTIVE_DETECT_BUF, cpe_full, "200 Success",
		&status);
	unit_assert(r == (int)cpv_login && status == 200);
	memmove(s, "HTTP/1.1 200 OK\r\n\r\n", 19);
	r = (int)page_judge(s, CAPTIVE_DETECT_BUF, cpe_full, "200 Success",
		&status);
	unit_assert(r == (int)cpv_login && status == 200);
	memmove(s+CAPTIVE_DETECT_BUF-7, "Success", 7);
	r = (int)page_judge(s, CAPTIVE_DETECT_BUF, cpe_full, "200 Success",
		&status);
	unit_assert(r == (int)cpv_none && status == 200);
	/* an answer that ends with the last byte of the buffer is complete */
	n = (size_t)snprintf(s, sizeof(s), "HTTP/1.1 200 OK\r\n"
		"Content-Length: %d\r\n\r\n", CAPTIVE_DETECT_BUF-41);
	unit_assert(n == 41);
	memset(s+n, 'A', CAPTIVE_DETECT_BUF-n);
	memmove(s+n, "Success", 7);
	r = (int)page_judge(s, CAPTIVE_DETECT_BUF, cpe_full, "200 Success",
		&status);
	unit_assert(r == (int)cpv_open && status == 200);
	/* many one byte chunks */
	n = (size_t)snprintf(s, sizeof(s), "HTTP/1.1 200 OK\r\n"
		"Transfer-Encoding: chunked\r\n\r\n");
	for(i=0; n+6 <= CAPTIVE_DETECT_BUF; i++) {
		memmove(s+n, "1\r\nS\r\n", 6);
		n += 6;
	}
	r = (int)page_judge(s, n, cpe_full, "200 Success", &status);
	unit_assert(r == (int)cpv_login);
	r = (int)page_judge(s, n, cpe_full, "200 SSSSSSSS", &status);
	unit_assert(r == (int)cpv_none);
	/* any bytes at all: no crash, and a verdict at the end */
	for(i=0; i<20000; i++) {
		static const char* const part[] = {"HTTP/1.1 200 OK\r\n",
			"HTTP/1.1 100 C\r\n", "\r\n", "\n", "Content-Length: 5",
			"Transfer-Encoding: chunked\r\n", "5\r\n", "0\r\n", ":",
			"Success", "\r", " ", "ffffffff", "9999999999"};
		n = 0;
		while(n < 200 && random()%16 != 0) {
			const char* p = part[random()%
				(sizeof(part)/sizeof(part[0]))];
			if(random()%8 == 0)
				s[n++] = (char)(random()&0xff);
			memmove(s+n, p, strlen(p));
			n += strlen(p);
		}
		(void)page_judge(s, n, cpe_more, "200 Success", &status);
		(void)page_judge(s, n, cpe_closed, "200 Success", &status);
	}
}

/** captive-detect-url and captive-detect-expect */
static void
detect_parse_test(void)
{
	const char* const bad[] = {"", "http://", "https://example.com/",
		"HTTPS://example.com/", "ftp://example.com/", "example.com",
		"http:/example.com", "http:///path", "http://:80/",
		"http://example.com:/", "http://example.com:0/",
		"http://example.com:65536/", "http://example.com:99999999999/",
		"http://example.com:8x/", "http://example.com:-1/",
		"http://user@example.com/", "http://user:pw@example.com/",
		"http://[2001:db8::1]/", "http://example.com/a b",
		"http://example.com/a\r\nX: y", "http://example.com/\x7f",
		"http://example.com/\xc3\xa9", "http://exa mple.com/",
		"http://example.com/#top", "http://example..com/",
		"http://.example.com/", "http://./", "http://example.com?x",
		"http://192.0.2/", "http://192.0.2.256/", "http://1/",
		"http://192.0.2.1.5/", "http://192.0.2.1./",
		"http://0.0.0.0/", "http://224.0.0.1/",
		"http://exam\\ple.com/", "http://*.example.com/", NULL};
	const char* const badex[] = {"", " ", "Success", "20", "2000",
		"200Success", "100", "099", "600", "-200", "200\tx", "204 x",
		"304 x", NULL};
	struct captive_page_url u;
	struct captive_page_expect ex;
	struct config_file* cfg = config_create();
	char s[CAPTIVE_DETECT_URL_MAX+64];
	const char* why;
	char* v = NULL;
	int i;
	unit_show_feature("captive detect options");
	unit_assert(cfg);
	unit_assert(!captive_detect_parse_url("http://example.com", &u));
	unit_assert(strcmp(u.host, "example.com") == 0 && u.port == 80);
	unit_assert(strcmp(u.path, "/") == 0 && !u.literal);
	unit_assert(u.namelen == 13);
	unit_assert(ntohs(u.addr.sin_port) == 80);
	unit_assert(!captive_detect_parse_url(
		"HTTP://Www.Example.com:8080/a/b.html?q=1&r=%20", &u));
	unit_assert(strcmp(u.host, "Www.Example.com") == 0 && u.port == 8080);
	unit_assert(strcmp(u.path, "/a/b.html?q=1&r=%20") == 0);
	unit_assert(!captive_detect_parse_url("http://192.0.2.80:81/x", &u));
	unit_assert(u.literal && u.port == 81 &&
		u.addr.sin_addr.s_addr == inet_addr("192.0.2.80") &&
		ntohs(u.addr.sin_port) == 81);
	for(i=0; bad[i]; i++) {
		why = captive_detect_parse_url(bad[i], &u);
		if(!why) printf("url '%s' was taken\n", bad[i]);
		unit_assert(why && why[0]);
	}
	/* https says why */
	unit_assert(strstr(captive_detect_parse_url("https://example.com/",
		NULL), "https") != NULL);
	/* the longest URL, and one more */
	memset(s, 'a', sizeof(s));
	memmove(s, "http://example.com/", 19);
	s[CAPTIVE_DETECT_URL_MAX] = 0;
	unit_assert(!captive_detect_parse_url(s, &u));
	unit_assert(strlen(u.path) == CAPTIVE_DETECT_URL_MAX-18);
	s[CAPTIVE_DETECT_URL_MAX] = 'a';
	s[CAPTIVE_DETECT_URL_MAX+1] = 0;
	unit_assert(captive_detect_parse_url(s, &u) != NULL);
	/* expect */
	unit_assert(!captive_detect_parse_expect("200", &ex));
	unit_assert(ex.status == 200 && ex.text[0] == 0);
	unit_assert(!captive_detect_parse_expect("200 ", &ex));
	unit_assert(ex.status == 200 && ex.text[0] == 0);
	unit_assert(!captive_detect_parse_expect("204", &ex));
	unit_assert(ex.status == 204);
	unit_assert(!captive_detect_parse_expect("200  All is well ", &ex));
	unit_assert(strcmp(ex.text, "All is well ") == 0);
	for(i=0; badex[i]; i++)
		unit_assert(captive_detect_parse_expect(badex[i], &ex) != NULL);
	memset(s, 'a', sizeof(s));
	memmove(s, "200 ", 4);
	s[4+CAPTIVE_DETECT_TEXT_MAX] = 0;
	unit_assert(!captive_detect_parse_expect(s, &ex));
	s[4+CAPTIVE_DETECT_TEXT_MAX] = 'a';
	s[5+CAPTIVE_DETECT_TEXT_MAX] = 0;
	unit_assert(captive_detect_parse_expect(s, &ex) != NULL);
	/* the options */
	unit_assert(cfg->captive_detect == CFG_CAPTIVE_JOIN_NO);
	unit_assert(!cfg->captive_detect_url && !cfg->captive_detect_expect);
	unit_assert(!config_set_option(cfg, "captive-detect:", "maybe"));
	unit_assert(cfg->captive_detect == CFG_CAPTIVE_JOIN_NO);
	unit_assert(config_set_option(cfg, "captive-detect:", "yes"));
	unit_assert(cfg->captive_detect == CFG_CAPTIVE_JOIN_YES);
	unit_assert(config_get_option_collate(cfg, "captive-detect", &v) == 0);
	unit_assert(strcmp(v, "yes") == 0);
	free(v);
	/* the join window has the same words, and still refuses this one */
	unit_assert(!config_set_option(cfg, "captive-join:", "yes"));
	unit_assert(cfg->captive_join == CFG_CAPTIVE_JOIN_NO);
	unit_assert(config_set_option(cfg, "captive-detect:", "log-only"));
	unit_assert(cfg->captive_detect == CFG_CAPTIVE_JOIN_LOGONLY);
	unit_assert(!config_set_option(cfg, "captive-detect-url:",
		"https://example.com/"));
	unit_assert(!cfg->captive_detect_url);
	unit_assert(config_set_option(cfg, "captive-detect-url:",
		"http://example.com/"));
	unit_assert(config_set_option(cfg, "captive-detect-url:",
		"http://example.com/2"));
	unit_assert(!config_set_option(cfg, "captive-detect-expect:", "x"));
	unit_assert(config_set_option(cfg, "captive-detect-expect:",
		"200 Success"));
	unit_assert(config_get_option_collate(cfg, "captive-detect", &v) == 0);
	unit_assert(strcmp(v, "log-only") == 0);
	free(v);
	unit_assert(config_get_option_collate(cfg, "captive-detect-url", &v)
		== 0);
	unit_assert(strcmp(v, "http://example.com/2") == 0);
	free(v);
	unit_assert(config_get_option_collate(cfg, "captive-detect-expect",
		&v) == 0);
	unit_assert(strcmp(v, "200 Success") == 0);
	free(v);
	config_delete(cfg);
}

/** store a record of the test host in the cache
 * @param rdata: 4 bytes for A, a name as text for CNAME. */
static void
detect_store(struct rrset_cache* cache, struct alloc_cache* alloc,
	const char* owner, uint16_t type, const char* rdata, time_t ttl,
	enum sec_status sec)
{
	struct ub_packed_rrset_key* k = alloc_special_obtain(alloc);
	struct packed_rrset_data* d;
	struct rrset_ref ref;
	uint8_t name[256], rd[256];
	size_t namelen = sizeof(name), rdlen = sizeof(rd);
	unit_assert(k);
	unit_assert(sldns_str2wire_dname_buf(owner, name, &namelen) == 0);
	if(type == LDNS_RR_TYPE_A) {
		memmove(rd, rdata, 4);
		rdlen = 4;
	} else	unit_assert(sldns_str2wire_dname_buf(rdata, rd, &rdlen) == 0);
	k->rk.dname = memdup(name, namelen);
	k->rk.dname_len = namelen;
	k->rk.type = htons(type);
	k->rk.rrset_class = htons(LDNS_RR_CLASS_IN);
	k->rk.flags = 0;
	k->entry.hash = rrset_key_hash(&k->rk);
	d = (struct packed_rrset_data*)calloc(1, sizeof(*d)+sizeof(size_t)+
		sizeof(uint8_t*)+sizeof(time_t)+2+rdlen);
	unit_assert(k->rk.dname && d);
	d->ttl = ttl;
	d->count = 1;
	d->security = sec;
	d->trust = rrset_trust_ans_noAA;
	d->rr_len = (size_t*)((uint8_t*)d + sizeof(*d));
	d->rr_len[0] = 2 + rdlen;
	packed_rrset_ptr_fixup(d);
	d->rr_ttl[0] = ttl;
	sldns_write_uint16(d->rr_data[0], (uint16_t)rdlen);
	memmove(d->rr_data[0]+2, rd, rdlen);
	k->entry.data = d;
	ref.key = k;
	ref.id = k->id;
	(void)rrset_cache_update(cache, &ref, alloc, 0);
}

/** the address of a host in the cache, as text, "" if none */
static const char*
detect_addr(struct rrset_cache* cache, const char* host)
{
	static char s[32];
	uint8_t name[256];
	size_t len = sizeof(name);
	struct sockaddr_in a;
	memset(&a, 0, sizeof(a));
	unit_assert(sldns_str2wire_dname_buf(host, name, &len) == 0);
	s[0] = 0;
	if(captive_detect_cached_addr(cache, name, len, &a))
		unit_assert(inet_ntop(AF_INET, &a.sin_addr, s,
			(socklen_t)sizeof(s)) != NULL);
	return s;
}

/** the address of the test host from the cache */
static void
detect_cache_test(void)
{
	struct config_file* cfg = config_create();
	struct alloc_cache alloc;
	struct rrset_cache* cache;
	time_t now = time(NULL);
	char a[64], b[64];
	int i;
	unit_show_feature("captive detect cached address");
	unit_assert(cfg);
	config_auto_slab_values(cfg);
	alloc_init(&alloc, NULL, 1);
	cache = rrset_cache_create(cfg, &alloc);
	unit_assert(cache);
	unit_assert(strcmp(detect_addr(cache, "www.example.com"), "") == 0);
	detect_store(cache, &alloc, "www.example.com", LDNS_RR_TYPE_A,
		"\300\000\002\001", now+100, sec_status_unchecked);
	unit_assert(strcmp(detect_addr(cache, "WWW.example.com"),
		"192.0.2.1") == 0);
	/* expired counts */
	detect_store(cache, &alloc, "old.example.com", LDNS_RR_TYPE_A,
		"\300\000\002\002", 1000, sec_status_secure);
	unit_assert(strcmp(detect_addr(cache, "old.example.com"),
		"192.0.2.2") == 0);
	/* through CNAMEs, expired too */
	detect_store(cache, &alloc, "alias.example.com", LDNS_RR_TYPE_CNAME,
		"mid.corp.test", 1000, sec_status_unchecked);
	unit_assert(strcmp(detect_addr(cache, "alias.example.com"), "") == 0);
	detect_store(cache, &alloc, "mid.corp.test", LDNS_RR_TYPE_CNAME,
		"old.example.com", now+5, sec_status_unchecked);
	unit_assert(strcmp(detect_addr(cache, "alias.example.com"),
		"192.0.2.2") == 0);
	/* a bogus record, and an address that is none, are passed over */
	detect_store(cache, &alloc, "bogus.example.com", LDNS_RR_TYPE_A,
		"\300\000\002\003", now+100, sec_status_bogus);
	unit_assert(strcmp(detect_addr(cache, "bogus.example.com"), "") == 0);
	detect_store(cache, &alloc, "bogusc.example.com", LDNS_RR_TYPE_CNAME,
		"www.example.com", now+100, sec_status_bogus);
	unit_assert(strcmp(detect_addr(cache, "bogusc.example.com"), "") == 0);
	detect_store(cache, &alloc, "zero.example.com", LDNS_RR_TYPE_A,
		"\000\000\000\000", now+100, sec_status_unchecked);
	unit_assert(strcmp(detect_addr(cache, "zero.example.com"), "") == 0);
	/* a loop and a long chain end */
	detect_store(cache, &alloc, "loop.example.com", LDNS_RR_TYPE_CNAME,
		"loop.example.com", now+100, sec_status_unchecked);
	unit_assert(strcmp(detect_addr(cache, "loop.example.com"), "") == 0);
	for(i=0; i<=CAPTIVE_DETECT_CNAMES; i++) {
		snprintf(a, sizeof(a), "c%d.example.com", i);
		snprintf(b, sizeof(b), "c%d.example.com", i+1);
		detect_store(cache, &alloc, a, LDNS_RR_TYPE_CNAME, b, now+100,
			sec_status_unchecked);
	}
	detect_store(cache, &alloc, b, LDNS_RR_TYPE_A, "\300\000\002\004",
		now+100, sec_status_unchecked);
	unit_assert(strcmp(detect_addr(cache, "c0.example.com"), "") == 0);
	unit_assert(strcmp(detect_addr(cache, "c1.example.com"),
		"192.0.2.4") == 0);
	rrset_cache_delete(cache);
	alloc_clear(&alloc);
	config_delete(cfg);
}

/** what the connect of the detector was asked for, and what it returns */
static struct {
	/** calls */
	int num;
	/** the interface of the last one */
	unsigned int ifindex;
	/** the descriptor to return */
	int fd;
	/** the verdicts */
	int verdicts;
	/** the last one */
	struct captive_detect_result r;
} detect_fake;

/** the connect of the detector */
static int
detect_fake_connect(struct sockaddr_storage* addr, socklen_t ATTR_UNUSED(len),
	unsigned int ifindex)
{
	unit_assert(addr->ss_family == AF_INET);
	detect_fake.num++;
	detect_fake.ifindex = ifindex;
	return detect_fake.fd;
}

/** the verdict of the detector */
static void
detect_fake_verdict(void* ATTR_UNUSED(arg), const struct captive_detect_result* r)
{
	detect_fake.verdicts++;
	memmove(&detect_fake.r, r, sizeof(*r));
}

/** a detector with these options, on a base */
static struct captive_detect*
detect_make(struct comm_base* base, struct config_file* cfg, const char* url)
{
	struct captive_detect* d;
	unit_assert(config_set_option(cfg, "captive-detect-url:", url));
	unit_assert(config_set_option(cfg, "captive-detect-expect:",
		"200 Success"));
	memset(&detect_fake, 0, sizeof(detect_fake));
	detect_fake.fd = -1;
	d = captive_detect_create(base, cfg, NULL, detect_fake_connect,
		detect_fake_verdict, NULL);
	unit_assert(d);
	return d;
}

/** the interface that the request is bound to */
static void
detect_scope_test(struct comm_base* base, struct config_file* cfg)
{
	struct captive_detect* d;
	unit_show_feature("captive detect scope");
	cfg->captive_scope = 1;
	d = detect_make(base, cfg, "http://192.0.2.80/");
	/* could not be bound, no time for a retry */
	captive_detect_start(d, 7, "en0", 5, 1000);
	unit_assert(detect_fake.num == 1 && detect_fake.ifindex == 5);
	unit_assert(detect_fake.verdicts == 1 && !captive_detect_busy(d, NULL));
	unit_assert(detect_fake.r.verdict == cpv_none && detect_fake.r.seq == 7
		&& strcmp(detect_fake.r.ifname, "en0") == 0);
	/* an interface that is not known: never sent the normal way */
	captive_detect_start(d, 8, "en9", 0, 1000);
	unit_assert(detect_fake.num == 1 && detect_fake.verdicts == 2);
	unit_assert(detect_fake.r.verdict == cpv_none);
	/* time for a retry: no verdict yet; the time of it has to be left */
	captive_detect_start(d, 9, "en0", 5, 3000);
	unit_assert(detect_fake.num == 2 && detect_fake.verdicts == 2);
	unit_assert(captive_detect_busy(d, NULL));
	unit_assert(captive_detect_busy(d, "en0"));
	unit_assert(!captive_detect_busy(d, "en1"));
	captive_detect_timer_cb(d);
	unit_assert(detect_fake.num == 3 && detect_fake.verdicts == 3);
	unit_assert(!captive_detect_busy(d, NULL));
	/* dropped while the retry waits */
	captive_detect_start(d, 10, "en0", 5, 3000);
	captive_detect_cancel(d);
	captive_detect_timer_cb(d);
	unit_assert(detect_fake.num == 4 && detect_fake.verdicts == 3);
	/* out of time while the retry waits */
	captive_detect_start(d, 11, "en0", 5, 3000);
	captive_detect_expire(d);
	unit_assert(detect_fake.num == 5 && detect_fake.verdicts == 4);
	captive_detect_delete(d);
	/* loopback is never bound */
	d = detect_make(base, cfg, "http://127.0.0.1/");
	captive_detect_start(d, 1, "en0", 5, 1000);
	unit_assert(detect_fake.num == 1 && detect_fake.ifindex == 0);
	captive_detect_start(d, 2, "en9", 0, 1000);
	unit_assert(detect_fake.num == 2 && detect_fake.ifindex == 0);
	captive_detect_delete(d);
	/* captive-scope: no */
	cfg->captive_scope = 0;
	d = detect_make(base, cfg, "http://192.0.2.80/");
	captive_detect_start(d, 1, "en0", 5, 1000);
	unit_assert(detect_fake.num == 1 && detect_fake.ifindex == 0);
	captive_detect_delete(d);
	cfg->captive_scope = 1;
}

/** one request over a socket pair: its text, and an answer in two parts */
static void
detect_request_is(struct comm_base* base, struct config_file* cfg,
	const char* url, const char* want)
{
	struct captive_detect* d = detect_make(base, cfg, url);
	const char* a1 = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nSuc";
	char buf[1024];
	int sv[2];
	ssize_t n;
	unit_assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	fd_set_nonblock(sv[0]);
	detect_fake.fd = sv[0];
	captive_detect_start(d, 3, "en0", 5, 3000);
	unit_assert(detect_fake.num == 1 && detect_fake.verdicts == 0);
	(void)captive_detect_io_cb(NULL, d, NETEVENT_NOERROR, NULL);
	n = recv(sv[1], buf, sizeof(buf)-1, 0);
	unit_assert(n > 0);
	buf[n] = 0;
	if(strcmp(buf, want) != 0)
		printf("request is '%s', want '%s'\n", buf, want);
	unit_assert(strcmp(buf, want) == 0);
	/* nothing to read yet, a part, the rest */
	(void)captive_detect_io_cb(NULL, d, NETEVENT_NOERROR, NULL);
	unit_assert(send(sv[1], a1, strlen(a1), 0) == (ssize_t)strlen(a1));
	(void)captive_detect_io_cb(NULL, d, NETEVENT_NOERROR, NULL);
	unit_assert(detect_fake.verdicts == 0 && captive_detect_busy(d, NULL));
	unit_assert(send(sv[1], "cess", 4, 0) == 4);
	(void)captive_detect_io_cb(NULL, d, NETEVENT_NOERROR, NULL);
	unit_assert(detect_fake.verdicts == 1 && !captive_detect_busy(d, NULL));
	unit_assert(detect_fake.r.verdict == cpv_open &&
		detect_fake.r.status == 200 && detect_fake.r.seq == 3);
	/* it closed its end */
	unit_assert(recv(sv[1], buf, sizeof(buf), 0) == 0);
	close(sv[1]);
	captive_detect_delete(d);
}

/** the request */
static void
detect_client_test(void)
{
	struct comm_base* base = comm_base_create(0);
	struct config_file* cfg = config_create();
	unit_assert(base && cfg);
	detect_scope_test(base, cfg);
	unit_show_feature("captive detect request");
	detect_request_is(base, cfg, "http://192.0.2.80", "GET / HTTP/1.1\r\n"
		"Host: 192.0.2.80\r\nUser-Agent: " PACKAGE_NAME "/"
		PACKAGE_VERSION "\r\nAccept: */*\r\nConnection: close\r\n\r\n");
	unit_assert(config_set_option(cfg, "http-user-agent:", "test 1"));
	detect_request_is(base, cfg, "http://192.0.2.80:8080/a?b=c",
		"GET /a?b=c HTTP/1.1\r\nHost: 192.0.2.80:8080\r\n"
		"User-Agent: test 1\r\nAccept: */*\r\n"
		"Connection: close\r\n\r\n");
	unit_assert(config_set_option(cfg, "hide-http-user-agent:", "yes"));
	detect_request_is(base, cfg, "http://192.0.2.80:80/x", "GET /x "
		"HTTP/1.1\r\nHost: 192.0.2.80\r\nAccept: */*\r\n"
		"Connection: close\r\n\r\n");
	config_delete(cfg);
	comm_base_delete(base);
}

/** the login page detector */
static void
detect_test(void)
{
	unit_show_func("services/captive_detect.c", "captive_page_judge");
	detect_verdict_test();
	detect_hostile_test();
	detect_parse_test();
	detect_cache_test();
	detect_client_test();
}

void
captive_test(void)
{
	unit_show_func("services/captive.c", "captive");
	parse_test();
	state_test();
	delegpt_test();
	modules_test();
	scope_test();
	bind_test();
	trigger_test();
	join_test();
	detect_test();
}
