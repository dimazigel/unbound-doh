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
#include "services/modstack.h"
#include "util/module.h"
#include "iterator/iter_delegpt.h"
#include "util/log.h"
#include "util/net_help.h"
#include "util/config_file.h"
#include "util/regional.h"
#ifdef HAVE_NET_IF_H
#include <net/if.h>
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
}
