/*
 * daemon/captive_trigger_sys.c - cafe mode, the join trigger: the system
 * calls (routing socket, interface names and flags, the macOS network store).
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
 * The system calls of the join trigger; see daemon/captive_trigger_sys.h.
 * Everything here is small: the routing socket is non-blocking, and a store
 * read is a plain read of a handful of keys (about 0.2 to 2.4 ms as an
 * ordinary user; the session is made once and kept). The store read is the
 * one call that can block: it is a mach call to the network configuration
 * daemon of the system with no time limit, so a stalled daemon stalls the
 * caller (the event loop of worker 0) for as long as it lasts. The caller
 * times it, and logs and counts a slow one (CAPTIVE_JOIN_SLOW_MS).
 */
#include "config.h"
#include "daemon/captive_trigger_sys.h"
#include "util/log.h"
#include "util/net_help.h"
#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif
#ifdef HAVE_NET_IF_H
#include <net/if.h>
#endif
#ifdef HAVE_IFADDRS_H
#include <ifaddrs.h>
#endif
#ifdef USE_CAPTIVE_ROUTE
#include <net/route.h>
#endif
#ifdef USE_CAPTIVE_STORE
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#endif

int
captive_sys_route_open(void)
{
#ifdef USE_CAPTIVE_ROUTE
	int fd = socket(PF_ROUTE, SOCK_RAW, 0);
	int sz = 256*1024;
	if(fd == -1) {
		log_err("captive-join: cannot open the routing socket: %s",
			strerror(errno));
		return -1;
	}
	/* a burst of route messages must not drop the address event; best
	 * effort, the default is smaller */
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (void*)&sz,
		(socklen_t)sizeof(sz));
	fd_set_nonblock(fd);
	return fd;
#else
	return -1;
#endif
}

#ifdef USE_CAPTIVE_ROUTE
/** the flags of a named interface, from the list of interfaces */
static int
captive_sys_flags(const char* name, unsigned int* flags)
{
#if defined(HAVE_GETIFADDRS) && defined(HAVE_IFADDRS_H)
	struct ifaddrs* all = NULL, *p;
	int found = 0;
	if(getifaddrs(&all) != 0)
		return 0;
	for(p = all; p; p = p->ifa_next) {
		if(p->ifa_name && strcmp(p->ifa_name, name) == 0) {
			*flags = p->ifa_flags;
			found = 1;
			break;
		}
	}
	freeifaddrs(all);
	return found;
#else
	(void)name; (void)flags;
	return 0;
#endif
}
#endif /* USE_CAPTIVE_ROUTE */

int
captive_sys_route_read(int fd, struct captive_rtm_event* ev)
{
#ifdef USE_CAPTIVE_ROUTE
	unsigned char buf[2048];
	ssize_t n = recv(fd, buf, sizeof(buf), 0);
	if(n < 0) {
		if(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return 0;
		/* ENOBUFS: the kernel dropped messages, and an address event
		 * can be one of them; the socket still works */
		if(errno == ENOBUFS) {
			memset(ev, 0, sizeof(*ev));
			ev->kind = rtm_overflow;
			return 1;
		}
		log_err("captive-join: reading the routing socket failed: %s",
			strerror(errno));
		return -1;
	}
	if(n == 0)
		return -1;
	if(captive_rtm_decode(buf, (size_t)n, ev) == rtm_bad) {
		verbose(VERB_ALGO, "captive-join: a routing message that does "
			"not decode (%d bytes)", (int)n);
		return 1;
	}
	if(ev->kind == rtm_ignore)
		return 1;
	if(!ev->ifname[0] && ev->ifindex != 0) {
#ifdef HAVE_IF_NAMETOINDEX
		char nm[IF_NAMESIZE+1];
		if(if_indextoname(ev->ifindex, nm) &&
			strlen(nm) < sizeof(ev->ifname))
			snprintf(ev->ifname, sizeof(ev->ifname), "%s", nm);
#endif
	}
	/* an address event does not carry the flags: loopback and
	 * point-to-point interfaces are left out by them */
	if(!ev->have_flags && ev->ifname[0] &&
		(ev->kind == rtm_addr_new || ev->kind == rtm_addr_del)) {
		unsigned int fl = 0;
		if(captive_sys_flags(ev->ifname, &fl)) {
			ev->flags = fl;
			ev->have_flags = 1;
		}
	}
	return 1;
#else
	(void)fd;
	memset(ev, 0, sizeof(*ev));
	return -1;
#endif
}

#ifdef USE_CAPTIVE_STORE
/** the store session and the keys it reads */
struct captive_sys_store {
	/** the session, NULL until the first read; made again after an error */
	SCDynamicStoreRef st;
	/** the keys and the patterns of one read */
	CFArrayRef keys, patterns;
};

/** a CFString as text; "" if it is not one */
static void
captive_cf_str(CFTypeRef v, char* out, size_t len)
{
	if(len == 0)
		return;
	out[0] = 0;
	if(v && CFGetTypeID(v) == CFStringGetTypeID()) {
		/* too long for the buffer: the buffer can be left half written */
		if(!CFStringGetCString((CFStringRef)v, out, (CFIndex)len,
			kCFStringEncodingUTF8))
			out[0] = 0;
		out[len-1] = 0;
	}
}

/** the first string of an array in a dictionary, and the strings */
static void
captive_cf_strs(CFDictionaryRef d, CFStringRef key, char out[][CAPTIVE_JOIN_ADDR_MAX],
	int max, int* num)
{
	CFTypeRef a = CFDictionaryGetValue(d, key);
	CFIndex i;
	*num = 0;
	if(!a || CFGetTypeID(a) != CFArrayGetTypeID())
		return;
	for(i=0; i<CFArrayGetCount((CFArrayRef)a) && *num < max; i++) {
		captive_cf_str(CFArrayGetValueAtIndex((CFArrayRef)a, i),
			out[*num], CAPTIVE_JOIN_ADDR_MAX);
		if(out[*num][0])
			(*num)++;
	}
}

/** the state of one pass over the dictionary of keys and values */
struct captive_cf_ctx {
	/** the result */
	struct captive_snapshot* snap;
	/** 0: IPv4 (makes the leases), 1: DNS and DHCP (fill them) */
	int pass;
};

/** the lease with this service id, NULL if none */
static struct captive_lease*
captive_cf_lease(struct captive_snapshot* s, const char* id)
{
	int i;
	for(i=0; i<s->num; i++) {
		if(strcmp(s->lease[i].service, id) == 0)
			return &s->lease[i];
	}
	return NULL;
}

/** one key of the dictionary */
static void
captive_cf_apply(const void* k, const void* v, void* arg)
{
	struct captive_cf_ctx* ctx = (struct captive_cf_ctx*)arg;
	char key[256], id[48], *p, *q;
	CFDictionaryRef d = (CFDictionaryRef)v;
	struct captive_lease* l;
	if(!v || CFGetTypeID(v) != CFDictionaryGetTypeID())
		return;
	captive_cf_str(k, key, sizeof(key));
	if(strcmp(key, "State:/Network/Global/IPv4") == 0) {
		if(ctx->pass == 0)
			captive_cf_str(CFDictionaryGetValue(d,
				CFSTR("PrimaryInterface")), ctx->snap->default_if,
				sizeof(ctx->snap->default_if));
		return;
	}
	if(strncmp(key, "State:/Network/Service/", 23) != 0)
		return;
	p = key + 23;
	q = strchr(p, '/');
	if(!q || (size_t)(q-p) >= sizeof(id))
		return;
	memmove(id, p, (size_t)(q-p));
	id[q-p] = 0;
	q++;
	if(ctx->pass == 0 && strcmp(q, "IPv4") == 0) {
		char ifn[CAPTIVE_IFNAME_MAX];
		char addrs[1][CAPTIVE_JOIN_ADDR_MAX];
		int n;
		captive_cf_str(CFDictionaryGetValue(d, CFSTR("InterfaceName")),
			ifn, sizeof(ifn));
		/* a tunnel or a virtual interface is never a join; leaving
		 * them out keeps the table for the real ones */
		if(!ifn[0] || captive_if_kind(ifn, 0, 0) != cif_physical ||
			ctx->snap->num >= CAPTIVE_JOIN_MAX_LEASES)
			return;
		l = &ctx->snap->lease[ctx->snap->num++];
		memset(l, 0, sizeof(*l));
		snprintf(l->ifname, sizeof(l->ifname), "%s", ifn);
		snprintf(l->service, sizeof(l->service), "%s", id);
#ifdef HAVE_IF_NAMETOINDEX
		l->ifindex = if_nametoindex(ifn);
#endif
		captive_cf_strs(d, CFSTR("Addresses"), addrs, 1, &n);
		if(n > 0) {
			snprintf(l->addr, sizeof(l->addr), "%s", addrs[0]);
			l->have_ipv4 = 1;
		}
		captive_cf_str(CFDictionaryGetValue(d, CFSTR("Router")),
			l->router, sizeof(l->router));
	} else if(ctx->pass == 1 && strcmp(q, "DNS") == 0) {
		if((l = captive_cf_lease(ctx->snap, id)) != NULL) {
			captive_cf_strs(d, CFSTR("ServerAddresses"), l->servers,
				CAPTIVE_JOIN_MAX_SERVERS, &l->num_servers);
			l->have_dns = 1;
		}
	} else if(ctx->pass == 1 && strcmp(q, "DHCP") == 0) {
		CFTypeRef o;
		if((l = captive_cf_lease(ctx->snap, id)) == NULL)
			return;
		l->have_dhcp = 1;
		/* option 54: the server identifier, four bytes */
		o = CFDictionaryGetValue(d, CFSTR("Option_54"));
		if(o && CFGetTypeID(o) == CFDataGetTypeID() &&
			CFDataGetLength((CFDataRef)o) == 4)
			(void)inet_ntop(AF_INET,
				CFDataGetBytePtr((CFDataRef)o), l->server_id,
				(socklen_t)sizeof(l->server_id));
		/* option 114: a URI, kept as the bytes the server sent */
		o = CFDictionaryGetValue(d, CFSTR("Option_114"));
		if(o && CFGetTypeID(o) == CFDataGetTypeID()) {
			CFIndex n = CFDataGetLength((CFDataRef)o);
			if(n > CAPTIVE_JOIN_OPT114_MAX)
				n = CAPTIVE_JOIN_OPT114_MAX;
			memmove(l->opt114, CFDataGetBytePtr((CFDataRef)o),
				(size_t)n);
			l->opt114_len = (int)n;
		}
	}
}

/** read the store: one call for the global key and the three entities of
 * every service */
static int
captive_store_snapshot(void* arg, struct captive_snapshot* snap)
{
	struct captive_sys_store* s = (struct captive_sys_store*)arg;
	struct captive_cf_ctx ctx;
	CFDictionaryRef d;
	if(!s->st) {
		s->st = SCDynamicStoreCreate(NULL,
			CFSTR("unbound-captive-join"), NULL, NULL);
		if(!s->st)
			return 0;
	}
	d = SCDynamicStoreCopyMultiple(s->st, s->keys, s->patterns);
	if(!d) {
		/* an error of the session (the store daemon restarted?): make
		 * a new one at the next read */
		CFRelease(s->st);
		s->st = NULL;
		return 0;
	}
	memset(snap, 0, sizeof(*snap));
	ctx.snap = snap;
	for(ctx.pass=0; ctx.pass<2; ctx.pass++)
		CFDictionaryApplyFunction(d, captive_cf_apply, &ctx);
	CFRelease(d);
	return 1;
}

/** make the keys and patterns, once */
static int
captive_store_make(struct captive_sys_store* s)
{
	CFStringRef key = CFSTR("State:/Network/Global/IPv4");
	CFStringRef pat[3] = {
		CFSTR("State:/Network/Service/[^/]+/IPv4"),
		CFSTR("State:/Network/Service/[^/]+/DNS"),
		CFSTR("State:/Network/Service/[^/]+/DHCP")
	};
	s->keys = CFArrayCreate(NULL, (const void**)&key, 1,
		&kCFTypeArrayCallBacks);
	s->patterns = CFArrayCreate(NULL, (const void**)pat, 3,
		&kCFTypeArrayCallBacks);
	return s->keys && s->patterns;
}
#endif /* USE_CAPTIVE_STORE */

void*
captive_sys_ops_create(struct captive_trigger_ops* ops)
{
	memset(ops, 0, sizeof(*ops));
#ifdef USE_CAPTIVE_STORE
	{
		/* the session is made at the first read, in the thread that
		 * reads (after any fork) */
		struct captive_sys_store* s = (struct captive_sys_store*)calloc(
			1, sizeof(*s));
		if(!s)
			return NULL;
		if(!captive_store_make(s)) {
			captive_sys_ops_free(s);
			return NULL;
		}
		ops->snapshot = captive_store_snapshot;
		ops->arg = s;
		return s;
	}
#else
	return NULL;
#endif
}

void
captive_sys_ops_free(void* arg)
{
#ifdef USE_CAPTIVE_STORE
	struct captive_sys_store* s = (struct captive_sys_store*)arg;
	if(!s)
		return;
	if(s->st)
		CFRelease(s->st);
	if(s->keys)
		CFRelease(s->keys);
	if(s->patterns)
		CFRelease(s->patterns);
	free(s);
#else
	(void)arg;
#endif
}

int
captive_sys_page_connect(struct sockaddr_storage* addr, socklen_t addrlen,
	unsigned int ifindex)
{
	int fd = socket((int)addr->ss_family, SOCK_STREAM, 0);
	if(fd == -1) {
		log_err("captive-detect: no socket: %s", sock_strerror(errno));
		return -1;
	}
	fd_set_nonblock(fd);
	if(ifindex != 0 && captive_bind_socket(fd, addr, addrlen, ifindex)
		!= 0) {
		/* never sent the normal way instead */
		log_err("captive-detect: could not bind to the interface: %s",
			sock_strerror(errno));
		sock_close(fd);
		return -1;
	}
	if(connect(fd, (struct sockaddr*)addr, addrlen) == -1) {
#ifndef USE_WINSOCK
		if(errno != EINPROGRESS) {
#else
		if(WSAGetLastError() != WSAEINPROGRESS &&
			WSAGetLastError() != WSAEWOULDBLOCK) {
#endif
			sock_close(fd);
			return -2;
		}
	}
	return fd;
}
