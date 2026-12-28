/*
 * services/captive_detect.c - cafe mode: the login page detector of the join
 * window. Fetches one test page over plain HTTP and judges it.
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
 * The login page detector of cafe mode. See captive_detect.h.
 */
#include "config.h"
#include <ctype.h>
#include "services/captive_detect.h"
#include "services/captive.h"
#include "services/cache/rrset.h"
#include "util/log.h"
#include "util/net_help.h"
#include "util/config_file.h"
#include "util/data/dname.h"
#include "util/data/packed_rrset.h"
#include "util/storage/lruhash.h"
#include "sldns/rrdef.h"
#include "sldns/str2wire.h"
#include "sldns/parseutil.h"

/* ---- the options ---- */

/** an IPv4 address that a test page can be at */
static int
page_addr_ok(const struct in_addr* a)
{
	uint32_t h = ntohl(a->s_addr);
	/* not 0.0.0.0/8 (a blocklist's answer), multicast and above */
	return (h >> 24) != 0 && (h >> 24) < 224;
}

const char*
captive_detect_parse_url(const char* str, struct captive_page_url* url)
{
	struct captive_page_url u;
	const char* s, *e, *p, *label;
	size_t len;
	memset(&u, 0, sizeof(u));
	if(strncasecmp(str, "https://", 8) == 0)
		return "https is refused: a network with a login page cannot "
			"answer https for the test host, so it would never "
			"be seen; use http://";
	if(strncasecmp(str, "http://", 7) != 0)
		return "it does not start with http://";
	if(strlen(str) > CAPTIVE_DETECT_URL_MAX)
		return "it is too long";
	/* what goes into the request is visible ASCII: nothing in it can
	 * end a line or a word */
	for(p = str; *p; p++) {
		if((unsigned char)*p <= 0x20 || (unsigned char)*p >= 0x7f)
			return "it has a space, a control character or one "
				"that is not ASCII";
	}
	if(strchr(str, '#'))
		return "it has a fragment (#)";
	s = str + 7;
	e = s + strcspn(s, ":/");
	len = (size_t)(e - s);
	if(len == 0 || len > CAPTIVE_DETECT_HOST_MAX)
		return "the host name is empty or too long";
	memmove(u.host, s, len);
	u.host[len] = 0;
	for(p = u.host; *p; p++) {
		if(!isalnum((unsigned char)*p) && *p != '-' && *p != '.' &&
			*p != '_')
			return "the host is no host name or IPv4 address";
	}
	u.port = 80;
	if(*e == ':') {
		u.port = 0;
		for(e++; isdigit((unsigned char)*e) && u.port <= 65535; e++)
			u.port = u.port*10 + (*e - '0');
		if(u.port < 1 || u.port > 65535 || (*e && *e != '/'))
			return "the port is not a number from 1 to 65535";
	}
	snprintf(u.path, sizeof(u.path), "%s", *e ? e : "/");
	u.addr.sin_family = AF_INET;
	u.addr.sin_port = htons((uint16_t)u.port);
	if(inet_pton(AF_INET, u.host, &u.addr.sin_addr) == 1) {
		if(!page_addr_ok(&u.addr.sin_addr))
			return "the address is no address of a host";
		u.literal = 1;
	} else {
		/* a last label of digits is an address with an error in it,
		 * and so are only digits and dots (a dot at the end) */
		label = strrchr(u.host, '.');
		label = label ? label+1 : u.host;
		if((*label && label[strspn(label, "0123456789")] == 0) ||
			u.host[strspn(u.host, "0123456789.")] == 0)
			return "the host is no host name or IPv4 address";
		u.namelen = sizeof(u.name);
		if(sldns_str2wire_dname_buf(u.host, u.name, &u.namelen) != 0
			|| u.namelen <= 1)
			return "the host is no host name or IPv4 address";
	}
	if(url)
		memmove(url, &u, sizeof(u));
	return NULL;
}

const char*
captive_detect_parse_expect(const char* str, struct captive_page_expect* ex)
{
	int i, status = 0;
	for(i=0; i<3; i++) {
		if(!isdigit((unsigned char)str[i]))
			return "it does not start with a status of three "
				"digits";
		status = status*10 + (str[i] - '0');
	}
	if(status < 200 || status > 599)
		return "the status is not from 200 to 599";
	str += 3;
	if(*str && *str != ' ')
		return "there is no space after the status";
	while(*str == ' ')
		str++;
	if(*str && (status == 204 || status == 304))
		return "an answer with status 204 or 304 has no body, so no "
			"text";
	if(strlen(str) > CAPTIVE_DETECT_TEXT_MAX)
		return "the text is too long";
	if(ex) {
		memset(ex, 0, sizeof(*ex));
		ex->status = status;
		snprintf(ex->text, sizeof(ex->text), "%s", str);
	}
	return NULL;
}

/* ---- the verdict ---- */

/** a number that is larger than any buffer: the digits after it are not
 * added, so that it cannot overflow */
#define PAGE_NUM_MAX 0xfffffff

/** the answer as far as it is there */
struct page_answer {
	/** the status, 0 without a complete status line */
	int status;
	/** the status line is none, or the length cannot be told */
	int broken;
	/** the answer is all there */
	int complete;
	/** neither a length nor chunks: it ends when the server closes */
	int to_close;
	/** the bytes of the body so far, without the chunk lines */
	size_t body;
};

/** the next line, without its CR LF or LF.
 * @return 0 if its end is not there. */
static int
page_line(const uint8_t* buf, size_t len, size_t* pos, const uint8_t** line,
	size_t* linelen)
{
	const uint8_t* nl;
	if(*pos >= len)
		return 0;
	*line = buf + *pos;
	nl = (const uint8_t*)memchr(*line, '\n', len - *pos);
	if(!nl)
		return 0;
	*linelen = (size_t)(nl - *line);
	*pos += *linelen + 1;
	if(*linelen > 0 && nl[-1] == '\r')
		(*linelen)--;
	return 1;
}

/** the status of a status line: HTTP/N.N NNN, and a space or the end.
 * @return 0 if it is none. */
static int
page_status(const uint8_t* l, size_t len)
{
	int st;
	if(len < 12 || memcmp(l, "HTTP/", 5) != 0 || !isdigit(l[5]) ||
		l[6] != '.' || !isdigit(l[7]) || l[8] != ' ' ||
		!isdigit(l[9]) || !isdigit(l[10]) || !isdigit(l[11]) ||
		(len > 12 && l[12] != ' '))
		return 0;
	st = (l[9]-'0')*100 + (l[10]-'0')*10 + (l[11]-'0');
	return st >= 100 && st <= 599 ? st : 0;
}

/** the value of a header, without the spaces around it.
 * @return 0 if the line is another header. */
static int
page_header(const uint8_t* l, size_t len, const char* name,
	const uint8_t** val, size_t* vallen)
{
	size_t n = strlen(name);
	if(len < n || strncasecmp((const char*)l, name, n) != 0)
		return 0;
	l += n;
	len -= n;
	while(len > 0 && (*l == ' ' || *l == '\t')) {
		l++;
		len--;
	}
	while(len > 0 && (l[len-1] == ' ' || l[len-1] == '\t'))
		len--;
	*val = l;
	*vallen = len;
	return 1;
}

/** the headers after a status line: the length of the body.
 * @return 0 if they are not all there, or broken. */
static int
page_headers(const uint8_t* buf, size_t len, size_t* pos,
	struct page_answer* a, int* chunked, int* have_len, size_t* clen)
{
	const uint8_t* l, *v;
	size_t n, vn, i;
	while(page_line(buf, len, pos, &l, &n)) {
		if(n == 0)
			return 1;
		if(page_header(l, n, "content-length:", &v, &vn)) {
			size_t num = 0;
			for(i=0; i<vn && isdigit(v[i]); i++) {
				if(num < PAGE_NUM_MAX/10)
					num = num*10 + (size_t)(v[i]-'0');
				else	num = PAGE_NUM_MAX;
			}
			if(vn == 0 || i < vn || (*have_len && *clen != num)) {
				a->broken = 1;
				return 0;
			}
			*have_len = 1;
			*clen = num;
		} else if(page_header(l, n, "transfer-encoding:", &v, &vn)) {
			/* chunked is the last one if it is there */
			*chunked = (vn >= 7 && strncasecmp((const char*)v+vn-7,
				"chunked", 7) == 0);
		}
	}
	return 0;
}

/** take the chunks apart, into body. */
static void
page_chunks(const uint8_t* buf, size_t len, size_t pos, struct page_answer* a,
	uint8_t* body, size_t bodymax)
{
	const uint8_t* l;
	size_t n, i, num;
	for(;;) {
		if(!page_line(buf, len, &pos, &l, &n))
			return;
		num = 0;
		for(i=0; i<n && isxdigit(l[i]); i++) {
			if(num < PAGE_NUM_MAX/16)
				num = num*16 + (size_t)sldns_hexdigit_to_int(
					(char)l[i]);
			else	num = PAGE_NUM_MAX;
		}
		if(i == 0 || (i < n && l[i] != ';' && l[i] != ' ' &&
			l[i] != '\t')) {
			a->broken = 1;
			return;
		}
		if(num == 0)
			break;
		n = num < len - pos ? num : len - pos;
		if(n > bodymax - a->body)
			n = bodymax - a->body;
		memmove(body + a->body, buf + pos, n);
		a->body += n;
		if(num > len - pos)
			return;
		pos += num;
		if(!page_line(buf, len, &pos, &l, &n)) {
			/* one byte that can start the line end, or none */
			if(len - pos > 1 || (len > pos && buf[pos] != '\r'))
				a->broken = 1;
			return;
		}
		if(n != 0) {
			a->broken = 1;
			return;
		}
	}
	/* the trailer */
	while(page_line(buf, len, &pos, &l, &n)) {
		if(n == 0) {
			a->complete = 1;
			return;
		}
	}
}

/** take the answer apart, from the first byte. */
static void
page_parse(const uint8_t* buf, size_t len, struct page_answer* a,
	uint8_t* body, size_t bodymax)
{
	size_t pos = 0, clen, n;
	int chunked, have_len, st;
	const uint8_t* l;
	memset(a, 0, sizeof(*a));
	for(;;) {
		if(!page_line(buf, len, &pos, &l, &n))
			return;
		if(!(st = page_status(l, n))) {
			a->broken = 1;
			return;
		}
		chunked = have_len = 0;
		clen = 0;
		if(st >= 200)
			break;
		/* 100 Continue and the like: the answer comes after it */
		if(!page_headers(buf, len, &pos, a, &chunked, &have_len,
			&clen))
			return;
	}
	a->status = st;
	if(!page_headers(buf, len, &pos, a, &chunked, &have_len, &clen))
		return;
	if(st == 204 || st == 304) {
		a->complete = 1;
	} else if(chunked) {
		page_chunks(buf, len, pos, a, body, bodymax);
	} else {
		a->to_close = !have_len;
		a->complete = have_len && clen <= len - pos;
		n = a->complete ? clen : len - pos;
		if(n > bodymax)
			n = bodymax;
		memmove(body, buf + pos, n);
		a->body = n;
	}
}

/** whether the text is in the body */
static int
page_has_text(const uint8_t* body, size_t len, const char* text)
{
	size_t n = strlen(text), i;
	for(i=0; i+n <= len; i++) {
		if(memcmp(body+i, text, n) == 0)
			return 1;
	}
	return 0;
}

enum captive_page_verdict
captive_page_judge(const uint8_t* buf, size_t len, enum captive_page_end end,
	const struct captive_page_expect* ex, int* status)
{
	struct page_answer a;
	uint8_t body[CAPTIVE_DETECT_BUF];
	enum captive_page_verdict v = cpv_none;
	int expected, redirect, found;
	page_parse(buf, len, &a, body, sizeof(body));
	*status = a.status;
	expected = (a.status == ex->status);
	redirect = (a.status/100 == 3 || a.status == 511);
	if(a.status == 0) {
		v = (end == cpe_more && !a.broken) ? cpv_undecided : cpv_none;
	} else if(redirect && !expected) {
		v = cpv_login;
	} else if(a.broken || (a.status != 200 && !expected)) {
		v = cpv_none;
	} else {
		found = expected && page_has_text(body, a.body, ex->text);
		if(a.complete || (a.to_close && end == cpe_closed)) {
			if(found)
				v = cpv_open;
			else if(a.status == 200 || redirect)
				v = cpv_login;
		} else if(end == cpe_more)
			v = cpv_undecided;
		else if(end == cpe_full && a.status == 200 && !found)
			v = cpv_login;
	}
	explicit_bzero(body, sizeof(body));
	return v;
}

const char*
captive_page_verdict_str(enum captive_page_verdict v)
{
	switch(v) {
	case cpv_open: return "open";
	case cpv_login: return "login";
	case cpv_none: return "none";
	default: break;
	}
	return "undecided";
}

/* ---- the address ---- */

int
captive_detect_cached_addr(struct rrset_cache* cache, uint8_t* name,
	size_t namelen, struct sockaddr_in* addr)
{
	uint8_t nm[LDNS_MAX_DOMAINLEN+1];
	size_t len = namelen, i;
	int hop;
	if(len > sizeof(nm))
		return 0;
	memmove(nm, name, len);
	for(hop=0; hop<=CAPTIVE_DETECT_CNAMES; hop++) {
		struct ub_packed_rrset_key* k;
		struct packed_rrset_data* d;
		uint8_t* target = NULL;
		size_t tlen = 0;
		/* the time 0: a record that is expired is found too */
		k = rrset_cache_lookup(cache, nm, len, LDNS_RR_TYPE_A,
			LDNS_RR_CLASS_IN, 0, 0, 0);
		if(k) {
			int found = 0;
			d = (struct packed_rrset_data*)k->entry.data;
			for(i=0; i<d->count && !found &&
				d->security != sec_status_bogus; i++) {
				struct in_addr a;
				if(d->rr_len[i] != 2+sizeof(a))
					continue;
				memmove(&a, d->rr_data[i]+2, sizeof(a));
				if(!page_addr_ok(&a))
					continue;
				addr->sin_family = AF_INET;
				addr->sin_addr = a;
				found = 1;
			}
			lock_rw_unlock(&k->entry.lock);
			return found;
		}
		k = rrset_cache_lookup(cache, nm, len, LDNS_RR_TYPE_CNAME,
			LDNS_RR_CLASS_IN, 0, 0, 0);
		if(!k)
			return 0;
		d = (struct packed_rrset_data*)k->entry.data;
		if(d->security != sec_status_bogus)
			get_cname_target(k, &target, &tlen);
		if(target && tlen <= sizeof(nm)) {
			memmove(nm, target, tlen);
			len = tlen;
		} else	target = NULL;
		lock_rw_unlock(&k->entry.lock);
		if(!target)
			return 0;
	}
	return 0;
}

/* ---- the request ---- */

/** the detector */
struct captive_detect {
	/** the event base */
	struct comm_base* base;
	/** the rrset cache */
	struct rrset_cache* cache;
	/** connects the socket */
	captive_detect_connect_type* conn;
	/** gets the verdict */
	void (*cb)(void*, const struct captive_detect_result*);
	/** its argument */
	void* arg;
	/** the test page */
	struct captive_page_url url;
	/** what it says on an open network */
	struct captive_page_expect expect;
	/** captive-scope */
	int scope;
	/** the request as it is sent */
	char* request;
	/** its length */
	size_t request_len;
	/** the end of the request, or its retry: whichever is next */
	struct comm_timer* timer;

	/** a request, or its retry, is under way: what follows is set */
	int busy;
	/** the window it is for */
	unsigned int seq;
	/** the interface of the lease */
	char ifname[CAPTIVE_IFNAME_MAX];
	/** its number */
	unsigned int ifindex;
	/** when it started and when its time is over (the clock of the join
	 * window, ms) */
	long long start_ms, deadline_ms;
	/** this is the retry */
	int retried;
	/** the connection, NULL while the retry waits */
	struct comm_point* cp;
	/** its descriptor (a raw comm point does not close it) */
	int fd;
	/** it is connected */
	int connected;
	/** the bytes of the request that are sent */
	size_t sent;
	/** the answer */
	uint8_t buf[CAPTIVE_DETECT_BUF];
	/** its length */
	size_t len;
};

/** the request as text.
 * @return 0 on malloc failure. */
static int
detect_make_request(struct captive_detect* d, struct config_file* cfg)
{
	char port[16] = "", ua[64] = "";
	const char* agent = ua, *h1 = "User-Agent: ", *h2 = "\r\n";
	size_t max;
	if(d->url.port != 80)
		snprintf(port, sizeof(port), ":%d", d->url.port);
	/* as the other HTTP clients: http-user-agent, or the version */
	if(cfg->hide_http_user_agent)
		h1 = h2 = "";
	else if(cfg->http_user_agent && cfg->http_user_agent[0])
		agent = cfg->http_user_agent;
	else	snprintf(ua, sizeof(ua), "%s/%s", PACKAGE_NAME,
			PACKAGE_VERSION);
	max = strlen(d->url.path) + strlen(d->url.host) + strlen(agent) + 128;
	if(!(d->request = (char*)malloc(max)))
		return 0;
	snprintf(d->request, max, "GET %s HTTP/1.1\r\nHost: %s%s\r\n"
		"%s%s%sAccept: */*\r\nConnection: close\r\n\r\n",
		d->url.path, d->url.host, port, h1, agent, h2);
	d->request_len = strlen(d->request);
	return 1;
}

struct captive_detect*
captive_detect_create(struct comm_base* base, struct config_file* cfg,
	struct rrset_cache* cache, captive_detect_connect_type* conn,
	void (*cb)(void*, const struct captive_detect_result*), void* arg)
{
	struct captive_detect* d;
	/* the config reader checks these; set_option can leave one out */
	if(!cfg->captive_detect_url || !cfg->captive_detect_expect) {
		log_err("captive-detect: captive-detect-url and "
			"captive-detect-expect are needed, it is off");
		return NULL;
	}
	d = (struct captive_detect*)calloc(1, sizeof(*d));
	if(!d) {
		log_err("captive-detect: out of memory");
		return NULL;
	}
	d->base = base;
	d->cache = cache;
	d->conn = conn;
	d->cb = cb;
	d->arg = arg;
	d->scope = cfg->captive_scope;
	d->fd = -1;
	if(captive_detect_parse_url(cfg->captive_detect_url, &d->url) ||
		captive_detect_parse_expect(cfg->captive_detect_expect,
		&d->expect) || !detect_make_request(d, cfg) ||
		!(d->timer = comm_timer_create(base, captive_detect_timer_cb,
		d))) {
		log_err("captive-detect: could not start");
		captive_detect_delete(d);
		return NULL;
	}
	return d;
}

/** the connection goes, and what it sent */
static void
detect_close(struct captive_detect* d)
{
	if(d->cp)
		comm_point_delete(d->cp);
	d->cp = NULL;
	if(d->fd != -1)
		sock_close(d->fd);
	d->fd = -1;
	explicit_bzero(d->buf, d->len);
	d->len = 0;
	d->sent = 0;
	d->connected = 0;
}

/** the timer runs in this many ms */
static void
detect_timer(struct captive_detect* d, long long ms)
{
	struct timeval tv;
	if(ms < 1)
		ms = 1;
#ifndef S_SPLINT_S
	tv.tv_sec = (time_t)(ms / 1000);
	tv.tv_usec = (int)((ms % 1000) * 1000);
#endif
	comm_timer_set(d->timer, &tv);
}

void
captive_detect_cancel(struct captive_detect* d)
{
	if(!d->busy)
		return;
	detect_close(d);
	comm_timer_disable(d->timer);
	d->busy = 0;
	verbose(VERB_ALGO, "captive-detect: the request is dropped");
}

void
captive_detect_delete(struct captive_detect* d)
{
	if(!d)
		return;
	detect_close(d);
	if(d->timer)
		comm_timer_delete(d->timer);
	free(d->request);
	free(d);
}

/** the request has its verdict. Without a usable answer it is made once
 * more if there is time for it. The last call of the caller: the callback
 * can start another request.
 * @param why: for none, fixed words. */
static void
detect_done(struct captive_detect* d, enum captive_page_verdict v, int status,
	const char* why)
{
	struct captive_detect_result r;
	long long now = captive_join_now_ms();
	detect_close(d);
	if(v == cpv_none && !d->retried && d->deadline_ms - now >=
		CAPTIVE_DETECT_RETRY_MS + CAPTIVE_DETECT_ROOM_MS) {
		d->retried = 1;
		detect_timer(d, CAPTIVE_DETECT_RETRY_MS);
		verbose(VERB_ALGO, "captive-detect: no usable answer (%s, "
			"status %d), asking again in %d ms", why, status,
			CAPTIVE_DETECT_RETRY_MS);
		return;
	}
	comm_timer_disable(d->timer);
	d->busy = 0;
	memset(&r, 0, sizeof(r));
	r.verdict = v;
	r.status = status;
	r.ms = now - d->start_ms;
	r.seq = d->seq;
	snprintf(r.ifname, sizeof(r.ifname), "%s", d->ifname);
	r.why = v == cpv_none ? why : "";
	(*d->cb)(d->arg, &r);
}

/** make the request: the first one, or the retry */
static void
detect_ask(struct captive_detect* d)
{
	struct sockaddr_storage ss;
	struct sockaddr_in a;
	unsigned int ifindex;
	memmove(&a, &d->url.addr, sizeof(a));
	if(!d->url.literal && !captive_detect_cached_addr(d->cache,
		d->url.name, d->url.namelen, &a)) {
		detect_done(d, cpv_none, 0, "no test address");
		return;
	}
	memset(&ss, 0, sizeof(ss));
	memmove(&ss, &a, sizeof(a));
	/* the interface of the lease, not the one of the state: a window of
	 * log-only has none. Asked with a number that is never 0, to tell a
	 * loopback address from an interface that is not known */
	ifindex = captive_scope_decide(d->ifindex ? d->ifindex : 1, d->scope,
		&ss, (socklen_t)sizeof(a));
	if(ifindex != 0 && d->ifindex == 0) {
		detect_done(d, cpv_none, 0, "the interface is not known");
		return;
	}
	d->fd = (*d->conn)(&ss, (socklen_t)sizeof(a), ifindex);
	if(d->fd < 0) {
		const char* why = d->fd == -1 ? "the socket could not be "
			"bound to the interface" : "no connection";
		d->fd = -1;
		detect_done(d, cpv_none, 0, why);
		return;
	}
	d->cp = comm_point_create_raw(d->base, d->fd, 1, captive_detect_io_cb,
		d);
	if(!d->cp) {
		detect_done(d, cpv_none, 0, "out of memory");
		return;
	}
	detect_timer(d, d->deadline_ms - captive_join_now_ms());
	verbose(VERB_ALGO, "captive-detect: asking for the test page%s",
		ifindex ? ", bound to the interface" : "");
}

void
captive_detect_start(struct captive_detect* d, unsigned int seq,
	const char* ifname, unsigned int ifindex, long long left_ms)
{
	captive_detect_cancel(d);
	d->busy = 1;
	d->seq = seq;
	snprintf(d->ifname, sizeof(d->ifname), "%s", ifname);
	d->ifindex = ifindex;
	d->start_ms = captive_join_now_ms();
	d->deadline_ms = d->start_ms + left_ms;
	d->retried = 0;
	detect_ask(d);
}

/** judge what is there, and end the request if that is a verdict */
static void
detect_judge(struct captive_detect* d, enum captive_page_end end)
{
	int status = 0;
	const char* why = "not a usable answer";
	enum captive_page_verdict v = captive_page_judge(d->buf, d->len, end,
		&d->expect, &status);
	if(v == cpv_undecided)
		return;
	if(end == cpe_deadline)
		why = "out of time";
	else if(end == cpe_closed || end == cpe_reset)
		why = "the connection ended early";
	detect_done(d, v, status, why);
}

void
captive_detect_expire(struct captive_detect* d)
{
	if(!d->busy)
		return;
	d->retried = 1; /* there is no other */
	detect_judge(d, cpe_deadline);
}

int
captive_detect_busy(struct captive_detect* d, const char* ifname)
{
	return d->busy && (!ifname || strcmp(d->ifname, ifname) == 0);
}

int
captive_detect_test_verdict(struct captive_detect* d,
	enum captive_page_verdict v)
{
	if(!d->cp)
		return 0;
	detect_done(d, v, v == cpv_open ? d->expect.status : v == cpv_login ?
		302 : 0, "a test");
	return 1;
}

void
captive_detect_timer_cb(void* arg)
{
	struct captive_detect* d = (struct captive_detect*)arg;
	if(!d->busy)
		return;
	if(d->cp)
		captive_detect_expire(d);
	else	detect_ask(d);
}

/** a send or receive that only has to wait */
static int
detect_wait(void)
{
#ifndef USE_WINSOCK
	return errno == EAGAIN || errno == EINTR
#ifdef EWOULDBLOCK
		|| errno == EWOULDBLOCK
#endif
		;
#else
	return WSAGetLastError() == WSAEWOULDBLOCK ||
		WSAGetLastError() == WSAEINPROGRESS;
#endif
}

int
captive_detect_io_cb(struct comm_point* ATTR_UNUSED(c), void* arg, int error,
	struct comm_reply* ATTR_UNUSED(reply))
{
	struct captive_detect* d = (struct captive_detect*)arg;
	ssize_t r;
	if(error != NETEVENT_NOERROR || !d->cp)
		return 0;
	if(!d->connected) {
		int e = 0;
		socklen_t l = (socklen_t)sizeof(e);
		if(getsockopt(d->fd, SOL_SOCKET, SO_ERROR, (void*)&e, &l) != 0
			|| e != 0) {
			detect_done(d, cpv_none, 0, "no connection");
			return 0;
		}
		d->connected = 1;
	}
	if(d->sent < d->request_len) {
		r = send(d->fd, (void*)(d->request + d->sent),
			d->request_len - d->sent, 0);
		if(r < 0) {
			if(!detect_wait())
				detect_done(d, cpv_none, 0, "no connection");
			return 0;
		}
		d->sent += (size_t)r;
		if(d->sent == d->request_len)
			comm_point_listen_for_rw(d->cp, 1, 0);
		return 0;
	}
	r = recv(d->fd, (void*)(d->buf + d->len), sizeof(d->buf) - d->len, 0);
	if(r < 0) {
		if(!detect_wait())
			detect_judge(d, cpe_reset);
		return 0;
	}
	d->len += (size_t)r;
	/* a full buffer always gives a verdict, so there is room at the next
	 * read */
	detect_judge(d, r == 0 ? cpe_closed : d->len == sizeof(d->buf) ?
		cpe_full : cpe_more);
	return 0;
}
