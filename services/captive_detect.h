/*
 * services/captive_detect.h - cafe mode: the login page detector of the join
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
 * The login page detector of cafe mode (captive-detect). When a
 * join window opens (services/captive.h), it asks one test page
 * (captive-detect-url) over plain HTTP, and judges the answer: the network is
 * open, it shows a login page, or there is no usable answer. The verdict is
 * logged, counted and given to the join window. With captive-detect: no
 * nothing of this exists: no allocation, no timer, no socket.
 *
 * With log-only that is all. With yes the worker (worker_detect_login)
 * enters cafe mode on a login page, and asks again every 10 s until the
 * network is open, for 30 minutes at most; without a usable answer after a
 * join it asks a few times more, 3 s apart (the rules, D1 to D5, are in
 * services/captive.h). This file only asks and judges; it does not know
 * whether it is asked again.
 *
 * A network with a login page answers plain HTTP to any address with a page
 * or a redirect of its own; that is what is looked for. So https is of no
 * use here (such a network cannot answer for the name), a redirect is never
 * followed, and an old address of the test host is as good as a new one.
 *
 * The request is a small client of its own on one raw comm point in the
 * event loop of worker 0, with a fixed buffer. It is bound to the interface
 * of the lease before it connects, in a log-only window too: a login network
 * can have no default route for the other sockets until the user signs in.
 * One that cannot be bound is not sent. A loopback address is not bound, and
 * with captive-scope: no nothing is.
 *
 * One request at a time. It belongs to the window it was started for (its
 * number), and its deadline is the end of that window's hold time. It
 * outlives a window that the join probe ended as open: a network can pass
 * DNS over HTTPS and still intercept HTTP. A request without a usable answer
 * is made once more, CAPTIVE_DETECT_RETRY_MS later, if it then has
 * CAPTIVE_DETECT_ROOM_MS left; the verdict "none" is given after the last
 * one.
 *
 * The address of the test host is a literal in the URL, or comes from the
 * rrset cache, also when expired. The detector never looks a name up. The
 * join probe stores nothing, so what it got is not found here: only what
 * the lookup of a client (or the cache refresher) stored before is.
 *
 * What the network sent is not trusted, not logged and not kept: only the
 * numeric status leaves this file (a Location header can hold the MAC
 * address of the user).
 *
 * Named, not built: a file with the last address, asking the network's own
 * resolver for the test host, IPv6.
 */

#ifndef SERVICES_CAPTIVE_DETECT_H
#define SERVICES_CAPTIVE_DETECT_H
#include "util/netevent.h"
struct config_file;
struct rrset_cache;

/** the most bytes of an answer that are read, headers and all */
#define CAPTIVE_DETECT_BUF 8192
/** the longest captive-detect-url */
#define CAPTIVE_DETECT_URL_MAX 512
/** the longest host name in it */
#define CAPTIVE_DETECT_HOST_MAX 253
/** the longest text of captive-detect-expect */
#define CAPTIVE_DETECT_TEXT_MAX 255
/** a request without a usable answer is made again after this long, ms */
#define CAPTIVE_DETECT_RETRY_MS 1000
/** ... if it has at least this long to answer, ms */
#define CAPTIVE_DETECT_ROOM_MS 500
/** the most CNAMEs followed in the cache to the address of the test host */
#define CAPTIVE_DETECT_CNAMES 8

/** captive-detect-url, parsed */
struct captive_page_url {
	/** the host as it was written */
	char host[CAPTIVE_DETECT_HOST_MAX+1];
	/** the port */
	int port;
	/** the path with the query, starts with a slash */
	char path[CAPTIVE_DETECT_URL_MAX+2];
	/** the host is an IPv4 address: it is in addr, else the name is */
	int literal;
	/** the address and the port (only the port without a literal) */
	struct sockaddr_in addr;
	/** the host name, wire format */
	uint8_t name[256];
	/** its length */
	size_t namelen;
};

/** captive-detect-expect, parsed: the answer of the test page when the
 * network is open */
struct captive_page_expect {
	/** the HTTP status */
	int status;
	/** a text that is in the body, "" if any body will do */
	char text[CAPTIVE_DETECT_TEXT_MAX+1];
};

/** why there are no more bytes of an answer */
enum captive_page_end {
	/** more can come */
	cpe_more = 0,
	/** the server closed the connection */
	cpe_closed,
	/** the connection broke */
	cpe_reset,
	/** out of time */
	cpe_deadline,
	/** the buffer is full */
	cpe_full
};

/** what the test page says */
enum captive_page_verdict {
	/** nothing yet: read on. Only while more can come */
	cpv_undecided = 0,
	/** the expected answer: the network is open */
	cpv_open,
	/** an answer of somebody else: a login page */
	cpv_login,
	/** no usable answer */
	cpv_none
};

/**
 * Parse captive-detect-url: http://HOST[:PORT][/PATH], the host a name or an
 * IPv4 address.
 * @param str: the text.
 * @param url: filled in, may be NULL to only check it.
 * @return NULL on success, else why it is refused.
 */
const char* captive_detect_parse_url(const char* str,
	struct captive_page_url* url);

/**
 * Parse captive-detect-expect: STATUS [TEXT].
 * @param str: the text.
 * @param ex: filled in, may be NULL to only check it.
 * @return NULL on success, else why it is refused.
 */
const char* captive_detect_parse_expect(const char* str,
	struct captive_page_expect* ex);

/**
 * Judge the answer of the test page. A pure function: it looks at all the
 * bytes there are, each time from the first one. The rows, in this order:
 *   the expected status, complete, the text in the body:	open
 *   a 3xx or 511 status line (not the expected status):	login
 *   status 200, complete, not the expected answer:		login
 *   status 200, the buffer full without the text:		login
 *   the expected 3xx or 511, complete, without the text:	login
 *   anything else (another status, no HTTP, cut off):		none
 * Complete is: the bytes of Content-Length, the end of the chunks, or, with
 * neither, closed by the server. A status 204 or 304 has no body. An answer
 * whose length cannot be told (Content-Length no number or two different
 * ones, a chunk size that is none) is no usable one. 1xx answers are
 * skipped. A page that fills the buffer and has the text is not known to be
 * complete, and a login page can have the text too: none.
 * @param buf: the bytes.
 * @param len: how many, at most CAPTIVE_DETECT_BUF.
 * @param end: whether more can come, or how it ended.
 * @param ex: the expected answer.
 * @param status: the status is returned, 0 if there is no complete status
 *	line (yet).
 * @return the verdict, never cpv_undecided if end is not cpe_more.
 */
enum captive_page_verdict captive_page_judge(const uint8_t* buf, size_t len,
	enum captive_page_end end, const struct captive_page_expect* ex,
	int* status);

/**
 * The word of a verdict: open, login or none.
 * @param v: the verdict.
 * @return the word.
 */
const char* captive_page_verdict_str(enum captive_page_verdict v);

/**
 * The address of a host from the rrset cache, expired or not, through its
 * CNAMEs in the cache. No lookup is made. Bogus records are passed over.
 * @param cache: the rrset cache.
 * @param name: the host name, wire format.
 * @param namelen: its length.
 * @param addr: the address is filled in, the port is left alone.
 * @return 0 if there is none.
 */
int captive_detect_cached_addr(struct rrset_cache* cache, uint8_t* name,
	size_t namelen, struct sockaddr_in* addr);

/** the end of a request */
struct captive_detect_result {
	/** open, login or none */
	enum captive_page_verdict verdict;
	/** the HTTP status, 0 if there was none */
	int status;
	/** ms since the request was started (with the window) */
	long long ms;
	/** the number of the window it was started for */
	unsigned int seq;
	/** the interface of the lease, "" if unknown */
	char ifname[32];
	/** for none: why, fixed words; else "" */
	const char* why;
};

/** connect a socket to the test page, bound to the interface if it is not 0:
 * returns the descriptor, -1 if it could not be bound (or made), -2 if the
 * connect failed at once (captive_sys_page_connect; tests have another) */
typedef int captive_detect_connect_type(struct sockaddr_storage* addr,
	socklen_t addrlen, unsigned int ifindex);

/** the detector, owned by worker 0 */
struct captive_detect;

/**
 * Create the detector.
 * @param base: the event base of worker 0.
 * @param cfg: the configuration, with captive-detect-url and -expect. What
 *	is needed of it is copied (a change needs a reload).
 * @param cache: the rrset cache.
 * @param conn: connects the socket.
 * @param cb: called with the verdict, once for each request that is not
 *	cancelled; it may start or cancel a request.
 * @param arg: its argument.
 * @return the detector, NULL on failure (logged).
 */
struct captive_detect* captive_detect_create(struct comm_base* base,
	struct config_file* cfg, struct rrset_cache* cache,
	captive_detect_connect_type* conn,
	void (*cb)(void*, const struct captive_detect_result*), void* arg);

/**
 * Delete the detector, and the request that is under way without a verdict.
 * @param d: the detector, or NULL.
 */
void captive_detect_delete(struct captive_detect* d);

/**
 * Ask the test page. A request that is under way is cancelled first. The
 * callback can be called before this returns (with none).
 * @param d: the detector.
 * @param seq: the number of the window.
 * @param ifname: the interface of the lease.
 * @param ifindex: its number, 0 if unknown.
 * @param left_ms: the time it has: the hold time of the window.
 */
void captive_detect_start(struct captive_detect* d, unsigned int seq,
	const char* ifname, unsigned int ifindex, long long left_ms);

/**
 * End the request that is under way, and its retry, without a verdict.
 * @param d: the detector.
 */
void captive_detect_cancel(struct captive_detect* d);

/**
 * The time of the request is over: it ends with the verdict none, if one is
 * under way.
 * @param d: the detector.
 */
void captive_detect_expire(struct captive_detect* d);

/**
 * Whether a request (or its retry) is under way.
 * @param d: the detector.
 * @param ifname: only one of this interface, or NULL for any.
 * @return 1 if so.
 */
int captive_detect_busy(struct captive_detect* d, const char* ifname);

/**
 * TESTS ONLY (testbound, JOIN_PAGE): the request that is under way gets this
 * verdict, as if the page had been read.
 * @param d: the detector.
 * @param v: the verdict; none is asked again as always.
 * @return 0 if no request is connected.
 */
int captive_detect_test_verdict(struct captive_detect* d,
	enum captive_page_verdict v);

/** the test page's connection can be written or read */
int captive_detect_io_cb(struct comm_point* c, void* arg, int error,
	struct comm_reply* reply);

/** the retry of a request is due, or its time is over */
void captive_detect_timer_cb(void* arg);

#endif /* SERVICES_CAPTIVE_DETECT_H */
