/*
 * adblock/adb_regex.c - regular expressions for adblock filter rules.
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
 * PCRE2 wrapper for the regex rules of adblock filter lists.
 */
#include "config.h"
#include "adblock/adb_regex.h"
#ifdef HAVE_PCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#endif

/** most backtracking steps of one match (pcre2_set_match_limit) */
#define ADB_REGEX_MATCH_LIMIT 100000
/** deepest backtracking of one match (pcre2_set_depth_limit) */
#define ADB_REGEX_DEPTH_LIMIT 1000
/** most heap for one match, KiB (pcre2_set_heap_limit) */
#define ADB_REGEX_HEAP_LIMIT 1024
/** longest pattern taken */
#define ADB_REGEX_MAX_PATTERN 1024

/**
 * Refuse the constructs PCRE2 has and RE2 (Go regexp, which AdGuard uses)
 * does not, so that a rule AdGuard drops is dropped here too.
 * @return NULL if the pattern is fine, else why not.
 */
static const char*
re2_only(const char* p, size_t len)
{
	size_t i = 0;
	int inclass = 0;
	while(i < len) {
		char c = p[i];
		if(c == '\\') {
			char e;
			if(i + 1 >= len)
				return "trailing backslash";
			e = p[i+1];
			if(!inclass && e >= '1' && e <= '9')
				return "backreferences not supported";
			if(e == 'g' || e == 'k' || e == 'K' || e == 'R' ||
				e == 'X' || e == 'G' || e == 'Z' || e == 'h' ||
				e == 'H' || e == 'V' || e == 'N' || e == 'o' ||
				e == 'c' || e == 'e' || e == 'u' || e == 'U' ||
				e == 'l' || e == 'L')
				return "escape not in RE2";
			i += 2;
			continue;
		}
		if(inclass) {
			if(c == ']')
				inclass = 0;
			i++;
			continue;
		}
		if(c == '[') {
			inclass = 1;
			i++;
			/* a ']' right after '[' or '[^' is a literal */
			if(i < len && p[i] == '^')
				i++;
			if(i < len && p[i] == ']')
				i++;
			continue;
		}
		if(c == '(' && i + 1 < len && p[i+1] == '*')
			return "verbs not supported";
		if(c == '(' && i + 2 < len && p[i+1] == '?') {
			char g = p[i+2];
			if(g == '=' || g == '!' || g == '>' || g == '|' ||
				g == '(' || g == 'R' || g == '&' || g == '+' ||
				g == '#' || (g >= '0' && g <= '9') ||
				(g == '<' && i + 3 < len && (p[i+3] == '=' ||
				p[i+3] == '!')) || (g == 'P' && i + 3 < len &&
				(p[i+3] == '=' || p[i+3] == '>')))
				return "group syntax not in RE2";
		}
		if((c == '*' || c == '+' || c == '?' || c == '}') &&
			i + 1 < len && p[i+1] == '+')
			return "possessive repetition not supported";
		if(c == '{' && i + 1 < len && p[i+1] == ',')
			return "{,n} is not a repetition in RE2";
		i++;
	}
	return NULL;
}

#ifdef HAVE_PCRE2

/** compiled expression */
struct adb_regex {
	/** the code */
	pcre2_code* code;
	/** JIT compiled */
	int jit;
};

/** scratch */
struct adb_regex_scratch {
	/** match data, one pair */
	pcre2_match_data* md;
	/** match context with the limits */
	pcre2_match_context* mc;
};

int
adb_regex_available(void)
{
	return 1;
}

struct adb_regex*
adb_regex_compile(const char* pattern, size_t len, int icase,
	const char** err)
{
	struct adb_regex* re;
	int errcode = 0;
	PCRE2_SIZE erroff = 0;
	/* PCRE2_NO_START_OPTIMIZE: the start-of-match optimisation of PCRE2
	 * 10.49 misses matches after a (...){0} group (found by fuzzing
	 * against Go regexp); hostnames are short, it costs little */
	uint32_t opts = PCRE2_DOLLAR_ENDONLY | PCRE2_NEVER_BACKSLASH_C |
		PCRE2_NO_AUTO_CAPTURE | PCRE2_NEVER_UTF | PCRE2_NEVER_UCP |
		PCRE2_NO_START_OPTIMIZE;
	if(len > ADB_REGEX_MAX_PATTERN) {
		*err = "pattern too long";
		return NULL;
	}
	if((*err = re2_only(pattern, len)) != NULL)
		return NULL;
	if(icase)
		opts |= PCRE2_CASELESS;
	re = calloc(1, sizeof(*re));
	if(!re) {
		*err = "out of memory";
		return NULL;
	}
	re->code = pcre2_compile((PCRE2_SPTR)pattern, len, opts, &errcode,
		&erroff, NULL);
	if(!re->code) {
		*err = "syntax error";
		free(re);
		return NULL;
	}
	re->jit = (pcre2_jit_compile(re->code, PCRE2_JIT_COMPLETE) == 0);
	return re;
}

struct adb_regex_scratch*
adb_regex_scratch_create(void)
{
	struct adb_regex_scratch* sc = calloc(1, sizeof(*sc));
	if(!sc)
		return NULL;
	sc->md = pcre2_match_data_create(1, NULL);
	sc->mc = pcre2_match_context_create(NULL);
	if(!sc->md || !sc->mc) {
		adb_regex_scratch_delete(sc);
		return NULL;
	}
	pcre2_set_match_limit(sc->mc, ADB_REGEX_MATCH_LIMIT);
	pcre2_set_depth_limit(sc->mc, ADB_REGEX_DEPTH_LIMIT);
	pcre2_set_heap_limit(sc->mc, ADB_REGEX_HEAP_LIMIT);
	return sc;
}

void
adb_regex_scratch_delete(struct adb_regex_scratch* sc)
{
	if(!sc)
		return;
	if(sc->md)
		pcre2_match_data_free(sc->md);
	if(sc->mc)
		pcre2_match_context_free(sc->mc);
	free(sc);
}

int
adb_regex_match(const struct adb_regex* re, struct adb_regex_scratch* sc,
	const char* s, size_t len)
{
	int r;
	if(re->jit)
		r = pcre2_jit_match(re->code, (PCRE2_SPTR)s, len, 0, 0,
			sc->md, sc->mc);
	else	r = pcre2_match(re->code, (PCRE2_SPTR)s, len, 0, 0,
			sc->md, sc->mc);
	if(r >= 0)
		return 1;
	if(r == PCRE2_ERROR_NOMATCH)
		return 0;
	/* a limit (match, depth, heap) or another error: no answer */
	return -1;
}

void
adb_regex_free(struct adb_regex* re)
{
	if(!re)
		return;
	pcre2_code_free(re->code);
	free(re);
}

#else /* !HAVE_PCRE2 */

int
adb_regex_available(void)
{
	return 0;
}

struct adb_regex*
adb_regex_compile(const char* pattern, size_t len, int icase,
	const char** err)
{
	(void)pattern;
	(void)len;
	(void)icase;
	(void)re2_only;
	*err = "built without PCRE2 (configure --with-libpcre2)";
	return NULL;
}

struct adb_regex_scratch*
adb_regex_scratch_create(void)
{
	/* not NULL, so that callers need no special case */
	return (struct adb_regex_scratch*)calloc(1, 1);
}

void
adb_regex_scratch_delete(struct adb_regex_scratch* sc)
{
	free(sc);
}

int
adb_regex_match(const struct adb_regex* re, struct adb_regex_scratch* sc,
	const char* s, size_t len)
{
	(void)re;
	(void)sc;
	(void)s;
	(void)len;
	return 0;
}

void
adb_regex_free(struct adb_regex* re)
{
	(void)re;
}

#endif /* HAVE_PCRE2 */
