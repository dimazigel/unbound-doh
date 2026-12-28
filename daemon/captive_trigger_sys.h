/*
 * daemon/captive_trigger_sys.h - cafe mode, the join trigger: the system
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
 * The only place where the join trigger (services/captive_trigger.h) calls
 * the system: the routing socket, interface names and flags, and the network
 * store of macOS; and, for the detector (services/captive_detect.h), the
 * socket of the test page. The daemon and testbound use these; testbound has
 * its own stand-ins (testcode/fake_event.c), so a replay never touches the
 * routing socket or the network store of the host, and connects to nothing.
 * All of it runs on worker 0.
 */

#ifndef DAEMON_CAPTIVE_TRIGGER_SYS_H
#define DAEMON_CAPTIVE_TRIGGER_SYS_H
#include "services/captive_trigger.h"

/**
 * Open the routing socket: PF_ROUTE, raw, non-blocking, no privilege
 * needed. Returns -1 where there is none (a build without
 * USE_CAPTIVE_ROUTE) or on error (logged).
 * @return the descriptor or -1.
 */
int captive_sys_route_open(void);

/**
 * Read one routing message, decode it (captive_rtm_decode), and fill in the
 * interface name from its number and the flags of the interface, which the
 * message does not carry for an address event.
 * @param fd: the routing socket.
 * @param ev: filled in; ev->kind is rtm_ignore or rtm_bad for a message the
 *	trigger does not care about.
 * @return 1 if a message was read (ev->kind is rtm_overflow when the
 *	kernel dropped messages), 0 if there is none now, -1 if the socket is
 *	broken.
 */
int captive_sys_route_read(int fd, struct captive_rtm_event* ev);

/**
 * Connect a TCP socket for the test page (captive_detect_connect_type):
 * non-blocking, bound to the interface before the connect.
 * @param addr: the address of the test page.
 * @param addrlen: its length.
 * @param ifindex: the interface, 0 for none.
 * @return the descriptor, -1 if there is no socket or it could not be bound,
 *	-2 if the connect failed at once.
 */
int captive_sys_page_connect(struct sockaddr_storage* addr, socklen_t addrlen,
	unsigned int ifindex);

/**
 * The store reader of this system: a snapshot function and its argument.
 * Without a store (anything but macOS) the snapshot is NULL.
 * @param ops: filled in.
 * @return the argument to hand to captive_sys_ops_free, or NULL (not an
 *	error: there is nothing to free).
 */
void* captive_sys_ops_create(struct captive_trigger_ops* ops);

/**
 * Free what captive_sys_ops_create made.
 * @param arg: its return value.
 */
void captive_sys_ops_free(void* arg);

#endif /* DAEMON_CAPTIVE_TRIGGER_SYS_H */
