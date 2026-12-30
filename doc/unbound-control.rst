..
    WHEN EDITING MAKE SURE EACH SENTENCE STARTS ON A NEW LINE

..
    IT HELPS RENDERERS TO DO THE RIGHT THING WRT SPACE

..
    IT HELPS PEOPLE DIFFING THE CHANGES

..
    WHEN EDITING MAKE SURE EACH SENTENCE STARTS ON A NEW LINE

..
    IT HELPS RENDERERS TO DO THE RIGHT THING WRT SPACE

..
    IT HELPS PEOPLE DIFFING THE CHANGES

..
    WHEN EDITING MAKE SURE EACH SENTENCE STARTS ON A NEW LINE

..
    IT HELPS RENDERERS TO DO THE RIGHT THING WRT SPACE

..
    IT HELPS PEOPLE DIFFING THE CHANGES

..
    WHEN EDITING MAKE SURE EACH SENTENCE STARTS ON A NEW LINE

..
    IT HELPS RENDERERS TO DO THE RIGHT THING WRT SPACE

..
    IT HELPS PEOPLE DIFFING THE CHANGES

.. program:: unbound-control

unbound-control(8)
==================

Synopsis
--------

**unbound-control** [``-hq``] [``-c cfgfile``] [``-s server``] command

Description
-----------

``unbound-control`` performs remote administration on the
:doc:`unbound(8)</manpages/unbound>` DNS server.
It reads the configuration file, contacts the Unbound server over TLS sends the
command and displays the result.

The available options are:

.. option:: -h

    Show the version and commandline option help.

.. option:: -c <cfgfile>

    The config file to read with settings.
    If not given the default config file
    :file:`@ub_conf_file@` is used.

.. option:: -s <server[@port]>

    IPv4 or IPv6 address of the server to contact.
    If not given, the address is read from the config file.

.. option:: -q

    Quiet, if the option is given it does not print anything if it works ok.

Commands
--------

There are several commands that the server understands.


@@UAHL@unbound-control.commands@start@@
    Start the server.
    Simply execs :doc:`unbound(8)</manpages/unbound>`.
    The ``unbound`` executable is searched for in the **PATH** set in the
    environment.
    It is started with the config file specified using :option:`-c` or the
    default config file.


@@UAHL@unbound-control.commands@stop@@
    Stop the server.
    The server daemon exits.


@@UAHL@unbound-control.commands@reload@@
    Reload the server.
    This flushes the cache and reads the config file fresh.


@@UAHL@unbound-control.commands@reload_keep_cache@@
    Reload the server but try to keep the RRset and message cache if
    (re)configuration allows for it.
    That means the caches sizes and the number of threads must not change
    between reloads.


@@UAHL@unbound-control.commands@fast_reload@@ [``+dpv``]
    Reload the server, but keep downtime to a minimum, so that user queries
    keep seeing service.
    This needs the code compiled with threads.
    The config is loaded in a thread, and prepared, then it briefly pauses the
    existing server and updates config options.
    The intent is that the pause does not impact the service of user queries.
    The cache is kept.
    Also user queries worked on are kept and continue, but with the new config
    options.

    .. note::
        This command is experimental at this time.

    The amount of temporal memory needed during a fast_reload is twice the
    amount needed for configuration.
    This is because Unbound temporarily needs to store both current
    configuration values and new ones while trying to fast_reload.
    Zones loaded from disk (authority zones and RPZ zones) are included in such
    memory needs.

    Options that can be changed are for
    :ref:`forwards<unbound.conf.forward>`,
    :ref:`stubs<unbound.conf.stub>`,
    :ref:`views<unbound.conf.view>`,
    :ref:`authority zones<unbound.conf.auth>`,
    :ref:`RPZ zones<unbound.conf.rpz>` and
    :ref:`local zones<unbound.conf.local-zone>`.

    Also
    :ref:`access-control<unbound.conf.access-control>` and similar options,
    :ref:`interface-action<unbound.conf.interface-action>` and similar
    options and
    :ref:`tcp-connection-limit<unbound.conf.tcp-connection-limit>`.
    It can reload some
    :ref:`define-tag<unbound.conf.define-tag>`
    changes, more on that below.
    Further options include
    :ref:`insecure-lan-zones<unbound.conf.insecure-lan-zones>`,
    :ref:`domain-insecure<unbound.conf.domain-insecure>`,
    :ref:`trust-anchor-file<unbound.conf.trust-anchor-file>`,
    :ref:`trust-anchor<unbound.conf.trust-anchor>`,
    :ref:`trusted-keys-file<unbound.conf.trusted-keys-file>`,
    :ref:`auto-trust-anchor-file<unbound.conf.auto-trust-anchor-file>`,
    :ref:`edns-client-string<unbound.conf.edns-client-string>`,
    ipset,
    :ref:`log-identity<unbound.conf.log-identity>`,
    :ref:`infra-cache-numhosts<unbound.conf.infra-cache-numhosts>`,
    :ref:`msg-cache-size<unbound.conf.msg-cache-size>`,
    :ref:`rrset-cache-size<unbound.conf.rrset-cache-size>`,
    :ref:`key-cache-size<unbound.conf.key-cache-size>`,
    :ref:`ratelimit-size<unbound.conf.ratelimit-size>`,
    :ref:`neg-cache-size<unbound.conf.neg-cache-size>`,
    :ref:`num-queries-per-thread<unbound.conf.num-queries-per-thread>`,
    :ref:`jostle-timeout<unbound.conf.jostle-timeout>`,
    :ref:`use-caps-for-id<unbound.conf.use-caps-for-id>`,
    :ref:`unwanted-reply-threshold<unbound.conf.unwanted-reply-threshold>`,
    :ref:`tls-use-sni<unbound.conf.tls-use-sni>`,
    :ref:`outgoing-tcp-mss<unbound.conf.outgoing-tcp-mss>`,
    :ref:`ip-dscp<unbound.conf.ip-dscp>`,
    :ref:`max-reuse-tcp-queries<unbound.conf.max-reuse-tcp-queries>`,
    :ref:`tcp-reuse-timeout<unbound.conf.tcp-reuse-timeout>`,
    :ref:`tcp-auth-query-timeout<unbound.conf.tcp-auth-query-timeout>`,
    :ref:`delay-close<unbound.conf.delay-close>`.
    :ref:`iter-scrub-promiscuous<unbound.conf.iter-scrub-promiscuous>`.
    :ref:`tls-service-key<unbound.conf.tls-service-key>`.
    :ref:`tls-service-pem<unbound.conf.tls-service-pem>`.

    It does not work with
    :ref:`interface<unbound.conf.interface>` and
    :ref:`outgoing-interface<unbound.conf.outgoing-interface>` changes,
    also not with
    :ref:`remote control<unbound.conf.remote>`,
    :ref:`outgoing-port-permit<unbound.conf.outgoing-port-permit>`,
    :ref:`outgoing-port-avoid<unbound.conf.outgoing-port-avoid>`,
    :ref:`msg-buffer-size<unbound.conf.msg-buffer-size>`,
    any **\*-slabs** options and
    :ref:`statistics-interval<unbound.conf.statistics-interval>` changes.

    For :ref:`dnstap<unbound.conf.dnstap>` these options can be changed:
    :ref:`dnstap-log-resolver-query-messages<unbound.conf.dnstap.dnstap-log-resolver-query-messages>`,
    :ref:`dnstap-log-resolver-response-messages<unbound.conf.dnstap.dnstap-log-resolver-response-messages>`,
    :ref:`dnstap-log-client-query-messages<unbound.conf.dnstap.dnstap-log-client-query-messages>`,
    :ref:`dnstap-log-client-response-messages<unbound.conf.dnstap.dnstap-log-client-response-messages>`,
    :ref:`dnstap-log-forwarder-query-messages<unbound.conf.dnstap.dnstap-log-forwarder-query-messages>` and
    :ref:`dnstap-log-forwarder-response-messages<unbound.conf.dnstap.dnstap-log-forwarder-response-messages>`.

    It does not work with these options:
    :ref:`dnstap-enable<unbound.conf.dnstap.dnstap-enable>`,
    :ref:`dnstap-bidirectional<unbound.conf.dnstap.dnstap-bidirectional>`,
    :ref:`dnstap-socket-path<unbound.conf.dnstap.dnstap-socket-path>`,
    :ref:`dnstap-ip<unbound.conf.dnstap.dnstap-ip>`,
    :ref:`dnstap-tls<unbound.conf.dnstap.dnstap-tls>`,
    :ref:`dnstap-tls-server-name<unbound.conf.dnstap.dnstap-tls-server-name>`,
    :ref:`dnstap-tls-cert-bundle<unbound.conf.dnstap.dnstap-tls-cert-bundle>`,
    :ref:`dnstap-tls-client-key-file<unbound.conf.dnstap.dnstap-tls-client-key-file>` and
    :ref:`dnstap-tls-client-cert-file<unbound.conf.dnstap.dnstap-tls-client-cert-file>`.

    The options
    :ref:`dnstap-send-identity<unbound.conf.dnstap.dnstap-send-identity>`,
    :ref:`dnstap-send-version<unbound.conf.dnstap.dnstap-send-version>`,
    :ref:`dnstap-identity<unbound.conf.dnstap.dnstap-identity>`, and
    :ref:`dnstap-version<unbound.conf.dnstap.dnstap-version>` can be loaded
    when ``+p`` is not used.

    The ``+v`` option makes the output verbose which includes the time it took
    to do the reload.
    With ``+vv`` it is more verbose which includes the amount of memory that
    was allocated temporarily to perform the reload; this amount of memory can
    be big if the config has large contents.
    In the timing output the 'reload' time is the time during which the server
    was paused.

    The ``+p`` option makes the reload not pause threads, they keep running.
    Locks are acquired, but items are updated in sequence, so it is possible
    for threads to see an inconsistent state with some options from the old
    and some options from the new config, such as cache TTL parameters from the
    old config and forwards from the new config.
    The stubs and forwards are updated at the same time, so that they are
    viewed consistently, either old or new values together.
    The option makes the reload time take eg. 3 microseconds instead of 0.3
    milliseconds during which the worker threads are interrupted.
    So, the interruption is much shorter, at the expense of some inconsistency.
    After the reload itself, every worker thread is briefly contacted to make
    them release resources, this makes the delete timing a little longer, and
    takes up time from the remote control servicing worker thread.

    With the nopause option (``+p``), the reload does not work to reload some
    options, that fast reload works on without the nopause option:
    :ref:`val-bogus-ttl<unbound.conf.val-bogus-ttl>`,
    :ref:`val-override-date<unbound.conf.val-override-date>`,
    :ref:`val-sig-skew-min<unbound.conf.val-sig-skew-min>`,
    :ref:`val-sig-skew-max<unbound.conf.val-sig-skew-max>`,
    :ref:`val-max-restart<unbound.conf.val-max-restart>`,
    :ref:`val-nsec3-keysize-iterations<unbound.conf.val-nsec3-keysize-iterations>`,
    :ref:`target-fetch-policy<unbound.conf.target-fetch-policy>`,
    :ref:`outbound-msg-retry<unbound.conf.outbound-msg-retry>`,
    :ref:`max-sent-count<unbound.conf.max-sent-count>`,
    :ref:`max-query-restarts<unbound.conf.max-query-restarts>`,
    :ref:`do-not-query-address<unbound.conf.do-not-query-address>`,
    :ref:`do-not-query-localhost<unbound.conf.do-not-query-localhost>`,
    :ref:`private-address<unbound.conf.private-address>`,
    :ref:`private-domain<unbound.conf.private-domain>`,
    :ref:`caps-exempt<unbound.conf.caps-exempt>`,
    :ref:`nat64-prefix<unbound.conf.nat64.nat64-prefix>`,
    :ref:`do-nat64<unbound.conf.nat64.do-nat64>`,
    :ref:`infra-host-ttl<unbound.conf.infra-host-ttl>`,
    :ref:`infra-keep-probing<unbound.conf.infra-keep-probing>`,
    :ref:`ratelimit<unbound.conf.ratelimit>`,
    :ref:`ip-ratelimit<unbound.conf.ip-ratelimit>`,
    :ref:`ip-ratelimit-cookie<unbound.conf.ip-ratelimit-cookie>`,
    :ref:`wait-limit-netblock<unbound.conf.wait-limit-netblock>`,
    :ref:`wait-limit-cookie-netblock<unbound.conf.wait-limit-cookie-netblock>`,
    :ref:`ratelimit-below-domain<unbound.conf.ratelimit-below-domain>`,
    :ref:`ratelimit-for-domain<unbound.conf.ratelimit-for-domain>`,
    :ref:`allow-proxy<unbound.conf.allow-proxy>`.

    The ``+d`` option makes the reload drop queries that the worker threads are
    working on.
    This is like
    :ref:`flush_requestlist<unbound-control.commands.flush_requestlist>`.
    Without it the queries are kept so that users keep getting answers for
    those queries that are currently processed.
    The drop makes it so that queries during the life time of the
    query processing see only old, or only new config options.

    When there are changes to the config tags, from the
    :ref:`define-tag<unbound.conf.define-tag>` option,
    then the ``+d`` option is implicitly turned on with a warning printout, and
    queries are dropped.
    This is to stop references to the old tag information, by the old
    queries.
    If the number of tags is increased in the newly loaded config, by
    adding tags at the end, then the implicit ``+d`` option is not needed.

    For response ip, that is actions associated with IP addresses, and perhaps
    intersected with access control tag and action information, those settings
    are stored with a query when it comes in based on its source IP address.
    The old information is kept with the query until the queries are done.
    This is gone when those queries are resolved and finished, or it is
    possible to flush the requestlist with ``+d``.


@@UAHL@unbound-control.commands@verbosity@@ *number*
    Change verbosity value for logging.
    Same values as the **verbosity:** keyword in
    :doc:`unbound.conf(5)</manpages/unbound.conf>`.
    This new setting lasts until the server is issued a reload (taken from
    config file again), or the next verbosity control command.


@@UAHL@unbound-control.commands@log_reopen@@
    Reopen the logfile, close and open it.
    Useful for logrotation to make the daemon release the file it is logging
    to.
    If you are using syslog it will attempt to close and open the syslog (which
    may not work if chrooted).


@@UAHL@unbound-control.commands@stats@@
    Print statistics.
    Resets the internal counters to zero, this can be controlled using the
    **statistics-cumulative:** config statement.
    Statistics are printed with one ``[name]: [value]`` per line.


@@UAHL@unbound-control.commands@stats_noreset@@
    Peek at statistics.
    Prints them like the stats command does, but does not reset the internal
    counters to zero.


@@UAHL@unbound-control.commands@status@@
    Display server status.
    Exit code 3 if not running (the connection to the port is refused), 1 on
    error, 0 if running.


@@UAHL@unbound-control.commands@local_zone@@ *name type*
    Add new local zone with name and type.
    Like local-zone config statement.
    If the zone already exists, the type is changed to the given argument.


@@UAHL@unbound-control.commands@local_zone_remove@@ *name*
    Remove the local zone with the given name.
    Removes all local data inside it.
    If the zone does not exist, the command succeeds.


@@UAHL@unbound-control.commands@local_data@@ *RR data...*
    Add new local data, the given resource record.
    Like **local-data:** keyword, except for when no covering zone exists.
    In that case this remote control command creates a transparent zone with
    the same name as this record.


@@UAHL@unbound-control.commands@local_data_remove@@ *name*
    Remove all RR data from local name.
    If the name already has no items, nothing happens.
    Often results in NXDOMAIN for the name (in a static zone), but if the name
    has become an empty nonterminal (there is still data in domain names below
    the removed name), NOERROR nodata answers are the result for that name.
    With a specific RR instead of a domain name, that specific record is
    removed from the local data, and not all the RR data.


@@UAHL@unbound-control.commands@local_zones@@
    Add local zones read from stdin of unbound-control.
    Input is read per line, with name space type on a line.
    For bulk additions.


@@UAHL@unbound-control.commands@local_zones_remove@@
    Remove local zones read from stdin of unbound-control.
    Input is one name per line.
    For bulk removals.


@@UAHL@unbound-control.commands@local_datas@@
    Add local data RRs read from stdin of unbound-control.
    Input is one RR per line.
    For bulk additions.


@@UAHL@unbound-control.commands@local_datas_remove@@
    Remove local data RRs read from stdin of unbound-control.
    Input is one name per line.
    For bulk removals.


@@UAHL@unbound-control.commands@dump_cache@@
    The contents of the cache is printed in a text format to stdout.
    You can redirect it to a file to store the cache in a file.
    With :ref:`cache-refresh: yes<unbound.conf.cache-refresh>`, the records of
    an answer that came through the fallback of a forward-first or stub-first
    zone are left out: only the msg line is printed, and load_cache does not
    load it.
    cache_lookup shows them.
    Not supported in remote Unbounds in multi-process operation.


@@UAHL@unbound-control.commands@load_cache@@
    The contents of the cache is loaded from stdin.
    Uses the same format as dump_cache uses.
    Loading the cache with old, or wrong data can result in old or wrong data
    returned to clients.
    Loading data into the cache in this way is supported in order to aid with
    debugging.
    Not supported in remote Unbounds in multi-process operation.


@@UAHL@unbound-control.commands@cache_lookup@@ [``+t``] *names*
    Print to stdout the RRsets and messages that are in the cache.
    For every name listed the content at or under the name is printed.
    Several names separated by spaces can be given, each is printed.
    When subnetcache is enabled, also matching entries from the subnet
    cache are printed.

    The ``+t`` option allows tld and root names.
    With it names like 'com' and '.' can be used, but it takes a lot of
    effort to look up in the cache.


@@UAHL@unbound-control.commands@lookup@@ *name*
    Print to stdout the name servers that would be used to look up the name
    specified.


@@UAHL@unbound-control.commands@flush@@ [``+c``] *name*
    Remove the name from the cache.
    Removes the types A, AAAA, NS, SOA, CNAME, DNAME, MX, PTR, SRV, NAPTR,
    SVCB and HTTPS.
    Because that is fast to do.
    Other record types can be removed using **flush_type** or **flush_zone**.

    The ``+c`` option removes the items also from the cachedb cache.
    If cachedb is in use.


@@UAHL@unbound-control.commands@flush_type@@ [``+c``] *name type*
    Remove the name, type information from the cache.

    The ``+c`` option removes the items also from the cachedb cache.
    If cachedb is in use.


@@UAHL@unbound-control.commands@flush_zone@@ [``+c``] name
    Remove all information at or below the name from the cache.
    The rrsets and key entries are removed so that new lookups will be
    performed.
    This needs to walk and inspect the entire cache, and is a slow operation.
    The entries are set to expired in the implementation of this command (so,
    with serve-expired enabled, it'll serve that information but schedule a
    prefetch for new information).

    The ``+c`` option removes the items also from the cachedb cache.
    If cachedb is in use.


@@UAHL@unbound-control.commands@flush_bogus@@ [``+c``]
    Remove all bogus data from the cache.

    The ``+c`` option removes the items also from the cachedb cache.
    If cachedb is in use.


@@UAHL@unbound-control.commands@flush_negative@@ [``+c``]
    Remove all negative data from the cache.
    This is nxdomain answers, nodata answers and servfail answers.
    Also removes bad key entries (which could be due to failed lookups) from
    the dnssec key cache, and iterator last-resort lookup failures from the
    rrset cache.

    The ``+c`` option removes the items also from the cachedb cache.
    If cachedb is in use.


@@UAHL@unbound-control.commands@flush_stats@@
    Reset statistics to zero.


@@UAHL@unbound-control.commands@flush_requestlist@@
    Drop the queries that are worked on.
    Stops working on the queries that the server is working on now.
    The cache is unaffected.
    No reply is sent for those queries, probably making those users request
    again later.
    Useful to make the server restart working on queries with new settings,
    such as a higher verbosity level.


@@UAHL@unbound-control.commands@dump_requestlist@@
    Show what is worked on.
    Prints all queries that the server is currently working on.
    Prints the time that users have been waiting.
    For internal requests, no time is printed.
    And then prints out the module status.
    This prints the queries from the first thread, and not queries that are
    being serviced from other threads.


@@UAHL@unbound-control.commands@flush_infra@@ *all|IP*
    If all then entire infra cache is emptied.
    If a specific IP address, the entry for that address is removed from the
    cache.
    It contains EDNS, ping and lameness data.

    With :ref:`cache-refresh<unbound.conf.cache-refresh>`, all also makes
    every upstream whose refreshes are paused be probed at once, and its
    pauses start over with the shortest one; so is an upstream group other
    than the default that is not paused but whose last refresh failed.
    The default group is probed once one of its names is due that is not
    left out.
    While refreshes also wait for a client (see
    :ref:`cache-refresh-quiet<unbound.conf.cache-refresh-quiet>`), the probe
    goes out after the next query.
    A script that notices a change of network (another Wi-Fi, a VPN that went
    down, a login page that was passed) can use it to end such pauses early.
    A probe that is already on its way is kept.
    Use
    :ref:`flush_requestlist<unbound-control.commands.flush_requestlist>`
    before it, not after: it would drop the probe.


@@UAHL@unbound-control.commands@dump_infra@@
    Show the contents of the infra cache.


@@UAHL@unbound-control.commands@set_option@@ *opt: val*
    Set the option to the given value without a reload.
    The cache is therefore not flushed.
    The option must end with a ``':'`` and whitespace must be between the
    option and the value.
    Some values may not have an effect if set this way, the new values are not
    written to the config file, not all options are supported.
    This is different from the set_option call in libunbound, where all values
    work because Unbound has not been initialized.

    The values that work are: statistics-interval, statistics-cumulative,
    do-not-query-localhost,  harden-short-bufsize, harden-large-queries,
    harden-glue, harden-dnssec-stripped, harden-below-nxdomain,
    harden-referral-path,  prefetch, prefetch-key, log-queries, hide-identity,
    hide-version, identity, version, val-log-level, val-log-squelch,
    ignore-cd-flag, add-holddown, del-holddown, keep-missing, tcp-upstream,
    ssl-upstream, max-udp-size, ratelimit, ip-ratelimit, cache-max-ttl,
    cache-min-ttl, cache-max-negative-ttl.


@@UAHL@unbound-control.commands@get_option@@ *opt*
    Get the value of the option.
    Give the option name without a trailing ``':'``.
    The value is printed.
    If the value is ``""``, nothing is printed and the connection closes.
    On error ``'error ...'`` is printed (it gives a syntax error on unknown
    option).
    For some options a list of values, one on each line, is printed.
    The options are shown from the config file as modified with set_option.
    For some options an override may have been taken that does not show up with
    this command, not results from e.g. the verbosity and forward control
    commands.
    Not all options work, see list_stubs, list_forwards, list_local_zones and
    list_local_data for those.


@@UAHL@unbound-control.commands@list_stubs@@
    List the stub zones in use.
    These are printed one by one to the output.
    This includes the root hints in use.


@@UAHL@unbound-control.commands@list_forwards@@
    List the forward zones in use.
    These are printed zone by zone to the output.


@@UAHL@unbound-control.commands@list_insecure@@
    List the zones with domain-insecure.


@@UAHL@unbound-control.commands@list_local_zones@@
    List the local zones in use.
    These are printed one per line with zone type.


@@UAHL@unbound-control.commands@list_local_data@@
    List the local data RRs in use.
    The resource records are printed.


@@UAHL@unbound-control.commands@insecure_add@@ *zone*
    Add a domain-insecure for the given zone, like the statement in
    unbound.conf.
    Adds to the running Unbound without affecting the cache
    contents (which may still be bogus, use flush_zone to remove it), does not
    affect the config file.


@@UAHL@unbound-control.commands@insecure_remove@@ *zone*
    Removes domain-insecure for the given zone.


@@UAHL@unbound-control.commands@forward_add@@ [``+it``] *zone addr ...*
    Add a new forward zone to running Unbound.
    With ``+i`` option also adds a domain-insecure for the zone (so it can
    resolve insecurely if you have a DNSSEC root trust anchor configured for
    other names).
    The addr can be IP4, IP6 or nameserver names, like forward-zone config in
    unbound.conf.
    The ``+t`` option sets it to use TLS upstream, like
    :ref:`forward-tls-upstream: yes<unbound.conf.forward.forward-tls-upstream>`.


@@UAHL@unbound-control.commands@forward_remove@@ [``+i``] *zone*
    Remove a forward zone from running Unbound.
    The ``+i`` also removes a domain-insecure for the zone.


@@UAHL@unbound-control.commands@stub_add@@ [``+ipt``] *zone addr ...*
    Add a new stub zone to running Unbound.
    With ``+i`` option also adds a domain-insecure for the zone.
    With ``+p`` the stub zone is set to prime, without it it is set to
    notprime.
    The addr can be IP4, IP6 or nameserver names, like the **stub-zone:**
    config in unbound.conf.
    The ``+t`` option sets it to use TLS upstream, like
    :ref:`stub-tls-upstream: yes<unbound.conf.stub.stub-tls-upstream>`.


@@UAHL@unbound-control.commands@stub_remove@@ [``+i``] *zone*
    Remove a stub zone from running Unbound.
    The ``+i`` also removes a domain-insecure for the zone.


@@UAHL@unbound-control.commands@forward@@ [*off* | *addr ...* ]
    Setup forwarding mode.
    Configures if the server should ask other upstream nameservers, should go
    to the internet root nameservers itself, or show the current config.
    You could pass the nameservers after a DHCP update.

    Without arguments the current list of addresses used to forward all queries
    to is printed.
    On startup this is from the forward-zone ``"."`` configuration.
    Afterwards it shows the status.
    It prints off when no forwarding is used.

    If off is passed, forwarding is disabled and the root nameservers are
    used.
    This can be used to avoid to avoid buggy or non-DNSSEC supporting
    nameservers returned from DHCP.
    But may not work in hotels or hotspots.

    If one or more IPv4 or IPv6 addresses are given, those are then used to
    forward queries to.
    The addresses must be separated with spaces.
    With ``'@port'`` the port number can be set explicitly (default port is 53
    (DNS)).

    By default the forwarder information from the config file for the root
    ``"."`` is used.
    The config file is not changed, so after a reload these changes are gone.
    Other forward zones from the config file are not affected by this command.


@@UAHL@unbound-control.commands@captive@@ [*secs* [*if=name*] *addr ...* | *off* | *join iface addr ...*]
    Cafe mode, for a network that shows a login page (a captive portal) and
    lets no traffic out before the sign-in, so that the upstream servers
    cannot be reached.
    The cache is still served, and a client's question that has no cached
    answer is sent to the network's own resolver, in plain DNS, so that the
    login page can load.
    Whatever notices the login page (for example a script that asks a test
    page) enters cafe mode, keeps renewing it while the login page shows,
    and leaves it after the sign-in.

    With *secs* (1 to 600) and one to four IPv4 or IPv6 addresses of the
    network's resolver, cafe mode is entered, or its lease renewed, for
    *secs* seconds.
    An address may carry ``'@port'`` (1 to 65535); a link-local IPv6
    address must carry ``'%interface'`` (any other address with one is
    refused).
    Host names and ``'#tls-auth-name'`` are refused, and so are the
    unspecified, multicast and broadcast addresses, every IPv4-mapped IPv6
    address (give the IPv4 address: the outgoing IPv6 sockets are
    IPv6-only), an address on the do-not-query list
    (**do-not-query-address:**, and while **do-not-query-localhost:** is
    *yes* also loopback and 0.0.0.0/8), an address
    of a family the iterator does not use (IPv6 with **do-ip6:** *no*, IPv4
    with **do-ip4:** *no* unless **do-nat64:** is *yes*), and a link-local
    IPv6 address whose ``'%interface'`` is not the name or the number of an
    interface the host has.
    An address given more than once counts once.
    Other addresses than those in effect replace them; the same addresses
    in another order renew the lease.

    The optional ``if=name`` (once, anywhere after *secs*; for example
    ``captive 120 if=en0 192.0.2.53``) names the interface of the network.
    With
    :ref:`captive-scope<unbound.conf.captive-scope>` *yes* (the default)
    every socket that Unbound opens to a destination that is not loopback
    while cafe mode is on is bound to that interface before it connects or
    sends, so that the query leaves through that network even when the
    interface has no default route (macOS holds a network with a login
    page back until the user signs in).
    The name is looked up, and a socket is bound to the interface as a
    trial, when the command is given. An unknown name is refused
    (``error: unknown interface in if=...``), a system that cannot bind a
    socket to an interface is refused (``error: this system cannot bind a
    socket to an interface; leave out if=...``), and so is an interface to
    which the process cannot bind (Linux before 5.7 needs CAP_NET_RAW,
    which Unbound drops: ``error: cannot bind a socket to interface ...``).
    Cafe mode is not entered in these cases.
    A socket that cannot be bound is a failed send, never sent without the
    interface (counted in ``num.captive.scoped_errors``).
    Another interface, or none, replaces the one in effect, like other
    addresses.
    Without ``if=`` nothing is bound, as before, and only a resolver on the
    network's own subnet can be reached while the interface has no default
    route.
    When nobody renews the lease, cafe mode ends by itself; the same command
    after that enters it again.
    Entering drops the queries that the thread of the command works on, as
    **flush_requestlist** does there.
    The command is refused (``error: captive mode does not support the
    dns64 module``, and so on) when **module-config:** has *dns64*,
    *subnetcache*, *cachedb*, *ipsecmod* or *ipset*: the first three store
    and look up answers by rules of their own that cafe mode does not
    cover, *ipsecmod* stores the A and AAAA answer in the cache itself,
    and *ipset* adds its addresses to a set of the system, where they stay
    after cafe mode.

    With *off* cafe mode is left: the queries that the thread of the
    command works on are dropped, as **flush_requestlist** does, the cache
    refresher resumes with a probe, and the infra cache is cleared, as
    **flush_infra** *all* does, so that the upstream servers that did not
    answer while the network was closed are asked at once.
    All bogus answers and bad keys in the caches are set expired, as
    **flush_bogus** does, also those that a held key fetch left (see
    below).
    When cafe mode is not in effect, *off* does nothing.

    Without arguments the state is printed: ``captive: off``, or
    ``captive: on 192.0.2.1, 47 s left, 12 asked, 3 held``: the addresses,
    the time left of the lease, the lookups sent to the network's resolver
    and the lookups held since it was entered, then ``, interface en0``
    when one was given (with ``(captive-scope: no, not used)`` when
    :ref:`captive-scope<unbound.conf.captive-scope>` is *no*).
    A link-local IPv6 address shows its interface as a number
    (``fe80::1%4``), and another interface replaces the address.

    While cafe mode is on, a cached answer wins, also for the login page's
    own name; an expired one (**serve-expired:**) is served at once,
    whatever **serve-expired-client-timeout:** says.
    A cached NXDOMAIN or SERVFAIL is no answer for a client's question about
    a name of the default upstream; a cached NODATA is.

    A client's question (with RD) without a cached answer, for a name of the
    default upstream, goes to the network's resolver.
    The default upstream is the root forward zone or the root hints: no
    forward or stub zone covers the name, or only one with the same servers
    as the root.
    Only class IN has one: a question of another class (CH, for example
    ``version.bind`` with **hide-version:** *yes*) is held.
    The answer goes to the client only: nothing of it is stored in any
    cache, it is not validated (no AD bit), its TTLs are at most 10 seconds,
    and private addresses (**private-address:**) stay in its A and AAAA
    records (the address hints of SVCB and HTTPS records are filtered as
    always); only loopback and unspecified addresses are removed, also as
    IPv4-mapped IPv6.
    When that resolver does not answer, nobody else is asked: SERVFAIL.
    It is asked in plain DNS, also with **tls-upstream:** *yes*.
    A CNAME in its answer is followed under the same rules.

    Every other lookup without a cached answer is held: SERVFAIL at once,
    nothing sent.
    That is a name under a named forward or stub zone (also with
    forward-first, and also the DS of the zone's own name), a prefetch,
    the refetch behind an expired answer, a trust anchor probe, and every
    lookup that no client asked for.
    Local zones, local data and blocked names answer as always and are not
    sent anywhere.
    An auth zone with **for-upstream:** *yes*, also a root mirror, answers a
    name as in the normal state (when a forward zone covers the name, also
    the root one, the auth zone of the forward zone's name; else the auth
    zone that covers it; for a DS, as in the normal state, the zone of the
    name one label up), and only with an authoritative answer (data,
    NODATA or NXDOMAIN).
    Where it only refers the name on, has no data (an expired zone, a failed
    ZONEMD check) or would fall back, the zone is passed over, whatever
    **fallback-enabled:** says: the name is a miss as any other, for the
    network's resolver or held.
    With a root mirror a login page under a top-level name that does not
    exist gets NXDOMAIN from the mirror and does not load.
    The cache refresher (**cache-refresh:**) sends nothing until the lease
    ends.
    No zone transfer is started (auth zones, also a root mirror, RPZ zones
    and adblock lists): no SOA probe, AXFR, IXFR or **url:** fetch goes to
    the masters.
    Such an attempt fails as one without an answer, and the zone's retry
    timer tries again (*off* does not start a transfer); a NOTIFY or
    **auth_zone_transfer** in cafe mode does not start one either.
    Each held attempt doubles the back-off of the retries, so a zone can
    be fetched only some time after *off*;
    **auth_zone_transfer** after *off* fetches it at once.
    A transfer that was already connected when cafe mode began goes on, and
    its ZONEMD check, whose DS or DNSKEY lookup is held, can fail it until
    the retry timer.

    A cached answer that must be validated again (one built from cached
    records, a CNAME chain for example) while the key of its zone is no
    longer in the key cache needs a DNSKEY or DS fetch.
    That fetch is held, so the answer is SERVFAIL in cafe mode, and the
    validator keeps a bad key and the failed answer for **val-bogus-ttl:**.
    *off* sets them expired; a lease that runs out does not.

    A lookup sends a query only while it fits the state: one that asked the
    network's resolver needs cafe mode on with the same addresses, any other
    one needs it off.
    So once the lease is over or the addresses changed, no query goes to
    the old address, and a lookup that was on its way to the upstream
    servers on another thread when cafe mode began sends nothing more there.
    Such a lookup starts over at its next send, as a new one would, and
    goes where the state now says (the network's resolver, the upstream
    servers, or held); its clients get that answer, also a client that
    joined a prefetch before cafe mode began.
    A state that keeps changing ends it in SERVFAIL at the limit of query
    restarts; that SERVFAIL is not kept in the cache.
    A lookup that cafe mode itself sent the normal way does not start over
    while the state stays the same: a name of a stub zone that a root mirror
    answers is SERVFAIL, not kept in the cache.
    One query already handed to the network layer may still be repeated
    there once.

    A client's question does not join a lookup started under another
    state: one asked just after cafe mode was entered, left, or its addresses
    replaced is resolved under the new state, while the earlier lookup goes on
    for the clients that were already waiting on it.

    When none of the queries to the network's resolver left the host (each
    send failed at once, as when the network has no route yet just after
    joining it), the client gets no reply instead of SERVFAIL, so that it
    asks again rather than keeping the failure (an operating system may keep
    a SERVFAIL for the login page and not load it).
    This repeats as long as there is no route: the client then times out.
    When the queries left and were not answered, the client gets SERVFAIL,
    and so it does when none was sent (the infra cache holds the network's
    resolver back after it did not answer).

    A lease that runs out is not the same as *off*: nothing is dropped, the
    infra cache keeps the upstream servers that did not answer held back,
    and the cache refresher stays in an ordinary quiet pause that the next
    client query ends (with **cache-refresh-quiet:** *0*, the next tick).
    The bad keys and failed answers of held key fetches stay until
    **val-bogus-ttl:** ends.
    *off* after that does nothing; **flush_infra** *all* asks the upstream
    servers again at once, and **flush_bogus** validates again at once.
    Cafe mode that a login page entered
    (:ref:`captive-detect: yes<unbound.conf.captive-detect>`) is another case:
    when its lease runs out, or a reload ends it, that is the same as *off*.

    Named limits, not engineered around: a step of the clock backwards
    lengthens the lease (and the hold of the cache refresher) by the size of
    the step.
    A lookup that something inside Unbound starts for the same name (the
    lookup of an auth zone's master, for example) can join a client's lookup
    at the network's resolver and get its answer.
    A lookup that asked the network's resolver sends to no other server:
    when a CNAME target is answered by an auth zone, as above, and the zone
    changes between the check and the answer, the lookup ends in SERVFAIL.
    A CNAME target on an adblock list is asked at the network's resolver,
    as it is asked upstream in the normal state; the answer is blocked, and
    so is one with an address on the list.
    The state is checked when a query is sent, not when its reply comes: a
    reply to a query sent to the upstream servers before cafe mode began,
    that arrives on another thread after it began, is handled and stored as
    in the normal state; a late reply answers only the clients that waited on
    that lookup before the state changed.
    A lookup that starts over lets its queries under way go: their replies
    are not taken.

    A reload or a restart ends cafe mode; **fast_reload** keeps it.
    A reload ends it as a lease that runs out does, not as *off*: the infra
    cache is kept; **flush_infra** *all* clears it.
    Unlike after a lease that ran out, the cache refresher of the reloaded
    workers starts at once with a probe, not after the next client query.
    The state is one for all threads: the command is not distributed.
    With more than one worker process (a build without threads) it is
    refused.
    The names asked at the network's resolver are seen there in plain text.
    The modules are those of the start or the last reload (**fast_reload**
    does not change them), so none that the command refuses can come in
    while cafe mode is on.
    The modules respip, python and dynlib were not checked for cache
    stores of their own.

    With ``join`` and an interface (the name of the interface, then the
    DNS server addresses of its lease, checked as those above) the join
    trigger of cafe mode is run by hand.
    It raises one join edge, the same as an automatic one from
    :ref:`captive-join-trigger<unbound.conf.captive-join-trigger>`: it reads
    the network store once (macOS) for the address, the router, the DHCP
    server identifier, option 114 and the default route, logs the line
    ``captive-join: join edge (log-only): ...`` at verbosity 1 and counts it.
    A DHCP client hook can call it where the system has no trigger of its
    own.
    With ``captive-join: log-only`` the edge opens a shadow window: it judges
    every question the clients ask (would it answer it: a probe name, a cached
    name, a local answer; would it hold it), counts them and logs
    ``captive-join: window opened (log-only)`` and, when it ends,
    ``window closed (log-only)`` with what it would have done, and the join
    probe runs.
    While cafe mode is on the edge opens no shadow window and no join probe
    is sent (nothing is asked of the upstream servers in cafe mode), and
    ``captive`` with a time and addresses ends a shadow window that is open.
    It changes nothing for the clients: cafe mode is not entered, no question
    is held or dropped.
    With :ref:`captive-detect: yes<unbound.conf.captive-detect>` a login page
    on the test page of the join enters cafe mode, with the addresses and the
    interface given here. An edge that opens a window first ends cafe mode
    that a login page entered before. One with a tunnel on the default route
    ends it too and opens no window. One for an interface that is not the one
    of the default route opens no window either, and ends cafe mode of a login
    page, and the asking for the page, only on that same interface.
    It is refused unless
    :ref:`captive-join<unbound.conf.captive-join>` is *log-only*, and it
    runs in thread 0.
    While the trigger is on, ``captive`` without arguments prints a second
    line: ``captive-join: log-only, trigger route, route socket 1, timer 1,
    2 edges, last en0 192.0.2.10 would-open``.
    The lines after it say what the join window is doing: ``detect: off``,
    ``detect: join, waiting`` (or ``doh`` once the join probe was answered;
    then the interface, the time left, the servers of the lease and how many
    questions were held, let through as probe names and answered from the
    cache), or ``detect: on, unknown`` (the last real window ended with
    no verdict; a log-only window leaves ``detect: off`` and tells how it
    ended only on the next line); and ``join: last window ended: ...``
    (``join: last window (log-only) ended: ...`` for a log-only window)
    with how and after how long.
    With :ref:`captive-detect<unbound.conf.captive-detect>` on, a last line
    tells the verdict on the test page of the last join: ``page: open``,
    ``page: login page`` or ``page: no usable answer``; or ``page: waiting``,
    ``page: dropped`` (the network was gone, or a command set or ended cafe
    mode), ``page: not asked`` (that join did not ask for it) or
    ``page: not asked yet`` (no join since the start).
    With ``captive-detect: yes`` it is ``page: no usable answer, asked again``
    while the first requests of a join had none and there will be another;
    ``page: not asked now, the default route leaves elsewhere`` while a tunnel
    or another physical interface has the default route, which is looked at
    again; ``page: not asked now, the interface left its network`` after a
    login page, until its lease is looked at 10 seconds later (then
    ``page: waiting`` if it is the same and the default route is not
    elsewhere, ``page: not asked now, the default route leaves elsewhere``
    while it is, and ``page: dropped`` if the lease is not the same);
    ``page: login page, asked again`` or
    ``page: no usable answer after a login page, asked again`` while the page
    is asked for every 10 seconds, ``page: login page, not asked any more``
    after the limit of 30 minutes, and
    ``page: login page, cafe mode was not entered`` when it could not be: the
    lease has no server that can be used, no socket can be bound to the
    interface, or a module is one that the command refuses.
    ``captive off`` ends cafe mode of a login page too, and the asking, until
    the next join; ``captive`` with a time and addresses takes it over: the
    page is not asked for any more and only the command renews it.


@@UAHL@unbound-control.commands@ratelimit_list@@ [``+a``]
    List the domains that are ratelimited.
    Printed one per line with current estimated qps and qps limit from config.
    With ``+a`` it prints all domains, not just the ratelimited domains, with
    their estimated qps.
    The ratelimited domains return an error for uncached (new) queries, but
    cached queries work as normal.


@@UAHL@unbound-control.commands@ip_ratelimit_list@@ [``+a``]
    List the ip addresses that are ratelimited.
    Printed one per line with current estimated qps and qps limit from config.
    With ``+a`` it prints all ips, not just the ratelimited ips, with their
    estimated qps.
    The ratelimited ips are dropped before checking the cache.


@@UAHL@unbound-control.commands@list_auth_zones@@
    List the auth zones that are configured.
    Printed one per line with a status, indicating if the zone is expired and
    current serial number.
    Configured RPZ zones are included.


@@UAHL@unbound-control.commands@auth_zone_reload@@ *zone*
    Reload the auth zone (or RPZ zone) from zonefile.
    The zonefile is read in overwriting the current contents of the zone in
    memory.
    This changes the auth zone contents itself, not the cache contents.
    Such cache contents exists if you set Unbound to validate with
    **for-upstream: yes** and that can be cleared with **flush_zone** *zone*.


@@UAHL@unbound-control.commands@auth_zone_transfer@@ *zone*
    Transfer the auth zone (or RPZ zone) from master.
    The auth zone probe sequence is started, where the masters are probed to
    see if they have an updated zone (with the SOA serial check).
    And then the zone is transferred for a newer zone version.


@@UAHL@unbound-control.commands@rpz_enable@@ *zone*
    Enable the RPZ zone if it had previously been disabled.


@@UAHL@unbound-control.commands@rpz_disable@@ *zone*
    Disable the RPZ zone.


@@UAHL@unbound-control.commands@view_list_local_zones@@ *view*
    *list_local_zones* for given view.


@@UAHL@unbound-control.commands@view_local_zone@@ *view name type*
    *local_zone* for given view.


@@UAHL@unbound-control.commands@view_local_zone_remove@@ *view name*
    *local_zone_remove* for given view.


@@UAHL@unbound-control.commands@view_list_local_data@@ *view*
    *list_local_data* for given view.


@@UAHL@unbound-control.commands@view_local_data@@ *view RR data...*
    *local_data* for given view.


@@UAHL@unbound-control.commands@view_local_data_remove@@ *view name*
    *local_data_remove* for given view.


@@UAHL@unbound-control.commands@view_local_datas_remove@@ *view*
    Remove a list of *local_data* for given view from stdin.
    Like *local_datas_remove*.


@@UAHL@unbound-control.commands@view_local_datas@@ *view*
    Add a list of *local_data* for given view from stdin.
    Like *local_datas*.


@@UAHL@unbound-control.commands@add_cookie_secret@@ *secret*
    Add or replace a cookie secret persistently.
    *secret* needs to be an 128 bit hex string.

    Cookie secrets can be either **active** or **staging**.
    **Active** cookie secrets are used to create DNS Cookies, but verification
    of a DNS Cookie succeeds with any of the **active** or **staging** cookie
    secrets.
    The state of the current cookie secrets can be printed with the
    :ref:`print_cookie_secrets<unbound-control.commands.print_cookie_secrets>`
    command.

    When there are no cookie secrets configured yet, the *secret* is added as
    **active**.
    If there is already an **active** cookie secret, the *secret* is added as
    **staging** or replacing an existing **staging** secret.

    To "roll" a cookie secret used in an anycast set.
    The new secret has to be added as **staging** secret to **all** nodes in
    the anycast set.
    When **all** nodes can verify DNS Cookies with the new secret, the new
    secret can be activated with the
    :ref:`activate_cookie_secret<unbound-control.commands.activate_cookie_secret>`
    command.
    After **all** nodes have the new secret **active** for at least one hour,
    the previous secret can be dropped with the
    :ref:`drop_cookie_secret<unbound-control.commands.drop_cookie_secret>`
    command.

    Persistence is accomplished by writing to a file which is configured with
    the
    :ref:`cookie-secret-file<unbound.conf.cookie-secret-file>`
    option in the server section of the config file.
    This is disabled by default, "".


@@UAHL@unbound-control.commands@drop_cookie_secret@@
    Drop the **staging** cookie secret.


@@UAHL@unbound-control.commands@activate_cookie_secret@@
    Make the current **staging** cookie secret **active**, and the current
    **active** cookie secret **staging**.


@@UAHL@unbound-control.commands@print_cookie_secrets@@
    Show the current configured cookie secrets with their status.

Exit Code
---------

The ``unbound-control`` program exits with status code 1 on error, 0 on
success.

Set Up
------

The setup requires a self-signed certificate and private keys for both the
server and client.
The script ``unbound-control-setup`` generates these in the default run
directory, or with ``-d`` in another directory.
If you change the access control permissions on the key files you can decide
who can use ``unbound-control``, by default owner and group but not all users.
Run the script under the same username as you have configured in
:file:`unbound.conf` or as root, so that the daemon is permitted to read the
files, for example with:

.. code-block:: bash

    sudo -u unbound unbound-control-setup

If you have not configured a username in :file:`unbound.conf`, the keys need
read permission for the user credentials under which the daemon is started.
The script preserves private keys present in the directory.
After running the script as root, turn on
:ref:`control-enable<unbound.conf.remote.control-enable>` in
:file:`unbound.conf`.

Statistic Counters
------------------

The :ref:`stats<unbound-control.commands.stats>` and
:ref:`stats_noreset<unbound-control.commands.stats_noreset>` commands show a
number of statistic counters:


@@UAHL@unbound-control.stats@threadX.num.queries@@
    number of queries received by thread


@@UAHL@unbound-control.stats@threadX.num.queries_ip_ratelimited@@
    number of queries rate limited by thread


@@UAHL@unbound-control.stats@threadX.num.queries_cookie_valid@@
    number of queries with a valid DNS Cookie by thread


@@UAHL@unbound-control.stats@threadX.num.queries_cookie_client@@
    number of queries with a client part only DNS Cookie by thread


@@UAHL@unbound-control.stats@threadX.num.queries_cookie_invalid@@
    number of queries with an invalid DNS Cookie by thread


@@UAHL@unbound-control.stats@threadX.num.queries_discard_timeout@@
    number of queries removed due to discard-timeout by thread


@@UAHL@unbound-control.stats@threadX.num.queries_replyaddr_limit@@
    number of queries removed due to replyaddr limits by thread


@@UAHL@unbound-control.stats@threadX.num.queries_wait_limit@@
    number of queries removed due to wait-limit by thread


@@UAHL@unbound-control.stats@threadX.num.cachehits@@
    number of queries that were successfully answered using a cache lookup


@@UAHL@unbound-control.stats@threadX.num.cachemiss@@
    number of queries that needed recursive processing


@@UAHL@unbound-control.stats@threadX.num.dnscrypt.crypted@@
    number of queries that were encrypted and successfully decapsulated by
    dnscrypt.


@@UAHL@unbound-control.stats@threadX.num.dnscrypt.cert@@
    number of queries that were requesting dnscrypt certificates.


@@UAHL@unbound-control.stats@threadX.num.dnscrypt.cleartext@@
    number of queries received on dnscrypt port that were cleartext and not a
    request for certificates.


@@UAHL@unbound-control.stats@threadX.num.dnscrypt.malformed@@
    number of request that were neither cleartext, not valid dnscrypt messages.


@@UAHL@unbound-control.stats@threadX.num.dns_error_reports@@
    number of DNS Error Reports generated by thread


@@UAHL@unbound-control.stats@threadX.num.prefetch@@
    number of cache prefetches performed.
    This number is included in cachehits, as the original query had the
    unprefetched answer from cache, and resulted in recursive processing,
    taking a slot in the requestlist.
    Not part of the recursivereplies (or the histogram thereof) or cachemiss,
    as a cache response was sent.


@@UAHL@unbound-control.stats@threadX.num.expired@@
    number of replies that served an expired cache entry.


@@UAHL@unbound-control.stats@threadX.num.expired.over_10m@@
    number of replies that served an expired cache entry more than 10 minutes past its expiry (part of num.expired). Printed only when cache-refresh is on, also when the threads do not run the refresher.


@@UAHL@unbound-control.stats@threadX.num.expired.over_1h@@
    the same, more than 1 hour past its expiry.


@@UAHL@unbound-control.stats@threadX.num.expired.over_2h@@
    the same, more than 2 hours past its expiry.


@@UAHL@unbound-control.stats@threadX.num.refresh.sent@@
    number of cache refresh lookups sent (see cache-refresh in unbound.conf(5)), new ones and ones merged into a lookup in progress. Only the first thread runs the refresher; the other threads report 0. The cache refresh statistics are printed only when cache-refresh is on.


@@UAHL@unbound-control.stats@threadX.num.refresh.ok@@
    number of cache refreshes that got an answer (NOERROR, NXDOMAIN or YXDOMAIN, not DNSSEC bogus).


@@UAHL@unbound-control.stats@threadX.num.refresh.fail@@
    number of cache refreshes that failed (SERVFAIL, DNSSEC bogus, REFUSED) or took longer than 15 seconds, or that a client query joined and that then used the fallback of forward-first or stub-first (upstream groups other than the default).


@@UAHL@unbound-control.stats@threadX.num.refresh.skipped_blocked@@
    number of cache refreshes skipped because an adblock list blocks the name or its cached answer.


@@UAHL@unbound-control.stats@threadX.num.refresh.skipped_local@@
    number of cache refreshes skipped because a local zone, a downstream auth zone or a no-cache forward or stub zone answers the name.


@@UAHL@unbound-control.stats@threadX.num.refresh.skipped_fresh@@
    number of cache refreshes skipped because a client query or prefetch renewed the entry already.


@@UAHL@unbound-control.stats@threadX.num.refresh.late@@
    number of cache refreshes dropped because the entry expired before the rate limit allowed them.


@@UAHL@unbound-control.stats@threadX.num.refresh.late_inflight@@
    number of cache refreshes dropped because the entry expired while the limit of refreshes in progress was reached (a slow upstream).


@@UAHL@unbound-control.stats@threadX.num.refresh.late_breaker@@
    number of cache refreshes dropped because the entry expired while refreshes were paused: upstream failures (backoff), no client queries (cache-refresh-quiet) or a clock jump.


@@UAHL@unbound-control.stats@threadX.num.refresh.backoff@@
    number of pauses of the refreshes that were started, because upstream failed for several names or because the probe after a pause failed: one long outage counts several; the default upstream group only, see num.refresh.backoff_group.


@@UAHL@unbound-control.stats@threadX.num.refresh.kept@@
    number of cache refreshes that no client asked for and that got a negative answer (NXDOMAIN or no data) where the cached answer had records; the negative answer was not stored (for example a name that resolves only on a VPN that is down), and the name is tried again later.


@@UAHL@unbound-control.stats@threadX.num.refresh.joined@@
    of num.refresh.sent, the refreshes merged into a lookup in progress (no extra upstream query).


@@UAHL@unbound-control.stats@threadX.num.refresh.refill@@
    of num.refresh.sent, the refreshes of a name with nothing in the cache (after a restart with cache-refresh-file, a reload that cleared the cache, or an eviction).


@@UAHL@unbound-control.stats@threadX.num.refresh.ok_spare@@
    of num.refresh.ok, the refreshes issued from the spare tier (the warm refreshes, the refill, the names fetched again after an outage and cache-refresh-always names).


@@UAHL@unbound-control.stats@threadX.num.refresh.timeout@@
    of num.refresh.fail, the refreshes still in progress after 15 seconds.


@@UAHL@unbound-control.stats@threadX.num.refresh.dropped@@
    number of cache refreshes the mesh refused (no room, out of memory) or that were aborted (a reload, a clock jump), and the probes of a name that is left out after failures (see cache-refresh) that sent no query, which are not in num.refresh.sent; the name is looked at again.


@@UAHL@unbound-control.stats@threadX.num.refresh.late_outcome@@
    number of refresh answers that came after their refresh had timed out or was aborted; already counted then.


@@UAHL@unbound-control.stats@threadX.num.refresh.skipped_other@@
    number of cache refreshes skipped because the cached answer is negative or has a TTL under 20 seconds, or a lookup for the name failed in the last seconds.


@@UAHL@unbound-control.stats@threadX.num.refresh.useful_active@@
    number of refreshes of names refreshed before each expiry that a client asked for before the refreshed entry expired.


@@UAHL@unbound-control.stats@threadX.num.refresh.useful_spare@@
    the same for refreshes from the spare tier.


@@UAHL@unbound-control.stats@threadX.num.refresh.evicted@@
    number of names removed from the table because it was full (see cache-refresh-max-names).


@@UAHL@unbound-control.stats@threadX.num.refresh.backoff_group@@
    number of pauses of the refreshes of upstream groups other than the default that were started, because the upstream failed for several names or because the probe after a pause failed (see cache-refresh): one long outage counts several, about four an hour.


@@UAHL@unbound-control.stats@threadX.num.refresh.fail_group@@
    of num.refresh.fail, the failures in upstream groups other than the default.


@@UAHL@unbound-control.stats@threadX.num.refresh.done_group@@
    number of finished refreshes (ok, kept or failed) in upstream groups other than the default.


@@UAHL@unbound-control.stats@threadX.num.refresh.resumed@@
    number of pauses of an upstream group ended early by a client query that got an answer for one of its names (an outage only: the wait for a probe after a wake, a start or a reload with no outage before is not counted).


@@UAHL@unbound-control.stats@threadX.refresh.tracked@@
    number of names (name, type and class) the cache refresher tracks.


@@UAHL@unbound-control.stats@threadX.refresh.state@@
    state of the cache refresher, for the default upstream group: 1 running, 2 ramping up after a pause, 3 probing upstream with a single refresh, 4 paused after upstream failures, 5 paused without client queries.


@@UAHL@unbound-control.stats@threadX.refresh.factor@@
    the active factor in use, times 100; lower than cache-refresh-active-factor while the rate cannot keep up with the active names.


@@UAHL@unbound-control.stats@threadX.refresh.inflight@@
    number of cache refreshes in progress.


@@UAHL@unbound-control.stats@threadX.refresh.groups@@
    number of upstream groups in use, the default included (see cache-refresh).


@@UAHL@unbound-control.stats@threadX.refresh.groups_open@@
    number of upstream groups other than the default whose refreshes are paused or wait for a probe.


@@UAHL@unbound-control.stats@threadX.num.queries_timed_out@@
    number of queries that are dropped because they waited in the UDP socket
    buffer for too long.


@@UAHL@unbound-control.stats@threadX.query.queue_time_us.max@@
    The maximum wait time for packets in the socket buffer, in microseconds.
    This is only reported when
    :ref:`sock-queue-timeout<unbound.conf.sock-queue-timeout>` is enabled.


@@UAHL@unbound-control.stats@threadX.num.recursivereplies@@
    The number of replies sent to queries that needed recursive processing.
    Could be smaller than threadX.num.cachemiss if due to timeouts no replies
    were sent for some queries.


@@UAHL@unbound-control.stats@threadX.requestlist.avg@@
    The average number of requests in the internal recursive processing request
    list on insert of a new incoming recursive processing query.


@@UAHL@unbound-control.stats@threadX.requestlist.max@@
    Maximum size attained by the internal recursive processing request list.


@@UAHL@unbound-control.stats@threadX.requestlist.overwritten@@
    Number of requests in the request list that were overwritten by newer
    entries.
    This happens if there is a flood of queries that recursive processing and
    the server has a hard time.
    The counter is increased when during the flood the
    :ref:`jostle-timeout<unbound.conf.jostle-timeout>`
    allows a query to be removed in favor of a new incoming query.
    The older query is then dropped to make space.


@@UAHL@unbound-control.stats@threadX.requestlist.exceeded@@
    Queries that were dropped because the request list was full.
    This happens if a flood of queries need recursive processing, and the
    server can not keep up.
    The counter is increased when during the flood there is no space
    to be made with the jostle out of an older query, and the new query
    is dropped.
    Since no older queries are removed, see
    :ref:`jostle-timeout<unbound.conf.jostle-timeout>` setting, there
    is no space for the new query.


@@UAHL@unbound-control.stats@threadX.requestlist.current.all@@
    Current size of the request list, includes internally generated queries
    (such as priming queries and glue lookups).


@@UAHL@unbound-control.stats@threadX.requestlist.current.user@@
    Current size of the request list, only the requests from client queries.


@@UAHL@unbound-control.stats@threadX.requestlist.current.replies@@
    Current count of the number of reply entries waiting on request list
    entries. Because a request list entry can send results to multiple reply
    addresses, this number may be larger than the size of the request list.


@@UAHL@unbound-control.stats@threadX.recursion.time.avg@@
    Average time it took to answer queries that needed recursive processing.
    Note that queries that were answered from the cache are not in this average.


@@UAHL@unbound-control.stats@threadX.recursion.time.median@@
    The median of the time it took to answer queries that needed recursive
    processing.
    The median means that 50% of the user queries were answered in less than
    this time.
    Because of big outliers (usually queries to non responsive servers), the
    average can be bigger than the median.
    This median has been calculated by interpolation from a histogram.


@@UAHL@unbound-control.stats@threadX.tcpusage@@
    The currently held tcp buffers for incoming connections.
    A spot value on the time of the request.
    This helps you spot if the incoming-num-tcp buffers are full.


@@UAHL@unbound-control.stats@total.num.queries@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.queries_ip_ratelimited@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.queries_cookie_valid@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.queries_cookie_client@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.queries_cookie_invalid@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.queries_discard_timeout@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.queries_replyaddr_limit@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.queries_wait_limit@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.cachehits@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.cachemiss@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.dnscrypt.crypted@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.dnscrypt.cert@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.dnscrypt.cleartext@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.dnscrypt.malformed@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.dns_error_reports@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.prefetch@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.expired@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.expired.over_10m@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.expired.over_1h@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.expired.over_2h@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.sent@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.ok@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.fail@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.skipped_blocked@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.skipped_local@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.skipped_fresh@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.late@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.late_inflight@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.late_breaker@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.backoff@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.kept@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.joined@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.refill@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.ok_spare@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.timeout@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.dropped@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.late_outcome@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.skipped_other@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.useful_active@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.useful_spare@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.evicted@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.backoff_group@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.fail_group@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.done_group@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.refresh.resumed@@
    summed over threads.


@@UAHL@unbound-control.stats@total.refresh.tracked@@
    summed over threads.


@@UAHL@unbound-control.stats@total.refresh.state@@
    summed over threads.


@@UAHL@unbound-control.stats@total.refresh.factor@@
    summed over threads.


@@UAHL@unbound-control.stats@total.refresh.inflight@@
    summed over threads.


@@UAHL@unbound-control.stats@total.refresh.groups@@
    summed over threads.


@@UAHL@unbound-control.stats@total.refresh.groups_open@@
    summed over threads.


@@UAHL@unbound-control.stats@total.num.queries_timed_out@@
    summed over threads.


@@UAHL@unbound-control.stats@total.query.queue_time_us.max@@
    the maximum of the thread values.


@@UAHL@unbound-control.stats@total.num.recursivereplies@@
    summed over threads.


@@UAHL@unbound-control.stats@total.requestlist.avg@@
    averaged over threads.


@@UAHL@unbound-control.stats@total.requestlist.max@@
    the maximum of the thread requestlist.max values.


@@UAHL@unbound-control.stats@total.requestlist.overwritten@@
    summed over threads.


@@UAHL@unbound-control.stats@total.requestlist.exceeded@@
    summed over threads.


@@UAHL@unbound-control.stats@total.requestlist.current.all@@
    summed over threads.


@@UAHL@unbound-control.stats@total.requestlist.current.user@@
    summed over threads.


@@UAHL@unbound-control.stats@total.requestlist.current.replies@@
    summed over threads.


@@UAHL@unbound-control.stats@total.recursion.time.median@@
    averaged over threads.


@@UAHL@unbound-control.stats@total.tcpusage@@
    summed over threads.


@@UAHL@unbound-control.stats@time.now@@
    current time in seconds since 1970.


@@UAHL@unbound-control.stats@time.up@@
    uptime since server boot in seconds.


@@UAHL@unbound-control.stats@time.elapsed@@
    time since last statistics printout, in seconds.

Extended Statistics
-------------------


@@UAHL@unbound-control.stats@mem.cache.rrset@@
    Memory in bytes in use by the RRset cache.


@@UAHL@unbound-control.stats@mem.cache.message@@
    Memory in bytes in use by the message cache.


@@UAHL@unbound-control.stats@mem.cache.dnscrypt_shared_secret@@
    Memory in bytes in use by the dnscrypt shared secrets cache.


@@UAHL@unbound-control.stats@mem.cache.dnscrypt_nonce@@
    Memory in bytes in use by the dnscrypt nonce cache.


@@UAHL@unbound-control.stats@mem.mod.iterator@@
    Memory in bytes in use by the iterator module.


@@UAHL@unbound-control.stats@mem.mod.validator@@
    Memory in bytes in use by the validator module.
    Includes the key cache and negative cache.


@@UAHL@unbound-control.stats@mem.streamwait@@
    Memory in bytes in used by the TCP and TLS stream wait buffers.
    These are answers waiting to be written back to the clients.


@@UAHL@unbound-control.stats@mem.http.query_buffer@@
    Memory in bytes used by the HTTP/2 query buffers.
    Containing (partial) DNS queries waiting for request stream completion.


@@UAHL@unbound-control.stats@mem.http.response_buffer@@
    Memory in bytes used by the HTTP/2 response buffers.
    Containing DNS responses waiting to be written back to the clients.


@@UAHL@unbound-control.stats@mem.quic@@
    Memory in bytes used by QUIC.
    Containing connection information, stream information, queries read and
    responses written back to the clients.

@@UAHL@unbound-control.stats@mem.refresh@@
    Memory in bytes used by the cache refresher's table (see cache-refresh in
    unbound.conf(5)); printed only when it is on, with the other mem lines.

@@UAHL@unbound-control.stats@histogram@@.<sec>.<usec>.to.<sec>.<usec>
    Shows a histogram, summed over all threads.
    Every element counts the recursive queries whose reply time fit between the
    lower and upper bound.
    Times larger or equal to the lowerbound, and smaller than the upper bound.
    There are 40 buckets, with bucket sizes doubling.


@@UAHL@unbound-control.stats@num.query.type.A@@
    The total number of queries over all threads with query type A.
    Printed for the other query types as well, but only for the types for which
    queries were received, thus =0 entries are omitted for brevity.


@@UAHL@unbound-control.stats@num.query.type.other@@
    Number of queries with query types 256-65535.


@@UAHL@unbound-control.stats@num.query.class.IN@@
    The total number of queries over all threads with query class IN
    (internet).
    Also printed for other classes (such as CH (CHAOS) sometimes used for
    debugging), or NONE, ANY, used by dynamic update.
    num.query.class.other is printed for classes 256-65535.


@@UAHL@unbound-control.stats@num.query.opcode.QUERY@@
    The total number of queries over all threads with query opcode QUERY.
    Also printed for other opcodes, UPDATE, ...


@@UAHL@unbound-control.stats@num.query.tcp@@
    Number of queries that were made using TCP towards the Unbound server.


@@UAHL@unbound-control.stats@num.query.tcpout@@
    Number of queries that the Unbound server made using TCP outgoing towards
    other servers.


@@UAHL@unbound-control.stats@num.query.udpout@@
    Number of queries that the Unbound server made using UDP outgoing towards
    other servers.


@@UAHL@unbound-control.stats@num.captive.scoped_sends@@
    Number of sockets that cafe mode bound to the interface of its command
    (``captive SECS if=NAME ADDR ...``, with
    :ref:`captive-scope<unbound.conf.captive-scope>`), since the start.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.scoped_errors@@
    Number of sockets that could not be bound to that interface, since
    the start. The send was not made.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.edges@@
    Number of join edges the join trigger saw (a new lease on a physical
    interface, or ``captive join``), since the start, whatever the verdict.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.tunnel_skipped@@
    Number of join edges whose join window would not open: a tunnel holds
    the default route, or it leaves through another physical interface
    than the one of the lease.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.read_errors@@
    Number of store reads of the join trigger that failed, and of times the
    kernel dropped routing messages, since the start.
    A lease that is not all there after the last read (no DHCP entity for a
    manual address) is no read error.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.retries@@
    Number of store reads of the join trigger that were repeated because the
    lease, or the default route that goes with it, was not in the store
    yet.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.slow_reads@@
    Number of store reads of the join trigger that took 50 ms or longer.
    The event loop of thread 0 waits for the network configuration daemon
    of the system while it reads.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join@@
    Number of join windows opened since the start, real or log-only (see
    :ref:`captive-join<unbound.conf.captive-join>`).
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.open@@
    Number of join windows that ended as open: the join probe was
    answered over DoH, the test page was reached, or option 114 says the
    network is not captive.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.login@@
    Number of join windows that ended as a login page (log-only: that
    would have entered cafe mode; with ``captive-detect: yes`` it entered it,
    or could not, and the log says which).
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.timeout@@
    Number of join windows that ended with no verdict inside the hold time
    (unknown: the resolver fails closed to the normal DoH path).
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.held@@
    Number of questions a join window held, that is dropped without a reply
    so that the client asks again. With ``captive-join: log-only`` it
    counts the questions that would have been held; none is.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.join.probe_answered@@
    Number of questions for a probe name (the built-in connectivity check
    names and ``captive-join-names``) that a join window let through.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.detect.open@@
    Number of joins whose test page
    (:ref:`captive-detect<unbound.conf.captive-detect>`) was the expected
    one: an open network.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.detect.login@@
    Number of joins whose test page was a login page. One that was found
    after the join probe had ended the window as open is counted here, and
    not in ``num.captive.join.login``.
    With ``captive-detect: yes`` each join is counted once, here and in the
    other two, with the verdict that decides; the requests after a login page
    are not counted.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.captive.detect.none@@
    Number of joins whose test page gave no usable answer, after the retry
    (with ``captive-detect: yes`` after all the further requests), or was not
    asked for because its address is not in the cache.
    Counted for the whole server.


@@UAHL@unbound-control.stats@num.query.tls@@
    Number of queries that were made using TLS towards the Unbound server.
    These are also counted in num.query.tcp, because TLS uses TCP.


@@UAHL@unbound-control.stats@num.query.tls.resume@@
    Number of TLS session resumptions, these are queries over TLS towards the
    Unbound server where the client negotiated a TLS session resumption key.


@@UAHL@unbound-control.stats@num.query.https@@
    Number of queries that were made using HTTPS towards the Unbound server.
    These are also counted in num.query.tcp and num.query.tls, because HTTPS
    uses TLS and TCP.


@@UAHL@unbound-control.stats@num.query.quic@@
    Number of queries that were made using QUIC towards the Unbound server.
    These are also counted in num.query.tls, because TLS is used for these
    queries.


@@UAHL@unbound-control.stats@num.query.ipv6@@
    Number of queries that were made using IPv6 towards the Unbound server.


@@UAHL@unbound-control.stats@num.query.flags.RD@@
    The number of queries that had the RD flag set in the header.
    Also printed for flags QR, AA, TC, RA, Z, AD, CD.
    Note that queries with flags QR, AA or TC may have been rejected because of
    that.


@@UAHL@unbound-control.stats@num.query.edns.present@@
    number of queries that had an EDNS OPT record present.


@@UAHL@unbound-control.stats@num.query.edns.DO@@
    number of queries that had an EDNS OPT record with the DO (DNSSEC OK) bit
    set.
    These queries are also included in the num.query.edns.present number.


@@UAHL@unbound-control.stats@num.query.ratelimited@@
    The number of queries that are turned away from being send to nameserver
    due to ratelimiting.


@@UAHL@unbound-control.stats@num.query.dnscrypt.shared_secret.cachemiss@@
    The number of dnscrypt queries that did not find a shared secret in the
    cache.
    This can be use to compute the shared secret hitrate.


@@UAHL@unbound-control.stats@num.query.dnscrypt.replay@@
    The number of dnscrypt queries that found a nonce hit in the nonce cache
    and hence are considered a query replay.


@@UAHL@unbound-control.stats@num.answer.rcode.NXDOMAIN@@
    The number of answers to queries, from cache or from recursion, that had
    the return code NXDOMAIN.
    Also printed for the other return codes.


@@UAHL@unbound-control.stats@num.answer.rcode.nodata@@
    The number of answers to queries that had the pseudo return code nodata.
    This means the actual return code was NOERROR, but additionally, no data
    was carried in the answer (making what is called a NOERROR/NODATA answer).
    These queries are also included in the num.answer.rcode.NOERROR number.
    Common for AAAA lookups when an A record exists, and no AAAA.


@@UAHL@unbound-control.stats@num.answer.secure@@
    Number of answers that were secure.
    The answer validated correctly.
    The AD bit might have been set in some of these answers, where the client
    signalled (with DO or AD bit in the query) that they were ready to accept
    the AD bit in the answer.


@@UAHL@unbound-control.stats@num.answer.bogus@@
    Number of answers that were bogus.
    These answers resulted in SERVFAIL to the client because the answer failed
    validation.


@@UAHL@unbound-control.stats@num.rrset.bogus@@
    The number of rrsets marked bogus by the validator.
    Increased for every RRset inspection that fails.


@@UAHL@unbound-control.stats@num.valops@@
    The number of validation operations performed by the validator.
    Increased for every RRSIG verification operation regardless of the
    validation result.
    The RRSIG and key combination needs to first pass some sanity checks before
    Unbound even performs the verification, e.g., length/protocol checks.


@@UAHL@unbound-control.stats@unwanted.queries@@
    Number of queries that were refused or dropped because they failed the
    access control settings.


@@UAHL@unbound-control.stats@unwanted.replies@@
    Replies that were unwanted or unsolicited.
    Could have been random traffic, delayed duplicates, very late answers, or
    could be spoofing attempts.
    Some low level of late answers and delayed duplicates are to be expected
    with the UDP protocol.
    Very high values could indicate a threat (spoofing).


@@UAHL@unbound-control.stats@msg.cache.count@@
    The number of items (DNS replies) in the message cache.


@@UAHL@unbound-control.stats@rrset.cache.count@@
    The number of RRsets in the rrset cache.
    This includes rrsets used by the messages in the message cache, but also
    delegation information.


@@UAHL@unbound-control.stats@infra.cache.count@@
    The number of items in the infra cache.
    These are IP addresses with their timing and protocol support information.


@@UAHL@unbound-control.stats@key.cache.count@@
    The number of items in the key cache.
    These are DNSSEC keys, one item per delegation point, and their validation
    status.


@@UAHL@unbound-control.stats@msg.cache.max_collisions@@
    The maximum number of hash table collisions in the msg cache.
    This is the number of hashes that are identical when a new element is
    inserted in the hash table.
    If the value is very large, like hundreds, something is wrong with the
    performance of the hash table, hash values are incorrect or malicious.


@@UAHL@unbound-control.stats@rrset.cache.max_collisions@@
    The maximum number of hash table collisions in the rrset cache.
    This is the number of hashes that are identical when a new element is
    inserted in the hash table.
    If the value is very large, like hundreds, something is wrong with the
    performance of the hash table, hash values are incorrect or malicious.


@@UAHL@unbound-control.stats@dnscrypt_shared_secret.cache.count@@
    The number of items in the shared secret cache.
    These are precomputed shared secrets for a given client public key/server
    secret key pair.
    Shared secrets are CPU intensive and this cache allows Unbound to avoid
    recomputing the shared secret when multiple dnscrypt queries are sent from
    the same client.


@@UAHL@unbound-control.stats@dnscrypt_nonce.cache.count@@
    The number of items in the client nonce cache.
    This cache is used to prevent dnscrypt queries replay.
    The client nonce must be unique for each client public key/server secret
    key pair.
    This cache should be able to host QPS * `replay window` interval keys to
    prevent replay of a query during `replay window` seconds.


@@UAHL@unbound-control.stats@num.query.authzone.up@@
    The number of queries answered from auth-zone data, upstream queries.
    These queries would otherwise have been sent (with fallback enabled) to the
    internet, but are now answered from the auth zone.


@@UAHL@unbound-control.stats@num.query.authzone.down@@
    The number of queries for downstream answered from auth-zone data.
    These queries are from downstream clients, and have had an answer from the
    data in the auth zone.


@@UAHL@unbound-control.stats@num.query.aggressive.NOERROR@@
    The number of queries answered using cached NSEC records with NODATA RCODE.
    These queries would otherwise have been sent to the internet, but are now
    answered using cached data.


@@UAHL@unbound-control.stats@num.query.aggressive.NXDOMAIN@@
    The number of queries answered using cached NSEC records with NXDOMAIN
    RCODE.
    These queries would otherwise have been sent to the internet, but are now
    answered using cached data.


@@UAHL@unbound-control.stats@num.query.subnet@@
    Number of queries that got an answer that contained EDNS client subnet
    data.


@@UAHL@unbound-control.stats@num.query.subnet_cache@@
    Number of queries answered from the edns client subnet cache.
    These are counted as cachemiss by the main counters, but hit the client
    subnet specific cache after getting processed by the edns client subnet
    module.


@@UAHL@unbound-control.stats@num.query.cachedb@@
    Number of queries answered from the external cache of cachedb.
    These are counted as cachemiss by the main counters, but hit the cachedb
    external cache after getting processed by the cachedb module.


@@UAHL@unbound-control.stats@num.dnstap_congestion_drop@@
    Number of messages that dnstap dropped due to congestion.
    This means the message is not logged to dnstap.
    The dnstap writer was not connected to the destination or it can
    not keep up with the message rate and the buffers are full.
    If there are  messages dropped due to the dnstap-sample-rate option,
    these are not part of this counter value.
    So that the dnstap-sample-rate can be set higher and that can then
    free up time and buffer space for the dnstap writer to keep up with the
    volume, and then this counter can no longer increase.


@@UAHL@unbound-control.stats@num.rpz.action@@.<rpz_action>
    Number of queries answered using configured RPZ policy, per RPZ action
    type.
    Possible actions are: nxdomain, nodata, passthru, drop, tcp-only,
    local-data, disabled, and cname-override.

Files
-----

@ub_conf_file@
    Unbound configuration file.

@UNBOUND_RUN_DIR@
    directory with private keys (:file:`unbound_server.key` and
    :file:`unbound_control.key`) and self-signed certificates
    (:file:`unbound_server.pem` and :file:`unbound_control.pem`).

See Also
--------

:doc:`unbound.conf(5)</manpages/unbound.conf>`,
:doc:`unbound(8)</manpages/unbound>`.
