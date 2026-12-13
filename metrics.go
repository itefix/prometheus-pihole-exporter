package main

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
)

type family struct {
	kind, help string
	samples    []string
}

// registry collects samples so that each metric family is written once, with
// all instances grouped under its HELP and TYPE lines.
type registry map[string]*family

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// add records one sample; labels are name, value pairs.
func (r registry) add(name, kind, help string, value float64, labels ...string) {
	f := r[name]
	if f == nil {
		f = &family{kind: kind, help: help}
		r[name] = f
	}
	pairs := make([]string, 0, len(labels)/2)
	for i := 0; i+1 < len(labels); i += 2 {
		value := labelEscaper.Replace(strings.ToValidUTF8(labels[i+1], "?"))
		pairs = append(pairs, labels[i]+`="`+value+`"`)
	}
	sample := name
	if len(pairs) > 0 {
		sample += "{" + strings.Join(pairs, ",") + "}"
	}
	f.samples = append(f.samples, sample+" "+strconv.FormatFloat(value, 'f', -1, 64))
}

func (r registry) write(w io.Writer) {
	for _, name := range slices.Sorted(maps.Keys(r)) {
		f := r[name]
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, f.help, name, f.kind)
		for _, s := range f.samples {
			fmt.Fprintln(w, s)
		}
	}
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// addStats turns what one Pi-hole reported into samples. The query statistics
// cover a moving 24 hour window, so they are gauges; only the dnsmasq
// statistics are counters.
func addStats(r registry, name string, s *stats) {
	gauge := func(metric, help string, value float64, labels ...string) {
		r.add("pihole_"+metric, "gauge", help, value, append([]string{"pihole", name}, labels...)...)
	}
	breakdown := func(metric, label, help string, values map[string]float64) {
		for _, key := range slices.Sorted(maps.Keys(values)) {
			gauge(metric, help, values[key], label, key)
		}
	}

	q := s.summary.Queries
	gauge("queries_24h", "DNS queries in the last 24 hours", q.Total)
	gauge("queries_blocked_24h", "Blocked queries in the last 24 hours", q.Blocked)
	gauge("queries_blocked_ratio", "Share of blocked queries in the last 24 hours, 0 to 1", q.PercentBlocked/100)
	gauge("queries_forwarded_24h", "Queries forwarded upstream in the last 24 hours", q.Forwarded)
	gauge("queries_cached_24h", "Queries answered from cache in the last 24 hours", q.Cached)
	gauge("unique_domains_24h", "Unique domains queried in the last 24 hours", q.UniqueDomains)
	gauge("query_frequency", "Recent DNS queries per second", q.Frequency)
	breakdown("queries_by_type_24h", "type", "Queries by record type in the last 24 hours", q.Types)
	breakdown("queries_by_status_24h", "status", "Queries by status in the last 24 hours", q.Status)
	breakdown("replies_24h", "reply", "Replies by kind in the last 24 hours", q.Replies)

	gauge("clients_active", "Clients seen in the last 24 hours", s.summary.Clients.Active)
	gauge("clients_seen", "Clients ever seen", s.summary.Clients.Total)
	gauge("gravity_domains", "Domains on the blocklists", s.summary.Gravity.Domains)
	gauge("gravity_last_update_timestamp_seconds", "Time of the last blocklist update", s.summary.Gravity.LastUpdate)

	for _, u := range s.upstreams.Upstreams {
		// Port -1 marks the pseudo upstreams "cache" and "blocklist".
		if u.Port < 0 {
			continue
		}
		upstream := u.IP + "#" + strconv.Itoa(u.Port)
		gauge("upstream_queries_24h", "Queries per upstream server in the last 24 hours", u.Count, "upstream", upstream, "name", u.Name)
		gauge("upstream_response_seconds", "Average response time of the upstream server", u.Statistics.Response, "upstream", upstream, "name", u.Name)
	}

	gauge("blocking_enabled", "Whether blocking is enabled", boolValue(s.blocking.Blocking == "enabled"))
	if s.blocking.Timer != nil {
		gauge("blocking_timer_seconds", "Seconds until the blocking state flips back", *s.blocking.Timer)
	}

	f := s.ftl.FTL
	gauge("ftl_uptime_seconds", "Uptime of the FTL process", f.Uptime/1000)
	gauge("ftl_memory_ratio", "Share of the memory used by FTL, 0 to 1", f.Mem/100)
	gauge("ftl_cpu_ratio", "CPU used by FTL, 1 is one core", f.CPU/100)
	gauge("adlists", "Configured blocklists", f.Database.Lists)
	gauge("groups", "Configured groups", f.Database.Groups)
	gauge("configured_clients", "Clients configured in the database", f.Database.Clients)
	for _, list := range []string{"allowed", "denied"} {
		if d, ok := f.Database.Domains[list]; ok {
			gauge("domain_rules", "Enabled allow and deny rules", d.Enabled, "list", list, "kind", "exact")
		}
		if d, ok := f.Database.Regex[list]; ok {
			gauge("domain_rules", "Enabled allow and deny rules", d.Enabled, "list", list, "kind", "regex")
		}
	}
	for _, c := range []struct{ key, metric, help string }{
		{"dns_queries_forwarded", "forwarded", "Queries forwarded since FTL started"},
		{"dns_local_answered", "local_answered", "Queries answered locally or from cache since FTL started"},
		{"dns_stale_answered", "stale_answered", "Queries answered with stale cache data since FTL started"},
		{"dns_auth_answered", "auth_answered", "Queries answered authoritatively since FTL started"},
		{"dns_unanswered", "unanswered", "Queries left unanswered since FTL started"},
		{"dns_cache_inserted", "cache_inserted", "Cache insertions since FTL started"},
		{"dns_cache_live_freed", "cache_evicted", "Unexpired cache entries evicted since FTL started"},
	} {
		if v, ok := f.Dnsmasq[c.key]; ok {
			r.add("pihole_dns_"+c.metric+"_total", "counter", c.help, v, "pihole", name)
		}
	}

	gauge("diagnosis_messages", "Warnings listed under Pi-hole diagnosis", s.messages.Count)

	v := s.version.Version
	text := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	components := []struct {
		name          string
		local, remote *string
	}{
		{"core", v.Core.Local.Version, v.Core.Remote.Version},
		{"web", v.Web.Local.Version, v.Web.Remote.Version},
		{"ftl", v.FTL.Local.Version, v.FTL.Remote.Version},
		{"docker", v.Docker.Local, v.Docker.Remote},
	}
	info := []string{}
	for _, c := range components {
		info = append(info, c.name, text(c.local))
		if c.local != nil && c.remote != nil {
			gauge("update_available", "Whether a newer version is released", boolValue(*c.local != *c.remote), "component", c.name)
		}
	}
	gauge("info", "Pi-hole versions", 1, info...)

	for _, d := range s.topDomains.Domains {
		gauge("top_domain_queries_24h", "Most queried domains", d.Count, "domain", d.Domain)
	}
	for _, d := range s.topBlocked.Domains {
		gauge("top_blocked_domain_queries_24h", "Most blocked domains", d.Count, "domain", d.Domain)
	}
	for _, c := range s.topClients.Clients {
		gauge("top_client_queries_24h", "Most active clients", c.Count, "client", c.IP, "name", c.Name)
	}
}
