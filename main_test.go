package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

func getenv(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

// Replies in the shape returned by Pi-hole FTL v6.
var replies = map[string]string{
	"/api/stats/summary": `{"queries":{"total":12,"blocked":4,"percent_blocked":25,"unique_domains":3,"forwarded":4,"cached":4,"frequency":0.4,
		"types":{"A":6,"AAAA":6},"status":{"GRAVITY":4},"replies":{"IP":12}},
		"clients":{"active":1,"total":2},"gravity":{"domains_being_blocked":90755,"last_update":1797199705}}`,
	"/api/stats/upstreams": `{"upstreams":[{"ip":"cache","name":"cache","port":-1,"count":4,"statistics":{"response":0}},
		{"ip":"8.8.4.4","name":"dns.google","port":53,"count":4,"statistics":{"response":0.04}}]}`,
	"/api/dns/blocking": `{"blocking":"enabled","timer":null}`,
	"/api/info/ftl": `{"ftl":{"database":{"groups":1,"lists":2,"clients":0,"domains":{"allowed":{"total":1,"enabled":1}},"regex":{"denied":{"total":0,"enabled":0}}},
		"uptime":5000,"%mem":1.5,"%cpu":2,"dnsmasq":{"dns_queries_forwarded":4}}}`,
	"/api/info/messages/count": `{"count":0}`,
	"/api/info/version": `{"version":{"core":{"local":{"version":"v6.1"},"remote":{"version":"v6.2"}},"web":{"local":{"version":null},"remote":{"version":null}},
		"ftl":{"local":{"version":"v6.9"},"remote":{"version":"v6.9"}},"docker":{"local":"2026.11.0","remote":null}}}`,
	"/api/stats/top_domains": `{"domains":[{"domain":"a\"b.example","count":4}]}`,
	"/api/stats/top_clients": `{"clients":[{"name":"","ip":"127.0.0.1","count":12}]}`,
}

// fakePihole mimics the API, including sessions.
type fakePihole struct {
	mu             sync.Mutex
	sid            string
	logins, closes int
}

func (f *fakePihole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/api/auth" && r.Method == http.MethodPost {
		var body struct{ Password string }
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Password != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.logins++
		f.sid = strings.Repeat("s", f.logins)
		json.NewEncoder(w).Encode(map[string]any{"session": map[string]any{"valid": true, "sid": f.sid}})
		return
	}
	if f.sid == "" || r.Header.Get("X-FTL-SID") != f.sid {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/api/auth" {
		f.closes++
		f.sid = ""
		w.WriteHeader(http.StatusNoContent)
		return
	}
	io.WriteString(w, replies[r.URL.Path])
}

func (f *fakePihole) expire() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sid = ""
}

func (f *fakePihole) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins, f.closes
}

func collect(t *testing.T, cfg *config) (string, int) {
	t.Helper()
	var b strings.Builder
	failed := cfg.collect(context.Background(), &b)
	return b.String(), failed
}

func contains(t *testing.T, output string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if !strings.Contains(output, line+"\n") {
			t.Errorf("missing %q", line)
		}
	}
}

func TestCollectMultipleInstances(t *testing.T) {
	fake := &fakePihole{}
	server := httptest.NewServer(fake)
	defer server.Close()

	cfg, err := loadConfig(getenv(map[string]string{
		"PIHOLE_INSTANCES": "home, vpn-x13,broken",
		"PIHOLE_HOME_URL":  server.URL, "PIHOLE_HOME_PASSWORD": "secret",
		"PIHOLE_VPN_X13_URL": server.URL + "/", "PIHOLE_VPN_X13_PASSWORD": "wrong",
		"PIHOLE_BROKEN_URL": "http://127.0.0.1:1",
		"TOP_ITEMS":         "5",
	}))
	if err != nil {
		t.Fatal(err)
	}

	out, failed := collect(t, cfg)
	if failed != 2 {
		t.Errorf("failed = %d, want 2", failed)
	}
	contains(t, out,
		`pihole_up{pihole="home"} 1`,
		`pihole_up{pihole="vpn-x13"} 0`,
		`pihole_up{pihole="broken"} 0`,
		`pihole_queries_24h{pihole="home"} 12`,
		`pihole_queries_blocked_ratio{pihole="home"} 0.25`,
		`pihole_queries_by_type_24h{pihole="home",type="AAAA"} 6`,
		`pihole_upstream_response_seconds{pihole="home",upstream="8.8.4.4#53",name="dns.google"} 0.04`,
		`pihole_blocking_enabled{pihole="home"} 1`,
		`pihole_ftl_uptime_seconds{pihole="home"} 5`,
		`pihole_dns_forwarded_total{pihole="home"} 4`,
		`pihole_update_available{pihole="home",component="core"} 1`,
		`pihole_update_available{pihole="home",component="ftl"} 0`,
		`pihole_info{pihole="home",core="v6.1",web="",ftl="v6.9",docker="2026.11.0"} 1`,
		`pihole_top_domain_queries_24h{pihole="home",domain="a\"b.example"} 4`,
		`pihole_top_client_queries_24h{pihole="home",client="127.0.0.1",name=""} 12`,
	)
	for _, unwanted := range []string{`upstream="cache`, `queries_24h{pihole="vpn-x13"`, "blocking_timer"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %q", unwanted)
		}
	}
	if n := strings.Count(out, "# TYPE pihole_up "); n != 1 {
		t.Errorf("%d TYPE lines for pihole_up", n)
	}
}

func TestSessionReuseRenewalAndLogout(t *testing.T) {
	fake := &fakePihole{}
	server := httptest.NewServer(fake)
	defer server.Close()
	cfg, err := loadConfig(getenv(map[string]string{"PIHOLE_URL": server.URL, "PIHOLE_PASSWORD": "secret"}))
	if err != nil {
		t.Fatal(err)
	}

	for range 3 {
		if _, failed := collect(t, cfg); failed != 0 {
			t.Fatal("collection failed")
		}
	}
	if logins, _ := fake.counts(); logins != 1 {
		t.Errorf("logins = %d, want 1", logins)
	}
	fake.expire()
	if _, failed := collect(t, cfg); failed != 0 {
		t.Fatal("collection failed after the session expired")
	}
	if err := cfg.logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if logins, closes := fake.counts(); logins != 2 || closes != 1 {
		t.Errorf("logins, closes = %d, %d, want 2, 1", logins, closes)
	}
}

func TestLoadConfig(t *testing.T) {
	file := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(file, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(getenv(map[string]string{"PIHOLE_URL": "http://pi.hole:8053/", "PIHOLE_PASSWORD_FILE": file}))
	if err != nil {
		t.Fatal(err)
	}
	i := cfg.instances[0]
	if i.name != "pi.hole:8053" || i.url != "http://pi.hole:8053" || i.password != "secret" || cfg.listen != "0.0.0.0:9617" {
		t.Errorf("unexpected config: %q %q %q %q", i.name, i.url, i.password, cfg.listen)
	}

	for name, values := range map[string]map[string]string{
		"no URL":          {},
		"bad scheme":      {"PIHOLE_URL": "pi.hole"},
		"credentials":     {"PIHOLE_URL": "http://u:p@pi.hole"},
		"both forms":      {"PIHOLE_URL": "http://a", "PIHOLE_INSTANCES": "a", "PIHOLE_A_URL": "http://a"},
		"missing URL":     {"PIHOLE_INSTANCES": "a"},
		"duplicate":       {"PIHOLE_INSTANCES": "a-b,A_B", "PIHOLE_A_B_URL": "http://a"},
		"bad name":        {"PIHOLE_INSTANCES": "a,"},
		"both passwords":  {"PIHOLE_URL": "http://a", "PIHOLE_PASSWORD": "x", "PIHOLE_PASSWORD_FILE": file},
		"bad timeout":     {"PIHOLE_URL": "http://a", "TIMEOUT": "0"},
		"bad top items":   {"PIHOLE_URL": "http://a", "TOP_ITEMS": "-1"},
		"bad skip verify": {"PIHOLE_URL": "http://a", "PIHOLE_TLS_SKIP_VERIFY": "maybe"},
	} {
		if _, err := loadConfig(getenv(values)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
