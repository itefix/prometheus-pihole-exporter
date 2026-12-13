package main

import (
	"context"
	"fmt"
	"sync"
)

type versionPair struct {
	Local  struct{ Version *string } `json:"local"`
	Remote struct{ Version *string } `json:"remote"`
}

type topDomains struct {
	Domains []struct {
		Domain string
		Count  float64
	}
}

// stats holds what one Pi-hole reported.
type stats struct {
	summary struct {
		Queries struct {
			Total          float64            `json:"total"`
			Blocked        float64            `json:"blocked"`
			PercentBlocked float64            `json:"percent_blocked"`
			UniqueDomains  float64            `json:"unique_domains"`
			Forwarded      float64            `json:"forwarded"`
			Cached         float64            `json:"cached"`
			Frequency      float64            `json:"frequency"`
			Types          map[string]float64 `json:"types"`
			Status         map[string]float64 `json:"status"`
			Replies        map[string]float64 `json:"replies"`
		} `json:"queries"`
		Clients struct {
			Active float64 `json:"active"`
			Total  float64 `json:"total"`
		} `json:"clients"`
		Gravity struct {
			Domains    float64 `json:"domains_being_blocked"`
			LastUpdate float64 `json:"last_update"`
		} `json:"gravity"`
	}
	upstreams struct {
		Upstreams []struct {
			IP         string
			Name       string
			Port       int
			Count      float64
			Statistics struct{ Response float64 }
		}
	}
	blocking struct {
		Blocking string
		Timer    *float64
	}
	ftl struct {
		FTL struct {
			Database struct {
				Groups  float64
				Lists   float64
				Clients float64
				Domains map[string]struct{ Enabled float64 }
				Regex   map[string]struct{ Enabled float64 }
			}
			Uptime  float64 // milliseconds
			Mem     float64 `json:"%mem"`
			CPU     float64 `json:"%cpu"`
			Dnsmasq map[string]float64
		}
	}
	messages struct{ Count float64 }
	version  struct {
		Version struct {
			Core, Web, FTL versionPair
			Docker         struct{ Local, Remote *string }
		}
	}
	topDomains, topBlocked topDomains
	topClients             struct {
		Clients []struct {
			Name  string
			IP    string
			Count float64
		}
	}
}

// fetch reads all endpoints of one Pi-hole. Any failure fails the whole
// instance, so that a half-read Pi-hole never looks healthy.
func fetch(ctx context.Context, i *instance, topItems int) (*stats, error) {
	s := &stats{}
	// The first request logs in; the others then share the session.
	if err := i.get(ctx, "stats/summary", &s.summary); err != nil {
		return nil, err
	}
	requests := map[string]any{
		"stats/upstreams":     &s.upstreams,
		"dns/blocking":        &s.blocking,
		"info/ftl":            &s.ftl,
		"info/messages/count": &s.messages,
		"info/version":        &s.version,
	}
	if topItems > 0 {
		requests[fmt.Sprintf("stats/top_domains?count=%d", topItems)] = &s.topDomains
		requests[fmt.Sprintf("stats/top_domains?blocked=true&count=%d", topItems)] = &s.topBlocked
		requests[fmt.Sprintf("stats/top_clients?count=%d", topItems)] = &s.topClients
	}

	var wg sync.WaitGroup
	errs := make(chan error, len(requests))
	for path, out := range requests {
		wg.Go(func() {
			if err := i.get(ctx, path, out); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return nil, err
	}
	return s, nil
}
