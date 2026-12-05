// Copyright 2026 Certen Protocol

package midnight

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// ErrEndpointRefused is the error of a request this process did not send because the endpoint's host refused an earlier one
// (HTTP 403 or 429) and its wait has not passed.
//
// Midnight's public indexer and node sit behind a firewall that refuses a source address sending too many requests
// (Preview, 2026-12-05: HTTP 403 from both, to a host running seven validators and a submitter). Every request sent
// while refused counts against the address and keeps it refused, so after a refusal the process stops asking that host
// for a while, doubling the wait on each further refusal, and every caller sees a read that did not happen.
var ErrEndpointRefused = errors.New("midnight: the endpoint refused this host's requests")

const (
	refusalFirstWait = 30 * time.Second
	refusalMaxWait   = 10 * time.Minute
)

type refusal struct {
	status int
	wait   time.Duration
	until  time.Time
}

var refusals = struct {
	sync.Mutex
	m   map[string]*refusal
	now func() time.Time
}{m: map[string]*refusal{}, now: time.Now}

func hostOf(endpoint string) string {
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		return u.Host
	}
	return endpoint
}

// refused is ErrEndpointRefused, wrapped with the host and when it is asked again, while the host's wait has not passed.
func refused(endpoint string) error {
	refusals.Lock()
	defer refusals.Unlock()
	host := hostOf(endpoint)
	r, ok := refusals.m[host]
	if !ok || !refusals.now().Before(r.until) {
		return nil
	}
	return fmt.Errorf("%w: %s answered HTTP %d; not asked again before %s", ErrEndpointRefused, host, r.status,
		r.until.UTC().Format(time.RFC3339))
}

// noteResponse records the host's answer: a refusal (403, 429) starts or extends its wait, honouring Retry-After when it
// asks for longer; any other answer ends it.
func noteResponse(endpoint string, res *http.Response) {
	refusals.Lock()
	defer refusals.Unlock()
	host := hostOf(endpoint)
	if res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusTooManyRequests {
		delete(refusals.m, host)
		return
	}
	r, ok := refusals.m[host]
	if !ok {
		r = &refusal{wait: refusalFirstWait}
		refusals.m[host] = r
	} else if r.wait *= 2; r.wait > refusalMaxWait {
		r.wait = refusalMaxWait
	}
	wait := r.wait
	if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && time.Duration(s)*time.Second > wait {
		wait = time.Duration(s) * time.Second
		if wait > refusalMaxWait {
			wait = refusalMaxWait
		}
	}
	r.status = res.StatusCode
	r.until = refusals.now().Add(wait)
}
