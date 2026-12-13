package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
)

// maxResponse bounds how much is read from one API reply.
const maxResponse = 8 << 20

var errUnauthorized = errors.New("unauthorized")

// instance talks to the REST API of one Pi-hole (version 6 or newer).
type instance struct {
	name, url, password string
	http                *http.Client

	mu  sync.Mutex // guards sid and serialises logins
	sid string
}

func newInstance(name, url, password string, skipVerify bool) *instance {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: skipVerify}
	return &instance{
		name:     name,
		url:      url,
		password: password,
		http: &http.Client{
			Transport: transport,
			// A redirect must not carry the password or session elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (i *instance) do(ctx context.Context, method, path, sid string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, i.url+"/api/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if sid != "" {
		req.Header.Set("X-FTL-SID", sid)
	}
	resp, err := i.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply := io.LimitReader(resp.Body, maxResponse)
	// Draining lets the connection be reused.
	defer io.Copy(io.Discard, reply)

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return errUnauthorized
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return fmt.Errorf("%s %s: %s", method, path, resp.Status)
	case out == nil:
		return nil
	}
	if err := json.NewDecoder(reply).Decode(out); err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	return nil
}

// session returns a session ID to use, logging in if there is none or if the
// current one is the rejected one. Pi-hole limits the number of sessions, so
// one is kept and reused.
func (i *instance) session(ctx context.Context, rejected string) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.sid != "" && i.sid != rejected {
		return i.sid, nil
	}
	i.sid = ""
	body, err := json.Marshal(map[string]string{"password": i.password})
	if err != nil {
		return "", err
	}
	var reply struct {
		Session struct {
			Valid bool   `json:"valid"`
			SID   string `json:"sid"`
		} `json:"session"`
	}
	err = i.do(ctx, http.MethodPost, "auth", "", body, &reply)
	if errors.Is(err, errUnauthorized) || (err == nil && !reply.Session.Valid) {
		return "", errors.New("login failed: check the password")
	}
	if err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	i.sid = reply.Session.SID
	return i.sid, nil
}

// get fetches one API endpoint into out, renewing an expired session once.
func (i *instance) get(ctx context.Context, path string, out any) error {
	var sid string
	var err error
	// Without a password the API is open and there is no session.
	if i.password != "" {
		if sid, err = i.session(ctx, ""); err != nil {
			return err
		}
	}
	err = i.do(ctx, http.MethodGet, path, sid, nil, out)
	if errors.Is(err, errUnauthorized) {
		if i.password == "" {
			return errors.New("the API requires a password")
		}
		if sid, err = i.session(ctx, sid); err != nil {
			return err
		}
		err = i.do(ctx, http.MethodGet, path, sid, nil, out)
	}
	return err
}

// logout frees the session slot on the Pi-hole.
func (i *instance) logout(ctx context.Context) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.sid == "" {
		return nil
	}
	err := i.do(ctx, http.MethodDelete, "auth", i.sid, nil, nil)
	i.sid = ""
	return err
}
