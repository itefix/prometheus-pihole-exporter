package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type config struct {
	instances []*instance
	listen    string
	timeout   time.Duration
	topItems  int
}

var validName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?$`)

func env(getenv func(string) string, key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}

func listenAddress(getenv func(string) string) string {
	return net.JoinHostPort(env(getenv, "LISTEN_ADDRESS", "0.0.0.0"), env(getenv, "LISTEN_PORT", "9617"))
}

// envKey turns an instance name into its part of a variable name.
func envKey(name string) string {
	return strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
}

// loadConfig reads the settings from the environment. With PIHOLE_INSTANCES
// set, each instance is configured by PIHOLE_<NAME>_* variables; otherwise the
// single instance comes from PIHOLE_URL and friends.
func loadConfig(getenv func(string) string) (*config, error) {
	cfg := &config{listen: listenAddress(getenv)}

	seconds, err := strconv.Atoi(env(getenv, "TIMEOUT", "10"))
	if err != nil || seconds <= 0 {
		return nil, errors.New("TIMEOUT must be a positive number of seconds")
	}
	cfg.timeout = time.Duration(seconds) * time.Second

	cfg.topItems, err = strconv.Atoi(env(getenv, "TOP_ITEMS", "0"))
	if err != nil || cfg.topItems < 0 || cfg.topItems > 100 {
		return nil, errors.New("TOP_ITEMS must be a number from 0 to 100")
	}

	skipVerify, err := strconv.ParseBool(env(getenv, "PIHOLE_TLS_SKIP_VERIFY", "false"))
	if err != nil {
		return nil, errors.New("PIHOLE_TLS_SKIP_VERIFY must be true or false")
	}

	names := getenv("PIHOLE_INSTANCES")
	if names == "" {
		i, err := loadInstance(getenv, "PIHOLE_", getenv("PIHOLE_NAME"), skipVerify)
		if err != nil {
			return nil, err
		}
		cfg.instances = []*instance{i}
		return cfg, nil
	}
	if getenv("PIHOLE_URL") != "" {
		return nil, errors.New("set either PIHOLE_URL or PIHOLE_INSTANCES, not both")
	}
	seen := map[string]bool{}
	for _, name := range strings.Split(names, ",") {
		name = strings.TrimSpace(name)
		if !validName.MatchString(name) {
			return nil, fmt.Errorf("PIHOLE_INSTANCES: invalid name %q (letters, digits, - and _)", name)
		}
		if seen[envKey(name)] {
			return nil, fmt.Errorf("PIHOLE_INSTANCES: duplicate name %q", name)
		}
		seen[envKey(name)] = true
		i, err := loadInstance(getenv, "PIHOLE_"+envKey(name)+"_", name, skipVerify)
		if err != nil {
			return nil, err
		}
		cfg.instances = append(cfg.instances, i)
	}
	return cfg, nil
}

func loadInstance(getenv func(string) string, prefix, name string, skipVerify bool) (*instance, error) {
	raw := getenv(prefix + "URL")
	if raw == "" {
		return nil, fmt.Errorf("%sURL is not set", prefix)
	}
	u, err := url.Parse(raw)
	// The value is not echoed: a URL can carry a password.
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("%sURL must look like http://host:port, without credentials", prefix)
	}
	if name == "" {
		name = u.Host
	}

	password := getenv(prefix + "PASSWORD")
	if file := getenv(prefix + "PASSWORD_FILE"); file != "" {
		if password != "" {
			return nil, fmt.Errorf("set either %sPASSWORD or %sPASSWORD_FILE, not both", prefix, prefix)
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("%sPASSWORD_FILE: %w", prefix, err)
		}
		if password = strings.TrimRight(string(b), "\r\n"); password == "" {
			return nil, fmt.Errorf("%sPASSWORD_FILE is empty", prefix)
		}
	}

	if v := getenv(prefix + "TLS_SKIP_VERIFY"); v != "" {
		if skipVerify, err = strconv.ParseBool(v); err != nil {
			return nil, fmt.Errorf("%sTLS_SKIP_VERIFY must be true or false", prefix)
		}
	}
	return newInstance(name, strings.TrimSuffix(u.String(), "/"), password, skipVerify), nil
}
