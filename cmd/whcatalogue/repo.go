package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/woodhouseio/woodhouse-sign/catalogue"
	"github.com/woodhouseio/woodhouse-sign/sign"
)

// clock is replaced in tests.
var clock = func() time.Time { return time.Now().UTC().Truncate(time.Second) }

const defaultExpiry = 30 * 24 * time.Hour

// parseExpiry accepts Go durations plus a "Nd" days suffix.
func parseExpiry(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		d, err := strconv.Atoi(n)
		if err != nil || d <= 0 {
			return 0, fmt.Errorf("bad expiry %q", s)
		}
		return time.Duration(d) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("bad expiry %q", s)
	}
	return d, nil
}

func channelDir(repo, channel string) (string, error) {
	if repo == "" {
		return "", errors.New("-repo is required")
	}
	if !catalogue.ValidChannel(channel) {
		return "", fmt.Errorf("bad channel %q", channel)
	}
	return filepath.Join(repo, "channels", channel), nil
}

// loadIndex reads a channel's index; a missing file yields a fresh empty one.
// It does not check the signature: the repo is the build host's own state.
func loadIndex(repo, channel string) (*catalogue.Index, error) {
	dir, err := channelDir(repo, channel)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return &catalogue.Index{Schema: catalogue.SchemaVersion, Channel: channel,
			Clients: []catalogue.Client{}, Revoked: []catalogue.Revocation{}}, nil
	}
	if err != nil {
		return nil, err
	}
	x, err := catalogue.DecodeIndex(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, "index.json"), err)
	}
	if x.Channel != channel {
		return nil, fmt.Errorf("%s declares channel %q", filepath.Join(dir, "index.json"), x.Channel)
	}
	return x, nil
}

// touch bumps the serial and sets the validity window.
func touch(x *catalogue.Index, expiry time.Duration) {
	now := clock()
	x.Schema = catalogue.SchemaVersion
	x.Serial++
	x.Issued = now
	x.Expires = now.Add(expiry)
}

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// saveIndex writes index.json and, with a key, index.json.sig. Without a key
// the stale signature is removed: it no longer matches the body.
func saveIndex(repo string, x *catalogue.Index, sk *sign.PrivateKey) error {
	dir, err := channelDir(repo, x.Channel)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, "index.json")
	if sk == nil {
		body, err := x.Encode()
		if err != nil {
			return err
		}
		if err := x.Validate(); err != nil {
			return err
		}
		if err := writeFileAtomic(path, body); err != nil {
			return err
		}
		if err := os.Remove(path + ".sig"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	body, sig, err := catalogue.SignIndex(sk, x)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, body); err != nil {
		return err
	}
	return writeFileAtomic(path+".sig", sig)
}

func loadKey(path string) (*sign.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("-key is required")
	}
	return sign.LoadPrivateKey(path)
}

// appendVersion adds v to x, enforcing the gates: no duplicate version, no
// revoked digest, and no permission growth over the client's latest version
// in this channel unless allowed. Growth is printed to w either way.
func appendVersion(x *catalogue.Index, v catalogue.ClientVersion, allowGrowth bool, w io.Writer) error {
	if x.IsRevoked(v.Image) {
		return fmt.Errorf("%s is revoked in channel %s", v.Image, x.Channel)
	}
	if err := v.Manifest.CheckSettingsForm(); err != nil {
		return fmt.Errorf("%s %s: %w", v.Manifest.ID, v.Version, err)
	}
	id := v.Manifest.ID
	c := x.Find(id)
	if c == nil {
		x.Clients = append(x.Clients, catalogue.Client{ID: id})
		c = &x.Clients[len(x.Clients)-1]
	}
	for _, e := range c.Versions {
		if e.Version == v.Version {
			return fmt.Errorf("%s %s is already in channel %s (%s)", id, v.Version, x.Channel, e.Image)
		}
	}
	if latest := catalogue.LatestVersion(c.Versions, false); latest != nil {
		if g := catalogue.PermissionGrowth(latest.Manifest, v.Manifest); len(g) > 0 {
			fmt.Fprintf(w, "permission growth vs %s %s in %s:\n", id, latest.Version, x.Channel)
			for _, line := range g {
				fmt.Fprintf(w, "  + %s\n", line)
			}
			if !allowGrowth {
				return errors.New("permission growth needs a person's approval: re-run with -allow-permission-growth")
			}
		}
	}
	c.Versions = append(c.Versions, v)
	return nil
}

func summary(w io.Writer, x *catalogue.Index) {
	fmt.Fprintf(w, "channel %s serial %d\n", x.Channel, x.Serial)
	fmt.Fprintf(w, "issued  %s\nexpires %s\n", x.Issued.Format(time.RFC3339), x.Expires.Format(time.RFC3339))
	for _, c := range x.Clients {
		var vs []string
		for _, v := range c.Versions {
			vs = append(vs, v.Version)
		}
		fmt.Fprintf(w, "  %s: %s\n", c.ID, strings.Join(vs, ", "))
	}
	for _, r := range x.Revoked {
		fmt.Fprintf(w, "  revoked %s (%s)\n", r.Image, r.Reason)
	}
}

func listChannels(repo string) ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(repo, "channels"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && catalogue.ValidChannel(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}
