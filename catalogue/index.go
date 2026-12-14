package catalogue

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/woodhouseio/woodhouse-sign/sign"
)

// IndexContext is the FIPS 204 context string for index signatures. It keeps
// catalogue signatures from verifying as anything else.
var IndexContext = []byte("woodhouse-catalogue index v1")

// SchemaVersion is the only index schema this package reads and writes.
const SchemaVersion = 1

var (
	// ErrBadSignature: the signature is malformed or matches no trusted key.
	ErrBadSignature = sign.ErrBadSignature
	// ErrExpired: the index's expires time has passed.
	ErrExpired = errors.New("catalogue index expired")
	// ErrRollback: the index serial is below the minimum already seen.
	ErrRollback = errors.New("catalogue index serial is older than one already seen")
	// ErrWrongChannel: a valid index for another channel (e.g. beta served
	// where stable was asked for).
	ErrWrongChannel = errors.New("catalogue index is for another channel")
	// ErrInvalid: the signed body decodes but fails validation.
	ErrInvalid = errors.New("catalogue index invalid")
)

// Index is one channel's signed catalogue (index.json).
type Index struct {
	Schema  int          `json:"schema"`
	Channel string       `json:"channel"`
	Serial  uint64       `json:"serial"`
	Issued  time.Time    `json:"issued"`
	Expires time.Time    `json:"expires"`
	Clients []Client     `json:"clients"`
	Revoked []Revocation `json:"revoked"`
}

// Client groups the published versions of one client id.
type Client struct {
	ID       string          `json:"id"`
	Versions []ClientVersion `json:"versions"`
}

// ClientVersion is one published, digest-pinned release.
type ClientVersion struct {
	Version   string         `json:"version"`
	Image     string         `json:"image"`
	Published time.Time      `json:"published"`
	Manifest  ClientManifest `json:"manifest"`
	// Layers lists the compressed layers of each platform image, keyed by
	// "os/arch" (e.g. "linux/amd64"), in manifest order. Optional: it lets
	// core show pull progress against a known total.
	Layers map[string][]ImageLayer `json:"layers,omitempty"`
}

// ImageLayer is one compressed layer of a platform image, as pulled.
type ImageLayer struct {
	Digest string `json:"digest"` // sha256:<64 hex>
	Size   int64  `json:"size"`   // bytes
}

// PlatformSize returns the total compressed size of the layers recorded for
// platform ("os/arch"), and false if the platform is absent.
func (v ClientVersion) PlatformSize(platform string) (int64, bool) {
	ls, ok := v.Layers[platform]
	if !ok {
		return 0, false
	}
	var n int64
	for _, l := range ls {
		n += l.Size
	}
	return n, true
}

var (
	platformRE    = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9]+$`)
	layerDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func (v ClientVersion) validateLayers() error {
	for p, ls := range v.Layers {
		if !platformRE.MatchString(p) {
			return fmt.Errorf("layers platform %q", p)
		}
		if len(ls) == 0 {
			return fmt.Errorf("layers for %s is empty", p)
		}
		seen := map[string]bool{}
		for _, l := range ls {
			if !layerDigestRE.MatchString(l.Digest) {
				return fmt.Errorf("layers %s: digest %q must be sha256:<64 hex>", p, l.Digest)
			}
			if l.Size <= 0 {
				return fmt.Errorf("layers %s: %s has size %d", p, l.Digest, l.Size)
			}
			if seen[l.Digest] {
				return fmt.Errorf("layers %s: duplicate digest %s", p, l.Digest)
			}
			seen[l.Digest] = true
		}
	}
	return nil
}

// Revocation marks an image digest as known-bad.
type Revocation struct {
	Image  string `json:"image"`
	Reason string `json:"reason"`
}

var channelRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// ValidChannel reports whether name is usable as a channel (and directory) name.
func ValidChannel(name string) bool { return len(name) <= 32 && channelRE.MatchString(name) }

// Validate checks the structure core relies on.
func (x *Index) Validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
	}
	if x.Schema != SchemaVersion {
		return bad("schema %d, want %d", x.Schema, SchemaVersion)
	}
	if !ValidChannel(x.Channel) {
		return bad("channel %q", x.Channel)
	}
	if x.Issued.IsZero() || x.Expires.IsZero() {
		return bad("issued and expires are required")
	}
	if !x.Expires.After(x.Issued) {
		return bad("expires %s is not after issued %s", x.Expires.Format(time.RFC3339), x.Issued.Format(time.RFC3339))
	}
	ids := map[string]bool{}
	for _, c := range x.Clients {
		if !ValidID(c.ID) {
			return bad("client id %q", c.ID)
		}
		if ids[c.ID] {
			return bad("duplicate client %s", c.ID)
		}
		ids[c.ID] = true
		if len(c.Versions) == 0 {
			return bad("client %s has no versions", c.ID)
		}
		vers := map[string]bool{}
		for _, v := range c.Versions {
			if _, err := ParseVersion(v.Version); err != nil {
				return bad("client %s: %v", c.ID, err)
			}
			if vers[v.Version] {
				return bad("client %s: duplicate version %s", c.ID, v.Version)
			}
			vers[v.Version] = true
			if !ValidDigestRef(v.Image) {
				return bad("client %s %s: image %q must be digest-pinned (host/path@sha256:<64 hex>)", c.ID, v.Version, v.Image)
			}
			if v.Published.IsZero() {
				return bad("client %s %s: published is required", c.ID, v.Version)
			}
			if err := v.Manifest.Validate(); err != nil {
				return bad("client %s %s: %v", c.ID, v.Version, err)
			}
			if err := v.validateLayers(); err != nil {
				return bad("client %s %s: %v", c.ID, v.Version, err)
			}
			if v.Manifest.ID != c.ID {
				return bad("client %s %s: manifest id %q does not match", c.ID, v.Version, v.Manifest.ID)
			}
		}
	}
	if err := x.checkPortClashes(); err != nil {
		return bad("%v", err)
	}
	seen := map[string]bool{}
	for _, r := range x.Revoked {
		if !ValidDigestRef(r.Image) {
			return bad("revoked image %q must be digest-pinned", r.Image)
		}
		if seen[r.Image] {
			return bad("revoked image %s listed twice", r.Image)
		}
		seen[r.Image] = true
	}
	return nil
}

// checkPortClashes fails if two clients declare the same protocol and port.
// Each client counts by its newest version that is not revoked; older
// versions do not hold ports.
func (x *Index) checkPortClashes() error {
	holder := map[string]string{}
	for _, c := range x.Clients {
		var newest *ClientVersion
		for i := range c.Versions {
			v := &c.Versions[i]
			if x.IsRevoked(v.Image) {
				continue
			}
			if newest == nil {
				newest = v
				continue
			}
			if cmp, err := CompareVersions(v.Version, newest.Version); err == nil && cmp > 0 {
				newest = v
			}
		}
		if newest == nil {
			continue
		}
		for _, p := range newest.Manifest.Permissions.Ports {
			if other, ok := holder[p.Key()]; ok && other != c.ID {
				return fmt.Errorf("clients %s and %s both declare port %s", other, c.ID, p.Key())
			}
			holder[p.Key()] = c.ID
		}
	}
	return nil
}

// Find returns the client entry for id, or nil.
func (x *Index) Find(id string) *Client {
	for i := range x.Clients {
		if x.Clients[i].ID == id {
			return &x.Clients[i]
		}
	}
	return nil
}

// IsRevoked reports whether image is on the revocation list.
func (x *Index) IsRevoked(image string) bool {
	for _, r := range x.Revoked {
		if r.Image == image {
			return true
		}
	}
	return false
}

// Normalize orders clients by id and versions by semver (ascending) and
// replaces nil lists with empty ones, so encoding is deterministic.
func (x *Index) Normalize() {
	if x.Clients == nil {
		x.Clients = []Client{}
	}
	if x.Revoked == nil {
		x.Revoked = []Revocation{}
	}
	sort.SliceStable(x.Clients, func(i, j int) bool { return x.Clients[i].ID < x.Clients[j].ID })
	for ci := range x.Clients {
		vs := x.Clients[ci].Versions
		sort.SliceStable(vs, func(i, j int) bool {
			c, err := CompareVersions(vs[i].Version, vs[j].Version)
			if err != nil {
				return vs[i].Version < vs[j].Version
			}
			return c < 0
		})
		for vi := range vs {
			m := &vs[vi].Manifest
			if m.Companions == nil {
				m.Companions = []Companion{}
			}
			if m.Permissions.Devices == nil {
				m.Permissions.Devices = []Device{}
			}
			for k := range m.Companions {
				if m.Companions[k].Permissions.Devices == nil {
					m.Companions[k].Permissions.Devices = []Device{}
				}
			}
			if m.Discover.USB == nil {
				m.Discover.USB = []string{}
			}
			if m.Discover.MDNS == nil {
				m.Discover.MDNS = []string{}
			}
			if m.Discover.SSDP == nil {
				m.Discover.SSDP = []string{}
			}
		}
	}
	sort.SliceStable(x.Revoked, func(i, j int) bool { return x.Revoked[i].Image < x.Revoked[j].Image })
}

// Encode returns the deterministic indented JSON for x (normalizing it).
func (x *Index) Encode() ([]byte, error) {
	x.Normalize()
	b, err := json.MarshalIndent(x, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// SignIndex validates idx and returns its encoding and detached signature.
func SignIndex(sk *mldsa65.PrivateKey, idx *Index) (body, sig []byte, err error) {
	body, err = idx.Encode()
	if err != nil {
		return nil, nil, err
	}
	if err := idx.Validate(); err != nil {
		return nil, nil, err
	}
	sig, err = sign.Sign(sk, IndexContext, body)
	if err != nil {
		return nil, nil, err
	}
	return body, sig, nil
}

// DecodeIndex decodes and validates an index without checking any signature.
func DecodeIndex(body []byte) (*Index, error) {
	var x Index
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&x); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := x.Validate(); err != nil {
		return nil, err
	}
	return &x, nil
}

// VerifyIndex checks sig over body against any key in pubs, then decodes and
// validates the index, rejects it if it is not for channel (unless channel is
// empty), if now is past expires, or if its serial is below minSerial
// (rollback). Nothing in body is trusted before the signature checks out.
// Failures wrap ErrBadSignature, ErrInvalid, ErrWrongChannel, ErrExpired or
// ErrRollback.
func VerifyIndex(pubs []*mldsa65.PublicKey, body, sig []byte, channel string, now time.Time, minSerial uint64) (*Index, error) {
	if err := sign.VerifyAny(pubs, IndexContext, body, sig); err != nil {
		return nil, err
	}
	x, err := DecodeIndex(body)
	if err != nil {
		return nil, err
	}
	if channel != "" && x.Channel != channel {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrWrongChannel, x.Channel, channel)
	}
	if now.After(x.Expires) {
		return nil, fmt.Errorf("%w: expired %s", ErrExpired, x.Expires.Format(time.RFC3339))
	}
	if x.Serial < minSerial {
		return nil, fmt.Errorf("%w: serial %d < %d", ErrRollback, x.Serial, minSerial)
	}
	return x, nil
}
