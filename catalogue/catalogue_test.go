package catalogue

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/woodhouseio/woodhouse-sign/sign"
)

const digestA = "ghcr.io/example/woodhouse-sonos@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const digestB = "ghcr.io/example/woodhouse-sonos@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func manifest() ClientManifest {
	return ClientManifest{
		ID: "woodhouse-sonos", Name: "Sonos", Kind: KindBridge, Description: "Sonos speakers",
		CoreAPI:     ">=2.0 <3",
		Permissions: Permissions{Network: NetworkHost},
		Config:      json.RawMessage(`{"type":"object"}`),
		Discover:    Discover{SSDP: []string{"urn:schemas-upnp-org:device:ZonePlayer:1"}},
	}
}

var t0 = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func index() *Index {
	return &Index{
		Schema: 1, Channel: "beta", Serial: 5, Issued: t0, Expires: t0.Add(30 * 24 * time.Hour),
		Clients: []Client{{ID: "woodhouse-sonos", Versions: []ClientVersion{
			{Version: "1.2.0", Image: digestA, Published: t0, Manifest: manifest()},
		}}},
	}
}

func keypair(t *testing.T) (*sign.PrivateKey, *sign.PublicKey) {
	t.Helper()
	pub, priv, err := sign.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sk, _ := sign.ParsePrivateKey(priv)
	pk, _ := sign.ParsePublicKey(pub)
	return sk, pk
}

func TestSignVerifyRoundTrip(t *testing.T) {
	sk, pk := keypair(t)
	body, sig, err := SignIndex(sk, index())
	if err != nil {
		t.Fatal(err)
	}
	x, err := VerifyIndex([]*sign.PublicKey{pk}, body, sig, "", t0.Add(time.Hour), 5)
	if err != nil {
		t.Fatal(err)
	}
	if x.Serial != 5 || x.Clients[0].Versions[0].Manifest.Permissions.Network != "host" {
		t.Fatalf("decoded wrong: %+v", x)
	}
	// Deterministic encoding.
	b2, _ := index().Encode()
	if string(b2) != string(body) {
		t.Fatal("encoding not deterministic")
	}
	if !strings.Contains(string(body), `"revoked": []`) {
		t.Fatal("nil lists must encode as []")
	}
}

func TestVerifyFailures(t *testing.T) {
	sk, pk := keypair(t)
	_, other := keypair(t)
	body, sig, _ := SignIndex(sk, index())
	pks := []*sign.PublicKey{pk}
	now := t0.Add(time.Hour)

	tampered := []byte(strings.Replace(string(body), `"serial": 5`, `"serial": 9`, 1))
	if _, err := VerifyIndex(pks, tampered, sig, "", now, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := VerifyIndex([]*sign.PublicKey{other}, body, sig, "", now, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong key: %v", err)
	}
	// Next key in the set also works.
	if _, err := VerifyIndex([]*sign.PublicKey{other, pk}, body, sig, "", now, 0); err != nil {
		t.Fatalf("key set: %v", err)
	}
	if _, err := VerifyIndex(pks, body, sig, "", t0.Add(31*24*time.Hour), 0); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := VerifyIndex(pks, body, sig, "no-such-channel", now, 0); !errors.Is(err, ErrWrongChannel) {
		t.Fatalf("wrong channel: %v", err)
	}
	if _, err := VerifyIndex(pks, body, sig, "", now, 6); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback: %v", err)
	}
	// A signature under another context (the OS one) must not verify.
	osSig, _ := sign.Sign(sk, []byte("woodhouse-os manifest v1"), body)
	if _, err := VerifyIndex(pks, body, osSig, "", now, 0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong context: %v", err)
	}
	// Distinct errors.
	if errors.Is(ErrExpired, ErrRollback) || errors.Is(ErrBadSignature, ErrExpired) {
		t.Fatal("errors must be distinct")
	}
}

func TestSignRefusesInvalid(t *testing.T) {
	sk, _ := keypair(t)
	x := index()
	x.Clients[0].Versions[0].Image = "ghcr.io/example/woodhouse-sonos:1.2.0"
	if _, _, err := SignIndex(sk, x); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tag ref signed: %v", err)
	}
}

func TestIndexValidation(t *testing.T) {
	cases := map[string]func(x *Index){
		"schema":          func(x *Index) { x.Schema = 2 },
		"channel":         func(x *Index) { x.Channel = "Beta/../x" },
		"expires<=issued": func(x *Index) { x.Expires = x.Issued },
		"no expires":      func(x *Index) { x.Expires = time.Time{} },
		"dup client":      func(x *Index) { x.Clients = append(x.Clients, x.Clients[0]) },
		"dup version":     func(x *Index) { x.Clients[0].Versions = append(x.Clients[0].Versions, x.Clients[0].Versions[0]) },
		"bad semver":      func(x *Index) { x.Clients[0].Versions[0].Version = "1.2" },
		"short digest":    func(x *Index) { x.Clients[0].Versions[0].Image = "ghcr.io/example/x@sha256:abc" },
		"upper digest":    func(x *Index) { x.Clients[0].Versions[0].Image = strings.ToUpper(digestA) },
		"id mismatch":     func(x *Index) { x.Clients[0].Versions[0].Manifest.ID = "woodhouse-other" },
		"bad manifest":    func(x *Index) { x.Clients[0].Versions[0].Manifest.Kind = "widget" },
		"no versions":     func(x *Index) { x.Clients[0].Versions = nil },
		"port clash": func(x *Index) {
			x.Clients[0].Versions[0].Manifest.Permissions.Ports = []Port{{Protocol: "udp", Port: 9761, Description: "a"}}
			o := Client{ID: "woodhouse-other", Versions: []ClientVersion{{Version: "1.0.0", Image: digestB, Published: t0, Manifest: manifest()}}}
			o.Versions[0].Manifest.ID = "woodhouse-other"
			o.Versions[0].Manifest.Permissions.Ports = []Port{{Protocol: "udp", Port: 9761, Description: "b"}}
			x.Clients = append(x.Clients, o)
		},
		"no published": func(x *Index) { x.Clients[0].Versions[0].Published = time.Time{} },
		"layers bad platform": func(x *Index) {
			x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{"Linux/amd64": {testLayer('a', 1)}}
		},
		"layers no slash": func(x *Index) {
			x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{"linux": {testLayer('a', 1)}}
		},
		"layers empty list": func(x *Index) { x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{"linux/amd64": {}} },
		"layers short digest": func(x *Index) {
			x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{"linux/amd64": {{Digest: "sha256:abc", Size: 1}}}
		},
		"layers upper digest": func(x *Index) {
			l := testLayer('a', 1)
			l.Digest = "sha256:" + strings.Repeat("A", 64)
			x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{"linux/amd64": {l}}
		},
		"layers no prefix": func(x *Index) {
			x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{"linux/amd64": {{Digest: strings.Repeat("a", 64), Size: 1}}}
		},
		"layers zero size": func(x *Index) {
			x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{"linux/amd64": {testLayer('a', 0)}}
		},
		"layers neg size": func(x *Index) {
			x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{"linux/amd64": {testLayer('a', -5)}}
		},
		"layers dup digest": func(x *Index) {
			x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{"linux/amd64": {testLayer('a', 1), testLayer('a', 2)}}
		},
		"revoked tag":       func(x *Index) { x.Revoked = []Revocation{{Image: "ghcr.io/example/x:1"}} },
		"revoked duplicate": func(x *Index) { x.Revoked = []Revocation{{Image: digestA}, {Image: digestA}} },
	}
	for name, mut := range cases {
		x := index()
		mut(x)
		if err := x.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	if err := index().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestManifestValidation(t *testing.T) {
	cases := map[string]func(m *ClientManifest){
		"upper id":      func(m *ClientManifest) { m.ID = "Sonos" },
		"underscore":    func(m *ClientManifest) { m.ID = "a_b" },
		"no name":       func(m *ClientManifest) { m.Name = "" },
		"kind":          func(m *ClientManifest) { m.Kind = "x" },
		"core_api":      func(m *ClientManifest) { m.CoreAPI = "^2" },
		"network":       func(m *ClientManifest) { m.Permissions.Network = "all" },
		"device kind":   func(m *ClientManifest) { m.Permissions.Devices = []Device{{Kind: "gpio", Description: "x"}} },
		"device desc":   func(m *ClientManifest) { m.Permissions.Devices = []Device{{Kind: "usb"}} },
		"schema array":  func(m *ClientManifest) { m.Config = json.RawMessage(`[]`) },
		"schema empty":  func(m *ClientManifest) { m.Config = nil },
		"port udp-less": func(m *ClientManifest) { m.Permissions.Ports = []Port{{Protocol: "sctp", Port: 1, Description: "x"}} },
		"port zero":     func(m *ClientManifest) { m.Permissions.Ports = []Port{{Protocol: "udp", Port: 0, Description: "x"}} },
		"port high": func(m *ClientManifest) {
			m.Permissions.Ports = []Port{{Protocol: "tcp", Port: 65536, Description: "x"}}
		},
		"port no desc": func(m *ClientManifest) { m.Permissions.Ports = []Port{{Protocol: "udp", Port: 9761, Description: " "}} },
		"port dup": func(m *ClientManifest) {
			m.Permissions.Ports = []Port{{Protocol: "udp", Port: 9761, Description: "a"}, {Protocol: "udp", Port: 9761, Description: "b"}}
		},
		"port outbound": func(m *ClientManifest) {
			m.Permissions = Permissions{Network: NetworkOutbound, Ports: []Port{{Protocol: "udp", Port: 9761, Description: "x"}}}
		},
		"companion port": func(m *ClientManifest) {
			m.Companions = []Companion{{ID: "z2m", Image: digestB, Permissions: Permissions{Network: NetworkHost, Ports: []Port{{Protocol: "udp", Port: 5, Description: "x"}}}, Config: json.RawMessage(`{}`)}}
		},
		"usb": func(m *ClientManifest) { m.Discover.USB = []string{"1D6B:0002"} },
		"companion tag": func(m *ClientManifest) {
			m.Companions = []Companion{{ID: "z2m", Image: "docker.io/x/y:1", Permissions: Permissions{Network: "none"}, Config: json.RawMessage(`{}`)}}
		},
	}
	for name, mut := range cases {
		m := manifest()
		mut(&m)
		if err := m.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	m := manifest()
	m.Permissions.Devices = []Device{{Kind: "usb", Description: "dongle"}}
	m.Discover.USB = []string{"1d6b:0002"}
	m.Companions = []Companion{{ID: "z2m", Image: digestB, Permissions: Permissions{Network: "outbound"}, Config: json.RawMessage(`{}`)}}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPortsValid(t *testing.T) {
	m := manifest()
	m.Permissions.Ports = []Port{{Protocol: "udp", Port: 9761, Description: "Replies"}, {Protocol: "tcp", Port: 9761, Description: "Same number, other protocol"}}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	lbl, err := m.Label()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseClientManifest(lbl)
	if err != nil || len(got.Permissions.Ports) != 2 {
		t.Fatalf("round trip: %v %v", got, err)
	}
	// A manifest without ports encodes without the field, so existing
	// labels and catalogues stay byte-identical.
	pm := manifest()
	plain, _ := pm.Label()
	if strings.Contains(string(plain), "ports") {
		t.Fatalf("empty ports encoded: %s", plain)
	}
}

func TestPortClashIgnoresOldAndRevokedVersions(t *testing.T) {
	x := index()
	x.Clients[0].Versions[0].Manifest.Permissions.Ports = []Port{{Protocol: "udp", Port: 9761, Description: "a"}}
	o := manifest()
	o.ID = "woodhouse-other"
	o.Permissions.Ports = []Port{{Protocol: "udp", Port: 9761, Description: "b"}}
	other := Client{ID: "woodhouse-other", Versions: []ClientVersion{{Version: "1.0.0", Image: digestB, Published: t0, Manifest: o}}}
	x.Clients = append(x.Clients, other)
	if err := x.Validate(); err == nil || !strings.Contains(err.Error(), "udp/9761") {
		t.Fatalf("clash not reported: %v", err)
	}
	// The first client drops the port in a newer version: no clash.
	newer := ClientVersion{Version: "1.3.0", Image: digestB, Published: t0, Manifest: manifest()}
	x.Clients[0].Versions = append(x.Clients[0].Versions, newer)
	if err := x.Validate(); err != nil {
		t.Fatalf("old version still holds the port: %v", err)
	}
	// Different protocol is no clash.
	x.Clients[0].Versions[0].Manifest.Permissions.Ports = []Port{{Protocol: "tcp", Port: 9761, Description: "a"}}
	if err := x.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestParseClientManifestLabelRoundTrip(t *testing.T) {
	m := manifest()
	lbl, err := m.Label()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(lbl), "\n") {
		t.Fatal("label not compact")
	}
	if _, err := ParseClientManifest(lbl); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseClientManifest([]byte(strings.Replace(string(lbl), `"kind"`, `"kynd"`, 1))); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestPermissionGrowth(t *testing.T) {
	base := manifest()
	base.Permissions = Permissions{Network: NetworkOutbound}
	grow := func(mut func(m *ClientManifest)) []string {
		n := manifest()
		n.Permissions = Permissions{Network: NetworkOutbound}
		mut(&n)
		return PermissionGrowth(base, n)
	}
	if g := grow(func(*ClientManifest) {}); len(g) != 0 {
		t.Fatalf("no change: %v", g)
	}
	if g := grow(func(m *ClientManifest) { m.Permissions.Network = NetworkNone }); len(g) != 0 {
		t.Fatalf("shrink: %v", g)
	}
	if g := grow(func(m *ClientManifest) { m.Permissions.Network = NetworkHost }); len(g) != 1 || !strings.Contains(g[0], "outbound -> host") {
		t.Fatalf("network: %v", g)
	}
	if g := grow(func(m *ClientManifest) { m.Permissions.Devices = []Device{{Kind: "usb", Description: "d"}} }); len(g) != 1 {
		t.Fatalf("device: %v", g)
	}
	comp := Companion{ID: "z2m", Image: digestB, Permissions: Permissions{Network: NetworkNone}}
	if g := grow(func(m *ClientManifest) { m.Companions = []Companion{comp} }); len(g) != 1 || !strings.Contains(g[0], "new companion z2m") {
		t.Fatalf("companion: %v", g)
	}
	withComp := base
	withComp.Companions = []Companion{comp}
	n := withComp
	c2 := comp
	c2.Permissions = Permissions{Network: NetworkHost, Devices: []Device{{Kind: "serial", Description: "s"}}}
	n.Companions = []Companion{c2}
	if g := PermissionGrowth(withComp, n); len(g) != 2 {
		t.Fatalf("companion growth: %v", g)
	}
	if g := grow(func(m *ClientManifest) {
		m.Permissions = Permissions{Network: NetworkOutbound, Ports: []Port{{Protocol: "udp", Port: 9761, Description: "r"}}}
	}); len(g) != 1 || !strings.Contains(g[0], "new port udp/9761") {
		t.Fatalf("port: %v", g)
	}
	// Dropping a companion or a device is not growth.
	if g := PermissionGrowth(withComp, base); len(g) != 0 {
		t.Fatalf("drop: %v", g)
	}
}

func TestSemver(t *testing.T) {
	order := []string{"0.9.0", "1.0.0-rc.1", "1.0.0-rc.2", "1.0.0-rc.10", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "2.0.0-rc.0", "2.0.0"}
	for i := range order {
		for j := range order {
			got, err := CompareVersions(order[i], order[j])
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("compare(%s,%s)=%d want %d", order[i], order[j], got, want)
			}
		}
	}
	for _, bad := range []string{"1.2", "v1.2.3", "01.2.3", "1.2.3-beta", "1.2.3+x", "1.2.3-rc", ""} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	vs := []ClientVersion{{Version: "1.0.0"}, {Version: "1.1.0-rc.1"}, {Version: "0.9.0"}}
	if l := LatestVersion(vs, false); l.Version != "1.1.0-rc.1" {
		t.Fatal(l.Version)
	}
	if l := LatestVersion(vs, true); l.Version != "1.0.0" {
		t.Fatal(l.Version)
	}
	if LatestVersion(nil, false) != nil {
		t.Fatal("empty")
	}
}

func TestConstraint(t *testing.T) {
	c, err := ParseConstraint(">=2.0 <3")
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{"1.9": false, "2": true, "2.0": true, "2.7.1": true, "3": false, "3.0.0": false} {
		got, err := c.Satisfied(v)
		if err != nil || got != want {
			t.Errorf("%s: got %v %v", v, got, err)
		}
	}
	for _, bad := range []string{"", "2.0", "^2", ">=", ">=a", ">=1.2.3.4"} {
		if _, err := ParseConstraint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func testLayer(c byte, size int64) ImageLayer {
	return ImageLayer{Digest: "sha256:" + strings.Repeat(string(c), 64), Size: size}
}

func layeredIndex() *Index {
	x := index()
	x.Clients[0].Versions[0].Layers = map[string][]ImageLayer{
		"linux/amd64": {testLayer('1', 100), testLayer('2', 250)},
		"linux/arm64": {testLayer('3', 400), testLayer('2', 250)},
	}
	return x
}

func TestLayersRoundTrip(t *testing.T) {
	sk, pk := keypair(t)
	body, sig, err := SignIndex(sk, layeredIndex())
	if err != nil {
		t.Fatal(err)
	}
	x, err := VerifyIndex([]*sign.PublicKey{pk}, body, sig, "", t0.Add(time.Hour), 5)
	if err != nil {
		t.Fatal(err)
	}
	got := x.Clients[0].Versions[0].Layers
	want := layeredIndex().Clients[0].Versions[0].Layers
	if len(got) != 2 || len(got["linux/amd64"]) != 2 || got["linux/amd64"][0] != want["linux/amd64"][0] ||
		got["linux/arm64"][0] != want["linux/arm64"][0] || got["linux/arm64"][1] != want["linux/arm64"][1] {
		t.Fatalf("layers lost: %+v", got)
	}
	if !strings.Contains(string(body), `"layers"`) {
		t.Fatal("layers not encoded")
	}
}

func TestIndexWithoutLayersStaysValid(t *testing.T) {
	body, err := index().Encode()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "layers") {
		t.Fatal("absent layers must be omitted")
	}
	x, err := DecodeIndex(body)
	if err != nil {
		t.Fatal(err)
	}
	if x.Clients[0].Versions[0].Layers != nil {
		t.Fatal("layers appeared")
	}
}

func TestPlatformSize(t *testing.T) {
	v := layeredIndex().Clients[0].Versions[0]
	if n, ok := v.PlatformSize("linux/amd64"); !ok || n != 350 {
		t.Fatalf("amd64: %d %v", n, ok)
	}
	if n, ok := v.PlatformSize("linux/arm64"); !ok || n != 650 {
		t.Fatalf("arm64: %d %v", n, ok)
	}
	if _, ok := v.PlatformSize("linux/arm"); ok {
		t.Fatal("absent platform reported present")
	}
	if _, ok := index().Clients[0].Versions[0].PlatformSize("linux/amd64"); ok {
		t.Fatal("no layers reported present")
	}
}
