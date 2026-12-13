package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/woodhouseio/woodhouse-sign/catalogue"
)

func testManifest(network string) catalogue.ClientManifest {
	return catalogue.ClientManifest{
		ID: "woodhouse-sonos", Name: "Sonos", Kind: "bridge", Description: "d",
		CoreAPI:     ">=2.0 <3",
		Permissions: catalogue.Permissions{Network: network},
		Config:      json.RawMessage(`{"type":"object"}`),
	}
}

func labelOf(t *testing.T, m catalogue.ClientManifest) string {
	t.Helper()
	b, err := m.Label()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func platformImage(t *testing.T, arch, label string) v1.Image {
	t.Helper()
	base, err := random.Image(256, 3)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := base.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = "linux", arch
	cf.Config.Labels = map[string]string{catalogue.LabelClient: label}
	img, err := mutate.ConfigFile(base, cf)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// push writes a multi-arch index for host/repo:tag; arch -> label (empty
// label omits the label entirely is not needed here).
func push(t *testing.T, host, repo, tag string, labels map[string]string) map[string]v1.Image {
	t.Helper()
	var idx v1.ImageIndex = mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
	imgs := map[string]v1.Image{}
	for _, arch := range []string{"amd64", "arm64", "arm"} {
		l, ok := labels[arch]
		if !ok {
			continue
		}
		imgs[arch] = platformImage(t, arch, l)
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{
			Add:        imgs[arch],
			Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: arch}},
		})
	}
	ref, err := name.ParseReference(host + "/" + repo + ":" + tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, idx); err != nil {
		t.Fatal(err)
	}
	return imgs
}

// wantLayers is the layer list the catalogue should hold for img.
func wantLayers(t *testing.T, img v1.Image) []catalogue.ImageLayer {
	t.Helper()
	ls, err := imageLayers(img)
	if err != nil || len(ls) != 3 {
		t.Fatalf("test image layers: %v %v", ls, err)
	}
	return ls
}

func sameLayers(a, b []catalogue.ImageLayer) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type env struct {
	host, repo, keyPath, pubPath string
	opts                         []remote.Option
}

func setup(t *testing.T) *env {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	var out bytes.Buffer
	if err := cmdKeygen([]string{"-dir", filepath.Join(dir, "keys")}, &out); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	clock = func() time.Time { now = now.Add(time.Minute); return now }
	t.Cleanup(func() { clock = func() time.Time { return time.Now().UTC().Truncate(time.Second) } })
	return &env{
		host: strings.TrimPrefix(srv.URL, "http://"), repo: filepath.Join(dir, "cat"),
		keyPath: filepath.Join(dir, "keys", "catalogue.key"), pubPath: filepath.Join(dir, "keys", "catalogue.pub"),
	}
}

func (e *env) add(t *testing.T, channel, tag string, allow bool, key string) (string, error) {
	var out bytes.Buffer
	err := addImage(&out, e.repo, channel, e.host+"/example/woodhouse-sonos:"+tag, allow, key, "30d", e.opts...)
	return out.String(), err
}

func TestKeygenRefusesOverwrite(t *testing.T) {
	e := setup(t)
	st, err := os.Stat(e.keyPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode: %v %v", st, err)
	}
	if err := cmdKeygen([]string{"-dir", filepath.Dir(e.keyPath)}, &bytes.Buffer{}); err == nil {
		t.Fatal("overwrote key")
	}
}

func TestAddSignVerifyPromote(t *testing.T) {
	e := setup(t)
	lbl := labelOf(t, testManifest("outbound"))
	push(t, e.host, "example/woodhouse-sonos", "1.0.0", map[string]string{"amd64": lbl, "arm64": lbl, "arm": lbl})

	// Unsigned add, then separate sign.
	if _, err := e.add(t, "beta", "1.0.0", false, ""); err != nil {
		t.Fatal(err)
	}
	idxPath := filepath.Join(e.repo, "channels", "beta", "index.json")
	if _, err := os.Stat(idxPath + ".sig"); err == nil {
		t.Fatal("unsigned add left a signature")
	}
	x, err := loadIndex(e.repo, "beta")
	if err != nil {
		t.Fatal(err)
	}
	v := x.Clients[0].Versions[0]
	if x.Serial != 1 || !strings.HasPrefix(v.Image, e.host+"/example/woodhouse-sonos@sha256:") || !x.Expires.After(x.Issued) {
		t.Fatalf("bad entry: %+v", x)
	}
	var out bytes.Buffer
	if err := cmdSign([]string{"-repo", e.repo, "-channel", "beta", "-key", e.keyPath}, &out); err != nil {
		t.Fatal(err)
	}
	if err := cmdVerify([]string{"-pub", e.pubPath, idxPath}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "woodhouse-sonos: 1.0.0") {
		t.Fatalf("summary: %s", out.String())
	}

	// Duplicate version refused.
	if _, err := e.add(t, "beta", "1.0.0", false, e.keyPath); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("duplicate: %v", err)
	}

	// Tag moved: index keeps the old digest, re-adding is still a duplicate.
	// Add 1.1.0 with growth: refused, then allowed with -key signing in one go.
	grown := labelOf(t, testManifest("host"))
	push(t, e.host, "example/woodhouse-sonos", "1.1.0", map[string]string{"amd64": grown, "arm64": grown})
	msg, err := e.add(t, "beta", "1.1.0", false, e.keyPath)
	if err == nil || !strings.Contains(msg, "outbound -> host") {
		t.Fatalf("growth not refused: %v %q", err, msg)
	}
	if x, _ := loadIndex(e.repo, "beta"); len(x.Clients[0].Versions) != 1 {
		t.Fatal("refused add modified the index")
	}
	if _, err := e.add(t, "beta", "1.1.0", true, e.keyPath); err != nil {
		t.Fatal(err)
	}
	if err := cmdVerify([]string{"-pub", e.pubPath, idxPath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}

	// Promote 1.0.0 into empty stable: no prior version, no growth.
	pargs := func(ver string, extra ...string) []string {
		return append([]string{"-repo", e.repo, "-from", "beta", "-to", "stable", "-client", "woodhouse-sonos", "-version", ver, "-key", e.keyPath}, extra...)
	}
	if err := cmdPromote(pargs("1.0.0"), &out); err != nil {
		t.Fatal(err)
	}
	// Promoting 1.1.0 grows permissions vs stable's 1.0.0.
	if err := cmdPromote(pargs("1.1.0"), &out); err == nil || !strings.Contains(err.Error(), "growth") {
		t.Fatalf("promote growth: %v", err)
	}
	if err := cmdPromote(pargs("1.1.0", "-allow-permission-growth"), &out); err != nil {
		t.Fatal(err)
	}
	if err := cmdPromote(pargs("9.9.9"), &out); err == nil {
		t.Fatal("promoted a missing version")
	}
	beta, _ := loadIndex(e.repo, "beta")
	stable, _ := loadIndex(e.repo, "stable")
	if beta.Clients[0].Versions[1].Image != stable.Clients[0].Versions[1].Image {
		t.Fatal("promote changed the digest")
	}
	stablePath := filepath.Join(e.repo, "channels", "stable", "index.json")
	if err := cmdVerify([]string{"-pub", e.pubPath, stablePath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}

	// Revoke, then resign all.
	bad := stable.Clients[0].Versions[1].Image
	if err := cmdRevoke([]string{"-repo", e.repo, "-channel", "stable", "-image", bad, "-reason", "test", "-key", e.keyPath}, &out); err != nil {
		t.Fatal(err)
	}
	if err := cmdRevoke([]string{"-repo", e.repo, "-channel", "stable", "-image", bad, "-reason", "again", "-key", e.keyPath}, &out); err == nil {
		t.Fatal("double revoke")
	}
	before, _ := loadIndex(e.repo, "stable")
	if err := cmdResign([]string{"-repo", e.repo, "-key", e.keyPath}, &out); err != nil {
		t.Fatal(err)
	}
	after, _ := loadIndex(e.repo, "stable")
	if after.Serial != before.Serial+1 || !after.Expires.After(before.Expires) || !after.IsRevoked(bad) {
		t.Fatalf("resign: %+v -> %+v", before, after)
	}
	for _, c := range []string{"beta", "stable"} {
		if err := cmdVerify([]string{"-pub", e.pubPath, filepath.Join(e.repo, "channels", c, "index.json")}, &bytes.Buffer{}); err != nil {
			t.Fatalf("%s: %v", c, err)
		}
	}
	// A revoked digest cannot be added again.
	if err := appendVersion(stable, stable.Clients[0].Versions[1], true, &bytes.Buffer{}); err == nil {
		t.Fatal("re-added revoked")
	}
	if err := cmdShow([]string{"-repo", e.repo, "-channel", "stable"}, &out); err != nil {
		t.Fatal(err)
	}
}

func TestAddRefusesUnsupportedSchema(t *testing.T) {
	e := setup(t)
	m := testManifest("none")
	m.Config = json.RawMessage(`{"type":"object","properties":{"foo":{"type":"string","oneOf":[]}}}`)
	lbl := labelOf(t, m)
	push(t, e.host, "example/woodhouse-sonos", "1.0.0", map[string]string{"amd64": lbl, "arm64": lbl, "arm": lbl})
	_, err := e.add(t, "beta", "1.0.0", false, e.keyPath)
	want := "config_schema: /properties/foo/oneOf: not supported by the settings form"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.repo, "channels")); err == nil {
		t.Fatal("refused add wrote files")
	}
}

func TestVerifyWarnsOnUnsupportedSchema(t *testing.T) {
	e := setup(t)
	good := testManifest("none")
	lbl := labelOf(t, good)
	push(t, e.host, "example/woodhouse-sonos", "1.0.0", map[string]string{"amd64": lbl, "arm64": lbl, "arm": lbl})
	if _, err := e.add(t, "beta", "1.0.0", false, e.keyPath); err != nil {
		t.Fatal(err)
	}
	idxPath := filepath.Join(e.repo, "channels", "beta", "index.json")
	var out bytes.Buffer
	if err := cmdVerify([]string{"-pub", e.pubPath, idxPath}, &out); err != nil || strings.Contains(out.String(), "warning") {
		t.Fatalf("clean verify: %v %s", err, out.String())
	}
	// Re-sign an index whose manifest carries an unsupported schema: it must
	// still verify, with a warning.
	x, err := loadIndex(e.repo, "beta")
	if err != nil {
		t.Fatal(err)
	}
	x.Clients[0].Versions[0].Manifest.Config = json.RawMessage(`{"type":"object","properties":{"foo":{"type":"string","oneOf":[]}}}`)
	sk, err := loadKey(e.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveIndex(e.repo, x, sk); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := cmdVerify([]string{"-pub", e.pubPath, idxPath}, &out); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if !strings.Contains(out.String(), "warning: woodhouse-sonos 1.0.0: config_schema: /properties/foo/oneOf") {
		t.Fatalf("no warning: %s", out.String())
	}
}

func TestMissingArchRefused(t *testing.T) {
	e := setup(t)
	lbl := labelOf(t, testManifest("none"))
	push(t, e.host, "example/woodhouse-sonos", "1.0.0", map[string]string{"amd64": lbl, "arm": lbl})
	if _, err := e.add(t, "beta", "1.0.0", false, ""); err == nil || !strings.Contains(err.Error(), "linux/arm64") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.repo, "channels")); err == nil {
		t.Fatal("refused add wrote files")
	}
}

func TestLabelMismatchRefused(t *testing.T) {
	e := setup(t)
	a, b := labelOf(t, testManifest("none")), labelOf(t, testManifest("host"))
	push(t, e.host, "example/woodhouse-sonos", "1.0.0", map[string]string{"amd64": a, "arm64": b})
	if _, err := e.add(t, "beta", "1.0.0", false, ""); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("got %v", err)
	}
}

func TestBadLabelAndTag(t *testing.T) {
	e := setup(t)
	push(t, e.host, "example/woodhouse-sonos", "1.0.0", map[string]string{"amd64": `{"id":"x"}`, "arm64": `{"id":"x"}`})
	if _, err := e.add(t, "beta", "1.0.0", false, ""); err == nil {
		t.Fatal("invalid manifest accepted")
	}
	lbl := labelOf(t, testManifest("none"))
	push(t, e.host, "example/woodhouse-sonos", "latest", map[string]string{"amd64": lbl, "arm64": lbl})
	if _, err := e.add(t, "beta", "latest", false, ""); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("non-semver tag: %v", err)
	}
	if _, err := e.add(t, "../evil", "1.0.0", false, ""); err == nil {
		t.Fatal("bad channel accepted")
	}
}

func TestVerifyDetectsTamper(t *testing.T) {
	e := setup(t)
	lbl := labelOf(t, testManifest("none"))
	push(t, e.host, "example/woodhouse-sonos", "1.0.0", map[string]string{"amd64": lbl, "arm64": lbl})
	if _, err := e.add(t, "beta", "1.0.0", false, e.keyPath); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(e.repo, "channels", "beta", "index.json")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), `"serial": 1`, `"serial": 2`, 1)), 0o644)
	if err := cmdVerify([]string{"-pub", e.pubPath, p}, &bytes.Buffer{}); err == nil {
		t.Fatal("tampered index verified")
	}
	// A second, unrelated key in the list does not stop the right one working.
	other := filepath.Join(t.TempDir(), "k")
	if err := cmdKeygen([]string{"-dir", other}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, b, 0o644)
	list := filepath.Join(other, "catalogue.pub") + "," + e.pubPath
	if err := cmdVerify([]string{"-pub", list, p}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := cmdVerify([]string{"-pub", filepath.Join(other, "catalogue.pub"), p}, &bytes.Buffer{}); err == nil {
		t.Fatal("wrong key verified")
	}
}

func TestParseExpiry(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "36h": 36 * time.Hour} {
		if got, err := parseExpiry(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "0d", "-1d", "xd", "5"} {
		if _, err := parseExpiry(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAddRecordsLayers(t *testing.T) {
	e := setup(t)
	lbl := labelOf(t, testManifest("none"))
	imgs := push(t, e.host, "example/woodhouse-sonos", "1.0.0", map[string]string{"amd64": lbl, "arm64": lbl, "arm": lbl})
	if _, err := e.add(t, "beta", "1.0.0", false, e.keyPath); err != nil {
		t.Fatal(err)
	}
	x, err := loadIndex(e.repo, "beta")
	if err != nil {
		t.Fatal(err)
	}
	v := x.Clients[0].Versions[0]
	if len(v.Layers) != 2 {
		t.Fatalf("want 2 platforms, got %v", v.Layers)
	}
	for plat, arch := range map[string]string{"linux/amd64": "amd64", "linux/arm64": "arm64"} {
		if !sameLayers(v.Layers[plat], wantLayers(t, imgs[arch])) {
			t.Errorf("%s: %+v", plat, v.Layers[plat])
		}
		if n, ok := v.PlatformSize(plat); !ok || n <= 0 {
			t.Errorf("%s size %d %v", plat, n, ok)
		}
	}
	if err := cmdVerify([]string{"-pub", e.pubPath, filepath.Join(e.repo, "channels", "beta", "index.json")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

func TestLayersBackfill(t *testing.T) {
	e := setup(t)
	lbl := labelOf(t, testManifest("none"))
	imgs := push(t, e.host, "example/woodhouse-sonos", "1.0.0", map[string]string{"amd64": lbl, "arm64": lbl})
	if _, err := e.add(t, "beta", "1.0.0", false, e.keyPath); err != nil {
		t.Fatal(err)
	}
	// Simulate a version added before layers were recorded.
	x, _ := loadIndex(e.repo, "beta")
	x.Clients[0].Versions[0].Layers = nil
	touch(x, time.Hour)
	if err := saveIndex(e.repo, x, nil); err != nil {
		t.Fatal(err)
	}
	serial := x.Serial

	var out bytes.Buffer
	if err := backfillLayers(&out, e.repo, "beta", e.keyPath, "30d", e.opts...); err != nil {
		t.Fatal(err)
	}
	x, _ = loadIndex(e.repo, "beta")
	v := x.Clients[0].Versions[0]
	if x.Serial != serial+1 || len(v.Layers) != 2 ||
		!sameLayers(v.Layers["linux/amd64"], wantLayers(t, imgs["amd64"])) ||
		!sameLayers(v.Layers["linux/arm64"], wantLayers(t, imgs["arm64"])) {
		t.Fatalf("backfill: serial %d (was %d) layers %+v", x.Serial, serial, v.Layers)
	}
	idxPath := filepath.Join(e.repo, "channels", "beta", "index.json")
	if err := cmdVerify([]string{"-pub", e.pubPath, idxPath}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}

	// Second run: nothing to do, serial and files unchanged.
	before, _ := os.ReadFile(idxPath)
	out.Reset()
	if err := backfillLayers(&out, e.repo, "beta", e.keyPath, "30d", e.opts...); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(idxPath)
	if !bytes.Equal(before, after) || !strings.Contains(out.String(), "nothing changed") {
		t.Fatalf("second run changed the index: %q", out.String())
	}
	x, _ = loadIndex(e.repo, "beta")
	if x.Serial != serial+1 {
		t.Fatalf("serial bumped: %d", x.Serial)
	}
}
