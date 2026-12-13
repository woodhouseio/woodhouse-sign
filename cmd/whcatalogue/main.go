// whcatalogue maintains and checks the signed client catalogue. It runs on
// the build host, where the private key lives. It never commits or pushes:
// a script publishes the repo directory afterwards.
//
// See usage() for subcommands; README.md describes the release flow.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/woodhouseio/woodhouse-sign/catalogue"
	"github.com/woodhouseio/woodhouse-sign/sign"
)

const usageText = `usage: whcatalogue COMMAND [flags]

  keygen  -dir DIR
      write DIR/catalogue.key (private, 0600) and DIR/catalogue.pub
  add     -repo DIR -channel C -image REF:VERSION [-allow-permission-growth] [-key KEY] [-expires 30d]
      resolve the tag to its multi-arch digest, read the client manifest
      label, add the version to channels/C/index.json; with -key also sign
  sign    -repo DIR -channel C -key KEY [-expires 30d]
      bump serial, set issued and expires, write index.json and index.json.sig
  promote -repo DIR -from C1 -to C2 -client ID -version V -key KEY [-allow-permission-growth] [-expires 30d]
      copy one entry (same digest and manifest) between channels and sign
  resign  -repo DIR -key KEY [-channel all] [-expires 30d]
      re-sign channels with a fresh expiry (scheduled job)
  revoke  -repo DIR -channel C -image REF@sha256:... -reason TEXT -key KEY [-expires 30d]
      add a digest to the revocation list and sign
  layers  -repo DIR -channel C -key KEY [-expires 30d]
      backfill per-platform image layers (digest, size) for versions that
      lack them, from the registry, then sign; no change means no new serial
  verify  -pub PUB[,PUB2] [-min-serial N] FILE.json
      check FILE.json against FILE.json.sig and print a summary
  show    -repo DIR -channel C
      print an unverified summary of a channel
`

func usage() {
	fmt.Fprint(os.Stderr, usageText)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmds := map[string]func([]string, io.Writer) error{
		"keygen": cmdKeygen, "add": cmdAdd, "sign": cmdSign, "promote": cmdPromote,
		"resign": cmdResign, "layers": cmdLayers, "revoke": cmdRevoke, "verify": cmdVerify, "show": cmdShow,
	}
	fn, ok := cmds[os.Args[1]]
	if !ok {
		usage()
	}
	if err := fn(os.Args[2:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "whcatalogue:", err)
		os.Exit(1)
	}
}

func newFlags(name string) *flag.FlagSet {
	return flag.NewFlagSet(name, flag.ExitOnError)
}

func cmdKeygen(args []string, out io.Writer) error {
	fs := newFlags("keygen")
	dir := fs.String("dir", "", "output directory")
	fs.Parse(args) //nolint:errcheck
	if *dir == "" {
		return errors.New("keygen: -dir is required")
	}
	keyPath := filepath.Join(*dir, "catalogue.key")
	pubPath := filepath.Join(*dir, "catalogue.pub")
	for _, p := range []string{keyPath, pubPath} {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%s exists; not overwriting a signing key", p)
		}
	}
	pub, priv, err := sign.GenerateKey()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	// O_EXCL closes the race between the check above and the write.
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(priv); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	f, err = os.OpenFile(pubPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(pub); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	pk, err := sign.ParsePublicKey(pub)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, pubPath)
	fmt.Fprintln(out, "fingerprint", sign.Fingerprint(pk))
	return nil
}

// registryOpts is what production uses: anonymous for public images, docker
// login credentials for private ones.
func registryOpts() []remote.Option {
	return []remote.Option{remote.WithAuthFromKeychain(authn.DefaultKeychain)}
}

func cmdAdd(args []string, out io.Writer) error {
	fs := newFlags("add")
	repo := fs.String("repo", "", "catalogue repo directory")
	channel := fs.String("channel", "", "channel")
	image := fs.String("image", "", "image tag, e.g. ghcr.io/org/woodhouse-sonos:1.2.0")
	allow := fs.Bool("allow-permission-growth", false, "approve permission increases")
	keyPath := fs.String("key", "", "private key; sign in one go")
	expires := fs.String("expires", "30d", "validity from now")
	fs.Parse(args) //nolint:errcheck
	if *repo == "" || *channel == "" || *image == "" {
		return errors.New("add: -repo, -channel and -image are required")
	}
	return addImage(out, *repo, *channel, *image, *allow, *keyPath, *expires, registryOpts()...)
}

func addImage(out io.Writer, repo, channel, image string, allowGrowth bool, keyPath, expires string, opts ...remote.Option) error {
	exp, err := parseExpiry(expires)
	if err != nil {
		return err
	}
	var sk *sign.PrivateKey
	if keyPath != "" {
		if sk, err = loadKey(keyPath); err != nil {
			return err
		}
	}
	r, err := resolveImage(image, opts...)
	if err != nil {
		return err
	}
	x, err := loadIndex(repo, channel)
	if err != nil {
		return err
	}
	v := catalogue.ClientVersion{Version: r.Version, Image: r.Image, Published: clock(), Manifest: *r.Manifest, Layers: r.Layers}
	if err := appendVersion(x, v, allowGrowth, out); err != nil {
		return err
	}
	touch(x, exp)
	if err := saveIndex(repo, x, sk); err != nil {
		return err
	}
	fmt.Fprintf(out, "added %s %s %s to %s (serial %d)", r.Manifest.ID, r.Version, r.Image, channel, x.Serial)
	if sk == nil {
		fmt.Fprint(out, ", unsigned")
	}
	fmt.Fprintln(out)
	return nil
}

func cmdSign(args []string, out io.Writer) error {
	fs := newFlags("sign")
	repo := fs.String("repo", "", "catalogue repo directory")
	channel := fs.String("channel", "", "channel")
	keyPath := fs.String("key", "", "private key")
	expires := fs.String("expires", "30d", "validity from now")
	fs.Parse(args) //nolint:errcheck
	if *channel == "" {
		return errors.New("sign: -channel is required")
	}
	return signChannels(out, *repo, []string{*channel}, *keyPath, *expires)
}

func signChannels(out io.Writer, repo string, channels []string, keyPath, expires string) error {
	exp, err := parseExpiry(expires)
	if err != nil {
		return err
	}
	sk, err := loadKey(keyPath)
	if err != nil {
		return err
	}
	for _, c := range channels {
		x, err := loadIndex(repo, c)
		if err != nil {
			return err
		}
		touch(x, exp)
		if err := saveIndex(repo, x, sk); err != nil {
			return fmt.Errorf("%s: %w", c, err)
		}
		fmt.Fprintf(out, "signed %s serial %d, expires %s\n", c, x.Serial, x.Expires.Format("2006-01-02"))
	}
	return nil
}

func cmdLayers(args []string, out io.Writer) error {
	fs := newFlags("layers")
	repo := fs.String("repo", "", "catalogue repo directory")
	channel := fs.String("channel", "", "channel")
	keyPath := fs.String("key", "", "private key")
	expires := fs.String("expires", "30d", "validity from now")
	fs.Parse(args) //nolint:errcheck
	if *repo == "" || *channel == "" {
		return errors.New("layers: -repo and -channel are required")
	}
	return backfillLayers(out, *repo, *channel, *keyPath, *expires, registryOpts()...)
}

// backfillLayers fills Layers on every version lacking it by reading the
// pinned image index, then signs. Versions that have Layers are untouched.
// With nothing to fill, nothing is written and the serial stays.
func backfillLayers(out io.Writer, repo, channel, keyPath, expires string, opts ...remote.Option) error {
	exp, err := parseExpiry(expires)
	if err != nil {
		return err
	}
	sk, err := loadKey(keyPath)
	if err != nil {
		return err
	}
	x, err := loadIndex(repo, channel)
	if err != nil {
		return err
	}
	n := 0
	for ci := range x.Clients {
		c := &x.Clients[ci]
		for vi := range c.Versions {
			v := &c.Versions[vi]
			if len(v.Layers) > 0 {
				continue
			}
			l, err := fetchLayers(v.Image, opts...)
			if err != nil {
				return fmt.Errorf("layers: %s %s: %w", c.ID, v.Version, err)
			}
			v.Layers = l
			n++
			fmt.Fprintf(out, "layers %s %s\n", c.ID, v.Version)
		}
	}
	if n == 0 {
		fmt.Fprintf(out, "no versions in %s lack layers; nothing changed (serial %d)\n", channel, x.Serial)
		return nil
	}
	touch(x, exp)
	if err := saveIndex(repo, x, sk); err != nil {
		return err
	}
	fmt.Fprintf(out, "filled layers for %d version(s) in %s (serial %d)\n", n, channel, x.Serial)
	return nil
}

func cmdResign(args []string, out io.Writer) error {
	fs := newFlags("resign")
	repo := fs.String("repo", "", "catalogue repo directory")
	keyPath := fs.String("key", "", "private key")
	channel := fs.String("channel", "all", "channel, or all")
	expires := fs.String("expires", "30d", "validity from now")
	fs.Parse(args) //nolint:errcheck
	if *repo == "" {
		return errors.New("resign: -repo is required")
	}
	chans := []string{*channel}
	if *channel == "all" {
		var err error
		if chans, err = listChannels(*repo); err != nil {
			return err
		}
		if len(chans) == 0 {
			return errors.New("resign: no channels in repo")
		}
	}
	return signChannels(out, *repo, chans, *keyPath, *expires)
}

func cmdPromote(args []string, out io.Writer) error {
	fs := newFlags("promote")
	repo := fs.String("repo", "", "catalogue repo directory")
	from := fs.String("from", "", "source channel")
	to := fs.String("to", "", "target channel")
	client := fs.String("client", "", "client id")
	version := fs.String("version", "", "version")
	keyPath := fs.String("key", "", "private key")
	allow := fs.Bool("allow-permission-growth", false, "approve permission increases")
	expires := fs.String("expires", "30d", "validity from now")
	fs.Parse(args) //nolint:errcheck
	if *from == "" || *to == "" || *client == "" || *version == "" {
		return errors.New("promote: -from, -to, -client and -version are required")
	}
	if *from == *to {
		return errors.New("promote: -from and -to are the same channel")
	}
	exp, err := parseExpiry(*expires)
	if err != nil {
		return err
	}
	sk, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	src, err := loadIndex(*repo, *from)
	if err != nil {
		return err
	}
	var entry *catalogue.ClientVersion
	if c := src.Find(*client); c != nil {
		for i := range c.Versions {
			if c.Versions[i].Version == *version {
				entry = &c.Versions[i]
			}
		}
	}
	if entry == nil {
		return fmt.Errorf("promote: %s %s not in channel %s", *client, *version, *from)
	}
	if src.IsRevoked(entry.Image) {
		return fmt.Errorf("promote: %s is revoked in %s", entry.Image, *from)
	}
	dst, err := loadIndex(*repo, *to)
	if err != nil {
		return err
	}
	if err := appendVersion(dst, *entry, *allow, out); err != nil {
		return err
	}
	touch(dst, exp)
	if err := saveIndex(*repo, dst, sk); err != nil {
		return err
	}
	fmt.Fprintf(out, "promoted %s %s (%s) to %s (serial %d)\n", *client, *version, entry.Image, *to, dst.Serial)
	return nil
}

func cmdRevoke(args []string, out io.Writer) error {
	fs := newFlags("revoke")
	repo := fs.String("repo", "", "catalogue repo directory")
	channel := fs.String("channel", "", "channel")
	image := fs.String("image", "", "image digest reference")
	reason := fs.String("reason", "", "why")
	keyPath := fs.String("key", "", "private key")
	expires := fs.String("expires", "30d", "validity from now")
	fs.Parse(args) //nolint:errcheck
	if *channel == "" || *reason == "" {
		return errors.New("revoke: -channel and -reason are required")
	}
	if !catalogue.ValidDigestRef(*image) {
		return fmt.Errorf("revoke: -image must be host/path@sha256:<64 hex>")
	}
	exp, err := parseExpiry(*expires)
	if err != nil {
		return err
	}
	sk, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	x, err := loadIndex(*repo, *channel)
	if err != nil {
		return err
	}
	if x.IsRevoked(*image) {
		return fmt.Errorf("revoke: %s already revoked in %s", *image, *channel)
	}
	x.Revoked = append(x.Revoked, catalogue.Revocation{Image: *image, Reason: *reason})
	touch(x, exp)
	if err := saveIndex(*repo, x, sk); err != nil {
		return err
	}
	fmt.Fprintf(out, "revoked %s in %s (serial %d)\n", *image, *channel, x.Serial)
	return nil
}

func cmdVerify(args []string, out io.Writer) error {
	fs := newFlags("verify")
	pubs := fs.String("pub", "", "public key file(s), comma separated")
	minSerial := fs.Uint64("min-serial", 0, "reject serials below this")
	fs.Parse(args) //nolint:errcheck
	if *pubs == "" || fs.NArg() != 1 {
		return errors.New("verify: -pub PUB[,PUB2] FILE.json")
	}
	var pks []*sign.PublicKey
	for _, p := range strings.Split(*pubs, ",") {
		pk, err := sign.LoadPublicKey(p)
		if err != nil {
			return err
		}
		pks = append(pks, pk)
	}
	body, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(fs.Arg(0) + ".sig")
	if err != nil {
		return err
	}
	x, err := catalogue.VerifyIndex(pks, body, sig, "", clock(), *minSerial)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "ok")
	summary(out, x)
	for _, c := range x.Clients {
		for _, v := range c.Versions {
			if err := v.Manifest.CheckSettingsForm(); err != nil {
				fmt.Fprintf(out, "warning: %s %s: %v\n", c.ID, v.Version, err)
			}
		}
	}
	return nil
}

func cmdShow(args []string, out io.Writer) error {
	fs := newFlags("show")
	repo := fs.String("repo", "", "catalogue repo directory")
	channel := fs.String("channel", "", "channel")
	fs.Parse(args) //nolint:errcheck
	if *channel == "" {
		return errors.New("show: -channel is required")
	}
	x, err := loadIndex(*repo, *channel)
	if err != nil {
		return err
	}
	summary(out, x)
	return nil
}
