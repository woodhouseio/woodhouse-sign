package main

import (
	"fmt"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/woodhouseio/woodhouse-sign/catalogue"
)

// requiredPlatforms must all be present in a client image index.
var requiredPlatforms = []string{"linux/amd64", "linux/arm64"}

type resolved struct {
	Version  string // from the tag
	Image    string // repo@sha256:<index digest>
	Manifest *catalogue.ClientManifest
	Layers   map[string][]catalogue.ImageLayer // per required platform
}

// imageLayers records the compressed layers of img in manifest order.
func imageLayers(img v1.Image) ([]catalogue.ImageLayer, error) {
	m, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	out := make([]catalogue.ImageLayer, 0, len(m.Layers))
	for _, l := range m.Layers {
		out = append(out, catalogue.ImageLayer{Digest: l.Digest.String(), Size: l.Size})
	}
	return out, nil
}

// fetchLayers reads the layers of every required platform image of the
// digest-pinned multi-arch index ref (repo@sha256:...).
func fetchLayers(image string, opts ...remote.Option) (map[string][]catalogue.ImageLayer, error) {
	ref, err := name.NewDigest(image)
	if err != nil {
		return nil, err
	}
	desc, err := remote.Get(ref, opts...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", image, err)
	}
	if !desc.MediaType.IsIndex() {
		return nil, fmt.Errorf("%s is a single-platform image, want a multi-arch index (%v)", image, requiredPlatforms)
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	byPlatform := map[string]v1.Descriptor{}
	for _, d := range im.Manifests {
		if d.Platform != nil && d.Platform.OS != "" && d.Platform.OS != "unknown" {
			byPlatform[d.Platform.OS+"/"+d.Platform.Architecture] = d
		}
	}
	layers := map[string][]catalogue.ImageLayer{}
	for _, p := range requiredPlatforms {
		d, ok := byPlatform[p]
		if !ok {
			return nil, fmt.Errorf("%s has no %s image", image, p)
		}
		img, err := idx.Image(d.Digest)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", image, p, err)
		}
		if layers[p], err = imageLayers(img); err != nil {
			return nil, fmt.Errorf("%s %s: %w", image, p, err)
		}
	}
	return layers, nil
}

// resolveImage turns repo:VERSION into the digest of its multi-arch index,
// checks both architectures exist, and reads the client manifest label from
// every platform image, requiring them to be identical. Moving the tag later
// changes nothing: the caller pins the returned digest.
func resolveImage(image string, opts ...remote.Option) (*resolved, error) {
	ref, err := name.ParseReference(image)
	if err != nil {
		return nil, err
	}
	tag, ok := ref.(name.Tag)
	if !ok {
		return nil, fmt.Errorf("%s: want repo:VERSION, not a digest reference", image)
	}
	version := tag.TagStr()
	if _, err := catalogue.ParseVersion(version); err != nil {
		return nil, fmt.Errorf("tag: %w", err)
	}

	desc, err := remote.Get(tag, opts...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", image, err)
	}
	if !desc.MediaType.IsIndex() {
		return nil, fmt.Errorf("%s is a single-platform image, want a multi-arch index (%v)", image, requiredPlatforms)
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}

	byPlatform := map[string]v1.Descriptor{}
	for _, d := range im.Manifests {
		if d.Platform != nil && d.Platform.OS != "" && d.Platform.OS != "unknown" {
			byPlatform[d.Platform.OS+"/"+d.Platform.Architecture] = d
		}
	}
	var label string
	layers := map[string][]catalogue.ImageLayer{}
	for i, p := range requiredPlatforms {
		d, ok := byPlatform[p]
		if !ok {
			return nil, fmt.Errorf("%s has no %s image", image, p)
		}
		img, err := idx.Image(d.Digest)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", image, p, err)
		}
		cf, err := img.ConfigFile()
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", image, p, err)
		}
		if layers[p], err = imageLayers(img); err != nil {
			return nil, fmt.Errorf("%s %s: %w", image, p, err)
		}
		l, ok := cf.Config.Labels[catalogue.LabelClient]
		if !ok || l == "" {
			return nil, fmt.Errorf("%s %s: missing %s label", image, p, catalogue.LabelClient)
		}
		if i == 0 {
			label = l
		} else if l != label {
			return nil, fmt.Errorf("%s: %s label differs between %s and %s", image, catalogue.LabelClient, requiredPlatforms[0], p)
		}
	}
	m, err := catalogue.ParseClientManifest([]byte(label))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", image, err)
	}
	return &resolved{
		Version:  version,
		Image:    tag.Context().Name() + "@" + desc.Digest.String(),
		Manifest: m,
		Layers:   layers,
	}, nil
}
