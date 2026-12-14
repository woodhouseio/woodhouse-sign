// Package catalogue defines the Woodhouse client catalogue: per-client
// manifests, the signed index that lists them, and the checks core and the
// build host share.
package catalogue

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// LabelClient is the OCI image label holding the compact-JSON ClientManifest,
// which ties the manifest to the image digest.
const LabelClient = "io.woodhouse.client"

// OfficialPrefix is reserved for official client ids.
const OfficialPrefix = "woodhouse-"

const (
	KindBridge  = "bridge"
	KindReactor = "reactor"

	NetworkNone     = "none"
	NetworkOutbound = "outbound"
	NetworkHost     = "host"

	DeviceSerial = "serial"
	DeviceUSB    = "usb"

	ProtocolUDP = "udp"
	ProtocolTCP = "tcp"
)

// ClientManifest is woodhouse-client.json, kept in each client repo and baked
// into the image as the io.woodhouse.client label.
type ClientManifest struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Description string          `json:"description"`
	CoreAPI     string          `json:"core_api"`
	Permissions Permissions     `json:"permissions"`
	Config      json.RawMessage `json:"config_schema"`
	Companions  []Companion     `json:"companions"`
	Discover    Discover        `json:"discover"`
}

// Permissions is what a client's sandbox may do beyond the defaults.
type Permissions struct {
	Network string   `json:"network"`
	Devices []Device `json:"devices"`
	// Ports are inbound ports opened on the local network. Only with
	// network host. Granting the network permission grants them.
	Ports []Port `json:"ports,omitempty"`
}

// Port is an inbound port a client needs open on the local network.
type Port struct {
	Protocol    string `json:"protocol"` // "udp" or "tcp"
	Port        int    `json:"port"`     // 1-65535
	Description string `json:"description"`
}

// Key identifies the port across clients, e.g. "udp/9761".
func (p Port) Key() string { return fmt.Sprintf("%s/%d", p.Protocol, p.Port) }

// Device is a host device a client needs passed through.
type Device struct {
	Kind        string `json:"kind"`
	Description string `json:"description"`
}

// Companion is a helper container (e.g. zigbee2mqtt) installed with a client.
type Companion struct {
	ID          string          `json:"id"`
	Image       string          `json:"image"`
	Permissions Permissions     `json:"permissions"`
	Config      json.RawMessage `json:"config_schema"`
}

// Discover holds hints for finding hardware this client can drive.
type Discover struct {
	USB  []string `json:"usb"`  // "vid:pid", lowercase hex
	MDNS []string `json:"mdns"` // service types
	SSDP []string `json:"ssdp"` // search targets
}

var (
	idRE     = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	usbRE    = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{4}$`)
	digestRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[0-9]+)?(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)+@sha256:[0-9a-f]{64}$`)
)

// ValidID reports whether id is a well-formed client id.
func ValidID(id string) bool { return len(id) <= 64 && idRE.MatchString(id) }

// IsOfficialID reports whether id is in the reserved official namespace.
func IsOfficialID(id string) bool { return strings.HasPrefix(id, OfficialPrefix) }

// ValidDigestRef reports whether ref is "host/path@sha256:<64 hex>".
func ValidDigestRef(ref string) bool { return digestRE.MatchString(ref) }

func validSchema(raw json.RawMessage) error {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '{' || !json.Valid(t) {
		return errors.New("config_schema must be a JSON object")
	}
	return nil
}

func (p *Permissions) validate(what string) error {
	switch p.Network {
	case NetworkNone, NetworkOutbound, NetworkHost:
	default:
		return fmt.Errorf("%s: network %q must be none, outbound or host", what, p.Network)
	}
	for _, d := range p.Devices {
		if d.Kind != DeviceSerial && d.Kind != DeviceUSB {
			return fmt.Errorf("%s: device kind %q must be serial or usb", what, d.Kind)
		}
		if d.Description == "" {
			return fmt.Errorf("%s: %s device needs a description", what, d.Kind)
		}
	}
	if len(p.Ports) > 0 && p.Network != NetworkHost {
		return fmt.Errorf("%s: ports need network host, not %q", what, p.Network)
	}
	seen := map[string]bool{}
	for _, port := range p.Ports {
		if port.Protocol != ProtocolUDP && port.Protocol != ProtocolTCP {
			return fmt.Errorf("%s: port protocol %q must be udp or tcp", what, port.Protocol)
		}
		if port.Port < 1 || port.Port > 65535 {
			return fmt.Errorf("%s: port %d must be 1-65535", what, port.Port)
		}
		if strings.TrimSpace(port.Description) == "" {
			return fmt.Errorf("%s: %s port needs a description", what, port.Key())
		}
		if seen[port.Key()] {
			return fmt.Errorf("%s: port %s declared twice", what, port.Key())
		}
		seen[port.Key()] = true
	}
	return nil
}

// Validate checks the fields core relies on.
func (m *ClientManifest) Validate() error {
	if !ValidID(m.ID) {
		return fmt.Errorf("client manifest: id %q must be lowercase a-z, 0-9 and single hyphens", m.ID)
	}
	if m.Name == "" {
		return fmt.Errorf("client %s: name is required", m.ID)
	}
	if m.Kind != KindBridge && m.Kind != KindReactor {
		return fmt.Errorf("client %s: kind %q must be bridge or reactor", m.ID, m.Kind)
	}
	if _, err := ParseConstraint(m.CoreAPI); err != nil {
		return fmt.Errorf("client %s: %w", m.ID, err)
	}
	if err := m.Permissions.validate("client " + m.ID); err != nil {
		return err
	}
	if err := validSchema(m.Config); err != nil {
		return fmt.Errorf("client %s: %w", m.ID, err)
	}
	seen := map[string]bool{}
	for _, c := range m.Companions {
		what := fmt.Sprintf("client %s companion %q", m.ID, c.ID)
		if !ValidID(c.ID) {
			return fmt.Errorf("%s: bad id", what)
		}
		if seen[c.ID] {
			return fmt.Errorf("%s: duplicate", what)
		}
		seen[c.ID] = true
		if !ValidDigestRef(c.Image) {
			return fmt.Errorf("%s: image %q must be a digest-pinned reference", what, c.Image)
		}
		if err := c.Permissions.validate(what); err != nil {
			return err
		}
		if len(c.Permissions.Ports) > 0 {
			return fmt.Errorf("%s: ports are not supported on companions", what)
		}
		if err := validSchema(c.Config); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
	}
	for _, u := range m.Discover.USB {
		if !usbRE.MatchString(u) {
			return fmt.Errorf("client %s: discover.usb %q must be lowercase vid:pid hex", m.ID, u)
		}
	}
	for _, l := range [][]string{m.Discover.MDNS, m.Discover.SSDP} {
		for _, s := range l {
			if strings.TrimSpace(s) == "" {
				return fmt.Errorf("client %s: empty discovery entry", m.ID)
			}
		}
	}
	return nil
}

// ParseClientManifest decodes and validates a manifest (file or label
// contents). Unknown fields are rejected so typos do not pass silently.
func ParseClientManifest(b []byte) (*ClientManifest, error) {
	var m ClientManifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("client manifest: %w", err)
	}
	if dec.More() {
		return nil, errors.New("client manifest: trailing data")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Label returns the compact JSON for the io.woodhouse.client label.
func (m *ClientManifest) Label() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

var networkRank = map[string]int{NetworkNone: 0, NetworkOutbound: 1, NetworkHost: 2}

func rank(n string) int {
	if r, ok := networkRank[n]; ok {
		return r
	}
	return 3 // unknown counts as the widest
}

func growth(what string, old, new Permissions) []string {
	var out []string
	if rank(new.Network) > rank(old.Network) {
		out = append(out, fmt.Sprintf("%snetwork %s -> %s", what, old.Network, new.Network))
	}
	have := map[string]bool{}
	for _, d := range old.Devices {
		have[d.Kind] = true
	}
	haveP := map[string]bool{}
	for _, p := range old.Ports {
		haveP[p.Key()] = true
	}
	for _, p := range new.Ports {
		if !haveP[p.Key()] {
			haveP[p.Key()] = true
			out = append(out, fmt.Sprintf("%snew port %s (%s)", what, p.Key(), p.Description))
		}
	}
	added := map[string]bool{}
	for _, d := range new.Devices {
		if !have[d.Kind] && !added[d.Kind] {
			added[d.Kind] = true
			out = append(out, fmt.Sprintf("%snew device kind %s (%s)", what, d.Kind, d.Description))
		}
	}
	return out
}

// PermissionGrowth lists, in human-readable form, every way next asks for
// more than old: a wider network, a device kind or port old lacked, a new companion
// or wider permissions on an existing one. Empty means no growth.
func PermissionGrowth(old, next ClientManifest) []string {
	out := growth("", old.Permissions, next.Permissions)
	oldC := map[string]Companion{}
	for _, c := range old.Companions {
		oldC[c.ID] = c
	}
	for _, c := range next.Companions {
		o, ok := oldC[c.ID]
		if !ok {
			out = append(out, fmt.Sprintf("new companion %s (%s)", c.ID, c.Image))
			continue
		}
		out = append(out, growth("companion "+c.ID+": ", o.Permissions, c.Permissions)...)
	}
	return out
}
