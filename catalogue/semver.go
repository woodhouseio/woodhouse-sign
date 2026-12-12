package catalogue

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Version is a semantic version X.Y.Z with an optional -rc.N suffix. No other
// pre-release forms and no build metadata are accepted.
type Version struct {
	Major, Minor, Patch uint64
	RC                  int // -1 for a release
}

var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc\.(0|[1-9][0-9]*))?$`)

// ParseVersion parses "1.2.3" or "1.2.3-rc.4".
func ParseVersion(s string) (Version, error) {
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("version %q is not X.Y.Z or X.Y.Z-rc.N", s)
	}
	v := Version{RC: -1}
	var err error
	for i, dst := range []*uint64{&v.Major, &v.Minor, &v.Patch} {
		if *dst, err = strconv.ParseUint(m[i+1], 10, 64); err != nil {
			return Version{}, fmt.Errorf("version %q: %w", s, err)
		}
	}
	if m[4] != "" {
		n, err := strconv.ParseUint(m[4], 10, 31)
		if err != nil {
			return Version{}, fmt.Errorf("version %q: %w", s, err)
		}
		v.RC = int(n)
	}
	return v, nil
}

func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.RC >= 0 {
		s += fmt.Sprintf("-rc.%d", v.RC)
	}
	return s
}

// Prerelease reports whether v is a release candidate.
func (v Version) Prerelease() bool { return v.RC >= 0 }

// Compare returns -1, 0 or 1. A release candidate sorts before its release.
func (v Version) Compare(o Version) int {
	for _, p := range [][2]uint64{{v.Major, o.Major}, {v.Minor, o.Minor}, {v.Patch, o.Patch}} {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}
			return 1
		}
	}
	a, b := v.RC, o.RC
	if a < 0 {
		a = int(^uint(0) >> 1)
	}
	if b < 0 {
		b = int(^uint(0) >> 1)
	}
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// CompareVersions compares two version strings.
func CompareVersions(a, b string) (int, error) {
	va, err := ParseVersion(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseVersion(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}

// LatestVersion returns the highest entry, or nil if there are none. With
// stableOnly, release candidates are skipped. Entries with unparseable
// versions are ignored (Validate rejects them separately).
func LatestVersion(vs []ClientVersion, stableOnly bool) *ClientVersion {
	var best *ClientVersion
	var bestV Version
	for i := range vs {
		v, err := ParseVersion(vs[i].Version)
		if err != nil || (stableOnly && v.Prerelease()) {
			continue
		}
		if best == nil || v.Compare(bestV) > 0 {
			best, bestV = &vs[i], v
		}
	}
	return best
}

// Constraint is a core_api range: space-separated comparators such as
// ">=2.0 <3". Operands are one to three dot-separated numbers; missing parts
// are zero.
type Constraint []comparator

type comparator struct {
	op string
	v  [3]uint64
}

// ParseConstraint parses a core_api string.
func ParseConstraint(s string) (Constraint, error) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return nil, fmt.Errorf("core_api constraint is empty")
	}
	var c Constraint
	for _, f := range fields {
		op := ""
		for _, o := range []string{">=", "<=", ">", "<", "="} {
			if strings.HasPrefix(f, o) {
				op = o
				break
			}
		}
		if op == "" {
			return nil, fmt.Errorf("core_api %q: comparator %q needs one of >= <= > < =", s, f)
		}
		parts := strings.Split(strings.TrimPrefix(f, op), ".")
		if len(parts) > 3 {
			return nil, fmt.Errorf("core_api %q: bad operand in %q", s, f)
		}
		cmp := comparator{op: op}
		for i, p := range parts {
			n, err := strconv.ParseUint(p, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("core_api %q: bad operand in %q", s, f)
			}
			cmp.v[i] = n
		}
		c = append(c, cmp)
	}
	return c, nil
}

// Satisfied reports whether the core API version (e.g. "2.1") meets every
// comparator.
func (c Constraint) Satisfied(version string) (bool, error) {
	parts := strings.Split(version, ".")
	if len(parts) > 3 {
		return false, fmt.Errorf("bad version %q", version)
	}
	var v [3]uint64
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return false, fmt.Errorf("bad version %q", version)
		}
		v[i] = n
	}
	for _, cmp := range c {
		d := 0
		for i := 0; i < 3 && d == 0; i++ {
			switch {
			case v[i] < cmp.v[i]:
				d = -1
			case v[i] > cmp.v[i]:
				d = 1
			}
		}
		ok := false
		switch cmp.op {
		case ">=":
			ok = d >= 0
		case "<=":
			ok = d <= 0
		case ">":
			ok = d > 0
		case "<":
			ok = d < 0
		case "=":
			ok = d == 0
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}
