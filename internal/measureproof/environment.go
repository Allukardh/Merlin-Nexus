package measureproof

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"net/netip"
	"strings"
	"time"
)

// NativeRead is a successful, bounded read made by a future trusted producer.
// It is not a permission to read arbitrary files or execute arbitrary commands.
type NativeRead struct {
	OK  bool
	Raw string
}

// EnvironmentInput contains baseline state, without temporary experiment rules.
// Raw values remain local and are never returned by CaptureEnvironment.
// Peer keys are public keys only. Never pass wg dump or private key material.
type EnvironmentInput struct {
	At                                                                  time.Time
	BootID                                                              string
	Interface                                                           string
	IfIndex                                                             uint32
	Target                                                              netip.AddrPort
	Addresses, MainTable, PathTable, Rules, Mangle, Filter, RawFirewall NativeRead
	LinkPublicKey, PeerPublicKey                                        string
	PeerEndpoint                                                        netip.AddrPort
	PeerAllowedIPs                                                      []netip.Prefix
}

type environmentKey struct {
	iface  string
	target netip.AddrPort
	mark   uint32
}

// Environment is opaque and intentionally has no serialization API.
type Environment struct {
	key    environmentKey
	digest [32]byte
	at     time.Time
	started time.Time
	table  TableEvidence
	valid  bool
}

const (
	MaxCaptureSpan    = 30 * time.Second
	MaxEnvironmentAge = 30 * time.Second
	MaxBoundTCPAge    = 300 * time.Second
)

func validBootID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	b, e := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if e != nil || len(b) != 16 || s != strings.ToLower(s) {
		return false
	}
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}
func validPublicKey(s string) bool {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != s {
		return false
	}
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}
func validRead(v NativeRead) bool {
	return v.OK && len(v.Raw) <= 2<<20 && strings.TrimSpace(v.Raw) != "" && !strings.ContainsRune(v.Raw, 0)
}
func framed(h hash.Hash, s string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(s)))
	_, _ = h.Write(size[:])
	_, _ = h.Write([]byte(s))
}

// CaptureEnvironment fingerprints the exact observed state, preserving row
// order and bytes. It does not make reads, prove producer authenticity, or
// infer that matching snapshots imply uninterrupted state between them.
func CaptureEnvironment(in EnvironmentInput) (Environment, error) {
	fail := func() (Environment, error) {
		return Environment{}, errors.New("incomplete or invalid measurement environment")
	}
	if in.At.IsZero() || !validBootID(in.BootID) || in.IfIndex == 0 || !knownInterface(in.Interface) || !publicTarget(in.Target.Addr()) || in.Target.Port() != 443 {
		return fail()
	}
	reads := []NativeRead{in.Addresses, in.MainTable, in.PathTable, in.Rules, in.Mangle, in.Filter, in.RawFirewall}
	for _, v := range reads {
		if !validRead(v) {
			return fail()
		}
	}
	mark := uint32(0x40000000)
	if in.Interface == "ppp0" {
		mark = 0
		if in.LinkPublicKey != "" || in.PeerPublicKey != "" || in.PeerEndpoint.IsValid() || len(in.PeerAllowedIPs) != 0 || in.PathTable.Raw != in.MainTable.Raw {
			return fail()
		}
	} else {
		a := in.PeerEndpoint.Addr()
		if !validPublicKey(in.LinkPublicKey) || !validPublicKey(in.PeerPublicKey) || in.LinkPublicKey == in.PeerPublicKey || !in.PeerEndpoint.IsValid() || in.PeerEndpoint.Port() == 0 || !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" || len(in.PeerAllowedIPs) == 0 || len(in.PeerAllowedIPs) > 256 {
			return fail()
		}
		seen := map[netip.Prefix]bool{}
		covered := false
		for _, p := range in.PeerAllowedIPs {
			if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() || seen[p] {
				return fail()
			}
			seen[p] = true
			covered = covered || p.Contains(in.Target.Addr())
		}
		if !covered {
			return fail()
		}
	}
	table := TargetTable(in.PathTable.Raw, true, in.Interface, in.Target.Addr())
	if table.Status != TableCandidate {
		return fail()
	}
	h := sha256.New()
	for _, s := range []string{"nexus-tcp-environment-v1", in.BootID, in.Interface, in.Target.String(), in.LinkPublicKey, in.PeerPublicKey, in.PeerEndpoint.String()} {
		framed(h, s)
	}
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], in.IfIndex)
	_, _ = h.Write(n[:])
	binary.BigEndian.PutUint32(n[:], mark)
	_, _ = h.Write(n[:])
	for _, v := range reads {
		framed(h, v.Raw)
	}
	binary.BigEndian.PutUint32(n[:], uint32(len(in.PeerAllowedIPs)))
	_, _ = h.Write(n[:])
	for _, p := range in.PeerAllowedIPs {
		framed(h, p.String())
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return Environment{key: environmentKey{in.Interface, in.Target, mark}, digest: digest, at: in.At, started: in.At, table: table, valid: true}, nil
}

func sameEnvironment(a, b Environment) bool {
	return a.valid && b.valid && a.key == b.key && a.digest == b.digest
}

// BoundTCP cannot be assembled from an external JSON report. A trusted
// producer must supply actual route/socket/rollback proof to BindTCP.
type BoundTCP struct {
	observation TCPObservation
	environment Environment
	valid       bool
}

// BindTCP checks baseline captures bracketing one measured cell. The caller
// must capture after successful exact rollback and verify the cell's proof.
func BindTCP(o TCPObservation, before, after Environment) (BoundTCP, error) {
	fail := func() (BoundTCP, error) {
		return BoundTCP{}, errors.New("TCP evidence not bound to stable environment")
	}
	if !sameEnvironment(before, after) || !after.at.After(before.at) || after.at.Sub(before.at) > MaxCaptureSpan || !o.ObservedAt.After(before.at) || !o.ObservedAt.Before(after.started) || o.Interface != before.key.iface || o.Target != before.key.target || o.Mark != before.key.mark || o.Table != before.table {
		return fail()
	}
	// Reject externally supplied IDs. Only this constructor assigns the ID.
	if o.EnvironmentID != "" {
		return fail()
	}
	o.EnvironmentID = hex.EncodeToString(before.digest[:])
	if AssessTCP(o, after.at, MaxCaptureSpan, o.EnvironmentID).Status == TCPUnknown {
		return fail()
	}
	return BoundTCP{observation: o, environment: after, valid: true}, nil
}

// AssessBoundTCP never reuses stale observations or mismatched state. A
// fresh baseline capture is required even when a sample is within its TTL.
func AssessBoundTCP(b BoundTCP, current Environment, now time.Time, maxAge time.Duration) TCPAssessment {
	unknown := TCPAssessment{Status: TCPUnknown}
	if !b.valid || !sameEnvironment(b.environment, current) || maxAge <= 0 || maxAge > MaxBoundTCPAge || current.at.Before(b.environment.at) || current.at.After(now) || now.Sub(current.at) > MaxEnvironmentAge {
		return unknown
	}
	return AssessTCP(b.observation, now, maxAge, hex.EncodeToString(current.digest[:]))
}
