package apt

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// installedPkg is a package from /var/lib/dpkg/status.
type installedPkg struct {
	Name, Arch, Version string
	Held                bool
}

func (p installedPkg) key() string { return p.Name + ":" + p.Arch }

// stanzas calls fn with the fields of interest of each stanza in r.
func stanzas(r io.Reader, want map[string]bool, fn func(map[string]string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	cur := map[string]string{}
	flush := func() {
		if len(cur) > 0 {
			fn(cur)
			cur = map[string]string{}
		}
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // continuation line
		}
		k, v, ok := strings.Cut(line, ":")
		if ok && want[k] {
			cur[k] = strings.TrimSpace(v)
		}
	}
	flush()
	return sc.Err()
}

// parseStatus parses /var/lib/dpkg/status, returning installed packages.
func parseStatus(r io.Reader) (map[string]installedPkg, error) {
	out := map[string]installedPkg{}
	want := map[string]bool{"Package": true, "Status": true, "Architecture": true, "Version": true}
	err := stanzas(r, want, func(f map[string]string) {
		status := strings.Fields(f["Status"])
		if len(status) != 3 || status[2] != "installed" {
			return
		}
		p := installedPkg{Name: f["Package"], Arch: f["Architecture"], Version: f["Version"], Held: status[0] == "hold"}
		if p.Name != "" && p.Version != "" {
			out[p.key()] = p
		}
	})
	return out, err
}

// listFile describes one apt Packages index.
type listFile struct {
	Name     string
	Security bool
	// NotAutomatic archives (backports, experimental) are never upgraded to
	// automatically, unless the installed version came from there.
	NotAutomatic bool
	// Release is the name of the archive's InRelease/Release file prefix.
	Release string
}

// classifyList returns whether name is a Packages index and whether it
// comes from a security pocket. apt names list files after the URL with
// '/' replaced by '_', e.g.
//
//	archive.ubuntu.com_ubuntu_dists_noble-security_main_binary-amd64_Packages
//	deb.debian.org_debian-security_dists_bookworm-security_main_binary-amd64_Packages
func classifyList(name string) (listFile, bool) {
	base := strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".lz4")
	if !strings.HasSuffix(base, "_Packages") {
		return listFile{}, false
	}
	lf := listFile{Name: name}
	if prefix, rest, ok := strings.Cut(base, "_dists_"); ok {
		suite, _, _ := strings.Cut(rest, "_")
		lf.Security = strings.HasSuffix(suite, "-security") || strings.HasSuffix(suite, "/updates")
		lf.Release = prefix + "_dists_" + suite + "_"
	}
	if strings.Contains(base, "debian-security") || strings.HasPrefix(base, "security.ubuntu.com_") {
		lf.Security = true
	}
	return lf, true
}

func openList(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	switch {
	case strings.HasSuffix(path, ".lz4"):
		return struct {
			io.Reader
			io.Closer
		}{newLZ4Reader(f), f}, nil
	case !strings.HasSuffix(path, ".gz"):
		return f, nil
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{gz, f}, nil
}

// pendingResult is the outcome of comparing installed packages with the
// package indexes.
type pendingResult struct {
	Pending  int
	Security []string // names with a newer version in a security pocket
	Held     int      // held packages with a newer version
	Phased   int      // newer version only available as a phased update
}

type candidate struct {
	version  string
	phased   bool
	security bool
}

// computePending finds installed packages with a newer version in any
// index. This approximates apt's candidate selection: it ignores pinning
// and treats the highest available version as the candidate.
func computePending(installed map[string]installedPkg, lists []listFile, open func(listFile) (io.ReadCloser, error)) (pendingResult, []error) {
	best := map[string]candidate{} // key -> highest available
	secNewer := map[string]bool{}  // key -> a security index has a newer version
	want := map[string]bool{"Package": true, "Architecture": true, "Version": true, "Phased-Update-Percentage": true}
	var errs []error

	consider := func(key, v string, phased bool, lf listFile) {
		if lf.Security {
			secNewer[key] = true
		}
		cur, seen := best[key]
		switch c := CompareVersions(v, cur.version); {
		case !seen || c > 0:
			best[key] = candidate{version: v, phased: phased, security: lf.Security}
		case c == 0:
			// The same version in another pocket: unphased or security wins.
			cur.phased = cur.phased && phased
			cur.security = cur.security || lf.Security
			best[key] = cur
		}
	}

	for _, lf := range lists {
		rc, err := open(lf)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		type newer struct {
			key, version string
			phased       bool
		}
		var deferred []newer          // NotAutomatic: newer versions seen
		fromHere := map[string]bool{} // NotAutomatic: installed version is in this archive
		err = stanzas(rc, want, func(f map[string]string) {
			key := f["Package"] + ":" + f["Architecture"]
			inst, ok := installed[key]
			if !ok {
				return
			}
			v := f["Version"]
			c := CompareVersions(v, inst.Version)
			if lf.NotAutomatic && c == 0 {
				fromHere[key] = true
			}
			if c <= 0 {
				return
			}
			p, hasPhase := f["Phased-Update-Percentage"]
			phased := hasPhase && p != "100"
			if lf.NotAutomatic {
				deferred = append(deferred, newer{key, v, phased})
				return
			}
			consider(key, v, phased, lf)
		})
		rc.Close()
		for _, d := range deferred {
			if fromHere[d.key] {
				consider(d.key, d.version, d.phased, lf)
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", lf.Name, err))
		}
	}

	var res pendingResult
	for key, cand := range best {
		inst := installed[key]
		switch {
		case inst.Held:
			res.Held++
		case cand.phased && !secNewer[key]:
			res.Phased++
		default:
			res.Pending++
			if secNewer[key] {
				res.Security = append(res.Security, inst.Name)
			}
		}
	}
	sort.Strings(res.Security)
	return res, errs
}
