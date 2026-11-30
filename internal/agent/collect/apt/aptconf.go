package apt

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Config is a parsed apt configuration. Keys are lower case and fully
// qualified with "::" (apt treats keys case-insensitively).
type Config struct {
	values map[string][]string
}

// NewConfig returns an empty configuration.
func NewConfig() *Config { return &Config{values: map[string][]string{}} }

// Get returns the last value set for key, or def.
func (c *Config) Get(key, def string) string {
	v := c.values[strings.ToLower(key)]
	if len(v) == 0 {
		return def
	}
	return v[len(v)-1]
}

// List returns all values of a list key.
func (c *Config) List(key string) []string {
	return append([]string(nil), c.values[strings.ToLower(key)]...)
}

// Bool interprets key the way apt does for booleans.
func (c *Config) Bool(key string, def bool) bool {
	switch strings.ToLower(c.Get(key, "")) {
	case "1", "true", "yes", "on", "enable", "with":
		return true
	case "0", "false", "no", "off", "disable", "without":
		return false
	}
	return def
}

// Enabled interprets an APT::Periodic interval: anything but empty or "0"
// (days, or "always") means enabled.
func (c *Config) Enabled(key string) bool {
	v := strings.TrimSpace(c.Get(key, "0"))
	return v != "" && v != "0"
}

var configFileName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// ConfigFileOK reports whether apt would read a file in apt.conf.d: only
// names made of letters, digits, '_', '-' and '.', and not backups left by
// dpkg or ucf.
func ConfigFileOK(name string) bool {
	if !configFileName.MatchString(name) {
		return false
	}
	for _, suffix := range []string{".disabled", ".bak", ".save", ".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-tmp", ".ucf-old", ".ucf-dist", ".ucf-new"} {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return true
}

// SortConfigFiles orders apt.conf.d entries the way apt reads them.
func SortConfigFiles(names []string) []string {
	out := names[:0:0]
	for _, n := range names {
		if ConfigFileOK(n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

type tokKind int

const (
	tokWord tokKind = iota
	tokString
	tokOpen
	tokClose
	tokSemi
	tokDirective // #clear, #include
)

type token struct {
	kind tokKind
	text string
}

func tokenize(src string) ([]token, error) {
	var toks []token
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return nil, errors.New("unterminated comment")
			}
			i += end + 4
		case c == '#':
			j := i
			for j < len(src) && src[j] != '\n' {
				j++
			}
			line := strings.TrimSpace(src[i:j])
			if strings.HasPrefix(line, "#clear") || strings.HasPrefix(line, "#include") {
				toks = append(toks, token{tokDirective, strings.TrimSuffix(line, ";")})
			}
			i = j
		case c == '"':
			end := strings.IndexByte(src[i+1:], '"')
			if end < 0 {
				return nil, errors.New("unterminated string")
			}
			toks = append(toks, token{tokString, src[i+1 : i+1+end]})
			i += end + 2
		case c == '{':
			toks = append(toks, token{tokOpen, "{"})
			i++
		case c == '}':
			toks = append(toks, token{tokClose, "}"})
			i++
		case c == ';':
			toks = append(toks, token{tokSemi, ";"})
			i++
		default:
			j := i
			for j < len(src) && !strings.ContainsRune(" \t\r\n{};\"", rune(src[j])) {
				j++
			}
			toks = append(toks, token{tokWord, src[i:j]})
			i = j
		}
	}
	return toks, nil
}

// Parse adds the statements in src to c. Later files override earlier ones,
// list items are appended.
func (c *Config) Parse(src string) error {
	toks, err := tokenize(src)
	if err != nil {
		return err
	}
	var scope []string
	key := func(name string) string {
		parts := append(append([]string{}, scope...), name)
		return strings.ToLower(strings.Join(parts, "::"))
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		next := func(k tokKind) bool { return i+1 < len(toks) && toks[i+1].kind == k }
		switch t.kind {
		case tokDirective:
			fields := strings.Fields(t.text)
			if fields[0] == "#clear" {
				for _, k := range fields[1:] {
					c.clear(strings.ToLower(strings.TrimSuffix(k, ";")))
				}
			}
		case tokWord:
			switch {
			case next(tokString):
				k := key(t.text)
				c.values[k] = append(c.values[k][:0:0], toks[i+1].text)
				i++
				if next(tokOpen) { // name "value" { ... } opens a scope too
					scope = append(scope, t.text)
					i++
				}
			case next(tokOpen):
				scope = append(scope, t.text)
				i++
			case next(tokSemi):
				// A bare word as a list item.
				k := strings.ToLower(strings.Join(scope, "::"))
				c.values[k] = append(c.values[k], t.text)
			default:
				return fmt.Errorf("unexpected token after %q", t.text)
			}
		case tokString:
			// Anonymous list item inside a block.
			k := strings.ToLower(strings.Join(scope, "::"))
			c.values[k] = append(c.values[k], t.text)
		case tokClose:
			if len(scope) == 0 {
				return errors.New("unbalanced }")
			}
			scope = scope[:len(scope)-1]
		case tokSemi, tokOpen:
			// Stray separators are harmless.
		}
	}
	if len(scope) != 0 {
		return errors.New("unterminated block")
	}
	return nil
}

func (c *Config) clear(prefix string) {
	for k := range c.values {
		if k == prefix || strings.HasPrefix(k, prefix+"::") {
			delete(c.values, k)
		}
	}
}
