// modage fails if a module in the build list was published more recently
// than the minimum age. A malicious or broken release is usually pulled
// within hours, so nothing may enter go.mod on the day it ships; dependabot
// holds its own updates to the same cooldown.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

func main() {
	minAge := flag.Duration("min-age", 24*time.Hour, "minimum age of every module version")
	flag.Parse()

	out, err := exec.Command("go", "list", "-m", "-json", "all").Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "modage: go list failed: %v\n", err)
		os.Exit(1)
	}
	proxy := os.Getenv("GOPROXY")
	if proxy == "" {
		proxy = "https://proxy.golang.org"
	}
	proxy = strings.Split(proxy, ",")[0]
	if proxy == "off" || proxy == "direct" {
		fmt.Fprintln(os.Stderr, "modage: needs a module proxy to read publish dates from (GOPROXY)")
		os.Exit(1)
	}
	client := &http.Client{Timeout: 30 * time.Second}

	var young []string
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var m struct {
			Main    bool
			Path    string
			Version string
			Replace *struct{ Path, Version string }
		}
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			fmt.Fprintf(os.Stderr, "modage: parsing go list: %v\n", err)
			os.Exit(1)
		}
		if m.Main || m.Path == "" {
			continue
		}
		if m.Replace != nil {
			// A local replacement has no proxy record to date.
			if m.Replace.Version == "" {
				continue
			}
			m.Path, m.Version = m.Replace.Path, m.Replace.Version
		}
		published, err := publishDate(client, proxy, m.Path, m.Version)
		if err != nil {
			fmt.Fprintf(os.Stderr, "modage: %s: %v\n", m.Path, err)
			os.Exit(1)
		}
		if age := time.Since(published); age < *minAge {
			young = append(young, fmt.Sprintf("%s %s published %s ago (%s)",
				m.Path, m.Version, age.Truncate(time.Minute), published.Format(time.DateOnly)))
		}
	}
	if len(young) > 0 {
		fmt.Fprintf(os.Stderr, "modage: younger than %s:\n  %s\n", *minAge, strings.Join(young, "\n  "))
		os.Exit(1)
	}
	fmt.Printf("modage: every module is at least %s old\n", *minAge)
}

// publishDate reads the proxy's .info record for a module version.
func publishDate(client *http.Client, proxy, path, version string) (time.Time, error) {
	var info struct {
		Time time.Time
	}
	url := strings.TrimSuffix(proxy, "/") + "/" + escapePath(path) + "/@v/" + version + ".info"
	res, err := client.Get(url)
	if err != nil {
		return time.Time{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return time.Time{}, fmt.Errorf("proxy returned %s for %s", res.Status, version)
	}
	if err := json.NewDecoder(res.Body).Decode(&info); err != nil {
		return time.Time{}, err
	}
	if info.Time.IsZero() {
		return time.Time{}, fmt.Errorf("proxy has no publish date for %s", version)
	}
	return info.Time, nil
}

// escapePath encodes a module path for the proxy: each uppercase letter
// becomes "!" and its lowercase, so file names stay case-insensitive-safe.
func escapePath(path string) string {
	var b strings.Builder
	for _, r := range path {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + 'a' - 'A')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
