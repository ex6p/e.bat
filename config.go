package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config holds user-tunable parameters loaded from ~/.e.bat/e.bat.conf.
type Config struct {
	Lang   string // "en" | "ru"
	Color  bool   // ANSI colors on/off
	Notify bool   // desktop notifications on/off
}

var cfg = Config{Lang: "en", Color: true, Notify: true}

func confPath() string { return filepath.Join(workDir(), "e.bat.conf") }

const defaultConf = `# e.bat configuration (key=value, # = comment)
# Language: en | ru
lang=en
# Colors: on | off
color=on
# Desktop notifications: on | off
notify=on
`

// ensureConf writes a default config file if none exists.
func ensureConf() {
	os.MkdirAll(workDir(), 0o755)
	if !fileExists2(confPath()) {
		os.WriteFile(confPath(), []byte(defaultConf), 0o644)
	}
}

// loadConfig reads the config file and applies it.
func loadConfig() {
	ensureConf()
	data, err := os.ReadFile(confPath())
	if err != nil {
		applyConfig()
		return
	}
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		i := strings.IndexByte(l, '=')
		if i <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(l[:i]))
		v := strings.ToLower(strings.TrimSpace(l[i+1:]))
		if j := strings.IndexByte(v, '#'); j >= 0 { // strip inline comment
			v = strings.TrimSpace(v[:j])
		}
		switch k {
		case "lang":
			cfg.Lang = v
		case "color":
			cfg.Color = v != "off" && v != "0" && v != "false" && v != "no"
		case "notify":
			cfg.Notify = v != "off" && v != "0" && v != "false" && v != "no"
		}
	}
	applyConfig()
}

// applyConfig pushes cfg values into the live color/lang/notify settings.
func applyConfig() {
	applyColor()
	applyLang()
	notifyOn = cfg.Notify
}

// saveConf rewrites the config file from the current cfg.
func saveConf() {
	var b strings.Builder
	b.WriteString("# e.bat configuration (key=value, # = comment)\n")
	fmt.Fprintf(&b, "lang=%s\n", cfg.Lang)
	fmt.Fprintf(&b, "color=%s\n", onOff(cfg.Color))
	fmt.Fprintf(&b, "notify=%s\n", onOff(cfg.Notify))
	os.WriteFile(confPath(), []byte(b.String()), 0o644)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func cmdConfig(args []string) {
	if len(args) < 1 {
		fmt.Printf("%sConfig:%s %s\n", cBold, cReset, confPath())
		fmt.Printf("  lang   = %s (en | ru)\n", cfg.Lang)
		fmt.Printf("  color  = %s\n", onOff(cfg.Color))
		fmt.Printf("  notify = %s\n", onOff(cfg.Notify))
		fmt.Printf("%sEdit %s or use:%s config set <key> <value> | config reload\n", cDim, confPath(), cReset)
		return
	}
	switch args[0] {
	case "set":
		if len(args) < 3 {
			warn("usage: config set <lang|color|notify> <value>")
			return
		}
		k := strings.ToLower(args[1])
		v := strings.ToLower(args[2])
		switch k {
		case "lang":
			if v != "en" && v != "ru" {
				warn("lang must be en or ru")
				return
			}
			cfg.Lang = v
		case "color":
			cfg.Color = v != "off" && v != "0" && v != "false" && v != "no"
		case "notify":
			cfg.Notify = v != "off" && v != "0" && v != "false" && v != "no"
		default:
			warn("unknown key %q (lang|color|notify)", k)
			return
		}
		saveConf()
		applyConfig()
		info("config: %s updated", k)
	case "reload":
		loadConfig()
		info("config reloaded from %s", confPath())
	default:
		warn("usage: config [set <key> <value> | reload]")
	}
}