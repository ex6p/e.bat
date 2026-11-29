package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// ---- findings DB (JSON) ----

type finding struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type findingsDB struct {
	Items []finding `json:"items"`
}

func dbPath() string { return filepath.Join(eBatData(), "db.json") }

func loadDB() findingsDB {
	var db findingsDB
	if data, err := os.ReadFile(dbPath()); err == nil {
		json.Unmarshal(data, &db)
	}
	return db
}

func saveDB(db findingsDB) {
	os.MkdirAll(eBatData(), 0o755)
	if data, err := json.MarshalIndent(db, "", "  "); err == nil {
		os.WriteFile(dbPath(), data, 0o644)
	}
}

func cmdDB(args []string) {
	db := loadDB()
	if len(args) < 1 {
		counts := map[string]int{}
		for _, it := range db.Items {
			counts[it.Type]++
		}
		fmt.Printf("%sFindings (%d):%s\n", cBold, len(db.Items), cReset)
		for _, t := range []string{"host", "port", "cred", "flag", "note"} {
			fmt.Printf("  %-6s %d\n", t, counts[t])
		}
		fmt.Printf("%sUsage:%s db add <host|port|cred|flag|note> <value> | db query [s] | db export [f] | db clear\n", cDim, cReset)
		return
	}
	switch args[0] {
	case "add":
		if len(args) < 3 {
			warn("usage: db add <host|port|cred|flag|note> <value>")
			return
		}
		typ := strings.ToLower(args[1])
		val := strings.Join(args[2:], " ")
		db.Items = append(db.Items, finding{typ, val})
		saveDB(db)
		info("added %s: %s", typ, val)
	case "query":
		q := ""
		if len(args) >= 2 {
			q = strings.ToLower(args[1])
		}
		n := 0
		for _, it := range db.Items {
			if q == "" || strings.Contains(strings.ToLower(it.Value), q) {
				fmt.Printf("  %-6s %s\n", cBold+it.Type+cReset, it.Value)
				n++
			}
		}
		if n == 0 {
			fmt.Println(cDim + "no matches" + cReset)
		}
	case "export":
		os.MkdirAll(workReports(), 0o755)
		out := filepath.Join(workReports(), "findings.md")
		if len(args) >= 2 {
			out = args[1]
		}
		var b strings.Builder
		b.WriteString("# Findings\n\n")
		for _, it := range db.Items {
			fmt.Fprintf(&b, "- **%s**: `%s`\n", it.Type, it.Value)
		}
		if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
			errp("export: %v", err)
			return
		}
		info("exported to %s", out)
	case "clear":
		db.Items = nil
		saveDB(db)
		info("db cleared.")
	default:
		warn("usage: db [add|query|export|clear] ...")
	}
}

// ---- scope ----

func scopePath() string { return filepath.Join(eBatConfig(), "scope.txt") }

func loadScope() []string {
	data, err := os.ReadFile(scopePath())
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func saveScope(list []string) {
	os.MkdirAll(eBatConfig(), 0o755)
	os.WriteFile(scopePath(), []byte(strings.Join(list, "\n")+"\n"), 0o644)
}

// inScope reports whether target matches any scope entry (IP/CIDR/domain).
func inScope(target string) bool {
	scope := loadScope()
	if len(scope) == 0 {
		return true // no scope set -> allow
	}
	ip := net.ParseIP(target)
	for _, s := range scope {
		if _, cidr, err := net.ParseCIDR(s); err == nil && ip != nil {
			if cidr.Contains(ip) {
				return true
			}
		}
		if strings.EqualFold(s, target) || strings.HasSuffix(strings.ToLower(target), strings.ToLower(s)) {
			return true
		}
	}
	return false
}

func cmdScope(args []string) {
	if len(args) < 1 {
		list := loadScope()
		if len(list) == 0 {
			fmt.Println(cDim + "(scope empty — everything allowed)" + cReset)
			return
		}
		fmt.Printf("%sScope:%s\n", cBold, cReset)
		for _, s := range list {
			fmt.Printf("  %s\n", s)
		}
		return
	}
	list := loadScope()
	switch args[0] {
	case "add":
		if len(args) < 2 {
			warn("usage: scope add <cidr|domain|ip>")
			return
		}
		list = append(list, args[1])
		saveScope(list)
		info("scope += %s", args[1])
	case "del":
		if len(args) < 2 {
			warn("usage: scope del <entry>")
			return
		}
		var out []string
		for _, s := range list {
			if s != args[1] {
				out = append(out, s)
			}
		}
		saveScope(out)
		info("scope -= %s", args[1])
	case "clear":
		saveScope(nil)
		info("scope cleared.")
	default:
		warn("usage: scope [add|del|clear] ...")
	}
}
