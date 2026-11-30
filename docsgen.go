package main

import (
	"encoding/json"
	"os"
	"strings"
)

// toolDocsURL returns the public documentation URL for a tool.
func toolDocsURL(name string) string {
	slug := strings.ToLower(strings.TrimSpace(name))
	slug = strings.ReplaceAll(slug, " ", "-")
	slug = strings.ReplaceAll(slug, "/", "-")
	return "https://ex6p.github.io/e.bat/#tool-" + slug
}

type docsParam struct {
	Name     string `json:"name"`
	Flag     string `json:"flag,omitempty"`
	Desc     string `json:"desc,omitempty"`
	Default  string `json:"default,omitempty"`
	Required bool   `json:"required,omitempty"`
}

type docsTool struct {
	Name   string      `json:"name"`
	Cmd    string      `json:"cmd"`
	Desc   string      `json:"desc,omitempty"`
	Params []docsParam `json:"params,omitempty"`
}

type docsCategory struct {
	Category string     `json:"category"`
	Tools    []docsTool `json:"tools"`
}

// generateDocs writes the tool documentation index consumed by the website.
func generateDocs(path string) error {
	var out []docsCategory
	for _, c := range Registry {
		dc := docsCategory{Category: c.Name}
		for _, t := range c.Tools {
			dt := docsTool{Name: t.Name, Cmd: t.Cmd, Desc: t.Desc}
			for _, p := range t.Params {
				dt.Params = append(dt.Params, docsParam{
					Name: p.Name, Flag: p.Flag, Desc: p.Desc,
					Default: p.Default, Required: p.Required,
				})
			}
			dc.Tools = append(dc.Tools, dt)
		}
		out = append(out, dc)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
