package agentclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"kedgr/internal/scope"
	"kedgr/internal/strictjson"
)

// ProjectLinks maps project names to their machine-local manifest directories.
type ProjectLinks map[string]string

func linksPath(configPath string) string {
	if strings.EqualFold(filepath.Ext(configPath), ".json") {
		configPath = configPath[:len(configPath)-len(".json")]
	}
	return configPath + ".links.json"
}

// ReadProjectLinks reads the selected configuration's links; an absent file is an empty map.
func ReadProjectLinks(configPath string) (ProjectLinks, error) {
	path := linksPath(configPath)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return ProjectLinks{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("unreadable project links: %s", TerminalSafe(path))
	}
	var links ProjectLinks
	if err := strictjson.Unmarshal(data, &links); err != nil || links == nil {
		return nil, fmt.Errorf("invalid project links: %s", TerminalSafe(path))
	}
	if err := links.validate(); err != nil {
		return nil, fmt.Errorf("invalid project links: %s", TerminalSafe(path))
	}
	return links, nil
}

// WriteProjectLinks validates and atomically replaces the selected configuration's links.
func WriteProjectLinks(configPath string, links ProjectLinks) error {
	path := linksPath(configPath)
	if err := links.validate(); err != nil {
		return fmt.Errorf("invalid project links: %s", TerminalSafe(path))
	}
	if links == nil {
		links = ProjectLinks{}
	}
	data, err := json.MarshalIndent(links, "", "  ")
	if err != nil {
		return fmt.Errorf("invalid project links: %s", TerminalSafe(path))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("unwritable project links: %s", TerminalSafe(path))
	}
	if err := writeFileAtomic(path, append(data, '\n')); err != nil {
		return fmt.Errorf("unwritable project links: %s", TerminalSafe(path))
	}
	return nil
}

func (links ProjectLinks) validate() error {
	for project, dir := range links {
		if !scope.ValidProject(project) || dir == "" || strings.ContainsRune(dir, '\x00') || !filepath.IsAbs(dir) {
			return errors.New("invalid project links")
		}
	}
	return nil
}
