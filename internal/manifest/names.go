package manifest

import (
	"fmt"
	"kedgr/internal/dockername"
	"maps"
	"strconv"
)

// ServiceName is the Swarm service of a role.
func (m *Manifest) ServiceName(environment, app, role string) string {
	return m.Project + "-" + environment + "-" + app + "-" + role
}

// UnitServiceName is ServiceName for unit 1 and ServiceName + "-" + unit above it.
func (m *Manifest) UnitServiceName(environment, app, role string, unit int) string {
	base := m.ServiceName(environment, app, role)
	if unit <= 1 {
		return base
	}
	return base + "-" + strconv.Itoa(unit)
}

// VolumeName is the Docker volume of a named volume mounted by an image app.
func (m *Manifest) VolumeName(environment, volume string) string {
	return m.Project + "-" + environment + "_" + volume
}

// MaxServiceName is the longest Swarm service name Docker accepts.
const MaxServiceName = 63

// ServiceNameError reports a service name that Docker will refuse.
func (m *Manifest) ServiceNameError(environment, app, role string) string {
	name := m.UnitServiceName(environment, app, role, m.RoleUnits(app, role))
	if len(name) > MaxServiceName {
		return fmt.Sprintf("name %s is longer than 63 characters; shorten the project, environment, app or role", name)
	}
	return ""
}

// VolumeNameError reports a scoped volume name the engine cannot address.
func (m *Manifest) VolumeNameError(environment, volume string) string {
	name := m.VolumeName(environment, volume)
	if !dockername.Valid(name) {
		return fmt.Sprintf("volume name %s is not a valid Docker identifier; shorten the volume, project or environment", name)
	}
	return ""
}

// ComposeProject is the Compose project an app runs under: its project_name, or <project>-<environment>-<app>.
func (m *Manifest) ComposeProject(environment, app string) string {
	if a, ok := m.Apps[app]; ok && a.ProjectName != "" {
		return a.ProjectName
	}
	return m.Project + "-" + environment + "-" + app
}

// ComposeProjectConflict describes two Compose apps that resolve to the same project name.
type ComposeProjectConflict struct {
	Path      string
	Project   string
	FirstApp  string
	SecondApp string
}

// ComposeProjectConflicts finds Compose apps that resolve to the same project.
func (m *Manifest) ComposeProjectConflicts(environment string) []ComposeProjectConflict {
	seen := map[string]string{}
	var conflicts []ComposeProjectConflict
	for _, app := range sortedKeys(m.Apps) {
		if m.Apps[app].Kind != "compose" {
			continue
		}
		name := m.ComposeProject(environment, app)
		if previous, ok := seen[name]; ok {
			conflicts = append(conflicts, ComposeProjectConflict{
				Path:      "apps." + app,
				Project:   name,
				FirstApp:  previous,
				SecondApp: app,
			})
		} else {
			seen[name] = app
		}
	}
	return conflicts
}

// ComposeProjectProblems finds Compose apps that resolve to the same project.
func (m *Manifest) ComposeProjectProblems(environment string) Problems {
	var problems Problems
	for _, c := range m.ComposeProjectConflicts(environment) {
		problems.add(c.Path, "Compose project %s is shared by apps %s and %s", c.Project, c.FirstApp, c.SecondApp)
	}
	return problems
}

// NetworkNameConflict describes two roles that would answer to the same DNS name on the environment network.
type NetworkNameConflict struct {
	Path       string
	Name       string
	FirstApp   string
	FirstRole  string
	SecondApp  string
	SecondRole string
}

// NetworkNameConflicts returns the structured DNS name conflicts found by NetworkNameProblems.
func (m *Manifest) NetworkNameConflicts(environment string, serviceName func(app, role string) (services []string, alias bool), targetApp string) []NetworkNameConflict {
	type owner struct{ app, role string }
	seenAlias := map[string]owner{}
	seenService := map[string]owner{}
	var conflicts []NetworkNameConflict
	apps := maps.Clone(m.Apps)
	if m.Ingress != nil && m.Ingress.Cloudflare != nil {
		connector, _, err := m.ConnectorApp()
		if err == nil {
			if apps == nil {
				apps = map[string]App{}
			}
			apps[ConnectorAppName] = connector
		}
	}
	for _, app := range sortedKeys(apps) {
		a := apps[app]
		if a.Kind != "image" {
			continue
		}
		for _, role := range sortedKeys(a.Roles) {
			units := a.roleUnits(a.Roles[role])
			current := owner{app, role}
			reported := false
			check := func(seen map[string]owner, name string) {
				if previous, ok := seen[name]; ok && previous != current {
					if !reported && (targetApp == "" || app == targetApp || previous.app == targetApp) {
						path := "apps." + app + ".roles." + role
						if app == ConnectorAppName && m.Ingress != nil {
							path = "ingress.cloudflare"
						}
						conflicts = append(conflicts, NetworkNameConflict{
							Path:       path,
							Name:       name,
							FirstApp:   previous.app,
							FirstRole:  previous.role,
							SecondApp:  app,
							SecondRole: role,
						})
						reported = true
					}
				} else {
					seen[name] = current
				}
			}
			if serviceName == nil {
				check(seenAlias, app+"-"+role)
				for unit := 1; unit <= units; unit++ {
					name := m.UnitServiceName(environment, app, role, unit)
					check(seenService, name)
					if unit >= 2 {
						check(seenAlias, name)
					}
				}
			} else {
				services, alias := serviceName(app, role)
				if alias {
					check(seenAlias, app+"-"+role)
				}
				if len(services) == 0 {
					for unit := 1; unit <= units; unit++ {
						check(seenAlias, m.UnitServiceName(environment, app, role, unit))
					}
				} else {
					for _, s := range services {
						check(seenAlias, s)
					}
				}
			}
		}
	}
	return conflicts
}

// NetworkNameProblems finds roles that would answer to the same DNS name on the environment network.
// With a nil serviceName, aliases are compared with aliases, generated unit names 1..N are compared with each other, and
// generated unit names 2..N are also compared with aliases; a unit-1 generated name is not compared with aliases because it
// may be bound elsewhere. Otherwise serviceName supplies the effective service names and whether the alias is introduced.
// A non-empty targetApp reports only clashes involving that app.
func (m *Manifest) NetworkNameProblems(environment string, serviceName func(app, role string) (services []string, alias bool), targetApp string) Problems {
	var problems Problems
	for _, c := range m.NetworkNameConflicts(environment, serviceName, targetApp) {
		problems.add(c.Path, "network name %s is shared by roles %s/%s and %s/%s", c.Name, c.FirstApp, c.FirstRole, c.SecondApp, c.SecondRole)
	}
	return problems
}
