// Package setuptest provides setup probe fixtures for tests.
package setuptest

import (
	"sort"
	"strings"
)

type ProbeFacts map[string][]string

func NewProbeFacts(network string) ProbeFacts {
	return ProbeFacts{
		"os": {"Linux"}, "arch": {"x86_64"}, "systemd": {"yes"}, "addr": {"172.31.250.10/24"},
		"curl": {"/usr/bin/curl"}, "wget": {""}, "docker": {"/usr/bin/docker"},
		"network_options": {`{"encrypted":"","com.docker.network.driver.overlay.vxlanid_list":"4097"}`},
		"docker_build":    {`"6a43e3d" "Docker Engine - Community"`},
		"docker_version":  {"29.9.3"}, "docker_client_version": {"29.9.3"}, "docker_active": {"active"}, "docker_enabled": {"enabled"},
		"swarm": {"active true"}, "network": {`overlay swarm true ` + network + ` [{"Subnet":"10.253.0.0/24"}]`},
		"ingress_subnets": {`[{"Subnet":"10.254.0.0/24"}]`}, "ingress_error": {""}, "network_error": {""},
		"bin_sha": {""}, "user": {""}, "user_groups": {""}, "unit_sha": {""}, "service_active": {""},
		"service_enabled": {""}, "data_dir_stat": {""}, "agent_config": {""}, "agent_config_stat": {""},
		"clock": {"1797296400 +0000 UTC"}, "zone_name": {"UTC"},
		"trivy_sha": {""}, "trivy_dir_stat": {""}, "node_trivy_dir_stat": {""},
		"trivy_lib_stat": {"absent"}, "trivy_bin_stat": {"absent"},
	}
}

// NoDocker sets the facts a host reports before Docker is installed.
func (p ProbeFacts) NoDocker() ProbeFacts {
	for _, key := range []string{"docker", "docker_client_version", "docker_active", "docker_enabled", "docker_version", "docker_build", "swarm", "network", "network_options", "ingress_subnets"} {
		p[key] = []string{""}
	}
	return p
}

// Installed adds the facts for an installed and running agent.
func (p ProbeFacts) Installed(binSHA, unitSHA string) ProbeFacts {
	for key, value := range map[string]string{
		"agent_config": "yes", "agent_config_stat": "kedgr:kedgr 600", "agent_env": "p5",
		"bin_sha": binSHA, "user": "999", "user_groups": "kedgr docker", "unit_sha": unitSHA,
		"service_active": "active", "service_enabled": "enabled", "data_dir_stat": "kedgr:kedgr 700",
		"state_dir_stat": "kedgr:kedgr 700", "state_db": "yes", "key_sha": strings.Repeat("b", 64),
		"key_stat": "32 kedgr:kedgr 600",
	} {
		p[key] = []string{value}
	}
	return p
}

func (p ProbeFacts) Lines() []string {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var lines []string
	for _, k := range keys {
		for _, v := range p[k] {
			lines = append(lines, k+"="+v)
		}
	}
	return lines
}
