package cli

import (
	"cmp"
	"fmt"
	"io"
	"strings"

	"kedgr/internal/manifest"
)

// runDocs prints the manifest reference, one section, or one key. It is local: it reads the reference built into this
// binary, so it needs no agent, no manifest and no CLI configuration.
func runDocs(args []string, out, errout io.Writer) int {
	if code, ok := manualHelp(args, out, errout, "docs", " [SECTION|KEY]", nil, nil); ok {
		return code
	}
	const docsUsage = "usage: kedgr docs [SECTION|KEY]"
	var section string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "-"):
			return refuseUsage(errout, fmt.Sprintf("unknown flag %s", shownFlagName(a)), docsUsage, false)
		case section != "":
			return refuseUsage(errout, "docs takes at most one section or key", docsUsage, false)
		default:
			section = a
		}
	}
	text, err := manifest.ReferenceText(section)
	if err != nil {
		return refuseUsage(errout, err.Error(), docsUsage, false)
	}
	fmt.Fprint(out, text)
	return 0
}

const configSchemaSubcommand = "schema"

func configSchemaFlags(overlay *bool) localFlags {
	return localFlags{localBoolFlag("--overlay", overlay)}
}

// runConfigSchema prints the JSON Schema of the manifest, or with --overlay of an overlay. It is local, like docs, and takes
// no -e: the schema is the same for every environment.
func runConfigSchema(args []string, out, errout io.Writer) int {
	var overlay bool
	flags := configSchemaFlags(&overlay)
	if code, ok := flags.help(args, out, errout, "config schema"); ok {
		return code
	}
	if arg, refusal, ok := flags.parse(args); !ok {
		msg := cmp.Or(refusal, "config schema takes no argument")
		if strings.HasPrefix(arg, "-") {
			msg = fmt.Sprintf("%s is not a flag of config schema", shownFlagName(arg))
		}
		return refuseUsage(errout, msg, "usage: kedgr config schema [flags]", false)
	}
	schema, err := manifest.JSONSchema(overlay)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	if _, err := out.Write(schema); err != nil {
		fmt.Fprintln(errout, "cannot write schema")
		return 1
	}
	return 0
}
