package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
)

type watchRender struct {
	out, errout                        io.Writer
	progress                           *progressLine
	cmd, env, project, config, id      string
	redact                             []string
	asJSON, interactive, terminalShown bool
	noOutput                           bool
	finals, started, ready             map[string]bool
	checks                             []json.RawMessage
}

func verifyMarker(status string) string {
	switch status {
	case "ok":
		return "✓"
	case "warn":
		return "!"
	case "unknown":
		return "?"
	default:
		return ""
	}
}

func (w *watchRender) accept(ev agentclient.OperationEvent) {
	var payload any
	dec := json.NewDecoder(bytes.NewReader(ev.Data))
	dec.UseNumber()
	if dec.Decode(&payload) != nil {
		return
	}
	payload = redactOperationJSON(payload, w.redact...)
	safeData, err := json.Marshal(payload)
	if err != nil {
		return
	}
	var step, role, status string
	switch ev.Kind {
	case "rollout":
		var event api.RolloutEvent
		_ = json.Unmarshal(ev.Data, &event) //nolint:errcheck // These fields only decorate progress; the operation status determines the result.
		role, status = event.Role, event.Status
	case "step":
		var event api.StepEvent
		_ = json.Unmarshal(ev.Data, &event) //nolint:errcheck // The step is optional progress; the operation status determines the result.
		step = event.Step
	case "verify":
		var event api.VerifyEvent
		_ = json.Unmarshal(ev.Data, &event) //nolint:errcheck // These fields only decorate progress; the operation status determines the result.
		step, role, status = event.Step, event.Role, event.Status
	}
	if ev.ID != 0 {
		switch ev.Kind {
		case "succeeded", "failed", "rolled_back", "interrupted", "recovery_required":
			w.finals[ev.Kind] = true
		}
	}
	if ev.Kind == "terminal" {
		if w.terminalShown {
			return
		}
		w.terminalShown = true
	}
	if ev.Kind == "rollout" {
		if w.progress.enabled && (w.cmd == "deploy" || w.cmd == "rollback") && role != "" {
			switch status {
			case "started":
				if w.started[role] {
					return
				}
				w.started[role] = true
			case "ready":
				if w.ready[role] {
					return
				}
				w.started[role], w.ready[role] = true, true
			default:
				return
			}
			verb := "deploying"
			if w.cmd == "rollback" {
				verb = "rolling back"
			}
			w.progress.Start(fmt.Sprintf("%s %d ready of %d started", verb, len(w.ready), len(w.started)))
		}
		return
	}
	if ev.Kind == "verify" && step != "" {
		w.checks = append(w.checks, safeData)
	}
	if step != "" {
		if !w.asJSON {
			line := safeSecretText(step, w.redact...)
			if w.interactive && ev.Kind == "verify" {
				if marker := verifyMarker(status); marker != "" {
					line = styleFor(w.out, true).paint(statusTone(status), marker) + " " + line
				}
			}
			w.progress.Message(func() { fmt.Fprintln(w.out, "  "+line) })
		}
	} else if !w.interactive && !w.asJSON && ev.Kind != "step" && ev.Kind != "verify" {
		w.progress.Message(func() { fmt.Fprintln(w.out, safeSecretText(ev.Kind, w.redact...)) })
	}
}

func (w *watchRender) recovery(reason string) {
	safe := func(text string) string { return safeSecretText(text, w.redact...) }
	fmt.Fprint(w.errout, agentclient.OperationWatchHint(reason, safe(w.id), safe(w.env), safe(w.project), safe(w.config)))
}

func (w *watchRender) printResult(data []byte) {
	if !w.asJSON {
		printResponseShape(w.out, w.errout, data, false, shapeOperation)
		return
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, data, "", "  ") != nil {
		fmt.Fprintln(w.errout, "invalid agent response")
		return
	}
	fmt.Fprintln(w.out, escapeJSONC1(pretty.String()))
}

func (w *watchRender) finish(state string, data []byte, output *watchOutput) int {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	_ = dec.Decode(&doc) //nolint:errcheck // ReadOperationWithRetry has already validated the status document.
	if w.asJSON {
		doc = redactOperationJSON(doc, w.redact...)
	} else {
		doc = safeJSONValue(doc, w.redact...)
	}
	data, _ = json.Marshal(doc) //nolint:errcheck // Redaction preserves the JSON types decoded from the validated status.
	// An exec or run whose output could not be had has failed; one whose output was left alone ends as its state says.
	if output == nil && watchHasOutput(w.cmd) && !w.noOutput {
		w.printResult(data)
		return 1
	}
	exitCode := 0
	if output != nil {
		exitCode = output.ExitCode
		if w.asJSON {
			var object map[string]any
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.UseNumber()
			if dec.Decode(&object) != nil {
				return 1
			}
			typ := reflect.TypeFor[api.OperationOutput]()
			outputField, _ := typ.FieldByName("Output")
			exitField, _ := typ.FieldByName("ExitCode")
			object[outputField.Tag.Get("json")], object[exitField.Tag.Get("json")] = output.Output, output.ExitCode
			data, _ = json.Marshal(object) //nolint:errcheck // The decoded JSON object gains only a string and an integer.
		} else {
			fmt.Fprint(w.out, output.Output)
		}
	}
	if w.asJSON {
		data = withChecks(data, w.checks)
	}
	w.printResult(data)
	if state == "succeeded" && exitCode == 0 {
		return 0
	}
	if (state == "failed" || state == "rolled_back" || state == "recovery_required") && (w.cmd == "deploy" || w.cmd == "rollback" || w.cmd == "ingress") {
		hint := w.out
		if w.asJSON {
			hint = w.errout
		}
		fmt.Fprintln(hint, safeSecretText(failureHint(w.env, w.project, w.id), w.redact...))
	}
	return 1
}

func redactOperationJSON(value any, tokens ...string) any {
	switch v := value.(type) {
	case string:
		return redactSecretText(v, tokens...)
	case []any:
		for i := range v {
			v[i] = redactOperationJSON(v[i], tokens...)
		}
		return v
	case map[string]any:
		clean := make(map[string]any, len(v))
		for key, item := range v {
			clean[redactSecretText(key, tokens...)] = redactOperationJSON(item, tokens...)
		}
		return clean
	default:
		return value
	}
}
