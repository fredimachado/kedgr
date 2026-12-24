package deploy

import "testing"

func TestAdmissionReplaysFrozenHash(t *testing.T) {
	// These are the bytes hashed by Admit before DeployRequest moved to api.
	const deployHashInput = `{"app":"web","version":"digest","version_tag":"tag","expected_applied":12,"commit":"commit","modified":true,"request_id":"","manifest":{"project":"shop","network":"","protected":false,"apps":null},"adopt":true,"kind":"deploy","target_release":5,"role":"web","replicas":3,"revert_schema":true,"command":["echo"],"service":"service","timeout":"30m","replace_existing":true,"compose_file":"compose","allow_recreate":true,"volumes":true,"confirm":"test","tunnel":true,"restore_key":"key","restore_into":"volume","keep_version":true,"keep_digest":"digest"}`
	const ingressHashInput = `{"app":"ingress","version":"digest","version_tag":"tag","expected_applied":12,"commit":"commit","modified":true,"request_id":"","manifest":{"project":"shop","network":"","protected":false,"apps":null},"adopt":true,"kind":"ingress","target_release":5,"role":"web","replicas":3,"revert_schema":true,"command":["echo"],"service":"service","timeout":"30m","replace_existing":true,"compose_file":"compose","allow_recreate":true,"volumes":true,"confirm":"test","tunnel":true,"restore_key":"key","restore_into":"volume","keep_version":true,"keep_digest":"digest"}`
	for _, tc := range []struct{ kind, id, preimage string }{
		{"deploy", "request", deployHashInput},
		{"ingress", "ingress", ingressHashInput},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			req := admissionSample()
			req.Kind, req.RequestID, req.DryRun = tc.kind, tc.id, false
			req.CurrentReplicas = nil // a request without it keeps the hash it had before the field existed
			s := openDurableStore(t)
			op := seedAdmissionBytes(t, s, req, []byte(tc.preimage))
			c := Controller{Store: s}
			got, created, err := c.Admit(t.Context(), Actor{ID: "admin", Admin: true}, req)
			if err != nil || created || got.ID != op.ID {
				t.Fatalf("replay got %q, created %t, error %v. Want original operation %q", got.ID, created, err, op.ID)
			}
		})
	}
}
