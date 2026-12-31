package hubble

import (
	"strings"
	"testing"
)

const sampleFlow = `{
  "flow": {
    "uuid": "0ca5c066-988d-4881-818b-48c0362d8c26",
    "time": "2026-12-29T02:00:49.589399918Z",
    "node_name": "lab-node",
    "verdict": "FORWARDED",
    "source": {
      "namespace": "containment-test",
      "pod_name": "containment-probe"
    },
    "destination": {
      "namespace": "containment-test",
      "pod_name": "containment-target"
    }
  },
  "node_name": "lab-node"
}`

func TestWrapResponse(t *testing.T) {

	response, err := DecodeResponse([]byte(sampleFlow))

	if err != nil {
		t.Fatal(err)
	}

	envelope, err := WrapResponse(
		response,
		"sentinelops-containment",
		"test-cluster-uid",
		"containment-test",
	)

	if err != nil {
		t.Fatal(err)
	}

	if envelope.Source != "hubble" ||
		envelope.FlowUUID == "" ||
		envelope.NodeName != "lab-node" ||
		envelope.ObservedAt.IsZero() ||
		envelope.SensorAuth != "unverified" ||
		envelope.CaptureMode != "offline_sample" {

		t.Fatalf("unexpected envelope: %+v", envelope)
	}
}

func TestRejectedResponses(t *testing.T) {

	tests := []struct {
		name      string
		raw       string
		namespace string
	}{
		{
			"missing flow",
			`{}`,
			"containment-test",
		},
		{
			"unauthorized namespace",
			sampleFlow,
			"production",
		},
		{
			"missing UUID",
			strings.Replace(
				sampleFlow,
				"0ca5c066-988d-4881-818b-48c0362d8c26",
				"",
				1,
			),
			"containment-test",
		},
		{
			"inconsistent node",
			strings.Replace(
				sampleFlow,
				"lab-node",
				"unexpected-node",
				1,
			),
			"containment-test",
		},
	}

	for _, tt := range tests {

		t.Run(tt.name, func(t *testing.T) {

			response, err := DecodeResponse(
				[]byte(tt.raw),
			)

			if err != nil {
				t.Fatal(err)
			}

			_, err = WrapResponse(
				response,
				"lab",
				"cluster-uid",
				tt.namespace,
			)

			if err == nil {
				t.Fatal("invalid flow was accepted")
			}
		})
	}
}

func TestInvalidProtobufJSON(t *testing.T) {

	_, err := DecodeResponse(
		[]byte(`{"unknown_field": true}`),
	)

	if err == nil {
		t.Fatal("unsupported field was accepted")
	}
}
