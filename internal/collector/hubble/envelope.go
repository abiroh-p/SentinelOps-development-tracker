package hubble

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cilium/cilium/api/v1/observer"
	"google.golang.org/protobuf/encoding/protojson"
)

type Envelope struct {
	TransportAuthentication string          `json:"transport_authentication,omitempty"`
	SchemaVersion           string          `json:"schema_version"`
	Source                  string          `json:"source"`
	ClusterID               string          `json:"cluster_id"`
	ClusterUID              string          `json:"cluster_uid"`
	FlowUUID                string          `json:"flow_uuid"`
	NodeName                string          `json:"node_name"`
	ObservedAt              time.Time       `json:"observed_at"`
	WrappedAt               time.Time       `json:"wrapped_at"`
	CaptureMode             string          `json:"capture_mode"`
	SensorAuth              string          `json:"sensor_authentication"`
	Response                json.RawMessage `json:"response"`
}

func DecodeResponse(
	raw []byte,
) (*observer.GetFlowsResponse, error) {

	var response observer.GetFlowsResponse

	if err := protojson.Unmarshal(raw, &response); err != nil {
		return nil, fmt.Errorf(
			"decode Hubble protobuf response: %w", err,
		)
	}

	return &response, nil
}

func WrapResponse(
	response *observer.GetFlowsResponse,
	clusterID string,
	clusterUID string,
	namespace string,
) (Envelope, error) {

	if strings.TrimSpace(clusterID) == "" ||
		strings.TrimSpace(clusterUID) == "" ||
		strings.TrimSpace(namespace) == "" {

		return Envelope{}, errors.New(
			"explicit cluster binding and namespace required",
		)
	}

	if response == nil || response.GetFlow() == nil {
		return Envelope{}, errors.New(
			"response does not contain a network flow",
		)
	}

	f := response.GetFlow()

	if strings.TrimSpace(f.GetUuid()) == "" {
		return Envelope{}, errors.New("missing flow UUID")
	}

	if f.GetTime() == nil ||
		f.GetTime().CheckValid() != nil {

		return Envelope{}, errors.New(
			"invalid flow timestamp",
		)
	}

	if f.GetNodeName() == "" {
		return Envelope{}, errors.New(
			"missing observing node",
		)
	}

	if response.GetNodeName() != "" &&
		response.GetNodeName() != f.GetNodeName() {

		return Envelope{}, errors.New(
			"inconsistent observing node",
		)
	}

	if f.GetSource() == nil ||
		f.GetDestination() == nil {

		return Envelope{}, errors.New(
			"missing network endpoints",
		)
	}

	if f.GetSource().GetNamespace() != namespace ||
		f.GetDestination().GetNamespace() != namespace {

		return Envelope{}, errors.New(
			"flow outside authorized namespace",
		)
	}

	payload, err := protojson.MarshalOptions{
		UseProtoNames: true,
	}.Marshal(response)

	if err != nil {
		return Envelope{}, fmt.Errorf(
			"encode native flow: %w", err,
		)
	}

	return Envelope{
		SchemaVersion: "1.0",
		Source:        "hubble",
		ClusterID:     clusterID,
		ClusterUID:    clusterUID,
		FlowUUID:      f.GetUuid(),
		NodeName:      f.GetNodeName(),
		ObservedAt:    f.GetTime().AsTime().UTC(),
		WrappedAt:     time.Now().UTC(),
		CaptureMode:   "offline_sample",
		SensorAuth:    "unverified",
		Response:      payload,
	}, nil
}
