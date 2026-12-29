package normalization

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"

	pb "github.com/kubearmor/KubeArmor/protobuf"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/collector/kubearmor"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/kube"
)

const (
	NativeKubeArmorSource = "kubearmor-native"
	maxNativeEnvelopeSize = 1 << 20
	nativeClockTolerance  = 5 * time.Second
)

type RuntimeIdentityResolver interface {
	ResolveRuntimeIdentity(
		context.Context,
		kube.RuntimeObservation,
	) (kube.RuntimeIdentity, error)
}

type NativeKubeArmorNormalizer struct {
	Resolver RuntimeIdentityResolver
}

type nativeKubeArmorFields struct {
	UpdatedTime   string `json:"UpdatedTime"`
	NamespaceName string `json:"NamespaceName"`
	PodName       string `json:"PodName"`
	HostName      string `json:"HostName"`
	ContainerName string `json:"ContainerName"`
	ContainerID   string `json:"ContainerID"`

	Type        string `json:"Type"`
	Operation   string `json:"Operation"`
	Action      string `json:"Action"`
	Resource    string `json:"Resource"`
	ProcessName string `json:"ProcessName"`
	Result      string `json:"Result"`
	Severity    string `json:"Severity"`
	PolicyName  string `json:"PolicyName"`
	Enforcer    string `json:"Enforcer"`

	EventData map[string]string `json:"EventData"`
}

func (n *NativeKubeArmorNormalizer) Source() string {
	return NativeKubeArmorSource
}

// Normalize uses a context-aware interface because resolving
// native workload identity requires Kubernetes API requests.
func (n *NativeKubeArmorNormalizer) Normalize(
	ctx context.Context,
	raw []byte,
	ingestedAt time.Time,
) (event.Event, error) {

	var empty event.Event

	if n.Resolver == nil {
		return empty, errors.New(
			"runtime identity resolver is required",
		)
	}

	if err := ctx.Err(); err != nil {
		return empty, err
	}

	if len(raw) == 0 ||
		len(raw) > maxNativeEnvelopeSize ||
		ingestedAt.IsZero() {

		return empty, errors.New(
			"invalid native normalization input",
		)
	}

	var envelope kubearmor.Envelope

	if err := json.Unmarshal(raw, &envelope); err != nil {
		return empty, errors.New(
			"invalid native event envelope",
		)
	}

	if envelope.SchemaVersion != "1.0" ||
		envelope.Source != "kubearmor" ||
		strings.TrimSpace(envelope.ClusterID) == "" ||
		strings.TrimSpace(envelope.ClusterUID) == "" ||
		envelope.ReceivedAt.IsZero() {

		return empty, errors.New(
			"unsupported native event envelope",
		)
	}

	stream := string(envelope.Stream)

	var message proto.Message

	switch stream {
	case "alerts":
		message = &pb.Alert{}

	case "logs":
		message = &pb.Log{}

	default:
		return empty, errors.New(
			"unsupported KubeArmor stream",
		)
	}

	// Validate the native payload against the pinned
	// KubeArmor protobuf schema.
	if err := protojson.Unmarshal(
		envelope.Event,
		message,
	); err != nil {

		return empty, errors.New(
			"invalid native KubeArmor protobuf payload",
		)
	}

	canonicalJSON, err := (protojson.MarshalOptions{
		UseProtoNames: true,
	}).Marshal(message)

	if err != nil {
		return empty, errors.New(
			"canonicalize native event",
		)
	}

	var native nativeKubeArmorFields

	if err := json.Unmarshal(
		canonicalJSON,
		&native,
	); err != nil {

		return empty, errors.New(
			"decode native event fields",
		)
	}

	observedAt, err := time.Parse(
		time.RFC3339Nano,
		native.UpdatedTime,
	)

	if err != nil {
		return empty, errors.New(
			"invalid native observation timestamp",
		)
	}

	if observedAt.After(
		envelope.ReceivedAt.Add(nativeClockTolerance),
	) ||
		envelope.ReceivedAt.After(
			ingestedAt.Add(nativeClockTolerance),
		) {

		return empty, errors.New(
			"inconsistent native event timestamps",
		)
	}

	category, action, resource, err :=
		nativeOperation(native)

	if err != nil {
		return empty, err
	}

	observation := kube.RuntimeObservation{
		ClusterID:     envelope.ClusterID,
		ClusterUID:    envelope.ClusterUID,
		Namespace:     native.NamespaceName,
		PodName:       native.PodName,
		NodeName:      native.HostName,
		ContainerName: native.ContainerName,
		ContainerID:   native.ContainerID,
		ObservedAt:    observedAt,
	}

	identity, err := n.Resolver.ResolveRuntimeIdentity(
		ctx,
		observation,
	)

	if err != nil {
		return empty, fmt.Errorf(
			"runtime identity resolution failed: %w",
			err,
		)
	}

	if !matchingRuntimeIdentity(
		observation,
		identity,
	) {
		return empty, errors.New(
			"resolved runtime identity mismatch",
		)
	}

	eventID, err := nativeEventID(
		envelope,
		message,
	)

	if err != nil {
		return empty, err
	}

	attributes := map[string]string{
		"provenance":            "native_runtime",
		"identity_status":       "current_container_match",
		"sensor_authentication": "unverified",
		"source_stream":         stream,
		"cluster_uid":           identity.ClusterUID,
		"namespace_uid":         identity.NamespaceUID,
		"container_id":          identity.ContainerID,
		"pod_resource_version":  identity.ResourceVersion,
		"identity_verified_at": identity.VerifiedAt.Format(
			time.RFC3339Nano,
		),
		"container_started_at": identity.ContainerStartedAt.Format(
			time.RFC3339Nano,
		),
		"collector_received_at": envelope.ReceivedAt.UTC().Format(
			time.RFC3339Nano,
		),
	}

	for key, value := range map[string]string{
		"native_type":     native.Type,
		"native_result":   native.Result,
		"native_severity": native.Severity,
		"policy_name":     native.PolicyName,
		"policy_action":   native.Action,
		"enforcer":        native.Enforcer,
		"syscall":         native.EventData["Syscall"],
		"file_flags":      native.EventData["Flags"],
	} {
		if safeNativeText(value, 256) {
			attributes[key] = value
		}
	}

	normalized := event.Event{
		ID:            eventID,
		SchemaVersion: "1.0",
		Timestamp:     observedAt.UTC(),
		IngestedAt:    ingestedAt.UTC(),

		Source:    n.Source(),
		Category:  category,
		Severity:  nativeSeverity(stream, native.Severity),
		ClusterID: identity.ClusterID,

		Workload: &event.Workload{
			Namespace:     identity.Namespace,
			PodName:       identity.PodName,
			PodUID:        identity.PodUID,
			ContainerName: identity.ContainerName,
			NodeName:      identity.NodeName,
		},

		Action:   action,
		Resource: resource,
		Outcome: nativeOutcome(
			stream,
			native.Result,
			native.Action,
		),

		Message:    "KubeArmor runtime observation",
		Attributes: attributes,
	}

	if err := normalized.Validate(); err != nil {
		return empty, fmt.Errorf(
			"validate native event: %w",
			err,
		)
	}

	return normalized, nil
}

func matchingRuntimeIdentity(
	o kube.RuntimeObservation,
	i kube.RuntimeIdentity,
) bool {

	return i.ClusterID == o.ClusterID &&
		i.ClusterUID == o.ClusterUID &&
		i.Namespace == o.Namespace &&
		i.NamespaceUID != "" &&
		i.PodName == o.PodName &&
		i.PodUID != "" &&
		i.NodeName == o.NodeName &&
		i.ContainerName == o.ContainerName &&
		i.ContainerID == "containerd://"+o.ContainerID &&
		i.ResourceVersion != "" &&
		!i.VerifiedAt.IsZero() &&
		!i.ContainerStartedAt.IsZero() &&
		!o.ObservedAt.Before(i.ContainerStartedAt) &&
		i.ObservedAt.Equal(o.ObservedAt)
}

func safeNativeText(value string, maxLength int) bool {
	return strings.TrimSpace(value) != "" &&
		len(value) <= maxLength &&
		strings.IndexFunc(value, unicode.IsControl) == -1
}

func nativeOperation(
	n nativeKubeArmorFields,
) (event.Category, string, string, error) {

	syscall := strings.ToUpper(
		n.EventData["Syscall"],
	)

	switch strings.ToLower(n.Operation) {
	case "process":
		resource := n.ProcessName

		if !safeNativeText(resource, 4096) ||
			!path.IsAbs(resource) {

			return "", "", "", errors.New(
				"invalid runtime executable path",
			)
		}

		action := "observe"

		switch syscall {
		case "SYS_EXECVE", "SYS_EXECVEAT":
			action = "exec"
		}

		return event.CategoryProcess,
			action, resource, nil

	case "file":
		resource := n.Resource

		if !safeNativeText(resource, 4096) ||
			!path.IsAbs(resource) {

			return "", "", "", errors.New(
				"invalid runtime file path",
			)
		}

		action := "observe"

		switch syscall {
		case "SYS_OPEN", "SYS_OPENAT", "SYS_OPENAT2":
			action = nativeOpenAction(
				n.EventData["Flags"],
			)

		case "SYS_READ", "SYS_PREAD64":
			action = "read"

		case "SYS_WRITE", "SYS_PWRITE64":
			action = "write"
		}

		return event.CategoryFile,
			action, resource, nil

	default:
		return "", "", "", errors.New(
			"unsupported native runtime operation",
		)
	}
}

func nativeOpenAction(flags string) string {
	tokens := strings.FieldsFunc(
		flags,
		func(r rune) bool {
			return r == '|' ||
				r == ',' ||
				unicode.IsSpace(r)
		},
	)

	set := make(map[string]bool)

	for _, token := range tokens {
		set[token] = true
	}

	if set["O_PATH"] {
		return "open"
	}

	switch {
	case set["O_RDWR"]:
		return "open_read_write"

	case set["O_WRONLY"]:
		return "open_write"

	case set["O_RDONLY"]:
		return "open_read"

	default:
		return "open"
	}
}

func nativeSeverity(
	stream string,
	value string,
) event.Severity {

	if stream == "logs" {
		return event.SeverityInfo
	}

	score, err := strconv.Atoi(value)

	if err != nil || score < 1 || score > 10 {
		return event.SeverityUnknown
	}

	switch {
	case score <= 2:
		return event.SeverityLow

	case score <= 5:
		return event.SeverityMedium

	case score <= 8:
		return event.SeverityHigh

	default:
		return event.SeverityCritical
	}
}

func nativeOutcome(
	stream, result, policyAction string,
) event.Outcome {

	switch strings.ToLower(
		strings.TrimSpace(result),
	) {
	case "passed":
		return event.OutcomeAllowed

	case "blocked":
		if stream == "alerts" &&
			strings.EqualFold(policyAction, "Block") {

			// A reported block is not independent proof
			// that containment or enforcement succeeded.
			return event.OutcomeBlocked
		}

		return event.OutcomeUnknown

	case "failed",
		"permission denied",
		"operation not permitted":

		return event.OutcomeFailed

	default:
		return event.OutcomeUnknown
	}
}

func nativeEventID(
	envelope kubearmor.Envelope,
	message proto.Message,
) (string, error) {

	payload, err := (proto.MarshalOptions{
		Deterministic: true,
	}).Marshal(message)

	if err != nil {
		return "", errors.New(
			"serialize native event fingerprint",
		)
	}

	fingerprint := struct {
		Domain     string
		ClusterID  string
		ClusterUID string
		Stream     string
		Payload    []byte
	}{
		Domain:     "sentinelops:kubearmor-native:v1",
		ClusterID:  envelope.ClusterID,
		ClusterUID: envelope.ClusterUID,
		Stream:     string(envelope.Stream),
		Payload:    payload,
	}

	raw, err := json.Marshal(fingerprint)

	if err != nil {
		return "", errors.New(
			"encode native event fingerprint",
		)
	}

	hash := sha256.Sum256(raw)

	return fmt.Sprintf("%x", hash), nil
}
