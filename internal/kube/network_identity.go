package kube

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	maxNetworkObservationAge = 30 * time.Second
	networkFutureTolerance   = 5 * time.Second
)

type NetworkReader interface {
	GetNamespace(
		context.Context,
		string,
	) (*corev1.Namespace, error)

	GetPod(
		context.Context,
		string,
		string,
	) (*corev1.Pod, error)

	GetCiliumEndpoint(
		context.Context,
		string,
		string,
	) (*unstructured.Unstructured, error)
}

type NetworkEndpointObservation struct {
	Namespace        string
	PodName          string
	IP               string
	EndpointID       uint32
	SecurityIdentity uint32
}

type NetworkObservation struct {
	ClusterID   string
	ClusterUID  string
	NodeName    string
	ObservedAt  time.Time
	Source      NetworkEndpointObservation
	Destination NetworkEndpointObservation
}

type NetworkEndpointIdentity struct {
	Namespace                     string `json:"namespace"`
	PodName                       string `json:"pod_name"`
	PodUID                        string `json:"pod_uid"`
	PodResourceVersion            string `json:"pod_resource_version"`
	CiliumEndpointUID             string `json:"cilium_endpoint_uid"`
	CiliumEndpointResourceVersion string `json:"cilium_endpoint_resource_version"`
	NodeName                      string `json:"node_name"`
	IP                            string `json:"ip"`
	EndpointID                    uint32 `json:"endpoint_id"`
	SecurityIdentity              uint32 `json:"security_identity"`
}

type NetworkIdentity struct {
	ClusterID      string                  `json:"cluster_id"`
	ClusterUID     string                  `json:"cluster_uid"`
	NamespaceUID   string                  `json:"namespace_uid"`
	ObservedAt     time.Time               `json:"observed_at"`
	VerifiedAt     time.Time               `json:"verified_at"`
	IdentityStatus string                  `json:"identity_status"`
	Source         NetworkEndpointIdentity `json:"source"`
	Destination    NetworkEndpointIdentity `json:"destination"`
}

type NetworkVerifier struct {
	reader             NetworkReader
	clusterID          string
	systemNamespaceUID string
	allowedNamespaces  map[string]struct{}
}

func NewNetworkVerifier(
	reader NetworkReader,
	binding Binding,
) (*NetworkVerifier, error) {

	if reader == nil ||
		strings.TrimSpace(binding.ClusterID) == "" ||
		strings.TrimSpace(binding.SystemNamespaceUID) == "" ||
		len(binding.AllowedNamespaces) == 0 {

		return nil, ErrInvalidBinding
	}

	allowed := make(map[string]struct{})

	for _, namespace := range binding.AllowedNamespaces {

		if len(validation.IsDNS1123Label(namespace)) != 0 ||
			protectedNamespace(namespace) {

			return nil, ErrInvalidBinding
		}

		allowed[namespace] = struct{}{}
	}

	return &NetworkVerifier{
		reader:             reader,
		clusterID:          binding.ClusterID,
		systemNamespaceUID: binding.SystemNamespaceUID,
		allowedNamespaces:  allowed,
	}, nil
}

func validateNetworkTime(
	observedAt time.Time,
	now time.Time,
) error {

	if observedAt.IsZero() {
		return errors.New("missing observation timestamp")
	}

	if observedAt.After(now.Add(networkFutureTolerance)) {
		return errors.New("observation timestamp is in the future")
	}

	if now.Sub(observedAt) > maxNetworkObservationAge {
		return errors.New("network observation is stale")
	}

	return nil
}

func sameNetworkIP(a, b string) bool {

	left, err := netip.ParseAddr(a)

	if err != nil {
		return false
	}

	right, err := netip.ParseAddr(b)

	if err != nil {
		return false
	}

	return left.Zone() == "" &&
		right.Zone() == "" &&
		left.Unmap() == right.Unmap()
}

func validateEndpointObservation(
	o NetworkEndpointObservation,
) error {

	if len(validation.IsDNS1123Label(o.Namespace)) != 0 ||
		len(validation.IsDNS1123Subdomain(o.PodName)) != 0 ||
		o.EndpointID == 0 ||
		o.SecurityIdentity == 0 {

		return errors.New("invalid network endpoint observation")
	}

	ip, err := netip.ParseAddr(o.IP)

	if err != nil ||
		ip.Zone() != "" ||
		!ip.IsGlobalUnicast() {

		return errors.New("invalid workload IP")
	}

	return nil
}

func verifyNetworkEndpoint(
	pod *corev1.Pod,
	endpoint *unstructured.Unstructured,
	o NetworkEndpointObservation,
	node string,
	observedAt time.Time,
) error {

	if pod == nil || endpoint == nil {
		return errors.New("missing workload or CiliumEndpoint")
	}

	if pod.Namespace != o.Namespace ||
		pod.Name != o.PodName ||
		pod.UID == "" ||
		pod.ResourceVersion == "" {

		return errors.New("Kubernetes pod identity mismatch")
	}

	if pod.DeletionTimestamp != nil ||
		pod.Status.Phase != corev1.PodRunning ||
		pod.Spec.HostNetwork {

		return errors.New("unsupported or inactive workload")
	}

	if pod.Spec.NodeName != node {
		return errors.New("workload node mismatch")
	}

	if pod.CreationTimestamp.IsZero() ||
		pod.CreationTimestamp.Time.After(observedAt) ||
		pod.Status.StartTime == nil ||
		pod.Status.StartTime.IsZero() ||
		pod.Status.StartTime.Time.After(observedAt) {

		return errors.New("observation predates workload lifecycle")
	}

	podIPMatched := false

	for _, ip := range pod.Status.PodIPs {

		if sameNetworkIP(ip.IP, o.IP) {
			podIPMatched = true
			break
		}
	}

	if !podIPMatched {
		return errors.New("Kubernetes Pod IP mismatch")
	}

	if endpoint.GetNamespace() != o.Namespace ||
		endpoint.GetName() != o.PodName ||
		endpoint.GetUID() == "" ||
		endpoint.GetResourceVersion() == "" ||
		endpoint.GetDeletionTimestamp() != nil {

		return errors.New("CiliumEndpoint identity mismatch")
	}

	created := endpoint.GetCreationTimestamp()

	if created.IsZero() ||
		created.Time.After(observedAt) ||
		created.Time.Before(pod.CreationTimestamp.Time) {

		return errors.New("CiliumEndpoint lifecycle mismatch")
	}

	owners := 0

	for _, ref := range endpoint.GetOwnerReferences() {

		if ref.Kind != "Pod" {
			continue
		}

		if ref.APIVersion != "v1" ||
			ref.Name != pod.Name ||
			ref.UID != pod.UID {

			return errors.New("CiliumEndpoint Pod ownership mismatch")
		}

		owners++
	}

	if owners != 1 {
		return errors.New("unique CiliumEndpoint Pod owner required")
	}

	id, found, err := unstructured.NestedInt64(
		endpoint.Object,
		"status",
		"id",
	)

	if err != nil ||
		!found ||
		id != int64(o.EndpointID) {

		return errors.New("Cilium endpoint ID mismatch")
	}

	identity, found, err := unstructured.NestedInt64(
		endpoint.Object,
		"status",
		"identity",
		"id",
	)

	if err != nil ||
		!found ||
		identity != int64(o.SecurityIdentity) {

		return errors.New("Cilium security identity mismatch")
	}

	state, _, err := unstructured.NestedString(
		endpoint.Object,
		"status",
		"state",
	)

	if err != nil || state != "ready" {
		return errors.New("CiliumEndpoint is not ready")
	}

	endpointNodeIP, _, err := unstructured.NestedString(
		endpoint.Object,
		"status",
		"networking",
		"node",
	)

	if err != nil ||
		!sameNetworkIP(endpointNodeIP, pod.Status.HostIP) {

		return errors.New("Cilium endpoint node IP mismatch")
	}

	addresses, found, err := unstructured.NestedSlice(
		endpoint.Object,
		"status",
		"networking",
		"addressing",
	)

	if err != nil || !found {
		return errors.New("Cilium endpoint addressing unavailable")
	}

	matched := false

	for _, address := range addresses {

		fields, ok := address.(map[string]interface{})

		if !ok {
			continue
		}

		for _, family := range []string{"ipv4", "ipv6"} {

			ip, ok := fields[family].(string)

			if ok && sameNetworkIP(ip, o.IP) {
				matched = true
			}
		}
	}

	if !matched {
		return errors.New("Cilium endpoint IP mismatch")
	}

	return nil
}

func (v *NetworkVerifier) resolveEndpoint(
	ctx context.Context,
	o NetworkEndpointObservation,
	node string,
	observedAt time.Time,
) (NetworkEndpointIdentity, error) {

	var empty NetworkEndpointIdentity

	pod, err := v.reader.GetPod(
		ctx,
		o.Namespace,
		o.PodName,
	)

	if err != nil {
		return empty, fmt.Errorf("read Kubernetes pod: %w", err)
	}

	endpoint, err := v.reader.GetCiliumEndpoint(
		ctx,
		o.Namespace,
		o.PodName,
	)

	if err != nil {
		return empty, fmt.Errorf("read CiliumEndpoint: %w", err)
	}

	if err := verifyNetworkEndpoint(
		pod,
		endpoint,
		o,
		node,
		observedAt,
	); err != nil {

		return empty, err
	}

	currentPod, err := v.reader.GetPod(
		ctx,
		o.Namespace,
		o.PodName,
	)

	if err != nil {
		return empty, err
	}

	currentEndpoint, err := v.reader.GetCiliumEndpoint(
		ctx,
		o.Namespace,
		o.PodName,
	)

	if err != nil {
		return empty, err
	}

	if currentPod == nil ||
		currentEndpoint == nil ||
		currentPod.UID != pod.UID ||
		currentPod.ResourceVersion != pod.ResourceVersion ||
		currentEndpoint.GetUID() != endpoint.GetUID() ||
		currentEndpoint.GetResourceVersion() != endpoint.GetResourceVersion() {

		return empty, ErrTargetChanged
	}

	return NetworkEndpointIdentity{
		Namespace:                     pod.Namespace,
		PodName:                       pod.Name,
		PodUID:                        string(pod.UID),
		PodResourceVersion:            pod.ResourceVersion,
		CiliumEndpointUID:             string(endpoint.GetUID()),
		CiliumEndpointResourceVersion: endpoint.GetResourceVersion(),
		NodeName:                      pod.Spec.NodeName,
		IP:                            o.IP,
		EndpointID:                    o.EndpointID,
		SecurityIdentity:              o.SecurityIdentity,
	}, nil
}

func (v *NetworkVerifier) Resolve(
	ctx context.Context,
	o NetworkObservation,
) (NetworkIdentity, error) {

	var empty NetworkIdentity

	if o.ClusterID != v.clusterID ||
		o.ClusterUID != v.systemNamespaceUID {

		return empty, ErrWrongCluster
	}

	if strings.TrimSpace(o.NodeName) == "" {
		return empty, errors.New("missing observing node")
	}

	if err := validateNetworkTime(
		o.ObservedAt,
		time.Now().UTC(),
	); err != nil {

		return empty, err
	}

	if err := validateEndpointObservation(o.Source); err != nil {
		return empty, fmt.Errorf("source: %w", err)
	}

	if err := validateEndpointObservation(o.Destination); err != nil {
		return empty, fmt.Errorf("destination: %w", err)
	}

	if o.Source.Namespace != o.Destination.Namespace {
		return empty, errors.New("cross-namespace flow unsupported")
	}

	namespace := o.Source.Namespace

	if _, allowed := v.allowedNamespaces[namespace]; !allowed {
		return empty, ErrNamespaceDenied
	}

	ctx, cancel := context.WithTimeout(
		ctx,
		8*time.Second,
	)

	defer cancel()

	system, err := v.reader.GetNamespace(
		ctx,
		"kube-system",
	)

	if err != nil {
		return empty, fmt.Errorf("verify network cluster: %w", err)
	}

	if system == nil ||
		system.Name != "kube-system" ||
		string(system.UID) != v.systemNamespaceUID ||
		system.DeletionTimestamp != nil {

		return empty, ErrWrongCluster
	}

	ns, err := v.reader.GetNamespace(ctx, namespace)

	if err != nil {
		return empty, fmt.Errorf("read network namespace: %w", err)
	}

	if ns == nil ||
		ns.Name != namespace ||
		ns.UID == "" ||
		ns.DeletionTimestamp != nil ||
		ns.Status.Phase != corev1.NamespaceActive ||
		ns.CreationTimestamp.IsZero() ||
		ns.CreationTimestamp.Time.After(o.ObservedAt) {

		return empty, ErrNamespaceInactive
	}

	source, err := v.resolveEndpoint(
		ctx,
		o.Source,
		o.NodeName,
		o.ObservedAt,
	)

	if err != nil {
		return empty, fmt.Errorf("resolve source endpoint: %w", err)
	}

	destination, err := v.resolveEndpoint(
		ctx,
		o.Destination,
		o.NodeName,
		o.ObservedAt,
	)

	if err != nil {
		return empty, fmt.Errorf("resolve destination endpoint: %w", err)
	}

	currentNS, err := v.reader.GetNamespace(ctx, namespace)

	if err != nil {
		return empty, err
	}

	if currentNS == nil ||
		currentNS.UID != ns.UID ||
		currentNS.DeletionTimestamp != nil ||
		currentNS.Status.Phase != corev1.NamespaceActive {

		return empty, ErrNamespaceInactive
	}

	verifiedAt := time.Now().UTC()

	if err := validateNetworkTime(
		o.ObservedAt,
		verifiedAt,
	); err != nil {

		return empty, err
	}

	return NetworkIdentity{
		ClusterID:      v.clusterID,
		ClusterUID:     v.systemNamespaceUID,
		NamespaceUID:   string(ns.UID),
		ObservedAt:     o.ObservedAt.UTC(),
		VerifiedAt:     verifiedAt,
		IdentityStatus: "current_endpoint_match",
		Source:         source,
		Destination:    destination,
	}, nil
}
