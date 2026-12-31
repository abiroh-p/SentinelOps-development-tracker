package kube

import (
	"sort"

	corev1 "k8s.io/api/core/v1"
)

type RuntimeHostPathMount struct {
	VolumeName string `json:"volume_name"`
	ReadOnly   bool   `json:"read_only"`
}

type RuntimeSecurityConfiguration struct {
	RunAsUser    *int64 `json:"run_as_user"`
	RunAsGroup   *int64 `json:"run_as_group"`
	RunAsNonRoot *bool  `json:"run_as_non_root"`

	SeccompProfile string `json:"seccomp_profile"`
	SeccompSource  string `json:"seccomp_source"`

	CapabilitiesConfigured bool     `json:"capabilities_configured"`
	CapabilitiesAdd        []string `json:"capabilities_add"`
	CapabilitiesDrop       []string `json:"capabilities_drop"`

	HostPathMounts  []RuntimeHostPathMount `json:"host_path_mounts"`
	HostPathDevices []string               `json:"host_path_devices"`

	ServiceAccountTokenMounts []string `json:"service_account_token_mounts"`
}

func extractRuntimeSecurityConfiguration(
	pod *corev1.Pod,
	container *corev1.Container,
) RuntimeSecurityConfiguration {

	result := RuntimeSecurityConfiguration{
		SeccompProfile: "unknown",
		SeccompSource:  "unspecified",

		CapabilitiesAdd:  []string{},
		CapabilitiesDrop: []string{},

		HostPathMounts:  []RuntimeHostPathMount{},
		HostPathDevices: []string{},

		ServiceAccountTokenMounts: []string{},
	}

	// Apply Pod-level configuration first.

	if sc := pod.Spec.SecurityContext; sc != nil {

		result.RunAsUser = sc.RunAsUser
		result.RunAsGroup = sc.RunAsGroup
		result.RunAsNonRoot = sc.RunAsNonRoot

		if sc.SeccompProfile != nil {
			result.SeccompProfile = string(
				sc.SeccompProfile.Type,
			)
			result.SeccompSource = "pod"
		}
	}

	// Apply container-specific overrides.

	if sc := container.SecurityContext; sc != nil {

		if sc.RunAsUser != nil {
			result.RunAsUser = sc.RunAsUser
		}

		if sc.RunAsGroup != nil {
			result.RunAsGroup = sc.RunAsGroup
		}

		if sc.RunAsNonRoot != nil {
			result.RunAsNonRoot = sc.RunAsNonRoot
		}

		if sc.SeccompProfile != nil {
			result.SeccompProfile = string(
				sc.SeccompProfile.Type,
			)
			result.SeccompSource = "container"
		}

		if sc.Capabilities != nil {

			result.CapabilitiesConfigured = true

			for _, capability := range sc.Capabilities.Add {
				result.CapabilitiesAdd = append(
					result.CapabilitiesAdd,
					string(capability),
				)
			}

			for _, capability := range sc.Capabilities.Drop {
				result.CapabilitiesDrop = append(
					result.CapabilitiesDrop,
					string(capability),
				)
			}
		}
	}

	hostPathVolumes := make(map[string]bool)
	tokenVolumes := make(map[string]bool)

	for _, volume := range pod.Spec.Volumes {

		if volume.HostPath != nil {
			hostPathVolumes[volume.Name] = true
		}

		if volume.Projected != nil {

			for _, source := range volume.Projected.Sources {

				if source.ServiceAccountToken != nil {
					tokenVolumes[volume.Name] = true
				}
			}
		}
	}

	// Capture only references used by the selected container.

	for _, mount := range container.VolumeMounts {

		if hostPathVolumes[mount.Name] {
			result.HostPathMounts = append(
				result.HostPathMounts,
				RuntimeHostPathMount{
					VolumeName: mount.Name,
					ReadOnly:   mount.ReadOnly,
				},
			)
		}

		if tokenVolumes[mount.Name] {
			result.ServiceAccountTokenMounts = append(
				result.ServiceAccountTokenMounts,
				mount.Name,
			)
		}
	}

	for _, device := range container.VolumeDevices {
		if hostPathVolumes[device.Name] {
			result.HostPathDevices = append(
				result.HostPathDevices,
				device.Name,
			)
		}
	}

	sort.Strings(result.CapabilitiesAdd)
	sort.Strings(result.CapabilitiesDrop)
	sort.Strings(result.HostPathDevices)
	sort.Strings(result.ServiceAccountTokenMounts)

	sort.Slice(result.HostPathMounts, func(i, j int) bool {
		a := result.HostPathMounts[i]
		b := result.HostPathMounts[j]

		if a.VolumeName != b.VolumeName {
			return a.VolumeName < b.VolumeName
		}

		return !a.ReadOnly && b.ReadOnly
	})

	return result
}
