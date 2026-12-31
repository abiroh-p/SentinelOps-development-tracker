package kube

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestAssetPostureInheritance(t *testing.T) {

	pod, _ := runtimeAssetTestFixture()

	uid := int64(10001)
	gid := int64(10001)
	nonRoot := true

	pod.Spec.SecurityContext =
		&corev1.PodSecurityContext{
			RunAsUser:    &uid,
			RunAsGroup:   &gid,
			RunAsNonRoot: &nonRoot,

			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			},
		}

	result := extractRuntimeSecurityConfiguration(
		pod,
		&pod.Spec.Containers[0],
	)

	if result.RunAsUser == nil ||
		*result.RunAsUser != 10001 {
		t.Fatal("Pod UID configuration was not inherited")
	}

	if result.RunAsGroup == nil ||
		*result.RunAsGroup != 10001 {
		t.Fatal("Pod GID configuration was not inherited")
	}

	if result.RunAsNonRoot == nil ||
		!*result.RunAsNonRoot {
		t.Fatal("non-root requirement was not inherited")
	}

	if result.SeccompProfile != "RuntimeDefault" ||
		result.SeccompSource != "pod" {
		t.Fatal("Pod seccomp profile was not inherited")
	}
}

func TestAssetPostureContainerOverride(t *testing.T) {

	pod, _ := runtimeAssetTestFixture()

	podUID := int64(10001)
	containerUID := int64(20001)

	pod.Spec.SecurityContext =
		&corev1.PodSecurityContext{
			RunAsUser: &podUID,

			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			},
		}

	pod.Spec.Containers[0].SecurityContext =
		&corev1.SecurityContext{
			RunAsUser: &containerUID,

			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeUnconfined,
			},

			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
			},
		}

	result := extractRuntimeSecurityConfiguration(
		pod,
		&pod.Spec.Containers[0],
	)

	if result.RunAsUser == nil ||
		*result.RunAsUser != 20001 {
		t.Fatal("container UID override was ignored")
	}

	if result.SeccompProfile != "Unconfined" ||
		result.SeccompSource != "container" {
		t.Fatal("container seccomp override was ignored")
	}

	if !result.CapabilitiesConfigured ||
		len(result.CapabilitiesDrop) != 1 ||
		result.CapabilitiesDrop[0] != "ALL" {
		t.Fatal("capability configuration was not extracted")
	}
}

func TestAssetPostureUnknownConfiguration(t *testing.T) {

	pod, _ := runtimeAssetTestFixture()

	result := extractRuntimeSecurityConfiguration(
		pod,
		&pod.Spec.Containers[0],
	)

	if result.RunAsUser != nil ||
		result.RunAsGroup != nil ||
		result.RunAsNonRoot != nil ||
		result.SeccompProfile != "unknown" ||
		result.CapabilitiesConfigured {

		t.Fatal("unspecified security configuration was inferred")
	}
}

func TestAssetPostureVolumeExposure(t *testing.T) {

	pod, _ := runtimeAssetTestFixture()

	pod.Spec.Volumes = []corev1.Volume{
		{
			Name: "host-test",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: "/tmp/sentinelops-lab",
				},
			},
		},
		{
			Name: "unused-host-volume",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: "/tmp/unused-lab",
				},
			},
		},
		{
			Name: "projected-token",
			VolumeSource: corev1.VolumeSource{
				Projected: &corev1.ProjectedVolumeSource{
					Sources: []corev1.VolumeProjection{
						{
							ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
								Path: "token",
							},
						},
					},
				},
			},
		},
	}

	pod.Spec.Containers[0].VolumeMounts =
		[]corev1.VolumeMount{
			{
				Name:     "host-test",
				ReadOnly: true,
			},
			{
				Name:     "projected-token",
				ReadOnly: true,
			},
		}

	result := extractRuntimeSecurityConfiguration(
		pod,
		&pod.Spec.Containers[0],
	)

	if len(result.HostPathMounts) != 1 ||
		result.HostPathMounts[0].VolumeName != "host-test" ||
		!result.HostPathMounts[0].ReadOnly {

		t.Fatal("hostPath exposure incorrectly extracted")
	}

	if len(result.ServiceAccountTokenMounts) != 1 ||
		result.ServiceAccountTokenMounts[0] != "projected-token" {

		t.Fatal("projected token mount was not identified")
	}
}
