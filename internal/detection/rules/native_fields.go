package rules

func nativeAttributeKey(field string) (string, bool) {
	switch field {
	case "attributes.policy_name",
		"attributes.policy_action",
		"attributes.source_stream",
		"attributes.provenance",
		"attributes.identity_status",
		"attributes.sensor_authentication",
		"attributes.syscall":

		return field[len("attributes."):], true

	default:
		return "", false
	}
}
