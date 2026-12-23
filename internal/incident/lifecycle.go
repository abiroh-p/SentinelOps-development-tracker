package incident

func CanTransition(from, to Status) bool {
	switch from {
	case StatusOpen:
		return to == StatusInvestigating ||
			to == StatusFalsePositive

	case StatusInvestigating:
		return to == StatusContained ||
			to == StatusResolved ||
			to == StatusFalsePositive

	case StatusContained:
		return to == StatusInvestigating ||
			to == StatusResolved

	case StatusResolved:
		return to == StatusInvestigating

	case StatusFalsePositive:
		return to == StatusInvestigating

	default:
		return false
	}
}
