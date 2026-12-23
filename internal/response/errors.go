package response

import "errors"

var (
	ErrPlanNotFound    = errors.New("response plan not found")
	ErrVersionConflict = errors.New("response plan version conflict")
	ErrPlanNotPending  = errors.New("response plan is not pending approval")
)
