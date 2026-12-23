package execution

import "errors"

var (
	ErrInvalidLease = errors.New("invalid simulation job lease")
	ErrLeaseLost    = errors.New("simulation job lease lost")
)

type Lease struct {
	Job   Job    `json:"job"`
	Token string `json:"-"`
}
