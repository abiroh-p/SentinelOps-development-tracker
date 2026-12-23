package risk

type Criticality string

const (
	CriticalityUnknown  Criticality = "unknown"
	CriticalityLow      Criticality = "low"
	CriticalityMedium   Criticality = "medium"
	CriticalityHigh     Criticality = "high"
	CriticalityCritical Criticality = "critical"
)

type State string

const (
	StateUnknown State = "unknown"
	StateYes     State = "yes"
	StateNo      State = "no"
)

type AssetContext struct {
	Criticality    Criticality `json:"criticality"`
	Privileged     State       `json:"privileged"`
	PublicExposure State       `json:"public_exposure"`
	SensitiveData  State       `json:"sensitive_data"`
}

type Factor struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Reason string `json:"reason"`
}

type Assessment struct {
	FindingID      string   `json:"finding_id"`
	EventID        string   `json:"event_id"`
	ModelVersion   string   `json:"model_version"`
	Score          int      `json:"score"`
	RawScore       int      `json:"raw_score"`
	Level          string   `json:"level"`
	Factors        []Factor `json:"factors"`
	MissingContext []string `json:"missing_context"`
	Provisional    bool     `json:"provisional"`
}
