package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/abiroh-p/SentinelOps-development-tracker/internal/correlation"
	"github.com/abiroh-p/SentinelOps-development-tracker/internal/event"
)

func correlateAndPersist(
	ctx context.Context,
	tx pgx.Tx,
	e event.Event,
	scored []scoredFinding,
) error {
	relevant := false

	for _, item := range scored {
		f := item.finding

		if f.RuleVersion == "1.0" &&
			(f.RuleID == "SOP-001" ||
				f.RuleID == "SOP-002") {
			relevant = true
			break
		}
	}

	if !relevant || e.Workload == nil {
		return nil
	}

	if e.Outcome != event.OutcomeAllowed {
		return nil
	}

	identity := correlation.WorkloadIdentity{
		ClusterID:     e.ClusterID,
		Namespace:     e.Workload.Namespace,
		PodUID:        e.Workload.PodUID,
		ContainerName: e.Workload.ContainerName,
	}

	if identity.ClusterID == "" ||
		identity.Namespace == "" ||
		identity.PodUID == "" ||
		identity.ContainerName == "" {
		return nil
	}

	key, err := json.Marshal(identity)
	if err != nil {
		return err
	}

	_, err = tx.Exec(
		ctx,
		`SELECT pg_advisory_xact_lock(
			hashtextextended($1::text, 0)
		)`,
		string(key),
	)

	if err != nil {
		return fmt.Errorf(
			"acquire correlation lock: %w", err,
		)
	}

	evidence, err := loadCorrelationEvidence(
		ctx,
		tx,
		identity,
		e.Timestamp,
	)

	if err != nil {
		return err
	}

	candidates, err := correlation.Correlate(evidence)
	if err != nil {
		return fmt.Errorf(
			"correlate evidence: %w", err,
		)
	}

	for _, candidate := range candidates {
		if err := insertIncident(
			ctx,
			tx,
			candidate,
		); err != nil {
			return err
		}
	}

	return nil
}

func loadCorrelationEvidence(
	ctx context.Context,
	tx pgx.Tx,
	identity correlation.WorkloadIdentity,
	timestamp time.Time,
) ([]correlation.Evidence, error) {

	const query = `
		SELECT
			f.id,
			f.event_id,
			f.rule_id,
			f.rule_version,
			e.payload
		FROM detection_findings f
		JOIN security_events e
			ON e.id = f.event_id
		WHERE e.cluster_id = $1
		  AND e.payload #>> '{workload,namespace}' = $2
		  AND e.payload #>> '{workload,pod_uid}' = $3
		  AND e.payload #>> '{workload,container_name}' = $4
		  AND e.event_timestamp BETWEEN $5 AND $6
		  AND f.rule_id IN ('SOP-001', 'SOP-002')
		  AND f.rule_version = '1.0'
		ORDER BY e.event_timestamp, f.id
		LIMIT $7
	`

	window := correlation.TimeWindow + time.Microsecond

	rows, err := tx.Query(
		ctx,
		query,
		identity.ClusterID,
		identity.Namespace,
		identity.PodUID,
		identity.ContainerName,
		timestamp.Add(-window),
		timestamp.Add(window),
		correlation.MaxEvidence+1,
	)

	if err != nil {
		return nil, fmt.Errorf(
			"load correlation evidence: %w", err,
		)
	}

	defer rows.Close()

	evidence := make([]correlation.Evidence, 0)

	for rows.Next() {
		var item correlation.Evidence
		var payload []byte

		err := rows.Scan(
			&item.Finding.ID,
			&item.Finding.EventID,
			&item.Finding.RuleID,
			&item.Finding.RuleVersion,
			&payload,
		)

		if err != nil {
			return nil, err
		}

		if err := json.Unmarshal(
			payload,
			&item.Event,
		); err != nil {
			return nil, err
		}

		evidence = append(evidence, item)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return evidence, nil
}

func insertIncident(
	ctx context.Context,
	tx pgx.Tx,
	c correlation.Candidate,
) error {

	if len(c.FindingIDs) != 2 {
		return fmt.Errorf("invalid incident evidence count")
	}

	const query = `
		INSERT INTO incidents (
			id,
			correlation_rule_id,
			correlation_rule_version,
			anchor_finding_id,
			title,
			cluster_id,
			namespace,
			pod_uid,
			container_name,
			first_seen,
			last_seen
		)
		VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10, $11
		)
		ON CONFLICT (id) DO NOTHING
	`

	result, err := tx.Exec(
		ctx,
		query,
		c.ID,
		c.RuleID,
		c.RuleVersion,
		c.FindingIDs[1],
		c.Title,
		c.Workload.ClusterID,
		c.Workload.Namespace,
		c.Workload.PodUID,
		c.Workload.ContainerName,
		c.WindowStart,
		c.WindowEnd,
	)

	if err != nil {
		return fmt.Errorf(
			"insert incident: %w", err,
		)
	}

	if result.RowsAffected() == 0 {
		return nil
	}

	for i, findingID := range c.FindingIDs {
		_, err := tx.Exec(
			ctx,
			`INSERT INTO incident_findings (
				incident_id,
				finding_id,
				position
			)
			VALUES ($1, $2, $3)`,
			c.ID,
			findingID,
			i+1,
		)

		if err != nil {
			return fmt.Errorf(
				"insert incident evidence: %w", err,
			)
		}
	}

	return nil
}
