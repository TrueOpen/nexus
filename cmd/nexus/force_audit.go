package main

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/TrueOpen/nexus/internal/v1receipt"
)

// The force-audit subcommand is the operator's manual forced audit of V1 receipts (package A,
// v1.ops_force): the next N receipts of a Worker, or one task, carry ops_force_audit, within the
// budget per settlement period. Like drain it talks to the running daemon through
// <data_dir>/ops; the daemon applies the request within v1.ops_force.request_poll_seconds.
//
//	nexus force-audit --worker <operator> --count N
//	nexus force-audit --task <task id hex>
func newForceAuditCmd() *cobra.Command {
	var worker, task string
	var count uint64
	cmd := &cobra.Command{
		Use:           "force-audit",
		Short:         "Mark the next V1 receipts of a Worker (or one task) for a forced audit, within the period budget",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := cfgFrom(cmd)
			if !cfg.V1.OpsForce.Enabled {
				return errors.New("v1.ops_force.enabled is off in this configuration")
			}
			req := v1receipt.OpsForceRequest{Worker: worker, Count: count, TaskID: task}
			if err := v1receipt.ValidateOpsForceRequest(req); err != nil {
				return fmt.Errorf("give --worker <bech32> with --count in [1, %d], or --task <64 hex>: %w", v1receipt.MaxOpsForceCount, err)
			}
			path, err := v1receipt.WriteOpsForceRequest(cfg.DataDir, req, strconv.FormatInt(time.Now().UnixNano(), 10))
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "forced audit requested in %s; the daemon applies it within %d s\n", path, cfg.V1.OpsForce.RequestPoll())
			return nil
		},
	}
	cmd.Flags().StringVar(&worker, "worker", "", "Worker operator address")
	cmd.Flags().Uint64Var(&count, "count", 0, "how many of the Worker's next receipts")
	cmd.Flags().StringVar(&task, "task", "", "one task id (64 hex)")
	return cmd
}
