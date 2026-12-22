package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/identity"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/tee"
)

func newTEECmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "tee",
		Short:         "Confidential VM (AMD SEV-SNP) key bootstrap and public identity inspection",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.AddCommand(newTEEBootstrapCmd(), newTEEPubkeysCmd())
	return cmd
}

func newTEEBootstrapCmd() *cobra.Command {
	return &cobra.Command{
		Use:           "bootstrap",
		Short:         "Bootstrap/unseal in-TEE keys into ramfs and print ONLY public registration material",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := cfgFrom(cmd)
			log := logFrom(cmd)
			if !cfg.TEE.Enabled {
				return fmt.Errorf("tee.enabled is false in configuration")
			}
			_, sealer, err := tee.NewHardwareProvider(cfg.TEE)
			if err != nil {
				return err
			}
			summary, err := tee.Bootstrap(&cfg, log, sealer, "")
			if err != nil {
				return err
			}
			raw, err := json.MarshalIndent(summary, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
}

func newTEEPubkeysCmd() *cobra.Command {
	return &cobra.Command{
		Use:           "pubkeys",
		Short:         "Print public Builder identity keys (TLS SPKI hash, service pubkey, VRF pubkey) without exposing private keys",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := cfgFrom(cmd)
			sg, err := identity.LoadSigner(cfg.Identity)
			if err != nil {
				return err
			}
			builderAddr, err := identity.ResolveBuilderAddress(cfg.Identity, sg)
			if err != nil {
				return err
			}
			serviceSG, _, err := identity.LoadServiceSigner(cfg.Identity, sg)
			if err != nil {
				return err
			}
			out := tee.PublicIdentitySummary{
				ChainID:        cfg.Chain.ChainID,
				BuilderAddress: builderAddr,
			}
			if sg != nil {
				out.AccountPubKeyHex = hex.EncodeToString(sg.PubKeyCompressed())
			}
			if serviceSG != nil {
				out.ServiceAddress = serviceSG.Address()
				out.ServicePubKeyHex = hex.EncodeToString(serviceSG.PubKeyCompressed())
			}
			if nextSG, nextErr := identity.LoadNextServiceSigner(cfg.Identity); nextErr == nil && nextSG != nil {
				out.NextServiceAddress = nextSG.Address()
				out.NextServicePubKeyHex = hex.EncodeToString(nextSG.PubKeyCompressed())
			}
			if len(cfg.Identity.VRFKeyFiles) > 0 && strings.TrimSpace(cfg.Identity.VRFKeyPasswordFile) != "" {
				vrfKeys, vrfErr := dispatchdraw.LoadVRFKeys(cfg.Identity.VRFKeyFiles, cfg.Identity.VRFKeyPasswordFile)
				if vrfErr != nil {
					return vrfErr
				}
				latest := vrfKeys[len(vrfKeys)-1]
				out.VRFPubKeyHex = hex.EncodeToString(latest.Public().(ed25519.PublicKey))
				for i := range vrfKeys {
					clear(vrfKeys[i])
				}
			}
			forcedTLS := cfg.Ingress.TLS
			forcedTLS.Enabled = true
			if mat, tlsErr := ingresstls.Load(forcedTLS, cfg.DataDir); tlsErr == nil && mat.Enabled() {
				out.TLSPubKeyHash = mat.PubKeyHash
			}
			raw, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
}
