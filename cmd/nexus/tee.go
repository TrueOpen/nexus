package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/TrueOpen/nexus/internal/builderreg"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/identity"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/tee"
)

type teeNonceReader interface {
	QueryCurrentServiceKey(ctx context.Context, participantType, operatorAddr string) (chaincli.ServiceKeyState, error)
	QueryVrfKey(ctx context.Context, participantType, operator string) (chaincli.VrfKey, error)
	Stop(ctx context.Context) error
}

var newTEENonceReader = func(log *slog.Logger, cfg config.ChainConfig) teeNonceReader {
	return chaincli.New(log, cfg)
}

var (
	newTEEHardwareProvider = tee.NewHardwareProvider
	teeMountsFileOverride  string
)

func resolveTEEKeyPathsForCLI(cfg *config.Config, log *slog.Logger) (bool, string, error) {
	var sealer tee.SealingKeyDeriver
	if strings.TrimSpace(cfg.TEE.SealFile) != "" {
		if _, s, err := newTEEHardwareProvider(cfg.TEE); err == nil {
			sealer = s
		}
	}
	return tee.ResolveExistingKeyPaths(cfg, log, sealer, teeMountsFileOverride)
}

type teeProofFlags struct {
	builderAddress   string
	serviceNonce     uint64
	nextServiceNonce uint64
	vrfNonce         uint64
	queryNonces      bool
}

func bindTEEProofFlags(cmd *cobra.Command, f *teeProofFlags) {
	cmd.Flags().StringVar(&f.builderAddress, "builder-address", "", "Cold Builder operator address override for registration proofs")
	cmd.Flags().Uint64Var(&f.serviceNonce, "service-nonce", 0, "Service key authorization nonce for service_key_proof_hex (default: 1, or queried via --query-nonces)")
	cmd.Flags().Uint64Var(&f.nextServiceNonce, "next-service-nonce", 0, "Next service key authorization nonce for next_service_key_proof_hex (default: service_nonce + 1)")
	cmd.Flags().Uint64Var(&f.vrfNonce, "vrf-nonce", 0, "VRF key authorization nonce for vrf_key_pop_hex (default: 1, or queried via --query-nonces)")
	cmd.Flags().BoolVar(&f.queryNonces, "query-nonces", false, "Query the authority chain gRPC read-only to determine current service and VRF authorization nonces")
}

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
	var flags teeProofFlags
	cmd := &cobra.Command{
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
			if override := strings.TrimSpace(flags.builderAddress); override != "" {
				cfg.Identity.BuilderAddress = override
			}
			if !cfg.TEE.GenerateAccountKey &&
				strings.TrimSpace(cfg.Identity.KeystoreFile) == "" &&
				strings.TrimSpace(cfg.Identity.PrivateKeyFile) == "" &&
				strings.TrimSpace(cfg.Identity.BuilderAddress) == "" {
				return fmt.Errorf("tee cold-operator mode (tee.generate_account_key=false) requires identity.builder_address (or --builder-address) set to your external cold operator address")
			}
			_, sealer, err := newTEEHardwareProvider(cfg.TEE)
			if err != nil {
				return err
			}
			summary, err := tee.Bootstrap(&cfg, log, sealer, teeMountsFileOverride)
			if err != nil {
				return err
			}
			if err := enrichSummaryWithCLIProofs(cmd.Context(), cfg, log, summary, flags); err != nil {
				return err
			}
			_ = tee.WritePublicIdentitySummaryFile(filepath.Join(cfg.TEE.EffectiveKeyDir(), "public_identity.json"), summary)
			raw, err := json.MarshalIndent(summary, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
	bindTEEProofFlags(cmd, &flags)
	return cmd
}

func newTEEPubkeysCmd() *cobra.Command {
	var flags teeProofFlags
	cmd := &cobra.Command{
		Use:           "pubkeys",
		Short:         "Print public Builder identity keys, proofs-of-possession, and unsigned registration payloads without exposing private keys",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := cfgFrom(cmd)
			log := logFrom(cmd)
			if override := strings.TrimSpace(flags.builderAddress); override != "" {
				cfg.Identity.BuilderAddress = override
			}
			var hwSealed bool
			var mountSummary string
			if cfg.TEE.Enabled {
				var err error
				hwSealed, mountSummary, err = resolveTEEKeyPathsForCLI(&cfg, log)
				if err != nil {
					return err
				}
			}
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
				ChainID:               cfg.Chain.ChainID,
				BuilderAddress:        builderAddr,
				HardwareSealedBundle:  hwSealed,
				ProtectedMountSummary: mountSummary,
			}
			if sg != nil {
				out.AccountPubKeyHex = hex.EncodeToString(sg.PubKeyCompressed())
			}
			if serviceSG != nil {
				out.ServiceAddress = serviceSG.Address()
				out.ServicePubKeyHex = hex.EncodeToString(serviceSG.PubKeyCompressed())
			}
			nextSG, nextErr := identity.LoadNextServiceSigner(cfg.Identity)
			if nextErr != nil {
				return nextErr
			}
			if nextSG != nil {
				out.NextServiceAddress = nextSG.Address()
				out.NextServicePubKeyHex = hex.EncodeToString(nextSG.PubKeyCompressed())
			}

			var activeVRFPriv ed25519.PrivateKey
			if len(cfg.Identity.VRFKeyFiles) > 0 && strings.TrimSpace(cfg.Identity.VRFKeyPasswordFile) != "" {
				vrfKeys, vrfErr := dispatchdraw.LoadVRFKeys(cfg.Identity.VRFKeyFiles, cfg.Identity.VRFKeyPasswordFile)
				if vrfErr != nil {
					return vrfErr
				}
				defer func() {
					for i := range vrfKeys {
						clear(vrfKeys[i])
					}
				}()
				// Use the newest configured VRF key for registration PoP (matching `builder register-vrf-key`).
				activeVRFPriv = vrfKeys[len(vrfKeys)-1]
				out.VRFPubKeyHex = hex.EncodeToString(activeVRFPriv.Public().(ed25519.PublicKey))
			}

			forcedTLS := cfg.Ingress.TLS
			forcedTLS.Enabled = true
			if mat, tlsErr := ingresstls.Load(forcedTLS, cfg.DataDir); tlsErr == nil && mat.Enabled() {
				out.TLSPubKeyHash = mat.PubKeyHash
			}

			if out.BuilderAddress != "" {
				nonces, endpoints, err := resolveCLIProofInputs(cmd.Context(), cfg, log, out.BuilderAddress, out.ServicePubKeyHex, out.VRFPubKeyHex, out.TLSPubKeyHash, flags)
				if err != nil {
					return err
				}
				if err := tee.PopulateSummaryProofs(cfg, &out, serviceSG, nextSG, activeVRFPriv, nonces, endpoints); err != nil {
					return err
				}
			}

			raw, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}
	bindTEEProofFlags(cmd, &flags)
	return cmd
}

func enrichSummaryWithCLIProofs(ctx context.Context, cfg config.Config, log *slog.Logger, summary *tee.PublicIdentitySummary, flags teeProofFlags) error {
	if summary == nil || strings.TrimSpace(summary.BuilderAddress) == "" {
		return nil
	}
	sg, err := identity.LoadSigner(cfg.Identity)
	if err != nil {
		return err
	}
	serviceSG, _, err := identity.LoadServiceSigner(cfg.Identity, sg)
	if err != nil {
		return err
	}
	nextSG, err := identity.LoadNextServiceSigner(cfg.Identity)
	if err != nil {
		return err
	}
	var activeVRFPriv ed25519.PrivateKey
	if len(cfg.Identity.VRFKeyFiles) > 0 && strings.TrimSpace(cfg.Identity.VRFKeyPasswordFile) != "" {
		vrfKeys, vrfErr := dispatchdraw.LoadVRFKeys(cfg.Identity.VRFKeyFiles, cfg.Identity.VRFKeyPasswordFile)
		if vrfErr != nil {
			return vrfErr
		}
		defer func() {
			for i := range vrfKeys {
				clear(vrfKeys[i])
			}
		}()
		activeVRFPriv = vrfKeys[len(vrfKeys)-1]
	}
	nonces, endpoints, err := resolveCLIProofInputs(ctx, cfg, log, summary.BuilderAddress, summary.ServicePubKeyHex, summary.VRFPubKeyHex, summary.TLSPubKeyHash, flags)
	if err != nil {
		return err
	}
	return tee.PopulateSummaryProofs(cfg, summary, serviceSG, nextSG, activeVRFPriv, nonces, endpoints)
}

func resolveCLIProofInputs(
	ctx context.Context,
	cfg config.Config,
	log *slog.Logger,
	builderAddr, localSvcPubHex, localVRFPubHex, tlsPubKeyHash string,
	flags teeProofFlags,
) (tee.RegistrationProofNonces, []tee.PublicServiceEndpoint, error) {
	nonces := tee.RegistrationProofNonces{
		ServiceNonce:     flags.serviceNonce,
		NextServiceNonce: flags.nextServiceNonce,
		VRFNonce:         flags.vrfNonce,
	}
	if flags.queryNonces {
		authority, err := cfg.BuilderAuthority()
		if err != nil {
			return tee.RegistrationProofNonces{}, nil, err
		}
		if strings.TrimSpace(authority.Chain.GRPCAddr) == "" {
			return tee.RegistrationProofNonces{}, nil, fmt.Errorf("--query-nonces requires chain.grpc_addr (or hub.grpc_addr when hub.enabled=true)")
		}
		reader := newTEENonceReader(log, authority.Chain)
		defer func() { _ = reader.Stop(context.Background()) }()

		qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		svcState, svcErr := reader.QueryCurrentServiceKey(qCtx, servicekey.ParticipantBuilder, builderAddr)
		switch {
		case errors.Is(svcErr, chaincli.ErrNotFound):
			if nonces.ServiceNonce == 0 {
				nonces.ServiceNonce = 1
			}
		case svcErr != nil:
			return tee.RegistrationProofNonces{}, nil, fmt.Errorf("query on-chain current service key for %s: %w", builderAddr, svcErr)
		default:
			if svcState.AuthorizationNonce == math.MaxUint64 {
				return tee.RegistrationProofNonces{}, nil, fmt.Errorf("on-chain service authorization nonce exhausted for %s", builderAddr)
			}
			nonces.OnChainCurrentServiceNonce = svcState.AuthorizationNonce
			nonces.OnChainServicePubKeyHex = svcState.ServicePubKey
			if nonces.ServiceNonce == 0 {
				if strings.EqualFold(svcState.ServicePubKey, localSvcPubHex) {
					nonces.ServiceNonce = svcState.AuthorizationNonce
				} else {
					nonces.ServiceNonce = 1
				}
			}
		}

		vrfState, vrfErr := reader.QueryVrfKey(qCtx, servicekey.ParticipantBuilder, builderAddr)
		switch {
		case errors.Is(vrfErr, chaincli.ErrNotFound):
			if nonces.VRFNonce == 0 {
				nonces.VRFNonce = 1
			}
		case vrfErr != nil:
			return tee.RegistrationProofNonces{}, nil, fmt.Errorf("query on-chain VRF key for %s: %w", builderAddr, vrfErr)
		default:
			if nonces.VRFNonce == 0 {
				pendingHex := hex.EncodeToString(vrfState.PendingPubKey)
				activeHex := hex.EncodeToString(vrfState.ActivePubKey)
				switch {
				case localVRFPubHex != "" && (strings.EqualFold(pendingHex, localVRFPubHex) || (pendingHex == "" && strings.EqualFold(activeHex, localVRFPubHex))):
					nonces.VRFNonce = vrfState.AuthorizationNonce
				case vrfState.AuthorizationNonce == math.MaxUint64:
					return tee.RegistrationProofNonces{}, nil, fmt.Errorf("on-chain VRF authorization nonce exhausted for %s", builderAddr)
				default:
					nonces.VRFNonce = vrfState.AuthorizationNonce + 1
				}
			}
		}
	}

	var pubEndpoints []tee.PublicServiceEndpoint
	if eps, epErr := builderreg.ServiceEndpoints(cfg.Identity, tlsPubKeyHash); epErr == nil {
		pubEndpoints = make([]tee.PublicServiceEndpoint, 0, len(eps))
		for _, ep := range eps {
			pubEndpoints = append(pubEndpoints, tee.PublicServiceEndpoint{
				Kind:            ep.Kind.String(),
				URI:             ep.URI,
				ProtocolVersion: ep.ProtocolVersion,
				TLSPubKeyHash:   ep.TLSPubKeyHash,
			})
		}
	}
	return nonces, pubEndpoints, nil
}
