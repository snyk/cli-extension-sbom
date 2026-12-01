package sbomcreate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/rs/zerolog"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/configkeys"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-sbom/internal/constants"
	"github.com/snyk/cli-extension-sbom/internal/errors"
	"github.com/snyk/cli-extension-sbom/internal/flags"
	"github.com/snyk/cli-extension-sbom/internal/service"
	"github.com/snyk/cli-extension-sbom/internal/util"
)

var DepGraphWorkflowID = workflow.NewWorkflowIdentifier("depgraph")

type DepGraphResult struct {
	Name          string
	DepGraphBytes []json.RawMessage
	ScanErrors    []service.ScanError
}

func GetDepGraph(ictx workflow.InvocationContext) (*DepGraphResult, error) {
	engine := ictx.GetEngine()
	config := ictx.GetConfiguration()
	logger := ictx.GetEnhancedLogger()
	errFactory := errors.NewErrorFactory(logger)
	name := config.GetString(flags.FlagName)
	version := config.GetString(flags.FlagVersion)

	depGraphConfig := config.Clone()
	if err := applyDepGraphConfig(depGraphConfig, logger); err != nil {
		return nil, err
	}

	depGraphs, err := engine.InvokeWithConfig(DepGraphWorkflowID, depGraphConfig)
	if err != nil {
		return nil, errFactory.NewDepGraphWorkflowError(err)
	}

	depGraphsBytes := make([]json.RawMessage, 0, len(depGraphs))
	var scanErrors []service.ScanError
	for _, depGraph := range depGraphs {
		if errList := depGraph.GetErrorList(); len(errList) > 0 {
			subject := depGraph.GetContentLocation()
			for i := range errList {
				e := &errList[i]
				msg := e.Detail
				if msg == "" {
					msg = e.Title
				}
				scanErrors = append(scanErrors, service.ScanError{Subject: subject, Text: msg})
			}
			continue
		}
		depGraphBytes, err := getPayloadBytes(depGraph)
		if err != nil {
			return nil, errFactory.NewDepGraphWorkflowError(err)
		}
		depGraphsBytes = append(depGraphsBytes, depGraphBytes)
	}

	numGraphs := len(depGraphsBytes)
	logger.Printf("Generating documents for %d depgraph(s)\n", numGraphs)
	if numGraphs != 1 || len(scanErrors) > 0 {
		if name == "" {
			// Fall back to current working directory
			wd, err := os.Getwd()
			if err != nil {
				return nil, errFactory.IndeterminateWorkingDirectory(err)
			}
			name = filepath.Base(wd)
		}
		logger.Printf("Document subject: { Name: %q, Version: %q }\n", name, version)
	}

	return &DepGraphResult{
		Name:          name,
		DepGraphBytes: depGraphsBytes,
		ScanErrors:    scanErrors,
	}, nil
}

// applyDepGraphConfig applies the SBOM-specific overrides to the (already cloned)
// config used when invoking the depgraph workflow.
func applyDepGraphConfig(depGraphConfig configuration.Configuration, logger *zerolog.Logger) error {
	if depGraphConfig.GetBool(flags.FlagAllProjects) {
		depGraphConfig.Set(configkeys.FailFast, true)
	}

	if depGraphConfig.GetBool(flags.FlagAllowIncompleteSBOM) {
		depGraphConfig.Set(configkeys.FailFast, false)
		depGraphConfig.Set(configkeys.PrintOutputJSONLWithErrors, true)
	}

	// When the user requests pruning (-p) and the prune-effective-graph feature flag is enabled,
	// ask the depgraph workflow for the effective (pruned) graph so pruning is applied before the
	// graph is emitted. Otherwise the SBOM path receives the raw (unpruned) graph and -p is a no-op.
	if depGraphConfig.GetBool(constants.FeatureFlagSbomPruneEffectiveGraph) &&
		depGraphConfig.GetBool(flags.FlagPruneRepeatedSubDependencies) {
		if depGraphConfig.GetBool(flags.FlagAllowIncompleteSBOM) {
			// Request the effective graph while preserving the allow-incomplete (partial-failure) behavior.
			depGraphConfig.Set(configkeys.EffectiveGraphWithErrors, true)
		} else {
			depGraphConfig.Set(configkeys.EffectiveGraph, true)
		}
	}

	// Legacy projects in the depgraph workflow's SBOM resolution otherwise get
	// the pruned effective graph that `snyk test` needs. This keeps the graph
	// flags set above, so they match the standard path. The standard path
	// ignores the key.
	depGraphConfig.Set(configkeys.KeepCallerGraphMode, true)

	// Currently, we don't support dotnet runtime resolution for SBOMs.
	// This will come in a future release.
	depGraphConfig.Set(configkeys.DotnetRuntimeResolution, false)

	if depGraphConfig.GetBool(constants.FeatureFlagSbomIncludeComponentMetadata) {
		depGraphConfig.Set(configkeys.IncludeComponentMetadata, true)
	}

	useSCAPlugins, err := shouldUseSCAPlugins(depGraphConfig, logger)
	if err != nil {
		return err
	}
	if useSCAPlugins {
		depGraphConfig.Set(configkeys.UseSBOMResolution, true)
		depGraphConfig.Set(configkeys.ForceSingleGraph, true)
	}

	return nil
}

func getInputDirectories(config configuration.Configuration) ([]string, error) {
	inputDirs := config.GetStringSlice(configuration.INPUT_DIRECTORY)
	if len(inputDirs) == 0 {
		cwd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("failed to determine working directory: %w", err)
		}
		inputDirs = []string{cwd}
	}

	return inputDirs, nil
}

func shouldUseSCAPlugins(config configuration.Configuration, logger *zerolog.Logger) (bool, error) {
	inputDirs, err := getInputDirectories(config)
	if err != nil {
		return false, err
	}

	allProjects := config.GetBool(flags.FlagAllProjects)
	fileFlag := config.GetString(flags.FlagFile)

	// Check if uv support should trigger: first check if uv.lock exists and then check if the FF is enabled.
	uvLockExists := util.HasUvLockFileInAnyDir(inputDirs, fileFlag, allProjects, logger)
	if uvLockExists {
		ffUvCLI := config.GetBool(constants.FeatureFlagUvCLI)
		if ffUvCLI {
			logger.Println("uv support enabled and uv.lock found, using SCA plugin resolution in depgraph workflow")
			return true, nil
		} else {
			logger.Println("uv.lock found but uv feature flag disabled, using standard depgraph workflow")
		}
	} else {
		logger.Println("Invoking depgraph workflow")
	}

	return false, nil
}

func getPayloadBytes(data workflow.Data) ([]byte, error) {
	payload := data.GetPayload()
	bytes, ok := payload.([]byte)
	if !ok {
		return nil, fmt.Errorf("invalid payload type (want []byte, got %T)", payload)
	}
	return bytes, nil
}
