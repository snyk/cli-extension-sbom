package flags_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "github.com/snyk/cli-extension-sbom/internal/flags"
)

func TestGetSBOMTestFlagSet_HasMonitorFlag(t *testing.T) {
	fs := GetSBOMTestFlagSet()
	f := fs.Lookup(FlagMonitor)
	require.NotNil(t, f, "expected --monitor on the sbom test flag set")
	assert.Equal(t, "false", f.DefValue)
}

// The refresh flag is deliberately undocumented, and MarkHidden's error is discarded at
// the registration site. If the constant and the registration ever drift apart, the flag
// would silently show up in `snyk sbom` help, so assert both presence and hiddenness.
func TestGetSBOMCreateFlagSet_GradleRefreshDependenciesIsHidden(t *testing.T) {
	fs := GetSBOMCreateFlagSet()
	f := fs.Lookup(FlagGradleRefreshDependencies)
	require.NotNil(t, f, "expected --gradle-refresh-dependencies on the sbom create flag set")
	assert.Equal(t, "false", f.DefValue)
	assert.True(t, f.Hidden, "--gradle-refresh-dependencies must stay undocumented")
}

// cli-extension-dep-graph forwards the Swift build-folder opt-out to the legacy CLI
// only when the value is in the configuration it is invoked with (SCAS-1092).
func TestGetSBOMCreateFlagSet_SwiftCleanupBuildDirOptOut(t *testing.T) {
	fs := GetSBOMCreateFlagSet()
	require.NotNil(t, fs.Lookup(FlagSwiftCleanupBuildDir), "expected --swift-cleanup-build-dir on the sbom create flag set")
	require.NoError(t, fs.Parse([]string{"--swift-cleanup-build-dir=false"}))

	val, err := fs.GetString(FlagSwiftCleanupBuildDir)
	require.NoError(t, err)
	assert.Equal(t, "false", val)
}

func TestGetSBOMExportFlagSet(t *testing.T) {
	flagSet := GetSBOMCreateFlagSet()

	tc := []struct {
		flagName string
		isBool   bool
		expected interface{}
	}{
		{
			flagName: FlagExperimental,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagUnmanaged,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagAllProjects,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagAllowIncompleteSBOM,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagExclude,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagDetectionDepth,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagPruneRepeatedSubDependencies,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagFile,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagName,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagVersion,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagFormat,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagYarnWorkspaces,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagPythonCommand,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagPythonSkipUnresolved,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagPythonPackageManager,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagNPMStrictOutOfSync,
			isBool:   false,
			expected: "true",
		},
		{
			flagName: FlagNugetAssetsProjectName,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagNugetPkgsFolder,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagIncludeProvenance,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagMavenSkipWrapper,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagSwiftCleanupBuildDir,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagGoModuleLevel,
			isBool:   true,
			expected: false,
		},
	}

	for _, tt := range tc {
		t.Run(tt.flagName, func(t *testing.T) {
			var val interface{}
			var err error

			if tt.isBool {
				val, err = flagSet.GetBool(tt.flagName)
			} else {
				val, err = flagSet.GetString(tt.flagName)
			}

			assert.NoError(t, err)
			assert.Equal(t, tt.expected, val)
		})
	}
}

func TestGetSBOMTestFlagSet(t *testing.T) {
	flagSet := GetSBOMTestFlagSet()

	tc := []struct {
		flagName string
		isBool   bool
		isInt    bool
		expected interface{}
	}{
		{
			flagName: FlagExperimental,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagFile,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagReachability,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagReachabilityFilter,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagSourceDir,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagRiskScoreThreshold,
			isInt:    true,
			expected: -1,
		},
		{
			flagName: FlagSeverityThreshold,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagReport,
			isBool:   true,
			expected: false,
		},
		{
			flagName: FlagPolicyPath,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagRemoteRepoURL,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagTargetReference,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagAssetName,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagProjectName,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagProjectEnvironment,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagProjectLifecycle,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagProjectBusinessCriticality,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagProjectTags,
			isBool:   false,
			expected: "",
		},
		{
			flagName: FlagTags,
			isBool:   false,
			expected: "",
		},
	}

	for _, tt := range tc {
		t.Run(tt.flagName, func(t *testing.T) {
			var val interface{}
			var err error

			switch {
			case tt.isBool:
				val, err = flagSet.GetBool(tt.flagName)
			case tt.isInt:
				val, err = flagSet.GetInt(tt.flagName)
			default:
				val, err = flagSet.GetString(tt.flagName)
			}

			assert.NoError(t, err)
			assert.Equal(t, tt.expected, val)
		})
	}
}
