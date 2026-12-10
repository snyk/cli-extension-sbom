package flags

import "github.com/spf13/pflag"

const (
	FlagExperimental                 = "experimental"
	FlagUnmanaged                    = "unmanaged"
	FlagFile                         = "file"
	FlagFormat                       = "format"
	FlagAllProjects                  = "all-projects"
	FlagAllowIncompleteSBOM          = "allow-incomplete-sbom"
	FlagDetectionDepth               = "detection-depth"
	FlagPruneRepeatedSubDependencies = "prune-repeated-subdependencies"
	FlagExclude                      = "exclude"
	FlagName                         = "name"
	FlagVersion                      = "version"
	FlagDev                          = "dev"
	FlagMavenAggregateProject        = "maven-aggregate-project"
	FlagMavenSkipWrapper             = "maven-skip-wrapper" //nolint:gosec // Not a credential, this is a CLI flag name
	FlagScanUnmanaged                = "scan-unmanaged"
	FlagScanAllUnmanaged             = "scan-all-unmanaged"
	FlagSubProject                   = "sub-project"
	FlagGradleSubProject             = "gradle-sub-project"
	FlagGradleNormalizeDeps          = "gradle-normalize-deps"
	FlagGradleRefreshDependencies    = "gradle-refresh-dependencies"
	FlagAllSubProjects               = "all-sub-projects"
	FlagConfigurationMatching        = "configuration-matching"
	FlagConfigurationAttributes      = "configuration-attributes"
	FlagInitScript                   = "init-script"
	FlagYarnWorkspaces               = "yarn-workspaces"
	FlagPythonCommand                = "command"
	FlagPythonSkipUnresolved         = "skip-unresolved"
	FlagPythonPackageManager         = "package-manager"
	FlagNPMStrictOutOfSync           = "strict-out-of-sync"
	FlagSwiftCleanupBuildDir         = "swift-cleanup-build-dir"
	FlagNugetAssetsProjectName       = "assets-project-name"
	FlagNugetPkgsFolder              = "packages-folder"
	FlagUnmanagedMaxDepth            = "max-depth"
	FlagIncludeProvenance            = "include-provenance"

	// OS Flows flags.
	FlagReachability               = "reachability"
	FlagReachabilityFilter         = "reachability-filter"
	FlagSBOM                       = "sbom"
	FlagSourceDir                  = "source-dir"
	FlagRiskScoreThreshold         = "risk-score-threshold"
	FlagSeverityThreshold          = "severity-threshold"
	FlagGoModuleLevel              = "go-module-level"
	FlagPolicyPath                 = "policy-path"
	FlagRemoteRepoURL              = "remote-repo-url"
	FlagTargetReference            = "target-reference"
	FlagAssetName                  = "asset-name"
	FlagProjectName                = "project-name"
	FlagProjectEnvironment         = "project-environment"
	FlagProjectLifecycle           = "project-lifecycle"
	FlagProjectBusinessCriticality = "project-business-criticality"
	FlagProjectTags                = "project-tags"
	FlagTags                       = "tags"

	// FlagReport persists the test result as a monitored project (replaces `sbom monitor`).
	FlagReport = "report"

	// FlagMonitor persists the test result as a monitored project with recurring
	// (daily) retests. Forwarded to the os-flows test workflow.
	FlagMonitor = "monitor"
)

func GetSBOMCreateFlagSet() *pflag.FlagSet {
	flagSet := pflag.NewFlagSet("snyk-cli-extension-sbom", pflag.ExitOnError)

	flagSet.Bool(FlagExperimental, false, "Deprecated. Will be ignored.")
	flagSet.Bool(FlagUnmanaged, false, "For C/C++ only, scan all files for known open source dependencies and build an SBOM.")
	flagSet.Bool(FlagAllProjects, false, "Auto-detect all projects in the working directory (including Yarn workspaces).")
	flagSet.Bool(FlagAllowIncompleteSBOM, false, "When used with --all-projects, continue generating the SBOM even if some projects fail to resolve.")
	flagSet.Bool(FlagYarnWorkspaces, false, "Detect and scan Yarn Workspaces only when a lockfile is in the root.")
	flagSet.String(FlagExclude, "", "Can be used with --all-projects to indicate directory names and file names to exclude. Must be comma separated.")
	flagSet.String(FlagDetectionDepth, "", "Use with --all-projects to indicate how many subdirectories to search. "+
		"DEPTH must be a number, 1 or greater; zero (0) is the current directory.")
	flagSet.BoolP(FlagPruneRepeatedSubDependencies, "p", false, "Prune dependency trees, removing duplicate sub-dependencies.")
	flagSet.String(FlagFile, "", "Specify a package file.")
	flagSet.String(FlagName, "", "Specify a name for the collection of all projects in the working directory.")
	flagSet.String(FlagVersion, "", "Specify a version for the collection of all projects in the working directory.")
	flagSet.StringP(FlagFormat, "f", "", "Specify the SBOM output format. (cyclonedx1.4+json, cyclonedx1.4+xml, spdx2.3+json)")
	flagSet.Bool(FlagDev, false, "Include development-only dependencies. Applicable only for some package managers.")
	flagSet.Bool(FlagMavenAggregateProject, false, "Ensure all modules are resolvable by the Maven reactor.")
	flagSet.Bool(FlagMavenSkipWrapper, false, "Use system Maven instead of the Maven wrapper.")
	flagSet.Bool(FlagScanUnmanaged, false, "Specify an individual JAR, WAR, or AAR file.")
	flagSet.Bool(FlagScanAllUnmanaged, false, "Auto-detect Maven, JAR, WAR, and AAR files recursively from the current folder.")
	flagSet.String(FlagSubProject, "", "Name of Gradle sub-project to test.")
	flagSet.String(FlagGradleSubProject, "", "Name of Gradle sub-project to test.")
	flagSet.Bool(FlagGradleNormalizeDeps, false, "Normalize Gradle dependencies.")
	flagSet.Bool(FlagGradleRefreshDependencies, false,
		"Force Gradle to refresh dependencies so distribution URLs can be captured on a warm cache "+
			"(used with component metadata; forces network access).")
	// Undocumented: opt-in companion to component metadata, forwarded verbatim to
	// the depgraph workflow. Not part of the public SBOM flag surface.
	//nolint:errcheck // Can only fail if the flag above is unregistered; asserted in flags_test.go.
	_ = flagSet.MarkHidden(FlagGradleRefreshDependencies)
	flagSet.Bool(FlagAllSubProjects, false, "Test all sub-projects in a multi-project build.")
	flagSet.String(FlagNPMStrictOutOfSync, "true", "Prevent testing out-of-sync lockfiles.")
	flagSet.String(FlagSwiftCleanupBuildDir, "", "Use --swift-cleanup-build-dir=false to keep the Swift .build folder in each package folder.")
	if f := flagSet.Lookup(FlagSwiftCleanupBuildDir); f != nil {
		f.NoOptDefVal = "true"
	}
	flagSet.Bool(FlagNugetAssetsProjectName, false,
		"When you are monitoring a .NET project using NuGet PackageReference uses the project name in project.assets.json if found.")
	flagSet.String(FlagNugetPkgsFolder, "", "Specify a custom path to the packages folder when using NuGet.")
	flagSet.String(FlagConfigurationMatching, "", "Resolve dependencies using only configuration(s) that match the specified Java regular expression.")
	flagSet.String(FlagConfigurationAttributes, "", "Select certain values of configuration attributes to install and resolve dependencies.")
	flagSet.String(FlagInitScript, "", "Use for projects that contain a Gradle initialization script.")
	flagSet.String(FlagPythonCommand, "", "Indicate which specific Python commands to use based on the Python version.")
	flagSet.String(FlagPythonSkipUnresolved, "", "Skip Python packages that cannot be found in the environment.")
	flagSet.String(FlagPythonPackageManager, "", `Add --package-manager=pip to your command if the file name is not "requirements.txt".`)
	flagSet.Int(FlagUnmanagedMaxDepth, 0, "Specify the maximum level of archive extraction for unmanaged scanning.")
	flagSet.Bool(FlagIncludeProvenance, false, "Include checksums in purl to support package provenance.")
	flagSet.Bool(FlagGoModuleLevel, false, "Emit Go dependencies at the module level instead of per package.")

	return flagSet
}

func GetSBOMTestFlagSet() *pflag.FlagSet {
	flagSet := pflag.NewFlagSet("snyk-cli-extension-sbom-test", pflag.ExitOnError)

	flagSet.Bool(FlagExperimental, false, "Deprecated. Will be ignored.")
	flagSet.String(FlagFile, "", "Specify an SBOM file.")

	// Flags being forwarded to the os flows test.
	flagSet.Bool(FlagReachability, false, "Run reachability analysis on source code.")
	flagSet.String(FlagReachabilityFilter, "", "Report only findings with the specific reachability outcome e.g. 'reachable', 'no-path-found' or 'not-applicable'")
	flagSet.String(FlagSBOM, "", "Specify an SBOM file to be tested.")
	flagSet.String(FlagSourceDir, "", "Path of the directory containing the source code.")
	flagSet.Int(FlagRiskScoreThreshold, -1, "Include findings at or over this risk score threshold.")
	flagSet.String(FlagSeverityThreshold, "", "Report only findings at the specified level or higher.")

	// `--report` and the project-attribute flags that accompany it. When `--report` is set,
	// the test result is persisted as a monitored project (this replaces `snyk sbom monitor`).
	flagSet.Bool(FlagReport, false, "Share results with the Snyk Web UI, persisting them as a monitored project.")
	flagSet.Bool(FlagMonitor, false, "Monitor this project with recurring tests (daily retest frequency).")
	flagSet.String(FlagPolicyPath, "", "Manually pass a path to a .snyk policy file.")
	flagSet.String(FlagRemoteRepoURL, "", "Set or override the remote URL for the repository that you would like to monitor.")
	flagSet.String(FlagTargetReference, "", "Specify a reference that differentiates this project, for example, a branch name or version.")
	flagSet.String(FlagAssetName, "", "Set or override the asset (target) name when persisting results via --report or --monitor.")
	flagSet.String(FlagProjectName, "", "Specify a name for the project.")
	flagSet.String(FlagProjectEnvironment, "", "Set the project environment project attribute to one or more values (comma-separated).")
	flagSet.String(FlagProjectLifecycle, "", "Set the project lifecycle project attribute to one or more values (comma-separated).")
	flagSet.String(FlagProjectBusinessCriticality, "", "Set the project business criticality project attribute to one or more values (comma-separated).")
	flagSet.String(FlagProjectTags, "", `Set the project tags to one or more values (comma-separated key value pairs with an "=" separator).`)
	flagSet.String(FlagTags, "", "This is an alias for --project-tags.")

	return flagSet
}

func GetSBOMMonitorFlagSet() *pflag.FlagSet {
	flagSet := pflag.NewFlagSet("snyk-cli-extension-sbom-monitor", pflag.ExitOnError)

	flagSet.Bool(FlagExperimental, false, "Enable experimental sbom monitor command.")
	flagSet.String(FlagFile, "", "Specify a SBOM file.")
	flagSet.String(FlagPolicyPath, "", "Manually pass a path to a .snyk policy file.")
	flagSet.String(FlagRemoteRepoURL, "", "Set or override the remote URL for the repository that you would like to monitor.")
	flagSet.String(FlagTargetReference, "", "Specify a reference that differentiates this project, for example, a branch name or version.")

	return flagSet
}
