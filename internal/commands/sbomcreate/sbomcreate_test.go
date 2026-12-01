package sbomcreate_test

import (
	_ "embed"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/snyk/cli-extension-dep-graph/v2/pkg/configkeys"
	"github.com/snyk/error-catalog-golang-public/snyk"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/cli-extension-sbom/internal/commands/sbomcreate"
	"github.com/snyk/cli-extension-sbom/internal/commands/sbomtest"
	"github.com/snyk/cli-extension-sbom/internal/constants"
	"github.com/snyk/cli-extension-sbom/internal/flags"
	svcmocks "github.com/snyk/cli-extension-sbom/internal/mocks"
	"github.com/snyk/cli-extension-sbom/internal/service"
	"github.com/snyk/cli-extension-sbom/pkg/sbom"
)

//go:embed testdata/cyclonedx_document.json
var expectedSBOM []byte

//go:embed testdata/depgraph.json
var depGraphData []byte

func TestInit(t *testing.T) {
	c := configuration.New()
	e := workflow.NewWorkFlowEngine(c)

	err := e.Init()
	assert.NoError(t, err)

	err = sbom.Init(e)
	assert.NoError(t, err)

	assertWorkflowExists(t, e, sbomcreate.WorkflowID)
	assertWorkflowExists(t, e, sbomtest.WorkflowID)
}

func TestSBOMWorkflow_Success(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockResponse := svcmocks.NewMockResponse("application/vnd.cyclonedx+json", expectedSBOM, http.StatusOK)
	mockSBOMService := svcmocks.NewMockSBOMService(mockResponse)
	defer mockSBOMService.Close()
	mockICTX := mockInvocationContext(t, ctrl, mockSBOMService.URL, nil)

	results, err := sbomcreate.SBOMWorkflow(mockICTX, []workflow.Data{})

	assert.NoError(t, err)
	assert.Len(t, results, 1)
	assert.NotNil(t, results[0])
	sbomBytes, ok := results[0].GetPayload().([]byte)
	assert.True(t, ok)
	assert.Equal(t, string(expectedSBOM), string(sbomBytes))
}

func TestSBOMWorkflow_GoModuleLevel(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockResponse := svcmocks.NewMockResponse("application/vnd.cyclonedx+json", expectedSBOM, http.StatusOK)
	mockSBOMService := svcmocks.NewMockSBOMService(mockResponse, func(r *http.Request) {
		assert.Equal(t, "true", r.URL.Query().Get("go_module_level"))
	})
	defer mockSBOMService.Close()
	mockICTX := mockInvocationContext(t, ctrl, mockSBOMService.URL, nil)
	mockICTX.GetConfiguration().Set(flags.FlagGoModuleLevel, true)

	_, err := sbomcreate.SBOMWorkflow(mockICTX, []workflow.Data{})

	assert.NoError(t, err)
}

func TestSBOMWorkflow_EmptyFormat(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockICTX := mockInvocationContext(t, ctrl, "", nil)
	mockICTX.GetConfiguration().Set("format", "")

	_, err := sbomcreate.SBOMWorkflow(mockICTX, []workflow.Data{})

	assert.ErrorContains(t, err, "Must set `--format` flag to specify an SBOM format.")
}

func TestSBOMWorkflow_InvalidFormat(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockICTX := mockInvocationContext(t, ctrl, "", nil)
	mockICTX.GetConfiguration().Set("format", "cyclonedx+json")

	_, err := sbomcreate.SBOMWorkflow(mockICTX, []workflow.Data{})

	assert.ErrorContains(t, err, "The format provided (cyclonedx+json) is not one of the available formats. "+
		"Available formats are: cyclonedx1.4+json, cyclonedx1.4+xml, cyclonedx1.5+json, cyclonedx1.5+xml, cyclonedx1.6+json, cyclonedx1.6+xml, spdx2.3+json")
}

func TestSBOMWorkflow_NoOrgID(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockLogger := zerolog.New(io.Discard)
	expectedErr := snyk.NewUnauthorisedError("failed to determine org")

	mockConfig := mocks.NewMockConfiguration(ctrl)
	mockConfig.EXPECT().GetString(flags.FlagFormat).Return("cyclonedx1.4+json")
	mockConfig.EXPECT().GetString(flags.FlagVersion).Return("0.0.0")
	mockConfig.EXPECT().GetBool(flags.FlagGoModuleLevel).Return(false)
	mockConfig.EXPECT().GetStringWithError(configuration.ORGANIZATION).Return("", expectedErr)

	mockICTX := mocks.NewMockInvocationContext(ctrl)
	mockICTX.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
	mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

	_, err := sbomcreate.SBOMWorkflow(mockICTX, []workflow.Data{})

	assert.Equal(t, expectedErr, err, "expected error from GetStringWithError to be propagated")
}

func TestSBOMWorkflow_InvalidPayload(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockEngine := newMockEngine(
		ctrl,
		[]workflow.Data{workflow.NewData(workflow.NewTypeIdentifier(sbomcreate.DepGraphWorkflowID, "cyclonedx"), "application/json", nil)},
		nil,
	)
	mockICTX := mockInvocationContext(t, ctrl, "", mockEngine)

	_, err := sbomcreate.SBOMWorkflow(mockICTX, nil)

	assert.ErrorContains(t, err, "An error occurred while running the underlying analysis needed to generate the SBOM.")
}

func TestSBOMWorkflow_DepGraphError(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockEngine := newMockEngine(ctrl, nil, errors.New("error during composition analysis"))
	mockICTX := mockInvocationContext(t, ctrl, "", mockEngine)

	_, err := sbomcreate.SBOMWorkflow(mockICTX, []workflow.Data{})

	assert.ErrorContains(t, err, "An error occurred while running the underlying analysis needed to generate the SBOM.")
}

func TestSBOMWorkflow_MultipleDepGraphs(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockResponse := svcmocks.NewMockResponse("application/vnd.cyclonedx+json", []byte("{}"), http.StatusOK)
	mockSBOMService := svcmocks.NewMockSBOMService(mockResponse, func(r *http.Request) {
		body, err := io.ReadAll(r.Body)
		defer r.Body.Close() //nolint:errcheck // Test cleanup, error can be safely ignored
		require.NoError(t, err)
		assert.JSONEq(t, `{"depGraphs":[{"pkgManager":{"name":"npm"}},{"pkgManager":{"name":"nuget"}}],`+
			`"subject":{"name":"goof","version":"0.0.0"},`+
			`"tools":[{"name":"test-app","vendor":"Snyk","version":"1.2.3"}]}`,
			string(body))
	})
	defer mockSBOMService.Close()
	mockEngine := newMockEngine(ctrl, []workflow.Data{
		newDepGraphData(t, []byte(`{"pkgManager":{"name":"npm"}}`)),
		newDepGraphData(t, []byte(`{"pkgManager":{"name":"nuget"}}`)),
	}, nil)
	mockICTX := mockInvocationContext(t, ctrl, mockSBOMService.URL, mockEngine)

	results, err := sbomcreate.SBOMWorkflow(mockICTX, []workflow.Data{})

	require.NoError(t, err)
	assert.Len(t, results, 1)
	assert.NotNil(t, results[0])
	sbomBytes, ok := results[0].GetPayload().([]byte)
	assert.True(t, ok)
	assert.JSONEq(t, "{}", string(sbomBytes))
}

func TestSBOMWorkflow_MergeSubject_DefaultNameToCurrentFolder(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	expectedFolderName := "sbomcreate"

	mockResponse := svcmocks.NewMockResponse("application/vnd.cyclonedx+json", []byte("{}"), http.StatusOK)
	mockSBOMService := svcmocks.NewMockSBOMService(mockResponse, func(r *http.Request) {
		body, err := io.ReadAll(r.Body)
		defer r.Body.Close() //nolint:errcheck // Test cleanup, error can be safely ignored
		require.NoError(t, err)
		assert.JSONEq(t, `{"depGraphs":[{},{}],"subject":{"name":"`+expectedFolderName+`","version":""},`+
			`"tools":[{"name":"test-app","vendor":"Snyk","version":"1.2.3"}]}`,
			string(body),
			"Fall back to working directory name.")
	})
	defer mockSBOMService.Close()
	mockEngine := newMockEngine(ctrl, []workflow.Data{newDepGraphData(t, []byte(`{}`)), newDepGraphData(t, []byte(`{}`))}, nil)
	mockICTX := mockInvocationContext(t, ctrl, mockSBOMService.URL, mockEngine)
	mockICTX.GetConfiguration().Set("name", "")
	mockICTX.GetConfiguration().Set("version", "")

	_, err := sbomcreate.SBOMWorkflow(mockICTX, []workflow.Data{})
	require.NoError(t, err)
}

func TestSBOMWorkflow_MergeSubject(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockResponse := svcmocks.NewMockResponse("application/vnd.cyclonedx+json", []byte("{}"), http.StatusOK)
	mockSBOMService := svcmocks.NewMockSBOMService(mockResponse, func(r *http.Request) {
		body, err := io.ReadAll(r.Body)
		defer r.Body.Close() //nolint:errcheck // Test cleanup, error can be safely ignored
		require.NoError(t, err)
		assert.JSONEq(t, `{"depGraphs":[{},{}],"subject":{"name":"myDepGraph","version":""},`+
			`"tools":[{"name":"test-app","vendor":"Snyk","version":"1.2.3"}]}`,
			string(body),
			"Fall back to working directory name.")
	})
	defer mockSBOMService.Close()
	mockEngine := newMockEngine(ctrl, []workflow.Data{newDepGraphData(t, []byte(`{}`)), newDepGraphData(t, []byte(`{}`))}, nil)
	mockICTX := mockInvocationContext(t, ctrl, mockSBOMService.URL, mockEngine)
	mockICTX.GetConfiguration().Set("name", "myDepGraph")
	mockICTX.GetConfiguration().Set("version", "")

	_, err := sbomcreate.SBOMWorkflow(mockICTX, []workflow.Data{})
	require.NoError(t, err)
}

func mockInvocationContext(
	t *testing.T,
	ctrl *gomock.Controller,
	sbomServiceURL string,
	mockEngine *mocks.MockEngine,
) workflow.InvocationContext {
	t.Helper()

	mockLogger := zerolog.New(io.Discard)

	mockConfig := configuration.New()
	mockConfig.Set(configuration.AUTHENTICATION_TOKEN, "<SOME API TOKEN>")
	mockConfig.Set(configuration.ORGANIZATION, "6277734c-fc84-4c74-9662-33d46ec66c53")
	mockConfig.Set(configuration.API_URL, sbomServiceURL)
	mockConfig.Set("format", "cyclonedx1.4+json")
	mockConfig.Set("name", "goof")
	mockConfig.Set("version", "0.0.0")

	mockRuntimeInfo := runtimeinfo.New(
		runtimeinfo.WithName("test-app"),
		runtimeinfo.WithVersion("1.2.3"))

	if mockEngine == nil {
		mockEngine = newMockEngine(
			ctrl,
			[]workflow.Data{newDepGraphData(t, depGraphData)},
			nil,
		)
	}

	ictx := mocks.NewMockInvocationContext(ctrl)
	ictx.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
	ictx.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
	ictx.EXPECT().GetNetworkAccess().Return(networking.NewNetworkAccess(mockConfig)).AnyTimes()
	ictx.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()
	ictx.EXPECT().GetRuntimeInfo().Return(mockRuntimeInfo).AnyTimes()
	ictx.EXPECT().GetAnalytics().Return(analytics.New()).AnyTimes()

	return ictx
}

func newMockEngine(ctrl *gomock.Controller, result []workflow.Data, err error) *mocks.MockEngine {
	mockEngine := mocks.NewMockEngine(ctrl)

	mockEngine.
		EXPECT().
		InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
		Return(result, err).
		AnyTimes()

	return mockEngine
}

func newDepGraphData(t *testing.T, bts []byte) workflow.Data {
	t.Helper()

	return workflow.NewData(
		workflow.NewTypeIdentifier(sbomcreate.DepGraphWorkflowID, "cyclonedx"),
		"application/json",
		bts,
	)
}

func assertWorkflowExists(t *testing.T, e workflow.Engine, id *url.URL) {
	t.Helper()

	wflw, ok := e.GetWorkflow(id)
	assert.True(t, ok)
	assert.NotNil(t, wflw)
}

func newDepGraphDataWithError(t *testing.T, path string, err *snyk_errors.Error) workflow.Data {
	t.Helper()
	d := workflow.NewData(
		workflow.NewTypeIdentifier(sbomcreate.DepGraphWorkflowID, "cyclonedx"),
		"application/json",
		[]byte(`{}`),
	)
	impl, ok := d.(*workflow.DataImpl)
	require.True(t, ok)
	impl.SetContentLocation(path)
	impl.AddError(*err)
	return d
}

func TestGetDepGraph_PartialSuccess(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	successData := newDepGraphData(t, []byte(`{"pkgManager":{"name":"npm"}}`))
	errorData := newDepGraphDataWithError(t, "project2/pom.xml", &snyk_errors.Error{
		Title:  "failed to resolve",
		Detail: "missing lockfile",
	})

	mockEngine := mocks.NewMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
		Return([]workflow.Data{successData, errorData}, nil).
		Times(1)

	mockLogger := zerolog.New(io.Discard)
	mockConfig := configuration.New()
	mockConfig.Set("name", "my-repo")

	mockICTX := mocks.NewMockInvocationContext(ctrl)
	mockICTX.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
	mockICTX.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
	mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

	result, err := sbomcreate.GetDepGraph(mockICTX)
	require.NoError(t, err)
	assert.Len(t, result.DepGraphBytes, 1, "should have one successful depGraph")
	assert.Len(t, result.ScanErrors, 1, "should have one scan failure")
	assert.Equal(t, service.ScanError{Subject: "project2/pom.xml", Text: "missing lockfile"}, result.ScanErrors[0])
}

func TestGetDepGraph_AllErrors_EmptySBOM(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	errorData1 := newDepGraphDataWithError(t, "project1/package.json", &snyk_errors.Error{
		Title:  "scan failed",
		Detail: "missing lockfile",
	})
	errorData2 := newDepGraphDataWithError(t, "project2/pom.xml", &snyk_errors.Error{
		Title:  "invalid POM",
		Detail: "",
	})

	mockEngine := mocks.NewMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
		Return([]workflow.Data{errorData1, errorData2}, nil).
		Times(1)

	mockLogger := zerolog.New(io.Discard)
	mockConfig := configuration.New()
	mockConfig.Set("name", "")

	mockICTX := mocks.NewMockInvocationContext(ctrl)
	mockICTX.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
	mockICTX.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
	mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

	result, err := sbomcreate.GetDepGraph(mockICTX)
	require.NoError(t, err)
	assert.Empty(t, result.DepGraphBytes, "should have zero depGraphs")
	assert.Len(t, result.ScanErrors, 2, "should have two scan failures")
	assert.Equal(t, service.ScanError{Subject: "project1/package.json", Text: "missing lockfile"}, result.ScanErrors[0])
	assert.Equal(t, service.ScanError{Subject: "project2/pom.xml", Text: "invalid POM"}, result.ScanErrors[1], "should fall back to Title when Detail is empty")
	assert.NotEmpty(t, result.Name, "should default name from working directory")
}

func TestGetDepGraph_ErrorWithoutPath(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	d := workflow.NewData(
		workflow.NewTypeIdentifier(sbomcreate.DepGraphWorkflowID, "cyclonedx"),
		"application/json",
		[]byte(`{}`),
	)
	impl, ok := d.(*workflow.DataImpl)
	require.True(t, ok)
	impl.AddError(snyk_errors.Error{Title: "no supported files found"})

	mockEngine := mocks.NewMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
		Return([]workflow.Data{d}, nil).
		Times(1)

	mockLogger := zerolog.New(io.Discard)
	mockConfig := configuration.New()
	mockConfig.Set("name", "my-repo")

	mockICTX := mocks.NewMockInvocationContext(ctrl)
	mockICTX.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
	mockICTX.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
	mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

	result, err := sbomcreate.GetDepGraph(mockICTX)
	require.NoError(t, err)
	assert.Empty(t, result.DepGraphBytes)
	assert.Len(t, result.ScanErrors, 1)
	assert.Equal(t, service.ScanError{Subject: "", Text: "no supported files found"}, result.ScanErrors[0], "should use message only when no path")
}

func TestGetDepGraph_disablesDotnetRuntimeResolutionWhenPreviouslyEnabled(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockEngine := mocks.NewMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
		DoAndReturn(func(_ workflow.Identifier, cfg configuration.Configuration) ([]workflow.Data, error) {
			assert.False(t, cfg.GetBool(configkeys.DotnetRuntimeResolution), "dotnet-runtime-resolution should be disabled")
			return []workflow.Data{newDepGraphData(t, depGraphData)}, nil
		}).
		Times(1)

	mockLogger := zerolog.New(io.Discard)
	mockConfig := configuration.New()
	mockConfig.Set(configkeys.DotnetRuntimeResolution, true)

	mockICTX := mocks.NewMockInvocationContext(ctrl)
	mockICTX.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
	mockICTX.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
	mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

	result, err := sbomcreate.GetDepGraph(mockICTX)
	require.NoError(t, err)
	assert.NotNil(t, result)
}

func TestGetDepGraph_disablesDotnetRuntimeResolutionWhenNotPreviouslySet(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockEngine := mocks.NewMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
		DoAndReturn(func(_ workflow.Identifier, cfg configuration.Configuration) ([]workflow.Data, error) {
			assert.False(t, cfg.GetBool(configkeys.DotnetRuntimeResolution), "dotnet-runtime-resolution should be disabled")
			return []workflow.Data{newDepGraphData(t, depGraphData)}, nil
		}).
		Times(1)

	mockLogger := zerolog.New(io.Discard)
	mockConfig := configuration.New()

	mockICTX := mocks.NewMockInvocationContext(ctrl)
	mockICTX.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
	mockICTX.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
	mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

	result, err := sbomcreate.GetDepGraph(mockICTX)
	require.NoError(t, err)
	assert.NotNil(t, result)
}

func TestGetDepGraph_includeComponentMetadata(t *testing.T) {
	tests := []struct {
		name                           string
		enableFeatureFlag              bool
		expectIncludeComponentMetadata bool
	}{
		{name: "feature flag enabled sets include-component-metadata", enableFeatureFlag: true, expectIncludeComponentMetadata: true},
		{name: "feature flag disabled leaves include-component-metadata unset", enableFeatureFlag: false, expectIncludeComponentMetadata: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockEngine := mocks.NewMockEngine(ctrl)
			mockEngine.EXPECT().
				InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
				DoAndReturn(func(_ workflow.Identifier, cfg configuration.Configuration) ([]workflow.Data, error) {
					assert.Equal(t, tt.expectIncludeComponentMetadata, cfg.GetBool(configkeys.IncludeComponentMetadata), "include-component-metadata flag mismatch")
					return []workflow.Data{newDepGraphData(t, depGraphData)}, nil
				}).
				Times(1)

			mockLogger := zerolog.New(io.Discard)
			mockConfig := configuration.New()
			mockConfig.Set(constants.FeatureFlagSbomIncludeComponentMetadata, tt.enableFeatureFlag)

			mockICTX := mocks.NewMockInvocationContext(ctrl)
			mockICTX.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
			mockICTX.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
			mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

			result, err := sbomcreate.GetDepGraph(mockICTX)
			require.NoError(t, err)
			assert.NotNil(t, result)
		})
	}
}

func TestGetDepGraph_pruneEffectiveGraph(t *testing.T) {
	tests := []struct {
		name                         string
		enableFeatureFlag            bool
		prune                        bool
		allowIncomplete              bool
		expectEffectiveGraph         bool
		expectEffectiveGraphWithErrs bool
	}{
		{
			name:                 "FF on with -p requests the effective graph",
			enableFeatureFlag:    true,
			prune:                true,
			expectEffectiveGraph: true,
		},
		{
			name:                         "FF on with -p and --allow-incomplete-sbom requests the effective graph with errors",
			enableFeatureFlag:            true,
			prune:                        true,
			allowIncomplete:              true,
			expectEffectiveGraphWithErrs: true,
		},
		{
			name:              "FF off with -p leaves the raw graph (current behavior)",
			enableFeatureFlag: false,
			prune:             true,
		},
		{
			name:              "FF on without -p leaves the raw graph",
			enableFeatureFlag: true,
			prune:             false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockEngine := mocks.NewMockEngine(ctrl)
			mockEngine.EXPECT().
				InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
				DoAndReturn(func(_ workflow.Identifier, cfg configuration.Configuration) ([]workflow.Data, error) {
					assert.Equal(t, tt.expectEffectiveGraph, cfg.GetBool(configkeys.EffectiveGraph), "effective-graph flag mismatch")
					assert.Equal(t, tt.expectEffectiveGraphWithErrs, cfg.GetBool(configkeys.EffectiveGraphWithErrors), "effective-graph-with-errors flag mismatch")
					return []workflow.Data{newDepGraphData(t, depGraphData)}, nil
				}).
				Times(1)

			mockLogger := zerolog.New(io.Discard)
			mockConfig := configuration.New()
			mockConfig.Set(constants.FeatureFlagSbomPruneEffectiveGraph, tt.enableFeatureFlag)
			mockConfig.Set(flags.FlagPruneRepeatedSubDependencies, tt.prune)
			mockConfig.Set(flags.FlagAllowIncompleteSBOM, tt.allowIncomplete)

			mockICTX := mocks.NewMockInvocationContext(ctrl)
			mockICTX.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
			mockICTX.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
			mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

			result, err := sbomcreate.GetDepGraph(mockICTX)
			require.NoError(t, err)
			assert.NotNil(t, result)
		})
	}
}

func TestGetDepGraph_uvSupport(t *testing.T) {
	tests := []struct {
		name                string
		createUvLockFile    bool
		enableUvFeatureFlag bool

		expectSBOMResolution bool
	}{
		{
			name:                "uv enabled with uv.lock should use SBOM resolution",
			createUvLockFile:    true,
			enableUvFeatureFlag: true,

			expectSBOMResolution: true,
		},
		{
			name:                "uv enabled without uv.lock should not use SBOM resolution",
			createUvLockFile:    false,
			enableUvFeatureFlag: true,

			expectSBOMResolution: false,
		},
		{
			name:                "uv disabled with uv.lock should not use SBOM resolution",
			createUvLockFile:    true,
			enableUvFeatureFlag: false,

			expectSBOMResolution: false,
		},
		{
			name:                "uv disabled without uv.lock should not use SBOM resolution",
			createUvLockFile:    false,
			enableUvFeatureFlag: false,

			expectSBOMResolution: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			tempDir := t.TempDir()
			// Create uv.lock if required
			if tt.createUvLockFile {
				uvLockPath := filepath.Join(tempDir, "uv.lock")
				err := os.WriteFile(uvLockPath, []byte("# uv.lock test file\n"), 0o600)
				require.NoError(t, err)
			}

			mockEngine := mocks.NewMockEngine(ctrl)
			mockEngine.EXPECT().
				InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
				DoAndReturn(func(_ workflow.Identifier, cfg configuration.Configuration) ([]workflow.Data, error) {
					actualSBOMResolution := cfg.GetBool(configkeys.UseSBOMResolution)
					// Verify that flag was passed into depgraph workflow as expected
					assert.Equal(t, tt.expectSBOMResolution, actualSBOMResolution, "use-sbom-resolution flag should match expected value")
					return []workflow.Data{newDepGraphData(t, depGraphData)}, nil
				}).
				Times(1)

			mockLogger := zerolog.New(io.Discard)
			mockConfig := configuration.New()
			mockConfig.Set(configuration.INPUT_DIRECTORY, []string{tempDir})
			mockConfig.Set(constants.FeatureFlagUvCLI, tt.enableUvFeatureFlag)

			mockICTX := mocks.NewMockInvocationContext(ctrl)
			mockICTX.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
			mockICTX.EXPECT().GetConfiguration().Return(mockConfig).AnyTimes()
			mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

			result, err := sbomcreate.GetDepGraph(mockICTX)
			require.NoError(t, err)
			assert.NotNil(t, result)
		})
	}
}

// snyk sbom always asks the depgraph workflow to keep its graph flags for
// legacy projects in SBOM resolution, so they get the same graph as on the
// standard path (cli-extension-dep-graph SCAS-1054).
func TestGetDepGraph_keepsCallerGraphMode(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockEngine := mocks.NewMockEngine(ctrl)
	mockEngine.EXPECT().
		InvokeWithConfig(gomock.Eq(sbomcreate.DepGraphWorkflowID), gomock.Any()).
		DoAndReturn(func(_ workflow.Identifier, cfg configuration.Configuration) ([]workflow.Data, error) {
			assert.True(t, cfg.GetBool(configkeys.KeepCallerGraphMode))
			return []workflow.Data{newDepGraphData(t, depGraphData)}, nil
		}).
		Times(1)

	mockLogger := zerolog.New(io.Discard)
	mockICTX := mocks.NewMockInvocationContext(ctrl)
	mockICTX.EXPECT().GetEngine().Return(mockEngine).AnyTimes()
	mockICTX.EXPECT().GetConfiguration().Return(configuration.New()).AnyTimes()
	mockICTX.EXPECT().GetEnhancedLogger().Return(&mockLogger).AnyTimes()

	_, err := sbomcreate.GetDepGraph(mockICTX)
	require.NoError(t, err)
}
