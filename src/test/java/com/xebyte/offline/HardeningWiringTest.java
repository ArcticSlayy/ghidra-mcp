package com.xebyte.offline;

import junit.framework.TestCase;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Source-level regression tests pinning the v5.17 pre-release hardening in
 * place. These are deliberately grep-style static checks (same rationale as
 * {@link RunGhidraScriptProgramPropagationTest}): the behaviors depend on a
 * live HTTP server, a browser, a Unix domain socket, or a configured
 * {@code GHIDRA_MCP_PROJECT_FOLDER} — none of which stand up cheaply in CI —
 * but a wiring regression (someone deleting a guard during a refactor) is
 * exactly the failure mode that a cheap source assertion catches.
 */
public class HardeningWiringTest extends TestCase {

    private static String read(String... parts) throws IOException {
        Path p = Paths.get("src", "main", "java", "com", "xebyte");
        for (String s : parts) p = p.resolve(s);
        return new String(Files.readAllBytes(p), StandardCharsets.UTF_8)
                .replace("\r\n", "\n");
    }

    /** The TCP request wrapper must invoke the cross-origin guard. */
    public void testTcpSafeHandlerCallsCrossOriginGuard() throws IOException {
        String src = read("GhidraMCPPlugin.java");
        assertTrue("safeHandler must call rejectCrossOriginRequest",
                src.contains("rejectCrossOriginRequest("));
    }

    /** The headless request wrapper must invoke the cross-origin guard. */
    public void testHeadlessSafeContextCallsCrossOriginGuard() throws IOException {
        String src = read("headless", "GhidraMCPHeadlessServer.java");
        assertTrue("safeContext must call rejectCrossOriginRequest",
                src.contains("rejectCrossOriginRequest("));
    }

    /**
     * The UDS dispatch loop must enforce the bearer token before invoking the
     * handler — otherwise a configured token silently doesn't apply on the
     * socket transport.
     */
    public void testUdsDispatchEnforcesBearerAuth() throws IOException {
        String src = read("core", "UdsHttpServer.java");
        assertTrue("UDS dispatch must check matchesBearerAuth",
                src.contains("matchesBearerAuth("));
        assertTrue("UDS dispatch must exempt only health paths",
                src.contains("isAuthExemptPath("));
        // The auth check must sit before the handler is invoked, not after.
        int authIdx = src.indexOf("matchesBearerAuth(");
        int handleIdx = src.indexOf("handler.handle(exchange)");
        assertTrue("Bearer check must precede handler.handle()",
                authIdx > 0 && handleIdx > 0 && authIdx < handleIdx);
    }

    /** Destructive project ops must honor the project-scope containment guard. */
    public void testDestructiveOpsEnforceProjectScope() throws IOException {
        String src = read("core", "ProgramScriptService.java");
        String delete = body(src, "/delete_file");
        String create = body(src, "/create_folder");
        assertTrue("deleteFile must call isPathInProjectScope",
                delete.contains("isPathInProjectScope("));
        assertTrue("createFolder must call isPathInProjectScope",
                create.contains("isPathInProjectScope("));
    }

    /**
     * The script-execution gate must live on the sink (the 3-arg
     * runGhidraScript), not only on the callers, so no route can bypass it.
     */
    public void testRunGhidraScriptSinkIsGated() throws IOException {
        String src = read("core", "ProgramScriptService.java");
        int sig = src.indexOf("public Response runGhidraScript(\n"
                + "            @Param(value = \"script_path\"");
        assertTrue("Could not locate 3-arg runGhidraScript", sig >= 0);
        // The areScriptsAllowed() gate must appear early in the method body,
        // before the program is resolved.
        int gate = src.indexOf("areScriptsAllowed()", sig);
        int resolve = src.indexOf("getProgramOrError", sig);
        assertTrue("runGhidraScript sink must check areScriptsAllowed()", gate >= 0);
        assertTrue("Gate must precede program resolution", gate < resolve);
    }

    /** The dead, ungated /run_script route must stay unregistered. */
    public void testRunScriptRouteNotRegistered() throws IOException {
        String src = read("core", "EndpointRegistry.java");
        assertFalse("EndpointRegistry must not register the ungated /run_script route",
                src.contains("post(\"/run_script\""));
    }

    /** Request bodies must be bounded on every transport. */
    public void testRequestBodiesAreBounded() throws IOException {
        assertTrue("JsonHelper.parseBody must bound the read via readNBytes",
                read("core", "JsonHelper.java").contains("readNBytes"));
        assertTrue("TCP parsePostParams must bound the read",
                read("GhidraMCPPlugin.java").contains("readNBytes")
                        && read("GhidraMCPPlugin.java").contains("exceedsMaxBody"));
        assertTrue("UDS must reject oversized Content-Length (413)",
                read("core", "UdsHttpServer.java").contains("MAX_REQUEST_BODY_BYTES"));
    }

    /**
     * Top-level uncaught-exception handlers must not echo raw exception text
     * to the client (path / class-name disclosure). Deliberate per-endpoint
     * validation messages are unaffected.
     */
    public void testTopLevelErrorsAreGeneric() throws IOException {
        String plugin = read("GhidraMCPPlugin.java");
        assertTrue("safeHandler catch must return a generic message",
                plugin.contains("Internal server error. See the Ghidra application log"));
        assertTrue("headless catch must return a generic message",
                read("headless", "GhidraMCPHeadlessServer.java")
                        .contains("Internal server error. See the Ghidra application log"));
        assertTrue("UDS handler catch must return a generic message",
                read("core", "ServerManager.java")
                        .contains("Internal server error. See the Ghidra application log"));
    }

    /**
     * Restart and ownership handoff must reject an invalid strict port before
     * disrupting the current listener. This guards the lifecycle paths around
     * the pure ServerPortPolicy unit tests.
     */
    public void testServerLifecycleValidatesPortBeforeStop() throws IOException {
        String src = read("GhidraMCPPlugin.java");

        String restart = between(
                src,
                "restartServerAction = new DockingAction",
                "restartServerAction.setMenuBarData");
        int restartValidate = restart.indexOf("resolveTcpPortSelection(");
        int restartStop = restart.indexOf("stopServer();");
        assertTrue("Restart must validate the strict port before stopping",
                restartValidate >= 0 && restartStop > restartValidate);

        String handoff = between(
                src,
                "if (ownsServer && isServerRunning()) {",
                "// No TCP callbacks are bound to this instance.");
        int handoffValidate = handoff.indexOf("survivor.resolveTcpPortSelection(");
        int handoffStop = handoff.indexOf("stopServer();");
        assertTrue("Ownership handoff must validate the survivor before stopping",
                handoffValidate >= 0 && handoffStop > handoffValidate);
    }

    /** Only the lifecycle owner may disrupt the process-global transports. */
    public void testSharedServerLifecycleIsOwnerGated() throws IOException {
        String src = read("GhidraMCPPlugin.java");

        String stopAction = between(
                src,
                "stopServerAction = new DockingAction",
                "stopServerAction.setMenuBarData");
        int stopGuard = stopAction.indexOf("requireLifecycleOwner(\"Stop Server\")");
        int stopCall = stopAction.indexOf("stopServer();");
        assertTrue("Stop action must prove lifecycle ownership before stopping",
                stopGuard >= 0 && stopCall > stopGuard);

        String restartAction = between(
                src,
                "restartServerAction = new DockingAction",
                "restartServerAction.setMenuBarData");
        int restartGuard =
                restartAction.indexOf("requireLifecycleOwner(\"Restart Server\")");
        int restartStop = restartAction.indexOf("stopServer();");
        assertTrue("Restart action must prove lifecycle ownership before stopping",
                restartGuard >= 0 && restartStop > restartGuard);

        assertTrue("Menu state must restrict management to the lifecycle owner",
                src.contains("anyRunning && canManage"));

        String startServer = between(
                src,
                "private void startServer(\n"
                        + "            ServerPortPolicy.Selection portSelection)",
                "// Stop existing server if running");
        assertTrue("TCP start/rebind must reject a non-owner",
                startServer.contains("canManageGlobalServers()"));

        String stopServer = between(
                src,
                "private void stopServer()",
                "private void updateMenuActionStates()");
        assertTrue("Stopping TCP must clear historical route ownership",
                stopServer.contains("ownsServer = false"));

        String nonOwnerDispose = between(
                src,
                "// A non-owner disposal must never stop or restart process-",
                "if (survivor != null)");
        assertFalse("Non-owner dispose must never stop shared TCP",
                nonOwnerDispose.contains("stopServer();"));
        assertFalse("Non-owner dispose must never rebind shared TCP",
                nonOwnerDispose.contains("startServer("));
        assertTrue("Dispose lifecycle mutation must be one synchronized transaction",
                src.contains("synchronized (SERVER_LIFECYCLE_LOCK) {\n"
                    + "            boolean wasLifecycleOwner"));
    }

    public void testServerGenerationStartAndDrainAreIdentityBound()
            throws IOException {
        String src = read("GhidraMCPPlugin.java");
        assertTrue("TCP start must capture one exact HttpServer generation",
                src.contains(
                    "final HttpServer serverToStart = candidateServer"));
        assertTrue("The exact captured generation must start synchronously",
                src.contains("serverToStart.start();"));
        assertTrue("TCP must publish only the successfully started candidate",
                src.indexOf("GhidraMCPPlugin.server = serverToStart") >
                    src.indexOf("serverToStart.start();"));
        assertTrue("Every unpublished TCP candidate must be stopped",
                src.contains("if (!candidatePublished)")
                    && src.contains("candidateServer.stop(0)"));
        assertFalse("TCP startup must not dereference mutable server on a worker thread",
                src.contains("new Thread(() -> {\n"
                    + "            try {\n"
                    + "                server.start();"));
        assertTrue("Old routes must reject new work during handoff",
                src.contains("if (!tcpRoutesAccepting)"));
        assertTrue("Owner-local requests must be counted",
                src.contains("ownedTcpActiveRequests.incrementAndGet()"));
        assertTrue("TCP stop must drain and shut down the old executor",
                src.contains("executorToStop.awaitTermination(")
                    && src.contains("ownedTcpActiveRequests.get() != 0"));
        assertTrue("Provider release must defer until the last callback drains",
                src.contains("providerReleasePending.set(true)")
                    && src.contains(
                        "remainingOwnedRequests == 0")
                    && src.contains(
                        "releaseProgramProviderOnce()"));

        String manager = read("core", "ServerManager.java");
        assertTrue("UDS must publish only a successfully started candidate",
                manager.indexOf("server = candidateServer") >
                    manager.indexOf("candidateServer.start()"));
        assertTrue("UDS provider must be visible before its listener starts",
                manager.indexOf("programProvider = candidateProvider") <
                    manager.indexOf("startServer(scanner, guiEndpoints)"));
        assertTrue("Failed UDS startup must roll back its candidate provider",
                manager.contains(
                    "if (programProvider == candidateProvider)"));
        assertTrue("Failed UDS candidates must be stopped",
                manager.contains("candidateServer.stop()"));
    }

    public void testOnlyReadyLifecycleOwnerMayCreateGlobalTransports()
            throws IOException {
        String src = read("GhidraMCPPlugin.java");
        String constructor = between(
                src,
                "public GhidraMCPPlugin(PluginTool tool)",
                "private void initializeLifecycleAndServers(");
        assertTrue("Constructor must finish service initialization before publication",
                constructor.indexOf("this.promptPolicyService") <
                    constructor.indexOf("initializeLifecycleAndServers(options)"));

        String initialize = between(
                src,
                "private void initializeLifecycleAndServers(",
                "private boolean isServerRunning()");
        assertTrue("Ready instance publication must occur inside the lifecycle transaction",
                initialize.contains("synchronized (SERVER_LIFECYCLE_LOCK)")
                    && initialize.contains("liveInstances.add(this)"));
        assertTrue("Only the locked owner may create a missing UDS listener",
                initialize.contains("udsEnabled && isOwner"));
        assertTrue("Only the locked owner may create TCP",
                initialize.contains("initialTcpConfigurationError == null && isOwner"));
        assertTrue("TCP handoff must honor the survivor's transport preference",
                src.contains("survivorTcpEnabled")
                    && src.contains("!survivorTcpEnabled"));

        String manager = read("core", "ServerManager.java");
        assertTrue("Tool registration must support no-start mode",
                manager.contains("boolean allowServerStart")
                    && manager.contains("server == null && allowServerStart"));
    }

    /** Headless filesystem endpoints must honor GHIDRA_MCP_FILE_ROOT. */
    public void testHeadlessFsEndpointsEnforceFileRoot() throws IOException {
        String src = read("headless", "HeadlessManagementService.java");
        // create_project, export_program, import_program, archive_project all
        // route their path input through the containment helper.
        int helperUses = countOccurrences(src, "resolveWithinRootOrLog(");
        assertTrue("Expected create/export/import/archive to each call "
                + "resolveWithinRootOrLog (>=4 uses incl. helper def), found " + helperUses,
                helperUses >= 5);
    }

    /**
     * The two direct GUI batch mutation routes are not annotation-dispatched,
     * so pin their explicit-program wiring from the HTTP handler through every
     * mutation and analysis sink.
     */
    public void testDirectGuiBatchMutationRoutesPropagateProgramSelector()
            throws IOException {
        String src = read("GhidraMCPPlugin.java");

        String variableRoute = between(
                src,
                "registerSchemaGuiRoute(candidateServer, guiDirectSchemaDescriptors, \"/batch_set_variable_types\"",
                "candidateServer.createContext(\"/exit_ghidra\"");
        String variableRouteFlat = variableRoute.replaceAll("\\s+", "");
        int variableDryRunGuard =
            variableRoute.indexOf("rejectUnsupportedDirectGuiDryRun(");
        int variableProgramResolution =
            variableRoute.indexOf("resolveExactOpenGuiProgram(");
        int variableCanonicalSelector =
            variableRoute.indexOf(
                "programSelection.canonicalSelector()");
        int variableIdentityPin =
            variableRoute.indexOf("programProvider.pinExactProgram(");
        int variableMutation =
            variableRoute.indexOf("batchSetVariableTypesOptimized(");
        assertTrue("Variable-type route must reject unsupported dry-run before mutation",
                variableDryRunGuard >= 0
                    && variableMutation > variableDryRunGuard);
        assertTrue("Variable-type route must resolve the exact open program before mutation",
                variableProgramResolution > variableDryRunGuard
                    && variableMutation > variableProgramResolution);
        assertTrue("Variable-type route must pin the resolved Program identity",
                variableCanonicalSelector > variableProgramResolution
                    && variableIdentityPin > variableCanonicalSelector
                    && variableMutation > variableIdentityPin);
        assertTrue("Variable-type route must read the explicit program selector",
                variableRoute.contains("params.get(\"program\")"));
        assertTrue("Variable-type route must pass the selector to its batch sink",
                variableRouteFlat.contains(
                    "batchSetVariableTypesOptimized(functionAddress,variableTypes,programName)"));

        String documentationRoute = between(
                src,
                "private String batchApplyDocumentation(Map<String, Object> params)",
                "private String findNextUndefinedFunction(");
        String documentationRouteFlat = documentationRoute.replaceAll("\\s+", "");
        int documentationProgramResolution =
            documentationRoute.indexOf("resolveExactOpenGuiProgram(");
        int documentationIdentityPin =
            documentationRoute.indexOf("programProvider.pinExactProgram(");
        int documentationFirstSink =
            documentationRoute.indexOf("gotoAddress(address, programName)");
        if (documentationFirstSink < 0) {
            documentationFirstSink =
                documentationRoute.indexOf("renameFunctionByAddress(");
        }
        assertTrue("Documentation batch must read the explicit program selector",
                documentationRoute.contains("params.get(\"program\")"));
        assertTrue("Documentation batch must resolve the exact open program before any sink",
                documentationProgramResolution >= 0
                    && documentationIdentityPin > documentationProgramResolution
                    && documentationFirstSink > documentationProgramResolution);
        assertTrue("Documentation batch must pin the exact Program through every sink",
                documentationFirstSink > documentationIdentityPin);
        assertTrue("Goto must use the selected program",
                documentationRoute.contains("gotoAddress(address, programName)"));
        assertTrue("Function rename must use the selected program",
                documentationRoute.contains(
                    "renameFunctionByAddress(address, name, programName)"));
        assertTrue("Prototype write must use the selected program",
                documentationRouteFlat.contains(
                    "setFunctionPrototype(address,prototype,callingConvention,programName)"));
        assertTrue("Variable type writes must use the selected program",
                documentationRouteFlat.contains(
                    "setLocalVariableType(address,entry.getKey(),entry.getValue().toString(),programName)"));
        assertTrue("Variable renames must use the selected program",
                documentationRouteFlat.contains(
                    "batchRenameVariables(address,varRenames,true,programName)"));
        assertTrue("Comments must use the selected program",
                documentationRouteFlat.contains(
                    "batchSetComments(address,decompComments,disasmComments,plateComment,programName)"));
        assertTrue("Completeness scoring must use the selected program",
                documentationRouteFlat.contains(
                    "analyzeFunctionCompleteness(address,true,programName)"));

        String documentationHandler = between(
                src,
                "registerSchemaGuiRoute(candidateServer, guiDirectSchemaDescriptors, \"/batch_apply_documentation\"",
                "candidateServer.createContext(\"/server/authenticate\"");
        int documentationDryRunGuard =
            documentationHandler.indexOf(
                "rejectUnsupportedDirectGuiDryRun(");
        int documentationMutation =
            documentationHandler.indexOf("batchApplyDocumentation(params)");
        assertTrue("Documentation route must reject unsupported dry-run before mutation",
                documentationDryRunGuard >= 0
                    && documentationMutation > documentationDryRunGuard);

        String dryRunGuard = between(
                src,
                "private boolean rejectUnsupportedDirectGuiDryRun(",
                "private List<Map<String, String>> convertToMapList(");
        assertTrue("Direct dry-run guard must pass body and query to pure policy",
                dryRunGuard.contains(
                    "DirectGuiRoutePolicy.mustRejectDryRun(body, query)"));
        assertTrue("Direct dry-run refusal must promise no applied changes",
                dryRunGuard.contains("\\\"applied\\\": false"));

        String optimizedBatch = between(
                src,
                "private String batchSetVariableTypesOptimized(",
                "// Build response");
        String optimizedBatchFlat = optimizedBatch.replaceAll("\\s+", "");
        assertTrue("Optimized variable-type sink must require a program argument",
                optimizedBatch.contains("String programName"));
        assertTrue("Optimized variable-type sink must pass the selected program",
                optimizedBatchFlat.contains(
                    "setLocalVariableType(functionAddress,varName,newType,programName)"));

        String selectedGoto = between(
                src,
                "private String gotoAddress(String addressStr, String programName)",
                "private ExactOpenProgramResolver.Selection resolveExactOpenGuiProgram(");
        assertFalse("Selected goto must not use a provider lookup with fallback or fuzzy matching",
                selectedGoto.contains("programProvider.getProgram(")
                    || selectedGoto.contains(
                        "selectedProgram = getProgram(programName)"));
        assertTrue("Selected goto must use the exact open-program resolver",
                selectedGoto.contains(
                    "resolveExactOpenGuiProgram(requestedProgram)"));

        String exactResolver = between(
                src,
                "private ExactOpenProgramResolver.Selection resolveExactOpenGuiProgram(",
                "private String authenticateServer(");
        assertFalse("Exact resolver must not use the fuzzy/on-demand program provider",
                exactResolver.contains("programProvider.getProgram("));
        assertTrue("Exact resolver must inspect only running tools",
                exactResolver.contains(
                    "project.getToolManager().getRunningTools()"));
        assertTrue("Exact resolver must require CodeBrowser navigation service",
                exactResolver.contains(
                    "runningTool.getService(GoToService.class)"));
        assertTrue("Exact resolver must inspect already-open programs",
                exactResolver.contains("getAllOpenPrograms()"));

        String exactResolverPolicy =
            read("core", "ExactOpenProgramResolver.java");
        assertTrue("Exact resolver must reject blank selectors",
                exactResolverPolicy.contains(
                    "program parameter is required"));
        assertTrue("Selected goto must compare an exact project path",
                exactResolverPolicy.contains(
                    "requested.equals(value)"));
        assertTrue("Selected goto must compare an exact open-program name",
                exactResolverPolicy.contains(
                    ": program.getName()"));
        assertTrue("Selected goto must reject ambiguous exact names",
                exactResolverPolicy.contains(
                    "Program selector is ambiguous; use the "));
        assertTrue("Selected goto must reject unknown selectors without fallback",
                exactResolverPolicy.contains("did not match an exact open ")
                    && exactResolverPolicy.contains("CodeBrowser "));
        assertTrue("Selected goto must bind the selected manager to the selected Program before navigation",
                selectedGoto.indexOf(
                    "targetProgramManager.setCurrentProgram(targetProgram)")
                    < selectedGoto.indexOf("gts.goTo(targetAddr)"));
    }

    private static int countOccurrences(String s, String sub) {
        int n = 0, i = 0;
        while ((i = s.indexOf(sub, i)) >= 0) { n++; i += sub.length(); }
        return n;
    }

    private static String between(String src, String start, String end) {
        int startIndex = src.indexOf(start);
        assertTrue("Could not find start marker: " + start, startIndex >= 0);
        int endIndex = src.indexOf(end, startIndex);
        assertTrue("Could not find end marker: " + end, endIndex > startIndex);
        return src.substring(startIndex, endIndex);
    }

    /** Extract a method body by walking forward from its @McpTool path. */
    private static String body(String src, String mcpPath) {
        int at = src.indexOf("path = \"" + mcpPath + "\"");
        assertTrue("Could not find @McpTool path=\"" + mcpPath + "\"", at >= 0);
        int open = src.indexOf('{', at);
        int depth = 1, j = open + 1;
        while (j < src.length() && depth > 0) {
            char c = src.charAt(j++);
            if (c == '{') depth++;
            else if (c == '}') depth--;
        }
        return src.substring(open, j);
    }
}
