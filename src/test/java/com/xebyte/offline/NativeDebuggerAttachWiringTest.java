package com.xebyte.offline;

import junit.framework.TestCase;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Source-contract checks for the native, local-only TraceRMI dbgeng lane.
 *
 * <p>The required launcher and target services are supplied by a running
 * Ghidra application, so these tests pin the local safety contract without
 * starting a debugger in CI.  They intentionally check the action sinks and
 * official Ghidra 12.1.2 launcher parameter names rather than a mock that
 * would only prove our test double.</p>
 */
public class NativeDebuggerAttachWiringTest extends TestCase {

    private static String source() throws IOException {
        Path path = Paths.get("src", "main", "java", "com", "xebyte", "core",
                "DebuggerService.java");
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8)
                .replace("\r\n", "\n");
    }

    public void testCapabilitiesIdentifyOnlyNativeTraceRmiDbgengFeatures() throws IOException {
        String src = source();
        String body = body(src, "/debugger/capabilities");
        assertTrue(body.contains("NATIVE_DEBUGGER_BACKEND"));
        assertTrue(body.contains("ghidra-tracermi"));
        assertTrue(src.contains("local-dbgeng-attach"));
        assertTrue(body.contains("implemented_features"));
        assertTrue(body.contains("bounded_process_discovery"));
        assertTrue(body.contains("exact_static_program_path_and_sha256_binding"));
        assertTrue(body.contains("raw_memory_writes"));
        assertTrue(body.contains("function_calls"));
        assertTrue(body.contains("remote_or_kernel_debugging"));
        assertTrue(body.contains("exception_bypass_controls"));
        assertTrue(body.contains("result.put(\"generic_launch_exposed\", false)"));
    }

    public void testInactiveDebuggerGuidanceUsesGhidra1212ProjectToolChestRoute()
            throws IOException {
        String src = source();
        int helperStart = src.indexOf("private Response noDebugger()");
        int helperEnd = src.indexOf("private Response noTrace()", helperStart);
        assertTrue("noDebugger helper must exist", helperStart >= 0);
        String guidance = src.substring(helperStart, helperEnd);

        assertTrue("Inactive guidance must preserve the auto-start explanation",
                guidance.contains("could not auto-start"));
        assertTrue("Ghidra 12.1.2 opens Debugger from the Project Tool Chest",
                guidance.contains("main Ghidra Project window") &&
                        guidance.contains("Tool Chest > ") &&
                        guidance.contains("Debugger"));
        assertTrue("The official default-tool recovery path must be actionable",
                guidance.contains("Tools > Import Default Tools") &&
                        guidance.contains("defaultTools/Debugger.tool"));
        assertFalse("CodeBrowser has no Window > Debugger tool launcher",
                guidance.contains("Window > Debugger"));

        String attach = body(src, "/debugger/attach");
        assertTrue("Timeout recovery must name the same manual route",
                attach.contains("Timed out while auto-starting Ghidra's Debugger tool") &&
                        attach.contains("Project window's Tool Chest > Debugger"));

        assertTrue("Class-level operator guidance must use the same route",
                src.contains("main Project window's Tool Chest") &&
                        src.contains("defaultTools/Debugger.tool"));
        assertFalse("Tool metadata must not describe a nonexistent CodeBrowser Debugger view",
                src.contains("CodeBrowser with Debugger view open"));
    }

    public void testProcessDiscoveryIsBoundedAndNeverExposesCommandLine() throws IOException {
        String src = source();
        String body = body(src, "/debugger/processes");
        assertTrue(body.contains("ProcessHandle.allProcesses()"));
        assertTrue(body.contains(".limit(MAX_PROCESS_RESULTS)"));
        assertTrue(src.contains("MAX_PROCESS_RESULTS = 100"));
        assertTrue(src.contains("info.command().orElse(null)"));
        assertFalse("Process arguments must stay out of MCP process discovery",
                src.contains("commandLine()"));
        assertTrue(body.contains("executable_path"));
        assertTrue(body.contains("start_identity"));
    }

    public void testAttachRequiresExactPidProgramAndProcessIdentity() throws IOException {
        String src = source();
        String body = body(src, "/debugger/attach");
        assertTrue(src.contains("String expectedExecutablePath"));
        assertTrue(src.contains("String expectedStartIdentity"));
        assertTrue(body.contains("pid <= 0 || pid > MAX_WINDOWS_PID"));
        assertTrue(src.contains("MAX_WINDOWS_PID = 0xffff_ffffL"));
        assertTrue(body.contains("ProcessHandle.of(pid)"));
        assertTrue(body.contains("process.get().isAlive()"));
        assertTrue(body.contains("validateExpectedProcessIdentity"));
        assertTrue(src.contains("expected_executable_path"));
        assertTrue(src.contains("expected_start_identity"));
        assertTrue(src.contains("executablePathsMatch("));
        assertTrue(src.contains("canonicalExecutablePath("));
        assertTrue(src.contains("hasWindowsFileSystemSemantics()"));
        assertTrue(src.contains("expectedStartIdentity.trim().equals(actual.startIdentity())"));
        assertTrue(body.contains("program is required"));
        assertTrue(body.contains("getExactOpenProgram(programName.trim())"));
        assertTrue(src.contains("programProvider.getAllOpenPrograms()"));
        assertTrue(src.contains("program.getDomainFile().getPathname().equals(expected)"));
        assertTrue(body.contains("validateStaticProgramIdentity(program, expectedExecutablePath)"));
        assertTrue(src.contains("program.getExecutablePath()"));
        assertTrue(src.contains("program.getExecutableSHA256()"));
        assertFalse(body.contains("programProvider.getProgram("));
        assertFalse(body.contains("programProvider.resolveProgram(programName)"));
        assertTrue("Name discovery is allowed, but name attach must never be an input",
                body.contains("attaching by process name is refused"));
    }

    public void testAttachRejectsPidOutsideWindowsDwordBeforeLookup() throws IOException {
        String attach = body(source(), "/debugger/attach");
        int dwordGuard = attach.indexOf("pid <= 0 || pid > MAX_WINDOWS_PID");
        int lookup = attach.indexOf("ProcessHandle.of(pid)");
        assertTrue("PID DWORD guard must precede the first process lookup",
                dwordGuard >= 0 && lookup > dwordGuard);
        assertTrue(attach.contains("positive Windows DWORD PID"));
    }

    public void testAttachRefusesLiveTargetAndSelectsOnlyBundledOffer() throws IOException {
        String src = source();
        String attach = body(src, "/debugger/attach");
        int liveTarget = attach.indexOf("hasLiveTarget()");
        int offer = attach.indexOf("selectDbgengAttachOffer(");
        int liveTargetRecheck = attach.indexOf("hasLiveTarget()", liveTarget + 1);
        int foreignTargetCheck = attach.indexOf(
                "hasLiveTargetOtherThan(launchResult.trace())");
        assertTrue("Attach must reject a live target before launching", liveTarget >= 0);
        assertTrue("Attach must use the strict local dbgeng attach selector", offer > liveTarget);
        assertTrue("Attach must recheck for a live target immediately before launch",
                liveTargetRecheck > offer);
        assertTrue("Attach must reject a foreign target before adopting its session",
                foreignTargetCheck > liveTargetRecheck);

        int selector = src.indexOf("private TraceRmiLaunchOffer selectDbgengAttachOffer(");
        int nextMethod = src.indexOf("private boolean hasLaunchParameter", selector);
        String selectorBody = src.substring(selector, nextMethod);
        assertTrue(selectorBody.contains("NATIVE_ATTACH_OFFER.equalsIgnoreCase(configName)"));
        assertTrue(src.contains("BATCH_FILE:local-dbgeng-attach.bat"));
        assertTrue(selectorBody.contains("\"env:OPT_TARGET_PID\", \"BigInteger\""));
        assertTrue(selectorBody.contains("\"env:OPT_PYTHON_EXE\", \"PathIsFile\""));
        assertTrue("The attach selector must not fall back to arbitrary offers",
                selectorBody.contains("return null"));
    }

    public void testAttachUsesOfficialGhidra1212DbgengParameterNamesAndRequiresTarget() throws IOException {
        String attach = body(source(), "/debugger/attach");
        assertTrue(attach.contains("env:OPT_TARGET_PID"));
        assertTrue(attach.contains("env:OPT_ATTACH_FLAGS"));
        assertTrue(attach.contains("env:OPT_PYTHON_EXE"));
        assertTrue(attach.contains("env:WINDBG_DIR"));
        assertTrue(attach.contains("launchResult.trace() == null || launchResult.connection() == null"));
        assertTrue(attach.contains("waitForTargetConnection"));
        assertTrue(attach.contains("new NativeDebuggerSession"));
        assertTrue(attach.contains("validateDebuggerPython"));
        assertTrue(source().contains("validateWinDbgDirectory"));
        assertTrue(attach.contains("resolveDebuggerRuntime"));
        assertTrue(source().contains("System.getenv(DEBUGGER_PYTHON_ENV)"));
        assertTrue(source().contains("System.getenv(DEBUGGER_WINDBG_ENV)"));
        assertTrue(source().contains("validateAbsoluteFile(pythonValue"));
        assertTrue(source().contains("validateWinDbgDirectory(windbgValue)"));
        assertFalse(source().contains("@Param(value = \"python_executable\""));
        assertFalse(source().contains("@Param(value = \"windbg_dir\""));
        assertTrue(attach.contains("changesSettled().get"));
        assertTrue(attach.contains("waitForExactStaticMapping("));
        assertTrue(source().contains("getOpenMappedLocation"));
        assertTrue(source().contains("program.getImageBase()"));
        assertTrue(attach.contains("Post-attach identity validation failed"));
        assertTrue(attach.contains("retainPendingNativeLaunch("));
        assertTrue(source().contains("future.whenComplete"));
        assertTrue(attach.contains("safelyDetachAndCloseLaunchResult"));
    }

    public void testAttachAndDetachUseOneDeadlineWithReservedBoundedCleanup()
            throws IOException {
        String src = source();
        String attach = body(src, "/debugger/attach");
        String detach = body(src, "/debugger/detach");

        assertTrue(src.contains("NATIVE_ATTACH_ENDPOINT_MAX_MS = 150_000"));
        assertTrue(src.contains("NATIVE_DETACH_ENDPOINT_MAX_MS = 120_000"));
        assertTrue(src.contains("NATIVE_CLEANUP_RESERVE_MS = 30_000"));
        assertTrue(src.contains("private record NativeEndpointDeadline"));
        assertTrue(src.contains("remainingNanosBeforeCleanup"));
        assertTrue(src.contains("cutoffNanosBeforeCleanup"));
        assertFalse("Polling loops must compare nanoTime against an absolute cutoff, " +
                        "not a remaining duration",
                src.contains(
                        "long deadlineNanos = deadline.remainingNanosBeforeCleanup"));
        assertFalse("Disconnect polling must compare nanoTime against an absolute cutoff, " +
                        "not a remaining duration",
                src.contains(
                        "long deadlineNanos = deadline.remainingNanos(\"target disconnect observation\")"));
        assertTrue(attach.contains("NativeEndpointDeadline.attach(timeoutSeconds)"));
        assertTrue("Tool startup, initial settlement, launch, target, PID, and mapping " +
                        "must all consume the same pre-cleanup endpoint budget",
                attach.contains("getOrStartDebuggerTool(deadline)") &&
                        attach.contains("initial mapping settlement") &&
                        attach.contains("future.get(deadline.remainingNanosBeforeCleanup") &&
                        attach.contains("waitForTargetConnection(") &&
                        attach.contains("waitForDbgengTracePid(") &&
                        attach.contains("waitForExactStaticMapping("));
        assertTrue(attach.contains("endpoint deadline elapsed"));
        assertTrue(attach.contains("incomplete cleanup is retained"));

        assertTrue(detach.contains("NativeEndpointDeadline.detach()"));
        assertTrue(detach.contains("removeOwnedBreakpoints(session, deadline)"));
        assertFalse("A completed process DETACH must close its exact launcher; " +
                        "waiting for launcher-backed Target withdrawal first deadlocks",
                src.contains("waitForTargetDisconnect("));
        assertTrue(detach.contains("safelyDetachAndCloseLaunchResult("));
        assertTrue(detach.contains("beginReprovedSessionDetachAttempt("));
        assertTrue(detach.contains("observeRecordedSessionDetach("));
        assertTrue(src.contains("\"retry_detach_action\", false"));
        int recordedAttempt = detach.indexOf("recordedDetachAttempt =");
        int observeRecorded = detach.indexOf(
                "observeRecordedSessionDetach(", recordedAttempt);
        int newAttempt = detach.indexOf(
                "beginReprovedSessionDetachAttempt(", observeRecorded);
        assertTrue("A retry must observe its existing exact DETACH attempt before " +
                        "the endpoint can select a new action",
                recordedAttempt >= 0 && observeRecorded > recordedAttempt &&
                        newAttempt > observeRecorded);
        assertFalse("The recorded-attempt retry branch must not select or dispatch DETACH",
                detach.substring(recordedAttempt, newAttempt)
                        .contains("ActionName.DETACH"));

        int closeStart = src.indexOf("private boolean closeLaunchResultQuietly(");
        int closeEnd = src.indexOf("private boolean safelyDetachAndCloseLaunchResult(",
                closeStart);
        String close = src.substring(closeStart, closeEnd);
        assertTrue("LaunchResult.close must run through one recorded future",
                close.contains("nativeLaunchCloseFutures.get(result)") &&
                        close.contains("nativeLaunchCloseFutures.put(result, closeFuture)") &&
                        close.contains("CompletableFuture.runAsync"));
        int closeBudget = close.indexOf(
                "deadline.remainingNanos(\"launcher result close scheduling\")");
        int closeSchedule = close.indexOf("CompletableFuture.runAsync", closeBudget);
        int closeRecorded = close.indexOf(
                "nativeLaunchCloseFutures.put(result, closeFuture)", closeSchedule);
        int closeObservationBudget = close.indexOf(
                "deadline.remainingNanos(\"launcher result close observation\")",
                closeRecorded);
        assertTrue("The endpoint budget must be checked before scheduling any " +
                        "launcher close, then bound observation of that same close",
                closeBudget >= 0 && closeSchedule > closeBudget &&
                        closeRecorded > closeSchedule &&
                        closeObservationBudget > closeRecorded);
    }

    public void testAttachTimeoutOrInterruptionRetainsTheExactLaunchWithoutCancellingItsMonitor()
            throws IOException {
        String src = source();
        String attach = body(src, "/debugger/attach");
        int launch = attach.indexOf("CompletableFuture<LaunchResult> future");
        int timeout = attach.indexOf("} catch (TimeoutException e)", launch);
        int interrupted = attach.indexOf("} catch (InterruptedException e)", timeout);
        int timeoutRetain = attach.indexOf("retainPendingNativeLaunch(", timeout);
        int interruptedRetain = attach.indexOf(
                "retainPendingNativeLaunch(", interrupted);
        assertTrue("Timeout and interruption must retain the exact launcher future " +
                        "after the launch begins",
                launch >= 0 && timeout > launch && timeoutRetain > timeout &&
                        interrupted > timeout && interruptedRetain > interrupted);
        assertFalse("Attach timeout/interruption must never cancel Ghidra's monitor " +
                        "after launch starts",
                attach.contains("monitor.cancel("));
        assertTrue("Both retained-launch paths must keep the attach lifecycle active",
                attach.contains("lateCleanupPending = true") &&
                        attach.contains("if (!lateCleanupPending)"));

        int retainedStart = src.indexOf("private void retainPendingNativeLaunch(");
        int retainedEnd = src.indexOf("private Response retainedDetachAttemptResponse(",
                retainedStart);
        String retained = src.substring(retainedStart, retainedEnd);
        int remember = retained.indexOf("pendingNativeLaunch = pending");
        int callback = retained.indexOf("future.whenComplete", remember);
        int exactResult = retained.indexOf("if (lateResult != null)", callback);
        int cleanup = retained.indexOf("retainPendingCleanup(", exactResult);
        int clear = retained.indexOf("pendingNativeLaunch = null", cleanup);
        int finish = retained.indexOf("finishNativeAttachLifecycle()", clear);
        assertTrue("A late callback may retain only its exact late LaunchResult, then " +
                        "release the attach gate after clearing the matching pending record",
                retained.contains("pendingNativeLaunch.future() != future") &&
                        remember >= 0 && callback > remember && exactResult > callback &&
                        cleanup > exactResult && clear > cleanup && finish > clear);
        assertTrue("Late cleanup must carry the callback's exact result and original " +
                        "ownership identity",
                retained.contains("pending.tool(), lateResult, pending.pid()") &&
                        retained.contains("pending.executablePath()") &&
                        retained.contains("pending.startIdentity()"));
        assertFalse("The late-launch callback must not issue a target action or close " +
                        "the launcher itself",
                retained.contains("ActionName.") ||
                        retained.contains("closeLaunchResultQuietly("));

        int beginStart = src.indexOf("static boolean tryBeginNativeAttachLifecycle()");
        int beginEnd = src.indexOf("static void finishNativeAttachLifecycle()", beginStart);
        String begin = src.substring(beginStart, beginEnd);
        assertTrue("A retained late launch must continue to block another native attach",
                begin.contains("pendingNativeLaunch != null"));
    }

    public void testConnectionClosedShortcutIsTargetPreservingAndCannotCloseAnActiveLauncher()
            throws IOException {
        String src = source();
        int cleanupStart = src.indexOf(
                "private boolean safelyDetachAndCloseLaunchResult(");
        int cleanupEnd = src.indexOf(
                "private void clearNativeSessionAfterConclusiveCleanup(", cleanupStart);
        String cleanup = src.substring(cleanupStart, cleanupEnd);
        int closedConnection = cleanup.indexOf("result.connection() == null ||");
        int exactDetach = cleanup.indexOf("detachAttempt.completedSuccessfully()",
                closedConnection);
        int terminalShortcut = cleanup.indexOf(
                "noCloseAttemptAndAllLaunchTerminalsTerminated(result)",
                exactDetach);
        int preCloseProof = cleanup.indexOf(
                "targetPreservationProved(() -> isSameLiveProcess(",
                terminalShortcut);
        int close = cleanup.indexOf("closeLaunchResultQuietly(result, deadline)",
                preCloseProof);
        int postCloseProof = cleanup.indexOf(
                "targetPreservationProved(() -> isSameLiveProcess(", close);
        assertTrue("A null/closed connection may close only after completed exact DETACH " +
                        "or a no-prior-close/all-terminals-terminated proof, with exact " +
                        "target preservation proved before and after close",
                closedConnection >= 0 && exactDetach > closedConnection &&
                        terminalShortcut > exactDetach && preCloseProof > terminalShortcut &&
                        close > preCloseProof && postCloseProof > close);
        assertTrue("The closed-connection shortcut must fail closed unless one of its " +
                        "two permitted proofs holds",
                cleanup.contains("(!detachCompleted && !terminalsAlreadyTerminated)"));

        int terminalsStart = src.indexOf(
                "private boolean noCloseAttemptAndAllLaunchTerminalsTerminated(");
        int terminalsEnd = src.indexOf(
                "private boolean safelyDetachAndCloseLaunchResult(", terminalsStart);
        String terminals = src.substring(terminalsStart, terminalsEnd);
        assertTrue("The terminal shortcut is unavailable after any prior close attempt",
                terminals.contains("nativeLaunchCloseFutures.containsKey(result)") &&
                        terminals.contains("return false"));
        assertTrue("Every launcher terminal must already be terminated",
                terminals.contains("result.sessions().values().stream()") &&
                        terminals.contains("session != null && session.isTerminated()"));
    }

    public void testQueuedEdtProgramHandoffCannotMutateAfterAnAttachTimeout()
            throws IOException {
        String src = source();
        int handoffStart = src.indexOf(
                "private void openExactProgramInDebuggerToolWithinDeadline(");
        int handoffEnd = src.indexOf("private MappedAttachLocation waitForExactStaticMapping(",
                handoffStart);
        String handoff = src.substring(handoffStart, handoffEnd);
        int gate = handoff.indexOf("Object startGate = new Object()");
        int started = handoff.indexOf("AtomicBoolean started", gate);
        int abandoned = handoff.indexOf("AtomicBoolean abandoned", started);
        int queued = handoff.indexOf("SwingUtilities.invokeLater", abandoned);
        int queuedGate = handoff.indexOf("synchronized (startGate)", queued);
        int abandonedCheck = handoff.indexOf("if (abandoned.get())", queuedGate);
        int queuedDeadline = handoff.indexOf(
                "queued exact Program handoff execution", abandonedCheck);
        int markStarted = handoff.indexOf("started.set(true)", queuedDeadline);
        int mutation = handoff.indexOf("openExactProgramInDebuggerTool(ownerTool, program)",
                markStarted);
        int timeout = handoff.indexOf("} catch (TimeoutException timeout)", mutation);
        int timeoutGate = handoff.indexOf("synchronized (startGate)", timeout);
        int abandon = handoff.indexOf("abandoned.set(true)", timeoutGate);
        int waitStartedMutation = handoff.indexOf("completion.get()", abandon);
        int rethrow = handoff.indexOf("throw timeout", waitStartedMutation);
        assertTrue("Queued EDT work must gate deadline recheck and mutation behind " +
                        "startGate/started/abandoned state",
                gate >= 0 && started > gate && abandoned > started && queued > abandoned &&
                        queuedGate > queued && abandonedCheck > queuedGate &&
                        queuedDeadline > abandonedCheck && markStarted > queuedDeadline &&
                        mutation > markStarted);
        assertTrue("A timeout must abandon an unstarted handoff, but wait for an already " +
                        "started ProgramManager mutation before it returns",
                timeout > mutation && timeoutGate > timeout && abandon > timeoutGate &&
                        waitStartedMutation > abandon && rethrow > waitStartedMutation);
        assertFalse("The queued EDT completion must not be cancelled out from under a " +
                        "started mutation",
                handoff.contains("completion.cancel("));
    }

    public void testAttachBindsExactProgramAndPollsOnlyGhidraMappingEvents()
            throws IOException {
        String src = source();
        String attach = body(src, "/debugger/attach");
        int validated = attach.indexOf(
                "validateStaticProgramIdentity(program, expectedExecutablePath)");
        int bind = attach.indexOf(
                "openExactProgramInDebuggerToolWithinDeadline(ownerTool, program,");
        int mappingService = attach.indexOf(
                "ownerTool.getService(DebuggerStaticMappingService.class)");
        int settle = attach.indexOf("mappingSvc.changesSettled().get", mappingService);
        int offer = attach.indexOf("selectDbgengAttachOffer(", settle);
        int launch = attach.indexOf("offer.launchProgram", offer);
        assertTrue("Exact Program must be bound in Debugger before offer selection/launch",
                validated >= 0 && bind > validated && mappingService > bind &&
                        settle > mappingService && offer > settle && launch > offer);

        int bindStart = src.indexOf(
                "private void openExactProgramInDebuggerTool(");
        int bindEnd = src.indexOf("private MappedAttachLocation waitForExactStaticMapping(",
                bindStart);
        String binding = src.substring(bindStart, bindEnd);
        assertTrue(binding.contains("ProgramManager.class"));
        assertTrue(binding.contains(
                "programManager.openProgram(program, ProgramManager.OPEN_CURRENT)"));
        assertTrue(binding.contains("programManager.getCurrentProgram() != program"));
        assertTrue(binding.contains("programManager.getAllOpenPrograms()"));
        assertTrue(binding.contains("SwingUtilities.invokeAndWait(openCurrent)"));

        int pollStart = bindEnd;
        int pollEnd = src.indexOf("// ========================================================================\n    // Session management", pollStart);
        String poll = src.substring(pollStart, pollEnd);
        assertTrue(poll.contains("long deadline = System.nanoTime()"));
        assertTrue(poll.contains("mappingSvc.changesSettled().get("));
        assertTrue(poll.contains("Math.min("));
        assertTrue(poll.contains("long snap = target.getSnap()"));
        assertTrue(count(poll, "proveDbgengTracePid(trace, snap, pid)") >= 2);
        assertTrue(poll.contains("new MappedAttachLocation("));
        assertFalse("Attach must not fabricate a static mapping",
                poll.contains("addMapping") || poll.contains("createMapping"));
        assertFalse("Attach must not close the operator's static Program",
                binding.contains("closeProgram(") || poll.contains("closeProgram("));
    }

    public void testAttachProvesRequestedPidInsideDbgengTraceBeforeAdoption()
            throws IOException {
        String src = source();
        String attach = body(src, "/debugger/attach");
        int target = attach.indexOf("waitForTargetConnection");
        int proof = attach.indexOf("waitForDbgengTracePid(");
        int adoption = attach.indexOf("new NativeDebuggerSession");
        assertTrue("Trace PID proof must follow target connection",
                target >= 0 && proof > target);
        assertTrue("Trace PID proof must precede session adoption",
                adoption > proof);

        assertTrue(src.contains("\"DbgRoot\".equals(root.getSchema().getName().toString())"));
        assertTrue(src.contains("attributeChild(root, snap, \"Sessions\")"));
        assertTrue(src.contains("elementChild(sessions, snap, 0)"));
        assertTrue(src.contains("attributeChild(session0, snap, \"Processes\")"));
        assertTrue(src.contains("process.getAttribute(snap, \"PID\")"));
        assertTrue(src.contains("pidEntry.getTargetSchema().getType() != Long.class"));
        assertTrue(src.contains("instanceof Long actualPid"));
        assertTrue(src.contains("TraceRMI did not publish exactly the requested PID"));
        assertTrue(attach.contains("\"trace_process_object_path\""));
    }

    public void testDetachUsesOnlyGhidraDetachActionAndRetainsSessionOnFailure() throws IOException {
        String src = source();
        String detach = body(src, "/debugger/detach");
        assertTrue(src.contains("ActionName.DETACH"));
        assertTrue(detach.contains("beginReprovedSessionDetachAttempt("));
        assertTrue(detach.contains("target_preserved"));
        assertFalse("Detach must never fall back to target kill", detach.contains("ActionName.KILL"));
        assertTrue(detach.contains("nativeDetachInProgress = true"));
        assertTrue(detach.contains("nativeDetachInProgress = false"));
        assertTrue(detach.contains("PluginTool tool = session.tool()"));
        assertTrue(detach.contains("removeOwnedBreakpoints(session, deadline)"));

        int firstRecordedLookup = detach.indexOf("nativeDetachAttempts.get(");
        int retryObservation = detach.indexOf(
                "observeRecordedSessionDetach(", firstRecordedLookup);
        int dispatch = detach.indexOf(
                "beginReprovedSessionDetachAttempt(", retryObservation);
        assertTrue("A repeated detach must observe its recorded attempt before a " +
                        "first-time DETACH can be prepared",
                firstRecordedLookup >= 0 && retryObservation > firstRecordedLookup &&
                        dispatch > retryObservation);
        assertFalse("A retry must never select an action for a second dispatch",
                detach.substring(firstRecordedLookup, dispatch)
                        .contains("ActionName.DETACH"));
        assertTrue("Outcome-unknown detach must retain the session and explicitly " +
                        "forbid an action retry",
                src.contains("\"detach_action_outcome_unknown\"") &&
                        src.contains("\"retry_detach_action\", false"));
        assertTrue("Failure path must retain session identity", detach.contains("session was retained"));

        int cleanupStart = src.indexOf(
                "private boolean safelyDetachAndCloseLaunchResult(");
        int cleanupEnd = src.indexOf(
                "private void retainPendingCleanup(", cleanupStart);
        String cleanup = src.substring(cleanupStart, cleanupEnd);
        assertTrue(cleanup.contains(
                "target == null || !target.isValid()"));
        assertTrue(cleanup.contains(
                "waitForDbgengTracePid("));
        assertTrue(cleanup.contains(
                "requireExactTargetAction("));
        assertTrue(cleanup.contains(
                "traceMgr.getCurrentFor(result.trace())"));
        assertTrue(cleanup.contains(
                "current.getSnap() != recheckedSnap"));
        int cleanupDetach = cleanup.indexOf("beginExactDetachAttempt(");
        int cleanupAwait = cleanup.indexOf(
                "awaitExactDetachAttempt(detachAttempt, deadline)",
                cleanupDetach);
        int cleanupPreserve = cleanup.indexOf(
                "targetPreservationProved(() -> isSameLiveProcess(",
                cleanupAwait);
        int cleanupClose = cleanup.indexOf(
                "closeLaunchResultQuietly(result, deadline)",
                cleanupPreserve);
        int cleanupReprove = cleanup.indexOf(
                "targetPreservationProved(() -> isSameLiveProcess(",
                cleanupClose);
        assertTrue("Cleanup must await the exact one-shot DETACH, prove the " +
                        "target, close that exact launcher, then re-prove the target",
                cleanupDetach >= 0 && cleanupAwait > cleanupDetach &&
                        cleanupPreserve > cleanupAwait &&
                        cleanupClose > cleanupPreserve &&
                        cleanupReprove > cleanupClose);
        assertFalse("Cleanup must not wait for a Target kept alive by the launcher",
                cleanup.contains("waitForTargetDisconnect("));
        assertFalse("Failed cleanup must never close the launcher in finally",
                cleanup.contains("finally"));
    }

    public void testNativeDetachAttemptIsRecordedBeforeInvokeAndNeverMakesUnknownOutcomesRetryable()
            throws IOException {
        String src = source();
        int attemptStart = src.indexOf("private static final class NativeDetachAttempt");
        int attemptEnd = src.indexOf("static final class ProgramConsumerLease", attemptStart);
        String attempt = src.substring(attemptStart, attemptEnd);
        int synchronousInvoke = attempt.indexOf("action.invokeAsync(false)");
        int asyncCompletion = attempt.indexOf("actionFuture.whenComplete", synchronousInvoke);
        int syncFailure = attempt.indexOf("catch (Throwable failure)", asyncCompletion);
        assertTrue("The attempt must retain one completion future around the action call",
                attempt.contains("private final CompletableFuture<Void> completion") &&
                        synchronousInvoke >= 0 && asyncCompletion > synchronousInvoke &&
                        syncFailure > asyncCompletion);
        assertTrue("A null completion future, asynchronous failure, and synchronous " +
                        "throw must all become a retained exceptional outcome",
                attempt.contains("actionFuture == null") &&
                        count(attempt, "completion.completeExceptionally") >= 3);
        assertTrue("Pending, failed, and cancelled attempts must all remain unknown",
                attempt.contains("return !completedSuccessfully()") &&
                        attempt.contains("!completion.isCompletedExceptionally()") &&
                        attempt.contains("!completion.isCancelled()"));

        int beginStart = src.indexOf("private NativeDetachAttempt beginExactDetachAttempt(");
        int beginEnd = src.indexOf("private boolean awaitExactDetachAttempt(", beginStart);
        String begin = src.substring(beginStart, beginEnd);
        int existing = begin.indexOf("nativeDetachAttempts.get(result)");
        int record = begin.indexOf("nativeDetachAttempts.put(result, attempt)");
        int dispatch = begin.indexOf("attempt.dispatch(action)");
        assertTrue("The exact launcher identity must be recorded before invokeAsync " +
                        "can be reached",
                existing >= 0 && record > existing && dispatch > record);
        assertFalse("An existing launcher attempt must return without a second dispatch",
                begin.substring(existing, record).contains("attempt.dispatch(action)"));

        int awaitStart = src.indexOf("private boolean awaitExactDetachAttempt(");
        int awaitEnd = src.indexOf("private void forgetConclusiveLaunchLifecycle(",
                awaitStart);
        String await = src.substring(awaitStart, awaitEnd);
        assertTrue("Retries must observe the same future within the shared deadline",
                await.contains("attempt.completion.get(wait, TimeUnit.NANOSECONDS)") &&
                        await.contains("deadline.remainingNanos(") &&
                        await.contains("Math.min(") &&
                        await.contains("the action will not be replayed"));
        assertFalse("Observing an attempt must not re-dispatch DETACH",
                await.contains("invokeAsync") || await.contains("ActionName.DETACH"));
    }

    public void testIncompleteAttachCleanupClosesOnlyAfterObservedDisconnectAndIdentityProof()
            throws IOException {
        String src = source();
        int start = src.indexOf(
                "private boolean safelyDetachAndCloseLaunchResult(");
        int end = src.indexOf("private void retainPendingCleanup(", start);
        String cleanup = src.substring(start, end);

        int disconnected = cleanup.indexOf("target == null || !target.isValid()");
        int exactProof = cleanup.indexOf(
                "targetPreservationProved(() -> isSameLiveProcess(",
                disconnected);
        int close = cleanup.indexOf("closeLaunchResultQuietly(result, deadline)",
                disconnected);
        assertTrue("An invalid/missing target is an observed disconnect only after " +
                        "exact live-process identity is proved",
                disconnected >= 0 && exactProof > disconnected && close > exactProof);
        assertTrue("Missing target service is not an observed disconnect",
                cleanup.contains("if (targetSvc == null) return false"));
        assertTrue("False or throwing identity proof must retain pending cleanup",
                src.contains("boolean targetPreservationProved(") &&
                        cleanup.contains("if (!targetPreservationProved"));
        assertFalse("Recovery must never kill the target",
                cleanup.contains("ActionName.KILL"));
    }

    public void testLiveMutationsReprovePidTraceAndTargetImmediatelyBeforeActing()
            throws IOException {
        String src = source();
        int proofStart = src.indexOf(
                "private Target requireReprovedSessionTarget(");
        int proofEnd = src.indexOf(
                "private String requireOwnedThreadObjectPath(", proofStart);
        String proof = src.substring(proofStart, proofEnd);
        assertTrue(proof.contains("requirePresentTarget(ctx)"));
        assertTrue(proof.contains("validateLiveProcessIdentity("));
        assertTrue(proof.contains("proveDbgengTracePid("));
        assertTrue(proof.contains(
                "session.traceProcessObjectPath().equals(processPath)"));
        assertTrue("Process identity must be checked again after trace proof",
                count(proof, "validateLiveProcessIdentity(") >= 2);
        assertTrue("Present target must be checked again after trace proof",
                count(proof, "requirePresentTarget(ctx)") >= 2);

        int actionStart = src.indexOf(
                "private void invokeReprovedSessionAction(");
        int actionEnd = src.indexOf(
                "private boolean closeLaunchResultQuietly(", actionStart);
        String action = src.substring(actionStart, actionEnd);
        int select = action.indexOf("requireExactTargetAction(");
        int finalProof = action.indexOf(
                "requireReprovedSessionTarget(ctx)", select);
        int freshSelect = action.indexOf(
                "requireExactTargetAction(", finalProof);
        int invoke = action.indexOf(
                "invokeTargetAction(action)", freshSelect);
        assertTrue("Action selection must be followed by final identity reproof",
                select >= 0 && finalProof > select);
        assertTrue("Final reproof must be followed by a fresh action selection",
                freshSelect > finalProof);
        assertTrue("Fresh action selection must immediately gate invocation",
                invoke > freshSelect);

        for (String path : new String[]{
                "/debugger/resume",
                "/debugger/interrupt",
        }) {
            assertTrue(path + " must use the fully re-proved action sink",
                    body(src, path).contains(
                            "invokeReprovedSessionAction("));
        }
        String detach = body(src, "/debugger/detach");
        assertTrue("DETACH must use its dedicated reproof-and-recording sink",
                detach.contains("beginReprovedSessionDetachAttempt("));
        assertFalse("DETACH must not use the generic replayable action sink",
                detach.contains("invokeReprovedSessionAction("));
        for (String path : new String[]{
                "/debugger/step_into",
                "/debugger/step_over",
                "/debugger/step_out",
        }) {
            assertTrue(path + " must re-prove target plus exact current thread",
                    body(src, path).contains(
                            "invokeReprovedThreadAction("));
        }
        int threadActionStart = src.indexOf(
                "private void invokeReprovedThreadAction(");
        int threadActionEnd = src.indexOf(
                "private boolean closeLaunchResultQuietly(",
                threadActionStart);
        String threadAction = src.substring(
                threadActionStart, threadActionEnd);
        assertTrue(count(
                threadAction,
                "requireOwnedThreadObjectPath(ctx)") >= 2);
        assertTrue(threadAction.contains(
                "requireReprovedSessionTarget(ctx)"));
        assertTrue("Thread actions must refresh the action descriptor after reproof",
                count(threadAction, "requireExactTargetAction(") >= 2);

        int cleanupStart = src.indexOf(
                "private BreakpointCleanupReceipt removeOwnedBreakpointArtifacts(");
        int cleanupEnd = src.indexOf(
                "private void removeOwnedBreakpoints(", cleanupStart);
        String cleanup = src.substring(cleanupStart, cleanupEnd);
        int physicalProof = cleanup.lastIndexOf(
                "requireReprovedSessionTarget(ctx)",
                cleanup.indexOf("bpSvc.deleteLocs("));
        int physicalDelete = cleanup.indexOf("bpSvc.deleteLocs(");
        int bookmarkProof = cleanup.lastIndexOf(
                "requireReprovedSessionTarget(ctx)",
                cleanup.indexOf("removeBookmarkByExactIdentity("));
        int bookmarkDelete = cleanup.indexOf(
                "removeBookmarkByExactIdentity(");
        assertTrue("Physical breakpoint deletion must be identity-gated",
                physicalProof >= 0 && physicalDelete > physicalProof);
        assertTrue("Bookmark deletion must be identity-gated",
                bookmarkProof >= 0 && bookmarkDelete > bookmarkProof);
    }

    public void testStatusReportsBackendAndKnownNativeIdentity() throws IOException {
        String status = body(source(), "/debugger/status");
        assertTrue(status.contains("status.put(\"backend\""));
        assertTrue(status.contains("native_backend"));
        assertTrue(status.contains("target_pid"));
        assertTrue(status.contains("target_start_identity"));
        assertTrue(status.contains("native_session_trace"));
        assertTrue(status.contains("native_session_initial_snapshot"));
        assertTrue(status.contains("program_executable_sha256"));
        assertTrue(status.contains("trace_process_object_path"));
        assertTrue(status.contains("native_cleanup_pending"));
        assertTrue(status.contains("native_detach_in_progress"));
        assertTrue(status.contains(
                "native_execution_control_in_progress"));
        assertTrue(status.contains("selected_snapshot"));
        assertTrue(status.contains("live_target_snapshot"));
        assertTrue(status.contains("selected_is_target_present"));
        assertTrue(status.contains(
                "selected_snapshot_module_count"));
        assertTrue(status.contains(
                "beginSessionUse(session)"));
        assertFalse(status.contains("session == null ? displayedTrace"));
    }

    public void testTraceVisibilityIsLimitedToTheMcpOwnedSession()
            throws IOException {
        String src = source();
        String status = body(src, "/debugger/status");
        String traces = body(src, "/debugger/traces");

        assertTrue(status.contains("mcp_owned_trace_count"));
        assertFalse("Status must not count or inspect foreign open traces",
                status.contains("getOpenTraces()"));
        assertFalse("Status must not inspect Ghidra's globally displayed trace",
                status.contains("getCurrentTrace()"));

        assertTrue(traces.contains("NativeDebuggerSession session"));
        assertTrue(traces.contains("beginSessionUse(session)"));
        assertTrue("No owned session must disclose an empty list",
                traces.contains("Response.ok(List.of())"));
        assertTrue(traces.contains("Trace trace = ctx.trace"));
        assertTrue(traces.contains("mcp_owned\", true"));
        assertFalse("The endpoint must never enumerate unrelated traces",
                traces.contains("getOpenTraces()"));
        assertFalse("The endpoint must not reveal Ghidra's globally selected trace",
                traces.contains("getCurrentTrace()"));
    }

    public void testNativeContextIsBoundToSessionTrace() throws IOException {
        String src = source();
        int start = src.indexOf(
                "private SessionUse beginSessionUse()");
        int end = src.indexOf("private Target getTarget(", start);
        String context = src.substring(start, end);
        assertTrue(context.contains(
                "nativeAttachInProgress || nativeDetachInProgress"));
        assertTrue(context.contains(
                "nativeBreakpointMutationInProgress"));
        assertTrue(context.contains("nativeSession == null"));
        assertTrue(context.contains("nativeSessionUseCount++"));
        assertTrue(context.contains("contextForSession(session)"));
        assertTrue(context.contains(
                "private TraceContext contextForSession("));
        assertTrue(context.contains("PluginTool tool = session.tool()"));
        assertTrue(context.contains("Trace trace = session.trace()"));
        assertTrue(context.contains("traceMgr.getCurrentFor(trace)"));
        assertFalse(context.contains("traceMgr.getCurrentTrace()"));
        assertFalse(src.contains("getContext()"));

        int liveStart = src.indexOf("private boolean hasLiveTarget()");
        int liveEnd = src.indexOf("private Target waitForTargetConnection", liveStart);
        String live = src.substring(liveStart, liveEnd);
        assertTrue(live.contains("for (Trace trace : traceMgr.getOpenTraces())"));
    }

    public void testDynamicToStaticUsesGhidraMappingService() throws IOException {
        String src = source();
        String mapping = body(src, "/debugger/dynamic_to_static");
        assertTrue(mapping.contains("waitForExactMappingTranslation("));
        assertTrue(src.contains("@Param(value = \"trace_module_path\""));
        assertTrue(src.contains("String traceModulePath"));
        assertTrue(mapping.contains("getExactOpenProgram(programName)"));
        assertTrue(mapping.contains("\"static_address\""));
        assertTrue(mapping.contains("\"program\""));
        assertTrue(mapping.contains("\"trace_module_path\""));
        assertTrue(mapping.contains("\"module_image_sha256\""));
        assertFalse(mapping.contains("\"note\""));

        String reverse = body(src, "/debugger/static_to_dynamic");
        assertTrue(reverse.contains("waitForExactMappingTranslation("));
        assertTrue(src.contains("getLoadedModuleByPath(snap, requiredTraceModulePath)"));
        assertTrue(src.contains("requiredTraceModulePath.equals(module.getPath())"));
        assertTrue(src.contains("module.getRange(snap)"));
        assertTrue(src.contains("findAllOverlapping(point, Lifespan.at(snap))"));
        assertTrue(src.contains("Files.isSameFile(imported, runtime)"));
        assertTrue(src.contains("requireProgramSha256(program, runtime)"));
        assertTrue(src.contains("requireModuleOwnedByTraceProcess("));
        assertTrue(src.contains("traceProcessObjectPath + \".Modules[\""));
    }

    public void testTranslationsBindExactProgramBeforeQueryingGhidraMappings()
            throws IOException {
        String src = source();
        String[] translations = {
                body(src, "/debugger/static_to_dynamic"),
                body(src, "/debugger/dynamic_to_static")
        };
        for (String translation : translations) {
            int exactProgram = translation.indexOf("getExactOpenProgram(programName)");
            int bind = translation.indexOf(
                    "openExactProgramInDebuggerTool(ctx.tool, program)");
            int poll = translation.indexOf("waitForExactMappingTranslation(", bind);
            assertTrue("Each translation must bind the exact Program in Debugger " +
                            "before delegating to the bounded automatic-mapping poll",
                    exactProgram >= 0 && bind > exactProgram && poll > bind);
            assertTrue(translation.contains(
                    "requireReprovedSessionTarget(mappingContext) != target"));
            assertFalse("Translations must not manufacture static mappings",
                    translation.contains("addMapping") ||
                            translation.contains("createMapping"));
            assertFalse("Translations must not close the operator's Program",
                    translation.contains("closeProgram("));
        }

        int pollStart = src.indexOf("private ExactMappingTranslation " +
                "waitForExactMappingTranslation(");
        int pollEnd = src.indexOf("private void waitForNextAutomaticMappingPoll", pollStart);
        String poll = src.substring(pollStart, pollEnd);
        assertTrue(poll.contains("TimeUnit.MILLISECONDS.toNanos(ACTION_TIMEOUT_MS)"));
        assertTrue(count(poll, "contextForSession(session)") >= 2);
        assertTrue(count(poll, "requireReprovedSessionTarget(fresh)") >= 2);
        assertTrue(poll.contains("mappingSvc.changesSettled().get("));
        assertTrue(poll.contains("mappingSvc.getDynamicLocationFromStatic("));
        assertTrue(poll.contains("mappingSvc.getStaticLocationFromDynamic("));
        assertTrue(poll.contains("requireCheckedModuleMapping("));
        int dynamicBranch = poll.indexOf("if (staticToDynamic)");
        int staticConstruction = poll.indexOf(
                "new ghidra.program.util.ProgramLocation(\n" +
                        "                        program, requestedStatic)");
        assertTrue("Dynamic-to-static must not construct a static ProgramLocation " +
                        "until the static-to-dynamic branch supplies a real address",
                dynamicBranch >= 0 && staticConstruction > dynamicBranch);
        assertTrue("Dynamic-to-static starts with no requested static address and " +
                        "must obtain it only from Ghidra's mapping service",
                poll.contains("ghidra.program.util.ProgramLocation staticLocation = null;") &&
                        poll.contains("staticLocation = mappingSvc.getStaticLocationFromDynamic("));
        assertFalse("The automatic mapping poll must never manufacture a mapping",
                poll.contains("addMapping") || poll.contains("createMapping"));
        assertFalse("The automatic mapping poll must never close a Program",
                poll.contains("closeProgram("));
    }

    public void testBreakpointsUseExactArtifactLedgerAndPreserveForeignArtifacts()
            throws IOException {
        String src = source();
        String set = body(src, "/debugger/set_breakpoint");
        String remove = body(src, "/debugger/remove_breakpoint");
        assertTrue(src.contains("\"GhidraMCP:\" + UUID.randomUUID()"));
        assertTrue(set.contains("placeBreakpointAt("));
        assertTrue("Breakpoint placement must use the Program/static overload so " +
                        "the token-bound bookmark and mapped physical location share " +
                        "one logical identity",
                set.contains(
                        "program, staticLocation.getAddress()"));
        assertFalse("Breakpoint placement must not use the trace-only overload and " +
                        "then demand a Program bookmark it cannot guarantee",
                set.contains(
                        "ctx.trace, addr, 1"));
        assertTrue(set.contains("requireReprovedSessionTarget(ctx)"));
        assertTrue(src.contains("requireCheckedModuleMapping("));
        assertTrue(set.contains(
                "requireExclusiveBreakpointMapping("));
        assertTrue(set.contains(
                "waitForExactMappingTranslation("));
        assertTrue(src.contains(
                "placementFuture.isDone()"));
        assertTrue(set.contains("trace_module_path"));
        assertTrue(set.contains("changesSettled()"));
        assertTrue(set.contains("new OwnedBreakpointArtifacts("));
        assertTrue(src.contains(
                "traceLocationIsBoundToBookmark("));
        assertTrue("Breakpoint placement must be dispatched exactly once",
                count(set, "placeBreakpointAt(") == 1);
        assertTrue("Placement reconciliation must use one monotonic deadline",
                set.contains("placementDeadlineNanos"));
        assertTrue("Placement must poll the exact strong linkage instead of " +
                        "weakening ownership when Ghidra publishes split artifacts",
                src.contains(
                        "waitForExactBreakpointReconciliation(") &&
                        src.contains("program.flushEvents()") &&
                        src.contains("fresh.trace().flushEvents()") &&
                        src.contains("mappingSvc.changesSettled().get(") &&
                        src.contains("bpSvc.changesSettled().get("));
        assertTrue("A timed-out settlement barrier must skip ownership authorization",
                src.contains("if (!mappingSettled)") &&
                        src.contains("if (!breakpointsSettled)"));
        assertTrue("The physical row must exactly match the requested one-byte " +
                        "software-execute breakpoint before it is ledgered",
                src.contains("observedRange.getMinAddress()") &&
                        src.contains("observedRange.getMaxAddress()") &&
                        src.contains(
                                "TraceBreakpointKind.SW_EXECUTE"));
        assertFalse("Placement reconciliation must not pump Swing from the HTTP worker",
                src.contains("Swing.allowSwingToProcessEvents()"));
        assertTrue("Reconciliation timeout must latch ambiguity rather than replay placement",
                set.contains("blockBreakpointAmbiguity(") &&
                        set.contains(
                                "Breakpoint reconciliation failed at "));
        assertTrue(set.contains(
                "automatic cleanup and detach are blocked"));
        assertTrue(src.contains("bookmark.getId()"));
        assertTrue(src.contains("location.getObjectKey()"));
        assertTrue(src.contains("bpSvc.deleteLocs(") &&
                src.contains("remainingOwned"));
        assertTrue(src.contains("removeBookmarkByExactIdentity("));
        assertTrue(src.contains(
                "traceLocationIsBoundToBookmark("));
        assertTrue("Ghidra bookmark replacement may be rebound only through " +
                        "the cleanup-specific exact reconciliation barrier",
                src.contains(
                        "waitForExactBreakpointCleanupReconciliation(") &&
                        src.contains("bookmarkReplacedByGhidra") &&
                        src.contains("bookmarkSemanticsMatch("));
        assertTrue("The replacement proof must retain all stable physical " +
                        "identity fields and the exclusive strong logical link",
                src.contains("traceLocationMatches(") &&
                        src.contains("owned.traceLocations().size() != 1") &&
                        src.contains("logicalBreakpointsAt(") &&
                        src.contains("logicals.size() != 1") &&
                        src.contains(
                                "traceLocationIsBoundToBookmark("));
        assertTrue("Cleanup reconciliation must re-prove module and mapping " +
                        "identity after both event pipelines settle",
                src.contains("owned.program().flushEvents()") &&
                        src.contains("fresh.trace().flushEvents()") &&
                        src.contains("requireCheckedModuleMapping(") &&
                        src.contains("requireExclusiveBreakpointMapping("));
        assertTrue("A post-delete bookmark successor requires the persisted " +
                        "physical-delete lineage and exact bookmark-only logical proof",
                src.contains("journaledGhidraSuccessor") &&
                        src.contains(
                                "PHYSICAL_DELETE_DISPATCHING") &&
                        src.contains(
                                "PHYSICAL_DELETE_OBSERVED") &&
                        src.contains(
                                "bookmarkOnlyLogicalBreakpointIsExact("));
        assertTrue("An enabled/disabled successor may be rebound only while " +
                        "Ghidra still exposes a valid breakpoint bookmark type",
                src.contains(
                        "isBreakpointBookmark(currentBookmark)") &&
                        src.contains(
                                "currentLocation == null"));
        assertTrue("Outcome-unknown physical deletion must be journaled and " +
                        "observed without replay",
                src.contains("BreakpointCleanupState") &&
                        src.contains("beginPhysicalDelete()") &&
                        src.contains("recordPhysicalDeleteFuture(") &&
                        src.contains(
                                "refusing to replay it"));
        assertTrue("Success must require repeated final absence across both " +
                        "event pipelines",
                src.contains(
                        "waitForStableBreakpointCleanupAbsence(") &&
                        src.contains("stablePasses >= 3") &&
                        src.contains(
                                "lastLogicalCount == 0"));
        assertTrue("Exact bookmark identity and uniqueness must be rechecked " +
                        "inside the Program transaction",
                src.contains(
                        "Owned breakpoint bookmark changed identity inside the cleanup transaction") &&
                        src.contains(
                                "exactAddressBookmarks.size() != 1"));
        assertTrue("The cleanup response must disclose any Ghidra-managed " +
                        "bookmark-ID replacement for audit",
                remove.contains("bookmark_replaced_by_ghidra") &&
                        remove.contains("original_bookmark_id") &&
                        remove.contains("removed_bookmark_id"));
        assertTrue("Physical ownership must be exclusive across every trace, not " +
                        "only the current trace",
                src.contains("logical.getTraceBreakpoints()"));
        assertTrue("The owner token must match exactly",
                src.contains(
                        "Objects.equals(bookmark.getComment(), ownerToken)"));
        assertTrue(src.contains(
                "breakpointAmbiguityResolved("));
        assertTrue("Ambiguity recovery must search every logical breakpoint, " +
                        "not just the current trace snapshot",
                src.contains("bpSvc.getAllBreakpoints()"));
        assertTrue("Ambiguity recovery must retain the latch while any exact " +
                        "logical or physical owner token remains",
                src.contains("logical.getName()") &&
                        src.contains("location.getName(maxSnap)") &&
                        src.contains("location.getComment(maxSnap)"));
        assertTrue("Cross-trace token inspection must hold the trace read lock " +
                        "and ignore only rows invalid at that trace's latest snapshot",
                src.contains("locationTrace.lockRead()") &&
                        src.contains("location.isValid(maxSnap)"));
        assertTrue(remove.contains(
                "ambiguity_revalidated"));
        assertTrue(remove.contains(
                "foreign_artifacts_preserved"));
        assertTrue(src.contains(
                "A physical breakpoint appeared before bookmark cleanup"));
        assertTrue(remove.contains("removeOwnedBreakpointArtifacts("));
        assertTrue(remove.contains("requireReprovedSessionTarget(ctx)"));
        assertTrue(remove.contains("No exact MCP artifact ledger exists"));
        assertFalse(src.contains("bpSvc.deleteAll("));
        assertFalse(remove.contains("getName()"));
        assertTrue(src.contains("nativeBreakpointMutationInProgress"));
        String list = body(src, "/debugger/list_breakpoints");
        assertTrue(list.contains(
                "location.isValid("));
        assertTrue(list.contains(
                "ambiguity_owner_token_match"));
    }

    public void testLateAttachCleanupRetainsGateUntilCompletion()
            throws IOException {
        String attach = body(source(), "/debugger/attach");
        assertTrue(attach.contains("lateCleanupPending = true"));
        assertTrue(attach.contains("retainPendingCleanup("));
        assertTrue(attach.contains("finally"));
        assertTrue(attach.contains("finishNativeAttachLifecycle()"));
        assertTrue(attach.contains("if (!lateCleanupPending)"));
        assertTrue(source().contains(
                "static void finishNativeAttachLifecycle()"));
    }

    public void testNativeSessionOwnsExactProgramConsumerUntilConclusiveCleanup()
            throws IOException {
        String src = source();
        String attach = body(src, "/debugger/attach");
        String detach = body(src, "/debugger/detach");

        int acquire = attach.indexOf("ProgramConsumerLease.acquire(program)");
        int publish = attach.indexOf("new NativeDebuggerSession");
        assertTrue("Program consumer must be acquired before session publication",
                acquire >= 0 && publish > acquire);
        assertTrue("Failed attach must retain the lease with pending cleanup",
                attach.contains("sessionProgramLease") &&
                        attach.contains("retainPendingCleanup("));
        assertTrue(src.contains("program.addConsumer(lease.consumer)"));
        assertTrue(src.contains("program.isUsedBy(lease.consumer)"));
        assertTrue(src.contains("program.release(consumer)"));
        assertTrue("Final Program release must save changed, savable state",
                src.contains("domainFile.save(TaskMonitor.DUMMY)"));
        assertTrue("A failed durable save must retain cleanup ownership",
                src.contains("if (program.isChanged())") &&
                        src.contains("if (!program.canSave())"));

        int pendingRelease = detach.indexOf("pending.programLease()");
        int pendingClear = detach.indexOf("pendingNativeCleanup = null");
        assertTrue("Pending cleanup must release its lease before state clears",
                pendingRelease >= 0 && pendingClear > pendingRelease);
        assertTrue("A failed pending lease release must retain cleanup ownership",
                detach.substring(pendingRelease, pendingClear)
                        .contains("return Response.err"));

        int alreadyDisconnectedClear = detach.indexOf(
                "clearNativeSessionAfterConclusiveCleanup(session)");
        int alreadyDisconnectedRelease = detach.lastIndexOf(
                "proveTargetPreservedThenReleaseProgramLease(",
                alreadyDisconnectedClear);
        assertTrue("Already-disconnected cleanup must release before clearing session",
                alreadyDisconnectedRelease >= 0 &&
                        alreadyDisconnectedClear > alreadyDisconnectedRelease);
        assertTrue("A failed first release must retain the session",
                detach.substring(alreadyDisconnectedRelease, alreadyDisconnectedClear)
                        .contains("return Response.err"));
        assertTrue("Lease release is terminal and must not be retried",
                src.contains("if (releaseAttempted) return false"));

        int cleanup = detach.indexOf("removeOwnedBreakpoints(session, deadline)");
        int dispatch = detach.indexOf("beginReprovedSessionDetachAttempt(", cleanup);
        int await = detach.indexOf("awaitExactDetachAttempt(attempt, deadline)",
                dispatch);
        int observe = detach.indexOf("observeRecordedSessionDetach(", await);
        assertTrue("Conclusive detach must clean exact breakpoints, record/dispatch " +
                        "one action, await it under the shared deadline, then observe it",
                cleanup >= 0 && dispatch > cleanup && await > dispatch &&
                        observe > await);
        assertTrue("The first attempt must retain an unknown outcome instead of retrying",
                detach.substring(await, observe).contains(
                        "\"detach_action_outcome_unknown\""));

        int observerStart = src.indexOf("private Response observeRecordedSessionDetach(");
        int observerEnd = src.indexOf("private String validateSessionProgramLease(",
                observerStart);
        String observer = src.substring(observerStart, observerEnd);
        int completed = observer.indexOf("awaitExactDetachAttempt(attempt, deadline)");
        int preserve = observer.indexOf(
                "targetPreservationProved(() -> isSameLiveProcess(session))");
        int close = observer.indexOf(
                "closeLaunchResultQuietly(launchResult, deadline)");
        int release = observer.indexOf(
                "proveTargetPreservedThenReleaseProgramLease(");
        int clear = observer.indexOf(
                "clearNativeSessionAfterConclusiveCleanup(session)");
        assertTrue("Recorded-action cleanup must complete DETACH, preserve the exact " +
                        "process, close the launcher, release the lease, then clear state",
                completed >= 0 && preserve > completed && close > preserve &&
                        release > close && clear > release);
        assertTrue("A conclusive detach receipt must state the control session is " +
                        "inactive, the launcher connection is closed, and the target lives",
                observer.contains("\"session_active\", false") &&
                        observer.contains("\"session_retained\", false") &&
                        observer.contains("\"connection_closed\", true") &&
                        observer.contains("\"launcher_closed\", true") &&
                        observer.contains("\"program_lease_released\", true") &&
                        observer.contains("\"target_connected\", false") &&
                        observer.contains("\"cleanup_pending\", false") &&
                        observer.contains("\"target_alive\", true"));
        assertTrue("Every inconclusive cleanup result must retain the session without replaying",
                observer.contains("session retained without replaying DETACH") &&
                        observer.contains("\"retry_detach_action\", false"));
        int ambiguity = detach.indexOf("nativeBreakpointCleanupBlockReason != null");
        assertTrue("Breakpoint ambiguity must reject before any lease release",
                ambiguity >= 0 && observe > ambiguity);

        int clearStart = src.indexOf(
                "private void clearNativeSessionAfterConclusiveCleanup(");
        int clearEnd = src.indexOf("private void retainPendingCleanup(", clearStart);
        String clearHelper = src.substring(clearStart, clearEnd);
        int forgetAttempt = clearHelper.indexOf("nativeDetachAttempts.remove(");
        int forgetClose = clearHelper.indexOf("nativeLaunchCloseFutures.remove(");
        int forgetSession = clearHelper.indexOf("nativeSession = null");
        assertTrue("Attempt and launcher-close maps may clear only with the conclusively " +
                        "cleaned exact session",
                clearHelper.contains("if (nativeSession != session) return") &&
                        forgetAttempt >= 0 && forgetClose > forgetAttempt &&
                        forgetSession > forgetClose);

        int preservationStart = src.indexOf(
                "boolean targetPreservationProved(");
        int proofStart = src.indexOf(
                "boolean proveTargetPreservedThenReleaseProgramLease(");
        int proofEnd = src.indexOf("private boolean isSameLiveProcess(",
                proofStart);
        String preservation = src.substring(preservationStart, proofStart);
        String proof = src.substring(proofStart, proofEnd);
        int identity = preservation.indexOf(
                "targetPreservationProof.getAsBoolean()");
        int actualRelease = proof.indexOf(
                "releaseProgramLeaseAfterConclusiveCleanup(lease)");
        assertTrue("Exact live-process proof must precede durable lease release",
                identity >= 0 && proof.indexOf(
                        "targetPreservationProved(targetPreservationProof)") >= 0 &&
                        actualRelease > proof.indexOf(
                                "targetPreservationProved(targetPreservationProof)"));
        assertTrue("False or exceptional proof must retain ownership",
                preservation.contains("catch (Exception e)") &&
                        proof.contains("if (!targetPreservationProved") &&
                        proof.indexOf("return false") < actualRelease);
    }

    public void testThreadEnumerationUsesCurrentTraceSnapshot() throws IOException {
        String threads = body(source(), "/debugger/threads");
        assertTrue(threads.contains("getLiveThreads(ctx.snap)"));
        assertTrue(threads.contains("\"thread_count\""));
        assertTrue(threads.contains("\"current\""));
        assertTrue(count(
                threads,
                "requireReprovedSessionTarget(ctx)") >= 2);
    }

    public void testLiveTargetIoReprovesIdentityAndReportsAcceptedControls()
            throws IOException {
        String src = source();
        String registers = body(src, "/debugger/registers");
        String memory = body(src, "/debugger/read_memory");
        assertTrue(count(
                registers,
                "requireReprovedSessionTarget(ctx)") >= 3);
        assertTrue(count(
                registers,
                "requireOwnedThreadObjectPath(ctx)") >= 3);
        assertTrue(count(
                memory,
                "requireReprovedSessionTarget(ctx)") >= 3);
        for (String path : new String[]{
                "/debugger/threads",
                "/debugger/list_breakpoints",
                "/debugger/stack_trace",
                "/debugger/modules",
        }) {
            assertTrue(path + " must reprove the exact native target before and after reading",
                    count(
                        body(src, path),
                        "requireReprovedSessionTarget(ctx)") >= 2);
        }
        String mappingPoll = src.substring(
                src.indexOf("private ExactMappingTranslation " +
                        "waitForExactMappingTranslation("),
                src.indexOf("private void waitForNextAutomaticMappingPoll"));
        assertTrue("Address mappings must reprove the exact native target around " +
                        "fresh-snapshot reads",
                count(mappingPoll, "requireReprovedSessionTarget(fresh)") >= 2);
        assertTrue(count(
                body(src, "/debugger/stack_trace"),
                "requireOwnedThreadObjectPath(ctx)") >= 2);
        for (String path : new String[]{
                "/debugger/resume",
                "/debugger/interrupt",
                "/debugger/step_into",
                "/debugger/step_over",
                "/debugger/step_out",
        }) {
            String endpoint = body(src, path);
            assertTrue(path + " must not claim an unobserved target state",
                    endpoint.contains("\"action_accepted\""));
            assertTrue(path + " must convert post-dispatch uncertainty into " +
                            "the shared machine-readable no-replay response",
                    endpoint.contains(
                            "catch (TargetActionOutcomeUnknownException") &&
                            endpoint.contains(
                                    "runControlOutcomeUnknown("));
        }
        String interrupt = body(src, "/debugger/interrupt");
        assertTrue("An interrupt racing with a breakpoint stop must reprove and " +
                        "report the already-stopped state without claiming dispatch",
                interrupt.contains("TraceExecutionState.STOPPED") &&
                        interrupt.contains("\"already_stopped\"") &&
                        interrupt.contains("\"action_dispatched\", false"));
        assertTrue("A failure after the action side-effect boundary must be " +
                        "reported as outcome-unknown, never as not dispatched",
                src.contains("TargetActionOutcomeUnknownException") &&
                        src.contains(
                                "result.put(\"action_dispatched\", \"unknown\")") &&
                        src.contains(
                                "result.put(\"retry_safe\", false)") &&
                        interrupt.indexOf(
                                "catch (TargetActionOutcomeUnknownException") <
                                interrupt.indexOf(
                                        "catch (Exception actionFailure)"));
    }

    public void testUnqualifiedGenericLaunchIsNotAdvertised() throws IOException {
        String src = source();
        assertFalse(src.contains("path = \"/debugger/launch\""));
        assertFalse(src.contains("selectLaunchOffer("));
        assertEquals("Only the bounded attach implementation may launch a TraceRMI offer",
                1, count(src, ".launchProgram("));

        String catalog = Files.readString(
                Paths.get("tests", "endpoints.json"), StandardCharsets.UTF_8);
        assertFalse(catalog.contains("\"path\": \"/debugger/launch\""));
        assertTrue(catalog.contains("\"path\": \"/debugger/launch_offers\""));
        String attachCatalog = catalog.substring(
                catalog.indexOf("\"path\": \"/debugger/attach\""),
                catalog.indexOf("\"path\": \"/debugger/capabilities\""));
        assertFalse(attachCatalog.contains("\"python_executable\""));
        assertFalse(attachCatalog.contains("\"windbg_dir\""));
    }

    public void testExactProjectPathIdentityIsCaseSensitive() throws IOException {
        String src = source();
        int start = src.indexOf("private boolean matchesExactProgramIdentifier(");
        int end = src.indexOf("private Program getExactOpenProgram(", start);
        String matcher = src.substring(start, end);
        assertTrue(matcher.contains("getPathname().equals(expected)"));
        assertFalse(matcher.contains("equalsIgnoreCase"));
    }

    public void testTraceScopedActionsAllRequireNativeContext() throws IOException {
        String src = source();
        for (String path : new String[]{
                "/debugger/threads",
                "/debugger/list_breakpoints",
                "/debugger/registers",
                "/debugger/read_memory",
                "/debugger/stack_trace",
                "/debugger/modules",
                "/debugger/static_to_dynamic",
                "/debugger/dynamic_to_static",
        }) {
            String endpoint = body(src, path);
            assertTrue(path + " must acquire a native session-use lease",
                    endpoint.contains("beginSessionUse()"));
            assertTrue(path + " must close its native session-use lease",
                    endpoint.contains("try (use)"));
        }
        for (String path : new String[]{
                "/debugger/resume",
                "/debugger/interrupt",
                "/debugger/step_into",
                "/debugger/step_over",
                "/debugger/step_out",
        }) {
            String endpoint = body(src, path);
            assertTrue(path + " must acquire exclusive execution control",
                    endpoint.contains("beginExecutionControl()"));
            assertTrue(path + " must release exclusive execution control",
                    endpoint.contains("try (control)"));
        }
        assertTrue(src.contains(
                "nativeExecutionControlInProgress"));
        for (String path : new String[]{
                "/debugger/set_breakpoint",
                "/debugger/remove_breakpoint",
        }) {
            String endpoint = body(src, path);
            assertTrue(path + " must acquire the exclusive breakpoint gate",
                    endpoint.contains("beginBreakpointMutation()"));
            assertTrue(path + " must release the exclusive breakpoint gate",
                    endpoint.contains("endBreakpointMutation()"));
        }
    }

    private static String body(String src, String mcpPath) {
        int at = src.indexOf("path = \"" + mcpPath + "\"");
        assertTrue("Could not find @McpTool path=\"" + mcpPath + "\"", at >= 0);
        int open = src.indexOf('{', at);
        int depth = 1;
        int i = open + 1;
        while (i < src.length() && depth > 0) {
            char c = src.charAt(i++);
            if (c == '{') depth++;
            else if (c == '}') depth--;
        }
        return src.substring(open, i);
    }

    private static int count(String text, String needle) {
        int count = 0;
        int from = 0;
        while ((from = text.indexOf(needle, from)) >= 0) {
            count++;
            from += needle.length();
        }
        return count;
    }
}
