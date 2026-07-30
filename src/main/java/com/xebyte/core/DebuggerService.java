package com.xebyte.core;

import ghidra.app.services.DebuggerLogicalBreakpointService;
import ghidra.app.services.DebuggerControlService;
import ghidra.app.services.DebuggerStaticMappingService;
import ghidra.app.services.DebuggerTargetService;
import ghidra.app.services.DebuggerTraceManagerService;
import ghidra.app.services.ProgramManager;
import ghidra.app.services.TraceRmiLauncherService;
import ghidra.debug.api.ValStr;
import ghidra.debug.api.breakpoint.LogicalBreakpoint;
import ghidra.debug.api.control.ControlMode;
import ghidra.debug.api.model.DebuggerSingleObjectPathActionContext;
import ghidra.debug.api.target.ActionName;
import ghidra.debug.api.target.Target;
import ghidra.debug.api.tracermi.LaunchParameter;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer.LaunchConfigurator;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer.LaunchResult;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer.RelPrompt;
import ghidra.debug.api.tracemgr.DebuggerCoordinates;
import ghidra.framework.model.Project;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.ToolManager;
import ghidra.framework.model.ToolTemplate;
import ghidra.framework.model.Workspace;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.Program;
import ghidra.trace.model.Trace;
import ghidra.trace.model.TraceExecutionState;
import ghidra.trace.model.TraceLocation;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.breakpoint.TraceBreakpointLocation;
import ghidra.trace.model.breakpoint.TraceBreakpointKind;
import ghidra.trace.model.guest.TracePlatform;
import ghidra.trace.model.memory.TraceMemoryManager;
import ghidra.trace.model.memory.TraceMemorySpace;
import ghidra.trace.model.modules.TraceModule;
import ghidra.trace.model.modules.TraceStaticMapping;
import ghidra.trace.model.stack.TraceStack;
import ghidra.trace.model.stack.TraceStackFrame;
import ghidra.trace.model.target.TraceObject;
import ghidra.trace.model.target.TraceObjectValue;
import ghidra.trace.model.target.path.KeyPath;
import ghidra.trace.model.thread.TraceThread;
import ghidra.util.Msg;
import ghidra.util.LockHold;
import ghidra.util.database.ObjectKey;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;

/**
 * MCP endpoints for driving Ghidra's built-in debugger.
 *
 * <p>The GhidraMCPPlugin runs in the FrontEnd tool, which does NOT have
 * debugger services. This service finds a running CodeBrowser/Debugger tool
 * via {@link ToolManager#getRunningTools()} — the same pattern used by
 * {@link FrontEndProgramProvider} for ProgramManager access.</p>
 *
 * <p>The user must have Ghidra's dedicated Debugger tool open. In Ghidra
 * 12.1.2, open it from the main Project window's Tool Chest by selecting
 * Debugger. If that icon is absent, use Tools → Import Default Tools and
 * import {@code defaultTools/Debugger.tool}. The AI then uses these endpoints
 * to control the debug session while the user sees everything in Ghidra's
 * synchronized UI.</p>
 */
@McpToolGroup(value = "debugger",
        description = "Live debugging: attach, breakpoints, step, registers, memory. " +
                "Requires Ghidra's dedicated Debugger tool to be open.")
public class DebuggerService {

    private static final long ACTION_TIMEOUT_MS = 15_000;
    /**
     * End-to-end native attach is deliberately capped below four minutes.  This
     * is one monotonic endpoint budget, not a timeout granted to each phase.
     */
    private static final long NATIVE_ATTACH_ENDPOINT_MAX_MS = 150_000;
    /**
     * Detach includes owned-artifact cleanup, the exact DETACH action,
     * disconnect observation, and launcher close.  It must return with the
     * session retained when that single budget cannot prove cleanup.
     */
    private static final long NATIVE_DETACH_ENDPOINT_MAX_MS = 120_000;
    private static final long NATIVE_CLEANUP_RESERVE_MS = 30_000;
    private static final int MAX_MEMORY_READ = 4096;
    private static final int MAX_STACK_DEPTH = 256;
    private static final int MAX_PROCESS_RESULTS = 100;
    private static final long MAX_WINDOWS_PID = 0xffff_ffffL;
    private static final String NATIVE_DEBUGGER_BACKEND = "ghidra-tracermi-dbgeng";
    private static final String NATIVE_ATTACH_OFFER =
            "BATCH_FILE:local-dbgeng-attach.bat";
    private static final String DEBUGGER_PYTHON_ENV =
            "GHIDRA_DEBUGGER_PYTHON";
    private static final String DEBUGGER_WINDBG_ENV =
            "GHIDRA_DEBUGGER_WINDBG_DIR";

    /**
     * A monotonic, endpoint-wide budget.  Every externally waiting attach or
     * detach phase consumes this same endpoint instead of starting a new
     * timeout.  Callers must retain lifecycle state whenever it is exhausted.
     */
    private record NativeEndpointDeadline(String endpoint, long deadlineNanos,
                                          long cleanupReserveNanos) {
        static NativeEndpointDeadline attach(int requestedSeconds) {
            long requestedMillis = TimeUnit.SECONDS.toMillis(
                    Math.max(1, Math.min(requestedSeconds,
                            (int) TimeUnit.MILLISECONDS.toSeconds(
                                    NATIVE_ATTACH_ENDPOINT_MAX_MS -
                                            NATIVE_CLEANUP_RESERVE_MS))));
            return new NativeEndpointDeadline("Native dbgeng attach",
                    System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(
                            Math.min(requestedMillis + NATIVE_CLEANUP_RESERVE_MS,
                                    NATIVE_ATTACH_ENDPOINT_MAX_MS)),
                    TimeUnit.MILLISECONDS.toNanos(NATIVE_CLEANUP_RESERVE_MS));
        }

        static NativeEndpointDeadline detach() {
            return new NativeEndpointDeadline("Native dbgeng detach",
                    System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(
                            NATIVE_DETACH_ENDPOINT_MAX_MS),
                    TimeUnit.MILLISECONDS.toNanos(NATIVE_CLEANUP_RESERVE_MS));
        }

        static NativeEndpointDeadline action() {
            return new NativeEndpointDeadline("Native debugger action",
                    System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(
                            ACTION_TIMEOUT_MS), 0);
        }

        long remainingNanos(String phase) throws TimeoutException {
            long remaining = deadlineNanos - System.nanoTime();
            if (remaining <= 0) {
                throw new TimeoutException(endpoint + " deadline elapsed before " + phase);
            }
            return remaining;
        }

        long remainingNanosBeforeCleanup(String phase) throws TimeoutException {
            long remaining = deadlineNanos - System.nanoTime() - cleanupReserveNanos;
            if (remaining <= 0) {
                throw new TimeoutException(endpoint + " reached its reserved cleanup window before " + phase);
            }
            return remaining;
        }

        long cutoffNanos(String phase) throws TimeoutException {
            remainingNanos(phase);
            return deadlineNanos;
        }

        long cutoffNanosBeforeCleanup(String phase) throws TimeoutException {
            remainingNanosBeforeCleanup(phase);
            return deadlineNanos - cleanupReserveNanos;
        }

        boolean isExpired() {
            return System.nanoTime() >= deadlineNanos;
        }
    }

    private final ProgramProvider programProvider;
    private final PluginTool frontEndTool;
    /**
     * Native dbgeng state belongs to the Ghidra process, not to the
     * CodeBrowser window whose GhidraMCP plugin happened to initiate attach.
     *
     * <p>Ghidra can dispose and recreate CodeBrowser tools while the dedicated
     * Debugger tool and its TraceRMI connection remain alive. Keeping this
     * lock and the identity/ledger beneath it process-wide means a server
     * route rebind cannot strand an attached target in a disposed plugin
     * instance. This is intentionally <em>not</em> a cross-process singleton:
     * each Ghidra JVM has its own class loader and native debugger state.</p>
     */
    private static final Object nativeSessionLock = new Object();

    /** Cached reference to the tool that has debugger services. */
    private volatile PluginTool cachedDebuggerTool;

    /**
     * Identity of the target attached by the native TraceRMI lane.  This is
     * deliberately narrower than the currently-selected Ghidra trace: it
     * lets detach refuse to act on an unrelated user-owned debug session.
     */
    private static volatile NativeDebuggerSession nativeSession;
    private static volatile PendingNativeCleanup pendingNativeCleanup;
    /**
     * A launcher future that outlived the attach endpoint. Ghidra's
     * TraceRMI offer closes partial launch results when its TaskMonitor is
     * cancelled, which can terminate the dbgeng backend before an exact
     * DETACH is possible. We therefore never cancel after launch begins:
     * this record keeps the process-wide attach lane reserved until the
     * exact future completes and can be converted into retained cleanup.
     */
    private static volatile PendingNativeLaunch pendingNativeLaunch;
    /**
     * One fail-closed DETACH attempt per exact launcher result. The entry is
     * installed before invokeAsync so a timeout, exceptional completion, or
     * lost response can never cause a retry to dispatch a second DETACH.
     */
    private static final Map<LaunchResult, NativeDetachAttempt>
            nativeDetachAttempts = new IdentityHashMap<>();
    private static volatile boolean nativeAttachInProgress;
    private static volatile boolean nativeDetachInProgress;
    private static volatile boolean nativeBreakpointMutationInProgress;
    private static volatile boolean nativeExecutionControlInProgress;
    private static volatile String nativeBreakpointCleanupBlockReason;
    private static volatile BreakpointAmbiguity nativeBreakpointAmbiguity;
    /** One close task per exact launcher result; retries only observe it. */
    private static final Map<LaunchResult, CompletableFuture<Void>>
            nativeLaunchCloseFutures = new IdentityHashMap<>();
    private static int nativeSessionUseCount;
    /** Monotonic diagnostic generation; handoff never changes session identity. */
    private static long nativeLifecycleGeneration;

    private record NativeDebuggerSession(
            String backend,
            PluginTool tool,
            Trace trace,
            String traceName,
            long initialSnapshot,
            long pid,
            String executablePath,
            String startIdentity,
            Program program,
            ProgramConsumerLease programLease,
            String executableSha256,
            String traceProcessObjectPath,
            String primaryTraceModulePath,
            String breakpointOwnerPrefix,
            Map<String, OwnedBreakpointArtifacts> ownedBreakpoints,
            LaunchResult launchResult
    ) {}

    private record BreakpointAmbiguity(
            NativeDebuggerSession session,
            Program program,
            Address staticAddress,
            Address dynamicAddress,
            String traceModulePath,
            String ownerToken,
            CompletableFuture<Void> placementFuture,
            String reason
    ) {}

    private record ProcessIdentity(
            long pid,
            String executableName,
            String executablePath,
            String startIdentity
    ) {}

    /**
     * An action invocation crossed the side-effect boundary, but its final
     * result could not be observed. Callers must never describe this as
     * "not dispatched" or replay it based only on a later target state.
     */
    private static final class TargetActionOutcomeUnknownException
            extends Exception {
        TargetActionOutcomeUnknownException(
                String actionDisplay, Throwable cause) {
            super("Action outcome is unknown after its dispatch boundary (" +
                    actionDisplay + "): " + cause.getMessage(), cause);
        }
    }

    private record DebuggerRuntime(
            Path pythonExecutable,
            Path windbgDirectory
    ) {}

    private record PendingNativeCleanup(
            PluginTool tool,
            LaunchResult launchResult,
            long pid,
            String executablePath,
            String startIdentity,
            ProgramConsumerLease programLease,
            String reason
    ) {}

    private record PendingNativeLaunch(
            PluginTool tool,
            CompletableFuture<LaunchResult> future,
            long pid,
            String executablePath,
            String startIdentity,
            String reason,
            Instant retainedAt
    ) {}

    private static final class NativeDetachAttempt {
        private final CompletableFuture<Void> completion =
                new CompletableFuture<>();

        void dispatch(Target.ActionEntry action) {
            try {
                CompletableFuture<?> actionFuture =
                        action.invokeAsync(false);
                if (actionFuture == null) {
                    completion.completeExceptionally(
                            new IllegalStateException(
                                    "Ghidra returned no DETACH completion future"));
                    return;
                }
                actionFuture.whenComplete((ignored, failure) -> {
                    if (failure == null) {
                        completion.complete(null);
                    } else {
                        completion.completeExceptionally(failure);
                    }
                });
            } catch (Throwable failure) {
                completion.completeExceptionally(failure);
            }
        }

        boolean completedSuccessfully() {
            return completion.isDone() &&
                    !completion.isCompletedExceptionally() &&
                    !completion.isCancelled();
        }

        boolean outcomeUnknown() {
            return !completedSuccessfully();
        }
    }

    /**
     * An exact, session-owned DomainObject consumer. FrontEndProgramProvider
     * correctly releases its own consumers during CodeBrowser disposal, but a
     * native session can still require its Program to remove token-bound
     * breakpoints or prove a mapping. This independent consumer keeps that
     * Program open until target-preserving cleanup is conclusively complete.
     */
    static final class ProgramConsumerLease {
        private final Program program;
        private final Object consumer = new Object();
        private boolean releaseAttempted;
        private boolean released;

        private ProgramConsumerLease(Program program) {
            this.program = program;
        }

        static ProgramConsumerLease acquire(Program program) {
            if (program == null) {
                throw new IllegalStateException(
                        "Exact static Program is unavailable for native session ownership");
            }
            if (program.isClosed()) {
                throw new IllegalStateException(
                        "Exact static Program is already closed before native session ownership");
            }
            ProgramConsumerLease lease = new ProgramConsumerLease(program);
            if (!program.addConsumer(lease.consumer) || program.isClosed() ||
                    !program.isUsedBy(lease.consumer)) {
                // The lease never becomes publishable if the object closes in
                // the small interval after addConsumer. Best-effort release
                // avoids adding a consumer to a dead object.
                if (!program.isClosed() && program.isUsedBy(lease.consumer)) {
                    lease.releaseOnce();
                }
                throw new IllegalStateException(
                        "Exact static Program closed while acquiring native session ownership");
            }
            return lease;
        }

        synchronized boolean isHeldFor(Program expectedProgram) {
            return !released && !releaseAttempted &&
                    program == expectedProgram && !program.isClosed() &&
                    program.isUsedBy(consumer);
        }

        synchronized boolean isReleased() {
            return released;
        }

        /**
         * Mirrors FrontEndProgramProvider's write-through release rule, but
         * fails closed. An exact breakpoint deletion is not durable merely
         * because it changed the in-memory Program: if the final save cannot
         * be proved, retain this consumer and the terminal cleanup record.
         */
        synchronized boolean saveAndReleaseAfterConclusiveCleanup() {
            if (released) return true;
            if (releaseAttempted || program.isClosed() ||
                    !program.isUsedBy(consumer)) {
                return false;
            }
            try {
                if (program.isChanged()) {
                    if (!program.canSave()) {
                        return false;
                    }
                    DomainFile domainFile = program.getDomainFile();
                    if (domainFile == null) {
                        return false;
                    }
                    domainFile.save(TaskMonitor.DUMMY);
                    if (program.isChanged()) {
                        return false;
                    }
                }
            } catch (Exception e) {
                Msg.warn(ProgramConsumerLease.class,
                        "Failed to durably save native debugger Program cleanup: " +
                                e.getMessage());
                return false;
            }
            return releaseOnce();
        }

        /**
         * Makes one and only one DomainObject release attempt. Retrying after
         * an exception could remove a consumer that another lifecycle action
         * has already released, so a failed attempt is retained fail-closed.
         */
        synchronized boolean releaseOnce() {
            if (released) return true;
            if (releaseAttempted) return false;
            releaseAttempted = true;
            try {
                if (program.isClosed() || !program.isUsedBy(consumer)) {
                    return false;
                }
                program.release(consumer);
                released = true;
                return true;
            } catch (Exception e) {
                Msg.warn(ProgramConsumerLease.class,
                        "Failed to release native debugger Program consumer: " +
                                e.getMessage());
                return false;
            }
        }
    }

    private record TracePidProof(
            long snapshot,
            String processPath
    ) {}

    /** A static mapping and PID proof that belong to the same target snapshot. */
    private record MappedAttachLocation(
            TracePidProof tracePidProof,
            ghidra.trace.model.TraceLocation mappedLocation
    ) {}

    /**
     * An address translation which was queried at a fresh present snapshot,
     * then re-proved against the MCP-owned dbgeng target before it was
     * returned.  Static mappings are asynchronous after a Program is opened
     * in the Debugger tool, so callers must not reuse the snapshot captured
     * at route entry.
     */
    private record ExactMappingTranslation(
            TraceContext context,
            ghidra.program.util.ProgramLocation staticLocation,
            ghidra.program.util.ProgramLocation dynamicLocation,
            CheckedModuleMapping moduleMapping
    ) {}

    private record CheckedModuleMapping(
            String traceModulePath,
            String moduleImagePathClaim,
            Address moduleBase,
            String moduleRange,
            String mappingTraceRange,
            String mappingProgramUrl,
            long mappingShift,
            String imageSha256
    ) {}

    private record TraceModuleClaim(
            String traceModulePath,
            String imagePathClaim
    ) {}

    private record OwnedBookmark(
            long id,
            String type,
            String category,
            String comment
    ) {}

    private record OwnedTraceBreakpointLocation(
            TraceBreakpointLocation location,
            ObjectKey objectKey,
            String path,
            AddressRange range,
            Set<TraceBreakpointKind> kinds
    ) {}

    private enum BreakpointCleanupPhase {
        READY,
        PHYSICAL_DELETE_DISPATCHING,
        PHYSICAL_DELETE_DISPATCHED,
        PHYSICAL_DELETE_OBSERVED,
        BOOKMARK_DELETE_DISPATCHING,
        BOOKMARK_DELETE_OBSERVED,
        COMPLETE
    }

    /**
     * In-memory action journal for one exact breakpoint cleanup. A timeout
     * after dispatch must be observed on retry; it must never cause the same
     * target-side deletion to be replayed.
     */
    private static final class BreakpointCleanupState {
        private BreakpointCleanupPhase phase =
                BreakpointCleanupPhase.READY;
        private OwnedBookmark lastProvedBookmark;
        private boolean bookmarkReplacedByGhidra;
        private CompletableFuture<Void> physicalDeleteFuture;

        BreakpointCleanupState(
                OwnedBookmark placedBookmark) {
            lastProvedBookmark = placedBookmark;
        }

        synchronized BreakpointCleanupPhase phase() {
            return phase;
        }

        synchronized OwnedBookmark lastProvedBookmark() {
            return lastProvedBookmark;
        }

        synchronized boolean bookmarkReplacedByGhidra() {
            return bookmarkReplacedByGhidra;
        }

        synchronized CompletableFuture<Void> physicalDeleteFuture() {
            return physicalDeleteFuture;
        }

        synchronized void recordReconciliation(
                OwnedBookmark bookmark, boolean replaced) {
            if (phase.ordinal() >
                    BreakpointCleanupPhase.PHYSICAL_DELETE_OBSERVED
                            .ordinal()) {
                return;
            }
            if (bookmark != null) {
                lastProvedBookmark = bookmark;
            }
            bookmarkReplacedByGhidra |= replaced;
        }

        synchronized void beginPhysicalDelete() {
            if (phase != BreakpointCleanupPhase.READY) {
                throw new IllegalStateException(
                        "Physical breakpoint deletion was already dispatched or observed");
            }
            phase = BreakpointCleanupPhase
                    .PHYSICAL_DELETE_DISPATCHING;
        }

        synchronized void recordPhysicalDeleteFuture(
                CompletableFuture<Void> future) {
            if (phase != BreakpointCleanupPhase
                    .PHYSICAL_DELETE_DISPATCHING) {
                throw new IllegalStateException(
                        "Physical breakpoint deletion is not in its dispatch phase");
            }
            physicalDeleteFuture = future;
            phase = BreakpointCleanupPhase
                    .PHYSICAL_DELETE_DISPATCHED;
        }

        synchronized void markPhysicalAbsenceObservedWithoutDispatch() {
            if (phase != BreakpointCleanupPhase.READY) {
                throw new IllegalStateException(
                        "No-dispatch physical absence can be recorded only from READY");
            }
            phase = BreakpointCleanupPhase
                    .PHYSICAL_DELETE_OBSERVED;
        }

        synchronized void markPhysicalDeleteObserved() {
            if (phase ==
                    BreakpointCleanupPhase
                            .PHYSICAL_DELETE_OBSERVED) {
                return;
            }
            if (phase !=
                    BreakpointCleanupPhase
                            .PHYSICAL_DELETE_DISPATCHING &&
                    phase !=
                            BreakpointCleanupPhase
                                    .PHYSICAL_DELETE_DISPATCHED) {
                throw new IllegalStateException(
                        "Physical deletion can be observed only after its dispatch was journaled");
            }
            phase = BreakpointCleanupPhase
                    .PHYSICAL_DELETE_OBSERVED;
        }

        synchronized void beginBookmarkDelete(
                OwnedBookmark bookmark) {
            if (phase != BreakpointCleanupPhase
                    .PHYSICAL_DELETE_OBSERVED) {
                throw new IllegalStateException(
                        "Bookmark deletion requires conclusive physical-breakpoint absence");
            }
            lastProvedBookmark = bookmark;
            phase = BreakpointCleanupPhase
                    .BOOKMARK_DELETE_DISPATCHING;
        }

        synchronized void markBookmarkDeleteObserved() {
            if (phase ==
                    BreakpointCleanupPhase
                            .BOOKMARK_DELETE_OBSERVED) {
                return;
            }
            if (phase !=
                    BreakpointCleanupPhase
                            .PHYSICAL_DELETE_OBSERVED &&
                    phase !=
                            BreakpointCleanupPhase
                                    .BOOKMARK_DELETE_DISPATCHING) {
                throw new IllegalStateException(
                        "Bookmark deletion can be observed only after physical absence or bookmark dispatch");
            }
            phase = BreakpointCleanupPhase
                    .BOOKMARK_DELETE_OBSERVED;
        }

        synchronized void markComplete() {
            if (phase !=
                    BreakpointCleanupPhase
                            .BOOKMARK_DELETE_OBSERVED) {
                throw new IllegalStateException(
                        "Breakpoint cleanup cannot complete before both deletion outcomes are observed");
            }
            phase = BreakpointCleanupPhase.COMPLETE;
        }
    }

    /**
     * Exact physical artifacts created by one MCP breakpoint request. Logical
     * breakpoint objects and names are deliberately not authorization: Ghidra
     * can merge logical views, while bookmark IDs and trace object identities
     * identify the concrete artifacts that may be removed.
     */
    private record OwnedBreakpointArtifacts(
            String ownerToken,
            Program program,
            Address staticAddress,
            Address dynamicAddress,
            String traceModulePath,
            OwnedBookmark bookmark,
            List<OwnedTraceBreakpointLocation> traceLocations,
            BreakpointCleanupState cleanupState
    ) {
        private OwnedBreakpointArtifacts(
                String ownerToken,
                Program program,
                Address staticAddress,
                Address dynamicAddress,
                String traceModulePath,
                OwnedBookmark bookmark,
                List<OwnedTraceBreakpointLocation> traceLocations) {
            this(ownerToken, program, staticAddress,
                    dynamicAddress, traceModulePath,
                    bookmark, traceLocations,
                    new BreakpointCleanupState(bookmark));
        }
    }

    private record BreakpointPlacementObservation(
            TraceContext context,
            Bookmark bookmark,
            TraceBreakpointLocation location,
            long observedSnap
    ) {}

    /**
     * The exact artifacts observed immediately before cleanup. Ghidra may
     * replace a Program bookmark when it reconciles enabled/disabled state,
     * so the current bookmark ID is usable only after the original physical
     * ObjectKey and the strong logical linkage have both been re-proved.
     */
    private record BreakpointCleanupObservation(
            TraceContext context,
            OwnedBookmark currentBookmark,
            List<TraceBreakpointLocation> remainingLocations,
            boolean bookmarkReplacedByGhidra
    ) {}

    private record BreakpointCleanupReceipt(
            boolean bookmarkReplacedByGhidra,
            Long originalBookmarkId,
            Long removedBookmarkId,
            List<String> removedTraceBreakpointPaths
    ) {}

    public DebuggerService(ProgramProvider programProvider,
                           ThreadingStrategy threadingStrategy,
                           PluginTool frontEndTool) {
        this.programProvider = programProvider;
        this.frontEndTool = frontEndTool;
    }

    /**
     * Preserve process-scoped native debugger ownership while the hosting
     * GhidraMCP plugin is disposed or its HTTP routes move to another tool.
     *
     * <p>This method deliberately performs no target action. In particular it
     * must never close a {@link LaunchResult}, invoke a Debugger action, or
     * remove breakpoint artifacts: plugin/window disposal is not operator
     * authorization to alter a live process. The session, retained-cleanup
     * record, and exact breakpoint ledger are shared state, so the successor
     * can re-prove the same identity and later detach safely.</p>
     *
     * <p>An in-flight attach is also retained. Its completing thread writes
     * the same shared lifecycle fields, which prevents a successor from
     * starting a duplicate attach or losing a late cleanup result.</p>
     *
     * @param successor the newly routable service, or {@code null} when this
     *                  is the last plugin window; a later plugin instance can
     *                  still recover the retained process-scoped state.
     */
    public void onHostingPluginDisposed(DebuggerService successor) {
        synchronized (nativeSessionLock) {
            // cachedDebuggerTool is merely this window's discovery cache; the
            // session itself holds the dedicated Debugger tool exact identity.
            cachedDebuggerTool = null;
            nativeLifecycleGeneration++;
            nativeSessionLock.notifyAll();
        }
        if (successor != null) {
            // The state is already shared. Clearing the successor's stale
            // discovery cache forces a fresh tool-service lookup after the
            // route rebind without mutating the native session.
            successor.cachedDebuggerTool = null;
        }
    }

    /**
     * Atomically reserve the process-wide attach lane. Package visibility is
     * intentional: the focused lifecycle test exercises the same guard used
     * by the HTTP endpoint, without faking a Ghidra target.
     */
    static boolean tryBeginNativeAttachLifecycle() {
        synchronized (nativeSessionLock) {
            if (nativeSession != null || pendingNativeCleanup != null ||
                    pendingNativeLaunch != null ||
                    nativeAttachInProgress || nativeDetachInProgress ||
                    nativeBreakpointMutationInProgress ||
                    nativeExecutionControlInProgress ||
                    nativeSessionUseCount != 0) {
                return false;
            }
            nativeAttachInProgress = true;
            return true;
        }
    }

    static void finishNativeAttachLifecycle() {
        synchronized (nativeSessionLock) {
            nativeAttachInProgress = false;
            nativeSessionLock.notifyAll();
        }
    }

    /** Snapshot used only by deterministic package-level lifecycle tests. */
    static NativeLifecycleSnapshot nativeLifecycleSnapshotForTests() {
        synchronized (nativeSessionLock) {
            return new NativeLifecycleSnapshot(nativeSession,
                    pendingNativeCleanup, nativeAttachInProgress,
                    nativeDetachInProgress, nativeSessionUseCount,
                    nativeLifecycleGeneration);
        }
    }

    static void resetNativeLifecycleForTests() {
        synchronized (nativeSessionLock) {
            nativeSession = null;
            pendingNativeCleanup = null;
            pendingNativeLaunch = null;
            nativeDetachAttempts.clear();
            nativeAttachInProgress = false;
            nativeDetachInProgress = false;
            nativeBreakpointMutationInProgress = false;
            nativeExecutionControlInProgress = false;
            nativeBreakpointCleanupBlockReason = null;
            nativeBreakpointAmbiguity = null;
            nativeLaunchCloseFutures.clear();
            nativeSessionUseCount = 0;
            nativeLifecycleGeneration = 0;
            nativeSessionLock.notifyAll();
        }
    }

    static record NativeLifecycleSnapshot(
            Object sessionIdentity,
            Object pendingCleanupIdentity,
            boolean attachInProgress,
            boolean detachInProgress,
            int sessionUseCount,
            long generation) {
    }

    // ========================================================================
    // Tool discovery
    // ========================================================================

    /**
     * Find a running tool that has DebuggerTraceManagerService loaded.
     * Mirrors FrontEndProgramProvider's ToolManager pattern.
     */
    private List<PluginTool> findDebuggerTools() {
        Project project = projectForDebuggerLookup();
        if (project == null) return List.of();
        ToolManager tm = project.getToolManager();
        if (tm == null) return List.of();
        List<PluginTool> result = new ArrayList<>();
        try {
            for (PluginTool tool : tm.getRunningTools()) {
                if (tool.getService(DebuggerTraceManagerService.class) != null) {
                    result.add(tool);
                }
            }
        } catch (Exception e) {
            Msg.warn(this, "Error scanning for debugger tool: " + e.getMessage());
        }
        return result;
    }

    /**
     * A CodeBrowser plugin may be disposed while a native attach is settling.
     * Prefer its project while it is alive, but fall back to the exact
     * dedicated Debugger tool retained by a shared session/cleanup record.
     * That fallback keeps the final foreign-target check fail-closed rather
     * than silently treating a disposed front-end window as proof that no
     * other debugger target exists.
     */
    private Project projectForDebuggerLookup() {
        Project project = projectFromTool(frontEndTool);
        if (project != null) return project;
        PluginTool knownDebuggerTool = cachedDebuggerTool;
        if (knownDebuggerTool == null) {
            synchronized (nativeSessionLock) {
                if (nativeSession != null) {
                    knownDebuggerTool = nativeSession.tool();
                } else if (pendingNativeCleanup != null) {
                    knownDebuggerTool = pendingNativeCleanup.tool();
                } else if (pendingNativeLaunch != null) {
                    knownDebuggerTool = pendingNativeLaunch.tool();
                }
            }
        }
        return projectFromTool(knownDebuggerTool);
    }

    private Project projectFromTool(PluginTool tool) {
        if (tool == null) return null;
        try {
            return tool.getProject();
        } catch (Exception e) {
            return null;
        }
    }

    private PluginTool findDebuggerTool() {
        List<PluginTool> tools = findDebuggerTools();
        return tools.isEmpty() ? null : tools.get(0);
    }

    private PluginTool startDebuggerTool() {
        Project project = projectForDebuggerLookup();
        if (project == null) return null;
        ToolManager tm = project.getToolManager();
        if (tm == null) return null;
        try {
            Workspace workspace = tm.getActiveWorkspace();
            if (workspace == null) return null;
            for (String templateName : List.of("Debugger", "CodeBrowser")) {
                ToolTemplate template = project.getLocalToolChest().getToolTemplate(templateName);
                if (template == null) {
                    continue;
                }
                AtomicReference<PluginTool> launched = new AtomicReference<>();
                AtomicReference<Exception> launchError = new AtomicReference<>();
                Runnable launcher = () -> {
                    try {
                        launched.set(workspace.runTool(template));
                    } catch (Exception e) {
                        launchError.set(e);
                    }
                };
                if (SwingUtilities.isEventDispatchThread()) {
                    launcher.run();
                } else {
                    SwingUtilities.invokeAndWait(launcher);
                }
                if (launchError.get() != null) {
                    throw launchError.get();
                }
                PluginTool tool = launched.get();
                if (tool == null) {
                    continue;
                }
                for (int i = 0; i < 20; i++) {
                    if (tool.getService(DebuggerTraceManagerService.class) != null) {
                        return tool;
                    }
                    Thread.sleep(250);
                }
            }
        } catch (Exception e) {
            Msg.warn(this, "Failed to launch debugger tool: " + e.getMessage());
        }
        return null;
    }

    private PluginTool getDebuggerTool() {
        PluginTool cached = cachedDebuggerTool;
        if (cached != null) {
            try {
                if (cached.getService(DebuggerTraceManagerService.class) != null) {
                    return cached;
                }
            } catch (Exception e) {
                // Tool gone, re-scan
            }
            cachedDebuggerTool = null;
        }
        PluginTool found = findDebuggerTool();
        cachedDebuggerTool = found;
        return found;
    }

    private PluginTool getOrStartDebuggerTool(NativeEndpointDeadline deadline)
            throws TimeoutException {
        PluginTool tool = getDebuggerTool();
        if (tool != null) {
            return tool;
        }
        CompletableFuture<PluginTool> future = CompletableFuture.supplyAsync(this::startDebuggerTool);
        try {
            tool = future.get(deadline.remainingNanosBeforeCleanup("Debugger tool startup"),
                    TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            throw e;
        } catch (Exception e) {
            Msg.warn(this, "Failed to auto-start debugger tool: " + e.getMessage());
            return null;
        }
        cachedDebuggerTool = tool;
        return tool;
    }

    private <T> T getService(Class<T> serviceClass) {
        PluginTool tool = getDebuggerTool();
        if (tool == null) return null;
        return tool.getService(serviceClass);
    }

    private Response noDebugger() {
        return Response.err("Debugger not active and GhidraMCP could not auto-start a " +
                "Debugger tool. In the main Ghidra Project window, open Tool Chest > " +
                "Debugger. If it is absent, use Tools > Import Default Tools and import " +
                "defaultTools/Debugger.tool, then retry the operation.");
    }

    private Response noTrace() {
        return Response.err("No MCP-owned native debug session is active. Attach with " +
                "debugger_attach before using trace-scoped reads or controls.");
    }

    private Response noTarget() {
        return Response.err("No live target connection. The trace exists but the target " +
                "is not connected. Re-attach to the process.");
    }

    // ========================================================================
    // Helper: get current trace context
    // ========================================================================

    private record TraceContext(
            NativeDebuggerSession session,
            PluginTool tool,
            DebuggerTraceManagerService traceMgr,
            Trace trace,
            DebuggerCoordinates coords,
            TracePlatform platform,
            TraceThread thread,
            long snap
    ) {}

    private final class SessionUse implements AutoCloseable {
        private final TraceContext context;
        private boolean closed;

        private SessionUse(TraceContext context) {
            this.context = context;
        }

        private TraceContext context() {
            return context;
        }

        @Override
        public void close() {
            synchronized (nativeSessionLock) {
                if (closed) return;
                closed = true;
                nativeSessionUseCount--;
                nativeSessionLock.notifyAll();
            }
        }
    }

    private final class ExecutionControl implements AutoCloseable {
        private final TraceContext context;
        private boolean closed;

        private ExecutionControl(TraceContext context) {
            this.context = context;
        }

        private TraceContext context() {
            return context;
        }

        @Override
        public void close() {
            synchronized (nativeSessionLock) {
                if (closed) return;
                closed = true;
                nativeExecutionControlInProgress = false;
                nativeSessionLock.notifyAll();
            }
        }
    }

    private SessionUse beginSessionUse() {
        return beginSessionUse(null);
    }

    private SessionUse beginSessionUse(
            NativeDebuggerSession expectedSession) {
        NativeDebuggerSession session;
        synchronized (nativeSessionLock) {
            if (nativeAttachInProgress || nativeDetachInProgress ||
                    nativeBreakpointMutationInProgress ||
                    nativeExecutionControlInProgress ||
                    nativeSession == null ||
                    (expectedSession != null &&
                            nativeSession != expectedSession)) return null;
            nativeSessionUseCount++;
            session = nativeSession;
        }
        TraceContext context = contextForSession(session);
        if (context == null) {
            synchronized (nativeSessionLock) {
                nativeSessionUseCount--;
                nativeSessionLock.notifyAll();
            }
            return null;
        }
        return new SessionUse(context);
    }

    private ExecutionControl beginExecutionControl() {
        NativeDebuggerSession session;
        synchronized (nativeSessionLock) {
            if (nativeAttachInProgress || nativeDetachInProgress ||
                    nativeBreakpointMutationInProgress ||
                    nativeExecutionControlInProgress ||
                    nativeSessionUseCount != 0 ||
                    nativeSession == null) {
                return null;
            }
            nativeExecutionControlInProgress = true;
            session = nativeSession;
        }
        TraceContext context = contextForSession(session);
        if (context == null) {
            synchronized (nativeSessionLock) {
                nativeExecutionControlInProgress = false;
                nativeSessionLock.notifyAll();
            }
            return null;
        }
        return new ExecutionControl(context);
    }

    private TraceContext beginBreakpointMutation() {
        NativeDebuggerSession session;
        synchronized (nativeSessionLock) {
            if (nativeAttachInProgress || nativeDetachInProgress ||
                    nativeBreakpointMutationInProgress ||
                    nativeExecutionControlInProgress ||
                    nativeSessionUseCount != 0 ||
                    nativeSession == null) return null;
            nativeBreakpointMutationInProgress = true;
            session = nativeSession;
        }
        TraceContext context = contextForSession(session);
        if (context == null) {
            endBreakpointMutation();
        }
        return context;
    }

    private void endBreakpointMutation() {
        synchronized (nativeSessionLock) {
            nativeBreakpointMutationInProgress = false;
        }
    }

    private TraceContext contextForSession(NativeDebuggerSession session) {
        if (validateSessionProgramLease(session) != null) return null;
        PluginTool tool = session.tool();
        if (tool == null) return null;
        DebuggerTraceManagerService traceMgr =
                tool.getService(DebuggerTraceManagerService.class);
        if (traceMgr == null) return null;
        Trace trace = session.trace();
        if (trace == null) return null;
        DebuggerCoordinates coords = traceMgr.getCurrentFor(trace);
        if (coords == null) return null;
        TracePlatform platform = coords.getPlatform();
        if (platform == null) {
            platform = trace.getPlatformManager().getHostPlatform();
        }
        return new TraceContext(session, tool, traceMgr, trace, coords,
                platform, coords.getThread(), coords.getSnap());
    }

    private Target getTarget(TraceContext ctx) {
        DebuggerTargetService targetSvc =
                ctx.tool.getService(DebuggerTargetService.class);
        if (targetSvc == null) return null;
        return targetSvc.getTarget(ctx.trace);
    }

    private Target getLiveTarget(TraceContext ctx) {
        Target target = getTarget(ctx);
        return target != null && target.isValid() &&
                target.getTrace() == ctx.trace ? target : null;
    }

    private Target requirePresentTarget(TraceContext ctx) {
        Target target = getLiveTarget(ctx);
        DebuggerCoordinates current =
                ctx.traceMgr.getCurrentFor(ctx.trace);
        if (target == null || current == null ||
                current.getSnap() != ctx.snap ||
                target.getSnap() != ctx.snap) {
            throw new IllegalStateException(
                    "Operation requires the PID-proved target's present snapshot");
        }
        return target;
    }

    /**
     * Re-prove the complete MCP-owned native session identity without holding
     * either the session monitor or the trace lock while a target action runs.
     * A present snapshot alone is not authority to mutate a live process:
     * PID, executable path, process start identity, and the exact dbgeng trace
     * process object must all still agree.
     */
    private Target requireReprovedSessionTarget(TraceContext ctx) {
        Target target = requirePresentTarget(ctx);
        NativeDebuggerSession session = ctx.session();
        String processProblem = validateLiveProcessIdentity(
                session.pid(), session.executablePath(),
                session.startIdentity());
        if (processProblem != null) {
            throw new IllegalStateException(
                    "Native target process identity is no longer valid: " +
                            processProblem);
        }

        String processPath;
        try (LockHold ignored = ctx.trace().lockRead()) {
            processPath = proveDbgengTracePid(
                    ctx.trace(), ctx.snap(), session.pid());
        }
        if (!session.traceProcessObjectPath().equals(processPath)) {
            throw new IllegalStateException(
                    "The dbgeng trace process object no longer matches the MCP-owned target");
        }

        Target rechecked = requirePresentTarget(ctx);
        if (rechecked != target) {
            throw new IllegalStateException(
                    "The live Ghidra target changed during identity reproof");
        }
        processProblem = validateLiveProcessIdentity(
                session.pid(), session.executablePath(),
                session.startIdentity());
        if (processProblem != null) {
            throw new IllegalStateException(
                    "Native target process identity changed during reproof: " +
                            processProblem);
        }
        return rechecked;
    }

    private String requireOwnedThreadObjectPath(TraceContext ctx) {
        DebuggerCoordinates current =
                ctx.traceMgr.getCurrentFor(ctx.trace);
        TraceThread currentThread =
                current == null ? null : current.getThread();
        if (current == null || current.getSnap() != ctx.snap ||
                currentThread == null ||
                currentThread != ctx.thread ||
                currentThread.getPath() == null) {
            throw new IllegalStateException(
                    "The exact current trace thread is no longer available");
        }
        String threadPath = currentThread.getPath();
        if (!isOwnedThreadObjectPath(ctx.session, threadPath)) {
            throw new IllegalStateException(
                    "Current thread does not belong to the PID-proved process object");
        }
        return threadPath;
    }

    private boolean isOwnedThreadObjectPath(
            NativeDebuggerSession session, String threadPath) {
        return threadPath != null &&
                threadPath.startsWith(
                        session.traceProcessObjectPath() + ".Threads[");
    }

    private Address parseAddress(Trace trace, String addrStr) {
        if (addrStr == null || addrStr.isEmpty()) return null;
        String normalized = addrStr.startsWith("0x")
                ? addrStr.substring(2) : addrStr;
        AddressFactory factory = trace.getBaseAddressFactory();
        return factory.getAddress(normalized);
    }

    /**
     * Return a deliberately small, non-sensitive process identity.  Do not
     * add the JVM's combined-command accessor here: the debugger only needs
     * the executable identity and must never expose process arguments.
     */
    private ProcessIdentity describeProcess(ProcessHandle handle) {
        ProcessHandle.Info info = handle.info();
        String executablePath = info.command().orElse(null);
        String executableName = executablePath == null ? null : safeFileName(executablePath);
        String startIdentity = info.startInstant().map(Instant::toString).orElse(null);
        return new ProcessIdentity(handle.pid(), executableName, executablePath, startIdentity);
    }

    private String safeFileName(String executablePath) {
        try {
            Path fileName = Path.of(executablePath).getFileName();
            return fileName == null ? executablePath : fileName.toString();
        } catch (InvalidPathException e) {
            return executablePath;
        }
    }

    /**
     * Ghidra may report an imported Windows image as {@code /C:/...}, while
     * {@link ProcessHandle.Info#command()} reports the native {@code C:\\...}
     * spelling. Normalize that Ghidra-only leading slash before handing the
     * value to the Windows file system, then resolve existing images to their
     * real path. Do not apply Windows case folding on another platform.
     */
    static boolean executablePathsMatch(String expected, String observed,
                                        boolean windowsSemantics) {
        Path canonicalExpected = canonicalExecutablePath(
                expected, windowsSemantics);
        Path canonicalObserved = canonicalExecutablePath(
                observed, windowsSemantics);
        if (canonicalExpected == null || canonicalObserved == null) return false;
        String expectedText = canonicalExpected.toString();
        String observedText = canonicalObserved.toString();
        return windowsSemantics
                ? expectedText.equalsIgnoreCase(observedText)
                : expectedText.equals(observedText);
    }

    private static boolean hasWindowsFileSystemSemantics() {
        return System.getProperty("os.name", "").startsWith("Windows");
    }

    private static String nativeExecutablePathSpelling(
            String path, boolean windowsSemantics) {
        String value = path.trim();
        if (windowsSemantics && value.length() >= 4 &&
                value.charAt(0) == '/' &&
                Character.isLetter(value.charAt(1)) &&
                value.charAt(2) == ':' &&
                (value.charAt(3) == '/' || value.charAt(3) == '\\')) {
            return value.substring(1);
        }
        return value;
    }

    private static Path canonicalExecutablePath(String path,
                                                 boolean windowsSemantics) {
        if (path == null || path.isBlank()) return null;
        String value = nativeExecutablePathSpelling(
                path, windowsSemantics);
        try {
            Path candidate = Path.of(value).toAbsolutePath().normalize();
            if (!Files.exists(candidate)) return candidate;
            try {
                return candidate.toRealPath();
            } catch (IOException | SecurityException e) {
                // Keep the normalized path so callers can still fail closed
                // on an unequal identity when metadata cannot be resolved.
                return candidate;
            }
        } catch (InvalidPathException | SecurityException e) {
            return null;
        }
    }

    private String normalizedExecutablePath(String path) {
        Path canonical = canonicalExecutablePath(
                path, hasWindowsFileSystemSemantics());
        return canonical == null ? null : canonical.toString();
    }

    private boolean matchesExactProgramIdentifier(Program program, String identifier) {
        if (program == null || identifier == null || identifier.isBlank()) return false;
        String expected = identifier.trim();
        return program.getDomainFile() != null &&
                program.getDomainFile().getPathname().equals(expected);
    }

    /**
     * Resolve an exact, unambiguous open program. ProgramProvider#getProgram
     * permits partial-name fallback in GUI mode, which is useful for ordinary
     * analysis but too permissive for selecting a debugger mapping authority.
     */
    private Program getExactOpenProgram(String identifier) {
        if (identifier == null || identifier.isBlank()) return null;
        Program match = null;
        for (Program candidate : programProvider.getAllOpenPrograms()) {
            if (!matchesExactProgramIdentifier(candidate, identifier)) continue;
            if (match != null && match != candidate) {
                return null;
            }
            match = candidate;
        }
        return match;
    }

    private String sha256File(Path path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = Files.newInputStream(path)) {
            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = input.read(buffer)) >= 0) {
                if (read > 0) digest.update(buffer, 0, read);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    /**
     * Bind the open static Program to the exact on-disk process image. Ghidra's
     * imported SHA-256 catches replacement at the same path, while the path check
     * prevents selecting an unrelated open program with a similar name.
     */
    private String validateStaticProgramIdentity(Program program,
                                                 String expectedExecutablePath) {
        Path expected = canonicalExecutablePath(
                expectedExecutablePath, hasWindowsFileSystemSemantics());
        if (expected == null || !executablePathsMatch(
                expectedExecutablePath, program.getExecutablePath(),
                hasWindowsFileSystemSemantics())) {
            return "Open Ghidra program executable path does not match the validated target path";
        }
        if (!Files.isRegularFile(expected)) {
            return "Validated target executable is no longer an existing regular file";
        }
        String importedSha256 = program.getExecutableSHA256();
        if (importedSha256 == null || importedSha256.isBlank()) {
            return "Open Ghidra program has no imported executable SHA-256; re-import the exact target image";
        }
        try {
            String observedSha256 = sha256File(expected);
            if (!importedSha256.equalsIgnoreCase(observedSha256)) {
                return "Open Ghidra program SHA-256 does not match the validated target image";
            }
        } catch (Exception e) {
            return "Unable to hash the validated target executable for static-program binding";
        }
        return null;
    }

    /**
     * Resolve only a concrete local image path. Trace module names are
     * debugger claims and may be basenames or NT device paths; those are not
     * sufficient evidence for a mapping and are rejected.
     */
    static Path requireLocalModuleImage(String value, String description)
            throws Exception {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(description + " is missing");
        }
        String normalized = value.trim();
        if (normalized.regionMatches(true, 0,
                "\\SystemRoot\\", 0, "\\SystemRoot\\".length()) ||
                normalized.regionMatches(true, 0,
                        "\\Device\\", 0, "\\Device\\".length())) {
            throw new IllegalArgumentException(
                    description + " is an unresolved NT device path");
        }
        if (normalized.regionMatches(true, 0,
                "\\\\?\\UNC\\", 0, "\\\\?\\UNC\\".length())) {
            normalized = "\\\\" + normalized.substring("\\\\?\\UNC\\".length());
        } else if (normalized.startsWith("\\\\?\\")) {
            normalized = normalized.substring("\\\\?\\".length());
        } else if (normalized.startsWith("\\??\\")) {
            normalized = normalized.substring("\\??\\".length());
        }

        boolean windowsSemantics = hasWindowsFileSystemSemantics();
        Path unresolved;
        try {
            unresolved = Path.of(nativeExecutablePathSpelling(
                    normalized, windowsSemantics));
        } catch (InvalidPathException e) {
            throw new IllegalArgumentException(description + " is not a valid path");
        }
        if (!unresolved.isAbsolute() || !Files.isRegularFile(unresolved)) {
            throw new IllegalArgumentException(
                    description + " is not an absolute existing regular file");
        }
        Path image = canonicalExecutablePath(
                normalized, windowsSemantics);
        if (image == null || !Files.isRegularFile(image)) {
            throw new IllegalArgumentException(
                    description + " is not an absolute existing regular file");
        }
        return image.toRealPath();
    }

    private String requireProgramSha256(Program program, Path image)
            throws Exception {
        String importedSha256 = program.getExecutableSHA256();
        if (importedSha256 == null ||
                !importedSha256.matches("(?i)[0-9a-f]{64}")) {
            throw new IllegalArgumentException(
                    "Program has no valid imported executable SHA-256");
        }
        String diskSha256 = sha256File(image);
        if (!importedSha256.equalsIgnoreCase(diskSha256)) {
            throw new IllegalArgumentException(
                    "Program SHA-256 differs from the live module image on disk");
        }
        return diskSha256;
    }

    private String findUniqueTraceModulePathForProgram(
            Trace trace, long snap, Program program, Address dynamicAddress,
            String traceProcessObjectPath)
            throws Exception {
        Path imported = requireLocalModuleImage(
                program.getExecutablePath(), "program executable");
        List<TraceModuleClaim> candidates = new ArrayList<>();
        try (LockHold ignored = trace.lockRead()) {
            for (TraceModule module : trace.getModuleManager().getAllModules()) {
                if (!module.isValid(snap)) continue;
                if (!isModuleOwnedByTraceProcess(
                        module.getPath(), traceProcessObjectPath)) continue;
                AddressRange range = module.getRange(snap);
                if (range == null || !range.contains(dynamicAddress)) continue;
                candidates.add(new TraceModuleClaim(
                        module.getPath(), module.getName(snap)));
            }
        }
        String match = null;
        for (TraceModuleClaim candidate : candidates) {
            Path claimed;
            try {
                claimed = requireLocalModuleImage(
                        candidate.imagePathClaim(),
                        "trace module image claim");
            } catch (IllegalArgumentException e) {
                continue;
            }
            if (!Files.isSameFile(imported, claimed)) continue;
            if (match != null) {
                throw new IllegalArgumentException(
                        "More than one live trace module claims the exact program image");
            }
            match = candidate.traceModulePath();
        }
        return match;
    }

    private void requireModuleOwnedByTraceProcess(
            String traceModulePath, String traceProcessObjectPath) {
        if (!isModuleOwnedByTraceProcess(
                traceModulePath, traceProcessObjectPath)) {
            throw new IllegalArgumentException(
                    "Trace module does not belong to the attached process object");
        }
    }

    private boolean isModuleOwnedByTraceProcess(
            String traceModulePath, String traceProcessObjectPath) {
        return traceProcessObjectPath != null &&
                !traceProcessObjectPath.isBlank() &&
                traceModulePath != null &&
                traceModulePath.startsWith(
                        traceProcessObjectPath + ".Modules[");
    }

    private URL mappingUrlForProgram(Program program) {
        DomainFile domainFile = program.getDomainFile();
        if (domainFile == null) return null;
        URL shared = domainFile.getSharedProjectURL(null);
        return shared != null ? shared : domainFile.getLocalProjectURL(null);
    }

    /**
     * Bind one translated address to one exact live module, one exact open
     * Program, and one unambiguous active trace mapping. This proves the
     * recorder's module/path/range claim and the on-disk Program identity. The
     * stock dbgeng recorder does not publish an in-memory module hash, so this
     * deliberately does not claim byte-for-byte live-memory provenance.
     */
    private CheckedModuleMapping requireCheckedModuleMapping(
            Trace trace, long snap, Program program,
            String requiredTraceModulePath, Address staticAddress,
            Address dynamicAddress, String traceProcessObjectPath)
            throws Exception {
        if (requiredTraceModulePath == null ||
                requiredTraceModulePath.isBlank()) {
            throw new IllegalArgumentException("trace_module_path is required");
        }
        if (program.getDomainFile() == null) {
            throw new IllegalArgumentException(
                    "Program has no Ghidra project DomainFile");
        }
        requireModuleOwnedByTraceProcess(
                requiredTraceModulePath, traceProcessObjectPath);

        TraceModule module;
        AddressRange moduleRange;
        TraceStaticMapping exact;
        String moduleImageClaim;
        Address moduleBase;
        String mappingTraceRange;
        String mappingProgramUrl;
        long mappingShift;
        try (LockHold ignored = trace.lockRead()) {
            module = trace.getModuleManager()
                    .getLoadedModuleByPath(snap, requiredTraceModulePath);
            if (module == null || !module.isValid(snap) ||
                    !requiredTraceModulePath.equals(module.getPath())) {
                throw new IllegalArgumentException(
                        "Requested trace module is not live at this snapshot");
            }
            moduleRange = module.getRange(snap);
            if (moduleRange == null || !moduleRange.contains(dynamicAddress)) {
                throw new IllegalArgumentException(
                        "Dynamic address is outside the requested module range");
            }

            moduleImageClaim = module.getName(snap);

            URL expectedUrl = mappingUrlForProgram(program);
            if (expectedUrl == null) {
                throw new IllegalArgumentException(
                        "Program has no local or shared Ghidra project URL");
            }
            AddressRange point = new AddressRangeImpl(dynamicAddress, 1);
            List<? extends TraceStaticMapping> candidates =
                    trace.getStaticMappingManager()
                            .findAllOverlapping(point, Lifespan.at(snap)).stream()
                            .filter(mapping -> mapping.getLifespan().contains(snap))
                            .filter(mapping -> mapping.getTraceAddressRange()
                                    .contains(dynamicAddress))
                            .toList();
            if (candidates.isEmpty()) {
                throw new IllegalArgumentException(
                        "No active trace mapping covers the dynamic address");
            }
            Set<String> outcomes = candidates.stream()
                    .map(mapping -> mapping.getStaticProgramURL() + "\u0000" +
                            Long.toUnsignedString(mapping.getShift()))
                    .collect(Collectors.toSet());
            if (outcomes.size() != 1) {
                throw new IllegalArgumentException(
                        "Ambiguous trace mappings cover the dynamic address");
            }

            exact = null;
            for (TraceStaticMapping mapping : candidates) {
                if (!expectedUrl.equals(mapping.getStaticProgramURL())) continue;
                Address mappingStaticStart = program.getAddressFactory()
                        .getAddress(mapping.getStaticAddress());
                if (mappingStaticStart == null ||
                        !mappingStaticStart.getAddressSpace().equals(
                                staticAddress.getAddressSpace())) {
                    continue;
                }
                long staticDelta = staticAddress.getOffset() -
                        mappingStaticStart.getOffset();
                long dynamicDelta = dynamicAddress.getOffset() -
                        mapping.getMinTraceAddress().getOffset();
                if (mapping.getLength() != 0 &&
                        Long.compareUnsigned(staticDelta,
                                mapping.getLength()) >= 0) {
                    continue;
                }
                if (staticDelta != dynamicDelta ||
                        mapping.getShift() != dynamicAddress.getOffset() -
                                staticAddress.getOffset()) {
                    continue;
                }
                if (exact == null) exact = mapping;
            }
            if (exact == null) {
                throw new IllegalArgumentException(
                        "Active trace mapping does not bind the exact Program/address pair");
            }
            AddressRange mappedRange = exact.getTraceAddressRange();
            if (!moduleRange.contains(mappedRange.getMinAddress()) ||
                    !moduleRange.contains(mappedRange.getMaxAddress())) {
                throw new IllegalArgumentException(
                        "Trace mapping range is not wholly inside the selected module");
            }
            moduleBase = module.getBase(snap);
            mappingTraceRange = mappedRange.toString();
            mappingProgramUrl = exact.getStaticProgramURL().toExternalForm();
            mappingShift = exact.getShift();
        }

        // Do filesystem I/O after releasing the trace lock so a slow disk or
        // network-backed project path cannot block TraceRMI recorder writes.
        Path imported = requireLocalModuleImage(
                program.getExecutablePath(), "program executable");
        Path runtime = requireLocalModuleImage(
                moduleImageClaim, "trace module image claim");
        if (!Files.isSameFile(imported, runtime)) {
            throw new IllegalArgumentException(
                    "Program executable and trace module image paths differ");
        }
        String diskSha256 = requireProgramSha256(program, runtime);
        return new CheckedModuleMapping(
                requiredTraceModulePath, moduleImageClaim, moduleBase,
                moduleRange.toString(), mappingTraceRange, mappingProgramUrl,
                mappingShift, diskSha256);
    }

    private String validateExpectedProcessIdentity(ProcessIdentity actual,
                                                    String expectedExecutablePath,
                                                    String expectedStartIdentity) {
        if (expectedExecutablePath == null || expectedExecutablePath.isBlank()) {
            return "expected_executable_path is required; copy it from debugger_processes";
        }
        if (expectedStartIdentity == null || expectedStartIdentity.isBlank()) {
            return "expected_start_identity is required; copy it from debugger_processes";
        }
        if (canonicalExecutablePath(expectedExecutablePath,
                hasWindowsFileSystemSemantics()) == null) {
            return "expected_executable_path is not a valid path";
        }
        if (!executablePathsMatch(expectedExecutablePath,
                actual.executablePath(), hasWindowsFileSystemSemantics())) {
            return "Target executable path no longer matches the expected identity";
        }
        if (actual.startIdentity() == null ||
                !expectedStartIdentity.trim().equals(actual.startIdentity())) {
            return "Target start identity no longer matches the expected identity";
        }
        return null;
    }

    private String validateLiveProcessIdentity(long pid,
                                               String expectedExecutablePath,
                                               String expectedStartIdentity) {
        Optional<ProcessHandle> process = ProcessHandle.of(pid);
        if (process.isEmpty() || !process.get().isAlive()) {
            return "No live local process exists for PID " + pid;
        }
        return validateExpectedProcessIdentity(
                describeProcess(process.get()),
                expectedExecutablePath,
                expectedStartIdentity);
    }

    private boolean hasLiveTarget() {
        for (PluginTool tool : findDebuggerTools()) {
            DebuggerTraceManagerService traceMgr =
                    tool.getService(DebuggerTraceManagerService.class);
            DebuggerTargetService targetSvc = tool.getService(DebuggerTargetService.class);
            if (traceMgr == null || targetSvc == null) continue;
            for (Trace trace : traceMgr.getOpenTraces()) {
                Target target = targetSvc.getTarget(trace);
                if (target != null && target.isValid()) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean hasLiveTargetOtherThan(Trace allowedTrace) {
        for (PluginTool tool : findDebuggerTools()) {
            DebuggerTraceManagerService traceMgr =
                    tool.getService(DebuggerTraceManagerService.class);
            DebuggerTargetService targetSvc = tool.getService(DebuggerTargetService.class);
            if (traceMgr == null || targetSvc == null) continue;
            for (Trace trace : traceMgr.getOpenTraces()) {
                if (trace == allowedTrace) continue;
                Target target = targetSvc.getTarget(trace);
                if (target != null && target.isValid()) {
                    return true;
                }
            }
        }
        return false;
    }

    private Target waitForTargetConnection(PluginTool tool, Trace trace,
                                             NativeEndpointDeadline deadline)
            throws InterruptedException, TimeoutException {
        DebuggerTargetService targetSvc = tool.getService(DebuggerTargetService.class);
        if (targetSvc == null) return null;
        long deadlineNanos =
                deadline.cutoffNanosBeforeCleanup("target publication");
        do {
            Target target = targetSvc.getTarget(trace);
            if (target != null && target.isValid()) {
                return target;
            }
            Thread.sleep(100);
        } while (System.nanoTime() < deadlineNanos);
        return null;
    }

    private TraceObject attributeChild(TraceObject parent, long snap, String name) {
        if (parent == null) return null;
        TraceObjectValue value = parent.getAttribute(snap, name);
        return value != null && value.isObject() ? value.getChild() : null;
    }

    private TraceObject elementChild(TraceObject parent, long snap, long index) {
        if (parent == null) return null;
        TraceObjectValue value = parent.getElement(snap, index);
        return value != null && value.isObject() ? value.getChild() : null;
    }

    /**
     * Prove that the bundled dbgeng trace model contains exactly the PID the
     * caller requested. Processes are keyed by debugger ordinal, so the PID
     * attribute must be inspected instead of treating the element key as a PID.
     *
     * @return the canonical trace-object path, or {@code null} while the
     * initial process transaction has not been published yet
     */
    private String proveDbgengTracePid(Trace trace, long snap, long requestedPid) {
        TraceObject root = trace.getObjectManager().getRootObject();
        if (root == null) return null;
        if (!"DbgRoot".equals(root.getSchema().getName().toString())) {
            throw new IllegalStateException(
                    "Trace root schema is not Ghidra's bundled dbgeng DbgRoot");
        }

        TraceObject sessions = attributeChild(root, snap, "Sessions");
        TraceObject session0 = elementChild(sessions, snap, 0);
        TraceObject processes = attributeChild(session0, snap, "Processes");
        if (processes == null) return null;

        String matchedPath = null;
        for (TraceObjectValue processEntry :
                processes.getElements(Lifespan.at(snap))) {
            if (!processEntry.isObject()) {
                throw new IllegalStateException(
                        "Dbgeng trace Processes contains a non-object element");
            }
            TraceObject process = processEntry.getChild();
            TraceObjectValue pidEntry = process.getAttribute(snap, "PID");
            if (pidEntry == null) continue;
            if (pidEntry.getTargetSchema().getType() != Long.class ||
                    !(pidEntry.getValue() instanceof Long actualPid) ||
                    actualPid <= 0 || actualPid > MAX_WINDOWS_PID) {
                throw new IllegalStateException(
                        "Dbgeng trace PID violates the required LONG/DWORD contract");
            }
            if (actualPid == requestedPid) {
                if (matchedPath != null) {
                    throw new IllegalStateException(
                            "Dbgeng trace contains duplicate objects for the requested PID");
                }
                matchedPath = process.getCanonicalPath().toString();
            }
        }
        return matchedPath;
    }

    private TracePidProof waitForDbgengTracePid(Target target, Trace trace,
                                                 long requestedPid,
                                                 NativeEndpointDeadline deadline)
            throws InterruptedException, TimeoutException {
        long deadlineNanos =
                deadline.cutoffNanosBeforeCleanup("trace PID proof");
        do {
            if (!target.isValid() || target.getTrace() != trace) {
                throw new IllegalStateException(
                        "Native target became invalid or changed traces before PID proof");
            }
            long snap = target.getSnap();
            String processPath;
            try (LockHold ignored = trace.lockRead()) {
                processPath = proveDbgengTracePid(trace, snap, requestedPid);
            }
            if (processPath != null) {
                return new TracePidProof(snap, processPath);
            }
            Thread.sleep(100);
        } while (System.nanoTime() < deadlineNanos);
        throw new TimeoutException(
                "TraceRMI did not publish exactly the requested PID in the dbgeng trace model");
    }

    /**
     * Make the dedicated Debugger tool own the exact validated Program before
     * launching its TraceRMI offer. A mapping service in a different tool is
     * not enough: Ghidra publishes static mappings in the Debugger tool's
     * ProgramManager context.
     */
    private void openExactProgramInDebuggerTool(
            PluginTool ownerTool, Program program) throws Exception {
        if (ownerTool == null || program == null || program.isClosed()) {
            throw new IllegalStateException(
                    "Exact static Program is unavailable for the Debugger tool");
        }
        ProgramManager programManager =
                ownerTool.getService(ProgramManager.class);
        if (programManager == null) {
            throw new IllegalStateException(
                    "Dedicated Debugger tool has no ProgramManager service");
        }
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Runnable openCurrent = () -> {
            try {
                programManager.openProgram(program, ProgramManager.OPEN_CURRENT);
                if (programManager.getCurrentProgram() != program) {
                    throw new IllegalStateException(
                            "Debugger ProgramManager did not make the exact Program current");
                }
                boolean present = Arrays.stream(
                                programManager.getAllOpenPrograms())
                        .anyMatch(candidate -> candidate == program);
                if (!present) {
                    throw new IllegalStateException(
                            "Debugger ProgramManager did not retain the exact Program as open");
                }
            } catch (Throwable e) {
                failure.set(e);
            }
        };
        if (SwingUtilities.isEventDispatchThread()) {
            openCurrent.run();
        } else {
            SwingUtilities.invokeAndWait(openCurrent);
        }
        if (failure.get() != null) {
            throw new IllegalStateException(
                    "Failed to open exact Program in dedicated Debugger tool: " +
                            failure.get().getMessage(), failure.get());
        }
    }

    /**
     * Bounded attach-only wrapper for the EDT ProgramManager handoff. The
     * queued task re-checks the shared attach deadline immediately before it
     * mutates ProgramManager, so a caller timeout cannot produce a late
     * program-open side effect.
     */
    private void openExactProgramInDebuggerToolWithinDeadline(
            PluginTool ownerTool, Program program,
            NativeEndpointDeadline deadline) throws Exception {
        deadline.remainingNanosBeforeCleanup("exact Program handoff");
        if (SwingUtilities.isEventDispatchThread()) {
            openExactProgramInDebuggerTool(ownerTool, program);
            return;
        }
        CompletableFuture<Void> completion = new CompletableFuture<>();
        Object startGate = new Object();
        AtomicBoolean started = new AtomicBoolean();
        AtomicBoolean abandoned = new AtomicBoolean();
        SwingUtilities.invokeLater(() -> {
            try {
                synchronized (startGate) {
                    if (abandoned.get()) {
                        completion.completeExceptionally(
                                new TimeoutException(
                                        "Exact Program handoff was abandoned before EDT execution"));
                        return;
                    }
                    deadline.remainingNanosBeforeCleanup(
                            "queued exact Program handoff execution");
                    started.set(true);
                }
                openExactProgramInDebuggerTool(ownerTool, program);
                completion.complete(null);
            } catch (Throwable e) {
                completion.completeExceptionally(e);
            }
        });
        try {
            completion.get(
                    deadline.remainingNanosBeforeCleanup(
                            "exact Program handoff"),
                    TimeUnit.NANOSECONDS);
        } catch (TimeoutException timeout) {
            boolean mutationStarted;
            synchronized (startGate) {
                mutationStarted = started.get();
                if (!mutationStarted) {
                    abandoned.set(true);
                }
            }
            if (mutationStarted) {
                // ProgramManager mutation is not interruptible. Once it
                // started inside the deadline, wait for it to finish before
                // returning a timeout so no UI mutation can occur after the
                // endpoint response.
                completion.get();
            }
            throw timeout;
        }
    }

    /**
     * Wait only until one deadline for Ghidra's own Debugger mapping events.
     * Each candidate uses a fresh target snapshot and proves the exact dbgeng
     * PID at that same snapshot; no manual mapping is created or forced.
     */
    private MappedAttachLocation waitForExactStaticMapping(
            PluginTool ownerTool, Trace trace, Program program,
            long pid, NativeEndpointDeadline deadline) throws Exception {
        DebuggerTargetService targetSvc =
                ownerTool.getService(DebuggerTargetService.class);
        DebuggerTraceManagerService traceMgr =
                ownerTool.getService(DebuggerTraceManagerService.class);
        DebuggerStaticMappingService mappingSvc =
                ownerTool.getService(DebuggerStaticMappingService.class);
        if (targetSvc == null || traceMgr == null || mappingSvc == null) {
            throw new IllegalStateException(
                    "Debugger target, trace-manager, or static-mapping service disappeared while awaiting mapping");
        }
        ghidra.program.util.ProgramLocation staticImageBase =
                new ghidra.program.util.ProgramLocation(
                        program, program.getImageBase());
        long deadlineNanos =
                deadline.cutoffNanosBeforeCleanup("exact static mapping");
        while (System.nanoTime() < deadlineNanos) {
            long remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0) break;
            long settleWaitMillis = Math.max(1, Math.min(
                    TimeUnit.NANOSECONDS.toMillis(remainingNanos), 250));
            try {
                mappingSvc.changesSettled().get(
                        settleWaitMillis, TimeUnit.MILLISECONDS);
            } catch (TimeoutException ignored) {
                // Mapping notifications may still be arriving. Re-check the
                // deadline and current target rather than extending it.
            }

            Target target = targetSvc.getTarget(trace);
            if (target == null || !target.isValid() ||
                    target.getTrace() != trace) {
                Thread.sleep(Math.min(100, Math.max(1,
                        TimeUnit.NANOSECONDS.toMillis(
                                Math.max(0, deadlineNanos - System.nanoTime())))));
                continue;
            }
            long snap = target.getSnap();
            DebuggerCoordinates current = traceMgr.getCurrentFor(trace);
            if (current == null || current.getSnap() != snap) {
                Thread.sleep(Math.min(100, Math.max(1,
                        TimeUnit.NANOSECONDS.toMillis(
                                Math.max(0, deadlineNanos - System.nanoTime())))));
                continue;
            }
            String processPath;
            try (LockHold ignored = trace.lockRead()) {
                processPath = proveDbgengTracePid(trace, snap, pid);
            }
            if (processPath == null) {
                Thread.sleep(Math.min(100, Math.max(1,
                        TimeUnit.NANOSECONDS.toMillis(
                                Math.max(0, deadlineNanos - System.nanoTime())))));
                continue;
            }
            ghidra.trace.model.TraceLocation mappedLocation =
                    mappingSvc.getOpenMappedLocation(trace,
                            staticImageBase, snap);
            if (mappedLocation == null) {
                Thread.sleep(Math.min(100, Math.max(1,
                        TimeUnit.NANOSECONDS.toMillis(
                                Math.max(0, deadlineNanos - System.nanoTime())))));
                continue;
            }
            Target rechecked = targetSvc.getTarget(trace);
            if (rechecked == null || !rechecked.isValid() ||
                    rechecked != target || rechecked.getTrace() != trace ||
                    rechecked.getSnap() != snap) {
                continue;
            }
            String reprovedPath;
            try (LockHold ignored = trace.lockRead()) {
                reprovedPath = proveDbgengTracePid(trace, snap, pid);
            }
            if (!processPath.equals(reprovedPath)) {
                continue;
            }
            return new MappedAttachLocation(
                    new TracePidProof(snap, processPath), mappedLocation);
        }
        throw new TimeoutException(
                "Native attach did not establish an exact static mapping before the mapping deadline");
    }

    /**
     * Poll Ghidra's automatic static-mapping service until one exact requested
     * Program/module address pair round-trips at a fresh, PID-proved snapshot.
     *
     * <p>Opening an imported DLL in the Debugger tool begins asynchronous
     * module-mapping work. {@link DebuggerStaticMappingService#changesSettled}
     * only drains the notifications currently queued; it does not promise that
     * the separate automatic mapper has completed. This bounded poll therefore
     * re-reads the active trace coordinates and re-proves the MCP-owned target
     * on every attempt. It only observes mappings that Ghidra created; it
     * never creates, edits, or closes a mapping, Program, or target.</p>
     */
    private ExactMappingTranslation waitForExactMappingTranslation(
            NativeDebuggerSession session, Program program,
            String traceModulePath, Address requestedStatic,
            Address requestedDynamic, boolean staticToDynamic)
            throws Exception {
        long deadline = System.nanoTime() +
                TimeUnit.MILLISECONDS.toNanos(ACTION_TIMEOUT_MS);
        Exception lastMappingFailure = null;
        while (System.nanoTime() < deadline) {
            TraceContext fresh = contextForSession(session);
            if (fresh == null) {
                throw new IllegalStateException(
                        "MCP-owned debugger session no longer has a current trace context");
            }
            Target before = requireReprovedSessionTarget(fresh);
            DebuggerStaticMappingService mappingSvc =
                    fresh.tool().getService(DebuggerStaticMappingService.class);
            if (mappingSvc == null) {
                throw new IllegalStateException("Static mapping service not available");
            }

            long remainingNanos = deadline - System.nanoTime();
            if (remainingNanos <= 0) break;
            long settleWaitMillis = Math.max(1, Math.min(
                    TimeUnit.NANOSECONDS.toMillis(remainingNanos), 250));
            try {
                mappingSvc.changesSettled().get(
                        settleWaitMillis, TimeUnit.MILLISECONDS);
            } catch (TimeoutException ignored) {
                // The automatic mapper may still be processing the newly-open
                // Program. Keep the single deadline and re-prove next pass.
            }

            // Do not query against route-entry coordinates. The mapper may
            // have advanced the trace while notifications settled.
            fresh = contextForSession(session);
            if (fresh == null) {
                throw new IllegalStateException(
                        "MCP-owned debugger session lost its trace context while awaiting mapping");
            }
            Target queryTarget = requireReprovedSessionTarget(fresh);
            if (queryTarget != before) {
                throw new IllegalStateException(
                        "Target identity changed while awaiting automatic mapping");
            }
            mappingSvc = fresh.tool().getService(
                    DebuggerStaticMappingService.class);
            if (mappingSvc == null) {
                throw new IllegalStateException("Static mapping service not available");
            }

            // Dynamic-to-static deliberately begins without a static address:
            // the requested static side is the result of Ghidra's automatic
            // mapping. Do not construct ProgramLocation with null here.
            ghidra.program.util.ProgramLocation staticLocation = null;
            ghidra.program.util.ProgramLocation dynamicLocation;
            if (staticToDynamic) {
                staticLocation = new ghidra.program.util.ProgramLocation(
                        program, requestedStatic);
                dynamicLocation = mappingSvc.getDynamicLocationFromStatic(
                        fresh.trace().getFixedProgramView(fresh.snap()),
                        staticLocation);
            } else {
                dynamicLocation = new ghidra.program.util.ProgramLocation(
                        fresh.trace().getFixedProgramView(fresh.snap()),
                        requestedDynamic);
                staticLocation = mappingSvc.getStaticLocationFromDynamic(
                        dynamicLocation);
            }
            if (staticLocation == null || dynamicLocation == null ||
                    staticLocation.getProgram() != program ||
                    staticLocation.getAddress() == null ||
                    dynamicLocation.getAddress() == null ||
                    (requestedStatic != null && !requestedStatic.equals(
                            staticLocation.getAddress())) ||
                    (requestedDynamic != null && !requestedDynamic.equals(
                            dynamicLocation.getAddress()))) {
                lastMappingFailure = new IllegalStateException(
                        "Exact requested Program/address mapping is not available yet");
                waitForNextAutomaticMappingPoll(deadline);
                continue;
            }

            ghidra.program.util.ProgramLocation reverse = staticToDynamic ?
                    mappingSvc.getStaticLocationFromDynamic(dynamicLocation) :
                    mappingSvc.getDynamicLocationFromStatic(
                            fresh.trace().getFixedProgramView(fresh.snap()),
                            staticLocation);
            if (reverse == null ||
                    (staticToDynamic && (reverse.getProgram() != program ||
                            (requestedStatic != null && !requestedStatic.equals(
                                    reverse.getAddress())))) ||
                    (!staticToDynamic && (requestedDynamic != null &&
                            !requestedDynamic.equals(reverse.getAddress())))) {
                lastMappingFailure = new IllegalStateException(
                        "Exact requested Program/address mapping did not round trip yet");
                waitForNextAutomaticMappingPoll(deadline);
                continue;
            }

            try {
                CheckedModuleMapping binding = requireCheckedModuleMapping(
                        fresh.trace(), fresh.snap(), program, traceModulePath,
                        staticLocation.getAddress(), dynamicLocation.getAddress(),
                        session.traceProcessObjectPath());
                TraceContext reproved = contextForSession(session);
                if (reproved == null || reproved.snap() != fresh.snap() ||
                        requireReprovedSessionTarget(reproved) != queryTarget) {
                    lastMappingFailure = new IllegalStateException(
                            "Target identity or snapshot changed during mapping proof");
                    waitForNextAutomaticMappingPoll(deadline);
                    continue;
                }
                return new ExactMappingTranslation(
                        fresh, staticLocation, dynamicLocation, binding);
            } catch (IllegalStateException mappingFailure) {
                // Module observations are asynchronous too. Retry only while
                // the same MCP-owned target remains provable and the deadline
                // is still open; no manual module mapping is ever requested.
                lastMappingFailure = mappingFailure;
                waitForNextAutomaticMappingPoll(deadline);
            }
        }
        throw new TimeoutException(
                "Ghidra did not publish an exact automatic Program/module mapping before the mapping deadline" +
                        (lastMappingFailure == null ? "" : ": " +
                                lastMappingFailure.getMessage()));
    }

    private void waitForNextAutomaticMappingPoll(long deadline)
            throws InterruptedException {
        long remainingMillis = TimeUnit.NANOSECONDS.toMillis(
                Math.max(0, deadline - System.nanoTime()));
        if (remainingMillis > 0) {
            Thread.sleep(Math.min(100, Math.max(1, remainingMillis)));
        }
    }

    // ========================================================================
    // Session management
    // ========================================================================

    /**
     * Select only Ghidra's bundled local dbgeng attach offer.  Attach must not
     * fall back to a similarly-named launcher because a fallback could launch
     * a target or bind a different debugger backend than the caller intended.
     */
    private TraceRmiLaunchOffer selectDbgengAttachOffer(Collection<TraceRmiLaunchOffer> offers) {
        for (TraceRmiLaunchOffer offer : offers) {
            String configName = offer.getConfigName();
            Map<String, LaunchParameter<?>> parameters = offer.getParameters();
            if (NATIVE_ATTACH_OFFER.equalsIgnoreCase(configName) &&
                    hasLaunchParameter(parameters, "env:OPT_TARGET_PID", "BigInteger") &&
                    hasLaunchParameter(parameters, "env:OPT_ATTACH_FLAGS", "BigInteger") &&
                    hasLaunchParameter(parameters, "env:OPT_PYTHON_EXE", "PathIsFile") &&
                    hasLaunchParameter(parameters, "env:WINDBG_DIR", "PathIsDir")) {
                return offer;
            }
        }
        return null;
    }

    private boolean hasLaunchParameter(Map<String, LaunchParameter<?>> parameters,
                                       String name, String expectedType) {
        LaunchParameter<?> parameter = parameters.get(name);
        return parameter != null &&
                expectedType.equals(parameter.type().getSimpleName());
    }

    private String validateAbsoluteFile(String value, String parameterName) {
        if (value == null || value.isBlank()) {
            return parameterName + " is required and must be an absolute existing file";
        }
        try {
            Path path = Path.of(value).toAbsolutePath().normalize();
            if (!Path.of(value).isAbsolute() || !Files.isRegularFile(path)) {
                return parameterName + " must be an absolute existing file";
            }
            return null;
        } catch (InvalidPathException e) {
            return parameterName + " is not a valid path";
        }
    }

    private String validateWinDbgDirectory(String value) {
        if (value == null || value.isBlank()) {
            return "a dbgeng directory is required";
        }
        try {
            Path path = Path.of(value).toAbsolutePath().normalize();
            if (!Path.of(value).isAbsolute() || !Files.isDirectory(path)) {
                return "must be an absolute existing directory";
            }
            if (!Files.isRegularFile(path.resolve("dbgeng.dll")) ||
                    !Files.isRegularFile(path.resolve("dbghelp.dll"))) {
                return "must contain dbgeng.dll and dbghelp.dll";
            }
            return null;
        } catch (InvalidPathException e) {
            return "is not a valid path";
        }
    }

    private DebuggerRuntime resolveDebuggerRuntime() {
        String pythonValue = System.getenv(DEBUGGER_PYTHON_ENV);
        String windbgValue = System.getenv(DEBUGGER_WINDBG_ENV);
        String pythonProblem =
                validateAbsoluteFile(pythonValue, DEBUGGER_PYTHON_ENV);
        if (pythonProblem != null) {
            throw new IllegalStateException(pythonProblem);
        }
        String windbgProblem = validateWinDbgDirectory(windbgValue);
        if (windbgProblem != null) {
            throw new IllegalStateException(
                    DEBUGGER_WINDBG_ENV + ": " + windbgProblem);
        }
        return new DebuggerRuntime(
                Path.of(pythonValue).toAbsolutePath().normalize(),
                Path.of(windbgValue).toAbsolutePath().normalize());
    }

    private String validateDebuggerPython(DebuggerRuntime runtime) {
        Path python = runtime.pythonExecutable();
        Process process = null;
        try {
            String probe = "import importlib.metadata as m, ghidradbg, ghidratrace; " +
                    "assert m.version('ghidradbg').split('.')[:2] == ['12','1']; " +
                    "assert m.version('ghidratrace').split('.')[:2] == ['12','1']";
            ProcessBuilder builder = new ProcessBuilder(
                    python.toString(), "-I", "-c", probe)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD);
            builder.environment().put("WINDBG_DIR",
                    runtime.windbgDirectory().toString());
            process = builder.start();
            if (!process.waitFor(10, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return DEBUGGER_PYTHON_ENV + " dependency probe timed out";
            }
            if (process.exitValue() != 0) {
                return DEBUGGER_PYTHON_ENV +
                        " must import Ghidra 12.1 ghidradbg/ghidratrace using " +
                        DEBUGGER_WINDBG_ENV;
            }
            return null;
        } catch (Exception e) {
            return DEBUGGER_PYTHON_ENV + " dependency probe failed";
        } finally {
            if (process != null && process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    private ValStr<?> decodeLaunchValue(LaunchParameter<?> param, String value) {
        return param.decode(value);
    }

    private void setLaunchArgument(Map<String, ValStr<?>> args,
                                   Map<String, LaunchParameter<?>> parameters,
                                   String name,
                                   String value) {
        LaunchParameter<?> param = parameters.get(name);
        if (param != null) {
            args.put(name, decodeLaunchValue(param, value));
        }
    }

    private List<Map<String, Object>> describeLaunchParameters(TraceRmiLaunchOffer offer) {
        List<Map<String, Object>> result = new ArrayList<>();
        for (Map.Entry<String, LaunchParameter<?>> entry : offer.getParameters().entrySet()) {
            LaunchParameter<?> param = entry.getValue();
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("name", entry.getKey());
            info.put("display", param.display());
            info.put("type", param.type().getSimpleName());
            info.put("required", param.required());
            info.put("default", param.defaultValue() != null ? param.defaultValue().str() : null);
            result.add(info);
        }
        return result;
    }

    private Target.ActionEntry requireExactTargetAction(
            Target target, ActionName actionName, String objectPath) {
        if (target == null || !target.isValid() ||
                objectPath == null || objectPath.isBlank()) {
            throw new IllegalStateException(
                    "A live target and exact trace object path are required for " +
                            actionName);
        }
        DebuggerSingleObjectPathActionContext context =
                new DebuggerSingleObjectPathActionContext(
                        KeyPath.parse(objectPath));
        List<Target.ActionEntry> candidates =
                target.collectActions(
                                actionName, context,
                                Target.ObjectArgumentPolicy.CONTEXT_ONLY)
                        .values().stream()
                        .filter(Target.ActionEntry::isEnabled)
                        .filter(action -> !action.requiresPrompt())
                        .toList();
        if (candidates.size() != 1) {
            throw new IllegalStateException(
                    "Expected exactly one enabled, prompt-free " +
                            actionName + " action for " + objectPath +
                            ", found " + candidates.size());
        }
        return candidates.get(0);
    }

    private void invokeTargetAction(Target.ActionEntry action) throws Exception {
        if (!action.isEnabled()) {
            throw new IllegalStateException(
                    "Action is disabled in the current target state: " +
                            action.display());
        }
        if (action.requiresPrompt()) {
            throw new IllegalStateException("Action requires a Ghidra UI prompt: " +
                    action.display());
        }
        CompletableFuture<?> completion;
        try {
            // Crossing this call is the side-effect boundary. A synchronous
            // throw may still follow a partially dispatched native action, so
            // every failure from here onward is outcome-unknown.
            completion = action.invokeAsync(false);
        } catch (Exception failure) {
            throw new TargetActionOutcomeUnknownException(
                    action.display(), failure);
        }
        try {
            completion.get(ACTION_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            throw new TargetActionOutcomeUnknownException(
                    action.display(), failure);
        } catch (Exception failure) {
            throw new TargetActionOutcomeUnknownException(
                    action.display(), failure);
        }
    }

    /**
     * Return a machine-readable fail-closed receipt after a run-control action
     * crossed its side-effect boundary but its completion could not be
     * observed.  Every caller must retain the ambiguity and must not replay
     * the action based only on a later target state.
     */
    static Response runControlOutcomeUnknown(
            String action, Exception outcomeUnknown) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("error",
                "Debugger " + action +
                        " outcome is unknown after its dispatch boundary: " +
                        outcomeUnknown.getMessage());
        result.put("status", "outcome_unknown");
        result.put("action", action);
        result.put("outcome_unknown", true);
        result.put("action_dispatched", "unknown");
        result.put("retry_safe", false);
        result.put("next_action",
                "Re-read debugger_status and trace state; never replay this " +
                        "run-control action based only on an observed state.");
        return Response.text(JsonHelper.toJson(result));
    }

    private NativeDetachAttempt detachAttemptFor(LaunchResult result) {
        if (result == null) return null;
        synchronized (nativeSessionLock) {
            return nativeDetachAttempts.get(result);
        }
    }

    /**
     * Publish the exact launcher's one-and-only DETACH attempt before calling
     * Ghidra. A synchronous exception from invokeAsync is outcome-unknown:
     * the marker remains and later requests observe state without replaying.
     */
    private NativeDetachAttempt beginExactDetachAttempt(
            LaunchResult result, Target.ActionEntry action) {
        if (result == null) {
            throw new IllegalStateException(
                    "An exact launcher result is required for DETACH");
        }
        if (!action.isEnabled()) {
            throw new IllegalStateException(
                    "DETACH is disabled in the current target state: " +
                            action.display());
        }
        if (action.requiresPrompt()) {
            throw new IllegalStateException(
                    "DETACH requires a Ghidra UI prompt: " +
                            action.display());
        }
        NativeDetachAttempt attempt;
        synchronized (nativeSessionLock) {
            attempt = nativeDetachAttempts.get(result);
            if (attempt != null) {
                return attempt;
            }
            attempt = new NativeDetachAttempt();
            nativeDetachAttempts.put(result, attempt);
        }
        attempt.dispatch(action);
        return attempt;
    }

    /**
     * Observe the recorded DETACH future without extending the endpoint-wide
     * deadline. False means pending or outcome-unknown, never "safe to retry."
     */
    private boolean awaitExactDetachAttempt(
            NativeDetachAttempt attempt, NativeEndpointDeadline deadline) {
        if (attempt == null) return false;
        if (attempt.completedSuccessfully()) return true;
        try {
            long remaining = deadline.remainingNanos(
                    "exact DETACH action completion");
            long wait = Math.min(
                    remaining,
                    TimeUnit.MILLISECONDS.toNanos(ACTION_TIMEOUT_MS));
            attempt.completion.get(wait, TimeUnit.NANOSECONDS);
            return attempt.completedSuccessfully();
        } catch (Exception failure) {
            Msg.warn(this,
                    "Exact DETACH completion is pending or outcome-unknown; " +
                            "the action will not be replayed: " +
                            failure.getMessage());
            return false;
        }
    }

    private void forgetConclusiveLaunchLifecycle(LaunchResult result) {
        if (result == null) return;
        synchronized (nativeSessionLock) {
            nativeDetachAttempts.remove(result);
            nativeLaunchCloseFutures.remove(result);
        }
    }

    private void invokeReprovedSessionAction(
            TraceContext ctx, ActionName actionName,
            String objectPath) throws Exception {
        Target target = requireReprovedSessionTarget(ctx);
        Target.ActionEntry action =
                requireExactTargetAction(target, actionName, objectPath);
        if (requireReprovedSessionTarget(ctx) != target) {
            throw new IllegalStateException(
                    "The live Ghidra target changed immediately before " +
                            actionName);
        }
        action = requireExactTargetAction(
                target, actionName, objectPath);
        invokeTargetAction(action);
    }

    private NativeDetachAttempt beginReprovedSessionDetachAttempt(
            TraceContext ctx, NativeDebuggerSession session) {
        Target target = requireReprovedSessionTarget(ctx);
        Target.ActionEntry action = requireExactTargetAction(
                target, ActionName.DETACH,
                session.traceProcessObjectPath());
        if (requireReprovedSessionTarget(ctx) != target) {
            throw new IllegalStateException(
                    "The live Ghidra target changed immediately before DETACH");
        }
        action = requireExactTargetAction(
                target, ActionName.DETACH,
                session.traceProcessObjectPath());
        return beginExactDetachAttempt(session.launchResult(), action);
    }

    private void invokeReprovedThreadAction(
            TraceContext ctx, ActionName actionName)
            throws Exception {
        Target target = requireReprovedSessionTarget(ctx);
        String threadPath = requireOwnedThreadObjectPath(ctx);
        Target.ActionEntry action =
                requireExactTargetAction(
                        target, actionName, threadPath);
        if (requireReprovedSessionTarget(ctx) != target ||
                !threadPath.equals(
                        requireOwnedThreadObjectPath(ctx))) {
            throw new IllegalStateException(
                    "The live Ghidra target or exact current thread changed immediately before " +
                            actionName);
        }
        action = requireExactTargetAction(
                target, actionName, threadPath);
        invokeTargetAction(action);
    }

    private TraceExecutionState getOwnedThreadExecutionState(
            TraceContext ctx, Target target) {
        TraceThread thread = ctx.thread();
        if (thread == null ||
                !isOwnedThreadObjectPath(
                        ctx.session(), thread.getPath())) {
            return null;
        }
        return target.getThreadExecutionState(thread);
    }

    private boolean closeLaunchResultQuietly(LaunchResult result,
                                              NativeEndpointDeadline deadline) {
        if (result == null) return true;
        try {
            deadline.remainingNanos("launcher result close scheduling");
            CompletableFuture<Void> closeFuture;
            synchronized (nativeSessionLock) {
                closeFuture = nativeLaunchCloseFutures.get(result);
                if (closeFuture == null) {
                    closeFuture = CompletableFuture.runAsync(() -> {
                        try {
                            result.close();
                        } catch (Exception e) {
                            throw new CompletionException(e);
                        }
                    });
                    nativeLaunchCloseFutures.put(result, closeFuture);
                }
            }
            closeFuture.get(
                    deadline.remainingNanos("launcher result close observation"),
                    TimeUnit.NANOSECONDS);
            return result.connection() == null || result.connection().isClosed();
        } catch (TimeoutException e) {
            Msg.warn(this, "Native debugger launcher close exceeded the endpoint deadline; " +
                    "cleanup state is retained.");
            return false;
        } catch (Exception e) {
            Msg.warn(this, "Failed to close native debugger launch resources: " +
                    e.getMessage());
            return false;
        }
    }

    /**
     * Ghidra's public launcher contract exposes terminal completion but no
     * process handle or awaitable exit. This is usable only before this
     * service has scheduled any close attempt: an empty session map means
     * LaunchResult.close has no launcher process to terminate, and every
     * non-empty session must already report terminated.
     */
    private boolean noCloseAttemptAndAllLaunchTerminalsTerminated(
            LaunchResult result) {
        if (result == null || result.sessions() == null) return false;
        synchronized (nativeSessionLock) {
            if (nativeLaunchCloseFutures.containsKey(result)) return false;
            return result.sessions().values().stream()
                    .allMatch(session ->
                            session != null && session.isTerminated());
        }
    }

    /**
     * Target-preserving cleanup for a native launcher result. LaunchResult
     * closes terminal sessions by terminating the dbgeng Python launcher, so
     * it may be closed only after an exact process-bound DETACH succeeds, or
     * when the TraceRMI connection was already closed before cleanup.
     */
    private boolean safelyDetachAndCloseLaunchResult(
            PluginTool tool, LaunchResult result, long pid,
            String executablePath, String startIdentity,
            NativeEndpointDeadline deadline) {
        if (result == null) return true;
        try {
            deadline.remainingNanos("target-preserving cleanup");
            NativeDetachAttempt detachAttempt =
                    detachAttemptFor(result);
            if (result.connection() == null ||
                    result.connection().isClosed()) {
                // A closed TraceRMI socket does not prove that the launcher
                // terminal or dbgeng backend has stopped. LaunchResult.close()
                // terminates terminal sessions, so never call it solely on
                // connection state. Require this exact launcher's recorded
                // DETACH to have completed, or prove every launcher terminal
                // was already terminated before any close attempt, plus
                // process preservation before and after close.
                boolean detachCompleted = detachAttempt != null &&
                        detachAttempt.completedSuccessfully();
                boolean terminalsAlreadyTerminated =
                        noCloseAttemptAndAllLaunchTerminalsTerminated(result);
                if ((!detachCompleted && !terminalsAlreadyTerminated) ||
                        !targetPreservationProved(() -> isSameLiveProcess(
                                pid, executablePath, startIdentity))) {
                    return false;
                }
                return closeLaunchResultQuietly(result, deadline) &&
                        targetPreservationProved(() -> isSameLiveProcess(
                                pid, executablePath, startIdentity));
            }
            if (tool == null || result.trace() == null) return false;
            DebuggerTargetService targetSvc =
                    tool.getService(DebuggerTargetService.class);
            DebuggerTraceManagerService traceMgr =
                    tool.getService(
                            DebuggerTraceManagerService.class);
            if (targetSvc == null) return false;
            Target target = targetSvc.getTarget(result.trace());
            // A missing target can also mean publication never completed.
            // With a live TraceRMI connection, treat it as a proven detach
            // only after this exact launcher's recorded action completed
            // successfully. Otherwise retain the launcher fail-closed.
            if (target == null || !target.isValid()) {
                if (detachAttempt == null ||
                        !detachAttempt.completedSuccessfully() ||
                        !targetPreservationProved(() -> isSameLiveProcess(
                         pid, executablePath, startIdentity))) {
                    return false;
                }
                return closeLaunchResultQuietly(result, deadline) &&
                        targetPreservationProved(() -> isSameLiveProcess(
                                pid, executablePath, startIdentity));
            }
            if (traceMgr == null) return false;
            if (detachAttempt != null) {
                // A completed process DETACH does not close the TraceRMI
                // launcher. Close this exact launcher only after proving the
                // original target identity; the post-close proof below
                // confirms that launcher shutdown preserved the target.
                if (!awaitExactDetachAttempt(detachAttempt, deadline) ||
                        !targetPreservationProved(() -> isSameLiveProcess(
                                pid, executablePath, startIdentity)) ||
                        !closeLaunchResultQuietly(result, deadline)) {
                    return false;
                }
                return targetPreservationProved(() -> isSameLiveProcess(
                        pid, executablePath, startIdentity));
            }
            DebuggerCoordinates current =
                    traceMgr.getCurrentFor(result.trace());
            if (target.getTrace() != result.trace() ||
                    current == null ||
                    current.getSnap() != target.getSnap() ||
                    !targetPreservationProved(() -> isSameLiveProcess(
                            pid, executablePath, startIdentity))) {
                return false;
            }
            TracePidProof proof = waitForDbgengTracePid(
                    target, result.trace(), pid, deadline);
            Target.ActionEntry detachAction =
                    requireExactTargetAction(
                            target, ActionName.DETACH,
                            proof.processPath());
            if (!target.isValid() ||
                    target.getTrace() != result.trace() ||
                    !isSameLiveProcess(
                            pid, executablePath, startIdentity)) {
                return false;
            }
            String recheckedProcessPath;
            long recheckedSnap = target.getSnap();
            try (LockHold ignored = result.trace().lockRead()) {
                recheckedProcessPath = proveDbgengTracePid(
                        result.trace(), recheckedSnap, pid);
            }
            current = traceMgr.getCurrentFor(result.trace());
            if (!proof.processPath().equals(recheckedProcessPath) ||
                    !target.isValid() ||
                    target.getTrace() != result.trace() ||
                    target.getSnap() != recheckedSnap ||
                    current == null ||
                    current.getSnap() != recheckedSnap ||
                    !targetPreservationProved(() -> isSameLiveProcess(
                            pid, executablePath, startIdentity))) {
                return false;
            }
            detachAction = requireExactTargetAction(
                    target, ActionName.DETACH,
                    proof.processPath());
            detachAttempt =
                    beginExactDetachAttempt(result, detachAction);
            if (!awaitExactDetachAttempt(detachAttempt, deadline)) {
                return false;
            }
            // The exact action has completed. Closing its exact launcher is
            // what withdraws the TraceRMI Target; waiting for withdrawal
            // first would consume the endpoint deadline indefinitely.
            if (!targetPreservationProved(() -> isSameLiveProcess(
                    pid, executablePath, startIdentity))) {
                return false;
            }
            return closeLaunchResultQuietly(result, deadline) &&
                    targetPreservationProved(() -> isSameLiveProcess(
                            pid, executablePath, startIdentity));
        } catch (Exception e) {
            Msg.warn(this, "Failed to detach incomplete native debugger launch: " +
                    e.getMessage());
            return false;
        }
    }

    private void clearNativeSessionAfterConclusiveCleanup(
            NativeDebuggerSession session) {
        synchronized (nativeSessionLock) {
            if (nativeSession != session) return;
            nativeDetachAttempts.remove(session.launchResult());
            nativeLaunchCloseFutures.remove(session.launchResult());
            nativeSession = null;
            nativeBreakpointCleanupBlockReason = null;
            nativeBreakpointAmbiguity = null;
        }
    }

    private void retainPendingCleanup(
            PluginTool tool, LaunchResult result, long pid,
            String executablePath, String startIdentity,
            ProgramConsumerLease programLease, String reason) {
        if (result == null) return;
        synchronized (nativeSessionLock) {
            if (pendingNativeCleanup == null) {
                pendingNativeCleanup = new PendingNativeCleanup(
                        tool, result, pid, executablePath,
                        startIdentity, programLease, reason);
            }
        }
        Msg.warn(this, "Native debugger cleanup retained for explicit retry: " +
                reason);
    }

    /**
     * Keep an attach launch that outlived its endpoint under exact,
     * process-wide ownership. The TaskMonitor is intentionally not cancelled:
     * Ghidra closes partial TraceRMI launch results on cancellation, which can
     * terminate the dbgeng backend before a process-bound DETACH can be
     * recorded. When the future eventually returns, no target action is
     * performed in this callback; its exact result becomes explicit retained
     * cleanup for a later debugger_detach request with a fresh deadline.
     */
    private void retainPendingNativeLaunch(
            PluginTool tool, CompletableFuture<LaunchResult> future,
            long pid, String executablePath, String startIdentity,
            String reason) {
        if (future == null) {
            throw new IllegalArgumentException(
                    "An exact launcher future is required");
        }
        PendingNativeLaunch pending = new PendingNativeLaunch(
                tool, future, pid, executablePath, startIdentity,
                reason, Instant.now());
        synchronized (nativeSessionLock) {
            if (pendingNativeLaunch != null &&
                    pendingNativeLaunch.future() != future) {
                throw new IllegalStateException(
                        "A different native launcher future is already retained");
            }
            pendingNativeLaunch = pending;
        }
        future.whenComplete((lateResult, failure) -> {
            try {
                if (failure != null) {
                    Msg.warn(this,
                            "Retained native launcher completed exceptionally; " +
                                    "no target action was replayed: " +
                                    failure.getMessage());
                }
                if (lateResult != null) {
                    retainPendingCleanup(
                            pending.tool(), lateResult, pending.pid(),
                            pending.executablePath(),
                            pending.startIdentity(), null,
                            pending.reason() +
                                    " (launcher completed after endpoint return)");
                }
            } finally {
                synchronized (nativeSessionLock) {
                    if (pendingNativeLaunch == pending) {
                        pendingNativeLaunch = null;
                    }
                }
                finishNativeAttachLifecycle();
            }
        });
    }

    private Response retainedDetachAttemptResponse(
            NativeDebuggerSession session, String status,
            boolean actionCompleted) {
        Map<String, Object> result = new LinkedHashMap<>();
        boolean targetAlive =
                targetPreservationProved(() -> isSameLiveProcess(session));
        result.put("status", status);
        result.put("action", "detach");
        result.put("backend", session.backend());
        result.put("pid", session.pid());
        result.put("target_preserved", targetAlive);
        result.put("target_alive", targetAlive);
        result.put("session_active", !actionCompleted);
        result.put("session_retained", true);
        result.put("detach_action_completed", actionCompleted);
        result.put("outcome_unknown", !actionCompleted);
        result.put("retry_detach_action", false);
        return Response.ok(result);
    }

    /**
     * Finish or report the exact recorded DETACH attempt. This never invokes a
     * target action. A retry can only observe the same future and target.
     */
    private Response observeRecordedSessionDetach(
            NativeDebuggerSession session, NativeDetachAttempt attempt,
            NativeEndpointDeadline deadline) throws Exception {
        if (!awaitExactDetachAttempt(attempt, deadline)) {
            return retainedDetachAttemptResponse(
                    session, "detach_action_outcome_unknown", false);
        }
        LaunchResult launchResult = session.launchResult();
        // A successful process-bound DETACH leaves the TraceRMI launcher
        // connected and its Target published. Waiting for that Target to
        // disappear before closing the launcher therefore deadlocks the
        // lifecycle. After this exact one-shot DETACH future completes,
        // prove the target identity, close only its exact LaunchResult, then
        // prove the same process identity again. LaunchResult.close() ends
        // the TraceRMI control session without replaying a target action.
        if (!targetPreservationProved(() -> isSameLiveProcess(session)) ||
                !closeLaunchResultQuietly(launchResult, deadline) ||
                !proveTargetPreservedThenReleaseProgramLease(
                        () -> isSameLiveProcess(session),
                        session.programLease())) {
            return Response.err(
                    "The exact DETACH completed, but bounded target-preservation, launcher-close, or Program-lease proof is inconclusive; session retained without replaying DETACH.");
        }
        clearNativeSessionAfterConclusiveCleanup(session);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", "detached_after_recorded_action");
        result.put("action", "detach");
        result.put("backend", session.backend());
        result.put("pid", session.pid());
        result.put("target_preserved", true);
        result.put("target_alive", true);
        result.put("session_active", false);
        result.put("session_retained", false);
        result.put("detach_action_completed", true);
        result.put("outcome_unknown", false);
        result.put("connection_closed", true);
        result.put("launcher_closed", true);
        result.put("program_lease_released", true);
        result.put("target_connected", false);
        result.put("cleanup_pending", false);
        result.put("retry_detach_action", false);
        return Response.ok(result);
    }

    private String validateSessionProgramLease(
            NativeDebuggerSession session) {
        if (session == null || session.program() == null ||
                session.programLease() == null) {
            return "The native session has no exact Program consumer lease";
        }
        if (!session.programLease().isHeldFor(session.program())) {
            return "The exact static Program consumer lease is no longer usable; " +
                    "the session is retained without mutating the target";
        }
        return null;
    }

    /**
     * Releases only after target/launcher cleanup has been conclusively
     * observed. A false return is deliberately terminal for this session:
     * retrying a DomainObject consumer release could double-release it.
     */
    private boolean releaseProgramLeaseAfterConclusiveCleanup(
            ProgramConsumerLease lease) {
        return lease == null ||
                lease.saveAndReleaseAfterConclusiveCleanup();
    }

    /** Exact PID/path/start proof that is safe to use on cleanup paths. */
    boolean targetPreservationProved(
            BooleanSupplier targetPreservationProof) {
        try {
            return targetPreservationProof.getAsBoolean();
        } catch (Exception e) {
            Msg.warn(this,
                    "Unable to prove native target preservation: " +
                            e.getMessage());
            return false;
        }
    }

    /**
     * A successful debugger DETACH action is not enough to clear ownership:
     * the exact process must still be alive with the original PID/path/start
     * identity. Prove that before saving or releasing the Program consumer.
     * A false or exceptional proof retains all lifecycle state untouched.
     */
    boolean proveTargetPreservedThenReleaseProgramLease(
            BooleanSupplier targetPreservationProof,
            ProgramConsumerLease lease) {
        if (!targetPreservationProved(targetPreservationProof)) {
            return false;
        }
        return releaseProgramLeaseAfterConclusiveCleanup(lease);
    }

    private boolean isSameLiveProcess(NativeDebuggerSession session) {
        return isSameLiveProcess(
                session.pid(), session.executablePath(),
                session.startIdentity());
    }

    private boolean isSameLiveProcess(PendingNativeCleanup pending) {
        return isSameLiveProcess(
                pending.pid(), pending.executablePath(),
                pending.startIdentity());
    }

    private boolean isSameLiveProcess(
            long pid, String executablePath, String startIdentity) {
        Optional<ProcessHandle> process = ProcessHandle.of(pid);
        if (process.isEmpty() || !process.get().isAlive()) return false;
        ProcessIdentity actual = describeProcess(process.get());
        return validateExpectedProcessIdentity(
                actual, executablePath, startIdentity) == null;
    }

    private boolean isBreakpointBookmark(Bookmark bookmark) {
        return LogicalBreakpoint.ENABLED_BOOKMARK_TYPE.equals(
                bookmark.getTypeString()) ||
                LogicalBreakpoint.DISABLED_BOOKMARK_TYPE.equals(
                        bookmark.getTypeString());
    }

    private List<Bookmark> breakpointBookmarksAt(
            Program program, Address address) {
        return Arrays.stream(program.getBookmarkManager()
                        .getBookmarks(address))
                .filter(this::isBreakpointBookmark)
                .toList();
    }

    private boolean hasOverlappingProgramBreakpoint(
            DebuggerLogicalBreakpointService bpSvc,
            Program program, Address address) {
        AddressRange requested;
        try {
            requested = new AddressRangeImpl(address, 1);
        } catch (Exception e) {
            return true;
        }
        for (Map.Entry<Address, Set<LogicalBreakpoint>> entry :
                bpSvc.getBreakpoints(program).entrySet()) {
            Address start = entry.getKey();
            if (!start.getAddressSpace().equals(
                    address.getAddressSpace())) {
                continue;
            }
            for (LogicalBreakpoint breakpoint : entry.getValue()) {
                if (breakpoint.getLength() <= 0) {
                    return true;
                }
                try {
                    AddressRange logical = new AddressRangeImpl(
                            start, breakpoint.getLength());
                    if (logical.intersects(requested)) {
                        return true;
                    }
                } catch (Exception e) {
                    // A malformed/overflowing range is ambiguous ownership.
                    return true;
                }
            }
        }
        return false;
    }

    private List<TraceBreakpointLocation> breakpointLocationsIntersecting(
            Trace trace, long snap, AddressRange range) {
        try (LockHold ignored = trace.lockRead()) {
            return trace.getBreakpointManager()
                    .getBreakpointsIntersecting(Lifespan.at(snap), range)
                    .stream()
                    .filter(location -> location.isValid(snap))
                    .map(location ->
                            (TraceBreakpointLocation) location)
                    .toList();
        }
    }

    private OwnedBookmark describeOwnedBookmark(Bookmark bookmark) {
        return new OwnedBookmark(
                bookmark.getId(), bookmark.getTypeString(),
                bookmark.getCategory(), bookmark.getComment());
    }

    private OwnedTraceBreakpointLocation describeOwnedTraceLocation(
            TraceBreakpointLocation location, long snap) {
        try (LockHold ignored = location.getTrace().lockRead()) {
            AddressRange range = location.getRange(snap);
            if (range == null) {
                throw new IllegalStateException(
                        "Placed breakpoint has no live trace range");
            }
            AddressRange copy = new AddressRangeImpl(
                    range.getMinAddress(), range.getMaxAddress());
            return new OwnedTraceBreakpointLocation(
                    location, location.getObjectKey(), location.getPath(),
                    copy, Set.copyOf(location.getKinds(snap)));
        }
    }

    private boolean bookmarkMatches(
            Bookmark bookmark, OwnedBookmark owned) {
        return bookmark != null &&
                bookmark.getId() == owned.id() &&
                bookmarkSemanticsMatch(bookmark, owned);
    }

    private boolean bookmarkSemanticsMatch(
            Bookmark bookmark, OwnedBookmark owned) {
        return bookmark != null && owned != null &&
                Objects.equals(bookmark.getTypeString(), owned.type()) &&
                Objects.equals(bookmark.getCategory(), owned.category()) &&
                Objects.equals(bookmark.getComment(), owned.comment());
    }

    private boolean traceLocationMatches(
            TraceBreakpointLocation location,
            OwnedTraceBreakpointLocation owned, long snap) {
        if (location == null || location.isDeleted() ||
                location.getTrace() != owned.location().getTrace() ||
                !Objects.equals(location.getObjectKey(), owned.objectKey()) ||
                !Objects.equals(location.getPath(), owned.path()) ||
                !location.isValid(snap)) {
            return false;
        }
        AddressRange range = location.getRange(snap);
        return range != null &&
                range.getMinAddress().equals(
                        owned.range().getMinAddress()) &&
                range.getMaxAddress().equals(
                        owned.range().getMaxAddress()) &&
                Objects.equals(Set.copyOf(location.getKinds(snap)),
                        owned.kinds());
    }

    private boolean traceLocationIsBoundToBookmark(
            DebuggerLogicalBreakpointService bpSvc,
            Trace trace, Program program, Address staticAddress,
            Bookmark bookmark, TraceBreakpointLocation location) {
        LogicalBreakpoint logical = bpSvc.getBreakpoint(location);
        if (logical == null ||
                logical.getProgramBookmark() == null ||
                logical.getProgramBookmark().getId() !=
                        bookmark.getId()) {
            return false;
        }
        ghidra.program.util.ProgramLocation programLocation =
                logical.getProgramLocation();
        if (programLocation == null ||
                programLocation.getProgram() != program ||
                !staticAddress.equals(
                        programLocation.getAddress())) {
            return false;
        }
        Set<TraceBreakpointLocation> linkedInTrace =
                logical.getTraceBreakpoints(trace);
        Set<TraceBreakpointLocation> linkedGlobally =
                logical.getTraceBreakpoints();
        return linkedInTrace.size() == 1 &&
                linkedInTrace.contains(location) &&
                linkedGlobally.size() == 1 &&
                linkedGlobally.contains(location);
    }

    private Set<LogicalBreakpoint> logicalBreakpointsAt(
            DebuggerLogicalBreakpointService bpSvc,
            Program program, Address staticAddress) {
        Set<LogicalBreakpoint> logicals =
                bpSvc.getBreakpoints(program).get(staticAddress);
        return logicals == null ? Set.of() :
                Set.copyOf(logicals);
    }

    private boolean bookmarkOnlyLogicalBreakpointIsExact(
            DebuggerLogicalBreakpointService bpSvc,
            Program program, Address staticAddress,
            Bookmark bookmark) {
        Set<LogicalBreakpoint> logicals =
                logicalBreakpointsAt(
                        bpSvc, program, staticAddress);
        if (logicals.size() != 1) return false;
        LogicalBreakpoint logical =
                logicals.iterator().next();
        Bookmark logicalBookmark =
                logical.getProgramBookmark();
        ghidra.program.util.ProgramLocation programLocation =
                logical.getProgramLocation();
        return logicalBookmark != null &&
                logicalBookmark.getId() == bookmark.getId() &&
                programLocation != null &&
                programLocation.getProgram() == program &&
                staticAddress.equals(
                        programLocation.getAddress()) &&
                logical.getTraceBreakpoints().isEmpty();
    }

    private boolean bookmarkCarriesToken(
            Bookmark bookmark, String ownerToken) {
        return bookmark != null &&
                Objects.equals(bookmark.getComment(), ownerToken);
    }

    /**
     * Ghidra's TraceRMI, static-mapping, and logical-breakpoint pipelines are
     * asynchronous. A completed placement future can therefore be followed by
     * a short interval in which the exact token bookmark and exact physical
     * trace location exist but have not yet merged into one logical
     * breakpoint.
     *
     * <p>Mirror the non-Swing portion of Ghidra's own
     * {@code FlatDebuggerAPI.flushAsyncPipelines}: flush trace events, settle
     * mappings, settle logical breakpoints, then re-check the expected
     * condition. The sequence is repeated under one monotonic endpoint
     * deadline because target events may arrive after a flush starts. This
     * method is observation-only: it never dispatches another placement and it
     * returns only after the existing strong bookmark/location linkage proof
     * succeeds.</p>
     */
    private BreakpointPlacementObservation
            waitForExactBreakpointReconciliation(
                    NativeDebuggerSession session,
                    Program program,
                    Address staticAddress,
                    Address dynamicAddress,
                    String traceModulePath,
                    String ownerToken,
                    CompletableFuture<Void> placementFuture,
                    Target expectedTarget,
                    long deadlineNanos) throws Exception {
        int lastBookmarkCount = 0;
        int lastLocationCount = 0;
        boolean lastLinkProved = false;
        AddressRange dynamicRange =
                new AddressRangeImpl(dynamicAddress, 1);

        while (System.nanoTime() < deadlineNanos) {
            TraceContext fresh = contextForSession(session);
            if (fresh == null) {
                throw new IllegalStateException(
                        "MCP-owned debugger session lost its trace context while reconciling breakpoint placement");
            }
            Target before = requireReprovedSessionTarget(fresh);
            if (before != expectedTarget) {
                throw new IllegalStateException(
                        "Live target identity changed while reconciling breakpoint placement");
            }
            DebuggerStaticMappingService mappingSvc =
                    fresh.tool().getService(
                            DebuggerStaticMappingService.class);
            DebuggerLogicalBreakpointService bpSvc =
                    fresh.tool().getService(
                            DebuggerLogicalBreakpointService.class);
            if (mappingSvc == null || bpSvc == null) {
                throw new IllegalStateException(
                        "Debugger mapping or breakpoint service disappeared while reconciling placement");
            }

            // Program events deliver the bookmark side. Trace events deliver
            // TraceRMI's physical side. Do not run Swing's event pump from the
            // HTTP worker; bounded service-settlement futures are sufficient
            // so long as the exact expected condition is checked and retried.
            program.flushEvents();
            fresh.trace().flushEvents();

            long remainingNanos =
                    deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0) break;
            boolean mappingSettled = false;
            try {
                mappingSvc.changesSettled().get(
                        Math.max(1, Math.min(
                                remainingNanos,
                                TimeUnit.MILLISECONDS.toNanos(250))),
                        TimeUnit.NANOSECONDS);
                mappingSettled = true;
            } catch (TimeoutException ignored) {
                // A later TraceRMI event may not have reached this flush. The
                // exact condition is re-read only after a later full pass.
            }
            if (!mappingSettled) {
                waitForNextAutomaticMappingPoll(deadlineNanos);
                continue;
            }

            remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0) break;
            boolean breakpointsSettled = false;
            try {
                bpSvc.changesSettled().get(
                        Math.max(1, Math.min(
                                remainingNanos,
                                TimeUnit.MILLISECONDS.toNanos(250))),
                        TimeUnit.NANOSECONDS);
                breakpointsSettled = true;
            } catch (TimeoutException ignored) {
                // Keep the single endpoint deadline and re-check ownership.
            }
            if (!breakpointsSettled) {
                waitForNextAutomaticMappingPoll(deadlineNanos);
                continue;
            }

            fresh = contextForSession(session);
            if (fresh == null) {
                throw new IllegalStateException(
                        "MCP-owned debugger session lost its trace context after breakpoint pipeline settlement");
            }
            Target after = requireReprovedSessionTarget(fresh);
            if (after != expectedTarget || after != before) {
                throw new IllegalStateException(
                        "Live target identity changed during breakpoint pipeline settlement");
            }
            mappingSvc = fresh.tool().getService(
                    DebuggerStaticMappingService.class);
            bpSvc = fresh.tool().getService(
                    DebuggerLogicalBreakpointService.class);
            if (mappingSvc == null || bpSvc == null) {
                throw new IllegalStateException(
                        "Debugger mapping or breakpoint service disappeared after pipeline settlement");
            }
            requireCheckedModuleMapping(
                    fresh.trace(), fresh.snap(), program,
                    traceModulePath, staticAddress, dynamicAddress,
                    session.traceProcessObjectPath());
            requireExclusiveBreakpointMapping(
                    mappingSvc, fresh, program,
                    staticAddress, dynamicAddress);

            List<Bookmark> bookmarks =
                    breakpointBookmarksAt(program, staticAddress);
            List<TraceBreakpointLocation> locations =
                    breakpointLocationsIntersecting(
                            fresh.trace(), fresh.snap(), dynamicRange);
            lastBookmarkCount = bookmarks.size();
            lastLocationCount = locations.size();
            if (lastBookmarkCount > 1 ||
                    lastLocationCount > 1) {
                throw new IllegalStateException(
                        "Concurrent or merged breakpoint artifacts appeared at " +
                                dynamicAddress);
            }

            Bookmark bookmark = bookmarks.isEmpty() ? null :
                    bookmarks.get(0);
            TraceBreakpointLocation location =
                    locations.isEmpty() ? null : locations.get(0);
            if (bookmark != null &&
                    !bookmarkCarriesToken(bookmark, ownerToken)) {
                throw new IllegalStateException(
                        "The breakpoint bookmark at " + dynamicAddress +
                                " does not carry the exact placement token");
            }

            if (location != null) {
                AddressRange observedRange =
                        location.getRange(fresh.snap());
                Set<TraceBreakpointKind> observedKinds =
                        Set.copyOf(location.getKinds(
                                fresh.snap()));
                if (observedRange == null ||
                        !dynamicAddress.equals(
                                observedRange.getMinAddress()) ||
                        !dynamicAddress.equals(
                                observedRange.getMaxAddress()) ||
                        !observedKinds.equals(Set.of(
                                TraceBreakpointKind.SW_EXECUTE))) {
                    throw new IllegalStateException(
                            "The physical breakpoint at " +
                                    dynamicAddress +
                                    " does not have the exact requested range and SW_EXECUTE kind");
                }
                LogicalBreakpoint logical =
                        bpSvc.getBreakpoint(location);
                if (logical != null) {
                    Bookmark logicalBookmark =
                            logical.getProgramBookmark();
                    if (logicalBookmark != null &&
                            !bookmarkCarriesToken(
                                    logicalBookmark, ownerToken)) {
                        throw new IllegalStateException(
                                "The physical breakpoint at " +
                                        dynamicAddress +
                                        " is linked to a foreign bookmark");
                    }
                    ghidra.program.util.ProgramLocation
                            logicalProgramLocation =
                            logical.getProgramLocation();
                    if (logicalProgramLocation != null &&
                            (logicalProgramLocation.getProgram() !=
                                    program ||
                                    !staticAddress.equals(
                                            logicalProgramLocation
                                                    .getAddress()))) {
                        throw new IllegalStateException(
                                "The physical breakpoint at " +
                                        dynamicAddress +
                                        " is linked to a foreign Program location");
                    }
                }
            }

            lastLinkProved = placementFuture != null &&
                    placementFuture.isDone() &&
                    bookmark != null &&
                    location != null &&
                    traceLocationIsBoundToBookmark(
                            bpSvc, fresh.trace(), program,
                            staticAddress, bookmark, location);
            if (lastLinkProved) {
                if (requireReprovedSessionTarget(fresh) !=
                        expectedTarget) {
                    throw new IllegalStateException(
                            "Live target identity changed after breakpoint ownership proof");
                }
                return new BreakpointPlacementObservation(
                        fresh, bookmark, location,
                        fresh.snap());
            }
            waitForNextAutomaticMappingPoll(deadlineNanos);
        }
        throw new TimeoutException(
                "Ghidra did not merge the exact token bookmark and physical breakpoint into one exclusive logical identity before the endpoint deadline" +
                        " (bookmark_count=" + lastBookmarkCount +
                        ", location_count=" + lastLocationCount +
                        ", strong_link_proved=" +
                        lastLinkProved + ")");
    }

    /**
     * The Program/static breakpoint API can enable every mapped trace for a
     * Program.  Refuse that API unless Ghidra currently publishes exactly one
     * mapping for the requested static address, and that mapping is the exact
     * MCP-owned live trace/address/snapshot already proved by the caller.
     */
    private void requireExclusiveBreakpointMapping(
            DebuggerStaticMappingService mappingSvc,
            TraceContext ctx, Program program,
            Address staticAddress, Address dynamicAddress) {
        Set<TraceLocation> mapped = mappingSvc.getOpenMappedLocations(
                new ghidra.program.util.ProgramLocation(
                        program, staticAddress));
        if (mapped.size() != 1) {
            throw new IllegalStateException(
                    "Breakpoint placement requires exactly one open mapped trace for the requested Program address");
        }
        TraceLocation only = mapped.iterator().next();
        if (only.getTrace() != ctx.trace() ||
                only.getThread() != null ||
                !dynamicAddress.equals(only.getAddress()) ||
                only.getLifespan() == null ||
                !only.getLifespan().contains(ctx.snap())) {
            throw new IllegalStateException(
                    "The requested Program breakpoint mapping is not exclusive to the MCP-owned live trace");
        }
    }

    private void blockBreakpointAmbiguity(
            TraceContext ctx, Program program,
            Address staticAddress, Address dynamicAddress,
            String traceModulePath, String ownerToken,
            CompletableFuture<Void> placementFuture,
            String reason) {
        synchronized (nativeSessionLock) {
            if (nativeSession != ctx.session) return;
            nativeBreakpointAmbiguity =
                    new BreakpointAmbiguity(
                            ctx.session, program, staticAddress,
                            dynamicAddress, traceModulePath,
                            ownerToken, placementFuture, reason);
            nativeBreakpointCleanupBlockReason = reason;
        }
    }

    private boolean breakpointAmbiguityResolved(
            TraceContext ctx, BreakpointAmbiguity ambiguity,
            DebuggerLogicalBreakpointService bpSvc) throws Exception {
        if (ambiguity == null ||
                ambiguity.session() != ctx.session) {
            return false;
        }
        if (ambiguity.placementFuture() != null &&
                !ambiguity.placementFuture().isDone()) {
            return false;
        }
        Target target = requirePresentTarget(ctx);
        bpSvc.changesSettled()
                .get(ACTION_TIMEOUT_MS, TimeUnit.MILLISECONDS);

        for (Bookmark bookmark : breakpointBookmarksAt(
                ambiguity.program(),
                ambiguity.staticAddress())) {
            if (bookmarkCarriesToken(
                    bookmark, ambiguity.ownerToken())) {
                return false;
            }
        }

        // A Program/static placement can link one logical breakpoint into
        // more than one open trace. Clearing the ambiguity latch therefore
        // requires a global proof, not just absence at the current trace/snap.
        // Exact-token matches are observed only; no broad/name-based delete is
        // ever authorized by this scan.
        Set<LogicalBreakpoint> allBreakpoints =
                bpSvc.getAllBreakpoints();
        if (allBreakpoints == null) {
            return false;
        }
        for (LogicalBreakpoint logical : allBreakpoints) {
            if (logical == null) {
                return false;
            }
            if (Objects.equals(
                    logical.getName(),
                    ambiguity.ownerToken()) ||
                    bookmarkCarriesToken(
                            logical.getProgramBookmark(),
                            ambiguity.ownerToken())) {
                return false;
            }
            Set<TraceBreakpointLocation> globalLocations;
            try {
                globalLocations = logical.getTraceBreakpoints();
            } catch (RuntimeException inspectionFailure) {
                return false;
            }
            if (globalLocations == null) {
                return false;
            }
            for (TraceBreakpointLocation location :
                    globalLocations) {
                if (location == null) {
                    return false;
                }
                try {
                    Trace locationTrace = location.getTrace();
                    if (locationTrace == null) {
                        return false;
                    }
                    try (LockHold ignored =
                            locationTrace.lockRead()) {
                        if (location.isDeleted()) {
                            continue;
                        }
                        Long maxSnap =
                                locationTrace.getTimeManager()
                                        .getMaxSnap();
                        if (maxSnap == null) {
                            return false;
                        }
                        if (!location.isValid(maxSnap)) {
                            continue;
                        }
                        if (Objects.equals(
                                location.getName(maxSnap),
                                ambiguity.ownerToken()) ||
                                Objects.equals(
                                        location.getComment(maxSnap),
                                        ambiguity.ownerToken())) {
                            return false;
                        }
                    }
                } catch (RuntimeException inspectionFailure) {
                    return false;
                }
            }
        }

        AddressRange dynamicRange =
                new AddressRangeImpl(
                        ambiguity.dynamicAddress(), 1);
        for (TraceBreakpointLocation location :
                breakpointLocationsIntersecting(
                        ctx.trace, ctx.snap, dynamicRange)) {
            LogicalBreakpoint logical =
                    bpSvc.getBreakpoint(location);
            if (logical == null ||
                    logical.getProgramBookmark() == null) {
                return false;
            }
            if (bookmarkCarriesToken(
                    logical.getProgramBookmark(),
                    ambiguity.ownerToken())) {
                return false;
            }
        }
        return requirePresentTarget(ctx) == target;
    }

    /**
     * Reconcile Ghidra's current logical breakpoint identity with the exact
     * artifacts captured at placement time.
     *
     * <p>Ghidra 12.1.2's {@code ProgramBreakpoint.toggleWithComment} replaces
     * a bookmark record when enabled/disabled state is reconciled. A later
     * {@code BreakpointEnabled} record can therefore carry a new database ID
     * even though it is still the same MCP-owned logical breakpoint. The
     * replacement ID is authorized only while the immutable semantic tuple and
     * the original physical ObjectKey/path/range/kinds are all present, and
     * Ghidra's logical service binds that one physical row exclusively to that
     * one current bookmark. Token-only or address-only ownership is never
     * sufficient.</p>
     *
     * <p>A cleanup retry after its physical row was already removed may use
     * only the original bookmark ID. Without the physical anchor, a new
     * bookmark ID cannot be proved as Ghidra's replacement and is preserved.</p>
     */
    private BreakpointCleanupObservation
            waitForExactBreakpointCleanupReconciliation(
                    NativeDebuggerSession session,
                    OwnedBreakpointArtifacts owned,
                    Target expectedTarget,
                    NativeEndpointDeadline deadline) throws Exception {
        long cutoffNanos = deadline.cutoffNanosBeforeCleanup(
                "owned breakpoint reconciliation");
        int lastBookmarkCount = 0;
        int lastLocationCount = 0;
        int lastLogicalCount = 0;
        boolean lastPhysicalIdentityProved = false;
        boolean lastStrongLinkProved = false;

        while (System.nanoTime() < cutoffNanos) {
            TraceContext fresh = contextForSession(session);
            if (fresh == null) {
                throw new IllegalStateException(
                        "Exact breakpoint cleanup lost the MCP-owned native session context");
            }
            Target before = requireReprovedSessionTarget(fresh);
            if (before != expectedTarget) {
                throw new IllegalStateException(
                        "Live target identity changed while reconciling breakpoint cleanup");
            }
            DebuggerStaticMappingService mappingSvc =
                    fresh.tool().getService(
                            DebuggerStaticMappingService.class);
            DebuggerLogicalBreakpointService bpSvc =
                    fresh.tool().getService(
                            DebuggerLogicalBreakpointService.class);
            if (mappingSvc == null || bpSvc == null) {
                throw new IllegalStateException(
                        "Debugger mapping or breakpoint service disappeared while reconciling cleanup");
            }

            owned.program().flushEvents();
            fresh.trace().flushEvents();

            long remainingNanos =
                    cutoffNanos - System.nanoTime();
            if (remainingNanos <= 0) break;
            boolean mappingSettled = false;
            try {
                mappingSvc.changesSettled().get(
                        Math.max(1, Math.min(
                                remainingNanos,
                                TimeUnit.MILLISECONDS.toNanos(250))),
                        TimeUnit.NANOSECONDS);
                mappingSettled = true;
            } catch (TimeoutException ignored) {
                // Repeat the complete observation pass under one deadline.
            }
            if (!mappingSettled) {
                waitForNextAutomaticMappingPoll(cutoffNanos);
                continue;
            }

            remainingNanos = cutoffNanos - System.nanoTime();
            if (remainingNanos <= 0) break;
            boolean breakpointsSettled = false;
            try {
                bpSvc.changesSettled().get(
                        Math.max(1, Math.min(
                                remainingNanos,
                                TimeUnit.MILLISECONDS.toNanos(250))),
                        TimeUnit.NANOSECONDS);
                breakpointsSettled = true;
            } catch (TimeoutException ignored) {
                // Repeat the complete observation pass under one deadline.
            }
            if (!breakpointsSettled) {
                waitForNextAutomaticMappingPoll(cutoffNanos);
                continue;
            }

            fresh = contextForSession(session);
            if (fresh == null) {
                throw new IllegalStateException(
                        "Exact breakpoint cleanup lost its context after pipeline settlement");
            }
            Target after = requireReprovedSessionTarget(fresh);
            if (after != expectedTarget || after != before) {
                throw new IllegalStateException(
                        "Live target identity changed during breakpoint cleanup settlement");
            }
            mappingSvc = fresh.tool().getService(
                    DebuggerStaticMappingService.class);
            bpSvc = fresh.tool().getService(
                    DebuggerLogicalBreakpointService.class);
            if (mappingSvc == null || bpSvc == null) {
                throw new IllegalStateException(
                        "Debugger mapping or breakpoint service disappeared after cleanup settlement");
            }
            requireCheckedModuleMapping(
                    fresh.trace(), fresh.snap(), owned.program(),
                    owned.traceModulePath(), owned.staticAddress(),
                    owned.dynamicAddress(),
                    session.traceProcessObjectPath());
            requireExclusiveBreakpointMapping(
                    mappingSvc, fresh, owned.program(),
                    owned.staticAddress(), owned.dynamicAddress());

            List<Bookmark> bookmarks =
                    breakpointBookmarksAt(
                            owned.program(), owned.staticAddress());
            List<TraceBreakpointLocation> locations =
                    breakpointLocationsIntersecting(
                            fresh.trace(), fresh.snap(),
                            new AddressRangeImpl(
                                    owned.dynamicAddress(), 1));
            Set<LogicalBreakpoint> logicals =
                    logicalBreakpointsAt(
                            bpSvc, owned.program(),
                            owned.staticAddress());
            lastBookmarkCount = bookmarks.size();
            lastLocationCount = locations.size();
            lastLogicalCount = logicals.size();
            lastPhysicalIdentityProved = false;
            lastStrongLinkProved = false;

            if (lastBookmarkCount > 1 ||
                    lastLocationCount > 1 ||
                    lastLogicalCount > 1 ||
                    owned.traceLocations().size() > 1) {
                throw new IllegalStateException(
                        "Concurrent or merged breakpoint artifacts make exact cleanup ambiguous");
            }

            Bookmark currentBookmark = bookmarks.isEmpty() ? null :
                    bookmarks.get(0);
            TraceBreakpointLocation currentLocation =
                    locations.isEmpty() ? null : locations.get(0);
            BreakpointCleanupState cleanupState =
                    owned.cleanupState();
            OwnedBookmark ledgerBookmark =
                    cleanupState.lastProvedBookmark() == null ?
                            owned.bookmark() :
                            cleanupState.lastProvedBookmark();

            if (ledgerBookmark == null) {
                if (currentBookmark != null) {
                    throw new IllegalStateException(
                            "A foreign breakpoint bookmark now shares the owned address; cleanup is ambiguous");
                }
                if (!logicals.isEmpty()) {
                    throw new IllegalStateException(
                            "A foreign logical breakpoint now shares the owned address; cleanup is ambiguous");
                }
                if (currentLocation != null) {
                    if (owned.traceLocations().size() != 1 ||
                            !traceLocationMatches(
                                    currentLocation,
                                    owned.traceLocations().get(0),
                                    fresh.snap())) {
                        throw new IllegalStateException(
                                "A foreign physical breakpoint now overlaps the owned address; cleanup is ambiguous");
                    }
                    lastPhysicalIdentityProved = true;
                }
                return new BreakpointCleanupObservation(
                        fresh, null,
                        currentLocation == null ? List.of() :
                                List.of(currentLocation),
                        false);
            }

            if (currentBookmark == null) {
                if (currentLocation == null) {
                    if (!logicals.isEmpty()) {
                        throw new IllegalStateException(
                                "A logical breakpoint remains without its exact owned bookmark; cleanup is ambiguous");
                    }
                    return new BreakpointCleanupObservation(
                            fresh, null, List.of(), false);
                }
                waitForNextAutomaticMappingPoll(cutoffNanos);
                continue;
            }
            if (!Objects.equals(
                    currentBookmark.getCategory(),
                    ledgerBookmark.category()) ||
                    !Objects.equals(
                            currentBookmark.getComment(),
                            ledgerBookmark.comment())) {
                throw new IllegalStateException(
                        "The breakpoint bookmark's exact category or owner token changed; cleanup is ambiguous");
            }
            if (!isBreakpointBookmark(currentBookmark)) {
                throw new IllegalStateException(
                        "The current bookmark is not one of Ghidra's enabled/disabled breakpoint types");
            }

            boolean bookmarkReplaced =
                    owned.bookmark() == null ||
                    currentBookmark.getId() !=
                            owned.bookmark().id();
            if (currentLocation == null) {
                boolean exactLastProvedIdentity =
                        bookmarkMatches(
                                currentBookmark,
                                ledgerBookmark);
                BreakpointCleanupPhase phase =
                        cleanupState.phase();
                boolean journaledGhidraSuccessor =
                        phase.ordinal() >=
                                BreakpointCleanupPhase
                                        .PHYSICAL_DELETE_DISPATCHING
                                        .ordinal() &&
                        phase.ordinal() <=
                                BreakpointCleanupPhase
                                        .PHYSICAL_DELETE_OBSERVED
                                        .ordinal();
                if (!exactLastProvedIdentity &&
                        !journaledGhidraSuccessor) {
                    throw new IllegalStateException(
                            "The breakpoint bookmark changed after its last physically anchored proof; cleanup is ambiguous");
                }
                if (!bookmarkOnlyLogicalBreakpointIsExact(
                        bpSvc, owned.program(),
                        owned.staticAddress(),
                        currentBookmark)) {
                    waitForNextAutomaticMappingPoll(cutoffNanos);
                    continue;
                }
                return new BreakpointCleanupObservation(
                        fresh, describeOwnedBookmark(currentBookmark),
                        List.of(), bookmarkReplaced ||
                                !exactLastProvedIdentity);
            }
            if (owned.traceLocations().size() != 1 ||
                    !traceLocationMatches(
                            currentLocation,
                            owned.traceLocations().get(0),
                            fresh.snap())) {
                throw new IllegalStateException(
                        "Owned physical breakpoint changed ObjectKey, path, range, or kind; cleanup is ambiguous");
            }
            lastPhysicalIdentityProved = true;
            LogicalBreakpoint currentLogical =
                    bpSvc.getBreakpoint(currentLocation);
            if (logicals.size() != 1 ||
                    currentLogical == null ||
                    !logicals.contains(currentLogical)) {
                waitForNextAutomaticMappingPoll(cutoffNanos);
                continue;
            }
            lastStrongLinkProved =
                    traceLocationIsBoundToBookmark(
                            bpSvc, fresh.trace(), owned.program(),
                            owned.staticAddress(), currentBookmark,
                            currentLocation);
            if (!lastStrongLinkProved) {
                waitForNextAutomaticMappingPoll(cutoffNanos);
                continue;
            }
            if (requireReprovedSessionTarget(fresh) !=
                    expectedTarget) {
                throw new IllegalStateException(
                        "Live target identity changed after exact cleanup ownership proof");
            }
            return new BreakpointCleanupObservation(
                    fresh, describeOwnedBookmark(currentBookmark),
                    List.of(currentLocation), bookmarkReplaced);
        }

        throw new TimeoutException(
                "Ghidra did not settle the exact owned bookmark and physical breakpoint before the cleanup deadline" +
                        " (bookmark_count=" + lastBookmarkCount +
                        ", location_count=" + lastLocationCount +
                        ", logical_count=" + lastLogicalCount +
                        ", physical_identity_proved=" +
                        lastPhysicalIdentityProved +
                        ", strong_link_proved=" +
                        lastStrongLinkProved + ")");
    }

    /**
     * Require repeated, fully settled absence before the in-memory ownership
     * ledger can be cleared. One changesSettled future drains only work which
     * is already queued; a late TraceRMI event can otherwise recreate a
     * logical bookmark just after a single observation.
     */
    private void waitForStableBreakpointCleanupAbsence(
            NativeDebuggerSession session,
            OwnedBreakpointArtifacts owned,
            Target expectedTarget,
            NativeEndpointDeadline deadline) throws Exception {
        long cutoffNanos = deadline.cutoffNanosBeforeCleanup(
                "stable breakpoint cleanup verification");
        int stablePasses = 0;
        int lastBookmarkCount = 0;
        int lastLocationCount = 0;
        int lastLogicalCount = 0;

        while (System.nanoTime() < cutoffNanos) {
            TraceContext fresh = contextForSession(session);
            if (fresh == null) {
                throw new IllegalStateException(
                        "Stable breakpoint cleanup verification lost the MCP-owned session context");
            }
            Target before = requireReprovedSessionTarget(fresh);
            if (before != expectedTarget) {
                throw new IllegalStateException(
                        "Live target identity changed during stable breakpoint cleanup verification");
            }
            DebuggerStaticMappingService mappingSvc =
                    fresh.tool().getService(
                            DebuggerStaticMappingService.class);
            DebuggerLogicalBreakpointService bpSvc =
                    fresh.tool().getService(
                            DebuggerLogicalBreakpointService.class);
            if (mappingSvc == null || bpSvc == null) {
                throw new IllegalStateException(
                        "Debugger mapping or breakpoint service disappeared during final cleanup verification");
            }

            owned.program().flushEvents();
            fresh.trace().flushEvents();
            long remainingNanos =
                    cutoffNanos - System.nanoTime();
            if (remainingNanos <= 0) break;
            try {
                mappingSvc.changesSettled().get(
                        Math.max(1, Math.min(
                                remainingNanos,
                                TimeUnit.MILLISECONDS.toNanos(250))),
                        TimeUnit.NANOSECONDS);
            } catch (TimeoutException ignored) {
                stablePasses = 0;
                waitForNextAutomaticMappingPoll(cutoffNanos);
                continue;
            }
            remainingNanos = cutoffNanos - System.nanoTime();
            if (remainingNanos <= 0) break;
            try {
                bpSvc.changesSettled().get(
                        Math.max(1, Math.min(
                                remainingNanos,
                                TimeUnit.MILLISECONDS.toNanos(250))),
                        TimeUnit.NANOSECONDS);
            } catch (TimeoutException ignored) {
                stablePasses = 0;
                waitForNextAutomaticMappingPoll(cutoffNanos);
                continue;
            }

            fresh = contextForSession(session);
            if (fresh == null) {
                throw new IllegalStateException(
                        "Stable breakpoint cleanup verification lost context after settlement");
            }
            Target after = requireReprovedSessionTarget(fresh);
            if (after != expectedTarget || after != before) {
                throw new IllegalStateException(
                        "Live target identity changed while final breakpoint absence was settling");
            }
            mappingSvc = fresh.tool().getService(
                    DebuggerStaticMappingService.class);
            bpSvc = fresh.tool().getService(
                    DebuggerLogicalBreakpointService.class);
            if (mappingSvc == null || bpSvc == null) {
                throw new IllegalStateException(
                        "Debugger mapping or breakpoint service disappeared after final settlement");
            }
            requireCheckedModuleMapping(
                    fresh.trace(), fresh.snap(), owned.program(),
                    owned.traceModulePath(), owned.staticAddress(),
                    owned.dynamicAddress(),
                    session.traceProcessObjectPath());
            requireExclusiveBreakpointMapping(
                    mappingSvc, fresh, owned.program(),
                    owned.staticAddress(), owned.dynamicAddress());

            lastBookmarkCount =
                    breakpointBookmarksAt(
                            owned.program(),
                            owned.staticAddress()).size();
            lastLocationCount =
                    breakpointLocationsIntersecting(
                            fresh.trace(), fresh.snap(),
                            new AddressRangeImpl(
                                    owned.dynamicAddress(), 1))
                            .size();
            lastLogicalCount =
                    logicalBreakpointsAt(
                            bpSvc, owned.program(),
                            owned.staticAddress()).size();
            boolean ledgerRowsInvalid = true;
            try (LockHold ignored =
                         fresh.trace().lockRead()) {
                for (OwnedTraceBreakpointLocation ledger :
                        owned.traceLocations()) {
                    TraceBreakpointLocation location =
                            ledger.location();
                    if (!location.isDeleted() &&
                            location.isValid(
                                    fresh.snap())) {
                        ledgerRowsInvalid = false;
                        break;
                    }
                }
            }
            if (lastBookmarkCount == 0 &&
                    lastLocationCount == 0 &&
                    lastLogicalCount == 0 &&
                    ledgerRowsInvalid) {
                stablePasses++;
                if (stablePasses >= 3) {
                    if (requireReprovedSessionTarget(fresh) !=
                            expectedTarget) {
                        throw new IllegalStateException(
                                "Live target identity changed after stable breakpoint absence proof");
                    }
                    return;
                }
            } else {
                stablePasses = 0;
            }
            waitForNextAutomaticMappingPoll(cutoffNanos);
        }
        throw new TimeoutException(
                "Exact breakpoint artifacts did not remain absent across three settled verification passes" +
                        " (bookmark_count=" + lastBookmarkCount +
                        ", location_count=" + lastLocationCount +
                        ", logical_count=" + lastLogicalCount +
                        ", stable_passes=" + stablePasses + ")");
    }

    private void removeBookmarkByExactIdentity(
            Program program, Address staticAddress,
            OwnedBookmark owned) {
        int transaction = program.startTransaction(
                "Remove exact GhidraMCP breakpoint bookmark");
        boolean commit = false;
        try {
            List<Bookmark> exactAddressBookmarks =
                    breakpointBookmarksAt(
                            program, staticAddress);
            Bookmark current = program.getBookmarkManager()
                    .getBookmark(owned.id());
            if (current == null) {
                if (!exactAddressBookmarks.isEmpty()) {
                    throw new IllegalStateException(
                            "A different breakpoint bookmark appeared inside the cleanup transaction");
                }
                commit = true;
                return;
            }
            if (exactAddressBookmarks.size() != 1 ||
                    exactAddressBookmarks.get(0).getId() !=
                            owned.id() ||
                    !current.getAddress().equals(staticAddress) ||
                    !bookmarkMatches(current, owned)) {
                throw new IllegalStateException(
                        "Owned breakpoint bookmark changed identity inside the cleanup transaction");
            }
            program.getBookmarkManager().removeBookmark(current);
            commit = true;
        } finally {
            program.endTransaction(transaction, commit);
        }
    }

    private BreakpointCleanupReceipt removeOwnedBreakpointArtifacts(
            NativeDebuggerSession session,
            OwnedBreakpointArtifacts owned,
            DebuggerLogicalBreakpointService bpSvc,
            NativeEndpointDeadline deadline) throws Exception {
        TraceContext ctx = contextForSession(session);
        if (ctx == null) {
            throw new IllegalStateException(
                    "Exact breakpoint cleanup requires the MCP-owned native session context");
        }
        Target target = requireReprovedSessionTarget(ctx);
        BreakpointCleanupObservation observation =
                waitForExactBreakpointCleanupReconciliation(
                        session, owned, target, deadline);
        ctx = observation.context();
        Trace trace = ctx.trace();
        bpSvc = ctx.tool().getService(
                DebuggerLogicalBreakpointService.class);
        if (bpSvc == null) {
            throw new IllegalStateException(
                    "Breakpoint service disappeared after exact cleanup reconciliation");
        }
        List<TraceBreakpointLocation> remainingOwned =
                observation.remainingLocations();
        BreakpointCleanupState cleanupState =
                owned.cleanupState();
        cleanupState.recordReconciliation(
                observation.currentBookmark(),
                observation.bookmarkReplacedByGhidra());

        Exception physicalDeleteFailure = null;
        if (!remainingOwned.isEmpty()) {
            if (requireReprovedSessionTarget(ctx) != target) {
                throw new IllegalStateException(
                        "Live target changed immediately before physical breakpoint deletion");
            }
            BreakpointCleanupPhase phase =
                    cleanupState.phase();
            CompletableFuture<Void> physicalDeleteFuture =
                    cleanupState.physicalDeleteFuture();
            if (phase == BreakpointCleanupPhase.READY) {
                cleanupState.beginPhysicalDelete();
                try {
                    physicalDeleteFuture =
                            bpSvc.deleteLocs(
                                    remainingOwned);
                    cleanupState.recordPhysicalDeleteFuture(
                            physicalDeleteFuture);
                } catch (Exception dispatchFailure) {
                    physicalDeleteFailure =
                            dispatchFailure;
                }
            }
            if (physicalDeleteFuture != null) {
                try {
                    physicalDeleteFuture.get(
                            deadline.remainingNanosBeforeCleanup(
                                    "owned breakpoint deletion observation"),
                            TimeUnit.NANOSECONDS);
                } catch (Exception observationFailure) {
                    physicalDeleteFailure =
                            observationFailure;
                }
            }
            bpSvc.changesSettled()
                    .get(deadline.remainingNanosBeforeCleanup("owned breakpoint deletion settlement"),
                        TimeUnit.NANOSECONDS);
        }
        TraceContext afterPhysical = contextForSession(session);
        if (afterPhysical == null ||
                requireReprovedSessionTarget(afterPhysical) != target) {
            throw new IllegalStateException(
                    "Target coordinates changed before breakpoint deletion could be verified");
        }
        ctx = afterPhysical;
        trace = ctx.trace();
        long observedSnap = target.getSnap();
        List<TraceBreakpointLocation> liveAfterDelete =
                breakpointLocationsIntersecting(
                        trace, observedSnap,
                        new AddressRangeImpl(
                                owned.dynamicAddress(), 1));
        try (LockHold ignored = trace.lockRead()) {
            for (OwnedTraceBreakpointLocation ledger :
                    owned.traceLocations()) {
                TraceBreakpointLocation location =
                        ledger.location();
                if (location.isValid(observedSnap)) {
                    throw new IllegalStateException(
                            "The recorded physical-breakpoint deletion has not produced conclusive absence; refusing to replay it" +
                                    (physicalDeleteFailure == null ?
                                            "" :
                                            ": " + physicalDeleteFailure.getMessage()));
                }
            }
        }
        if (!liveAfterDelete.isEmpty()) {
            throw new IllegalStateException(
                    "A physical breakpoint remains or reappeared after the recorded deletion; refusing any replay");
        }
        BreakpointCleanupPhase postPhysicalPhase =
                cleanupState.phase();
        if (postPhysicalPhase ==
                BreakpointCleanupPhase.READY) {
            cleanupState
                    .markPhysicalAbsenceObservedWithoutDispatch();
        } else if (postPhysicalPhase ==
                BreakpointCleanupPhase
                        .PHYSICAL_DELETE_DISPATCHING ||
                postPhysicalPhase ==
                        BreakpointCleanupPhase
                                .PHYSICAL_DELETE_DISPATCHED) {
            cleanupState.markPhysicalDeleteObserved();
        }

        OwnedBookmark currentBookmark =
                observation.currentBookmark();
        if (currentBookmark == null &&
                cleanupState.lastProvedBookmark() !=
                        null) {
            currentBookmark =
                    cleanupState.lastProvedBookmark();
        }
        if (currentBookmark != null) {
            owned.program().flushEvents();
            trace.flushEvents();
            bpSvc.changesSettled()
                    .get(deadline.remainingNanosBeforeCleanup("owned bookmark cleanup"),
                            TimeUnit.NANOSECONDS);
            if (requireReprovedSessionTarget(ctx) != target) {
                throw new IllegalStateException(
                        "Target coordinates changed before exact bookmark cleanup");
            }
            if (!breakpointLocationsIntersecting(
                    trace, target.getSnap(),
                    new AddressRangeImpl(
                            owned.dynamicAddress(), 1))
                    .isEmpty()) {
                throw new IllegalStateException(
                        "A physical breakpoint appeared before bookmark cleanup; preserving the bookmark");
            }
            List<Bookmark> finalBookmarks =
                    breakpointBookmarksAt(
                            owned.program(),
                            owned.staticAddress());
            if (finalBookmarks.size() > 1) {
                throw new IllegalStateException(
                        "Multiple breakpoint bookmarks appeared before exact bookmark cleanup");
            }
            Bookmark finalBookmark = finalBookmarks.isEmpty() ?
                    null : finalBookmarks.get(0);
            if (finalBookmark != null &&
                    !bookmarkMatches(finalBookmark, currentBookmark)) {
                throw new IllegalStateException(
                        "The proven current bookmark identity changed before exact cleanup");
            }
            Set<LogicalBreakpoint> finalLogicals =
                    logicalBreakpointsAt(
                            bpSvc, owned.program(),
                            owned.staticAddress());
            if (finalBookmark == null) {
                if (!finalLogicals.isEmpty()) {
                    throw new IllegalStateException(
                            "A logical breakpoint remained after its exact bookmark disappeared");
                }
                cleanupState.markBookmarkDeleteObserved();
            } else if (!bookmarkOnlyLogicalBreakpointIsExact(
                    bpSvc, owned.program(),
                    owned.staticAddress(),
                    finalBookmark)) {
                throw new IllegalStateException(
                        "The exact bookmark is no longer the sole bookmark-only logical breakpoint");
            }
            if (requireReprovedSessionTarget(ctx) != target) {
                throw new IllegalStateException(
                        "Live target changed immediately before exact bookmark deletion");
            }
            if (finalBookmark != null) {
                BreakpointCleanupPhase phase =
                        cleanupState.phase();
                if (phase ==
                        BreakpointCleanupPhase
                                .PHYSICAL_DELETE_OBSERVED) {
                    cleanupState.beginBookmarkDelete(
                            currentBookmark);
                    removeBookmarkByExactIdentity(
                            owned.program(),
                            owned.staticAddress(),
                            currentBookmark);
                    cleanupState
                            .markBookmarkDeleteObserved();
                } else if (phase ==
                        BreakpointCleanupPhase
                                .BOOKMARK_DELETE_DISPATCHING) {
                    throw new IllegalStateException(
                            "The recorded bookmark deletion outcome is unresolved; refusing to replay it");
                }
            }
        } else {
            cleanupState.markBookmarkDeleteObserved();
        }
        waitForStableBreakpointCleanupAbsence(
                session, owned, target, deadline);
        cleanupState.markComplete();
        Long originalBookmarkId = owned.bookmark() == null ?
                null : owned.bookmark().id();
        OwnedBookmark lastProvedBookmark =
                cleanupState.lastProvedBookmark();
        Long removedBookmarkId = lastProvedBookmark == null ?
                null : lastProvedBookmark.id();
        return new BreakpointCleanupReceipt(
                cleanupState.bookmarkReplacedByGhidra(),
                originalBookmarkId, removedBookmarkId,
                owned.traceLocations().stream()
                        .map(OwnedTraceBreakpointLocation::path)
                        .toList());
    }

    /** Per-action budget for breakpoint endpoints that are not detach cleanup. */
    private BreakpointCleanupReceipt removeOwnedBreakpointArtifacts(
            NativeDebuggerSession session,
            OwnedBreakpointArtifacts owned,
            DebuggerLogicalBreakpointService bpSvc) throws Exception {
        return removeOwnedBreakpointArtifacts(session, owned, bpSvc,
                NativeEndpointDeadline.action());
    }

    private void removeOwnedBreakpoints(
            NativeDebuggerSession session,
            NativeEndpointDeadline deadline) throws Exception {
        String leaseProblem = validateSessionProgramLease(session);
        if (leaseProblem != null) {
            throw new IllegalStateException(leaseProblem);
        }
        if (session.ownedBreakpoints().isEmpty()) return;
        DebuggerLogicalBreakpointService bpSvc =
                session.tool().getService(
                        DebuggerLogicalBreakpointService.class);
        if (bpSvc == null) {
            throw new IllegalStateException(
                    "Breakpoint service is unavailable for exact artifact cleanup");
        }
        for (Map.Entry<String, OwnedBreakpointArtifacts> entry :
                List.copyOf(session.ownedBreakpoints().entrySet())) {
            removeOwnedBreakpointArtifacts(session, entry.getValue(), bpSvc,
                    deadline);
            session.ownedBreakpoints().remove(entry.getKey());
        }
    }

    @McpTool(path = "/debugger/capabilities",
            description = "Describe the bounded native Ghidra TraceRMI dbgeng debugger lane")
    public Response getCapabilities(
            @Param(value = "program", defaultValue = "",
                    description = "Optional program used only to check the installed local dbgeng attach offer")
            String programName) {
        PluginTool tool = getDebuggerTool();
        TraceRmiLauncherService launcherSvc = tool == null ? null :
                tool.getService(TraceRmiLauncherService.class);

        boolean attachOfferAvailable = false;
        if (launcherSvc != null) {
            try {
                Program program =
                        programName == null || programName.isBlank()
                                ? programProvider.getCurrentProgram()
                                : getExactOpenProgram(programName.trim());
                attachOfferAvailable = selectDbgengAttachOffer(launcherSvc.getOffers(program)) != null;
            } catch (Exception e) {
                // Capability discovery is advisory; avoid probing or changing state.
                attachOfferAvailable = false;
            }
        }
        boolean runtimeOwnerConfigured;
        try {
            resolveDebuggerRuntime();
            runtimeOwnerConfigured = true;
        } catch (IllegalStateException e) {
            runtimeOwnerConfigured = false;
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("backend", NATIVE_DEBUGGER_BACKEND);
        result.put("transport", "ghidra-tracermi");
        result.put("scope", "bounded local Windows dbgeng attach profile");
        result.put("debugger_tool_active", tool != null);
        result.put("launcher_service_available", launcherSvc != null);
        result.put("local_dbgeng_attach_offer_available", attachOfferAvailable);
        result.put("owner_configured_runtime_paths_valid",
                runtimeOwnerConfigured);
        result.put("implemented_features", List.of(
                "bounded_process_discovery",
                "pid_and_identity_validated_attach",
                "trace_model_pid_proof",
                "exact_static_program_path_and_sha256_binding",
                "exact_live_module_and_mapping_binding",
                "target_preserving_detach",
                "breakpoints",
                "execution_control",
                "register_memory_stack_module_thread_reads",
                "static_dynamic_address_translation"));
        result.put("attach_profile_excluded", List.of(
                "raw_memory_writes",
                "function_calls",
                "ttd",
                "remote_or_kernel_debugging",
                "exception_bypass_controls"));
        result.put("generic_launch_exposed", false);
        return Response.ok(result);
    }

    @McpTool(path = "/debugger/processes",
            description = "List at most 100 local processes with PID, executable identity, and start identity. " +
                    "Never returns command-line arguments.")
    public Response listProcesses(
            @Param(value = "name", defaultValue = "",
                    description = "Optional case-insensitive executable-name filter; this does not attach by name")
            String nameFilter) {
        String normalizedFilter = nameFilter == null ? "" : nameFilter.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> processes = ProcessHandle.allProcesses()
                .map(this::describeProcess)
                .filter(process -> normalizedFilter.isBlank() ||
                        (process.executableName() != null && process.executableName()
                                .toLowerCase(Locale.ROOT).contains(normalizedFilter)))
                .sorted(Comparator.comparingLong(ProcessIdentity::pid))
                .limit(MAX_PROCESS_RESULTS)
                .map(process -> {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("pid", process.pid());
                    item.put("executable_name", process.executableName());
                    item.put("executable_path", process.executablePath());
                    item.put("start_identity", process.startIdentity());
                    return item;
                })
                .toList();

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("processes", processes);
        result.put("limit", MAX_PROCESS_RESULTS);
        result.put("name_filter", normalizedFilter);
        return Response.ok(result);
    }

    @McpTool(path = "/debugger/attach", method = "POST",
            description = "Attach Ghidra's exact local dbgeng TraceRMI launcher to one numeric PID after required path/start identity checks")
    public Response attach(
            @Param(value = "pid", source = ParamSource.BODY,
                    description = "Numeric PID of exactly one local process; process-name attach is refused") long pid,
            @Param(value = "expected_executable_path", source = ParamSource.BODY,
                    description = "Required executable path copied from debugger_processes for PID reuse protection")
            String expectedExecutablePath,
            @Param(value = "expected_start_identity", source = ParamSource.BODY,
                    description = "Required ISO-8601 start identity copied from debugger_processes for PID reuse protection")
            String expectedStartIdentity,
            @Param(value = "program", source = ParamSource.BODY,
                    description = "Required exact project path from list_open_programs for the open static target") String programName,
            @Param(value = "timeout_seconds", source = ParamSource.BODY, defaultValue = "60",
                    description = "Attach work budget in seconds (maximum 120) across tool startup, settlement, launch, target, PID, and mapping; the endpoint reserves up to 30 additional seconds for target-preserving cleanup") int timeoutSeconds,
            @Param(value = "attach_flags", source = ParamSource.BODY, defaultValue = "0",
                    description = "Unsigned 32-bit native dbgeng attach flags passed to Ghidra's bundled launcher") long attachFlags) {
        NativeEndpointDeadline deadline =
                NativeEndpointDeadline.attach(timeoutSeconds);
        if (pid <= 0 || pid > MAX_WINDOWS_PID) {
            return Response.err("Attach requires one positive Windows DWORD PID; attaching by process name is refused.");
        }
        if (attachFlags < 0 || attachFlags > 0xffff_ffffL) {
            return Response.err("attach_flags must be an unsigned 32-bit value");
        }
        if (programName == null || programName.isBlank()) {
            return Response.err("program is required and must be the exact project path of the matching open static program");
        }
        DebuggerRuntime debuggerRuntime;
        try {
            debuggerRuntime = resolveDebuggerRuntime();
        } catch (IllegalStateException e) {
            return Response.err("Native debugger runtime is not owner-configured: " +
                    e.getMessage());
        }
        String pythonProblem = validateDebuggerPython(debuggerRuntime);
        if (pythonProblem != null) return Response.err(pythonProblem);

        if (!tryBeginNativeAttachLifecycle()) {
            return Response.err("A native TraceRMI session, attach, detach, breakpoint mutation, or retained cleanup is already active.");
        }

        LaunchResult launchResult = null;
        PluginTool launchTool = null;
        ProcessIdentity launchIdentity = null;
        ProgramConsumerLease sessionProgramLease = null;
        boolean adopted = false;
        boolean lateCleanupPending = false;
        try {
            if (hasLiveTarget()) {
                return Response.err("A live Ghidra target is already active. Detach it before attaching another PID.");
            }

            Optional<ProcessHandle> process = ProcessHandle.of(pid);
            if (process.isEmpty() || !process.get().isAlive()) {
                return Response.err("No live local process exists for PID " + pid);
            }
            launchIdentity = describeProcess(process.get());
            String identityProblem = validateExpectedProcessIdentity(launchIdentity,
                    expectedExecutablePath, expectedStartIdentity);
            if (identityProblem != null) {
                return Response.err(identityProblem);
            }

            try {
                launchTool = getOrStartDebuggerTool(deadline);
            } catch (TimeoutException e) {
                return Response.err("Timed out while auto-starting Ghidra's Debugger tool. " +
                        "Open it manually from the main Project window's Tool Chest > Debugger, " +
                        "then retry debugger_attach.");
            }
            if (launchTool == null) return noDebugger();
            final PluginTool ownerTool = launchTool;

            TraceRmiLauncherService launcherSvc =
                    ownerTool.getService(TraceRmiLauncherService.class);
            if (launcherSvc == null) {
                return Response.err("Trace RMI launcher service not available. Enable Ghidra's Debugger and dbgeng launcher plugins.");
            }

            Program program = getExactOpenProgram(programName.trim());
            if (program == null) {
                return Response.err("Exact, unambiguous open Ghidra project path not found: " +
                        programName);
            }
            String staticProgramProblem =
                    validateStaticProgramIdentity(program, expectedExecutablePath);
            if (staticProgramProblem != null) {
                return Response.err(staticProgramProblem);
            }
            openExactProgramInDebuggerToolWithinDeadline(ownerTool, program,
                    deadline);
            DebuggerStaticMappingService mappingSvc =
                    ownerTool.getService(DebuggerStaticMappingService.class);
            if (mappingSvc == null) {
                return Response.err(
                        "Dedicated Debugger tool has no static-mapping service");
            }
            // Flush already-queued ProgramManager/mapping events before the
            // launcher is selected. This is not a manual mapping operation.
            mappingSvc.changesSettled().get(
                    deadline.remainingNanosBeforeCleanup("initial mapping settlement"),
                    TimeUnit.NANOSECONDS);
            TraceRmiLaunchOffer offer = selectDbgengAttachOffer(launcherSvc.getOffers(program));
            if (offer == null) {
                return Response.err("Ghidra's exact " + NATIVE_ATTACH_OFFER +
                        " launcher with the expected parameter contract is not available.");
            }

            ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();
            String normalizedPython =
                    debuggerRuntime.pythonExecutable().toString();
            String normalizedWinDbg =
                    debuggerRuntime.windbgDirectory().toString();
            if (hasLiveTarget()) {
                return Response.err("A live Ghidra target appeared while attach was being prepared; refusing to launch another.");
            }
            String preLaunchIdentityProblem = validateLiveProcessIdentity(
                    pid, expectedExecutablePath, expectedStartIdentity);
            if (preLaunchIdentityProblem != null) {
                return Response.err("Target identity changed before native launch: " +
                        preLaunchIdentityProblem);
            }
            CompletableFuture<LaunchResult> future = CompletableFuture.supplyAsync(() -> {
                String launchIdentityProblem = validateLiveProcessIdentity(
                        pid, expectedExecutablePath, expectedStartIdentity);
                if (launchIdentityProblem != null) {
                    throw new IllegalStateException(
                            "Target identity changed at native launch: " +
                                    launchIdentityProblem);
                }
                return offer.launchProgram(monitor, new LaunchConfigurator() {
                        @Override
                        public Map<String, ValStr<?>> configureLauncher(
                                TraceRmiLaunchOffer launchOffer,
                                Map<String, ValStr<?>> launchArgs,
                                RelPrompt relPrompt) {
                            Map<String, ValStr<?>> configured = new LinkedHashMap<>(launchArgs);
                            // Names match Ghidra 12.1.2's local-dbgeng-attach.bat exactly.
                            setLaunchArgument(configured, launchOffer.getParameters(),
                                    "env:OPT_TARGET_PID", String.valueOf(pid));
                            setLaunchArgument(configured, launchOffer.getParameters(),
                                    "env:OPT_ATTACH_FLAGS", String.valueOf(attachFlags));
                            setLaunchArgument(configured, launchOffer.getParameters(),
                                    "env:OPT_PYTHON_EXE", normalizedPython);
                            if (!normalizedWinDbg.isBlank()) {
                                setLaunchArgument(configured, launchOffer.getParameters(),
                                        "env:WINDBG_DIR", normalizedWinDbg);
                            }
                            return configured;
                        }
                    });
            });

            try {
                launchResult = future.get(deadline.remainingNanosBeforeCleanup("native launcher result"),
                        TimeUnit.NANOSECONDS);
            } catch (TimeoutException e) {
                lateCleanupPending = true;
                retainPendingNativeLaunch(
                        ownerTool, future, pid,
                        normalizedExecutablePath(expectedExecutablePath),
                        expectedStartIdentity,
                        "timed-out native attach");
                return Response.err("Native dbgeng attach endpoint deadline elapsed; " +
                        "the launcher was not cancelled because Ghidra cancellation can close " +
                        "a partial backend before exact DETACH. The launch remains process-owned " +
                        "and any late result becomes retained cleanup.");
            } catch (InterruptedException e) {
                lateCleanupPending = true;
                retainPendingNativeLaunch(
                        ownerTool, future, pid,
                        normalizedExecutablePath(expectedExecutablePath),
                        expectedStartIdentity,
                        "interrupted native attach");
                Thread.currentThread().interrupt();
                return Response.err("Native dbgeng attach was interrupted; the launcher was " +
                        "not cancelled and remains process-owned until any late result can be " +
                        "retained for explicit target-preserving cleanup.");
            }

            if (launchResult.exception() != null) {
                return Response.err("Native dbgeng attach failed: " + launchResult.exception().getMessage());
            }
            if (launchResult.trace() == null || launchResult.connection() == null ||
                    launchResult.connection().isClosed()) {
                return Response.err("Native dbgeng attach did not establish both a trace and a live TraceRMI connection.");
            }
            Target target = waitForTargetConnection(
                    ownerTool, launchResult.trace(), deadline);
            if (target == null) {
                return Response.err("Native dbgeng attach created a trace but Ghidra did not publish a live target connection.");
            }
            TracePidProof tracePidProof = waitForDbgengTracePid(
                    target, launchResult.trace(), pid, deadline);

            Optional<ProcessHandle> attachedProcess = ProcessHandle.of(pid);
            if (attachedProcess.isEmpty() || !attachedProcess.get().isAlive()) {
                return Response.err("Target exited before native attach identity could be revalidated");
            }
            ProcessIdentity revalidated = describeProcess(attachedProcess.get());
            identityProblem = validateExpectedProcessIdentity(revalidated,
                    expectedExecutablePath, expectedStartIdentity);
            if (identityProblem != null) {
                return Response.err("Post-attach identity validation failed: " +
                        identityProblem);
            }

            MappedAttachLocation mappedAttach = waitForExactStaticMapping(
                    ownerTool, launchResult.trace(), program, pid,
                    deadline);
            TracePidProof mappedTracePidProof =
                    mappedAttach.tracePidProof();
            long snapshot = mappedTracePidProof.snapshot();
            ghidra.trace.model.TraceLocation mappedImageBase =
                    mappedAttach.mappedLocation();
            DebuggerTargetService postMappingTargetService =
                    ownerTool.getService(DebuggerTargetService.class);
            Target mappedTarget = postMappingTargetService == null ? null :
                    postMappingTargetService.getTarget(launchResult.trace());
            if (mappedTarget == null || !mappedTarget.isValid() ||
                    mappedTarget.getTrace() != launchResult.trace() ||
                    mappedTarget.getSnap() != snapshot) {
                return Response.err(
                        "Native target changed after exact static mapping proof");
            }
            String postMappingIdentityProblem = validateLiveProcessIdentity(
                    pid, expectedExecutablePath, expectedStartIdentity);
            if (postMappingIdentityProblem != null) {
                return Response.err(
                        "Target identity changed after exact static mapping proof: " +
                                postMappingIdentityProblem);
            }
            String primaryTraceModulePath = findUniqueTraceModulePathForProgram(
                    launchResult.trace(), snapshot, program,
                    mappedImageBase.getAddress(),
                    mappedTracePidProof.processPath());
            if (primaryTraceModulePath == null) {
                return Response.err(
                        "Native attach did not publish one exact live module for the target Program");
            }
            requireCheckedModuleMapping(
                    launchResult.trace(), snapshot, program,
                    primaryTraceModulePath, program.getImageBase(),
                    mappedImageBase.getAddress(),
                    mappedTracePidProof.processPath());
            if (!mappedTarget.isValid() ||
                    mappedTarget.getTrace() != launchResult.trace() ||
                    mappedTarget.getSnap() != snapshot) {
                return Response.err(
                        "Native target disconnected or changed traces before session adoption");
            }
            if (hasLiveTargetOtherThan(launchResult.trace())) {
                return Response.err("A foreign live Ghidra target appeared during attach; the new native session will be detached.");
            }
            // Acquire before publishing the session. The owning CodeBrowser
            // may disappear immediately after this point, but its provider's
            // releaseAll() cannot close this Program while this exact
            // session-owned consumer remains registered.
            sessionProgramLease = ProgramConsumerLease.acquire(program);
            NativeDebuggerSession session = new NativeDebuggerSession(
                    NATIVE_DEBUGGER_BACKEND, ownerTool, launchResult.trace(),
                    launchResult.trace().getName(), snapshot,
                    launchIdentity.pid(),
                    normalizedExecutablePath(launchIdentity.executablePath()),
                    launchIdentity.startIdentity(), program,
                    sessionProgramLease,
                    program.getExecutableSHA256(),
                    mappedTracePidProof.processPath(),
                    primaryTraceModulePath,
                    "GhidraMCP:" + UUID.randomUUID(),
                    new LinkedHashMap<>(),
                    launchResult);
            synchronized (nativeSessionLock) {
                if (nativeSession != null) {
                    return Response.err("Another native session became active while attach was completing");
                }
                nativeSession = session;
                nativeBreakpointCleanupBlockReason = null;
                nativeBreakpointAmbiguity = null;
            }
            adopted = true;

            Map<String, Object> response = new LinkedHashMap<>();
            response.put("status", "attached");
            response.put("backend", NATIVE_DEBUGGER_BACKEND);
            response.put("trace_name", launchResult.trace().getName());
            response.put("snapshot", snapshot);
            response.put("pid", launchIdentity.pid());
            response.put("executable_name", launchIdentity.executableName());
            response.put("executable_path", launchIdentity.executablePath());
            response.put("start_identity", launchIdentity.startIdentity());
            response.put("program", program.getName());
            response.put("program_path", program.getDomainFile().getPathname());
            response.put("program_executable_sha256", program.getExecutableSHA256());
            response.put("trace_process_object_path",
                    mappedTracePidProof.processPath());
            response.put("primary_trace_module_path", primaryTraceModulePath);
            return Response.ok(response);
        } catch (TimeoutException e) {
            return Response.err("Native dbgeng attach endpoint deadline elapsed; " +
                    "no explicit KILL or DELETE was issued and any incomplete cleanup is retained; " +
                    "target preservation remains unproved until cleanup completes: " +
                    e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Response.err("Native dbgeng attach was interrupted");
        } catch (Exception e) {
            return Response.err("Native dbgeng attach failed: " + e.getMessage());
        } finally {
            if (!adopted && launchResult != null) {
                if (!safelyDetachAndCloseLaunchResult(
                        launchTool, launchResult, pid,
                        normalizedExecutablePath(expectedExecutablePath),
                        expectedStartIdentity, deadline)) {
                    retainPendingCleanup(
                            launchTool, launchResult, pid,
                            normalizedExecutablePath(expectedExecutablePath),
                            expectedStartIdentity,
                            sessionProgramLease,
                            "incomplete native attach");
                } else if (!releaseProgramLeaseAfterConclusiveCleanup(
                        sessionProgramLease)) {
                    // Cleanup succeeded, but we cannot prove the exact
                    // consumer was released. Retain the closed launch result
                    // and lease fail-closed rather than allowing a second
                    // session to attach over an unknown Program lifetime.
                    retainPendingCleanup(
                            launchTool, launchResult, pid,
                            normalizedExecutablePath(expectedExecutablePath),
                            expectedStartIdentity,
                            sessionProgramLease,
                            "native Program lease release failed after incomplete attach cleanup");
                } else {
                    forgetConclusiveLaunchLifecycle(
                            launchResult);
                }
            }
            if (!lateCleanupPending) {
                finishNativeAttachLifecycle();
            }
        }
    }

    @McpTool(path = "/debugger/detach", method = "POST",
            description = "Detach the native TraceRMI debug session while preserving the target process")
    public Response detach() {
        NativeEndpointDeadline deadline = NativeEndpointDeadline.detach();
        NativeDebuggerSession session;
        PendingNativeCleanup pending;
        NativeDetachAttempt recordedDetachAttempt;
        synchronized (nativeSessionLock) {
            session = nativeSession;
            pending = pendingNativeCleanup;
            if (nativeAttachInProgress || nativeDetachInProgress ||
                    nativeBreakpointMutationInProgress ||
                    nativeExecutionControlInProgress ||
                    nativeSessionUseCount != 0) {
                return Response.err(
                        "A native TraceRMI attach, detach, breakpoint mutation, or live operation is already in progress.");
            }
            if (session == null && pending == null) {
                return Response.err("No MCP-owned native TraceRMI session or retained cleanup is active; refusing to detach an unrelated target.");
            }
            if (session != null &&
                    nativeBreakpointCleanupBlockReason != null) {
                return Response.err(
                        "Breakpoint cleanup is ambiguous and requires exact reconciliation before MCP detach; " +
                                "detach_action_dispatched=false, retry_safe_after_recovery=true: " +
                                nativeBreakpointCleanupBlockReason);
            }
            LaunchResult ownedLaunchResult = session != null ?
                    session.launchResult() : pending.launchResult();
            recordedDetachAttempt =
                    nativeDetachAttempts.get(ownedLaunchResult);
            nativeDetachInProgress = true;
        }

        try {
            if (session == null) {
                if (!safelyDetachAndCloseLaunchResult(
                        pending.tool(), pending.launchResult(),
                        pending.pid(), pending.executablePath(),
                        pending.startIdentity(), deadline)) {
                    NativeDetachAttempt attempt =
                            detachAttemptFor(pending.launchResult());
                    Map<String, Object> result = new LinkedHashMap<>();
                    result.put("status", attempt == null ?
                            "retained_cleanup_pending" :
                            "detach_action_outcome_unknown");
                    result.put("backend", NATIVE_DEBUGGER_BACKEND);
                    result.put("pid", pending.pid());
                    result.put("target_preserved",
                            targetPreservationProved(
                                    () -> isSameLiveProcess(pending)));
                    result.put("cleanup_retained", true);
                    result.put("outcome_unknown",
                            attempt != null &&
                                    !attempt.completedSuccessfully());
                    result.put("retry_detach_action", attempt == null ?
                            null : false);
                    return Response.ok(result);
                }
                if (!proveTargetPreservedThenReleaseProgramLease(
                        () -> isSameLiveProcess(pending),
                        pending.programLease())) {
                    return Response.err(
                            "Native cleanup completed but target preservation or exact Program lease release could not be proved; retained cleanup remains active.");
                }
                boolean targetPreserved = true;
                synchronized (nativeSessionLock) {
                    if (pendingNativeCleanup == pending) {
                        nativeDetachAttempts.remove(
                                pending.launchResult());
                        nativeLaunchCloseFutures.remove(
                                pending.launchResult());
                        pendingNativeCleanup = null;
                    }
                }
                return Response.ok(Map.of(
                        "status", "retained_cleanup_detached",
                        "backend", NATIVE_DEBUGGER_BACKEND,
                        "pid", pending.pid(),
                        "target_preserved", targetPreserved,
                        "connection_closed", true));
            }

            if (recordedDetachAttempt != null) {
                return observeRecordedSessionDetach(
                        session, recordedDetachAttempt, deadline);
            }

            PluginTool tool = session.tool();
            if (tool == null) {
                return Response.err(
                        "The Debugger tool that owns this session is unavailable; session retained.");
            }
            String leaseProblem = validateSessionProgramLease(session);
            if (leaseProblem != null) {
                return Response.err(leaseProblem);
            }
            DebuggerTargetService targetSvc =
                    tool.getService(DebuggerTargetService.class);
            if (targetSvc == null) return noTarget();
            removeOwnedBreakpoints(session, deadline);
            Target target = targetSvc.getTarget(session.trace());
            if (target == null || !target.isValid()) {
                if (!safelyDetachAndCloseLaunchResult(
                        tool, session.launchResult(), session.pid(),
                        session.executablePath(),
                        session.startIdentity(), deadline)) {
                    return Response.err(
                            "Ghidra cannot prove that the target is detached within the bounded deadline; launcher resources were not closed and the session remains retained.");
                }
                if (!proveTargetPreservedThenReleaseProgramLease(
                        () -> isSameLiveProcess(session),
                        session.programLease())) {
                    return Response.err(
                            "Target cleanup completed but target preservation or exact Program lease release could not be proved; session retained.");
                }
                boolean targetPreserved = true;
                clearNativeSessionAfterConclusiveCleanup(session);
                return Response.ok(Map.of(
                        "status", "already_disconnected",
                        "backend", session.backend(),
                        "pid", session.pid(),
                        "target_preserved", targetPreserved,
                        "connection_closed", true));
            }

            // DETACH is intentional; never fall back to KILL, DELETE, or process termination.
            TraceContext detachContext =
                    contextForSession(session);
            if (detachContext == null) {
                return Response.err(
                        "The MCP-owned target context is unavailable; session retained.");
            }
            NativeDetachAttempt attempt =
                    beginReprovedSessionDetachAttempt(
                            detachContext, session);
            if (!awaitExactDetachAttempt(attempt, deadline)) {
                return retainedDetachAttemptResponse(
                        session, "detach_action_outcome_unknown", false);
            }
            return observeRecordedSessionDetach(
                    session, attempt, deadline);
        } catch (TimeoutException e) {
            return Response.err("Native dbgeng detach endpoint deadline elapsed; " +
                    "no explicit KILL or DELETE was issued, session/cleanup state was retained, " +
                    "and target preservation remains unproved: " +
                    e.getMessage());
        } catch (Exception e) {
            return Response.err("Native dbgeng detach failed; the session was retained: " + e.getMessage());
        } finally {
            synchronized (nativeSessionLock) {
                nativeDetachInProgress = false;
            }
        }
    }

    @McpTool(path = "/debugger/status",
            description = "Get native debugger lifecycle and MCP-owned session snapshot state")
    public Response getStatus() {
        NativeDebuggerSession session;
        PendingNativeCleanup pending;
        PendingNativeLaunch pendingLaunch;
        boolean attachInProgress;
        boolean detachInProgress;
        boolean breakpointMutationInProgress;
        boolean executionControlInProgress;
        int liveOperationCount;
        String cleanupBlockReason;
        BreakpointAmbiguity breakpointAmbiguity;
        NativeDetachAttempt detachAttempt;
        long lifecycleGeneration;
        synchronized (nativeSessionLock) {
            session = nativeSession;
            pending = pendingNativeCleanup;
            pendingLaunch = pendingNativeLaunch;
            attachInProgress = nativeAttachInProgress;
            detachInProgress = nativeDetachInProgress;
            breakpointMutationInProgress =
                    nativeBreakpointMutationInProgress;
            executionControlInProgress =
                    nativeExecutionControlInProgress;
            liveOperationCount = nativeSessionUseCount;
            cleanupBlockReason =
                    nativeBreakpointCleanupBlockReason;
            breakpointAmbiguity =
                    nativeBreakpointAmbiguity;
            LaunchResult ownedLaunchResult = session != null ?
                    session.launchResult() :
                    pending != null ? pending.launchResult() : null;
            detachAttempt = ownedLaunchResult == null ? null :
                    nativeDetachAttempts.get(ownedLaunchResult);
            lifecycleGeneration = nativeLifecycleGeneration;
        }
        PluginTool tool = session != null ? session.tool() :
                pending != null ? pending.tool() :
                pendingLaunch != null ? pendingLaunch.tool() :
                getDebuggerTool();
        if (tool == null) return noDebugger();

        DebuggerTraceManagerService traceMgr =
                tool.getService(DebuggerTraceManagerService.class);
        if (traceMgr == null) return noDebugger();
        boolean sessionProgramLeaseUsable = session != null &&
                session.programLease() != null &&
                session.programLease().isHeldFor(session.program());

        Map<String, Object> status = new LinkedHashMap<>();
        status.put("debugger_active", true);
        status.put("native_lifecycle_scope", "ghidra_process");
        status.put("native_lifecycle_generation", lifecycleGeneration);
        status.put("native_attach_in_progress", attachInProgress);
        status.put("native_detach_in_progress", detachInProgress);
        status.put("native_breakpoint_mutation_in_progress",
                breakpointMutationInProgress);
        status.put("native_execution_control_in_progress",
                executionControlInProgress);
        status.put("native_live_operation_count",
                liveOperationCount);
        status.put("native_breakpoint_cleanup_blocked",
                cleanupBlockReason != null);
        status.put("native_breakpoint_cleanup_block_reason",
                cleanupBlockReason);
        status.put("native_breakpoint_ambiguity_address",
                breakpointAmbiguity == null ? null :
                        breakpointAmbiguity.dynamicAddress()
                                .toString());
        status.put("native_breakpoint_ambiguity_static_address",
                breakpointAmbiguity == null ? null :
                        breakpointAmbiguity.staticAddress()
                                .toString());
        status.put("native_breakpoint_ambiguity_trace_module_path",
                breakpointAmbiguity == null ? null :
                        breakpointAmbiguity.traceModulePath());
        status.put("native_breakpoint_ambiguity_owner_token",
                breakpointAmbiguity == null ? null :
                        breakpointAmbiguity.ownerToken());
        status.put("native_breakpoint_placement_future_done",
                breakpointAmbiguity == null ||
                        breakpointAmbiguity.placementFuture() == null ?
                        null :
                        breakpointAmbiguity.placementFuture().isDone());
        status.put("native_cleanup_pending", pending != null);
        status.put("native_cleanup_reason",
                pending == null ? null : pending.reason());
        status.put("native_cleanup_pid",
                pending == null ? null : pending.pid());
        status.put("native_launch_pending",
                pendingLaunch != null);
        status.put("native_launch_pending_pid",
                pendingLaunch == null ? null : pendingLaunch.pid());
        status.put("native_launch_pending_executable_path",
                pendingLaunch == null ? null :
                        pendingLaunch.executablePath());
        status.put("native_launch_pending_start_identity",
                pendingLaunch == null ? null :
                        pendingLaunch.startIdentity());
        status.put("native_launch_pending_reason",
                pendingLaunch == null ? null :
                        pendingLaunch.reason());
        status.put("native_launch_pending_since",
                pendingLaunch == null ? null :
                        pendingLaunch.retainedAt().toString());
        status.put("native_launch_future_done",
                pendingLaunch == null ? null :
                        pendingLaunch.future().isDone());
        status.put("native_detach_action_recorded",
                detachAttempt != null);
        status.put("native_detach_action_completed",
                detachAttempt != null &&
                        detachAttempt.completedSuccessfully());
        status.put("native_detach_action_outcome_unknown",
                detachAttempt != null &&
                        detachAttempt.outcomeUnknown());
        status.put("native_detach_action_retry_safe",
                detachAttempt == null ? null : false);
        status.put("backend", session == null ? "unknown" : session.backend());
        status.put("native_backend", NATIVE_DEBUGGER_BACKEND);
        status.put("native_session_active", session != null);
        status.put("target_pid", session == null ? null : session.pid());
        status.put("target_executable_path", session == null ? null : session.executablePath());
        status.put("target_start_identity", session == null ? null : session.startIdentity());
        status.put("native_session_trace", session == null ? null : session.traceName());
        status.put("native_session_initial_snapshot",
                session == null ? null : session.initialSnapshot());
        status.put("native_program_lease_active",
                sessionProgramLeaseUsable);
        status.put("native_program_lease_released",
                session == null || session.programLease() == null ?
                        null :
                        session.programLease().isReleased());
        status.put("program", !sessionProgramLeaseUsable ? null :
                session.program().getName());
        status.put("program_path", !sessionProgramLeaseUsable ||
                session.program().getDomainFile() == null ? null :
                session.program().getDomainFile().getPathname());
        status.put("program_executable_sha256",
                session == null ? null : session.executableSha256());
        status.put("trace_process_object_path",
                session == null ? null : session.traceProcessObjectPath());
        status.put("primary_trace_module_path",
                session == null ? null : session.primaryTraceModulePath());
        status.put("mcp_owned_trace_count", session == null ? 0 : 1);
        status.put("mcp_owned_breakpoint_count",
                session == null ? 0 : null);

        if (session == null) {
            status.put("trace_active", false);
            status.put("target_connected", false);
            return Response.ok(status);
        }
        SessionUse use = beginSessionUse(session);
        if (use == null) {
            status.put("trace_active", true);
            status.put("trace_name", session.traceName());
            status.put("session_state_readable", false);
            status.put("target_connected", false);
            return Response.ok(status);
        }
        try (use) {
            TraceContext ctx = use.context();
            Trace trace = ctx.trace;
            long selectedSnap = ctx.snap;
            TraceThread thread = ctx.thread;

            status.put("trace_active", true);
            status.put("trace_name", trace.getName());
            status.put("session_state_readable", true);
            status.put("selected_snapshot", selectedSnap);
            status.put("snap", selectedSnap);
            status.put("mcp_owned_breakpoint_count",
                    ctx.session.ownedBreakpoints().size());

            try (LockHold ignored = trace.lockRead()) {
                if (thread != null) {
                    status.put("thread", thread.getName(selectedSnap));
                    status.put("selected_thread_path", thread.getPath());
                    status.put("selected_thread_is_pid_owned",
                            isOwnedThreadObjectPath(
                                    ctx.session, thread.getPath()));
                }
                long validModules = trace.getModuleManager()
                        .getAllModules().stream()
                        .filter(module -> module.isValid(selectedSnap))
                        .count();
                status.put("selected_snapshot_module_count",
                        validModules);
                status.put("module_count", validModules);
            } catch (Exception e) {
                status.put("selected_snapshot_module_count", 0);
                status.put("module_count", 0);
            }

            Target target = getLiveTarget(ctx);
            if (target == null) {
                status.put("target_connected", false);
                status.put("selected_is_target_present", false);
                return Response.ok(status);
            }
            long targetSnap = target.getSnap();
            boolean selectedIsPresent = selectedSnap == targetSnap;
            status.put("target_connected", true);
            status.put("target_description", target.describe());
            status.put("live_target_snapshot", targetSnap);
            status.put("selected_is_target_present",
                    selectedIsPresent);

            if (selectedIsPresent && thread != null &&
                    isOwnedThreadObjectPath(
                            ctx.session, thread.getPath())) {
                TraceExecutionState execState =
                        target.getThreadExecutionState(thread);
                String state = execState != null ?
                        execState.name() : "UNKNOWN";
                status.put("live_thread_execution_state", state);
                status.put("execution_state", state);
            }
            return Response.ok(status);
        } catch (Exception e) {
            return Response.err(
                    "Failed to read debugger status: " +
                            e.getMessage());
        }
    }

    @McpTool(path = "/debugger/traces",
            description = "List only the MCP-owned native trace; returns empty before attach or while its session cannot be safely leased")
    public Response listTraces() {
        NativeDebuggerSession session;
        synchronized (nativeSessionLock) {
            session = nativeSession;
        }
        if (session == null) return Response.ok(List.of());

        SessionUse use = beginSessionUse(session);
        if (use == null) return Response.ok(List.of());
        List<Map<String, Object>> traces = new ArrayList<>();
        try (use) {
            TraceContext ctx = use.context();
            Trace trace = ctx.trace;
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("name", trace.getName());
            info.put("mcp_owned", true);
            info.put("backend", ctx.session.backend());
            info.put("pid", ctx.session.pid());
            info.put("snapshot", ctx.snap);
            try {
                info.put("module_count",
                        trace.getModuleManager().getAllModules().size());
                info.put("thread_count",
                        trace.getThreadManager().getAllThreads().size());
            } catch (Exception e) {
                // The leased trace remains visible even when details are unavailable.
            }
            traces.add(info);
            return Response.ok(traces);
        } catch (Exception e) {
            return Response.err("Failed to read MCP-owned trace: " +
                    e.getMessage());
        }
    }

    @McpTool(path = "/debugger/threads",
            description = "List live threads in the current native trace snapshot")
    public Response listThreads() {
        SessionUse use = beginSessionUse();
        if (use == null) return noTrace();
        try (use) {
            TraceContext ctx = use.context();
            Target target =
                    requireReprovedSessionTarget(ctx);
            List<Map<String, Object>> threads = new ArrayList<>();
            try (LockHold ignored = ctx.trace.lockRead()) {
                Collection<? extends TraceThread> liveThreads =
                        ctx.trace.getThreadManager()
                                .getLiveThreads(ctx.snap);
                liveThreads.stream()
                        .filter(thread -> isOwnedThreadObjectPath(
                                ctx.session, thread.getPath()))
                        .sorted(Comparator.comparingLong(
                                TraceThread::getKey))
                        .forEach(thread -> {
                            Map<String, Object> item =
                                    new LinkedHashMap<>();
                            item.put("key", thread.getKey());
                            item.put("path", thread.getPath());
                            item.put("name",
                                    thread.getName(ctx.snap));
                            item.put("current",
                                    thread == ctx.thread);
                            threads.add(item);
                        });
            }
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("trace", ctx.trace.getName());
            result.put("snapshot", ctx.snap);
            result.put("thread_count", threads.size());
            result.put("threads", threads);
            if (requireReprovedSessionTarget(ctx) !=
                    target) {
                return Response.err(
                        "Target identity changed while listing threads");
            }
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to list trace threads: " + e.getMessage());
        }
    }

    // ========================================================================
    // Execution control
    // ========================================================================

    @McpTool(path = "/debugger/resume", method = "POST",
            description = "Resume execution of the debugged process")
    public Response resume() {
        ExecutionControl control = beginExecutionControl();
        if (control == null) {
            return Response.err(
                    "Another debugger operation is active; resume requires exclusive control.");
        }
        try (control) {
            TraceContext ctx = control.context();
            try {
                invokeReprovedSessionAction(
                        ctx, ActionName.RESUME,
                        ctx.session.traceProcessObjectPath());
            } catch (TargetActionOutcomeUnknownException outcomeUnknown) {
                return runControlOutcomeUnknown("resume", outcomeUnknown);
            }
            return Response.ok(Map.of(
                    "status", "action_accepted",
                    "action", "resume"));
        } catch (Exception e) {
            return Response.err("Resume failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/interrupt", method = "POST",
            description = "Interrupt (break into) the running target")
    public Response interrupt() {
        ExecutionControl control = beginExecutionControl();
        if (control == null) {
            return Response.err(
                    "Another debugger operation is active; interrupt requires exclusive control.");
        }
        try (control) {
            TraceContext ctx = control.context();
            try {
                invokeReprovedSessionAction(
                        ctx, ActionName.INTERRUPT,
                        ctx.session.traceProcessObjectPath());
            } catch (TargetActionOutcomeUnknownException
                    outcomeUnknown) {
                return runControlOutcomeUnknown(
                        "interrupt", outcomeUnknown);
            } catch (Exception actionFailure) {
                TraceContext fresh =
                        contextForSession(ctx.session());
                if (fresh != null) {
                    Target target =
                            requireReprovedSessionTarget(fresh);
                    TraceExecutionState state =
                            getOwnedThreadExecutionState(
                                    fresh, target);
                    if (state == TraceExecutionState.STOPPED) {
                        return Response.ok(Map.of(
                                "status", "already_stopped",
                                "action", "interrupt",
                                "action_dispatched", false));
                    }
                }
                throw actionFailure;
            }
            return Response.ok(Map.of(
                    "status", "action_accepted",
                    "action", "interrupt",
                    "action_dispatched", true));
        } catch (Exception e) {
            return Response.err("Interrupt failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/step_into", method = "POST",
            description = "Single-step into the next instruction (follows calls)")
    public Response stepInto() {
        ExecutionControl control = beginExecutionControl();
        if (control == null) {
            return Response.err(
                    "Another debugger operation is active; step requires exclusive control.");
        }
        try (control) {
            TraceContext ctx = control.context();
            try {
                invokeReprovedThreadAction(
                        ctx, ActionName.STEP_INTO);
            } catch (TargetActionOutcomeUnknownException outcomeUnknown) {
                return runControlOutcomeUnknown(
                        "step_into", outcomeUnknown);
            }
            return Response.ok(Map.of(
                    "status", "action_accepted",
                    "action", "step_into"));
        } catch (Exception e) {
            return Response.err("Step into failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/step_over", method = "POST",
            description = "Step over the next instruction (does not follow calls)")
    public Response stepOver() {
        ExecutionControl control = beginExecutionControl();
        if (control == null) {
            return Response.err(
                    "Another debugger operation is active; step requires exclusive control.");
        }
        try (control) {
            TraceContext ctx = control.context();
            try {
                invokeReprovedThreadAction(
                        ctx, ActionName.STEP_OVER);
            } catch (TargetActionOutcomeUnknownException outcomeUnknown) {
                return runControlOutcomeUnknown(
                        "step_over", outcomeUnknown);
            }
            return Response.ok(Map.of(
                    "status", "action_accepted",
                    "action", "step_over"));
        } catch (Exception e) {
            return Response.err("Step over failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/step_out", method = "POST",
            description = "Step out of the current function (run to return)")
    public Response stepOut() {
        ExecutionControl control = beginExecutionControl();
        if (control == null) {
            return Response.err(
                    "Another debugger operation is active; step requires exclusive control.");
        }
        try (control) {
            TraceContext ctx = control.context();
            try {
                invokeReprovedThreadAction(
                        ctx, ActionName.STEP_OUT);
            } catch (TargetActionOutcomeUnknownException outcomeUnknown) {
                return runControlOutcomeUnknown(
                        "step_out", outcomeUnknown);
            }
            return Response.ok(Map.of(
                    "status", "action_accepted",
                    "action", "step_out"));
        } catch (Exception e) {
            return Response.err("Step out failed: " + e.getMessage());
        }
    }

    // ========================================================================
    // Breakpoints
    // ========================================================================

    @McpTool(path = "/debugger/set_breakpoint", method = "POST",
            description = "Set one mapped software execution breakpoint and ledger its exact physical artifacts")
    public Response setBreakpoint(
            @Param(value = "address", paramType = "address",
                    description = "Dynamic address to break at in the live trace") String addressStr,
            @Param(value = "program",
                    description = "Required exact Ghidra project path from list_open_programs")
            String programName,
            @Param(value = "trace_module_path",
                    description = "Required exact trace module path from debugger_modules")
            String traceModulePath) {
        TraceContext ctx = beginBreakpointMutation();
        if (ctx == null) return noTrace();
        try {
            BreakpointAmbiguity blockedPlacement =
                    nativeBreakpointAmbiguity;
            if (blockedPlacement != null &&
                    blockedPlacement.session() == ctx.session()) {
                return Response.err(
                        "A prior breakpoint placement has an unresolved outcome at " +
                                blockedPlacement.dynamicAddress() +
                                "; use debugger_remove_breakpoint for that exact address to reconcile it before placing another breakpoint");
            }
            Target target = requireReprovedSessionTarget(ctx);

            DebuggerControlService controlSvc =
                    ctx.tool.getService(DebuggerControlService.class);
            ControlMode controlMode = controlSvc == null ? null :
                    controlSvc.getCurrentMode(ctx.trace);
            if (controlMode == null || !controlMode.isTarget() ||
                    controlMode.useEmulatedBreakpoints()) {
                return Response.err(
                        "Breakpoint placement requires a live target control mode, not trace or emulation mode");
            }

            Address addr = parseAddress(ctx.trace, addressStr);
            if (addr == null) {
                return Response.err("Invalid address: " + addressStr);
            }
            String ledgerKey = addr.toString();
            OwnedBreakpointArtifacts existingOwned =
                    ctx.session.ownedBreakpoints().get(ledgerKey);
            if (existingOwned != null) {
                return Response.ok(Map.of(
                        "address", addr.toString(),
                        "static_address",
                        existingOwned.staticAddress().toString(),
                        "type", "SW_EXECUTE",
                        "status", "already_set",
                        "owned_by_mcp", true));
            }
            if (programName == null || programName.isBlank()) {
                return Response.err(
                        "program is required and must be an exact Ghidra project path");
            }
            Program program = getExactOpenProgram(programName);
            if (program == null) {
                return Response.err(
                        "Exact open Ghidra project path not found: " +
                                programName);
            }

            DebuggerLogicalBreakpointService bpSvc =
                    ctx.tool.getService(
                            DebuggerLogicalBreakpointService.class);
            if (bpSvc == null) {
                return Response.err("Breakpoint service not available");
            }
            DebuggerStaticMappingService mappingSvc =
                    ctx.tool.getService(DebuggerStaticMappingService.class);
            if (mappingSvc == null) {
                return Response.err("Static mapping service not available");
            }
            ExactMappingTranslation placementMapping =
                    waitForExactMappingTranslation(
                            ctx.session(), program,
                            traceModulePath, null, addr, false);
            ctx = placementMapping.context();
            if (requireReprovedSessionTarget(ctx) != target) {
                return Response.err(
                        "Live target identity changed while proving the breakpoint mapping");
            }
            ghidra.program.util.ProgramLocation staticLocation =
                    placementMapping.staticLocation();
            mappingSvc = ctx.tool().getService(
                    DebuggerStaticMappingService.class);
            if (mappingSvc == null) {
                return Response.err(
                        "Static mapping service disappeared while preparing breakpoint placement");
            }
            requireExclusiveBreakpointMapping(
                    mappingSvc, ctx, program,
                    staticLocation.getAddress(), addr);

            bpSvc.changesSettled()
                    .get(ACTION_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            AddressRange dynamicRange = new AddressRangeImpl(addr, 1);
            List<TraceBreakpointLocation> locationsBefore =
                    breakpointLocationsIntersecting(
                            ctx.trace, ctx.snap, dynamicRange);
            List<Bookmark> bookmarksBefore =
                    breakpointBookmarksAt(
                            program, staticLocation.getAddress());
            if (!locationsBefore.isEmpty() ||
                    hasOverlappingProgramBreakpoint(
                            bpSvc, program,
                            staticLocation.getAddress()) ||
                    !bookmarksBefore.isEmpty()) {
                return Response.err(
                        "A user-owned or foreign breakpoint overlaps the requested mapped address; refusing to co-own or replace it");
            }

            if (requireReprovedSessionTarget(ctx) != target) {
                return Response.err(
                        "Live target identity changed before breakpoint placement");
            }

            String ownerToken = ctx.session.breakpointOwnerPrefix() +
                    ":" + UUID.randomUUID();
            CompletableFuture<Void> placementFuture = null;
            Exception placementFailure = null;
            long placementDeadlineNanos =
                    System.nanoTime() +
                            TimeUnit.MILLISECONDS.toNanos(
                                    ACTION_TIMEOUT_MS);
            try {
                placementFuture = bpSvc.placeBreakpointAt(
                                program, staticLocation.getAddress(),
                                1, Set.of(TraceBreakpointKind.SW_EXECUTE),
                                ownerToken);
                placementFuture
                        .get(Math.max(1,
                                        placementDeadlineNanos -
                                                System.nanoTime()),
                                TimeUnit.NANOSECONDS);
            } catch (Exception e) {
                placementFailure = e;
                if ((e instanceof CompletionException ||
                        e instanceof ExecutionException) &&
                        e.getCause() instanceof Exception cause) {
                    placementFailure = cause;
                }
            }

            BreakpointPlacementObservation observation;
            try {
                observation =
                        waitForExactBreakpointReconciliation(
                                ctx.session(), program,
                                staticLocation.getAddress(), addr,
                                traceModulePath, ownerToken,
                                placementFuture, target,
                                placementDeadlineNanos);
                ctx = observation.context();
            } catch (Exception e) {
                blockBreakpointAmbiguity(
                        ctx, program,
                        staticLocation.getAddress(), addr,
                        traceModulePath, ownerToken,
                        placementFuture,
                        "Breakpoint reconciliation failed at " +
                                addr + ": " + e.getMessage());
                return Response.err(
                        "Breakpoint placement post-state is ambiguous; automatic cleanup and detach are blocked to preserve user data");
            }
            long observedSnap = observation.observedSnap();
            Bookmark bookmark = observation.bookmark();
            List<TraceBreakpointLocation> newLocations =
                    List.of(observation.location());

            OwnedBookmark ownedBookmark = bookmark == null ? null :
                    describeOwnedBookmark(bookmark);
            List<OwnedTraceBreakpointLocation> ownedLocations =
                    newLocations.stream()
                            .map(location ->
                                    describeOwnedTraceLocation(
                                            location, observedSnap))
                            .toList();
            OwnedBreakpointArtifacts owned =
                    new OwnedBreakpointArtifacts(
                            ownerToken, program,
                            staticLocation.getAddress(), addr,
                            traceModulePath, ownedBookmark,
                            ownedLocations);

            if (placementFailure != null ||
                    ownedBookmark == null ||
                    ownedLocations.size() != 1) {
                if (ownedBookmark == null &&
                        ownedLocations.isEmpty()) {
                    return Response.err(
                            "Breakpoint placement failed without creating artifacts: " +
                                    (placementFailure == null ? "no settled target breakpoint" :
                                            placementFailure.getMessage()));
                }
                ctx.session.ownedBreakpoints().put(ledgerKey, owned);
                try {
                    removeOwnedBreakpointArtifacts(
                            ctx.session, owned, bpSvc);
                    ctx.session.ownedBreakpoints().remove(ledgerKey);
                    return Response.err(
                            "Breakpoint placement failed and its exact partial artifacts were rolled back: " +
                                    (placementFailure == null ? "incomplete settlement" :
                                            placementFailure.getMessage()));
                } catch (Exception cleanupFailure) {
                    return Response.err(
                            "Breakpoint placement failed and exact cleanup remains ledgered for retry: " +
                                    cleanupFailure.getMessage());
                }
            }

            ctx.session.ownedBreakpoints().put(ledgerKey, owned);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("address", addr.toString());
            result.put("static_address",
                    staticLocation.getAddress().toString());
            result.put("program_path",
                    program.getDomainFile().getPathname());
            result.put("trace_module_path", traceModulePath);
            result.put("type", "SW_EXECUTE");
            result.put("status", "set");
            result.put("owned_by_mcp", true);
            result.put("bookmark_id", ownedBookmark.id());
            result.put("trace_breakpoint_path",
                    ownedLocations.get(0).path());
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to set breakpoint: " + e.getMessage());
        } finally {
            endBreakpointMutation();
        }
    }

    @McpTool(path = "/debugger/remove_breakpoint", method = "POST",
            description = "Remove only the exact physical artifacts ledgered for an MCP-owned breakpoint")
    public Response removeBreakpoint(
            @Param(value = "address", paramType = "address",
                    description = "Dynamic address of the MCP-owned breakpoint") String addressStr) {
        TraceContext ctx = beginBreakpointMutation();
        if (ctx == null) return noTrace();
        try {
            requireReprovedSessionTarget(ctx);
            DebuggerLogicalBreakpointService bpSvc =
                    ctx.tool.getService(
                            DebuggerLogicalBreakpointService.class);
            if (bpSvc == null) {
                return Response.err("Breakpoint service not available");
            }
            Address addr = parseAddress(ctx.trace, addressStr);
            if (addr == null) {
                return Response.err("Invalid address: " + addressStr);
            }
            String ledgerKey = addr.toString();
            OwnedBreakpointArtifacts owned =
                    ctx.session.ownedBreakpoints().get(ledgerKey);
            if (owned == null) {
                BreakpointAmbiguity ambiguity =
                        nativeBreakpointAmbiguity;
                if (ambiguity != null &&
                        ambiguity.session() == ctx.session &&
                        ambiguity.dynamicAddress().equals(addr)) {
                    if (!breakpointAmbiguityResolved(
                            ctx, ambiguity, bpSvc)) {
                        return Response.err(
                                "Breakpoint ambiguity remains at " +
                                        addr +
                                        "; preserve every foreign breakpoint and remove only the row whose name exactly equals " +
                                        ambiguity.ownerToken() +
                                        " for trace module " +
                                        ambiguity.traceModulePath() +
                                        ", then retry debugger_remove_breakpoint for this exact address. " +
                                        "Never use Delete All or replay breakpoint placement.");
                    }
                    synchronized (nativeSessionLock) {
                        if (nativeBreakpointAmbiguity ==
                                ambiguity) {
                            nativeBreakpointAmbiguity = null;
                            nativeBreakpointCleanupBlockReason =
                                    null;
                        }
                    }
                    return Response.ok(Map.of(
                            "address", addr.toString(),
                            "status",
                            "ambiguity_revalidated",
                            "mcp_artifacts_remaining",
                            false,
                            "foreign_artifacts_preserved",
                            true));
                }
                return Response.err(
                        "No exact MCP artifact ledger exists at " + addr +
                                "; refusing name-based or logical deletion");
            }
            BreakpointCleanupReceipt cleanup =
                    removeOwnedBreakpointArtifacts(
                    ctx.session, owned, bpSvc);
            ctx.session.ownedBreakpoints().remove(ledgerKey);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("address", addr.toString());
            result.put("static_address",
                    owned.staticAddress().toString());
            result.put("status", "removed");
            result.put("exact_artifacts_only", true);
            result.put("bookmark_replaced_by_ghidra",
                    cleanup.bookmarkReplacedByGhidra());
            if (cleanup.originalBookmarkId() != null) {
                result.put("original_bookmark_id",
                        cleanup.originalBookmarkId());
            }
            if (cleanup.removedBookmarkId() != null) {
                result.put("removed_bookmark_id",
                        cleanup.removedBookmarkId());
            }
            result.put("removed_trace_breakpoint_paths",
                    cleanup.removedTraceBreakpointPaths());
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err(
                    "Failed to remove exact MCP-owned breakpoint artifacts; ledger retained: " +
                            e.getMessage());
        } finally {
            endBreakpointMutation();
        }
    }

    @McpTool(path = "/debugger/list_breakpoints",
            description = "List breakpoints valid at the current native trace snapshot")
    public Response listBreakpoints() {
        SessionUse use = beginSessionUse();
        if (use == null) return noTrace();
        try (use) {
            TraceContext ctx = use.context();
            Target target =
                    requireReprovedSessionTarget(ctx);
            DebuggerLogicalBreakpointService bpSvc =
                    ctx.tool.getService(
                            DebuggerLogicalBreakpointService.class);
            if (bpSvc == null) {
                return Response.err("Breakpoint service not available");
            }
            Set<ObjectKey> ownedLocationKeys =
                    ctx.session.ownedBreakpoints().values().stream()
                            .flatMap(owned -> owned.traceLocations()
                                    .stream())
                            .map(OwnedTraceBreakpointLocation::objectKey)
                            .collect(Collectors.toSet());
            BreakpointAmbiguity ambiguity =
                    nativeBreakpointAmbiguity;
            List<Map<String, Object>> result = new ArrayList<>();
            NavigableMap<Address, Set<LogicalBreakpoint>> bpMap =
                    bpSvc.getBreakpoints(ctx.trace);
            for (Map.Entry<Address, Set<LogicalBreakpoint>> entry :
                    bpMap.entrySet()) {
                for (LogicalBreakpoint bp : entry.getValue()) {
                    Set<TraceBreakpointLocation> traceLocations =
                            bp.getTraceBreakpoints(ctx.trace)
                                    .stream()
                                    .filter(location ->
                                            location.isValid(
                                                    ctx.snap))
                                    .collect(Collectors.toSet());
                    if (traceLocations.isEmpty()) continue;
                    long ownedCount = traceLocations.stream()
                            .filter(location -> ownedLocationKeys.contains(
                                    location.getObjectKey()))
                            .count();
                    boolean ambiguityAtAddress =
                            ambiguity != null &&
                                    ambiguity.session() ==
                                            ctx.session() &&
                                    ambiguity.dynamicAddress().equals(
                                            entry.getKey());
                    Map<String, Object> bpInfo = new LinkedHashMap<>();
                    bpInfo.put("address", entry.getKey().toString());
                    bpInfo.put("name", bp.getName());
                    bpInfo.put("kinds", bp.getKinds().stream()
                            .map(Enum::name).collect(Collectors.toList()));
                    bpInfo.put("state",
                            bp.computeStateForTrace(ctx.trace).name());
                    bpInfo.put("trace_location_paths",
                            traceLocations.stream()
                                    .map(TraceBreakpointLocation::getPath)
                                    .sorted().toList());
                    bpInfo.put("owned_by_mcp", ownedCount > 0);
                    bpInfo.put("owned_location_count", ownedCount);
                    bpInfo.put("ownership_ambiguous",
                            ambiguityAtAddress ||
                                    (ownedCount > 0 &&
                                            ownedCount !=
                                                    traceLocations.size()));
                    bpInfo.put("ambiguity_owner_token_match",
                            ambiguityAtAddress &&
                                    Objects.equals(
                                            bp.getName(),
                                            ambiguity.ownerToken()));
                    result.add(bpInfo);
                }
            }
            if (requireReprovedSessionTarget(ctx) !=
                    target) {
                return Response.err(
                        "Target identity changed while listing breakpoints");
            }
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to list breakpoints: " + e.getMessage());
        }
    }

    // ========================================================================
    // State inspection
    // ========================================================================

    @McpTool(path = "/debugger/registers",
            description = "Force and return live CPU registers for the target's present snapshot")
    public Response getRegisters() {
        SessionUse use = beginSessionUse();
        if (use == null) return noTrace();
        try (use) {
            TraceContext ctx = use.context();
            if (ctx.thread == null) {
                return Response.err("No active thread in trace");
            }
            Target target = requireReprovedSessionTarget(ctx);
            String threadPath = requireOwnedThreadObjectPath(ctx);
            Language lang = ctx.platform.getLanguage();
            TraceMemoryManager memMgr = ctx.trace.getMemoryManager();
            Set<Register> baseRegs = new LinkedHashSet<>();
            for (Register register : lang.getRegisters()) {
                if (register.isBaseRegister() &&
                        !register.isHidden() &&
                        register.getBitLength() <= 64) {
                    baseRegs.add(register);
                }
            }
            target.readRegisters(ctx.platform, ctx.thread, 0, baseRegs);
            if (requireReprovedSessionTarget(ctx) != target ||
                    !threadPath.equals(
                            requireOwnedThreadObjectPath(ctx))) {
                return Response.err(
                        "Target identity or current thread changed during the register read");
            }
            Map<String, String> regs = new LinkedHashMap<>();
            try (LockHold ignored = ctx.trace.lockRead()) {
                TraceMemorySpace regSpace =
                        memMgr.getMemoryRegisterSpace(
                                ctx.thread, false);
                if (regSpace == null) {
                    return Response.err(
                            "Register space was not published for the current thread");
                }
                for (Register reg : baseRegs) {
                    try {
                        RegisterValue val =
                                regSpace.getValue(ctx.snap, reg);
                        if (val != null && val.hasValue()) {
                            BigInteger v =
                                    val.getUnsignedValue();
                            String hex =
                                    reg.getBitLength() <= 32
                                            ? String.format(
                                                    "0x%08X",
                                                    v.longValue())
                                            : String.format(
                                                    "0x%016X",
                                                    v.longValue());
                            regs.put(reg.getName(), hex);
                        }
                    } catch (Exception e) {
                        // Skip unreadable registers
                    }
                }
            }
            if (regs.isEmpty()) {
                return Response.err(
                        "Live register read completed but no bounded base-register values were published");
            }
            if (requireReprovedSessionTarget(ctx) !=
                    target ||
                    !threadPath.equals(
                            requireOwnedThreadObjectPath(ctx))) {
                return Response.err(
                        "Target identity or current thread changed before the register result was returned");
            }
            return Response.ok(Map.of(
                    "snapshot", ctx.snap,
                    "thread_path", threadPath,
                    "registers", regs));
        } catch (Exception e) {
            return Response.err("Failed to read registers: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/read_memory",
            description = "Force and return 1-4096 bytes of live target memory at the present snapshot")
    public Response readMemory(
            @Param(value = "address", paramType = "address",
                    description = "Start address to read from") String addressStr,
            @Param(value = "size", defaultValue = "64",
                    description = "Number of bytes to read (max 4096)") int size) {
        SessionUse use = beginSessionUse();
        if (use == null) return noTrace();
        try (use) {
            TraceContext ctx = use.context();
            Address addr = parseAddress(ctx.trace, addressStr);
            if (addr == null) {
                return Response.err("Invalid address: " + addressStr);
            }
            if (size <= 0 || size > MAX_MEMORY_READ) {
                return Response.err("size must be between 1 and " +
                        MAX_MEMORY_READ + " bytes");
            }
            Target target = requireReprovedSessionTarget(ctx);
            int readSize = size;
            AddressSet addrSet = new AddressSet(
                    addr, addr.add(readSize - 1));
            target.readMemory(addrSet, new ConsoleTaskMonitor());
            if (requireReprovedSessionTarget(ctx) != target) {
                return Response.err(
                        "Target identity changed during the memory read");
            }

            TraceMemoryManager memMgr = ctx.trace.getMemoryManager();
            ByteBuffer buf = ByteBuffer.allocate(readSize);
            int bytesRead;
            try (LockHold ignored = ctx.trace.lockRead()) {
                bytesRead = memMgr.getBytes(
                        ctx.snap, addr, buf);
            }
            if (bytesRead != readSize) {
                return Response.err(
                        "Live target published only " + bytesRead +
                                " of " + readSize +
                                " requested bytes; refusing a partial result");
            }

            byte[] data = new byte[bytesRead];
            buf.flip();
            buf.get(data);

            // Format as hex dump
            StringBuilder hexStr = new StringBuilder();
            for (byte b : data) hexStr.append(String.format("%02x", b & 0xFF));

            // Format as DWORDs (little-endian)
            List<String> dwords = new ArrayList<>();
            for (int i = 0; i + 3 < data.length; i += 4) {
                long val = (data[i] & 0xFFL) | ((data[i + 1] & 0xFFL) << 8)
                        | ((data[i + 2] & 0xFFL) << 16) | ((data[i + 3] & 0xFFL) << 24);
                dwords.add(String.format("0x%08X", val));
            }

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("address", addr.toString());
            result.put("size", bytesRead);
            result.put("snapshot", ctx.snap);
            result.put("hex", hexStr.toString());
            result.put("dwords", dwords);
            if (requireReprovedSessionTarget(ctx) !=
                    target) {
                return Response.err(
                        "Target identity changed before the memory result was returned");
            }
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to read memory: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/stack_trace",
            description = "Return the present-snapshot call stack for the PID-owned current thread")
    public Response getStackTrace(
            @Param(value = "depth", defaultValue = "20",
                    description = "Maximum stack frames to return") int depth) {
        SessionUse use = beginSessionUse();
        if (use == null) return noTrace();
        try (use) {
            TraceContext ctx = use.context();
            if (ctx.thread == null) {
                return Response.err("No active thread");
            }
            if (depth <= 0 || depth > MAX_STACK_DEPTH) {
                return Response.err("depth must be between 1 and " +
                        MAX_STACK_DEPTH + " frames");
            }
            Target target =
                    requireReprovedSessionTarget(ctx);
            String threadPath =
                    requireOwnedThreadObjectPath(ctx);
            List<Map<String, Object>> frames = new ArrayList<>();
            try (LockHold ignored = ctx.trace.lockRead()) {
                TraceStack stack = ctx.trace.getStackManager()
                        .getLatestStack(ctx.thread, ctx.snap);

                if (stack == null) {
                    return Response.err("No stack data available. The target may need to " +
                            "be interrupted first.");
                }

                int frameCount = stack.getDepth(ctx.snap);
                for (int i = 0;
                        i < Math.min(frameCount, depth); i++) {
                    TraceStackFrame frame =
                            stack.getFrame(ctx.snap, i, false);
                    if (frame == null) continue;

                    Map<String, Object> info =
                            new LinkedHashMap<>();
                    info.put("level", i);
                    Address pc =
                            frame.getProgramCounter(ctx.snap);
                    if (pc != null) {
                        info.put("address", pc.toString());
                        // Symbol resolution is best-effort via module+offset
                        try {
                            for (TraceModule mod : ctx.trace
                                    .getModuleManager()
                                    .getAllModules()) {
                                if (!mod.isValid(ctx.snap)) continue;
                                AddressRange modRange =
                                        mod.getRange(ctx.snap);
                                if (modRange != null &&
                                        modRange.contains(pc)) {
                                    long offset = pc.subtract(
                                            modRange.getMinAddress());
                                    info.put("symbol",
                                            mod.getName(ctx.snap) +
                                                    "+0x" +
                                                    Long.toHexString(
                                                            offset));
                                    break;
                                }
                            }
                        } catch (Exception e) {
                            // Skip
                        }
                    }
                    frames.add(info);
                }
            }
            if (requireReprovedSessionTarget(ctx) !=
                    target ||
                    !threadPath.equals(
                            requireOwnedThreadObjectPath(ctx))) {
                return Response.err(
                        "Target identity or current thread changed while reading the stack");
            }
            return Response.ok(frames);
        } catch (Exception e) {
            return Response.err("Failed to get stack trace: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/modules",
            description = "List live trace modules with explicit object-model and image-path-claim identities")
    public Response listModules() {
        SessionUse use = beginSessionUse();
        if (use == null) return noTrace();
        try (use) {
            TraceContext ctx = use.context();
            Target target =
                    requireReprovedSessionTarget(ctx);
            long snap = ctx.snap;
            List<Map<String, Object>> result = new ArrayList<>();
            try (LockHold ignored = ctx.trace.lockRead()) {
                Collection<? extends TraceModule> modules =
                        ctx.trace.getModuleManager()
                                .getAllModules();
                for (TraceModule mod : modules) {
                    if (!mod.isValid(snap)) continue;
                    Map<String, Object> info =
                            new LinkedHashMap<>();
                    info.put("trace_module_path", mod.getPath());
                    info.put("image_path_claim",
                            mod.getName(snap));
                    Address base = mod.getBase(snap);
                    if (base != null) {
                        info.put("base", base.toString());
                    }
                    AddressRange range = mod.getRange(snap);
                    if (range != null) {
                        info.put("range_start",
                                range.getMinAddress().toString());
                        info.put("range_end",
                                range.getMaxAddress().toString());
                        info.put("size", String.format(
                                "0x%X", range.getLength()));
                    }
                    info.put("snapshot", snap);
                    result.add(info);
                }
            }
            if (requireReprovedSessionTarget(ctx) !=
                    target) {
                return Response.err(
                        "Target identity changed while listing modules");
            }
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to list modules: " + e.getMessage());
        }
    }

    // ========================================================================
    // Address translation
    // ========================================================================

    @McpTool(path = "/debugger/static_to_dynamic",
            description = "Translate a static Ghidra program address to a runtime " +
                    "dynamic address in the current trace")
    public Response staticToDynamic(
            @Param(value = "address", paramType = "address",
                    description = "Static address from a Ghidra program") String addressStr,
            @Param(value = "program",
                    description = "Required exact Ghidra project path from list_open_programs")
            String programName,
            @Param(value = "trace_module_path",
                    description = "Required exact trace object-model module path copied from debugger_modules")
            String traceModulePath) {
        SessionUse use = beginSessionUse();
        if (use == null) return noTrace();
        try (use) {
            TraceContext ctx = use.context();
            Target target =
                    requireReprovedSessionTarget(ctx);

            try {
                if (programName == null || programName.isBlank()) {
                    return Response.err(
                            "program is required and must be an exact Ghidra project path");
                }
                Program program = getExactOpenProgram(programName);
                if (program == null) {
                    return Response.err("Exact open Ghidra project path not found: " +
                            programName);
                }
                openExactProgramInDebuggerTool(ctx.tool, program);
                Address staticAddr = program.getAddressFactory().getAddress(
                        addressStr.startsWith("0x") ? addressStr.substring(2) : addressStr);
                if (staticAddr == null) {
                    return Response.err("Invalid address: " + addressStr);
                }
                ExactMappingTranslation translation =
                        waitForExactMappingTranslation(
                                ctx.session, program, traceModulePath,
                                staticAddr, null, true);
                TraceContext mappingContext = translation.context();
                if (requireReprovedSessionTarget(mappingContext) != target) {
                    return Response.err(
                            "Target identity changed while preparing static-to-dynamic mapping");
                }
                ghidra.program.util.ProgramLocation dynLoc =
                        translation.dynamicLocation();
                CheckedModuleMapping binding = translation.moduleMapping();

                Map<String, Object> result = new LinkedHashMap<>();
                result.put("static_address", staticAddr.toString());
                result.put("dynamic_address", dynLoc.getAddress().toString());
                result.put("program", program.getName());
                if (program.getDomainFile() != null) {
                    result.put("program_path", program.getDomainFile().getPathname());
                }
                result.put("trace", mappingContext.trace().getName());
                result.put("snapshot", mappingContext.snap());
                result.put("trace_module_path", binding.traceModulePath());
                result.put("module_image_path_claim",
                        binding.moduleImagePathClaim());
                result.put("module_range", binding.moduleRange());
                result.put("module_image_sha256", binding.imageSha256());
                result.put("mapping_trace_range", binding.mappingTraceRange());
                result.put("mapping_program_url", binding.mappingProgramUrl());
                result.put("mapping_shift", "0x" +
                        Long.toUnsignedString(binding.mappingShift(), 16));
                if (requireReprovedSessionTarget(mappingContext) !=
                        target) {
                    return Response.err(
                            "Target identity changed during static-to-dynamic mapping");
                }
                return Response.ok(result);
            } catch (Exception e) {
                return Response.err("Address translation failed: " + e.getMessage());
            }
        }
    }

    @McpTool(path = "/debugger/dynamic_to_static",
            description = "Translate a runtime dynamic address from the current trace " +
                    "back to a static Ghidra program address")
    public Response dynamicToStatic(
            @Param(value = "address", paramType = "address",
                    description = "Dynamic address from the trace") String addressStr,
            @Param(value = "program",
                    description = "Required exact Ghidra project path from list_open_programs")
            String programName,
            @Param(value = "trace_module_path",
                    description = "Required exact trace object-model module path copied from debugger_modules")
            String traceModulePath) {
        SessionUse use = beginSessionUse();
        if (use == null) return noTrace();
        try (use) {
            TraceContext ctx = use.context();
            Target target =
                    requireReprovedSessionTarget(ctx);

            try {
                if (programName == null || programName.isBlank()) {
                    return Response.err(
                            "program is required and must be an exact Ghidra project path");
                }
                Program program = getExactOpenProgram(programName);
                if (program == null) {
                    return Response.err("Exact open Ghidra project path not found: " +
                            programName);
                }
                openExactProgramInDebuggerTool(ctx.tool, program);
                Address dynAddr = parseAddress(ctx.trace, addressStr);
                if (dynAddr == null) {
                    return Response.err("Invalid address: " + addressStr);
                }
                ExactMappingTranslation translation =
                        waitForExactMappingTranslation(
                                ctx.session, program, traceModulePath,
                                null, dynAddr, false);
                TraceContext mappingContext = translation.context();
                if (requireReprovedSessionTarget(mappingContext) != target) {
                    return Response.err(
                            "Target identity changed while preparing dynamic-to-static mapping");
                }
                ghidra.program.util.ProgramLocation staticLocation =
                        translation.staticLocation();
                CheckedModuleMapping binding = translation.moduleMapping();

                Map<String, Object> result = new LinkedHashMap<>();
                result.put("dynamic_address", dynAddr.toString());
                result.put("static_address", staticLocation.getAddress().toString());
                result.put("program", program.getName());
                result.put("trace", mappingContext.trace().getName());
                result.put("snapshot", mappingContext.snap());
                if (program.getDomainFile() != null) {
                    result.put("program_path",
                            program.getDomainFile().getPathname());
                }
                Address moduleBase = binding.moduleBase();
                if (moduleBase != null) {
                    long offset = dynAddr.subtract(moduleBase);
                    result.put("offset", String.format("0x%X", offset));
                }
                result.put("trace_module_path", binding.traceModulePath());
                result.put("module_image_path_claim",
                        binding.moduleImagePathClaim());
                result.put("module_range", binding.moduleRange());
                result.put("module_image_sha256", binding.imageSha256());
                result.put("mapping_trace_range", binding.mappingTraceRange());
                result.put("mapping_program_url", binding.mappingProgramUrl());
                result.put("mapping_shift", "0x" +
                        Long.toUnsignedString(binding.mappingShift(), 16));
                if (requireReprovedSessionTarget(mappingContext) !=
                        target) {
                    return Response.err(
                            "Target identity changed during dynamic-to-static mapping");
                }
                return Response.ok(result);
            } catch (Exception e) {
                return Response.err("Address translation failed: " + e.getMessage());
            }
        }
    }

    // ========================================================================
    // Launch / Attach (via Trace RMI launcher system)
    // ========================================================================

    @McpTool(path = "/debugger/launch_offers",
            description = "List available debugger launch/attach options for the current program")
    public Response listLaunchOffers(
            @Param(value = "program", defaultValue = "",
                    description = "Program to get offers for") String programName) {
        PluginTool tool = getDebuggerTool();
        if (tool == null) return noDebugger();

        TraceRmiLauncherService launcherSvc =
                tool.getService(TraceRmiLauncherService.class);
        if (launcherSvc == null) {
            return Response.err("Launcher service not available");
        }

        try {
            ghidra.program.model.listing.Program program =
                    programProvider.resolveProgram(programName);
            if (program == null) {
                return Response.err("No program available. Open a program first.");
            }

            var offers = launcherSvc.getOffers(program);
            List<Map<String, Object>> result = new ArrayList<>();
            for (var offer : offers) {
                Map<String, Object> info = new LinkedHashMap<>();
                info.put("title", offer.getTitle());
                info.put("description", offer.getDescription());
                info.put("icon", offer.getIcon() != null
                        ? offer.getIcon().toString() : null);
                info.put("config_name", offer.getConfigName());
                info.put("supports_image", offer.supportsImage());
                info.put("requires_image", offer.requiresImage());
                info.put("parameters", describeLaunchParameters(offer));
                result.add(info);
            }
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to list launch offers: " + e.getMessage());
        }
    }
}
