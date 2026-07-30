package com.xebyte.core;

import junit.framework.TestCase;

import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Program;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * Deterministic lifecycle tests for the process-scoped native debugger lane.
 * They do not start Ghidra or a target process. Instead they verify that the
 * exact session objects which would authorize a later detach remain available
 * across the same plugin-rebind transitions exercised by the HTTP lifecycle.
 */
public class DebuggerServiceLifecycleTest extends TestCase {

    @Override
    protected void setUp() {
        DebuggerService.resetNativeLifecycleForTests();
    }

    @Override
    protected void tearDown() {
        DebuggerService.resetNativeLifecycleForTests();
    }

    private static DebuggerService service() {
        return new DebuggerService(null, null, null);
    }

    public void testRunControlOutcomeUnknownResponseIsMachineReadable()
            throws Exception {
        Response response = DebuggerService.runControlOutcomeUnknown(
                "step_over", new Exception("completion timeout"));
        Map<String, Object> result =
                JsonHelper.parseJson(response.toJson());

        assertEquals("outcome_unknown", result.get("status"));
        assertEquals("step_over", result.get("action"));
        assertEquals(Boolean.TRUE, result.get("outcome_unknown"));
        assertEquals("unknown", result.get("action_dispatched"));
        assertEquals(Boolean.FALSE, result.get("retry_safe"));
        assertTrue(String.valueOf(result.get("error"))
                .contains("completion timeout"));
        assertTrue(String.valueOf(result.get("next_action"))
                .contains("never replay"));
    }

    public void testPluginClosePreservesExactSessionPendingCleanupAndLedger()
            throws Exception {
        DebuggerService oldRoute = service();
        DebuggerService replacementRoute = service();
        Map<String, Object> ledger = new LinkedHashMap<>();
        ledger.put("exact-breakpoint-token", new Object());
        LeaseProbe sessionProbe = new LeaseProbe();
        LeaseProbe pendingProbe = new LeaseProbe();
        DebuggerService.ProgramConsumerLease sessionLease =
                DebuggerService.ProgramConsumerLease.acquire(sessionProbe.program);
        DebuggerService.ProgramConsumerLease pendingLease =
                DebuggerService.ProgramConsumerLease.acquire(pendingProbe.program);
        Object session = newNativeSession(ledger, sessionProbe.program,
                sessionLease);
        Object pending = newPendingCleanup(pendingLease);
        setStaticField("nativeSession", session);
        setStaticField("pendingNativeCleanup", pending);

        oldRoute.onHostingPluginDisposed(replacementRoute);

        DebuggerService.NativeLifecycleSnapshot snapshot =
                DebuggerService.nativeLifecycleSnapshotForTests();
        assertSame("A replacement route must retain the exact session identity",
                session, snapshot.sessionIdentity());
        assertSame("Pending cleanup must not be dropped during route rebind",
                pending, snapshot.pendingCleanupIdentity());
        assertEquals("Closing a plugin must not mutate the exact breakpoint ledger",
                ledger, ownedBreakpointLedger(session));
        assertEquals("Handoff must keep the active Program lease", 0,
                sessionProbe.releaseCalls);
        assertEquals("Handoff must keep pending-cleanup Program lease", 0,
                pendingProbe.releaseCalls);
        assertEquals(1L, snapshot.generation());
        assertTrue(sessionLease.releaseOnce());
        assertTrue(pendingLease.releaseOnce());
    }

    public void testLastPluginCloseRetainsTargetOwnershipWithoutTargetAction()
            throws Exception {
        DebuggerService closingRoute = service();
        LeaseProbe probe = new LeaseProbe();
        DebuggerService.ProgramConsumerLease lease =
                DebuggerService.ProgramConsumerLease.acquire(probe.program);
        Object session = newNativeSession(new LinkedHashMap<>(), probe.program,
                lease);
        setStaticField("nativeSession", session);

        closingRoute.onHostingPluginDisposed(null);

        DebuggerService.NativeLifecycleSnapshot snapshot =
                DebuggerService.nativeLifecycleSnapshotForTests();
        assertSame("Last-window disposal must retain, not orphan, the session",
                session, snapshot.sessionIdentity());
        assertNull("Disposal cannot manufacture cleanup work", snapshot.pendingCleanupIdentity());
        assertFalse("Disposal must not start a detach action", snapshot.detachInProgress());
        assertEquals("Last-window disposal must retain the Program consumer", 0,
                probe.releaseCalls);
        assertTrue(lease.releaseOnce());
    }

    public void testAttachRaceSurvivesRebindAndBlocksDuplicateAttach()
            throws Exception {
        DebuggerService attachingRoute = service();
        DebuggerService replacementRoute = service();

        assertTrue("First route reserves the process-wide attach lane",
                DebuggerService.tryBeginNativeAttachLifecycle());
        attachingRoute.onHostingPluginDisposed(replacementRoute);

        DebuggerService.NativeLifecycleSnapshot duringHandoff =
                DebuggerService.nativeLifecycleSnapshotForTests();
        assertTrue("A rebind must retain the in-flight attach reservation",
                duringHandoff.attachInProgress());
        assertFalse("Replacement route must not duplicate the in-flight attach",
                DebuggerService.tryBeginNativeAttachLifecycle());

        // This is the same completion transition used by the launch future.
        DebuggerService.finishNativeAttachLifecycle();
        assertTrue("Replacement route can continue only after exact attach completion",
                DebuggerService.tryBeginNativeAttachLifecycle());
        DebuggerService.finishNativeAttachLifecycle();
    }

    public void testLateLauncherKeepsAttachLaneUntilExactFutureCompletes()
            throws Exception {
        DebuggerService route = service();
        assertTrue(DebuggerService.tryBeginNativeAttachLifecycle());
        CompletableFuture<Object> future = new CompletableFuture<>();
        Method retain = DebuggerService.class.getDeclaredMethod(
                "retainPendingNativeLaunch",
                ghidra.framework.plugintool.PluginTool.class,
                CompletableFuture.class, long.class, String.class,
                String.class, String.class);
        retain.setAccessible(true);
        retain.invoke(route, null, future, 4242L, "C:/fixture.exe",
                "start-id", "test deadline");

        assertNotNull("The exact launcher future must be process-owned",
                getStaticField("pendingNativeLaunch"));
        assertFalse("A pending launcher must block duplicate attach",
                DebuggerService.tryBeginNativeAttachLifecycle());

        future.complete(null);

        assertNull("Completion must clear only the exact pending future",
                getStaticField("pendingNativeLaunch"));
        assertFalse(DebuggerService.nativeLifecycleSnapshotForTests()
                .attachInProgress());
        assertTrue("A new attach is allowed only after exact completion",
                DebuggerService.tryBeginNativeAttachLifecycle());
        DebuggerService.finishNativeAttachLifecycle();
    }

    public void testPluginHandoffHasNoTargetActionSink() throws Exception {
        String source = Files.readString(Path.of("src", "main", "java",
                "com", "xebyte", "core", "DebuggerService.java"),
                StandardCharsets.UTF_8).replace("\r\n", "\n");
        int start = source.indexOf("public void onHostingPluginDisposed(");
        int end = source.indexOf("static boolean tryBeginNativeAttachLifecycle()",
                start);
        assertTrue("Handoff method must exist", start >= 0 && end > start);
        String handoff = source.substring(start, end);
        assertFalse("Window disposal must not initiate target-preserving detach",
                handoff.contains("safelyDetachAndCloseLaunchResult"));
        assertFalse("Window disposal must not invoke any debugger target action",
                handoff.contains("ActionName."));
        assertFalse("Window disposal must not close the launcher connection",
                handoff.contains("closeLaunchResult"));
        assertFalse("Window disposal must not mutate the exact breakpoint ledger",
                handoff.contains("removeOwnedBreakpoint"));
    }

    public void testLeaseUsesExactConsumerAndReleasesAtMostOnce()
            throws Exception {
        LeaseProbe probe = new LeaseProbe();
        DebuggerService.ProgramConsumerLease lease =
                DebuggerService.ProgramConsumerLease.acquire(probe.program);

        assertEquals(1, probe.addCalls);
        assertTrue("Lease must remain valid only while its exact token is used",
                lease.isHeldFor(probe.program));
        assertTrue(lease.releaseOnce());
        assertEquals(1, probe.releaseCalls);
        assertTrue("A second terminal path cannot release the consumer twice",
                lease.releaseOnce());
        assertEquals(1, probe.releaseCalls);
    }

    public void testPendingCleanupRetainsLeaseUntilConclusiveRelease()
            throws Exception {
        LeaseProbe probe = new LeaseProbe();
        DebuggerService.ProgramConsumerLease lease =
                DebuggerService.ProgramConsumerLease.acquire(probe.program);
        Object pending = newPendingCleanup(lease);
        setStaticField("pendingNativeCleanup", pending);

        service().onHostingPluginDisposed(null);
        assertEquals("Pending cleanup must retain the Program consumer", 0,
                probe.releaseCalls);
        assertTrue("Only conclusive cleanup may release the pending lease",
                lease.releaseOnce());
        assertEquals(1, probe.releaseCalls);
    }

    public void testConclusiveCleanupSavesDirtyProgramBeforeReleasingLease()
            throws Exception {
        LeaseProbe probe = new LeaseProbe();
        probe.changed = true;
        probe.canSave = true;
        DebuggerService.ProgramConsumerLease lease =
                DebuggerService.ProgramConsumerLease.acquire(probe.program);

        assertTrue(lease.saveAndReleaseAfterConclusiveCleanup());
        assertEquals("Dirty breakpoint cleanup must be persisted first", 1,
                probe.saveCalls);
        assertEquals("Lease is released only after the durable save", 1,
                probe.releaseCalls);
        assertTrue(lease.isReleased());
    }

    public void testUnsaveableDirtyProgramRetainsLeaseAndDoesNotRelease()
            throws Exception {
        LeaseProbe probe = new LeaseProbe();
        probe.changed = true;
        probe.canSave = false;
        DebuggerService.ProgramConsumerLease lease =
                DebuggerService.ProgramConsumerLease.acquire(probe.program);

        assertFalse(lease.saveAndReleaseAfterConclusiveCleanup());
        assertEquals(0, probe.saveCalls);
        assertEquals("Unable to prove durable cleanup must retain the lease", 0,
                probe.releaseCalls);
        assertTrue(lease.isHeldFor(probe.program));
        // The test owns the remaining consumer; switch to a clean state so
        // its explicit teardown release is not a second production action.
        probe.changed = false;
        assertTrue(lease.releaseOnce());
    }

    public void testClosedOrRejectedProgramCannotPublishLease()
            throws Exception {
        LeaseProbe rejected = new LeaseProbe();
        rejected.acceptAdds = false;
        try {
            DebuggerService.ProgramConsumerLease.acquire(rejected.program);
            fail("addConsumer=false must refuse session publication");
        } catch (IllegalStateException expected) {
            // Expected: there is no consumer to clean up.
        }
        assertEquals(1, rejected.addCalls);
        assertEquals(0, rejected.releaseCalls);

        LeaseProbe closed = new LeaseProbe();
        closed.closed = true;
        try {
            DebuggerService.ProgramConsumerLease.acquire(closed.program);
            fail("A closed Program must refuse session publication");
        } catch (IllegalStateException expected) {
            // Expected before addConsumer is attempted.
        }
        assertEquals(0, closed.addCalls);
        assertEquals(0, closed.releaseCalls);
    }

    public void testLeaseReleaseExceptionIsTerminalAndNotRetried()
            throws Exception {
        LeaseProbe probe = new LeaseProbe();
        probe.releaseThrows = true;
        DebuggerService.ProgramConsumerLease lease =
                DebuggerService.ProgramConsumerLease.acquire(probe.program);

        assertFalse(lease.saveAndReleaseAfterConclusiveCleanup());
        assertEquals(1, probe.releaseCalls);
        assertFalse("A failed release cannot be claimed as complete",
                lease.isReleased());
        assertFalse("A second release attempt could double-release a consumer",
                lease.saveAndReleaseAfterConclusiveCleanup());
        assertEquals(1, probe.releaseCalls);
    }

    public void testFalseOrThrowingTargetProofKeepsLeaseAndSession()
            throws Exception {
        LeaseProbe probe = new LeaseProbe();
        DebuggerService.ProgramConsumerLease lease =
                DebuggerService.ProgramConsumerLease.acquire(probe.program);
        Object session = newNativeSession(new LinkedHashMap<>(), probe.program,
                lease);
        setStaticField("nativeSession", session);
        DebuggerService service = service();

        assertFalse(service.proveTargetPreservedThenReleaseProgramLease(
                () -> false, lease));
        assertSame("False target proof must leave session ownership intact",
                session, DebuggerService.nativeLifecycleSnapshotForTests()
                        .sessionIdentity());
        assertEquals(0, probe.releaseCalls);

        assertFalse(service.proveTargetPreservedThenReleaseProgramLease(
                () -> { throw new IllegalStateException("probe failed"); }, lease));
        assertSame("Throwing target proof must leave session ownership intact",
                session, DebuggerService.nativeLifecycleSnapshotForTests()
                        .sessionIdentity());
        assertEquals(0, probe.releaseCalls);
        assertTrue(lease.isHeldFor(probe.program));
        assertTrue(lease.releaseOnce());
    }

    public void testEndpointDeadlineCutoffsAreAbsoluteMonotonicTimes()
            throws Exception {
        Class<?> type = Class.forName(
                "com.xebyte.core.DebuggerService$NativeEndpointDeadline");
        Method attach = type.getDeclaredMethod("attach", int.class);
        Method workCutoff = type.getDeclaredMethod(
                "cutoffNanosBeforeCleanup", String.class);
        Method fullCutoff = type.getDeclaredMethod(
                "cutoffNanos", String.class);
        attach.setAccessible(true);
        workCutoff.setAccessible(true);
        fullCutoff.setAccessible(true);

        long before = System.nanoTime();
        Object deadline = attach.invoke(null, 1);
        long work = (long) workCutoff.invoke(deadline, "test work");
        long full = (long) fullCutoff.invoke(deadline, "test cleanup");

        assertTrue("A polling cutoff must be an absolute future nanoTime",
                work > before);
        assertTrue("The full endpoint cutoff must follow the work cutoff",
                full > work);
        assertEquals("Attach reserves exactly 30 seconds for cleanup",
                TimeUnit.SECONDS.toNanos(30), full - work);
    }

    public void testQueuedProgramHandoffRechecksDeadlineBeforeMutation()
            throws Exception {
        String source = Files.readString(Path.of("src", "main", "java",
                "com", "xebyte", "core", "DebuggerService.java"),
                StandardCharsets.UTF_8).replace("\r\n", "\n");
        int start = source.indexOf(
                "private void openExactProgramInDebuggerToolWithinDeadline(");
        int end = source.indexOf(
                "private MappedAttachLocation waitForExactStaticMapping(",
                start);
        assertTrue("Bounded exact Program handoff must exist",
                start >= 0 && end > start);
        String handoff = source.substring(start, end);
        int queued = handoff.indexOf("SwingUtilities.invokeLater(() ->");
        int executionDeadline = handoff.indexOf(
                "queued exact Program handoff execution", queued);
        int mutation = handoff.indexOf(
                "openExactProgramInDebuggerTool(ownerTool, program)",
                queued);
        assertTrue("Queued EDT work must re-check the shared deadline before " +
                        "mutating ProgramManager",
                queued >= 0 && executionDeadline > queued &&
                        mutation > executionDeadline);
    }

    private static Object newNativeSession(Map<String, Object> ledger,
            Program program, DebuggerService.ProgramConsumerLease lease)
            throws Exception {
        Class<?> type = Class.forName(
                "com.xebyte.core.DebuggerService$NativeDebuggerSession");
        Constructor<?> constructor = type.getDeclaredConstructors()[0];
        constructor.setAccessible(true);
        return constructor.newInstance(
                "ghidra-tracermi-dbgeng", null, null, "fixture.trace",
                0L, 4242L, "C:/fixture.exe", "start-id", program, lease,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "DbgRoot.Sessions[0].Processes[4242]", "module", "owner",
                ledger, null);
    }

    private static Object newPendingCleanup(
            DebuggerService.ProgramConsumerLease lease) throws Exception {
        Class<?> type = Class.forName(
                "com.xebyte.core.DebuggerService$PendingNativeCleanup");
        Constructor<?> constructor = type.getDeclaredConstructors()[0];
        constructor.setAccessible(true);
        return constructor.newInstance(
                null, null, 4242L, "C:/fixture.exe", "start-id", lease,
                "race");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> ownedBreakpointLedger(Object session)
            throws Exception {
        Method accessor = session.getClass().getDeclaredMethod("ownedBreakpoints");
        accessor.setAccessible(true);
        return (Map<String, Object>) accessor.invoke(session);
    }

    private static void setStaticField(String name, Object value)
            throws Exception {
        Field field = DebuggerService.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(null, value);
    }

    private static Object getStaticField(String name) throws Exception {
        Field field = DebuggerService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(null);
    }

    private static final class LeaseProbe {
        private final Set<Object> consumers = Collections.newSetFromMap(
                new IdentityHashMap<>());
        private boolean closed;
        private int addCalls;
        private int releaseCalls;
        private boolean changed;
        private boolean canSave;
        private int saveCalls;
        private boolean acceptAdds = true;
        private boolean releaseThrows;
        private final DomainFile domainFile = (DomainFile) Proxy.newProxyInstance(
                DomainFile.class.getClassLoader(),
                new Class<?>[]{DomainFile.class}, (proxy, method, args) -> {
                    if ("save".equals(method.getName())) {
                        saveCalls++;
                        changed = false;
                        return null;
                    }
                    if ("toString".equals(method.getName())) {
                        return "LeaseProbeDomainFile";
                    }
                    return defaultValue(method.getReturnType());
                });
        private final Program program = (Program) Proxy.newProxyInstance(
                Program.class.getClassLoader(), new Class<?>[]{Program.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "isClosed":
                            return closed;
                        case "addConsumer":
                            addCalls++;
                            if (closed || !acceptAdds) return false;
                            consumers.add(args[0]);
                            return true;
                        case "isUsedBy":
                            return !closed && consumers.contains(args[0]);
                        case "isChanged":
                            return changed;
                        case "canSave":
                            return canSave;
                        case "getDomainFile":
                            return domainFile;
                        case "release":
                            releaseCalls++;
                            if (releaseThrows) {
                                throw new IllegalStateException("release failed");
                            }
                            if (!consumers.remove(args[0])) {
                                throw new IllegalStateException(
                                        "unknown consumer");
                            }
                            if (consumers.isEmpty()) closed = true;
                            return null;
                        case "toString":
                            return "LeaseProbeProgram";
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "equals":
                            return proxy == args[0];
                        default:
                            return defaultValue(method.getReturnType());
                    }
                });

        private static Object defaultValue(Class<?> type) {
            if (!type.isPrimitive()) return null;
            if (type == boolean.class) return false;
            if (type == byte.class) return (byte) 0;
            if (type == short.class) return (short) 0;
            if (type == int.class) return 0;
            if (type == long.class) return 0L;
            if (type == float.class) return 0f;
            if (type == double.class) return 0d;
            if (type == char.class) return '\0';
            return null;
        }
    }
}
