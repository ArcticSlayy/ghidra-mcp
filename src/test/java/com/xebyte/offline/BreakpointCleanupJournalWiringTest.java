package com.xebyte.offline;

import junit.framework.TestCase;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Source-level safety contract for the native breakpoint cleanup action
 * journal. The real TraceRMI services are supplied by Ghidra, so these tests
 * pin the no-replay ordering without replacing the target-side service with a
 * mock that cannot model an outcome-unknown delete.
 */
public class BreakpointCleanupJournalWiringTest extends TestCase {

    private static String source() throws IOException {
        Path path = Paths.get("src", "main", "java", "com", "xebyte", "core",
                "DebuggerService.java");
        return new String(Files.readAllBytes(path), StandardCharsets.UTF_8)
                .replace("\r\n", "\n");
    }

    private static String body(String src, String signature, String nextSignature) {
        int start = src.indexOf(signature);
        assertTrue("Missing source anchor: " + signature, start >= 0);
        int end = src.indexOf(nextSignature, start + signature.length());
        assertTrue("Missing end anchor: " + nextSignature, end > start);
        return src.substring(start, end);
    }

    private static int count(String text, String needle) {
        int count = 0;
        int offset = 0;
        while ((offset = text.indexOf(needle, offset)) >= 0) {
            count++;
            offset += needle.length();
        }
        return count;
    }

    public void testPhysicalDeletionIsJournaledBeforeTheOnlyDispatchAndNeverReplayed()
            throws IOException {
        String src = source();
        String cleanup = body(src,
                "private BreakpointCleanupReceipt removeOwnedBreakpointArtifacts(\n" +
                        "            NativeDebuggerSession session,\n" +
                        "            OwnedBreakpointArtifacts owned,\n" +
                        "            DebuggerLogicalBreakpointService bpSvc,\n" +
                        "            NativeEndpointDeadline deadline)",
                "/** Per-action budget for breakpoint endpoints");

        int begin = cleanup.indexOf("cleanupState.beginPhysicalDelete()");
        int dispatch = cleanup.indexOf("bpSvc.deleteLocs(");
        int record = cleanup.indexOf("cleanupState.recordPhysicalDeleteFuture(");
        int observe = cleanup.indexOf("cleanupState.markPhysicalDeleteObserved()");
        assertTrue("The physical action must first enter its journal dispatch phase",
                begin >= 0);
        assertTrue("The exact physical delete must be dispatched only after journaling starts",
                dispatch > begin);
        assertTrue("The returned future must be recorded before cleanup observes absence",
                record > dispatch && observe > record);
        assertEquals("One cleanup invocation must have exactly one physical delete sink",
                1, count(cleanup, "bpSvc.deleteLocs("));
        assertTrue("A previous dispatched or observed physical delete must reject replay",
                src.contains("Physical breakpoint deletion was already dispatched or observed"));
        assertTrue("An outcome-unknown delete must preserve artifacts instead of replaying",
                cleanup.contains("refusing to replay it"));
    }

    public void testBookmarkDeleteWaitsForPhysicalAbsenceAndLedgerClearIsLast()
            throws IOException {
        String src = source();
        String cleanup = body(src,
                "private BreakpointCleanupReceipt removeOwnedBreakpointArtifacts(\n" +
                        "            NativeDebuggerSession session,\n" +
                        "            OwnedBreakpointArtifacts owned,\n" +
                        "            DebuggerLogicalBreakpointService bpSvc,\n" +
                        "            NativeEndpointDeadline deadline)",
                "/** Per-action budget for breakpoint endpoints");
        String remove = body(src,
                "public Response removeBreakpoint(",
                "@McpTool(path = \"/debugger/list_breakpoints\"");

        int physicalObserved = cleanup.indexOf("cleanupState.markPhysicalDeleteObserved()");
        int beginBookmark = cleanup.indexOf("cleanupState.beginBookmarkDelete(");
        int removeBookmark = cleanup.indexOf("removeBookmarkByExactIdentity(");
        int stableAbsence = cleanup.indexOf("waitForStableBreakpointCleanupAbsence(");
        int complete = cleanup.indexOf("cleanupState.markComplete()");
        assertTrue("Bookmark deletion must start only after physical deletion is observed",
                beginBookmark > physicalObserved);
        assertTrue("Exact bookmark removal must follow its own journal dispatch phase",
                removeBookmark > beginBookmark);
        assertTrue("The journal may complete only after repeated settled absence",
                stableAbsence > removeBookmark && complete > stableAbsence);
        assertTrue("An unresolved bookmark delete must reject replay",
                cleanup.contains("recorded bookmark deletion outcome is unresolved; refusing to replay it"));

        int invokeCleanup = remove.indexOf("removeOwnedBreakpointArtifacts(");
        int clearLedger = remove.indexOf("ctx.session.ownedBreakpoints().remove(ledgerKey);");
        int failure = remove.indexOf("Failed to remove exact MCP-owned breakpoint artifacts; ledger retained:");
        assertTrue("The route may clear the ledger only after successful cleanup returns",
                invokeCleanup >= 0 && clearLedger > invokeCleanup);
        assertTrue("The failure route must explicitly retain the action journal",
                failure >= 0 && failure > clearLedger);
    }
}
