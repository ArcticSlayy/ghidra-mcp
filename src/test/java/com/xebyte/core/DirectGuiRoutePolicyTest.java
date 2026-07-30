package com.xebyte.core;

import junit.framework.TestCase;

import java.util.LinkedHashMap;
import java.util.Map;

public class DirectGuiRoutePolicyTest extends TestCase {

    public void testAbsentDryRunIsAllowed() {
        assertFalse(DirectGuiRoutePolicy.mustRejectDryRun(
            Map.of("program", "/Fixture/a.exe"), Map.of()));
    }

    public void testExplicitFalseValuesAreAllowed() {
        for (Object value : new Object[] {
                false, 0, 0.0d, "0", "false", "FALSE", "no", "off"}) {
            assertFalse("Expected explicit false value to be allowed: " + value,
                DirectGuiRoutePolicy.mustRejectDryRun(
                    Map.of("dry_run", value), Map.of()));
        }
    }

    public void testTrueValuesAreRejected() {
        for (Object value : new Object[] {
                true, 1, 1.0d, "1", "true", "TRUE", "yes", "on"}) {
            assertTrue("Expected true value to be rejected: " + value,
                DirectGuiRoutePolicy.mustRejectDryRun(
                    Map.of("dry_run", value), Map.of()));
        }
    }

    public void testMalformedPresentValuesAreRejected() {
        for (Object value : new Object[] {"", "tru", "preview", -1, 2}) {
            assertTrue("Expected malformed value to be rejected: " + value,
                DirectGuiRoutePolicy.mustRejectDryRun(
                    Map.of("dry_run", value), Map.of()));
        }
        Map<String, Object> nullBody = new LinkedHashMap<>();
        nullBody.put("dry_run", null);
        assertTrue(DirectGuiRoutePolicy.mustRejectDryRun(
            nullBody, Map.of()));
    }

    public void testQueryAndBodyConflictIsRejected() {
        assertTrue(DirectGuiRoutePolicy.mustRejectDryRun(
            Map.of("dry_run", false), Map.of("dry_run", "true")));
        assertTrue(DirectGuiRoutePolicy.mustRejectDryRun(
            Map.of("dry_run", true), Map.of("dry_run", "false")));
    }
}
