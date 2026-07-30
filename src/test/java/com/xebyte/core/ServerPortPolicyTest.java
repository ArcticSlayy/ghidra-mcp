package com.xebyte.core;

import junit.framework.TestCase;

public class ServerPortPolicyTest extends TestCase {

    public void testToolOptionRetainsBoundedFallbackRange() {
        ServerPortPolicy.Selection selection =
                ServerPortPolicy.resolve(null, 8089);

        assertEquals(8089, selection.port());
        assertFalse(selection.strict());
        assertEquals("Tool Options", selection.source());
        assertEquals(
                8104,
                ServerPortPolicy.fallbackEnd(
                        selection, 16));
    }

    public void testJvmPropertyIsStrictAndOverridesToolOption() {
        ServerPortPolicy.Selection selection =
                ServerPortPolicy.resolve(
                        " 18089 ", 8089);

        assertEquals(18089, selection.port());
        assertTrue(selection.strict());
        assertEquals(
                "JVM property ghidra.mcp.port",
                selection.source());
        assertEquals(
                18089,
                ServerPortPolicy.fallbackEnd(
                        selection, 16));
    }

    public void testFallbackNeverOverflowsTcpPortRange() {
        ServerPortPolicy.Selection selection =
                ServerPortPolicy.resolve(null, 65535);
        assertEquals(
                65535,
                ServerPortPolicy.fallbackEnd(
                        selection, 16));
    }

    public void testInvalidPropertyFailsClosed() {
        assertInvalid("", 8089);
        assertInvalid("   ", 8089);
        assertInvalid("not-a-port", 8089);
        assertInvalid("0", 8089);
        assertInvalid("1023", 8089);
        assertInvalid("65536", 8089);
    }

    public void testInvalidToolOptionFailsClosed() {
        assertInvalid(null, 0);
        assertInvalid(null, 70000);
    }

    private static void assertInvalid(
            String property, int optionPort) {
        try {
            ServerPortPolicy.resolve(
                    property, optionPort);
            fail("Expected invalid port to fail closed");
        } catch (IllegalArgumentException expected) {
            assertNotNull(expected.getMessage());
        }
    }
}
