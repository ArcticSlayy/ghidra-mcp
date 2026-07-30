package com.xebyte.core;

import junit.framework.TestCase;

import java.nio.file.Files;
import java.nio.file.Path;

/** Regression coverage for Ghidra's Windows-style Program executable path. */
public class DebuggerServicePathIdentityTest extends TestCase {

    public void testWindowsGhidraLeadingSlashMatchesNativeBackslashPath()
            throws Exception {
        Path image = Files.createTempFile("GhidraDebuggerFixture", ".exe")
                .toRealPath();
        try {
            String nativePath = image.toString();
            String ghidraPath = "/" + nativePath.replace('\\', '/');

            assertTrue(DebuggerService.executablePathsMatch(
                    nativePath, ghidraPath, true));
        } finally {
            Files.deleteIfExists(image);
        }
    }

    public void testWindowsDifferentExecutablePathsDoNotMatch()
            throws Exception {
        Path expected = Files.createTempFile("GhidraDebuggerFixtureExpected", ".exe")
                .toRealPath();
        Path different = Files.createTempFile("GhidraDebuggerFixtureDifferent", ".exe")
                .toRealPath();
        try {
            assertFalse(DebuggerService.executablePathsMatch(
                    expected.toString(), "/" + different.toString().replace('\\', '/'),
                    true));
        } finally {
            Files.deleteIfExists(expected);
            Files.deleteIfExists(different);
        }
    }

    public void testGhidraLeadingSlashRequiresExactExistingModuleImage()
            throws Exception {
        Path image = Files.createTempFile("GhidraDebuggerFixtureModule", ".exe")
                .toRealPath();
        Path missing = Files.createTempFile(
                "GhidraDebuggerFixtureMissing", ".exe").toRealPath();
        Files.delete(missing);
        try {
            String ghidraPath = "/" + image.toString().replace('\\', '/');
            assertEquals(image, DebuggerService.requireLocalModuleImage(
                    ghidraPath, "program executable"));

            try {
                DebuggerService.requireLocalModuleImage(
                        "/" + missing.toString().replace('\\', '/'),
                        "program executable");
                fail("A missing Ghidra executable path must be rejected");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains(
                        "absolute existing regular file"));
            }
        } finally {
            Files.deleteIfExists(image);
            Files.deleteIfExists(missing);
        }
    }

    public void testNonWindowsComparisonDoesNotFoldCase() {
        assertFalse(DebuggerService.executablePathsMatch(
                "C:/fixture/GhidraDebuggerFixture.exe",
                "c:/fixture/GhidraDebuggerFixture.exe", false));
    }
}
