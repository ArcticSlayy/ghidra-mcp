package com.xebyte.core;

import ghidra.framework.model.DomainFile;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class FrontEndProgramProviderExactPinTest extends TestCase {

    public void testPinReturnsOnlyExactIdentityAndRestoresAfterScope()
            throws Exception {
        PluginTool tool = mock(PluginTool.class);
        Program program = mock(Program.class);
        DomainFile domainFile = mock(DomainFile.class);
        when(program.getName()).thenReturn("fixture.exe");
        when(program.getDomainFile()).thenReturn(domainFile);
        when(domainFile.getPathname()).thenReturn(
            "/Qualification/fixture.exe");
        when(program.isClosed()).thenReturn(false);

        FrontEndProgramProvider provider =
            new FrontEndProgramProvider(tool, this);
        try (AutoCloseable ignored =
                provider.pinExactProgram(program)) {
            assertSame(program, provider.getCurrentProgram());
            assertSame(program, provider.getProgram("fixture.exe"));
            assertSame(program, provider.getProgram(
                "/Qualification/fixture.exe"));
            assertNull(provider.getProgram("fixture"));
            assertNull(provider.getProgram("FIXTURE.EXE"));
            assertNull(provider.getProgram("/Other/fixture.exe"));
        }

        assertNull(provider.getCurrentProgram());
    }

    public void testPinnedProgramClosingFailsClosed() throws Exception {
        PluginTool tool = mock(PluginTool.class);
        Program program = mock(Program.class);
        DomainFile domainFile = mock(DomainFile.class);
        when(program.getName()).thenReturn("fixture.exe");
        when(program.getDomainFile()).thenReturn(domainFile);
        when(domainFile.getPathname()).thenReturn(
            "/Qualification/fixture.exe");
        when(program.isClosed()).thenReturn(false);

        FrontEndProgramProvider provider =
            new FrontEndProgramProvider(tool, this);
        try (AutoCloseable ignored =
                provider.pinExactProgram(program)) {
            when(program.isClosed()).thenReturn(true);
            assertNull(provider.getCurrentProgram());
            assertNull(provider.getProgram(
                "/Qualification/fixture.exe"));
        }
    }
}
