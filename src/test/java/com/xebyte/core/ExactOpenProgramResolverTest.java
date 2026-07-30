package com.xebyte.core;

import ghidra.app.services.ProgramManager;
import ghidra.framework.model.DomainFile;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import junit.framework.TestCase;

import java.util.List;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class ExactOpenProgramResolverTest extends TestCase {

    public void testRequiresSelectorAndRejectsUnknownPartialOrCaseMismatch() {
        Program program = program("fixture.exe", "/Qualification/fixture.exe");
        List<ExactOpenProgramResolver.Candidate> candidates =
            List.of(candidate(program));

        assertTrue(ExactOpenProgramResolver.resolve("", candidates).hasError());
        assertTrue(ExactOpenProgramResolver.resolve("fixture", candidates).hasError());
        assertTrue(ExactOpenProgramResolver.resolve("FIXTURE.EXE", candidates).hasError());
        assertTrue(ExactOpenProgramResolver.resolve(
            "/Qualification/FIXTURE.EXE", candidates).hasError());
        assertTrue(ExactOpenProgramResolver.resolve(
            "/Other/fixture.exe", candidates).hasError());
    }

    public void testUniqueExactNameAndFullPathResolve() {
        Program program = program("fixture.exe", "/Qualification/fixture.exe");
        List<ExactOpenProgramResolver.Candidate> candidates =
            List.of(candidate(program));

        ExactOpenProgramResolver.Selection byName =
            ExactOpenProgramResolver.resolve("fixture.exe", candidates);
        ExactOpenProgramResolver.Selection byPath =
            ExactOpenProgramResolver.resolve(
                "/Qualification/fixture.exe", candidates);

        assertSame(program, byName.program());
        assertSame(program, byPath.program());
        assertEquals("/Qualification/fixture.exe",
            byName.canonicalSelector());
    }

    public void testDuplicateExactNamesAreAmbiguousButPathIsUnique() {
        Program first = program("fixture.exe", "/A/fixture.exe");
        Program second = program("fixture.exe", "/B/fixture.exe");
        List<ExactOpenProgramResolver.Candidate> candidates =
            List.of(candidate(first), candidate(second));

        assertTrue(ExactOpenProgramResolver.resolve(
            "fixture.exe", candidates).hasError());
        assertSame(second, ExactOpenProgramResolver.resolve(
            "/B/fixture.exe", candidates).program());
    }

    public void testSameProgramInMultipleManagersIsIdentityDeduped() {
        Program program = program("fixture.exe", "/A/fixture.exe");
        List<ExactOpenProgramResolver.Candidate> candidates =
            List.of(candidate(program), candidate(program));

        assertSame(program, ExactOpenProgramResolver.resolve(
            "fixture.exe", candidates).program());
    }

    public void testClosedProgramIsRejected() {
        Program program = program("fixture.exe", "/A/fixture.exe");
        when(program.isClosed()).thenReturn(true);

        assertTrue(ExactOpenProgramResolver.resolve(
            "fixture.exe", List.of(candidate(program))).hasError());
    }

    private static ExactOpenProgramResolver.Candidate candidate(
            Program program) {
        return new ExactOpenProgramResolver.Candidate(
            program, mock(PluginTool.class), mock(ProgramManager.class));
    }

    private static Program program(String name, String path) {
        Program program = mock(Program.class);
        DomainFile domainFile = mock(DomainFile.class);
        when(program.getName()).thenReturn(name);
        when(program.getDomainFile()).thenReturn(domainFile);
        when(domainFile.getPathname()).thenReturn(path);
        when(program.isClosed()).thenReturn(false);
        return program;
    }
}
