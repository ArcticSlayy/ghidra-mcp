package com.xebyte.core;

import ghidra.app.services.ProgramManager;
import ghidra.framework.model.DomainFile;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;

/**
 * Resolves one exact, already-open GUI Program without fuzzy lookup or
 * project auto-opening.
 */
public final class ExactOpenProgramResolver {

    private ExactOpenProgramResolver() {
    }

    public record Candidate(
            Program program,
            PluginTool tool,
            ProgramManager programManager) {
    }

    public record Selection(
            Program program,
            PluginTool tool,
            ProgramManager programManager,
            String canonicalSelector,
            String error) {
        public boolean hasError() {
            return error != null;
        }

        public String errorJson() {
            return error == null
                ? null
                : "{\"error\": \"" + ServiceUtils.escapeJson(error) + "\"}";
        }
    }

    public static Selection resolve(
            String selector, List<Candidate> candidates) {
        String requested = selector != null ? selector.trim() : "";
        if (requested.isEmpty()) {
            return error("program parameter is required");
        }

        List<Candidate> exactPathMatches = exactMatches(
            requested, candidates, true);
        List<Candidate> matches = exactPathMatches.isEmpty()
            ? exactMatches(requested, candidates, false)
            : exactPathMatches;
        if (matches.isEmpty()) {
            return error(
                "Program selector did not match an exact open CodeBrowser "
                    + "program: " + requested);
        }
        if (matches.size() > 1) {
            return error(
                "Program selector is ambiguous; use the full project path: "
                    + requested);
        }

        Candidate selected = matches.get(0);
        Program program = selected.program();
        DomainFile domainFile = program.getDomainFile();
        String canonicalSelector = domainFile != null
                && domainFile.getPathname() != null
                && !domainFile.getPathname().isBlank()
            ? domainFile.getPathname()
            : program.getName();
        return new Selection(
            program,
            selected.tool(),
            selected.programManager(),
            canonicalSelector,
            null);
    }

    private static List<Candidate> exactMatches(
            String requested, List<Candidate> candidates, boolean byPath) {
        List<Candidate> matches = new ArrayList<>();
        Set<Program> seen =
            Collections.newSetFromMap(new IdentityHashMap<>());
        if (candidates == null) {
            return matches;
        }
        for (Candidate candidate : candidates) {
            if (candidate == null || candidate.program() == null) {
                continue;
            }
            Program program = candidate.program();
            if (program.isClosed()) {
                continue;
            }
            DomainFile domainFile = program.getDomainFile();
            String value = byPath
                ? (domainFile != null ? domainFile.getPathname() : null)
                : program.getName();
            if (requested.equals(value) && seen.add(program)) {
                matches.add(candidate);
            }
        }
        return matches;
    }

    private static Selection error(String message) {
        return new Selection(null, null, null, null, message);
    }
}
