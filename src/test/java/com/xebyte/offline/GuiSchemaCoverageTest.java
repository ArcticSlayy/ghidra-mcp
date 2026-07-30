package com.xebyte.offline;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.xebyte.GhidraMCPPlugin;
import com.xebyte.core.AnnotationScanner;
import com.xebyte.core.GuiRouteCatalog;
import com.xebyte.core.ProgramProvider;
import junit.framework.TestCase;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Pins the strict GUI {@code /mcp/schema} contract.
 *
 * <p>The GUI process keeps several legacy HTTP contexts for compatibility,
 * but they are intentionally not dynamic MCP tools when they can exit Ghidra,
 * switch a project, handle credentials, or administer repositories. Headless
 * routes are likewise absent. This fixture scans the same services as
 * {@code GhidraMCPPlugin} and then compares the complete descriptor set to
 * the explicit direct-GUI allowlist.</p>
 */
public class GuiSchemaCoverageTest extends TestCase {

    private static final Map<String, ExpectedRoute> SAFE_MANUAL_ROUTES = safeManualRoutes();

    private static final Set<String> HEADLESS_ONLY_ROUTES = Set.of(
        "/archive_project",
        "/checkin_program",
        "/close_project",
        "/configure_analyzer",
        "/create_project",
        "/delete_project",
        "/export_program",
        "/get_project_info",
        "/health",
        "/import_program",
        "/list_projects",
        "/load_program",
        "/load_program_from_project",
        "/move_file",
        "/move_folder",
        "/restore_project"
    );

    private static final Set<String> STRICT_UNSAFE_OR_STALE_ROUTES = Set.of(
        "/exit_ghidra",
        "/mcp/schema",
        "/open_project",
        "/server/admin/set_permissions",
        "/server/admin/terminate_all_checkouts",
        "/server/admin/terminate_checkout",
        "/server/admin/users",
        "/server/authenticate",
        "/server/checkouts",
        "/server/connect",
        "/server/disconnect",
        "/server/repositories",
        "/server/repository/create",
        "/server/repository/file",
        "/server/repository/files",
        "/server/status",
        "/server/version_control/add",
        "/server/version_control/checkin",
        "/server/version_control/checkout",
        "/server/version_control/undo_checkout",
        "/server/version_history"
    );

    private AnnotationScanner scanner;
    private List<AnnotationScanner.ToolDescriptor> liveGuiDescriptors;

    @Override
    protected void setUp() {
        ProgramProvider provider = ServiceFactory.stubProvider();
        scanner = new AnnotationScanner(provider, ServiceFactory.buildGuiServices());
        liveGuiDescriptors = GhidraMCPPlugin.composeGuiSchemaDescriptors(
            scanner.getDescriptors(), GuiRouteCatalog.safeSchemaDescriptors());
    }

    public void testLiveGuiSchemaExactlyMatchesCallableGuiRouteSet() {
        Set<String> expected = new LinkedHashSet<>();
        for (AnnotationScanner.ToolDescriptor descriptor : scanner.getDescriptors()) {
            expected.add(descriptor.path());
        }
        expected.addAll(SAFE_MANUAL_ROUTES.keySet());

        Set<String> actual = paths(liveGuiDescriptors);
        assertEquals("The strict GUI schema must contain 226 annotated tools plus exactly "
            + "13 approved direct GUI routes", 239, liveGuiDescriptors.size());
        assertEquals("Live GUI descriptor paths drifted from the callable GUI route set",
            expected, actual);
        assertEquals("Expected 13 direct GUI routes on the explicit allowlist",
            13, SAFE_MANUAL_ROUTES.size());
        assertEquals("All native debugger routes must remain exposed", 22,
            liveGuiDescriptors.stream().filter(d -> "debugger".equals(d.category())).count());
    }

    public void testDirectGuiDescriptorsHaveExactBridgeMetadata() {
        Map<String, AnnotationScanner.ToolDescriptor> actual = byPath(liveGuiDescriptors);
        for (Map.Entry<String, ExpectedRoute> entry : SAFE_MANUAL_ROUTES.entrySet()) {
            String path = entry.getKey();
            ExpectedRoute expected = entry.getValue();
            AnnotationScanner.ToolDescriptor descriptor = actual.get(path);
            assertNotNull("Allowlisted GUI route missing from schema: " + path, descriptor);
            assertEquals(path + " method", expected.method, descriptor.method());
            assertEquals(path + " category", expected.category, descriptor.category());
            assertEquals(path + " tool name", path.substring(1).replace('/', '_'),
                descriptor.toolName());
            assertEquals(path + " description", expected.description, descriptor.description());
            assertEquals(path + " parameter names", expected.paramNames,
                descriptor.params().stream().map(AnnotationScanner.ParamDescriptor::name).toList());
        }
    }

    public void testSchemaJsonCarriesTheSamePathsAndCount() {
        String schema = AnnotationScanner.generateSchema(liveGuiDescriptors);
        JsonObject root = new Gson().fromJson(schema, JsonObject.class);
        JsonArray tools = root.getAsJsonArray("tools");
        assertEquals(239, root.get("count").getAsInt());
        assertEquals(239, tools.size());

        Set<String> serializedPaths = new LinkedHashSet<>();
        for (JsonElement element : tools) {
            JsonObject tool = element.getAsJsonObject();
            serializedPaths.add(tool.get("path").getAsString());
        }
        assertEquals(paths(liveGuiDescriptors), serializedPaths);
    }

    public void testDirectGuiMutationRoutesRequireExplicitProgramBodySelector() {
        Map<String, AnnotationScanner.ToolDescriptor> actual = byPath(liveGuiDescriptors);
        for (String path : List.of(
                "/batch_apply_documentation",
                "/batch_set_variable_types")) {
            AnnotationScanner.ToolDescriptor descriptor = actual.get(path);
            assertNotNull("Mutation route missing from GUI schema: " + path, descriptor);
            AnnotationScanner.ParamDescriptor program = descriptor.params().stream()
                .filter(param -> "program".equals(param.name()))
                .findFirst()
                .orElse(null);
            assertNotNull(path + " must publish an explicit program selector", program);
            assertEquals(path + " program selector source", "body", program.source());
            assertFalse(path + " program selector must be required", program.optional());
        }
    }

    public void testHeadlessAndStrictUnsafeRoutesAreAbsent() {
        Set<String> actual = paths(liveGuiDescriptors);
        assertEquals("Headless-only catalog set changed; review GUI exposure deliberately", 16,
            HEADLESS_ONLY_ROUTES.size());
        assertEquals("Strictly unsafe/stale GUI catalog set changed; review MCP exposure deliberately", 21,
            STRICT_UNSAFE_OR_STALE_ROUTES.size());
        assertTrue("Headless-only routes leaked into GUI schema: "
            + intersection(actual, HEADLESS_ONLY_ROUTES),
            intersection(actual, HEADLESS_ONLY_ROUTES).isEmpty());
        assertTrue("Strictly unsafe/stale routes leaked into GUI schema: "
            + intersection(actual, STRICT_UNSAFE_OR_STALE_ROUTES),
            intersection(actual, STRICT_UNSAFE_OR_STALE_ROUTES).isEmpty());
        assertFalse("Discovery bootstrap must not become a dynamic MCP tool",
            actual.contains("/mcp/instance_info"));
    }

    private static Map<String, ExpectedRoute> safeManualRoutes() {
        Map<String, ExpectedRoute> routes = new LinkedHashMap<>();
        route(routes, "/batch_apply_documentation", "POST", "analysis",
            "Apply selected documentation updates to one function in an explicitly selected GUI program.",
            "program", "address", "name", "prototype", "calling_convention", "variable_types",
            "variable_renames", "plate_comment", "decompiler_comments",
            "disassembly_comments", "goto", "score");
        route(routes, "/batch_set_variable_types", "POST", "datatype",
            "Set several local-variable types in one function in an explicitly selected GUI program.",
            "program", "function_address", "variable_types");
        route(routes, "/check_connection", "GET", "utility",
            "Check that the GUI plugin HTTP service is reachable.");
        route(routes, "/get_current_address", "GET", "getter",
            "Get the current CodeBrowser cursor address.");
        route(routes, "/get_current_function", "GET", "getter",
            "Get the function at the current CodeBrowser cursor.");
        route(routes, "/get_current_selection", "GET", "getter",
            "Get the highlighted address ranges in the CodeBrowser listing.");
        route(routes, "/get_data_type_size", "GET", "datatype",
            "Get the size in bytes of a data type in the active GUI program.", "type_name");
        route(routes, "/get_version", "GET", "utility",
            "Get the GUI plugin version and live tool count.");
        route(routes, "/mcp/health", "GET", "utility",
            "Get HTTP worker-pool, uptime, request, and memory health metrics.");
        route(routes, "/project/info", "GET", "project",
            "Get information about the active GUI project, tools, and open programs.");
        route(routes, "/tool/goto_address", "POST", "utility",
            "Navigate the active CodeBrowser listing and decompiler to an address.", "address");
        route(routes, "/tool/launch_codebrowser", "POST", "utility",
            "Launch a CodeBrowser, optionally opening a project file.", "path");
        route(routes, "/tool/running_tools", "GET", "utility",
            "List running Ghidra tool windows.");
        return Map.copyOf(routes);
    }

    private static void route(Map<String, ExpectedRoute> routes, String path,
            String method, String category, String description, String... params) {
        routes.put(path, new ExpectedRoute(method, category, description, List.of(params)));
    }

    private static Set<String> paths(List<AnnotationScanner.ToolDescriptor> descriptors) {
        Set<String> paths = new LinkedHashSet<>();
        for (AnnotationScanner.ToolDescriptor descriptor : descriptors) {
            paths.add(descriptor.path());
        }
        return paths;
    }

    private static Map<String, AnnotationScanner.ToolDescriptor> byPath(
            List<AnnotationScanner.ToolDescriptor> descriptors) {
        Map<String, AnnotationScanner.ToolDescriptor> byPath = new LinkedHashMap<>();
        for (AnnotationScanner.ToolDescriptor descriptor : descriptors) {
            byPath.put(descriptor.path(), descriptor);
        }
        return byPath;
    }

    private static Set<String> intersection(Set<String> first, Set<String> second) {
        Set<String> intersection = new LinkedHashSet<>(first);
        intersection.retainAll(second);
        return intersection;
    }

    private record ExpectedRoute(String method, String category, String description,
            List<String> paramNames) {
    }
}
