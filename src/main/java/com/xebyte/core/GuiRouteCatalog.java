package com.xebyte.core;

import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;

/**
 * Explicit allowlist of manual GUI-plugin routes that are safe to expose as
 * dynamic MCP tools.
 *
 * <p>Most GUI routes are discovered from {@link McpTool}; these routes are
 * registered directly by {@code GhidraMCPPlugin} because they depend on the
 * front-end tool, HTTP-server metrics, or legacy GUI helpers. A direct route
 * is <em>not</em> automatically a tool: project switching, credential
 * registration, repository administration, server lifecycle, and process
 * exit stay callable only through their deliberately separate HTTP surface.
 * Keeping the opt-in list here makes that distinction auditable.</p>
 */
public final class GuiRouteCatalog {

    /** Immutable metadata for one direct GUI route. */
    public record Route(AnnotationScanner.ToolDescriptor descriptor) {
        public String path() {
            return descriptor.path();
        }
    }

    private static final List<Route> SAFE_SCHEMA_ROUTES = List.of(
        route("/batch_apply_documentation", "POST",
            "Apply selected documentation updates to one function in an explicitly selected GUI program.",
            "analysis",
            body("program", "string", true, null,
                "Exact open-program name or project path", ""),
            body("address", "string", true, null,
                "Function address to document", "address"),
            body("name", "string", false, null,
                "Optional new function name", ""),
            body("prototype", "string", false, null,
                "Optional function prototype", ""),
            body("calling_convention", "string", false, null,
                "Optional calling convention used with prototype", ""),
            body("variable_types", "object", false, null,
                "Optional variable-name to type mapping", ""),
            body("variable_renames", "object", false, null,
                "Optional variable-name rename mapping", ""),
            body("plate_comment", "string", false, null,
                "Optional plate comment", ""),
            body("decompiler_comments", "array", false, null,
                "Optional decompiler comment entries", ""),
            body("disassembly_comments", "array", false, null,
                "Optional disassembly comment entries", ""),
            body("goto", "boolean", false, "false",
                "Navigate the CodeBrowser to the function before applying updates", ""),
            body("score", "boolean", false, "true",
                "Return a compact documentation-completeness score", "")),

        route("/batch_set_variable_types", "POST",
            "Set several local-variable types in one function in an explicitly selected GUI program.",
            "datatype",
            body("program", "string", true, null,
                "Exact open-program name or project path", ""),
            body("function_address", "string", true, null,
                "Function entry address", "address"),
            body("variable_types", "object", true, null,
                "Variable-name to type mapping", "")),

        route("/check_connection", "GET",
            "Check that the GUI plugin HTTP service is reachable.",
            "utility"),

        route("/get_current_address", "GET",
            "Get the current CodeBrowser cursor address.",
            "getter"),

        route("/get_current_function", "GET",
            "Get the function at the current CodeBrowser cursor.",
            "getter"),

        route("/get_current_selection", "GET",
            "Get the highlighted address ranges in the CodeBrowser listing.",
            "getter"),

        route("/get_data_type_size", "GET",
            "Get the size in bytes of a data type in the active GUI program.",
            "datatype",
            query("type_name", "string", true, null,
                "Data type name", "")),

        route("/get_version", "GET",
            "Get the GUI plugin version and live tool count.",
            "utility"),

        route("/mcp/health", "GET",
            "Get HTTP worker-pool, uptime, request, and memory health metrics.",
            "utility"),

        route("/project/info", "GET",
            "Get information about the active GUI project, tools, and open programs.",
            "project"),

        route("/tool/goto_address", "POST",
            "Navigate the active CodeBrowser listing and decompiler to an address.",
            "utility",
            body("address", "string", true, null,
                "Address in the active CodeBrowser program", "address")),

        route("/tool/launch_codebrowser", "POST",
            "Launch a CodeBrowser, optionally opening a project file.",
            "utility",
            body("path", "string", false, null,
                "Optional project file path; omit to open an empty CodeBrowser", "")),

        route("/tool/running_tools", "GET",
            "List running Ghidra tool windows.",
            "utility")
    );

    private static final Map<String, Route> SAFE_ROUTES_BY_PATH = buildByPath();

    private GuiRouteCatalog() {
    }

    /** Returns the only direct GUI routes eligible for {@code /mcp/schema}. */
    public static List<Route> safeSchemaRoutes() {
        return SAFE_SCHEMA_ROUTES;
    }

    /** Returns schema descriptors for all direct routes on the explicit allowlist. */
    public static List<AnnotationScanner.ToolDescriptor> safeSchemaDescriptors() {
        return SAFE_SCHEMA_ROUTES.stream().map(Route::descriptor).toList();
    }

    /**
     * Resolve a route that the GUI plugin is about to expose through the MCP
     * schema. Unknown paths are refused so adding a direct context never
     * broadens the dynamic tool surface by accident.
     */
    public static Route requireSafeSchemaRoute(String path) {
        Route route = SAFE_ROUTES_BY_PATH.get(path);
        if (route == null) {
            throw new IllegalArgumentException(
                "Direct GUI route is not allowlisted for /mcp/schema: " + path);
        }
        return route;
    }

    private static Map<String, Route> buildByPath() {
        Map<String, Route> routes = new LinkedHashMap<>();
        for (Route route : SAFE_SCHEMA_ROUTES) {
            Route duplicate = routes.put(route.path(), route);
            if (duplicate != null) {
                throw new IllegalStateException(
                    "Duplicate direct GUI schema route: " + route.path());
            }
        }
        return Map.copyOf(routes);
    }

    private static Route route(String path, String method, String description,
            String category, AnnotationScanner.ParamDescriptor... params) {
        return new Route(new AnnotationScanner.ToolDescriptor(
            path, method, description, category, "", List.of(params)));
    }

    private static AnnotationScanner.ParamDescriptor query(String name, String type,
            boolean required, String defaultValue, String description, String paramType) {
        return param(name, type, "query", required, defaultValue, description, paramType);
    }

    private static AnnotationScanner.ParamDescriptor body(String name, String type,
            boolean required, String defaultValue, String description, String paramType) {
        return param(name, type, "body", required, defaultValue, description, paramType);
    }

    private static AnnotationScanner.ParamDescriptor param(String name, String type,
            String source, boolean required, String defaultValue, String description,
            String paramType) {
        return new AnnotationScanner.ParamDescriptor(name, type, source,
            !required, defaultValue, description, paramType);
    }
}
