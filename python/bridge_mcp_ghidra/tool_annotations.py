"""Conservative MCP tool-safety annotations.

Annotations are UX hints for MCP clients, never an authorization boundary.
The Ghidra HTTP catalog predates MCP annotations and has four historical
state-changing GET routes, plus a small set of POST routes that only perform
analysis reads. Keep those exceptions explicit so HTTP method alone never
silently decides a tool's risk.
"""

from mcp.types import ToolAnnotations

# Historical GET endpoints that change Ghidra or persisted program state.
MUTATING_GET_TOOL_NAMES = frozenset(
    {
        "open_program",
        "save_all_programs",
        "save_program",
        "switch_program",
    }
)

# Native Ghidra debugger endpoints receive an explicit complete policy instead
# of inheriting their risk from HTTP method. In particular, register and memory
# capture are GET routes but actively refresh the local trace from the target.
_NATIVE_DEBUGGER_PASSIVE_READS = frozenset(
    {
        "debugger_capabilities",
        "debugger_dynamic_to_static",
        "debugger_launch_offers",
        "debugger_list_breakpoints",
        "debugger_modules",
        "debugger_processes",
        "debugger_stack_trace",
        "debugger_static_to_dynamic",
        "debugger_status",
        "debugger_threads",
        "debugger_traces",
    }
)
_NATIVE_DEBUGGER_TRACE_CAPTURES = frozenset(
    {
        "debugger_read_memory",
        "debugger_registers",
    }
)
_NATIVE_DEBUGGER_CONTROLS = frozenset(
    {
        "debugger_attach",
        "debugger_detach",
        "debugger_interrupt",
        "debugger_remove_breakpoint",
        "debugger_resume",
        "debugger_set_breakpoint",
        "debugger_step_into",
        "debugger_step_out",
        "debugger_step_over",
    }
)

# Values are (readOnlyHint, destructiveHint, idempotentHint, openWorldHint).
# openWorldHint is false because this lane is deliberately loopback/local-only;
# it does not authorize remote or kernel debugging.
NATIVE_DEBUGGER_TOOL_ANNOTATIONS = {
    **{
        name: (True, False, True, False)
        for name in _NATIVE_DEBUGGER_PASSIVE_READS
    },
    **{
        name: (False, False, False, False)
        for name in _NATIVE_DEBUGGER_TRACE_CAPTURES
    },
    **{
        name: (False, True, False, False)
        for name in _NATIVE_DEBUGGER_CONTROLS
    },
}

# Audited read-only GET catalog. A newly-added GET is not assumed safe merely
# because it uses GET: it must be reviewed and added here (or supply complete,
# correctly-typed server annotations) before clients receive read-only hints.
READ_ONLY_GET_TOOL_NAMES = frozenset(
    """
analysis_status
analyze_api_call_chains
analyze_call_graph
analyze_control_flow
analyze_dataflow
analyze_for_documentation
analyze_function_complete
analyze_function_completeness
analyze_global_completeness
audit_global
audit_globals_in_function
batch_decompile
batch_string_anchor_report
bulk_fuzzy_match
can_rename_at_address
check_connection
compare_programs_documentation
convert_number
decompile_function
detect_crypto_constants
detect_malware_behaviors
diff_functions
disassemble_function
extract_iocs_with_context
find_anti_analysis_techniques
find_code_gaps
find_dead_code
find_next_undefined_function
find_similar_functions
find_similar_functions_fuzzy
find_undocumented_by_string
force_decompile
get_address_spaces
get_bulk_function_hashes
get_comment
get_current_address
get_current_function
get_current_program_info
get_current_selection
get_data_type_size
get_entry_points
get_enum_values
get_external_location
get_full_call_graph
get_function_by_address
get_function_call_graph
get_function_callees
get_function_callers
get_function_count
get_function_documentation
get_function_hash
get_function_jump_targets
get_function_labels
get_function_pcode
get_function_signature
get_function_tags
get_function_variables
get_function_xrefs
get_language_metadata
get_metadata
get_plate_comment
get_program_options
get_project_info
get_property
get_struct_layout
get_type_size
get_valid_data_types
get_version
get_xrefs_from
get_xrefs_to
health
inspect_memory_content
list_analyzers
list_bookmarks
list_calling_conventions
list_class_members
list_classes
list_data_items
list_data_items_by_xrefs
list_data_type_categories
list_data_types
list_exports
list_external_locations
list_function_tags
list_functions
list_functions_enhanced
list_globals
list_imports
list_methods
list_namespaces
list_open_programs
list_option_groups
list_project_files
list_projects
list_properties
list_property_maps
list_scripts
list_segments
list_strings
mcp_health
mcp_schema
project_info
read_memory
search_byte_patterns
search_data_types
search_functions
search_functions_by_tag
search_functions_enhanced
search_instructions
search_strings
server_admin_users
server_checkouts
server_repositories
server_repository_file
server_repository_files
server_status
server_version_history
tool_running_tools
validate_data_type
validate_data_type_exists
validate_function_prototype
    """.split()
)

# POST is normally a write in the bridge. These catalog entries use POST only
# because their read-only queries carry structured or potentially large input.
READ_ONLY_POST_TOOL_NAMES = frozenset(
    {
        "analyze_data_region",
        "analyze_struct_field_usage",
        "detect_array_bounds",
        "get_assembly_context",
        "get_bulk_xrefs",
        "get_field_access_context",
    }
)

# Static bridge tools that observe bridge/catalog state without changing it.
READ_ONLY_STATIC_TOOL_NAMES = frozenset(
    {
        "check_tools",
        "list_instances",
        "list_tool_groups",
        "search_tools",
        "windbg_address_map",
        "windbg_capabilities",
        "windbg_capture_stop",
        "windbg_find_processes",
        "windbg_list_breakpoints",
        "windbg_modules",
        "windbg_read_args",
        "windbg_read_memory",
        "windbg_registers",
        "windbg_resolve_ordinal",
        "windbg_runtime_to_static",
        "windbg_stack_trace",
        "windbg_status",
        "windbg_static_to_runtime",
        "windbg_trace_list",
        "windbg_trace_log",
        "windbg_watch_log",
    }
)

# These change bridge/session state but are not intended to destroy user data.
NONDESTRUCTIVE_STATIC_TOOL_NAMES = frozenset(
    {
        "connect_instance",
        "load_tool_group",
        "unload_tool_group",
    }
)


def _annotations(
    *,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool | None = None,
) -> ToolAnnotations:
    return ToolAnnotations(
        readOnlyHint=read_only,
        destructiveHint=destructive,
        idempotentHint=idempotent,
        openWorldHint=open_world,
    )


def _explicit_annotations(tool_def: dict) -> ToolAnnotations | None:
    """Use server-supplied MCP annotations when every risk field is explicit."""
    raw = tool_def.get("annotations")
    if not isinstance(raw, dict):
        return None
    required = {"readOnlyHint", "destructiveHint", "idempotentHint"}
    if not required.issubset(raw):
        return None
    typed_fields = required | ({"openWorldHint"} if "openWorldHint" in raw else set())
    if any(type(raw[field]) is not bool for field in typed_fields):
        return None
    return ToolAnnotations(
        readOnlyHint=raw["readOnlyHint"],
        destructiveHint=raw["destructiveHint"],
        idempotentHint=raw["idempotentHint"],
        openWorldHint=(raw["openWorldHint"] if "openWorldHint" in raw else None),
    )


def dynamic_tool_annotations(tool_def: dict) -> ToolAnnotations:
    """Return fail-conservative annotations for a schema-derived Ghidra tool."""
    name = str(tool_def.get("name", ""))
    native_policy = NATIVE_DEBUGGER_TOOL_ANNOTATIONS.get(name)
    if native_policy is not None:
        return _annotations(
            read_only=native_policy[0],
            destructive=native_policy[1],
            idempotent=native_policy[2],
            open_world=native_policy[3],
        )

    explicit = _explicit_annotations(tool_def)
    if explicit is not None:
        return explicit

    method = str(tool_def.get("http_method", "")).upper()
    read_only = (method == "GET" and name in READ_ONLY_GET_TOOL_NAMES) or (
        method == "POST" and name in READ_ONLY_POST_TOOL_NAMES
    )
    return _annotations(
        read_only=read_only,
        destructive=not read_only,
        idempotent=read_only,
    )


def static_tool_annotations(name: str) -> ToolAnnotations:
    """Return annotations for bridge-management and debugger proxy tools."""
    if name in READ_ONLY_STATIC_TOOL_NAMES:
        return _annotations(
            read_only=True,
            destructive=False,
            idempotent=True,
            open_world=name.startswith("windbg_"),
        )
    if name in NONDESTRUCTIVE_STATIC_TOOL_NAMES:
        return _annotations(
            read_only=False,
            destructive=False,
            idempotent=False,
        )
    return _annotations(
        read_only=False,
        destructive=True,
        idempotent=False,
        open_world=name.startswith("windbg_"),
    )
