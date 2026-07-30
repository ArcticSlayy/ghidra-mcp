package com.xebyte.core;

/**
 * Validates the GhidraMCP TCP listener port and distinguishes an explicit
 * process-level override from the ordinary persisted Tool Option.
 *
 * <p>An explicit JVM property is strict: callers must bind exactly that port
 * or fail. The normal Tool Option may retain the multi-instance fallback
 * behavior.</p>
 */
public final class ServerPortPolicy {
    public static final int MIN_PORT = 1024;
    public static final int MAX_PORT = 65535;

    private ServerPortPolicy() {
    }

    public record Selection(
            int port,
            boolean strict,
            String source
    ) {}

    public static Selection resolve(
            String propertyValue, int optionPort) {
        if (propertyValue != null) {
            String normalized = propertyValue.trim();
            if (normalized.isEmpty()) {
                throw new IllegalArgumentException(
                        "ghidra.mcp.port must not be blank when present");
            }
            final int propertyPort;
            try {
                propertyPort =
                        Integer.parseInt(normalized);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(
                        "ghidra.mcp.port must be a decimal TCP port",
                        e);
            }
            validate(propertyPort, "ghidra.mcp.port");
            return new Selection(
                    propertyPort, true,
                    "JVM property ghidra.mcp.port");
        }

        validate(optionPort, "Server Port Tool Option");
        return new Selection(
                optionPort, false,
                "Tool Options");
    }

    public static int fallbackEnd(
            Selection selection, int fallbackRange) {
        if (selection.strict()) {
            return selection.port();
        }
        if (fallbackRange <= 0) {
            throw new IllegalArgumentException(
                    "fallback range must be positive");
        }
        long candidate = (long) selection.port() +
                fallbackRange - 1L;
        return (int) Math.min(candidate, MAX_PORT);
    }

    private static void validate(
            int port, String source) {
        if (port < MIN_PORT || port > MAX_PORT) {
            throw new IllegalArgumentException(
                    source + " must be between " +
                            MIN_PORT + " and " + MAX_PORT);
        }
    }
}
