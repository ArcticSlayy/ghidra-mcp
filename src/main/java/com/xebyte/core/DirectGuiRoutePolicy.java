package com.xebyte.core;

import java.util.Map;

/**
 * Pure policy helpers for direct GUI routes that bypass AnnotationScanner.
 */
public final class DirectGuiRoutePolicy {

    private DirectGuiRoutePolicy() {
    }

    /**
     * Return true when a direct mutation route must refuse the request.
     *
     * <p>These routes do not implement transactional rollback. The flag may
     * therefore be absent or explicitly false. Every true or malformed
     * present value is rejected so a typo can never turn a requested preview
     * into persistent writes.</p>
     */
    public static boolean mustRejectDryRun(
            Map<String, Object> body, Map<String, String> query) {
        boolean bodyPresent = body != null && body.containsKey("dry_run");
        boolean queryPresent = query != null && query.containsKey("dry_run");
        if (!bodyPresent && !queryPresent) {
            return false;
        }
        return (bodyPresent && !isExplicitFalse(body.get("dry_run")))
            || (queryPresent && !isExplicitFalse(query.get("dry_run")));
    }

    private static boolean isExplicitFalse(Object value) {
        if (value instanceof Boolean booleanValue) {
            return !booleanValue;
        }
        if (value instanceof Number numberValue) {
            return Double.compare(numberValue.doubleValue(), 0.0d) == 0;
        }
        if (value == null) {
            return false;
        }
        String text = value.toString().trim();
        return "0".equals(text)
            || "false".equalsIgnoreCase(text)
            || "no".equalsIgnoreCase(text)
            || "off".equalsIgnoreCase(text);
    }
}
