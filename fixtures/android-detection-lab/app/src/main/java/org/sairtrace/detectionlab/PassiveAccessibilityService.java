package org.sairtrace.detectionlab;

import android.accessibilityservice.AccessibilityService;
import android.view.accessibility.AccessibilityEvent;

/** Explicit test-only capability fixture. It reads no window content. */
public final class PassiveAccessibilityService extends AccessibilityService {
    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        // Intentionally empty: this fixture observes no event data.
    }

    @Override
    public void onInterrupt() {
        // Intentionally empty.
    }
}
