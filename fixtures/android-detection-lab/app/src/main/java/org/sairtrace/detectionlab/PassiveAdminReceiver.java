package org.sairtrace.detectionlab;

import android.app.admin.DeviceAdminReceiver;

/** Explicit test-only receiver; it requests no device-admin policies. */
public final class PassiveAdminReceiver extends DeviceAdminReceiver {
}
